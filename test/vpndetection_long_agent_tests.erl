%% The agent travels in the lookup's URL, where a long one makes the URL too long
%% to be served: the lookup fails, and the request passes a condition that should
%% have refused it. So `allow_bots' sends no more than the API reads.
-module(vpndetection_long_agent_tests).

-include_lib("eunit/include/eunit.hrl").

corpus_a_long_agent_is_cut_to_the_bytes_the_api_reads_test_() ->
    #{<<"ip">> := Ip, <<"condition">> := Condition, <<"agents">> := Agents,
      <<"expect">> := #{<<"blocked">> := Blocked, <<"requests">> := Requests}} = corpus(<<"longAgent">>),
    [{lists:flatten(io_lib:format("~b bytes", [SentBytes])), fun() ->
        Agent = iolist_to_binary([Prefix, lists:duplicate(Times, Repeat)]),
        Core = core(Ip, Condition),
        ?assertMatch(#{blocked := Blocked}, evaluate(Core, Agent)),
        Sent = sent(),
        ?assertEqual(Requests, length(Sent)),
        ?assertEqual([binary:part(Agent, 0, SentBytes)], Sent)
     end} || #{<<"prefix">> := Prefix, <<"repeat">> := Repeat, <<"times">> := Times,
               <<"sentBytes">> := SentBytes} <- Agents].

an_agent_of_1024_bytes_is_sent_whole_test() ->
    Agent = iolist_to_binary(["Googlebot/2.1 ", lists:duplicate(1024 - 14, $a)]),
    evaluate(core(<<"45.83.91.1">>, #{is_vpn => true}), Agent),
    ?assertEqual([Agent], sent()).

%% Bytes that are no UTF-8 have no character to keep whole, and are cut all the same.
bytes_that_are_no_utf8_are_cut_too_test() ->
    Agent = iolist_to_binary(["Googlebot/2.1 ", binary:copy(<<16#A9>>, 8000)]),
    evaluate(core(<<"45.83.91.1">>, #{is_vpn => true}), Agent),
    [Sent] = sent(),
    ?assert(byte_size(Sent) =< 1024 andalso byte_size(Sent) >= 1021).

%% The cut comes before the crawler check and the record, so what is judged and
%% counted is what is sent.
a_crawler_named_only_past_the_cut_is_no_crawler_test() ->
    Agent = iolist_to_binary([lists:duplicate(2000, $a), " Googlebot/2.1"]),
    evaluate(core(<<"45.83.91.1">>, #{is_vpn => true}), Agent),
    ?assertEqual([none], sent()).

agents_alike_up_to_the_cut_count_as_one_against_an_address_test() ->
    Core = core(<<"45.83.91.1">>, #{is_vpn => true}),
    Start = iolist_to_binary(["Googlebot/2.1 ", lists:duplicate(2000, $a)]),
    [evaluate(Core, <<Start/binary, (integer_to_binary(N))/binary>>) || N <- lists:seq(1, 6)],
    Sent = sent(),
    ?assertEqual(6, length(Sent)),
    ?assertEqual([binary:part(Start, 0, 1024)], lists:usort(Sent)).

%%% ------------------------------------------------------------------- helpers

%% A core over a stub that answers `is_vpn' true and sends this process the agent
%% of each request.
core(Ip, Condition) ->
    Self = self(),
    Answer = (vpndetection_stub:answer(Ip))#{<<"is_vpn">> => true},
    Http = fun(#{url := Url}) ->
        Self ! {sent, user_agent(Url)},
        {ok, #{status => 200, headers => [], body => iolist_to_binary(json:encode(Answer))}}
    end,
    {ok, Core} = vpndetection_middleware:new(#{
        client => vpndetection:new(#{http => Http, cache => false, retries => 0}),
        ip_selector => fun(_) -> Ip end, allow_bots => true, block_condition => Condition,
        on_warn => fun(_) -> ok end}),
    Core.

%% The `user_agent' of a lookup's URL, byte for byte: it may be no UTF-8, which
%% `uri_string' refuses to decode.
user_agent(Url) ->
    case binary:split(Url, <<"?user_agent=">>) of
        [_, Escaped] -> unescape(Escaped);
        [_] -> none
    end.

unescape(<<$%, Hex:2/binary, Rest/binary>>) -> <<(binary_to_integer(Hex, 16)), (unescape(Rest))/binary>>;
unescape(<<C, Rest/binary>>) -> <<C, (unescape(Rest))/binary>>;
unescape(<<>>) -> <<>>.

evaluate(Core, Agent) ->
    View = #{header => fun(_) -> Agent end, framework_ip => fun() -> <<"45.83.91.1">> end},
    {ok, Found} = vpndetection_middleware:evaluate(Core, View),
    Found.

sent() ->
    receive {sent, Agent} -> [Agent | sent()] after 0 -> [] end.

corpus(Section) ->
    {ok, Raw} = file:read_file("testdata/testdata.json"),
    maps:get(Section, maps:get(<<"middleware">>, json:decode(Raw))).
