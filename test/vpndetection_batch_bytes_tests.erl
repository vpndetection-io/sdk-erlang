%% POST /batch reads at most 3,145,728 bytes of body and refuses a longer one whole with a 413, so
%% a batch cuts its chunks by their bytes as well as their count.
-module(vpndetection_batch_bytes_tests).

-include_lib("eunit/include/eunit.hrl").

-define(LIMIT, 3145728).

over_long_lines_fail_none_of_the_addresses_sent_with_them_test_() ->
    {timeout, 60, fun() ->
        Good = [ip(N) || N <- lists:seq(1, 600)],
        Junk = [<<(integer_to_binary(N))/binary, (binary:copy(<<"x">>, 9000))/binary>>
                || N <- lists:seq(100, 499)],
        {Got, Bodies} = batch(Junk ++ Good, #{}),
        ?assertEqual(1000, map_size(Got)),
        [?assertMatch({Ip, {ok, #{ip := Ip}}}, {Ip, maps:get(Ip, Got)}) || Ip <- Good],
        ?assertEqual([], [Size || Size <- Bodies, Size > ?LIMIT])
    end}.

an_entry_too_long_to_fit_is_sent_alone_and_fails_alone_test_() ->
    {timeout, 60, fun() ->
        Long = binary:copy(<<"x">>, 3200000),
        Good = ip(1),
        {Got, Bodies} = batch([Good, Long], #{}),
        ?assertMatch({ok, #{ip := Good}}, maps:get(Good, Got)),
        ?assertMatch({error, #{kind := bad_request, status := 413, retryable := false}}, maps:get(Long, Got)),
        ?assertEqual(2, length(Bodies))
    end}.

%% An agent counts, and so does what JSON adds to it: each of these is written as six bytes.
agents_and_their_escapes_count_toward_a_body_test_() ->
    {timeout, 60, fun() ->
        Ips = [ip(N) || N <- lists:seq(1, 200)],
        Agents = maps:from_list([{Ip, binary:copy(<<1>>, 4000)} || Ip <- Ips]),
        {Got, Bodies} = batch(Ips, #{user_agents => Agents}),
        [?assertMatch({Ip, {ok, _}}, {Ip, maps:get(Ip, Got)}) || Ip <- Ips],
        ?assertEqual(2, length(Bodies)),
        ?assertEqual([], [Size || Size <- Bodies, Size > ?LIMIT])
    end}.

%% A body of exactly the limit is one request, and one byte more is two.
a_body_is_filled_to_the_limit_and_no_further_test_() ->
    Ips = [ip(1), ip(2)],
    %% What two addresses and their agents weigh with agents of no length.
    Bare = byte_size(iolist_to_binary(json:encode(#{<<"ips">> => Ips,
                                                    <<"user_agents">> => maps:from_keys(Ips, <<>>)}))),
    [{integer_to_list(Over), {timeout, 60, fun() ->
        Room = ?LIMIT - Bare + Over,
        Agents = #{ip(1) => binary:copy(<<"a">>, Room div 2),
                   ip(2) => binary:copy(<<"a">>, Room - Room div 2)},
        {_Got, Bodies} = batch(Ips, #{user_agents => Agents}),
        ?assertEqual(Requests, length(Bodies)),
        ?assertEqual([], [Size || Size <- Bodies, Size > ?LIMIT])
     end}} || {Over, Requests} <- [{-2, 1}, {1, 2}]].

ip(N) ->
    list_to_binary(io_lib:format("45.83.~b.~b", [N div 250, N rem 250 + 1])).

%% Answers a batch as the API does, a 413 past the limit, and reports each body's size.
batch(Ips, Options) ->
    Test = self(),
    Ref = make_ref(),
    Http = fun(#{body := Body}) ->
        Test ! {Ref, byte_size(Body)},
        {Status, Answer} = case byte_size(Body) > ?LIMIT of
            true -> {413, #{<<"error">> => <<"request body too large">>}};
            false ->
                #{<<"ips">> := Sent} = json:decode(Body),
                {200, #{<<"results">> => maps:from_list([{Ip, vpndetection_stub:answer(Ip)} || Ip <- Sent]),
                        <<"errors">> => #{}}}
        end,
        {ok, #{status => Status, headers => [], body => iolist_to_binary(json:encode(Answer))}}
    end,
    Client = vpndetection:new(#{http => Http, cache => false, retries => 0}),
    Got = vpndetection:lookup_batch(Client, Ips, Options),
    {Got, sizes(Ref)}.

sizes(Ref) ->
    receive
        {Ref, Size} -> [Size | sizes(Ref)]
    after 0 ->
        []
    end.
