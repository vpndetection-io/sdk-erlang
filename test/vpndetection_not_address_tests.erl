%% Text that is no IP address is refused before anything is sent: the address is a path
%% of its own on the API, so `myip' would answer for the caller's own address.
-module(vpndetection_not_address_tests).

-include_lib("eunit/include/eunit.hrl").

lookup_refuses_text_that_is_no_address_and_sends_nothing_test_() ->
    #{<<"notAddresses">> := #{<<"texts">> := Texts, <<"expect">> := Expect}} = testdata(),
    #{<<"kind">> := Kind, <<"retryable">> := Retryable, <<"requests">> := Requests,
      <<"message">> := Prefix} = Expect,
    Kind = <<"bad_request">>,
    [{lists:flatten(io_lib:format("~0p", [Text])), fun() ->
        {Client, Sent} = recording(),
        [begin
             {error, Error} = vpndetection:lookup(Client, Form),
             ?assertMatch(#{kind := bad_request, retryable := Retryable}, Error),
             ?assertNot(maps:is_key(status, Error)),
             ?assertMatch({0, _}, binary:match(maps:get(message, Error), Prefix)),
             %% A visitor may have written the text, so none of it reaches the message.
             ?assert(byte_size(Text) < 4 orelse binary:match(maps:get(message, Error), Text) =:= nomatch)
         end || Form <- [Text, binary_to_list(Text)]],
        ?assertEqual(Requests, Sent()),
        vpndetection:close(Client)
     end} || Text <- Texts].

an_invalid_byte_keeps_its_own_error_alone_and_in_a_batch_test() ->
    #{<<"invalidAddressEncoding">> := Encoding, <<"notAddresses">> := #{<<"expect">> := Expect}} = testdata(),
    #{<<"utf8Byte">> := Byte, <<"goodAddress">> := Ip} = Encoding,
    #{<<"message">> := Message, <<"requests">> := Count} = Expect,
    Bad = <<Byte>>,
    {Client, Sent} = batch_reply([Ip], #{Ip => vpndetection_stub:answer(Ip)}, #{}),
    {error, Error} = vpndetection:lookup(Client, Bad),
    ?assertMatch(#{kind := bad_request, message := Message, retryable := false}, Error),
    ?assertEqual(Count, Sent()),
    Answers = vpndetection:lookup_batch(Client, [Bad, Ip]),
    ?assertMatch(#{Bad := {error, Error}, Ip := {ok, _}}, Answers),
    ?assertEqual(1, Sent()),
    vpndetection:close(Client).

a_batch_error_identifies_the_address_by_its_key_alone_test_() ->
    #{<<"batchEntry">> := Entry} = testdata(),
    #{<<"text">> := Text, <<"goodAddress">> := Ip, <<"results">> := Results, <<"cases">> := Cases} = Entry,
    [?_test(begin
        {Client, Sent} = batch_reply([Text, Ip], Results, Errors),
        #{Text := {error, Error}, Ip := {ok, _}} = vpndetection:lookup_batch(Client, [Text, Ip]),
        ?assertEqual(Kind, atom_to_binary(maps:get(kind, Error))),
        ?assertEqual(nomatch, binary:match(maps:get(message, Error), Text)),
        ?assertEqual(1, Sent()),
        vpndetection:close(Client)
    end) || #{<<"errors">> := Errors, <<"kind">> := Kind} <- Cases].

a_batch_worker_exit_keeps_the_request_out_of_every_error_test() ->
    Http = fun(Request) -> exit({transport_stopped, Request}) end,
    Client = vpndetection:new(#{http => Http, api_key => <<"dummy-setting">>, cache => false}),
    Ips = [<<"8.8.8.8">>, <<"1.1.1.1">>],
    Got = vpndetection:lookup_batch(Client, Ips),
    [begin
        {error, #{kind := network, retryable := false, message := Message}} = maps:get(Ip, Got),
        ?assertEqual(nomatch, binary:match(Message, [<<"dummy-setting">> | Ips]))
     end || Ip <- Ips],
    vpndetection:close(Client).

bad_agent_options_do_not_print_the_visitors_text_test() ->
    {Client, Sent} = recording(),
    Ip = <<"8.8.8.8">>,
    Other = <<"1.1.1.1">>,
    Text = <<"visitor text">>,
    {error, #{kind := bad_request, message := Single}} =
        vpndetection:lookup(Client, Ip, #{user_agent => {bad, Text}}),
    Agents = #{Ip => null, Other => Text},
    Answers = vpndetection:lookup_batch(Client, [Ip, Other], #{user_agents => Agents}),
    #{Ip := {error, #{kind := bad_request, message := Batch}}, Other := {error, _}} = Answers,
    [?assertEqual(nomatch, binary:match(Message, [Ip, Other, Text])) || Message <- [Batch, Single]],
    ?assertEqual(0, Sent()),
    vpndetection:close(Client).

batch_reply(Ips, Results, Errors) ->
    Count = atomics:new(1, []),
    Http = fun(#{body := Body}) ->
        ok = atomics:add(Count, 1, 1),
        #{<<"ips">> := Ips} = json:decode(Body),
        Response = #{<<"results">> => Results, <<"errors">> => Errors},
        {ok, #{status => 200, headers => [], body => iolist_to_binary(json:encode(Response))}}
    end,
    {vpndetection:new(#{http => Http, retries => 0, cache => false}), fun() -> atomics:get(Count, 1) end}.

%% The parser refuses nothing the API reads: each address still goes out, a zoned public
%% IPv6 one as passed.
an_address_is_still_sent_test_() ->
    [{binary_to_list(Ip), fun() ->
        {Client, Sent} = recording(),
        ?assertMatch({ok, _}, vpndetection:lookup(Client, Ip)),
        ?assertEqual(1, Sent()),
        vpndetection:close(Client)
     end} || Ip <- [<<"8.8.8.8">>, <<"2606:4700:4700::1111">>, <<"2606:4700:4700::1111%eth0">>,
                    <<"::ffff:8.8.8.8">>, <<"2606:4700:4700:0:0:0:0:1111">>]].

a_core_still_fails_open_on_a_selectors_junk_and_sends_nothing_test_() ->
    [{lists:flatten(io_lib:format("fail_closed ~p", [Closed])), fun() ->
        {Client, Sent} = recording(),
        {ok, Core} = vpndetection_middleware:new(#{client => Client, fail_closed => Closed,
                                                   ip_selector => vpndetection_selectors:header("x-ip"),
                                                   block_condition => #{is_vpn => true}}),
        ?assertMatch({ok, #{blocked := Closed, ip := <<"myip">>, result := undefined,
                            error := #{kind := bad_request}}},
                     vpndetection_middleware:evaluate(Core, view(<<"myip">>))),
        ?assertEqual(0, Sent()),
        vpndetection_middleware:close(Core),
        vpndetection:close(Client)
     end} || Closed <- [false, true]].

%% A client whose transport answers every address, and the number of requests it was
%% handed.
recording() ->
    Count = atomics:new(1, []),
    Http = fun(#{url := Url}) ->
        ok = atomics:add(Count, 1, 1),
        Path = lists:last(binary:split(Url, <<"/">>, [global])),
        Body = #{<<"ip">> => uri_string:percent_decode(Path), <<"is_vpn">> => false},
        {ok, #{status => 200, headers => [], body => iolist_to_binary(json:encode(Body))}}
    end,
    {vpndetection:new(#{http => Http, retries => 0, cache => false}), fun() -> atomics:get(Count, 1) end}.

view(Ip) ->
    #{header => fun(_Name) -> Ip end, framework_ip => fun() -> undefined end}.

testdata() ->
    {ok, Raw} = file:read_file("testdata/testdata.json"),
    json:decode(Raw).
