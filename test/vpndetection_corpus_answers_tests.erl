%% The corpus's `retryAfter' headers and `unreadable' bodies, each served to a lookup
%% over a real socket.
-module(vpndetection_corpus_answers_tests).

-include_lib("eunit/include/eunit.hrl").

retry_after_test_() ->
    #{<<"retryAfter">> := #{<<"status">> := 429, <<"body">> := Body, <<"cases">> := Cases}} = testdata(),
    Json = iolist_to_binary(json:encode(Body)),
    [{lists:flatten(io_lib:format("retryAfter/~ts", [Value])), {timeout, 20, fun() ->
        {Got, Requests} = lookup(429, [{<<"retry-after">>, Value}], Json),
        {Kind, Sent} = case Expect of
            <<"quota">> -> {quota_exceeded, 1};
            _ -> {rate_limited, 2}
        end,
        ?assertMatch({{error, #{kind := Kind}}, Sent}, {Got, Requests})
     end}} || #{<<"value">> := Value, <<"expect">> := Expect} <- Cases].

unreadable_test_() ->
    #{<<"unreadable">> := #{<<"controls">> := Controls, <<"cases">> := Cases}} = testdata(),
    [{binary_to_list(<<"unreadable/", Name/binary>>), fun() ->
        ?assertMatch({{ok, _}, 1}, lookup(200, [], Text))
     end} || #{<<"name">> := Name, <<"text">> := Text} <- Controls]
        ++ [{binary_to_list(<<"unreadable/", Name/binary>>), fun() -> refused(Name, Text) end}
            || #{<<"name">> := Name, <<"text">> := Text} <- Cases].

%% A detail leaves a member out where there is nothing to say, as the top of an answer does.
a_null_inside_a_detail_is_unreadable_test_() ->
    Location = <<"\"continent\":\"NA\",\"continent_name\":\"North America\",\"country\":\"US\","
                 "\"country_name\":\"United States\",\"timezone\":\"\",\"currency_code\":\"USD\","
                 "\"currency_name\":\"US Dollar\",\"currency_symbol\":\"$\",\"flag_emoji\":\"\","
                 "\"flag_unicode\":\"\"">>,
    Vpn = fun(Member) -> <<"{\"ip\":\"8.8.8.8\",\"is_vpn\":true,\"vpn\":{", Member/binary, "}}">> end,
    City = fun(Member) -> <<"{\"ip\":\"8.8.8.8\",\"location\":{", Location/binary, Member/binary, "}}">> end,
    [{"a detail that leaves the member out", fun() ->
          ?assertMatch({{ok, #{vpn := #{}}}, 1}, lookup(200, [], Vpn(<<>>))),
          ?assertMatch({{ok, #{location := #{country := <<"US">>}}}, 1}, lookup(200, [], City(<<>>)))
      end},
     {"a null vpn provider", fun() -> refused(<<"null-vpn-provider">>, Vpn(<<"\"provider\":null">>)) end},
     {"a null city", fun() -> refused(<<"null-city">>, City(<<",\"city\":null">>)) end}].

refused(Name, Text) ->
    case lookup(200, [], Text) of
        {{error, #{kind := server_error, retryable := true, status := 200}}, 2} ->
            ok;
        {Got, Requests} ->
            Answered = case Got of
                {ok, _} -> "answered";
                {error, Error} -> io_lib:format("~0p", [Error])
            end,
            error(lists:flatten(io_lib:format("unreadable/~ts: ~ts after ~b requests, want server_error",
                                              [Name, Answered, Requests])))
    end.

%% One lookup with one retry against an origin answering every request alike, and the
%% number of requests that arrived.
lookup(Status, Headers, Body) ->
    Count = atomics:new(1, []),
    {ok, Listener} = gen_tcp:listen(0, [binary, {active, false}]),
    {ok, Port} = inet:port(Listener),
    Head = [["HTTP/1.1 ", integer_to_list(Status), " Status\r\nconnection: close\r\n"],
            [[Name, ": ", Value, "\r\n"] || {Name, Value} <- Headers],
            ["content-type: application/json\r\ncontent-length: ", integer_to_list(byte_size(Body)),
             "\r\n\r\n"]],
    Server = spawn(fun() -> serve(Listener, [Head, Body], Count) end),
    Client = vpndetection:new(#{base_url => "http://127.0.0.1:" ++ integer_to_list(Port), retries => 1,
                                cache => false}),
    Got = vpndetection:lookup(Client, <<"8.8.8.8">>),
    gen_tcp:close(Listener),
    exit(Server, kill),
    {Got, atomics:get(Count, 1)}.

serve(Listener, Answer, Count) ->
    case gen_tcp:accept(Listener) of
        {ok, Socket} ->
            {ok, _Request} = gen_tcp:recv(Socket, 0, 5000),
            ok = atomics:add(Count, 1, 1),
            ok = gen_tcp:send(Socket, Answer),
            ok = gen_tcp:close(Socket),
            serve(Listener, Answer, Count);
        {error, _} ->
            ok
    end.

testdata() ->
    {ok, Raw} = file:read_file("testdata/testdata.json"),
    json:decode(Raw).
