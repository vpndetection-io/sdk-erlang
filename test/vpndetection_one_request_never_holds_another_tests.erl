%% What one caller asks never decides what another gets: a lookup does not wait for
%% the answer to someone else's, and a batch's addresses do not fail for a byte sent
%% beside them. The origin here keeps its connections open, as the API does, since
%% one that closes each hides the wait.
-module(vpndetection_one_request_never_holds_another_tests).

-include_lib("eunit/include/eunit.hrl").

%% httpc queued up to five requests behind the one a kept connection was answering,
%% so eight at once on a warm client ran three at a time, each one's timeout running.
lookups_on_a_warm_client_all_run_at_once_test_() ->
    {timeout, 60, fun() ->
        {Origin, Client} = warm(200),
        Self = self(),
        Ips = [ip(N) || N <- lists:seq(1, 8)],
        [spawn_link(fun() -> Self ! {Ip, vpndetection:lookup(Client, Ip)} end) || Ip <- Ips],
        [?assertMatch({ok, #{ip := Ip}}, receive {Ip, Answer} -> Answer after 10000 -> none end) || Ip <- Ips],
        ?assertEqual(8, vpndetection_origin:peak(Origin)),
        vpndetection_origin:stop(Origin)
    end}.

a_batch_on_a_warm_client_runs_at_its_concurrency_test_() ->
    {timeout, 60, fun() ->
        {Origin, Client} = warm(200),
        Ips = [iolist_to_binary(io_lib:format("9.~b.~b.~b", [N bsr 16, (N bsr 8) band 255, N band 255]))
               || N <- lists:seq(0, 7999)],
        Answers = vpndetection:lookup_batch(Client, Ips, #{concurrency => 8}),
        ?assertEqual(8000, length([ok || {ok, _} <- maps:values(Answers)])),
        ?assertEqual(8, vpndetection_origin:peak(Origin)),
        vpndetection_origin:stop(Origin)
    end}.

%% A connection is still kept and reused once it is idle, so one caller's lookups in
%% turn do not each pay for a handshake.
lookups_in_turn_reuse_a_connection_test_() ->
    {timeout, 60, fun() ->
        {Origin, Client} = warm(0),
        [begin timer:sleep(20), {ok, _} = vpndetection:lookup(Client, ip(N)) end || N <- lists:seq(1, 10)],
        ?assertEqual(1, vpndetection_origin:connections(Origin)),
        vpndetection_origin:stop(Origin)
    end}.

%% An application that starts the profile itself, to give it a proxy, still queues
%% nothing, and what it set for itself stays.
a_profile_the_application_started_is_tuned_too_test_() ->
    [{lists:flatten(io_lib:format("~0p", [Set])), fun() ->
        _ = vpndetection:new(#{cache => false}),
        ok = httpc:set_options([{pipeline_timeout, 7} | Set], vpndetection_httpc),
        _ = vpndetection:new(#{cache => false}),
        {ok, Held} = httpc:get_options([pipeline_timeout, max_keep_alive_length, max_sessions], vpndetection_httpc),
        ok = httpc:set_options([{pipeline_timeout, 0}, {max_keep_alive_length, 0}, {max_sessions, 64}],
                               vpndetection_httpc),
        ?assertEqual(lists:sort([{pipeline_timeout, 7} | Want]), lists:sort(Held))
     end} || {Set, Want} <- [{[{max_keep_alive_length, 5}, {max_sessions, 2}],
                              [{max_keep_alive_length, 0}, {max_sessions, 64}]},
                             {[{max_keep_alive_length, 3}, {max_sessions, 8}],
                              [{max_keep_alive_length, 3}, {max_sessions, 8}]}]].

%% From inets 9.8 an application can cap the connections a profile opens, and every
%% later change to a profile keeping more idle ones than that is then refused, so the
%% client keeps no more than the cap. Older inets has no cap.
a_connection_cap_of_the_applications_is_never_passed_test() ->
    _ = vpndetection:new(#{cache => false}),
    Set = fun(Options) -> httpc:set_options(Options, vpndetection_httpc) end,
    {ok, All} = httpc:get_options(all, vpndetection_httpc),
    case proplists:is_defined(max_connections_open, All) of
        true ->
            ok = Set([{max_keep_alive_length, 5}, {max_sessions, 2}]),
            ok = Set([{max_connections_open, 10}]),
            _ = vpndetection:new(#{cache => false}),
            {ok, Held} = httpc:get_options([max_keep_alive_length, max_sessions], vpndetection_httpc),
            Later = Set([{pipeline_timeout, 0}]),
            _ = Set([{max_connections_open, infinity}]),
            _ = Set([{max_keep_alive_length, 0}, {max_sessions, 64}]),
            ?assertEqual({ok, [{max_keep_alive_length, 0}, {max_sessions, 10}]}, {Later, lists:sort(Held)});
        false ->
            ok
    end.

%% A visitor writes any byte in a User-Agent. One that is no UTF-8 has no place in the
%% batch's JSON body: it goes as U+FFFD, and every address is answered.
an_agent_that_is_not_utf8_fails_no_address_test_() ->
    [{lists:flatten(io_lib:format("~0p", [Agent])), fun() ->
        {Stub, Client} = recording([<<"1.1.1.1">>, <<"8.8.8.8">>]),
        Answers = vpndetection:lookup_batch(Client, [<<"1.1.1.1">>, <<"8.8.8.8">>],
                                            #{user_agents => #{<<"1.1.1.1">> => Agent}}),
        ?assertMatch(#{<<"1.1.1.1">> := {ok, _}, <<"8.8.8.8">> := {ok, _}}, Answers),
        ?assertEqual([#{<<"ips">> => [<<"1.1.1.1">>, <<"8.8.8.8">>],
                        <<"user_agents">> => #{<<"1.1.1.1">> => Sent}}], bodies()),
        vpndetection:close(Client),
        vpndetection_stub:stop(Stub)
     end} || {Agent, Sent} <- [{<<"caf", 233>>, <<"caf", 16#FFFD/utf8>>},
                               {<<"bot ", 16#85, "/1">>, <<"bot ", 16#FFFD/utf8, "/1">>},
                               {<<255, 254>>, <<16#FFFD/utf8, 16#FFFD/utf8>>},
                               %% A character cut short at the end.
                               {<<"a", 16#E2, 16#82>>, <<"a", 16#FFFD/utf8, 16#FFFD/utf8>>},
                               {<<"caf"/utf8, 233/utf8>>, <<"caf", 233/utf8>>}]].

%% Nor is such an address one: it is refused alone, under its own key, and not sent.
an_address_that_is_not_utf8_is_refused_alone_test_() ->
    [{lists:flatten(io_lib:format("~0p", [Bad])), fun() ->
        {Stub, Client} = recording([<<"8.8.8.8">>]),
        Answers = vpndetection:lookup_batch(Client, [Bad, <<"8.8.8.8">>]),
        Key = iolist_to_binary(Bad),
        ?assertMatch(#{Key := {error, #{kind := bad_request, retryable := false}}, <<"8.8.8.8">> := {ok, _}},
                     Answers),
        ?assertEqual([#{<<"ips">> => [<<"8.8.8.8">>]}], bodies()),
        vpndetection:close(Client),
        vpndetection_stub:stop(Stub)
     end} || Bad <- [<<255>>, [$c, $a, $f, 233]]].

%%% ------------------------------------------------------------------ helpers

warm(DelayMs) ->
    Origin = vpndetection_origin:start(#{keep_alive => true, delay_ms => DelayMs}),
    Client = vpndetection:new(#{base_url => vpndetection_origin:base_url(Origin), cache => false, retries => 0}),
    {ok, _} = vpndetection:lookup(Client, ip(99)),
    %% The connection is idle a moment after its answer is read.
    timer:sleep(100),
    {Origin, Client}.

ip(N) ->
    iolist_to_binary(io_lib:format("9.9.9.~b", [N])).

recording(Ips) ->
    Stub = vpndetection_stub:start(maps:from_list([{Ip, #{body => vpndetection_stub:answer(Ip)}} || Ip <- Ips])),
    Self = self(),
    Http = fun(Request) ->
        Self ! {body, maps:get(body, Request, <<>>)},
        (vpndetection_stub:http(Stub))(Request)
    end,
    {Stub, vpndetection:new(#{http => Http, retries => 0, cache => false})}.

bodies() ->
    receive
        {body, Body} -> [json:decode(iolist_to_binary(Body)) | bodies()]
    after 0 ->
        []
    end.
