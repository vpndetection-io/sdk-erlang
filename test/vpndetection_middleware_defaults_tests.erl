%% A middleware option read from a config file or a missing key arrives as `undefined',
%% JSON's `null' or Elixir's `nil'. `timeout_ms' and `retries' raised `badarg' from
%% `new/1' for each, where the middleware's own defaults (2500 ms, no retry) are what
%% an unset one means. A value that is no timeout or no count is a refusal, as every
%% other option no request could use is, rather than a raise.
-module(vpndetection_middleware_defaults_tests).

-include_lib("eunit/include/eunit.hrl").

-define(UNSET, [undefined, null, nil]).

%%% -------------------------------------------------------------- unset is the default

an_unset_timeout_or_retries_reads_as_the_middlewares_default_test_() ->
    [{lists:flatten(io_lib:format("~s => ~p", [Name, Unset])), fun() ->
        {ok, Core} = vpndetection_middleware:new(#{Name => Unset}),
        Client = maps:get(client, Core),
        ?assertEqual(2500, maps:get(timeout_ms, Client)),
        ?assertEqual(0, maps:get(retries, Client)),
        vpndetection_middleware:close(Core)
     end} || Name <- [timeout_ms, retries], Unset <- ?UNSET].

both_unset_together_read_as_the_defaults_test_() ->
    [{lists:flatten(io_lib:format("~p", [Unset])), fun() ->
        {ok, Core} = vpndetection_middleware:new(#{timeout_ms => Unset, retries => Unset}),
        Client = maps:get(client, Core),
        ?assertEqual({2500, 0}, {maps:get(timeout_ms, Client), maps:get(retries, Client)}),
        vpndetection_middleware:close(Core)
     end} || Unset <- ?UNSET].

an_unset_one_warns_of_nothing_test_() ->
    [{lists:flatten(io_lib:format("~p", [Unset])), fun() ->
        Warnings = collector(),
        {ok, Core} = vpndetection_middleware:new(#{api_key => <<"k">>, timeout_ms => Unset,
                                                    retries => Unset, on_warn => sink(Warnings)}),
        ?assertEqual([], seen(Warnings)),
        vpndetection_middleware:close(Core)
     end} || Unset <- ?UNSET].

a_set_value_still_wins_test() ->
    {ok, Core} = vpndetection_middleware:new(#{timeout_ms => 1000, retries => 3}),
    Client = maps:get(client, Core),
    ?assertEqual({1000, 3}, {maps:get(timeout_ms, Client), maps:get(retries, Client)}),
    vpndetection_middleware:close(Core).

a_timeout_of_infinity_and_retries_of_zero_still_build_test() ->
    {ok, Core} = vpndetection_middleware:new(#{timeout_ms => infinity, retries => 0}),
    Client = maps:get(client, Core),
    ?assertEqual({infinity, 0}, {maps:get(timeout_ms, Client), maps:get(retries, Client)}),
    vpndetection_middleware:close(Core).

%% Ignored when a client is passed, as the options say: nothing reads them then.
an_unset_one_beside_a_client_builds_and_leaves_the_client_alone_test() ->
    Client = vpndetection:new(#{api_key => <<"k">>, cache => false, timeout_ms => 700, retries => 5}),
    {ok, Core} = vpndetection_middleware:new(#{client => Client, timeout_ms => undefined, retries => null}),
    ?assertEqual({700, 5}, {maps:get(timeout_ms, maps:get(client, Core)), maps:get(retries, maps:get(client, Core))}),
    vpndetection_middleware:close(Core).

%%% ------------------------------------------------------- a bad value is a refusal

a_timeout_that_no_attempt_could_meet_is_refused_when_the_core_is_built_test_() ->
    Bad = [-1, 0, 1.5, <<"x">>, "5", x, false, true, 4294967296, [], #{}],
    [{lists:flatten(io_lib:format("~0p", [V])), fun() ->
        ?assertMatch({error, {bad_option, timeout_ms, V, <<_/binary>>}},
                     vpndetection_middleware:new(#{timeout_ms => V}))
     end} || V <- Bad].

retries_that_are_no_count_are_refused_when_the_core_is_built_test_() ->
    Bad = [-1, 1.5, <<"x">>, "2", x, false, true, infinity, [], #{}],
    [{lists:flatten(io_lib:format("~0p", [V])), fun() ->
        ?assertMatch({error, {bad_option, retries, V, <<_/binary>>}},
                     vpndetection_middleware:new(#{retries => V}))
     end} || V <- Bad].

%% The same refusal as on_missing_field's, whatever a client was passed alongside.
a_refusal_names_the_option_and_the_range_test() ->
    {error, {bad_option, timeout_ms, -1, Message}} = vpndetection_middleware:new(#{timeout_ms => -1}),
    ?assertNotEqual(nomatch, binary:match(Message, <<"timeout_ms">>)),
    {error, {bad_option, retries, -1, Message2}} = vpndetection_middleware:new(#{retries => -1}),
    ?assertNotEqual(nomatch, binary:match(Message2, <<"retries">>)).

%% The cache's process is linked to its builder, so a refusal that left one running
%% would show as a link.
a_refusal_leaves_no_cache_linked_to_the_caller_test() ->
    {links, Before} = process_info(self(), links),
    {error, {bad_option, timeout_ms, -1, _}} =
        vpndetection_middleware:new(#{allow_bots => true, timeout_ms => -1}),
    {error, {bad_option, retries, -1, _}} =
        vpndetection_middleware:new(#{allow_bots => true, retries => -1}),
    ?assertEqual({links, Before}, process_info(self(), links)).

%%% ------------------------------------------------------------------- helpers

collector() ->
    spawn_link(fun() -> collect([]) end).

collect(Seen) ->
    receive
        {warn, Message} -> collect(Seen ++ [Message]);
        {seen, From} ->
            From ! {seen, Seen},
            collect(Seen)
    end.

sink(Pid) ->
    fun(Message) -> Pid ! {warn, Message} end.

seen(Pid) ->
    Pid ! {seen, self()},
    receive
        {seen, Messages} -> Messages
    after 5000 -> erlang:error(timeout)
    end.
