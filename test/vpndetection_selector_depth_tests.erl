%% `xff/1' counts from the right of `X-Forwarded-For', so its depth is a count: 0 or
%% more. A depth of -1 built a selector that raised `function_clause' on every request
%% that carried a chain, and one that is no integer did too, or read the left-most
%% entry whatever the chain held. Both are refused where the selector is built, as
%% `proxy_protocol/1' refuses an entry that is no address.
-module(vpndetection_selector_depth_tests).

-include_lib("eunit/include/eunit.hrl").

-define(CHAIN, <<"203.0.113.9, 70.41.3.18, 150.172.238.178">>).

a_depth_that_is_no_count_is_refused_when_the_selector_is_built_test_() ->
    Bad = [-1, -100, 1.5, 0.0, <<"1">>, "1", one, undefined, null, infinity, [], #{}, {1}],
    [{lists:flatten(io_lib:format("xff(~0p)", [Depth])),
      ?_assertError({badarg, {depth, Depth}}, vpndetection_selectors:xff(Depth))}
     || Depth <- Bad].

a_depth_of_a_count_still_selects_from_the_right_test_() ->
    View = view(<<"10.0.0.1">>, #{<<"x-forwarded-for">> => ?CHAIN}),
    [?_assertEqual(Expected, vpndetection_selectors:resolve(vpndetection_selectors:xff(Depth), View))
     || {Depth, Expected} <- [{0, <<"203.0.113.9">>}, {1, <<"150.172.238.178">>},
                              {2, <<"70.41.3.18">>}, {3, <<"203.0.113.9">>}, {9, <<"203.0.113.9">>}]].

a_depth_of_a_count_builds_a_core_and_a_bad_one_never_gets_that_far_test() ->
    {ok, Core} = vpndetection_middleware:new(#{ip_selector => vpndetection_selectors:xff(1)}),
    vpndetection_middleware:close(Core),
    ?assertError({badarg, {depth, -1}},
                 vpndetection_middleware:new(#{ip_selector => vpndetection_selectors:xff(-1)})).

view(Ip, Headers) ->
    #{header => fun(Name) -> maps:get(string:lowercase(Name), Headers, undefined) end,
      framework_ip => fun() -> Ip end}.
