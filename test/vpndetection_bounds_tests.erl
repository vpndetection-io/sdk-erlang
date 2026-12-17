%% A bound compares a number against a number. Erlang orders every atom, binary,
%% list and map above every number, so a limit that is no number never fails to
%% compare: `lte' or `lt' against one is true for every answer that holds the
%% member, and a condition built from it blocked every request. It is refused when
%% the core is built, as a condition that constrains nothing is.
-module(vpndetection_bounds_tests).

-include_lib("eunit/include/eunit.hrl").

-define(PUBLIC_IP, <<"45.83.91.1">>).

a_limit_that_is_no_number_is_refused_when_the_core_is_built_test_() ->
    Wrong = [<<"5">>, "5", five, null, undefined, true, infinity, [1, 2], #{}, #{gte => 5}, {5}],
    [{lists:flatten(io_lib:format("~s => ~0p", [Op, Limit])), fun() ->
        Condition = #{resproxy => #{hits => #{Op => Limit}}},
        ?assertMatch({error, {bad_option, block_condition, Condition, _}},
                     vpndetection_middleware:new(#{block_condition => Condition}))
     end} || Op <- [gte, gt, lte, lt], Limit <- Wrong].

one_wrong_limit_among_right_ones_is_refused_test_() ->
    [{"a range with a wrong upper end",
      ?_assertMatch({error, {bad_option, block_condition, _, _}},
                    vpndetection_middleware:new(#{block_condition => #{resproxy => #{hits => #{gte => 5, lt => <<"9">>}}}}))},
     {"a binary key",
      ?_assertMatch({error, {bad_option, block_condition, _, _}},
                    vpndetection_middleware:new(#{block_condition => #{<<"resproxy">> => #{<<"hits">> => #{<<"lte">> => <<"5">>}}}}))},
     {"the second condition of a list",
      ?_assertMatch({error, {bad_option, block_condition, _, _}},
                    vpndetection_middleware:new(#{block_condition => [#{is_tor => true},
                                                                       #{asn => #{asn => #{lte => <<"5">>}}}]}))},
     {"inside an any-of",
      ?_assertMatch({error, {bad_option, block_condition, _, _}},
                    vpndetection_middleware:new(#{block_condition => #{resproxy => #{hits => [3, #{lte => null}]}}}))},
     {"on a list member",
      ?_assertMatch({error, {bad_option, block_condition, _, _}},
                    vpndetection_middleware:new(#{block_condition => #{web => #{port => #{lt => <<"1024">>}}}}))}].

a_bound_of_numbers_still_builds_test_() ->
    Right = [#{resproxy => #{hits => #{gte => 5}}},
             #{resproxy => #{hits => #{gt => 0.5, lte => 100}}},
             #{<<"resproxy">> => #{<<"hits">> => #{<<"gte">> => 5, <<"lt">> => 9}}},
             #{resproxy => #{hits => [3, #{gte => 5}]}},
             [#{is_tor => true}, #{asn => #{asn => #{gte => 64512, lte => 65534}}}],
             #{web => #{port => #{lt => 1024}}},
             #{is_vpn => true, resproxy => #{hits => #{gte => 0}}}],
    [{lists:flatten(io_lib:format("~0p", [Condition])), fun() ->
        {ok, Core} = vpndetection_middleware:new(#{block_condition => Condition}),
        vpndetection_middleware:close(Core)
     end} || Condition <- Right].

%% What the refusal replaces: a core that built, and blocked an address whose
%% hits (7) are no lower than the limit a reader meant, because the limit was text.
the_refused_condition_is_the_one_that_blocked_every_request_test() ->
    Condition = #{resproxy => #{hits => #{lte => <<"5">>}}},
    Answer = #{ip => ?PUBLIC_IP, raw => #{<<"ip">> => ?PUBLIC_IP, <<"resproxy">> => #{<<"hits">> => 7}}},
    ?assertEqual(true, vpndetection_condition:matches(Condition, Answer)),
    ?assertMatch({error, {bad_option, block_condition, Condition, _}},
                 vpndetection_middleware:new(#{block_condition => Condition})).
