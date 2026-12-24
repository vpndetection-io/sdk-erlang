%% A bound is an object whose keys are all `gte', `gt', `lte' or `lt'. One spelled
%% another way, `#{gtee => 5}' or `<<"GTE">>', or one with a key that is none of them
%% beside an operator, `#{gte => 5, eq => 7}', is read as a nested condition on a
%% number's members: it built, never blocked and said nothing. Building now warns of
%% each such key through `on_warn', as it does of an option nothing reads, naming the
%% nearest operator, and still builds.
-module(vpndetection_bound_operators_tests).

-include_lib("eunit/include/eunit.hrl").

%%% ------------------------------------------------------ a misspelled operator

%% Each spelling, with the operator it names.
a_misspelled_operator_warns_naming_the_nearest_test_() ->
    [{lists:flatten(io_lib:format("~0p", [Key])), fun() ->
        {{ok, Core}, Warnings} = build(#{resproxy => #{hits => #{Key => 5}}}),
        ?assertMatch([_], Warnings),
        [Line] = Warnings,
        ?assertNotEqual(nomatch, binary:match(Line, <<"resproxy.hits.", (text(Key))/binary>>)),
        ?assertNotEqual(nomatch, binary:match(Line, <<"Did you mean ", (atom_to_binary(Operator))/binary, "?">>)),
        vpndetection_middleware:close(Core)
     end} || {Key, Operator} <- [{gtee, gte}, {<<"gtee">>, gte}, {"gtee", gte}, {<<"GTE">>, gte},
                                 {'Gte', gte}, {<<"GT">>, gt}, {'LT', lt}, {ltee, lte},
                                 {<<"LTE">>, lte}, {<<"Lte">>, lte}]].

a_misspelled_operator_builds_and_blocks_nothing_test() ->
    {{ok, Core}, [_]} = build(#{resproxy => #{hits => #{gtee => 5}}}),
    ?assertEqual(true, vpndetection_middleware:blocking(Core)),
    Answer = #{ip => <<"45.83.91.1">>, raw => #{<<"ip">> => <<"45.83.91.1">>,
                                                 <<"resproxy">> => #{<<"hits">> => 7}}},
    ?assertEqual(false, vpndetection_condition:matches(#{resproxy => #{hits => #{gtee => 5}}}, Answer)),
    vpndetection_middleware:close(Core).

%% The request-time line must not send the reader to a plan: the answer serves `hits'.
a_misspelled_operator_is_reported_as_a_spelling_and_not_a_plan_gap_test() ->
    Condition = #{resproxy => #{hits => #{gtee => 5}}, is_tor => true},
    Answer = #{ip => <<"45.83.91.1">>, is_vpn => true, resproxy => #{hits => 7}},
    Body = iolist_to_binary(json:encode(Answer)),
    Http = fun(_Request) -> {ok, #{status => 200, headers => [], body => Body}} end,
    {ok, Core} = vpndetection_middleware:new(#{
        client => vpndetection:new(#{http => Http, cache => false, retries => 0}),
        block_condition => Condition, on_missing_field => error, on_warn => fun(_) -> ok end,
        ip_selector => fun(_View) -> <<"45.83.91.1">> end}),
    View = #{header => fun(_) -> undefined end, framework_ip => fun() -> <<"45.83.91.1">> end},
    {error, {missing_members, Missing, Message}} = vpndetection_middleware:evaluate(Core, View),
    ?assertEqual([<<"is_tor">>, <<"resproxy.hits.gtee">>], lists:sort(Missing)),
    [Plan, Spelling] = binary:split(Message, <<"\". block_condition names ">>),
    ?assertNotEqual(nomatch, binary:match(Plan, <<"is_tor, which your plan does not include">>)),
    ?assertEqual(nomatch, binary:match(Plan, <<"gtee">>)),
    ?assertNotEqual(nomatch, binary:match(Spelling, <<"resproxy.hits.gtee, under a number">>)),
    ?assertEqual(nomatch, binary:match(Spelling, <<"plan">>)),
    vpndetection_middleware:close(Core).

%% An object that is part operator, part not, reads as a nested condition as a whole.
a_key_beside_an_operator_that_is_none_warns_listing_the_operators_test_() ->
    [{lists:flatten(io_lib:format("~0p", [Bound])), fun() ->
        {{ok, Core}, Warnings} = build(#{resproxy => #{hits => Bound}}),
        ?assertMatch([_], Warnings),
        [Line] = Warnings,
        ?assertNotEqual(nomatch, binary:match(Line, <<"resproxy.hits.eq">>)),
        ?assertEqual(nomatch, binary:match(Line, <<"Did you mean">>)),
        ?assertNotEqual(nomatch, binary:match(Line, <<"gte, gt, lte, lt">>)),
        vpndetection_middleware:close(Core)
     end} || Bound <- [#{gte => 5, eq => 7}, #{<<"lt">> => 9, <<"eq">> => 7}, #{gt => 1, lt => 9, eq => 5}]].

a_misspelling_beside_an_operator_is_named_and_so_is_a_stray_one_test() ->
    {{ok, Core}, Warnings} = build(#{resproxy => #{hits => #{gte => 5, ltee => 9, eq => 7}}}),
    ?assertMatch([_, _], Warnings),
    [First, Second] = Warnings,
    ?assertNotEqual(nomatch, binary:match(First, <<"resproxy.hits.eq">>)),
    ?assertNotEqual(nomatch, binary:match(Second, <<"resproxy.hits.ltee">>)),
    ?assertNotEqual(nomatch, binary:match(Second, <<"Did you mean lte?">>)),
    vpndetection_middleware:close(Core).

%% Where it sits in a condition does not matter.
a_misspelled_operator_is_found_wherever_it_sits_test_() ->
    Bound = #{gtee => 5},
    Where = [{"a list of conditions", [#{is_tor => true}, #{resproxy => #{hits => Bound}}], <<"resproxy.hits.gtee">>},
             {"an any-of", #{resproxy => #{hits => [3, Bound]}}, <<"resproxy.hits.gtee">>},
             {"a binary-keyed condition", #{<<"resproxy">> => #{<<"hits">> => #{<<"gtee">> => 5}}},
              <<"resproxy.hits.gtee">>},
             {"a nested object", #{web => #{status_code => Bound}}, <<"web.status_code.gtee">>},
             {"the first of two ranges", #{asn => #{asn => #{gtee => 64512, lte => 65534}}}, <<"asn.asn.gtee">>}],
    [{Name, fun() ->
        {{ok, Core}, Warnings} = build(Condition),
        ?assertMatch([_], Warnings),
        ?assertNotEqual(nomatch, binary:match(hd(Warnings), Path)),
        vpndetection_middleware:close(Core)
     end} || {Name, Condition, Path} <- Where].

%%% ----------------------------------------------------------- where it is said

a_warning_goes_to_the_logger_when_no_on_warn_is_given_test() ->
    Handler = log_to_self(),
    {ok, Core} = vpndetection_middleware:new(#{api_key => <<"k">>,
                                               block_condition => #{resproxy => #{hits => #{gtee => 5}}}}),
    Logged = logged(),
    ok = logger:remove_handler(Handler),
    ?assertMatch([{warning, _}], Logged),
    vpndetection_middleware:close(Core).

a_request_says_nothing_more_of_it_test() ->
    Warnings = collector(),
    {ok, Core} = vpndetection_middleware:new(
        #{api_key => <<"k">>, block_condition => #{resproxy => #{hits => #{gtee => 5}}},
          on_warn => sink(Warnings), ip_selector => fun(_View) -> <<"192.0.2.1">> end}),
    View = #{header => fun(_) -> undefined end, framework_ip => fun() -> <<"192.0.2.1">> end},
    [vpndetection_middleware:evaluate(Core, View) || _ <- [1, 2, 3]],
    ?assertEqual(1, length([L || L <- seen(Warnings), binary:match(L, <<"gtee">>) =/= nomatch])),
    vpndetection_middleware:close(Core).

%%% -------------------------------------------------------------- what stays quiet

a_bound_spelled_right_warns_nothing_test_() ->
    Right = [#{resproxy => #{hits => #{gte => 5}}},
             #{resproxy => #{hits => #{gte => 5, lt => 100}}},
             #{resproxy => #{hits => #{gt => 0.5, lte => 100}}},
             #{<<"resproxy">> => #{<<"hits">> => #{<<"gte">> => 5, <<"lt">> => 9}}},
             #{resproxy => #{hits => #{"gte" => 5}}},
             #{resproxy => #{hits => [3, #{gte => 5}]}},
             [#{is_tor => true}, #{asn => #{asn => #{gte => 64512, lte => 65534}}}],
             #{web => #{port => #{lt => 1024}}}],
    [{lists:flatten(io_lib:format("~0p", [Condition])), fun() ->
        {{ok, Core}, Warnings} = build(Condition),
        ?assertEqual([], Warnings),
        vpndetection_middleware:close(Core)
     end} || Condition <- Right].

a_nested_condition_on_members_warns_nothing_test_() ->
    Right = [#{is_vpn => true},
             #{vpn => #{provider => <<"nordvpn">>, confidence => [<<"high">>, <<"medium">>]}},
             #{asn => #{type => <<"hosting">>}},
             #{resproxy => #{hits => 5}},
             #{web => #{port => 443, status_code => #{gte => 300}}},
             #{location => #{country => <<"US">>}, is_tor => true}],
    [{lists:flatten(io_lib:format("~0p", [Condition])), fun() ->
        {{ok, Core}, Warnings} = build(Condition),
        ?assertEqual([], Warnings),
        vpndetection_middleware:close(Core)
     end} || Condition <- Right].

%% Every condition the shared corpus holds is a right one, but the one it writes to be wrong.
every_corpus_condition_warns_nothing_of_a_bound_test_() ->
    Cases = [{binary_to_list(Name), Condition}
             || #{<<"name">> := Name, <<"condition">> := Condition} <- corpus(<<"conditions">>),
                Name =/= <<"misspelled-bound-operator">>]
        ++ [{binary_to_list(Section), maps:get(<<"condition">>, corpus(Section))}
            || Section <- [<<"capped">>, <<"quotaSpent">>]],
    ?assert(length(Cases) > 40),
    [{Name, fun() ->
        {{ok, Core}, Warnings} = build(Condition),
        ?assertEqual([], Warnings),
        vpndetection_middleware:close(Core)
     end} || {Name, Condition} <- Cases].

%% A member the API serves is never taken for a misspelled operator, whatever it is
%% named: every key of every body in the corpus, under an object of its own.
no_member_the_api_serves_is_taken_for_an_operator_test() ->
    {ok, Raw} = file:read_file(testdata_path()),
    Corpus = json:decode(Raw),
    Keys = lists:usort(lists:append([keys(Body) || Body <- bodies(Corpus)])),
    ?assert(length(Keys) > 50),
    [begin
         {{ok, Core}, Warnings} = build(#{member => #{Key => true}}),
         ?assertEqual({Key, []}, {Key, Warnings}),
         vpndetection_middleware:close(Core)
     end || Key <- Keys, not lists:member(Key, [<<"gte">>, <<"gt">>, <<"lte">>, <<"lt">>])].

%%% ------------------------------------------------------------------- helpers

%% What `new/1' answers for a core with this block condition, and what it warned.
build(Condition) ->
    Warnings = collector(),
    Result = vpndetection_middleware:new(#{api_key => <<"k">>, block_condition => Condition,
                                           on_warn => sink(Warnings)}),
    {Result, seen(Warnings)}.

text(Key) when is_atom(Key) -> atom_to_binary(Key);
text(Key) when is_binary(Key) -> Key;
text(Key) when is_list(Key) -> list_to_binary(Key).

%% Every answer the corpus serves.
bodies(#{<<"body">> := Body} = Map) ->
    [Body | lists:append([bodies(Value) || Value <- maps:values(maps:remove(<<"body">>, Map))])];
bodies(Map) when is_map(Map) ->
    lists:append([bodies(Value) || Value <- maps:values(Map)]);
bodies(List) when is_list(List) ->
    lists:append([bodies(Value) || Value <- List]);
bodies(_) ->
    [].

%% Every object key in a decoded body, at every depth.
keys(Map) when is_map(Map) ->
    lists:append([[Key | keys(Value)] || {Key, Value} <- maps:to_list(Map)]);
keys(List) when is_list(List) ->
    lists:append([keys(Entry) || Entry <- List]);
keys(_Other) ->
    [].

corpus(Section) ->
    {ok, Raw} = file:read_file(testdata_path()),
    maps:get(Section, maps:get(<<"middleware">>, json:decode(Raw))).

%% rebar3 runs from the project root, but a bare eunit run from anywhere else
%% would not, so fall back to walking up from the built application.
testdata_path() ->
    case filelib:is_regular("testdata/testdata.json") of
        true ->
            "testdata/testdata.json";
        false ->
            filename:join([code:lib_dir(vpndetection), "..", "..", "..", "..",
                           "testdata", "testdata.json"])
    end.

log_to_self() ->
    Id = list_to_atom("vpndetection_bound_" ++ integer_to_list(erlang:unique_integer([positive]))),
    ok = logger:add_handler(Id, vpndetection_log_handler, #{level => all, config => #{pid => self()}}),
    Id.

logged() ->
    receive
        {logged, Level, Line} -> [{Level, Line} | logged()]
    after 0 ->
        []
    end.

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
