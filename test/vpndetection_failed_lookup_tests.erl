%% A lookup that fails lets the request through, so a middleware whose key was
%% refused runs with no check at all unless something says so, and one built with
%% no key may never match its condition.
-module(vpndetection_failed_lookup_tests).

-include_lib("eunit/include/eunit.hrl").

-define(IP, <<"45.83.91.1">>).

%%% ------------------------------------------------------------ a failed lookup

corpus_a_failed_lookup_is_told_once_a_minute_by_its_kind_test_() ->
    #{<<"cases">> := Cases, <<"condition">> := Condition, <<"expect">> := Expect} = corpus(<<"failedLookups">>),
    [{lists:flatten(io_lib:format("~s, ~s", [Name, Side])),
      fun() -> with_log(fun() -> assert_told(Case, Condition, Side, maps:get(Side, Expect)) end) end}
     || #{<<"name">> := Name} = Case <- Cases, Side <- [<<"failOpen">>, <<"failClosed">>]].

assert_told(#{<<"status">> := Status, <<"headers">> := Headers, <<"body">> := Body, <<"log">> := Log},
            Condition, Side, #{<<"passes">> := Passes}) ->
    Stub = vpndetection_stub:start(#{?IP => #{status => Status, headers => Headers, body => Body}}),
    {Warnings, Core} = core(Stub, #{block_condition => Condition, fail_closed => Side =:= <<"failClosed">>}),
    [begin
         Found = evaluate(Core),
         ?assertEqual(not Passes, maps:get(blocked, Found)),
         ?assertEqual(undefined, maps:get(result, Found))
     end || _ <- lists:seq(1, 25)],
    case Log of
        null ->
            ?assertEqual({[], []}, {logged(), seen(Warnings)});
        #{<<"level">> := Level, <<"names">> := Kind, <<"atMostPerSeconds">> := 60} ->
            {Clock, Line, Told} = case Level of
                <<"error">> ->
                    [{error, Error}] = logged(),
                    ?assertEqual([], seen(Warnings)),
                    {refused_logged, Error, fun() -> length(logged()) end};
                <<"warn">> ->
                    [Warning] = seen(Warnings),
                    ?assertEqual([], logged()),
                    %% The collector keeps every warning, the first included.
                    {failed_logged, Warning, fun() -> length(seen(Warnings)) - 1 end}
            end,
            Outcome = case Passes of true -> <<"let through">>; false -> <<"refused">> end,
            [?assertNotEqual({Want, nomatch}, {Want, binary:match(Line, Want)})
             || Want <- [Kind, Outcome, <<"at most once a minute">>]],
            %% No line holds a word the answer or the request wrote.
            [?assertEqual({Text, nomatch}, {Text, binary:match(Line, Text)})
             || Text <- [?IP | maps:values(Body)]],
            %% A minute on, the next one says so again, past any warn-once.
            ok = atomics:sub(maps:get(Clock, Core), 1, 61000),
            [evaluate(Core) || _ <- lists:seq(1, 25)],
            ?assertEqual(1, Told()),
            %% Each middleware has its own minute.
            {OtherWarnings, Other} = core(Stub, #{}),
            evaluate(Other),
            ?assertEqual(1, length(logged()) + length(seen(OtherWarnings)))
    end,
    vpndetection_stub:stop(Stub).

the_lines_are_worded_for_what_became_of_the_request_test() ->
    with_log(fun() ->
        Refused = vpndetection_stub:start(#{?IP => #{status => 401, body => #{<<"error">> => <<"no">>}}}),
        {_, Open} = core(Refused, #{}),
        evaluate(Open),
        ?assertEqual([{error, <<"vpndetection: unauthorized: the API refused this API key, so requests are "
                                "not being checked. This one was let through, with nothing attached. Set a "
                                "key that works (logged at most once a minute).">>}], logged()),
        Failing = vpndetection_stub:start(#{?IP => #{status => 500, body => #{}}}),
        {Warnings, Closed} = core(Failing, #{fail_closed => true}),
        evaluate(Closed),
        ?assertEqual([<<"vpndetection: server_error: a lookup failed, so this request was refused without "
                        "being checked (logged at most once a minute).">>], seen(Warnings)),
        vpndetection_stub:stop(Refused),
        vpndetection_stub:stop(Failing)
    end).

a_failure_to_connect_is_told_as_a_warning_test() ->
    with_log(fun() ->
        {Warnings, Core} = core_over(fun(_Request) -> {error, econnrefused} end, #{}),
        ?assertMatch(#{error := #{kind := network}}, evaluate(Core)),
        ?assertMatch([<<"vpndetection: network: ", _/binary>>], seen(Warnings)),
        ?assertEqual([], logged())
    end).

%% A refused key, a passing failure and a spent quota each keep a minute of their own.
each_kind_of_failure_has_a_minute_of_its_own_test() ->
    with_log(fun() ->
        Stub = vpndetection_stub:start(#{<<"45.83.91.1">> => #{status => 403, body => #{}},
                                         <<"45.83.91.2">> => #{status => 503, body => #{}},
                                         <<"45.83.91.3">> => #{status => 429,
                                                               body => #{<<"error">> => <<"quota_exceeded">>}}}),
        {Warnings, Core} = core(Stub, #{ip_selector => vpndetection_selectors:header(<<"x-ip">>)}),
        [vpndetection_middleware:evaluate(Core, view(#{<<"x-ip">> => <<"45.83.91.", N>>}))
         || N <- "123123"],
        ?assertMatch([{error, _}, {error, _}], logged()),
        ?assertMatch([_], seen(Warnings)),
        vpndetection_stub:stop(Stub)
    end).

with_no_on_warn_the_lines_go_to_the_logger_at_their_levels_test() ->
    with_log(fun() ->
        [begin
             Stub = vpndetection_stub:start(#{?IP => #{status => Status, body => #{}}}),
             {ok, Core} = vpndetection_middleware:new(#{client => client(vpndetection_stub:http(Stub)),
                                                        ip_selector => fun(_) -> ?IP end}),
             evaluate(Core),
             ?assertMatch([{Level, <<"vpndetection: ", _/binary>>}], logged()),
             vpndetection_stub:stop(Stub)
         end || {Status, Level} <- [{401, error}, {500, warning}]]
    end).

%%% ------------------------------------------------------------------- no key

corpus_a_middleware_built_with_no_key_warns_once_test_() ->
    #{<<"keys">> := Keys, <<"warnings">> := Want, <<"names">> := Names} = corpus(<<"noKey">>),
    Built = [#{}, #{api_key => undefined}, #{api_key => false}, #{api_key => nil}, #{client => undefined}
             | [#{api_key => Key} || Key <- Keys]],
    [{lists:flatten(io_lib:format("~0p", [Options])), fun() ->
        Warnings = collector(),
        {ok, Core} = vpndetection_middleware:new(Options#{on_warn => sink(Warnings),
                                                          block_condition => #{is_vpn => true}}),
        Lines = seen(Warnings),
        ?assertEqual(Want, length(Lines)),
        [?assertNotEqual({Said, nomatch}, {Said, binary:match(Line, Said)})
         || Line <- Lines,
            Said <- [Names, <<"api_key">>, <<"https://app.vpndetection.io">>, <<"block_condition">>,
                     <<"may never match">>]],
        [?assertEqual(nomatch, binary:match(Line, <<"quota">>)) || Line <- Lines],
        vpndetection_middleware:close(Core)
     end} || Options <- Built].

a_missing_key_is_told_how_to_be_set_test() ->
    Warnings = collector(),
    {ok, Core} = vpndetection_middleware:new(#{on_warn => sink(Warnings)}),
    ?assertEqual([<<"no API key is set, so a block_condition may never match: set api_key, or pass a client "
                    "of your own. Create a free key at https://app.vpndetection.io">>], seen(Warnings)),
    vpndetection_middleware:close(Core).

a_client_of_the_callers_is_warned_of_no_key_test() ->
    Warnings = collector(),
    {ok, _} = vpndetection_middleware:new(#{client => vpndetection:new(#{cache => false}),
                                            on_warn => sink(Warnings)}),
    ?assertEqual([], seen(Warnings)).

%%% ------------------------------------------------------------------- helpers

core(Stub, Options) ->
    core_over(vpndetection_stub:http(Stub), Options).

core_over(Http, Options) ->
    Warnings = collector(),
    Defaults = #{client => client(Http), ip_selector => fun(_) -> ?IP end, on_warn => sink(Warnings)},
    {ok, Core} = vpndetection_middleware:new(maps:merge(Defaults, Options)),
    {Warnings, Core}.

client(Http) ->
    vpndetection:new(#{http => Http, cache => false, retries => 0}).

evaluate(Core) ->
    {ok, Found} = vpndetection_middleware:evaluate(Core, view(#{})),
    Found.

view(Headers) ->
    #{header => fun(Name) -> maps:get(string:lowercase(Name), Headers, undefined) end,
      framework_ip => fun() -> ?IP end}.

%% What the library logs while `Test' runs, read with `logged/0'.
with_log(Test) ->
    Id = list_to_atom("vpndetection_failed_" ++ integer_to_list(erlang:unique_integer([positive]))),
    ok = logger:add_handler(Id, vpndetection_log_handler, #{level => all, config => #{pid => self()}}),
    %% A test before this one in the same process may have left lines behind.
    _ = logged(),
    try
        Test()
    after
        logger:remove_handler(Id)
    end.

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
        {line, Line} -> collect(Seen ++ [Line]);
        {seen, From} ->
            From ! {seen, Seen},
            collect(Seen)
    end.

sink(Pid) ->
    fun(Line) -> Pid ! {line, Line} end.

seen(Pid) ->
    Pid ! {seen, self()},
    receive
        {seen, Lines} -> Lines
    after 5000 -> erlang:error(timeout)
    end.

corpus(Section) ->
    {ok, Raw} = file:read_file("testdata/testdata.json"),
    maps:get(Section, maps:get(<<"middleware">>, json:decode(Raw))).

%% A zoned address is sent with its zone, free text a visitor may write, so its 404 says
%% nothing of the base URL and does not spend the minute of the line that does.
a_404_to_a_zoned_address_logs_nothing_test() ->
    with_log(fun() ->
        Http = fun(_Request) -> {ok, #{status => 404, headers => [], body => <<"{}">>}} end,
        {ok, Core} = vpndetection_middleware:new(#{client => client(Http),
                                                   ip_selector => vpndetection_selectors:header(<<"x-ip">>)}),
        Zoned = view(#{<<"x-ip">> => <<"2606:4700:4700::1111%x/y">>}),
        ?assertMatch({ok, #{blocked := false, error := #{status := 404}}},
                     vpndetection_middleware:evaluate(Core, Zoned)),
        ?assertEqual([], logged()),
        {ok, _} = vpndetection_middleware:evaluate(Core, view(#{<<"x-ip">> => <<"2606:4700:4700::1111">>})),
        ?assertMatch([{error, _}], logged())
    end).
