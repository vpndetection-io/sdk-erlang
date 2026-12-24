%% An option the middleware does not read used to build without a word and do
%% nothing: `block_conditon' left a VPN visitor with the page where
%% `block_condition' would have refused them, and `allow_bot' never sent the
%% agent, so a verified crawler was blocked. Building now warns once for each such
%% key, naming it and the nearest option, and still builds.
-module(vpndetection_unknown_options_tests).

-include_lib("eunit/include/eunit.hrl").

-define(PUBLIC_IP, <<"45.83.91.1">>).

%%% ----------------------------------------------------------- a stray key

%% Each misspelling of an option the core reads, with the option it names.
a_misspelled_option_warns_naming_both_keys_test_() ->
    [{atom_to_list(Typo),
      fun() ->
          {{ok, Core}, Logged} = build(#{Typo => value_of(Right)}),
          ?assertMatch([{warning, _}], Logged),
          [{warning, Line}] = Logged,
          ?assertNotEqual(nomatch, binary:match(Line, atom_to_binary(Typo))),
          ?assertNotEqual(nomatch, binary:match(Line, <<"Did you mean ", (atom_to_binary(Right))/binary, "?">>)),
          vpndetection_middleware:close(Core)
      end}
     || {Typo, Right} <- [{block_conditon, block_condition}, {allow_bot, allow_bots},
                          {failclosed, fail_closed}, {on_missing_feild, on_missing_field},
                          {ip_selctor, ip_selector}, {timeout_m, timeout_ms}, {retires, retries},
                          {apikey, api_key}, {baseurl, base_url}, {onwarn, on_warn}]].

%% The misspelling that matters most: the core builds and blocks nothing, which is
%% what the warning is for.
a_misspelled_block_condition_builds_and_blocks_nothing_test() ->
    {{ok, Core}, Logged} = build(#{block_conditon => #{is_vpn => true}}),
    ?assertEqual(false, vpndetection_middleware:blocking(Core)),
    ?assertMatch([{warning, _}], Logged),
    vpndetection_middleware:close(Core).

a_key_that_resembles_no_option_warns_without_a_suggestion_test() ->
    {{ok, Core}, [{warning, Line}]} = build(#{bogus => 1}),
    ?assertNotEqual(nomatch, binary:match(Line, <<"bogus">>)),
    ?assertEqual(nomatch, binary:match(Line, <<"Did you mean">>)),
    %% It lists what the core does read instead.
    ?assertNotEqual(nomatch, binary:match(Line, <<"block_condition">>)),
    vpndetection_middleware:close(Core).

%% Two names that share letters by chance are no suggestion: `fail_open' is the
%% opposite of `fail_closed', and `client_ip' is no `client'.
a_distant_key_is_never_named_as_the_nearest_test_() ->
    [{atom_to_list(Key),
      fun() ->
          {{ok, Core}, [{warning, Line}]} = build(#{Key => true}),
          ?assertEqual(nomatch, binary:match(Line, <<"Did you mean">>)),
          vpndetection_middleware:close(Core)
      end} || Key <- [fail_open, client_ip, block, condition]].

one_warning_per_key_in_key_order_test() ->
    {{ok, Core}, Logged} = build(#{block_conditon => #{is_vpn => true}, allow_bot => true, bogus => 1}),
    ?assertMatch([{warning, _}, {warning, _}, {warning, _}], Logged),
    [{_, First}, {_, Second}, {_, Third}] = Logged,
    ?assertNotEqual(nomatch, binary:match(First, <<"allow_bot,">>)),
    ?assertNotEqual(nomatch, binary:match(Second, <<"block_conditon">>)),
    ?assertNotEqual(nomatch, binary:match(Third, <<"bogus">>)),
    vpndetection_middleware:close(Core).

%% A key written as a binary or a string names an option nothing reads, however
%% right its spelling: the options are atoms.
a_binary_or_string_key_is_named_with_the_atom_to_write_test_() ->
    [{lists:flatten(io_lib:format("~p", [Key])),
      fun() ->
          {{ok, Core}, [{warning, Line}]} = build(#{Key => #{is_vpn => true}}),
          ?assertNotEqual(nomatch, binary:match(Line, <<"block_condition">>)),
          ?assertNotEqual(nomatch, binary:match(Line, <<"atom">>)),
          vpndetection_middleware:close(Core)
      end} || Key <- [<<"block_condition">>, "block_condition"]].

%% It is a warning, said once at build: a request says nothing more about it.
a_request_repeats_no_warning_test() ->
    Stub = vpndetection_stub:start(#{?PUBLIC_IP => #{status => 200,
                                                     body => #{<<"ip">> => ?PUBLIC_IP,
                                                               <<"is_vpn">> => true}}}),
    Handler = log_to_self(),
    {ok, Core} = vpndetection_middleware:new(#{
        client => vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false, retries => 0}),
        ip_selector => fun(_View) -> ?PUBLIC_IP end,
        block_conditon => #{is_vpn => true}
    }),
    ?assertMatch([{warning, _}], logged()),
    [?assertMatch({ok, #{blocked := false}},
                  vpndetection_middleware:evaluate(Core, #{header => fun(_) -> undefined end,
                                                          framework_ip => fun() -> ?PUBLIC_IP end}))
     || _ <- [1, 2, 3]],
    ?assertEqual([], logged()),
    ok = logger:remove_handler(Handler),
    vpndetection_stub:stop(Stub).

%%% ------------------------------------------------------- where it is said

%% `on_warn' is where every other warning of the core goes, so this one does too.
a_stray_key_goes_to_on_warn_when_one_is_given_test() ->
    Warnings = collector(),
    {{ok, Core}, Logged} = build(#{allow_bot => true, on_warn => sink(Warnings)}),
    ?assertEqual([], Logged),
    ?assertMatch([_], seen(Warnings)),
    [Line] = seen(Warnings),
    ?assertNotEqual(nomatch, binary:match(Line, <<"allow_bot,">>)),
    ?assertNotEqual(nomatch, binary:match(Line, <<"Did you mean allow_bots?">>)),
    vpndetection_middleware:close(Core).

%%% ----------------------------------------------------- a correct option set

%% Every option the core reads, spelled right: nothing is a stray.
a_full_correct_option_set_warns_nothing_test() ->
    Warnings = collector(),
    {{ok, Core}, Logged} = build(full_options(sink(Warnings))),
    ?assertEqual([], Logged),
    ?assertEqual([], seen(Warnings)),
    vpndetection_middleware:close(Core).

a_full_correct_option_set_warns_nothing_through_the_logger_test() ->
    {{ok, Core}, Logged} = build(maps:remove(on_warn, full_options(fun(_) -> ok end))),
    ?assertEqual([], Logged),
    vpndetection_middleware:close(Core).

a_key_alone_warns_nothing_test() ->
    {{ok, Core}, Logged} = build(#{}),
    ?assertEqual([], Logged),
    vpndetection_middleware:close(Core).

%%% ------------------------------------------------------ an adapter's keys

%% An adapter reads options of its own, and tells the core their names so they are
%% no strays here, while a misspelling of one is still caught and names it.
an_adapters_own_keys_are_no_strays_test() ->
    Handler = log_to_self(),
    {ok, Core} = vpndetection_middleware:new(
        #{api_key => <<"k">>, on_blocked => fun(_, _) -> ok end, skip => fun(_) -> false end},
        [on_blocked, skip]),
    ?assertEqual([], logged()),
    ok = logger:remove_handler(Handler),
    vpndetection_middleware:close(Core).

a_misspelling_of_an_adapters_key_names_it_test() ->
    Handler = log_to_self(),
    {ok, Core} = vpndetection_middleware:new(
        #{api_key => <<"k">>, on_blocekd => fun(_, _) -> ok end}, [on_blocked, skip]),
    [{warning, Line}] = logged(),
    ?assertNotEqual(nomatch, binary:match(Line, <<"on_blocekd">>)),
    ?assertNotEqual(nomatch, binary:match(Line, <<"Did you mean on_blocked?">>)),
    ok = logger:remove_handler(Handler),
    vpndetection_middleware:close(Core).

%% Without the adapter's names the same keys are strays, as new/1 has always read them.
an_adapters_keys_are_strays_to_new_1_test() ->
    {{ok, Core}, Logged} = build(#{on_blocked => fun(_, _) -> ok end}),
    ?assertMatch([{warning, _}], Logged),
    vpndetection_middleware:close(Core).

a_refused_option_still_refuses_test() ->
    ?assertMatch({error, {bad_option, fail_closed, <<"yes">>, _}},
                 vpndetection_middleware:new(#{fail_closed => <<"yes">>, block_conditon => #{is_vpn => true}})).

%%% ------------------------------------------------------------- helpers

%% What `new/1' answers and what it logged at the default `on_warn'. A key is set, so
%% that the warning of none is no part of what is read here.
build(Options) ->
    Handler = log_to_self(),
    Result = vpndetection_middleware:new(maps:merge(#{api_key => <<"k">>}, Options)),
    Logged = logged(),
    ok = logger:remove_handler(Handler),
    {Result, Logged}.

full_options(OnWarn) ->
    #{client => vpndetection:new(#{api_key => <<"k">>, cache => false}),
      api_key => <<"k">>,
      base_url => <<"https://api.example.test">>,
      timeout_ms => 1000,
      retries => 1,
      ip_selector => vpndetection_selectors:header(<<"x-real-ip">>),
      block_condition => #{is_vpn => true},
      fail_closed => false,
      allow_bots => false,
      on_missing_field => warn,
      on_warn => OnWarn}.

%% A value the named option accepts, so a test of the typo is never muddied by
%% the value being wrong.
value_of(block_condition) -> #{is_vpn => true};
value_of(Boolean) when Boolean =:= allow_bots; Boolean =:= fail_closed -> true;
value_of(on_missing_field) -> warn;
value_of(ip_selector) -> fun(_View) -> ?PUBLIC_IP end;
value_of(on_warn) -> fun(_Message) -> ok end;
value_of(timeout_ms) -> 1000;
value_of(retries) -> 1;
value_of(_Text) -> <<"value">>.

log_to_self() ->
    Id = list_to_atom("vpndetection_unknown_" ++ integer_to_list(erlang:unique_integer([positive]))),
    ok = logger:add_handler(Id, vpndetection_log_handler, #{level => all, config => #{pid => self()}}),
    Id.

%% What was logged since the last read, in order, as `{Level, Line}'.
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
