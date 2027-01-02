%% A key that is no key says so once when the core is built: `false', which is what
%% `os:getenv/1' answers for an unset variable, and `nil', Elixir's, warned and the
%% empty string did not, though it is the same unset variable read from a config file
%% or a shell's `${VAR}'. A key that is blank once trimmed is no key either, and the
%% client is what judges it, so the core warns exactly where the client sends none.
-module(vpndetection_blank_key_tests).

-include_lib("eunit/include/eunit.hrl").

%% Count both destinations. When the middleware builds a client it owns the warning,
%% and when it receives a client the constructor has already warned.
only_the_builder_warns_for_an_explicitly_blank_key_test() ->
    Handler = log_to_self(),
    try
        [begin
             Client = vpndetection:new(#{api_key => Key, cache => false}),
             [{warning, Line}] = logged(),
             ?assertNotEqual(nomatch, binary:match(Line, <<"api_key">>)),
             Warnings = collector(),
             Options = #{on_warn => sink(Warnings), api_key => Key},
             {ok, Borrowed} = vpndetection_middleware:new(Options#{client => Client}),
             ?assertEqual([], seen(Warnings)),
             vpndetection_middleware:close(Borrowed),
             {ok, Owned} = vpndetection_middleware:new(Options),
             ?assertMatch([_], seen(Warnings)),
             ?assertEqual([], logged()),
             vpndetection_middleware:close(Owned)
         end || Key <- [<<>>, "", " ", <<" \r\n\t\v\f">>]],
        [vpndetection:close(vpndetection:new(Options#{cache => false}))
         || Options <- [#{}, #{api_key => false}, #{api_key => nil}, #{api_key => <<" padded ">>}]],
        ?assertEqual([], logged())
    after
        ok = logger:remove_handler(Handler)
    end.

%% The transport accepts these bytes, so it still sends them. The diagnostic
%% must cover both the byte lists Erlang strings use and UTF-8 binaries.
non_ascii_spaces_warn_without_changing_the_key_test_() ->
    [?_test(begin
        Handler = log_to_self(),
        try
            Client = vpndetection:new(#{api_key => Key, cache => false}),
            ?assertEqual(iolist_to_binary(Key), (maps:get(api_key, Client))()),
            ?assertMatch([{warning, _}], logged()),
            vpndetection:close(Client),
            Warnings = collector(),
            {ok, Core} = vpndetection_middleware:new(#{api_key => Key, on_warn => sink(Warnings)}),
            ?assertEqual([], logged()),
            ?assertMatch([_], seen(Warnings)),
            vpndetection_middleware:close(Core)
        after
            ok = logger:remove_handler(Handler)
        end
    end) || Key <- [[16#85], [16#A0], <<16#85/utf8>>, <<16#A0/utf8>>]].

an_empty_or_blank_key_builds_a_keyless_client_and_warns_once_test_() ->
    Blank = ["", <<>>, " ", <<"   ">>, "\t", <<"\n">>, "\r\n", <<" \t\r\n\v\f ">>, [32, 32]],
    [{lists:flatten(io_lib:format("api_key => ~0p", [Key])), fun() ->
        Warnings = collector(),
        {ok, Core} = vpndetection_middleware:new(#{api_key => Key, on_warn => sink(Warnings)}),
        ?assertEqual(undefined, maps:get(api_key, maps:get(client, Core))),
        ?assertMatch([_], seen(Warnings)),
        [Line] = seen(Warnings),
        ?assertNotEqual(nomatch, binary:match(Line, <<"api_key">>)),
        ?assertNotEqual(nomatch, binary:match(Line, <<"https://app.vpndetection.io">>)),
        vpndetection_middleware:close(Core)
     end} || Key <- Blank].

the_warning_goes_to_the_logger_when_no_on_warn_is_given_test() ->
    Handler = log_to_self(),
    {ok, Core} = vpndetection_middleware:new(#{api_key => ""}),
    Logged = logged(),
    ok = logger:remove_handler(Handler),
    ?assertMatch([{warning, _}], Logged),
    vpndetection_middleware:close(Core).

a_request_repeats_no_warning_test() ->
    Warnings = collector(),
    {ok, Core} = vpndetection_middleware:new(#{api_key => "", on_warn => sink(Warnings),
                                               ip_selector => fun(_View) -> <<"192.0.2.1">> end}),
    View = #{header => fun(_) -> undefined end, framework_ip => fun() -> <<"192.0.2.1">> end},
    [vpndetection_middleware:evaluate(Core, View) || _ <- [1, 2, 3]],
    %% The one warning of the build, and the bogon peer's one that no key explains.
    ?assertEqual(1, length([L || L <- seen(Warnings), binary:match(L, <<"api_key">>) =/= nomatch])),
    vpndetection_middleware:close(Core).

%% What is a key stays quiet, padded or not.
a_key_stays_quiet_test_() ->
    [{lists:flatten(io_lib:format("~0p", [Options])), fun() ->
        Warnings = collector(),
        {ok, Core} = vpndetection_middleware:new(Options#{on_warn => sink(Warnings)}),
        ?assertEqual([], seen(Warnings)),
        vpndetection_middleware:close(Core)
     end} || Options <- [#{api_key => <<"k">>}, #{api_key => "k"}, #{api_key => <<" k\n">>},
                         #{api_key => " k "}]].

a_padded_key_is_trimmed_and_still_sent_test() ->
    {ok, Core} = vpndetection_middleware:new(#{api_key => <<"  k\n">>, on_warn => fun(_) -> ok end}),
    ?assertEqual(<<"k">>, (maps:get(api_key, maps:get(client, Core)))()),
    vpndetection_middleware:close(Core).

%% The core reads no key when a client is passed in, so there is none to be blank.
a_client_passed_in_warns_of_no_key_test() ->
    Warnings = collector(),
    Client = vpndetection:new(#{api_key => <<"k">>, cache => false}),
    {ok, Core} = vpndetection_middleware:new(#{client => Client, api_key => "", on_warn => sink(Warnings)}),
    ?assertEqual([], seen(Warnings)),
    vpndetection_middleware:close(Core).

%% A client that was looked up and not found: the core builds a keyless one of its own,
%% which refuses nobody once its lookups are refused, so it says so once.
an_unset_client_with_no_key_beside_it_warns_test_() ->
    [{lists:flatten(io_lib:format("~0p", [Options])), fun() ->
        Warnings = collector(),
        {ok, Core} = vpndetection_middleware:new(Options#{on_warn => sink(Warnings)}),
        ?assertEqual({Options, Want}, {Options, length(seen(Warnings))}),
        [?assertMatch({0, _}, binary:match(Line, <<"client is ">>)) || Line <- seen(Warnings)],
        vpndetection_middleware:close(Core)
     end} || {Options, Want} <- [{#{client => undefined}, 1}, {#{client => null}, 1}, {#{client => nil}, 1},
                                 {#{client => undefined, api_key => undefined}, 1},
                                 {#{client => undefined, api_key => <<"k">>}, 0}]].

%% `false' and `nil' keep their own words.
the_false_and_nil_keys_still_name_their_variable_test_() ->
    [{atom_to_list(Key), fun() ->
        Warnings = collector(),
        {ok, Core} = vpndetection_middleware:new(#{api_key => Key, on_warn => sink(Warnings)}),
        [Line] = seen(Warnings),
        ?assertNotEqual(nomatch, binary:match(Line, Mentions)),
        vpndetection_middleware:close(Core)
     end} || {Key, Mentions} <- [{false, <<"os:getenv/1">>}, {nil, <<"System.get_env/1">>},
                                {null, <<"JSON config">>}]].

%%% ------------------------------------------------------------------- helpers

log_to_self() ->
    Id = list_to_atom("vpndetection_blank_" ++ integer_to_list(erlang:unique_integer([positive]))),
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
