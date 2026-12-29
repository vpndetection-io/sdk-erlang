%% The middleware half of the shared conformance corpus, which every framework
%% middleware in every language asserts, plus the Erlang-specific parts of it.
%%
%% The framework-shaped half - a Cowboy middleware, the request view it builds -
%% is asserted in the adapter against a real server. What is here is everything
%% a framework cannot change.
-module(vpndetection_middleware_tests).

-include_lib("eunit/include/eunit.hrl").

-define(PUBLIC_IP, <<"45.83.91.1">>).

%%% ---------------------------------------------------------------- the corpus

corpus_conditions_test_() ->
    [{binary_to_list(Name), fun() -> assert_condition(Case) end}
     || #{<<"name">> := Name} = Case <- corpus(<<"conditions">>)].

assert_condition(#{<<"condition">> := Condition, <<"expect">> := Expect, <<"why">> := Why} = Case) ->
    {Ip, Routes} = fixture(Case),
    Stub = vpndetection_stub:start(Routes),
    Warnings = collector(),
    {ok, Core} = vpndetection_middleware:new(#{
        client => vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false,
                                     retries => 0}),
        ip_selector => fun(_View) -> Ip end,
        block_condition => Condition,
        on_warn => sink(Warnings)
    }),

    {ok, Found} = vpndetection_middleware:evaluate(Core, view(undefined, #{})),

    ?assertEqual({maps:get(<<"blocked">>, Expect), Why}, {maps:get(blocked, Found), Why}),
    Missing = maps:get(<<"missing">>, Expect, []),
    Reported = [W || W <- seen(Warnings), binary:match(W, <<"can never match">>) =/= nomatch],
    ?assertEqual({min(length(Missing), 1), Why}, {length(Reported), Why}),
    [?assertNotEqual({M, nomatch}, {M, binary:match(hd(Reported), M)}) || M <- Missing],
    vpndetection_stub:stop(Stub).

corpus_refuses_a_condition_that_constrains_nothing_test_() ->
    [{binary_to_list(Name),
      ?_assertMatch(
          {error, {constrains_nothing, _, _}},
          vpndetection_middleware:new(#{block_condition => Condition}))}
     || #{<<"name">> := Name, <<"condition">> := Condition} <- corpus(<<"invalidConditions">>)].

%% A proxy may write a visitor's address with its port: the core reads it without, whatever
%% selector answered it.
corpus_an_address_a_proxy_wrote_with_its_port_is_read_without_it_test_() ->
    #{<<"cases">> := Cases, <<"condition">> := Condition, <<"expect">> := Expect} = corpus(<<"forwardedPort">>),
    [{binary_to_list(Name), fun() ->
        Stub = vpndetection_stub:start(
            #{Asked => #{status => 200, body => (vpndetection_stub:answer(Asked))#{<<"is_vpn">> => true}}}),
        Selectors = [{vpndetection_selectors:header(<<"x-real-ip">>), view(undefined, #{<<"x-real-ip">> => Sent})},
                     {vpndetection_selectors:framework_ip(), view(Sent, #{})},
                     {fun(_) -> Sent end, view(undefined, #{})}],
        [begin
             {ok, Core} = core(Stub, #{ip_selector => Selector, block_condition => Condition}),
             {ok, Found} = vpndetection_middleware:evaluate(Core, View),
             ?assertEqual({maps:get(<<"blocked">>, Expect), Asked},
                          {maps:get(blocked, Found), maps:get(ip, Found)}),
             vpndetection_middleware:close(Core)
         end || {Selector, View} <- Selectors],
        ?assertEqual(length(Selectors) * maps:get(<<"requests">>, Expect), vpndetection_stub:calls(Stub)),
        vpndetection_stub:stop(Stub)
     end} || #{<<"name">> := Name, <<"address">> := Sent, <<"asked">> := Asked} <- Cases].

corpus_a_private_address_with_its_port_is_answered_here_test() ->
    #{<<"private">> := #{<<"address">> := Sent, <<"names">> := Named, <<"requests">> := Requests,
                         <<"warnings">> := Want}} = corpus(<<"forwardedPort">>),
    Warnings = collector(),
    {Stub, Core} = serving(#{}, #{ip_selector => vpndetection_selectors:header(<<"x-real-ip">>),
                                  on_warn => sink(Warnings)}),
    ?assertMatch(#{ip := Named, result := #{is_bogon := true}}, from_header(Core, Sent)),
    ?assertEqual(Requests, vpndetection_stub:calls(Stub)),
    ?assertEqual(Want, length(seen(Warnings))),
    ?assertNotEqual(nomatch, binary:match(hd(seen(Warnings)), <<"as ", Named/binary, ", which">>)),
    %% Only a proxy writes a port: the client's own lookup still refuses one.
    ?assertMatch({error, #{kind := bad_request}},
                 vpndetection:lookup(maps:get(client, Core), <<"45.83.91.1:51234">>)),
    vpndetection_stub:stop(Stub).

%% The PROXY header is trusted by the peer's address, a port on it or not.
a_balancer_s_address_with_its_port_is_still_trusted_test() ->
    {Stub, Core} = serving(#{<<"is_vpn">> => true},
                           #{ip_selector => vpndetection_selectors:proxy_protocol([<<"10.0.0.0/8">>]),
                             block_condition => #{is_vpn => true}}),
    View = (view(<<"10.0.0.2:51234">>, #{}))#{proxy_address => fun() -> ?PUBLIC_IP end},
    ?assertMatch({ok, #{blocked := true, ip := ?PUBLIC_IP}}, vpndetection_middleware:evaluate(Core, View)),
    vpndetection_stub:stop(Stub).

only_the_forms_a_proxy_writes_are_cut_test() ->
    Long = <<"45.83.91.1:", (binary:copy(<<"1">>, 1000000))/binary>>,
    Kept = [<<"45.83.91.1:123456">>, <<"45.83.91.1:">>, <<"45.83.91.1:80:80">>, <<"45.83.91.1:8a">>,
            <<"[45.83.91.1]:80">>, <<"[2001:4860:4860::8888]443">>, <<"[2001:4860:4860::8888]:">>,
            <<"[2001:4860:4860::8888]:123456">>, <<"[2001:4860:4860::8888">>, <<"[]:80">>, <<"example.com:80">>,
            <<"2001:4860:4860::8888">>, <<"::1">>, <<"::ffff:45.83.91.1">>, Long],
    Cut = [{<<" 45.83.91.1:1 ">>, <<"45.83.91.1">>}, {<<"45.83.91.1:99999">>, <<"45.83.91.1">>},
           {<<"[::1]">>, <<"::1">>}, {<<"[fe80::1%eth0]:443">>, <<"fe80::1%eth0">>}],
    {Stub, Core} = serving(#{}, #{ip_selector => vpndetection_selectors:header(<<"x-real-ip">>),
                                  on_warn => fun(_) -> ok end}),
    [?assertMatch(#{ip := Sent}, from_header(Core, Sent)) || Sent <- Kept],
    [?assertMatch({Sent, #{ip := Read}}, {Sent, from_header(Core, Sent)}) || {Sent, Read} <- Cut],
    vpndetection_stub:stop(Stub).

%%% --------------------------------------------------- what a framework cannot

enriches_without_blocking_when_no_condition_is_configured_test() ->
    {Stub, Core} = serving(#{<<"is_vpn">> => true}, #{ip_selector => fixed(?PUBLIC_IP)}),

    {ok, Found} = vpndetection_middleware:evaluate(Core, view(undefined, #{})),

    ?assertEqual(false, maps:get(blocked, Found)),
    ?assertEqual(?PUBLIC_IP, maps:get(ip, Found)),
    ?assertEqual(true, maps:get(is_vpn, maps:get(result, Found))),
    vpndetection_stub:stop(Stub).

a_condition_reaches_the_evidence_fields_test() ->
    {Stub, Other} = serving(
        #{<<"is_vpn">> => true, <<"vpn">> => #{<<"provider">> => <<"MULLVAD">>}},
        #{ip_selector => fixed(?PUBLIC_IP),
          block_condition => #{vpn => #{provider => <<"nordvpn">>}}}
    ),
    {ok, Missed} = vpndetection_middleware:evaluate(Other, view(undefined, #{})),
    ?assertEqual(false, maps:get(blocked, Missed)),
    vpndetection_stub:stop(Stub),

    {Stub2, Cased} = serving(
        #{<<"is_vpn">> => true, <<"vpn">> => #{<<"provider">> => <<"MULLVAD">>}},
        #{ip_selector => fixed(?PUBLIC_IP),
          block_condition => #{vpn => #{provider => <<"mullvad">>}}}
    ),
    {ok, Hit} = vpndetection_middleware:evaluate(Cased, view(undefined, #{})),
    ?assertEqual(true, maps:get(blocked, Hit)),
    vpndetection_stub:stop(Stub2).

%% A served bot from a public address is blocked on `is_bot', and on its
%% verified detail; a served non-bot from the same address passes.
a_condition_on_is_bot_blocks_a_served_bot_and_passes_anyone_else_test() ->
    Bot = #{<<"is_vpn">> => false, <<"is_bot">> => true,
            <<"bot">> => #{<<"provider">> => <<"google">>, <<"agents">> => [<<"Googlebot">>],
                           <<"verified">> => true}},
    Human = #{<<"is_vpn">> => false, <<"is_bot">> => false, <<"bot">> => #{}},
    Decide = fun(Body, Condition) ->
        {Stub, Core} = serving(Body, #{ip_selector => fixed(?PUBLIC_IP), block_condition => Condition}),
        {ok, Found} = vpndetection_middleware:evaluate(Core, view(undefined, #{})),
        Sent = vpndetection_stub:calls(Stub),
        vpndetection_stub:stop(Stub),
        {maps:get(blocked, Found), Sent}
    end,
    ?assertEqual({true, 1}, Decide(Bot, #{is_bot => true})),
    ?assertEqual({false, 1}, Decide(Human, #{is_bot => true})),
    ?assertEqual({true, 1}, Decide(Bot, #{bot => #{verified => true}})),
    ?assertEqual({false, 1}, Decide(Human, #{bot => #{verified => true}})).

fails_open_on_a_lookup_error_and_closed_only_when_asked_test() ->
    Routes = #{?PUBLIC_IP => #{status => 500, body => #{<<"error">> => <<"boom">>}}},

    Stub = vpndetection_stub:start(Routes),
    {ok, Opened} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP),
                                block_condition => #{is_vpn => true}}),
    {ok, Found} = vpndetection_middleware:evaluate(Opened, view(undefined, #{})),
    ?assertEqual(false, maps:get(blocked, Found)),
    ?assertMatch(#{kind := server_error}, maps:get(error, Found)),
    ?assertEqual(undefined, maps:get(result, Found)),

    {ok, Closed} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP),
                                block_condition => #{is_vpn => true},
                                fail_closed => true}),
    {ok, Blocked} = vpndetection_middleware:evaluate(Closed, view(undefined, #{})),
    ?assertEqual(true, maps:get(blocked, Blocked)),
    vpndetection_stub:stop(Stub).

a_private_client_address_warns_once_and_never_reaches_the_network_test() ->
    Stub = vpndetection_stub:start(#{}),
    Warnings = collector(),
    {ok, Core} = core(Stub, #{ip_selector => fixed(<<"10.0.0.7">>),
                              block_condition => #{is_vpn => true},
                              on_warn => sink(Warnings)}),

    [begin
         {ok, Found} = vpndetection_middleware:evaluate(Core, view(undefined, #{})),
         ?assertEqual(false, maps:get(blocked, Found)),
         ?assertEqual(true, maps:get(is_bogon, maps:get(result, Found)))
     end || _ <- [1, 2]],

    ?assertEqual(0, vpndetection_stub:calls(Stub)),
    ?assertMatch([_], seen(Warnings)),
    ?assertNotEqual(nomatch, binary:match(hd(seen(Warnings)), <<"not a public address">>)),
    vpndetection_stub:stop(Stub).

%% A header the visitor writes can name a new private address on every request, so
%% that warning is once per core, whatever the address. A warning of another kind
%% still comes out after it.
corpus_private_client_addresses_warn_once_however_many_there_are_test() ->
    #{<<"ips">> := Ips, <<"warnings">> := Want} = corpus(<<"bogonWarning">>),
    Warnings = collector(),
    {Stub, Core} = serving(#{<<"is_vpn">> => true},
                           #{ip_selector => vpndetection_selectors:header(<<"x-real-ip">>),
                             block_condition => #{is_hosting => true},
                             on_warn => sink(Warnings)}),
    Evaluate = fun(Ip) ->
        {ok, Found} = vpndetection_middleware:evaluate(Core, view(undefined, #{<<"x-real-ip">> => Ip})),
        Found
    end,

    [?assertMatch(#{ip := Ip, result := #{is_bogon := true}}, Evaluate(Ip)) || Ip <- Ips],
    ?assertEqual(Want, length(seen(Warnings))),
    ?assertNotEqual(nomatch, binary:match(hd(seen(Warnings)), hd(Ips))),
    ?assertEqual(0, vpndetection_stub:calls(Stub)),

    Evaluate(?PUBLIC_IP),
    ?assertEqual(Want + 1, length(seen(Warnings))),
    ?assertNotEqual(nomatch, binary:match(lists:last(seen(Warnings)), <<"is_hosting">>)),
    vpndetection_stub:stop(Stub).

%% A zone is any text at all, so a header a visitor writes could otherwise put its
%% own words in the log. The answer keeps the address as it was selected.
the_private_address_warning_leaves_out_a_zone_test() ->
    Zoned = <<"fe80::1%", 27, "[2J forged log text">>,
    Warnings = collector(),
    {Stub, Core} = serving(#{}, #{ip_selector => vpndetection_selectors:header(<<"x-real-ip">>),
                                  on_warn => sink(Warnings)}),
    {ok, Found} = vpndetection_middleware:evaluate(Core, view(undefined, #{<<"x-real-ip">> => Zoned})),
    ?assertMatch(#{ip := Zoned, result := #{is_bogon := true}}, Found),
    [Warning] = seen(Warnings),
    ?assertNotEqual(nomatch, binary:match(Warning, <<"as fe80::1, which is not a public address">>)),
    ?assertEqual(nomatch, binary:match(Warning, <<"forged">>)),
    ?assertEqual(0, vpndetection_stub:calls(Stub)),
    vpndetection_stub:stop(Stub).

corpus_the_private_address_warning_names_no_part_of_a_zone_test() ->
    #{<<"zoned">> := #{<<"ip">> := Zoned, <<"names">> := Named}} = corpus(<<"bogonWarning">>),
    Warnings = collector(),
    {Stub, Core} = serving(#{}, #{ip_selector => vpndetection_selectors:header(<<"x-real-ip">>),
                                  on_warn => sink(Warnings)}),
    {ok, _} = vpndetection_middleware:evaluate(Core, view(undefined, #{<<"x-real-ip">> => Zoned})),
    [Warning] = seen(Warnings),
    ?assertNotEqual(nomatch, binary:match(Warning, <<"as ", Named/binary, ", which is not a public address">>)),
    ?assertEqual(nomatch, binary:match(Warning, <<"forged">>)),
    ?assertEqual(nomatch, binary:match(Warning, <<27>>)),
    vpndetection_stub:stop(Stub).

%% A killed cache answers every read as a miss, so each request costs a lookup:
%% through 3.8.0 nothing said so (a core built in `start/2' links its cache to the
%% application master, which ignores the exit).
a_dead_cache_warns_once_and_lookups_still_answer_test() ->
    Stub = vpndetection_stub:start(
        #{?PUBLIC_IP => #{status => 200, body => #{<<"ip">> => ?PUBLIC_IP, <<"is_vpn">> => true}}}
    ),
    Warnings = collector(),
    %% The cache is linked to the process that built the client, as it is to the
    %% application master, which traps exits and so outlives it.
    Trapping = process_flag(trap_exit, true),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 0}),
    {ok, Core} = vpndetection_middleware:new(#{client => Client, ip_selector => fixed(?PUBLIC_IP),
                                               on_warn => sink(Warnings)}),
    {ok, _} = vpndetection_middleware:evaluate(Core, view(undefined, #{})),
    ?assertEqual([], seen(Warnings)),

    #{cache := #{pid := Cache}} = Client,
    Monitor = erlang:monitor(process, Cache),
    exit(Cache, kill),
    receive {'DOWN', Monitor, process, Cache, _} -> ok end,

    [begin
         {ok, Found} = vpndetection_middleware:evaluate(Core, view(undefined, #{})),
         ?assertEqual(true, maps:get(is_vpn, maps:get(result, Found)))
     end || _ <- [1, 2]],
    ?assertEqual(3, vpndetection_stub:calls(Stub)),
    ?assertMatch([_], seen(Warnings)),
    ?assertNotEqual(nomatch, binary:match(hd(seen(Warnings)), <<"result cache has stopped">>)),
    receive {'EXIT', Cache, killed} -> ok after 0 -> ok end,
    process_flag(trap_exit, Trapping),
    vpndetection_stub:stop(Stub).

a_missing_member_warns_once_or_fails_on_request_test() ->
    Warnings = collector(),
    {Stub, Warned} = serving(#{<<"is_vpn">> => true},
                             #{ip_selector => fixed(?PUBLIC_IP),
                               block_condition => #{is_hosting => true},
                               on_warn => sink(Warnings)}),
    [vpndetection_middleware:evaluate(Warned, view(undefined, #{})) || _ <- [1, 2]],
    ?assertMatch([_], seen(Warnings)),
    ?assertNotEqual(nomatch, binary:match(hd(seen(Warnings)), <<"is_hosting">>)),

    {ok, Strict} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP),
                                block_condition => #{is_hosting => true},
                                on_missing_field => error}),
    ?assertMatch({error, {missing_members, [<<"is_hosting">>], _}},
                 vpndetection_middleware:evaluate(Strict, view(undefined, #{}))),
    vpndetection_stub:stop(Stub).

%% The free plan answers the AS without its `type' and without `is_bot', both a paid
%% plan's. A condition on either never matches, and is reported by its path.
keyless_answer() ->
    #{<<"is_vpn">> => false,
      <<"asn">> => #{<<"asn">> => 13335, <<"name">> => <<"Cloudflare, Inc.">>,
                     <<"domain">> => <<"cloudflare.com">>, <<"prefix">> => <<"1.1.1.0/24">>,
                     <<"country">> => <<"US">>, <<"rpki_status">> => <<"valid">>}}.

a_condition_on_the_networks_type_without_a_key_is_reported_by_its_path_test() ->
    Warnings = collector(),
    {Stub, Warned} = serving(keyless_answer(),
                             #{ip_selector => fixed(?PUBLIC_IP),
                               block_condition => #{asn => #{type => <<"hosting">>}},
                               on_warn => sink(Warnings)}),
    [?assertMatch({ok, #{blocked := false}}, vpndetection_middleware:evaluate(Warned, view(undefined, #{})))
     || _ <- [1, 2]],
    ?assertMatch([_], seen(Warnings)),
    ?assertNotEqual(nomatch, binary:match(hd(seen(Warnings)), <<"asn.type">>)),

    {ok, Strict} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP),
                                block_condition => #{asn => #{type => <<"hosting">>}},
                                on_missing_field => error}),
    ?assertMatch({error, {missing_members, [<<"asn.type">>], _}},
                 vpndetection_middleware:evaluate(Strict, view(undefined, #{}))),
    vpndetection_stub:stop(Stub).

%% The served members of the same object still match: only the one left out is a gap.
a_condition_on_the_network_matches_what_a_keyless_answer_serves_test() ->
    {Stub, Core} = serving(keyless_answer(),
                           #{ip_selector => fixed(?PUBLIC_IP),
                             block_condition => #{asn => #{country => <<"US">>}},
                             on_missing_field => error}),
    ?assertMatch({ok, #{blocked := true}}, vpndetection_middleware:evaluate(Core, view(undefined, #{}))),
    {ok, Mixed} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP),
                               block_condition => #{asn => #{country => <<"US">>, type => <<"hosting">>}},
                               on_missing_field => error}),
    ?assertMatch({error, {missing_members, [<<"asn.type">>], _}},
                 vpndetection_middleware:evaluate(Mixed, view(undefined, #{}))),
    vpndetection_stub:stop(Stub).

a_paid_plans_network_type_still_blocks_test() ->
    Body = keyless_answer(),
    Asn = maps:get(<<"asn">>, Body),
    {Stub, Core} = serving(Body#{<<"asn">> => Asn#{<<"type">> => <<"hosting">>}},
                           #{ip_selector => fixed(?PUBLIC_IP),
                             block_condition => #{asn => #{type => <<"hosting">>}},
                             on_missing_field => error}),
    ?assertMatch({ok, #{blocked := true}}, vpndetection_middleware:evaluate(Core, view(undefined, #{}))),
    vpndetection_stub:stop(Stub).

%% The read `type' is `<<>>', and a condition must not take that for a value: a
%% cached answer is the same one, and still reports the member unsent.
a_cached_keyless_answer_still_reports_the_type_and_never_reads_it_as_empty_test() ->
    Stub = vpndetection_stub:start(#{?PUBLIC_IP => #{status => 200,
                                                      body => (keyless_answer())#{<<"ip">> => ?PUBLIC_IP}}}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 0}),
    [begin
         {ok, Core} = vpndetection_middleware:new(#{client => Client, ip_selector => fixed(?PUBLIC_IP),
                                                    block_condition => Condition, on_missing_field => error}),
         [?assertMatch({error, {missing_members, [<<"asn.type">>], _}},
                       vpndetection_middleware:evaluate(Core, view(undefined, #{})))
          || _ <- [1, 2]]
     end || Condition <- [#{asn => #{type => <<"hosting">>}}, #{asn => #{type => <<>>}}]],
    ?assertEqual(1, vpndetection_stub:calls(Stub)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

a_condition_on_is_bot_without_a_key_is_reported_and_never_matches_test() ->
    {Stub, Core} = serving(keyless_answer(),
                           #{ip_selector => fixed(?PUBLIC_IP),
                             block_condition => #{is_bot => true},
                             on_missing_field => error}),
    ?assertMatch({error, {missing_members, [<<"is_bot">>], _}},
                 vpndetection_middleware:evaluate(Core, view(undefined, #{}))),
    {ok, Quiet} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP),
                               block_condition => [#{is_bot => true}, #{asn => #{type => <<"hosting">>}}],
                               on_missing_field => ignore}),
    ?assertMatch({ok, #{blocked := false}}, vpndetection_middleware:evaluate(Quiet, view(undefined, #{}))),
    vpndetection_stub:stop(Stub).

%% An answer without `is_vpn' reads it absent, and a condition on it must not take
%% that for an answer: it never matches, and is reported as a plan gap by its name,
%% a cached answer included. A capped answer is never one: it is a failed lookup.
basics_answer() ->
    (maps:remove(<<"is_vpn">>, keyless_answer()))#{<<"is_relay">> => false, <<"is_tor">> => false}.

a_condition_on_an_absent_is_vpn_is_a_plan_gap_and_never_a_false_test() ->
    Warnings = collector(),
    {Stub, Warned} = serving(basics_answer(),
                             #{ip_selector => fixed(?PUBLIC_IP),
                               block_condition => #{is_vpn => true},
                               on_warn => sink(Warnings)}),
    [begin
         {ok, #{blocked := false, result := Result}} = vpndetection_middleware:evaluate(Warned, view(undefined, #{})),
         ?assertEqual(error, maps:find(is_vpn, Result))
     end || _ <- [1, 2]],
    ?assertMatch([_], seen(Warnings)),
    ?assertNotEqual(nomatch, binary:match(hd(seen(Warnings)), <<"is_vpn">>)),

    {ok, Strict} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP),
                                block_condition => #{is_vpn => true},
                                on_missing_field => error}),
    ?assertMatch({error, {missing_members, [<<"is_vpn">>], _}},
                 vpndetection_middleware:evaluate(Strict, view(undefined, #{}))),
    %% A served is_vpn still blocks, and a flag the basics do serve still matches.
    {ok, Served} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP),
                                block_condition => [#{is_vpn => true}, #{asn => #{country => <<"US">>}}],
                                on_missing_field => ignore}),
    ?assertMatch({ok, #{blocked := true}}, vpndetection_middleware:evaluate(Served, view(undefined, #{}))),
    vpndetection_stub:stop(Stub),

    {Paid, Core} = serving((basics_answer())#{<<"is_vpn">> => true},
                           #{ip_selector => fixed(?PUBLIC_IP),
                             block_condition => #{is_vpn => true},
                             on_missing_field => error}),
    ?assertMatch({ok, #{blocked := true}}, vpndetection_middleware:evaluate(Core, view(undefined, #{}))),
    vpndetection_stub:stop(Paid).

a_cached_answer_without_is_vpn_still_reports_the_member_unsent_test() ->
    Stub = vpndetection_stub:start(#{?PUBLIC_IP => #{status => 200,
                                                      body => (basics_answer())#{<<"ip">> => ?PUBLIC_IP}}}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 0}),
    {ok, Core} = vpndetection_middleware:new(#{client => Client, ip_selector => fixed(?PUBLIC_IP),
                                               block_condition => #{is_vpn => true},
                                               on_missing_field => error}),
    [?assertMatch({error, {missing_members, [<<"is_vpn">>], _}},
                  vpndetection_middleware:evaluate(Core, view(undefined, #{})))
     || _ <- [1, 2]],
    ?assertEqual(1, vpndetection_stub:calls(Stub)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% An empty detail object is a false flag's real answer, never a plan gap.
an_empty_detail_object_is_no_gap_test() ->
    {Stub, Core} = serving((keyless_answer())#{<<"vpn">> => #{}},
                           #{ip_selector => fixed(?PUBLIC_IP),
                             block_condition => #{vpn => #{provider => <<"nordvpn">>}},
                             on_missing_field => error}),
    ?assertMatch({ok, #{blocked := false}}, vpndetection_middleware:evaluate(Core, view(undefined, #{}))),
    vpndetection_stub:stop(Stub).

an_unresolvable_address_warns_and_does_not_block_test() ->
    Stub = vpndetection_stub:start(#{}),
    Warnings = collector(),
    {ok, Core} = core(Stub, #{block_condition => #{is_vpn => true},
                              on_warn => sink(Warnings)}),

    {ok, Found} = vpndetection_middleware:evaluate(Core, view(undefined, #{})),

    ?assertEqual(false, maps:get(blocked, Found)),
    ?assertMatch(#{kind := bad_request}, maps:get(error, Found)),
    ?assertNotEqual(nomatch, binary:match(hd(seen(Warnings)),
                                          <<"could not resolve a client address">>)),
    vpndetection_stub:stop(Stub).

selectors_read_what_they_say_they_read_test() ->
    Chained = view(<<"10.0.0.1">>,
                   #{<<"x-forwarded-for">> => <<"203.0.113.9, 70.41.3.18, 150.172.238.178">>}),

    ?assertEqual(<<"10.0.0.1">>, run(vpndetection_selectors:framework_ip(), Chained)),
    ?assertEqual(<<"203.0.113.9">>, run(vpndetection_selectors:xff(0), Chained)),
    ?assertEqual(<<"150.172.238.178">>, run(vpndetection_selectors:xff(1), Chained)),
    ?assertEqual(<<"70.41.3.18">>, run(vpndetection_selectors:xff(2), Chained)),
    %% Past the chain's length the depth is meaningless, so this falls back to
    %% the left-most rather than indexing off the end.
    ?assertEqual(<<"203.0.113.9">>, run(vpndetection_selectors:xff(9), Chained)),
    ?assertEqual(<<"10.0.0.1">>, run(vpndetection_selectors:header(<<"CF-Connecting-IP">>),
                                     Chained)),

    Cloudflared = view(<<"10.0.0.1">>, #{<<"cf-connecting-ip">> => <<"198.51.100.4">>}),
    ?assertEqual(<<"198.51.100.4">>,
                 run(vpndetection_selectors:header(<<"CF-Connecting-IP">>), Cloudflared)),
    ?assertEqual(<<"10.0.0.1">>,
                 run(vpndetection_selectors:xff(0), view(<<"10.0.0.1">>, #{}))).

%% A condition decoded from JSON carries binary keys and binary values, which is
%% the shape an app whose policy lives in config gets for free.
a_condition_from_json_reads_the_same_as_one_written_in_erlang_test() ->
    Decoded = json:decode(<<"{\"is_vpn\":true,\"vpn\":{\"confidence\":[\"high\",\"medium\"]}}">>),
    {Stub, _} = serving(#{}, #{}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false}),
    Result = vpndetection_result:from_wire(
        #{<<"ip">> => ?PUBLIC_IP, <<"is_vpn">> => true,
          <<"vpn">> => #{<<"confidence">> => <<"HIGH">>}}),

    ?assert(vpndetection_condition:matches(Decoded, Result)),
    ?assert(vpndetection_condition:matches(
        #{is_vpn => true, vpn => #{confidence => [<<"high">>, <<"medium">>]}}, Result)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%%% ------------------------------------------------------------------- helpers

fixture(#{<<"bogon">> := Ip}) ->
    %% Answered locally, so this needs no route and pins the synthesized shape
    %% rather than a fixture's idea of it.
    {Ip, #{}};
fixture(#{<<"body">> := Body}) ->
    Ip = maps:get(<<"ip">>, Body),
    {Ip, #{Ip => #{status => 200, body => Body}}}.

%% `os:getenv/1' answers `false' for a variable that is not set, which is what the
%% README's setup hands the core then: it runs with no key, and says so once.
an_unset_key_builds_a_keyless_client_and_warns_once_test() ->
    Warnings = collector(),
    {ok, Core} = vpndetection_middleware:new(#{api_key => false, on_warn => sink(Warnings)}),

    ?assertEqual(undefined, maps:get(api_key, maps:get(client, Core))),
    ?assertMatch([_], seen(Warnings)),
    ?assertNotEqual(nomatch, binary:match(hd(seen(Warnings)), <<"os:getenv/1">>)),
    vpndetection_middleware:close(Core),

    Quiet = collector(),
    {ok, Keyed} = vpndetection_middleware:new(#{api_key => <<"k">>, on_warn => sink(Quiet)}),
    ?assertEqual([], seen(Quiet)),
    vpndetection_middleware:close(Keyed).

%% Elixir's `System.get_env/1' answers `nil' instead, which crashed the core's
%% client until 3.6.0 and so the application that started it.
a_nil_key_builds_a_keyless_client_and_warns_once_test() ->
    Warnings = collector(),
    {ok, Core} = vpndetection_middleware:new(#{api_key => nil, on_warn => sink(Warnings)}),
    ?assertEqual(undefined, maps:get(api_key, maps:get(client, Core))),
    ?assertMatch([_], seen(Warnings)),
    ?assertNotEqual(nomatch, binary:match(hd(seen(Warnings)), <<"System.get_env/1">>)),
    vpndetection_middleware:close(Core).

%%% ------------------------------------------------------- a capped lookup

%% A capped lookup is a failed lookup: the base raised `quota_exceeded', so nothing of
%% the answer is attached and no condition is evaluated, the request is let through
%% (`fail_closed' refuses it, as it does any failed lookup), and the failure is logged
%% at error level, naming `quota_exceeded', at most once a minute per core.
corpus_a_capped_lookup_fails_open_and_closed_only_when_asked_test() ->
    #{<<"body">> := Body, <<"condition">> := Condition, <<"expect">> := Expect} = corpus(<<"capped">>),
    #{<<"failOpen">> := Open, <<"failClosed">> := Closed, <<"log">> := Log} = Expect,
    ?assertEqual([<<"failClosed">>, <<"failOpen">>, <<"log">>], lists:sort(maps:keys(Expect))),
    ?assertEqual([<<"atMostPerSeconds">>, <<"level">>, <<"names">>], lists:sort(maps:keys(Log))),
    ?assertEqual(60, maps:get(<<"atMostPerSeconds">>, Log)),
    Stub = vpndetection_stub:start(#{?PUBLIC_IP => #{body => Body}}),
    Handler = log_to_self(),
    {ok, Opened} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP), block_condition => Condition}),
    {ok, Found} = vpndetection_middleware:evaluate(Opened, view(undefined, #{})),
    ?assertEqual(not maps:get(<<"passes">>, Open), maps:get(blocked, Found)),
    ?assertEqual(maps:get(<<"attached">>, Open), maps:get(result, Found) =/= undefined),
    ?assertMatch(#{kind := quota_exceeded, retryable := false, status := 200}, maps:get(error, Found)),
    ?assertEqual(error, maps:find(result, maps:get(error, Found))),

    {ok, Refusing} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP), block_condition => Condition,
                                  fail_closed => true}),
    {ok, Blocked} = vpndetection_middleware:evaluate(Refusing, view(undefined, #{})),
    ?assertEqual(not maps:get(<<"passes">>, Closed), maps:get(blocked, Blocked)),
    ?assertEqual(undefined, maps:get(result, Blocked)),

    %% One line per core: each of the two has logged once, at the level the corpus names.
    Lines = logged(),
    ?assertEqual(2, length(Lines)),
    [begin
         ?assertEqual(atom(maps:get(<<"level">>, Log)), Level),
         ?assertNotEqual(nomatch, binary:match(Line, maps:get(<<"names">>, Log)))
     end || {Level, Line} <- Lines],
    logger:remove_handler(Handler),
    vpndetection_stub:stop(Stub).

%% With no condition either: the lookup failed, so nothing is attached and nothing
%% is evaluated.
a_capped_lookup_attaches_nothing_with_no_condition_test() ->
    Stub = vpndetection_stub:start(#{?PUBLIC_IP => #{body => capped_body()}}),
    Handler = log_to_self(),
    {ok, Core} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP)}),
    ?assertMatch({ok, #{blocked := false, ip := ?PUBLIC_IP, result := undefined,
                        error := #{kind := quota_exceeded}}},
                 vpndetection_middleware:evaluate(Core, view(undefined, #{}))),
    ?assertMatch([{error, _}], logged()),
    logger:remove_handler(Handler),
    vpndetection_stub:stop(Stub).

%% Many capped requests log once in the minute, naming no figure and no plan; an
%% uncapped request and a bogon log nothing, and a failure that is no cap writes a
%% line of its own that is not the quota's; and a minute later the next capped one
%% logs again.
a_capped_lookup_logs_at_most_once_a_minute_per_core_test() ->
    Capped = vpndetection_stub:start(#{?PUBLIC_IP => #{body => capped_body()}}),
    Full = vpndetection_stub:start(#{?PUBLIC_IP => #{body => #{<<"ip">> => ?PUBLIC_IP, <<"is_vpn">> => true,
                                                              <<"cap_reached">> => false}}}),
    Broken = vpndetection_stub:start(#{?PUBLIC_IP => #{status => 500, body => #{<<"error">> => <<"boom">>}}}),
    Handler = log_to_self(),
    {ok, Core} = core(Capped, #{ip_selector => fixed(?PUBLIC_IP), block_condition => #{is_vpn => true}}),
    [{ok, _} = vpndetection_middleware:evaluate(Core, view(undefined, #{})) || _ <- lists:seq(1, 25)],
    [{Level, Line}] = logged(),
    ?assertEqual(error, Level),
    ?assertNotEqual(nomatch, binary:match(Line, <<"quota_exceeded">>)),
    ?assertEqual(nomatch, binary:match(Line, <<"plan">>)),
    ?assertEqual(nomatch, re:run(Line, "[0-9]", [{capture, none}])),

    %% An uncapped answer, a 500 and a bogon.
    {ok, Uncapped} = core(Full, #{ip_selector => fixed(?PUBLIC_IP), block_condition => #{is_vpn => true}}),
    ?assertMatch({ok, #{blocked := true}}, vpndetection_middleware:evaluate(Uncapped, view(undefined, #{}))),
    {ok, Failing} = core(Broken, #{ip_selector => fixed(?PUBLIC_IP), block_condition => #{is_vpn => true}}),
    ?assertMatch({ok, #{error := #{kind := server_error}}}, vpndetection_middleware:evaluate(Failing, view(undefined, #{}))),
    {ok, Private} = core(Capped, #{ip_selector => fixed(<<"10.0.0.7">>), block_condition => #{is_vpn => true},
                                   on_warn => fun(_) -> ok end}),
    ?assertMatch({ok, #{blocked := false}}, vpndetection_middleware:evaluate(Private, view(undefined, #{}))),
    [{warning, Passing}] = logged(),
    ?assertNotEqual(nomatch, binary:match(Passing, <<"server_error">>)),
    ?assertEqual(nomatch, binary:match(Passing, <<"quota">>)),

    %% A core of its own has its own minute.
    {ok, Other} = core(Capped, #{ip_selector => fixed(?PUBLIC_IP), block_condition => #{is_vpn => true}}),
    {ok, _} = vpndetection_middleware:evaluate(Other, view(undefined, #{})),
    ?assertMatch([{error, _}], logged()),

    %% The first core logged a minute ago, as far as it can tell.
    Last = atomics:get(maps:get(capped_logged, Core), 1),
    Minute = maps:get(<<"atMostPerSeconds">>, maps:get(<<"log">>, maps:get(<<"expect">>, corpus(<<"capped">>)))) * 1000,
    atomics:put(maps:get(capped_logged, Core), 1, Last - (Minute - 1000)),
    {ok, _} = vpndetection_middleware:evaluate(Core, view(undefined, #{})),
    ?assertEqual([], logged()),
    atomics:put(maps:get(capped_logged, Core), 1, Last - Minute),
    {ok, _} = vpndetection_middleware:evaluate(Core, view(undefined, #{})),
    ?assertMatch([{error, _}], logged()),
    logger:remove_handler(Handler),
    [vpndetection_stub:stop(S) || S <- [Capped, Full, Broken]].

%%% ------------------------------------------------------ a spent quota

%% A key past its quota is refused with a 429 `quota_exceeded', with no Retry-After and no
%% answer to carry. It fails the lookup as a capped answer does: nothing is attached, no
%% condition is evaluated, the request is let through (`fail_closed' refuses it), and it is
%% logged at error level, naming `quota_exceeded', at most once a minute per core.
corpus_a_spent_quota_fails_open_and_closed_only_when_asked_test() ->
    #{<<"status">> := Status, <<"headers">> := Headers, <<"body">> := Body, <<"condition">> := Condition,
      <<"expect">> := Expect} = Case = corpus(<<"quotaSpent">>),
    #{<<"failOpen">> := Open, <<"failClosed">> := Closed, <<"log">> := Log} = Expect,
    ?assertEqual(Expect, maps:get(<<"expect">>, corpus(<<"capped">>))),
    ?assertEqual(429, Status),
    ?assertEqual(#{}, Headers),
    ?assertEqual([<<"error">>], maps:keys(Body)),
    ?assertEqual(60, maps:get(<<"atMostPerSeconds">>, Log)),
    Stub = vpndetection_stub:start(#{?PUBLIC_IP => #{status => Status, headers => Headers, body => Body}}),
    Handler = log_to_self(),
    {ok, Opened} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP), block_condition => Condition}),
    {ok, Found} = vpndetection_middleware:evaluate(Opened, view(undefined, #{})),
    ?assertEqual(not maps:get(<<"passes">>, Open), maps:get(blocked, Found)),
    ?assertEqual(maps:get(<<"attached">>, Open), maps:get(result, Found) =/= undefined),
    ?assertMatch(#{kind := quota_exceeded, retryable := false, status := 429}, maps:get(error, Found)),
    ?assertEqual(error, maps:find(result, maps:get(error, Found))),

    {ok, Refusing} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP), block_condition => Condition,
                                  fail_closed => true}),
    {ok, Blocked} = vpndetection_middleware:evaluate(Refusing, view(undefined, #{})),
    ?assertEqual(not maps:get(<<"passes">>, Closed), maps:get(blocked, Blocked)),
    ?assertEqual(undefined, maps:get(result, Blocked)),

    %% One line per core: each of the two has logged once, at the level the corpus names.
    Lines = logged(),
    ?assertEqual(2, length(Lines)),
    [begin
         ?assertEqual(atom(maps:get(<<"level">>, Log)), Level),
         ?assertNotEqual(nomatch, binary:match(Line, maps:get(<<"names">>, Log)))
     end || {Level, Line} <- Lines],
    ?assertEqual([<<"body">>, <<"condition">>, <<"expect">>, <<"headers">>, <<"status">>, <<"why">>],
                 lists:sort(maps:keys(Case))),
    logger:remove_handler(Handler),
    vpndetection_stub:stop(Stub).

%% With no condition either: the lookup failed, so nothing is attached.
a_spent_quota_attaches_nothing_with_no_condition_test() ->
    Stub = spent_quota(),
    Handler = log_to_self(),
    {ok, Core} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP)}),
    ?assertMatch({ok, #{blocked := false, ip := ?PUBLIC_IP, result := undefined,
                        error := #{kind := quota_exceeded, status := 429}}},
                 vpndetection_middleware:evaluate(Core, view(undefined, #{}))),
    ?assertMatch([{error, _}], logged()),
    logger:remove_handler(Handler),
    vpndetection_stub:stop(Stub).

%% Many requests past the quota log once in the minute, naming no figure and no plan; a minute
%% later the next one logs again; a core of its own has its own minute.
a_spent_quota_logs_at_most_once_a_minute_per_core_test() ->
    Stub = spent_quota(),
    Handler = log_to_self(),
    {ok, Core} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP), block_condition => #{is_vpn => true}}),
    [{ok, _} = vpndetection_middleware:evaluate(Core, view(undefined, #{})) || _ <- lists:seq(1, 25)],
    [{Level, Line}] = logged(),
    ?assertEqual(error, Level),
    ?assertNotEqual(nomatch, binary:match(Line, <<"quota_exceeded">>)),
    ?assertEqual(nomatch, binary:match(Line, <<"plan">>)),
    ?assertEqual(nomatch, re:run(Line, "[0-9]", [{capture, none}])),

    {ok, Other} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP), block_condition => #{is_vpn => true}}),
    {ok, _} = vpndetection_middleware:evaluate(Other, view(undefined, #{})),
    ?assertMatch([{error, _}], logged()),

    Last = atomics:get(maps:get(capped_logged, Core), 1),
    Minute = maps:get(<<"atMostPerSeconds">>, maps:get(<<"log">>, maps:get(<<"expect">>, corpus(<<"quotaSpent">>)))) * 1000,
    atomics:put(maps:get(capped_logged, Core), 1, Last - (Minute - 1000)),
    {ok, _} = vpndetection_middleware:evaluate(Core, view(undefined, #{})),
    ?assertEqual([], logged()),
    atomics:put(maps:get(capped_logged, Core), 1, Last - Minute),
    {ok, _} = vpndetection_middleware:evaluate(Core, view(undefined, #{})),
    ?assertMatch([{error, _}], logged()),
    logger:remove_handler(Handler),
    vpndetection_stub:stop(Stub).

%% The two ways a quota is spent share one minute: a capped answer and a 429 on one core are one line.
a_capped_answer_and_a_spent_quota_share_one_minute_test() ->
    Other = <<"45.83.91.2">>,
    Stub = vpndetection_stub:start(#{
        ?PUBLIC_IP => #{body => capped_body()},
        Other => #{status => 429, body => maps:get(<<"body">>, corpus(<<"quotaSpent">>))}
    }),
    Handler = log_to_self(),
    Select = fun(View) -> (maps:get(header, View))(<<"x-ip">>) end,
    {ok, Core} = core(Stub, #{ip_selector => Select, block_condition => #{is_vpn => true}}),
    Evaluate = fun(Ip) -> {ok, _} = vpndetection_middleware:evaluate(Core, view(undefined, #{<<"x-ip">> => Ip})) end,
    Evaluate(?PUBLIC_IP),
    Evaluate(Other),
    Evaluate(?PUBLIC_IP),
    Evaluate(Other),
    ?assertMatch([{error, _}], logged()),

    {ok, Reverse} = core(Stub, #{ip_selector => Select, block_condition => #{is_vpn => true}}),
    Again = fun(Ip) -> {ok, _} = vpndetection_middleware:evaluate(Reverse, view(undefined, #{<<"x-ip">> => Ip})) end,
    Again(Other),
    Again(?PUBLIC_IP),
    ?assertMatch([{error, _}], logged()),
    logger:remove_handler(Handler),
    vpndetection_stub:stop(Stub).

%% A failure that is no spent quota never writes the line: a 429 that carries a Retry-After
%% is a rate limit, and the rest are a server error, a refused key and a bad request. All but
%% the bad request have a line of their own, which says nothing of a quota.
a_failure_that_is_no_spent_quota_writes_no_quota_line_test_() ->
    Failures = [{<<"a rate limit">>, 429, #{<<"Retry-After">> => <<"30">>}, rate_limited},
                {<<"a server error">>, 500, #{}, server_error},
                {<<"a refused key">>, 401, #{}, unauthorized},
                {<<"a forbidden key">>, 403, #{}, forbidden},
                {<<"a bad request">>, 400, #{}, bad_request}],
    [{binary_to_list(Name), fun() ->
        Stub = vpndetection_stub:start(#{?PUBLIC_IP => #{status => Status, headers => Headers,
                                                        body => #{<<"error">> => <<"quota_exceeded">>}}}),
        Handler = log_to_self(),
        {ok, Core} = core(Stub, #{ip_selector => fixed(?PUBLIC_IP), block_condition => #{is_vpn => true}}),
        [?assertMatch({ok, #{error := #{kind := Kind}}}, vpndetection_middleware:evaluate(Core, view(undefined, #{})))
         || _ <- lists:seq(1, 3)],
        Lines = logged(),
        ?assertEqual(case Kind of bad_request -> 0; _ -> 1 end, length(Lines)),
        ?assertEqual([], [Line || {_, Line} <- Lines, binary:match(Line, <<"quota">>) =/= nomatch]),
        logger:remove_handler(Handler),
        vpndetection_stub:stop(Stub)
     end} || {Name, Status, Headers, Kind} <- Failures].

spent_quota() ->
    #{<<"body">> := Body, <<"status">> := Status, <<"headers">> := Headers} = corpus(<<"quotaSpent">>),
    vpndetection_stub:start(#{?PUBLIC_IP => #{status => Status, headers => Headers, body => Body}}).

capped_body() ->
    maps:get(<<"body">>, corpus(<<"capped">>)).

log_to_self() ->
    Id = list_to_atom("vpndetection_capped_" ++ integer_to_list(erlang:unique_integer([positive]))),
    ok = logger:add_handler(Id, vpndetection_log_handler, #{level => all, config => #{pid => self()}}),
    Id.

%% What was logged since the last read, in order, as `{Level, Line}'.
logged() ->
    receive
        {logged, Level, Line} -> [{Level, Line} | logged()]
    after 0 ->
        []
    end.

atom(Name) -> binary_to_atom(Name).

serving(Body, Options) ->
    Stub = vpndetection_stub:start(
        #{?PUBLIC_IP => #{status => 200, body => Body#{<<"ip">> => ?PUBLIC_IP}}}
    ),
    {ok, Core} = core(Stub, Options),
    {Stub, Core}.

core(Stub, Options) ->
    vpndetection_middleware:new(Options#{
        client => vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false,
                                     retries => 0})
    }).

fixed(Ip) ->
    fun(_View) -> Ip end.

from_header(Core, Value) ->
    {ok, Found} = vpndetection_middleware:evaluate(Core, view(undefined, #{<<"x-real-ip">> => Value})),
    Found.

%% A PROXY header is the connecting peer's word, so only a trusted balancer's is
%% read: from anywhere else, or with no source in it, the socket peer answers.
proxy_protocol_reads_the_header_only_from_a_trusted_balancer_test() ->
    Via = fun(Peer, Source) ->
        (view(Peer, #{}))#{proxy_address => fun() -> Source end}
    end,
    Selector = vpndetection_selectors:proxy_protocol([<<"10.0.0.0/8">>, "192.0.2.7", <<"2001:db8::/32">>]),
    ?assertEqual(<<"45.83.91.1">>, run(Selector, Via(<<"10.1.2.3">>, <<"45.83.91.1">>))),
    ?assertEqual(<<"45.83.91.1">>, run(Selector, Via(<<"192.0.2.7">>, <<"45.83.91.1">>))),
    ?assertEqual(<<"45.83.91.1">>, run(Selector, Via(<<"2001:db8::5">>, <<"45.83.91.1">>))),
    ?assertEqual(<<"45.83.91.1">>, run(Selector, Via(<<"::ffff:10.0.0.9">>, <<"45.83.91.1">>))),
    %% A forged header from a peer that is no balancer of yours.
    ?assertEqual(<<"203.0.113.9">>, run(Selector, Via(<<"203.0.113.9">>, <<"45.83.91.1">>))),
    ?assertEqual(<<"192.0.2.8">>, run(Selector, Via(<<"192.0.2.8">>, <<"45.83.91.1">>))),
    ?assertEqual(<<"11.0.0.1">>, run(Selector, Via(<<"11.0.0.1">>, <<"45.83.91.1">>))),
    %% A balancer's own health check carries no source; a framework with no
    %% PROXY support has no member to read.
    ?assertEqual(<<"10.1.2.3">>, run(Selector, Via(<<"10.1.2.3">>, undefined))),
    ?assertEqual(<<"10.1.2.3">>, run(Selector, view(<<"10.1.2.3">>, #{}))),
    ?assertEqual(<<"10.1.2.3">>, run(vpndetection_selectors:proxy_protocol([]),
                                     Via(<<"10.1.2.3">>, <<"45.83.91.1">>))),
    [?assertError({badarg, {trusted, Bad}}, vpndetection_selectors:proxy_protocol([Bad]))
     || Bad <- [<<"10.0.0.0/33">>, <<"10.0.0.0/x">>, <<"not an address">>, <<"10.0.0">>,
                <<"2001:db8::/129">>]].

view(Ip, Headers) ->
    #{header => fun(Name) -> maps:get(string:lowercase(Name), Headers, undefined) end,
      framework_ip => fun() -> Ip end}.

run(Selector, View) ->
    vpndetection_selectors:resolve(Selector, View).

%% eunit runs each test in its own process, so a plain ref-counted collector
%% process is enough and needs no cleanup beyond the test's own lifetime.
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
