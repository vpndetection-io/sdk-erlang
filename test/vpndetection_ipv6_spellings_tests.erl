%% One IPv6 address has many spellings: zero groups written out or padded, hex in
%% either case. The cache, the board of requests in the air, the request itself
%% and the `allow_bots' bound of four agents an address all read the one text the
%% API answers it in, so a spelling is no new entry, no new request and no new
%% four agents. The groups are the corpus's `ipv6Spellings'.
-module(vpndetection_ipv6_spellings_tests).

-include_lib("eunit/include/eunit.hrl").

-define(IS_BOT, #{is_bot => true}).

%% Looked up one after another on one client, every spelling is the same request,
%% for the canonical text.
every_spelling_of_an_address_is_one_request_for_its_canonical_text_test_() ->
    [{binary_to_list(Carries), fun() ->
        {Stub, Http} = origin(Group),
        Client = vpndetection:new(#{http => Http, retries => 0}),
        Answers = [vpndetection:lookup(Client, Ip) || Ip <- Ips],
        ?assertEqual({1, [<<"/", Carries/binary>>]}, {vpndetection_stub:calls(Stub), paths()}),
        [?assertMatch({ok, #{ip := Carries}}, Answer) || Answer <- Answers],
        vpndetection:close(Client),
        vpndetection_stub:stop(Stub)
     end} || #{<<"carries">> := Carries, <<"ips">> := Ips} = Group <- spellings()].

%% A batch sends the address once and answers under each spelling as passed, then
%% lands it where a lookup of any spelling finds it.
a_batch_of_spellings_sends_the_address_once_and_keys_each_as_passed_test_() ->
    [{binary_to_list(Carries), fun() ->
        {Stub, Http} = origin(Group),
        Client = vpndetection:new(#{http => Http, retries => 0}),
        Got = vpndetection:lookup_batch(Client, Ips),
        ?assertEqual([Carries], sent_ips()),
        ?assertEqual(lists:sort(Ips), lists:sort(maps:keys(Got))),
        [?assertMatch({ok, #{ip := Carries}}, Answer) || Answer <- maps:values(Got)],
        ?assertMatch({ok, #{ip := Carries}}, vpndetection:lookup(Client, lists:last(Ips))),
        ?assertEqual(1, vpndetection_stub:calls(Stub)),
        vpndetection:close(Client),
        vpndetection_stub:stop(Stub)
     end} || #{<<"carries">> := Carries, <<"ips">> := Ips} = Group <- spellings()].

%% The agent of any spelling rides under the text the batch sent the address as.
a_batch_keys_the_agent_of_a_spelling_by_the_text_it_sends_test_() ->
    [{binary_to_list(Carries), fun() ->
        {Stub, Http} = origin(Group),
        Client = vpndetection:new(#{http => Http, retries => 0}),
        Options = #{user_agents => #{lists:last(Ips) => <<"Googlebot/2.1">>}},
        _ = vpndetection:lookup_batch(Client, Ips, Options),
        ?assertEqual([#{<<"ips">> => [Carries], <<"user_agents">> => #{Carries => <<"Googlebot/2.1">>}}],
                     sent_bodies()),
        vpndetection:close(Client),
        vpndetection_stub:stop(Stub)
     end} || #{<<"carries">> := Carries, <<"ips">> := Ips} = Group <- spellings()].

%% Five crawlers' agents from each spelling, a header's, through one core: the
%% spellings share the one bound, so only the first four agents reach the origin.
the_spellings_of_an_address_share_one_bound_of_four_agents_test_() ->
    [{binary_to_list(Carries), fun() ->
        Core = core(),
        Agents = [agent(N) || N <- lists:seq(1, 5 * length(Ips))],
        Asked = lists:zip(Agents, [Ip || Ip <- Ips, _ <- lists:seq(1, 5)]),
        [?assertMatch({ok, #{ip := Spelling, error := undefined}}, evaluate(Core, Agent, Spelling))
         || {Agent, Spelling} <- Asked],
        Reached = lists:usort([A || A <- sent_agents(), A =/= none]),
        ?assertEqual(4, length(Reached)),
        ?assertEqual(lists:sublist(Agents, 4), Reached),
        ok = vpndetection_middleware:close(Core)
     end} || #{<<"carries">> := Carries, <<"ips">> := Ips} <- spellings()].

%% RFC 5952: lowercase hex, no leading zeros, the first longest run of two or more
%% zero groups as `::', and no `::' for a single zero group. `inet:ntoa/1' writes
%% an IPv4-compatible address with a dotted tail, so the text is written here. What
%% is no plain IPv6 address stays as given, for the API to judge.
canonical_text_is_rfc_5952_test_() ->
    [{binary_to_list(In), ?_assertEqual(Out, vpndetection_bogon:canonical(In))} || {In, Out} <- [
        {<<"2001:DB8:0:0:1:0:0:1">>, <<"2001:db8::1:0:0:1">>},
        {<<"2001:db8:0:1:0:0:0:1">>, <<"2001:db8:0:1::1">>},
        {<<"2001:db8:0:0:1:0:0:0">>, <<"2001:db8:0:0:1::">>},
        {<<"1:0:2:3:4:5:6:7">>, <<"1:0:2:3:4:5:6:7">>},
        {<<"1:2:3:4:5:6:7:0">>, <<"1:2:3:4:5:6:7:0">>},
        {<<"0:0:0:0:0:0:0:0">>, <<"::">>},
        {<<"0:0:0:0:0:0:0:1">>, <<"::1">>},
        {<<"1:0:0:0:0:0:0:0">>, <<"1::">>},
        {<<"::1.2.3.4">>, <<"::102:304">>},
        {<<"::A:B">>, <<"::a:b">>},
        {<<"64:ff9b::1.2.3.4">>, <<"64:ff9b::102:304">>},
        {<<"::FFFF:1.2.3.4">>, <<"1.2.3.4">>},
        {<<"0:0:0:0:0:ffff:0102:0304">>, <<"1.2.3.4">>},
        {<<"1.2.3.4">>, <<"1.2.3.4">>},
        {<<"1.2.3">>, <<"1.2.3">>},
        {<<"FE80::1%eth0">>, <<"FE80::1%eth0">>},
        {<<"2A00:1450::1/64">>, <<"2A00:1450::1/64">>},
        {<<"1:2:3:4:5:6:7:8:9">>, <<"1:2:3:4:5:6:7:8:9">>},
        {<<"not an address">>, <<"not an address">>},
        {<<>>, <<>>}
    ]].

%% A bogon is answered locally with the `ip' it was passed as, whatever its spelling.
a_bogon_keeps_the_ip_it_was_passed_as_test() ->
    Stub = vpndetection_stub:start(#{}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 0}),
    Spelling = <<"FE80:0:0:0:0:0:0:1">>,
    ?assertMatch({ok, #{ip := Spelling, is_bogon := true}}, vpndetection:lookup(Client, Spelling)),
    Got = vpndetection:lookup_batch(Client, [Spelling, <<"fe80::1">>]),
    ?assertMatch(#{Spelling := {ok, #{ip := Spelling, is_bogon := true}},
                   <<"fe80::1">> := {ok, #{ip := <<"fe80::1">>, is_bogon := true}}}, Got),
    ?assertEqual(0, vpndetection_stub:calls(Stub)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% A zone names the interface and is no part of the address, so a zoned bogon is
%% one still: answered locally, alone or in a batch, under the text as passed.
a_zoned_bogon_sends_nothing_and_keeps_the_text_it_was_passed_as_test() ->
    Stub = vpndetection_stub:start(#{}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 0}),
    Zoned = [<<"fe80::1%eth0">>, <<"::1%lo">>, <<"FE80::1%12">>, <<"::ffff:10.0.0.1%eth0">>],
    [?assertMatch({Ip, {ok, #{ip := Ip, is_bogon := true}}}, {Ip, vpndetection:lookup(Client, Ip)})
     || Ip <- Zoned],
    Got = vpndetection:lookup_batch(Client, Zoned),
    ?assertEqual(lists:sort(Zoned), lists:sort(maps:keys(Got))),
    [?assertMatch({Ip, {ok, #{ip := Ip, is_bogon := true}}}, {Ip, maps:get(Ip, Got)}) || Ip <- Zoned],
    ?assertEqual(0, vpndetection_stub:calls(Stub)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% A zoned address that is no bogon goes to the API as written, zone and all.
a_zoned_public_address_is_sent_as_written_test() ->
    flush(),
    Ips = [<<"2606:4700:4700::1111%eth0">>, <<"::ffff:8.8.8.8%eth0">>],
    {Stub, Http} = origin(#{<<"carries">> => hd(Ips), <<"ips">> => tl(Ips)}),
    Client = vpndetection:new(#{http => Http, retries => 0, cache => false}),
    [{ok, _} = vpndetection:lookup(Client, Ip) || Ip <- Ips],
    ?assertEqual([<<"/", Ip/binary>> || Ip <- Ips], paths()),
    _ = vpndetection:lookup_batch(Client, Ips),
    ?assertEqual(Ips, sent_ips()),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%%% ------------------------------------------------------------------ helpers

spellings() ->
    {ok, Raw} = file:read_file("testdata/testdata.json"),
    maps:get(<<"ipv6Spellings">>, json:decode(Raw)).

%% An origin answering every spelling of the group, so that what counts is how
%% many requests arrive and for which text, never whether one was answered.
origin(#{<<"carries">> := Carries, <<"ips">> := Ips}) ->
    flush(),
    Route = #{body => #{<<"ip">> => Carries, <<"is_vpn">> => true}},
    Stub = vpndetection_stub:start(maps:from_list([{Ip, Route} || Ip <- [Carries | Ips]])),
    Self = self(),
    Http = fun(Request) ->
        Self ! {sent, maps:get(url, Request), maps:get(body, Request, <<>>)},
        (vpndetection_stub:http(Stub))(Request)
    end,
    {Stub, Http}.

flush() ->
    receive
        {sent, _, _} -> flush();
        {agent, _} -> flush()
    after 0 -> ok
    end.

%% The paths of every GET since the flush.
paths() ->
    [uri_string:percent_decode(maps:get(path, uri_string:parse(Url))) || {Url, <<>>} <- sent()].

sent_bodies() ->
    [json:decode(iolist_to_binary(Body)) || {_Url, Body} <- sent(), Body =/= <<>>].

sent_ips() ->
    lists:append([maps:get(<<"ips">>, Body) || Body <- sent_bodies()]).

sent() ->
    receive
        {sent, Url, Body} -> [{Url, iolist_to_binary(Body)} | sent()]
    after 0 ->
        []
    end.

%% A core reading the address from a header, as one behind a proxy does, over an
%% origin that answers every agent verified.
core() ->
    flush(),
    Self = self(),
    Http = fun(#{url := Url}) ->
        Parsed = uri_string:parse(Url),
        Query = uri_string:dissect_query(maps:get(query, Parsed, <<>>)),
        Self ! {agent, proplists:get_value(<<"user_agent">>, Query, none)},
        Body = #{<<"ip">> => <<"2606:4700:4700::1111">>, <<"is_vpn">> => true, <<"is_bot">> => true,
                 <<"bot">> => #{<<"verified">> => true},
                 <<"user_agent">> => #{<<"agent">> => <<"Examplebot">>, <<"kind">> => <<"bot">>,
                                       <<"verdict">> => <<"verified">>}},
        {ok, #{status => 200, headers => [], body => iolist_to_binary(json:encode(Body))}}
    end,
    {ok, Core} = vpndetection_middleware:new(#{
        client => vpndetection:new(#{api_key => <<"k">>, http => Http, retries => 0, cache => false}),
        allow_bots => true,
        block_condition => ?IS_BOT,
        ip_selector => vpndetection_selectors:header(<<"x-real-ip">>),
        on_warn => fun(_) -> ok end
    }),
    Core.

agent(N) ->
    iolist_to_binary(io_lib:format("Mozilla/5.0 (compatible; Examplebot/~b.0)", [N])).

evaluate(Core, Agent, Spelling) ->
    Headers = #{<<"user-agent">> => Agent, <<"x-real-ip">> => Spelling},
    View = #{header => fun(Name) -> maps:get(string:lowercase(Name), Headers, undefined) end,
             framework_ip => fun() -> <<"66.249.66.1">> end},
    vpndetection_middleware:evaluate(Core, View).

sent_agents() ->
    receive
        {agent, Agent} -> [Agent | sent_agents()]
    after 0 ->
        []
    end.
