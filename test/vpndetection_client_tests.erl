%% The Erlang-specific API surface, as distinct from the shared conformance
%% corpus in vpndetection_conformance_tests.
-module(vpndetection_client_tests).

-include_lib("eunit/include/eunit.hrl").

%% Enough addresses for seven chunks of the batch endpoint's 1000, so a
%% concurrency bound has something to bound: one request per chunk, and only
%% the chunks overlap.
-define(ADDRS, [addr(N) || N <- lists:seq(0, 6000)]).

is_bogon_is_on_the_client_and_agrees_with_the_standalone_export_test() ->
    Client = vpndetection:new(#{cache => false, http => fun(_) -> {error, unused} end}),
    [?assertEqual({Ip, vpndetection:is_bogon(Ip)}, {Ip, vpndetection:is_bogon(Client, Ip)})
     || Ip <- [<<"10.0.0.1">>, <<"8.8.8.8">>, <<"fe80::1">>, <<"2606:4700:4700::1111">>]],
    ?assert(vpndetection:is_bogon(Client, <<"192.168.1.1">>)),
    ?assertNot(vpndetection:is_bogon(Client, "1.1.1.1")).

%% `inet' reads a bare number, two octets and a signed octet as an IPv4 address, and the
%% API reads none of them as one, so none is answered or counted here as an address.
text_the_api_reads_as_no_address_is_no_bogon_and_no_public_address_test_() ->
    [{binary_to_list(Ip), fun() ->
        ?assertNot(vpndetection:is_bogon(Ip)),
        ?assertEqual(undefined, vpndetection_bogon:public(Ip))
     end} || Ip <- [<<"9009">>, <<"10.1">>, <<"+10.0.0.1">>, <<"10.0.0.+1">>, <<"-0.0.0.1">>]].

%% Asserting the PEAK is the only way to tell a real limit from an option that
%% was accepted and ignored.
batch_concurrency_is_configurable_per_call_test() ->
    Stub = vpndetection_stub:start(routes(?ADDRS), 30),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false}),

    _ = vpndetection:lookup_batch(Client, ?ADDRS, #{concurrency => 3}),

    ?assertEqual(7, vpndetection_stub:calls(Stub)),
    ?assert(vpndetection_stub:peak(Stub) =< 3),
    ?assert(vpndetection_stub:peak(Stub) > 1),
    vpndetection_stub:stop(Stub).

a_per_call_concurrency_overrides_the_client_default_test() ->
    Stub = vpndetection_stub:start(routes(?ADDRS), 30),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false,
                                concurrency => 2}),

    _ = vpndetection:lookup_batch(Client, ?ADDRS, #{concurrency => 6}),

    ?assert(vpndetection_stub:peak(Stub) > 2),
    ?assert(vpndetection_stub:peak(Stub) =< 6),
    vpndetection_stub:stop(Stub).

without_an_override_the_client_concurrency_still_applies_test() ->
    Stub = vpndetection_stub:start(routes(?ADDRS), 30),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false,
                                concurrency => 2}),

    _ = vpndetection:lookup_batch(Client, ?ADDRS),

    ?assertEqual(2, vpndetection_stub:peak(Stub)),
    vpndetection_stub:stop(Stub).

%% The stub proves the SDK spawns the right number of workers. This proves the
%% real transport then lets them all run: httpc admits max_sessions *
%% max_keep_alive_length requests at a time, so an untuned profile would throttle
%% a batch to ten however many workers were started.
the_real_transport_honors_the_concurrency_bound_test_() ->
    {timeout, 60, fun() ->
        Origin = vpndetection_origin:start(#{delay_ms => 150}),
        %% Seventeen chunks of the batch endpoint's 1000, so sixteen workers each
        %% hold a request at once.
        Addrs = [addr(N) || N <- lists:seq(0, 16000)],
        Client = vpndetection:new(#{base_url => vpndetection_origin:base_url(Origin),
                                    cache => false}),

        _ = vpndetection:lookup_batch(Client, Addrs, #{concurrency => 16}),

        ?assertEqual(16, vpndetection_origin:peak(Origin)),
        vpndetection_origin:stop(Origin)
    end}.

%% A batch waits on its own workers' monitors only. A process running one with a
%% monitor of its own, as a gen_server often has, keeps that monitor's message.
a_batch_leaves_the_callers_own_monitors_alone_test() ->
    Stub = vpndetection_stub:start(routes(?ADDRS), 30),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false}),
    {Pid, Monitor} = spawn_monitor(fun() -> ok end),
    receive after 20 -> ok end,

    Answers = vpndetection:lookup_batch(Client, [addr(0), addr(1)]),

    ?assertMatch(#{<<"9.1.0.0">> := {ok, _}, <<"9.1.0.1">> := {ok, _}}, Answers),
    ?assertEqual(kept, receive {'DOWN', Monitor, process, Pid, normal} -> kept after 0 -> lost end),
    vpndetection_stub:stop(Stub).

retries_are_configurable_per_call_test() ->
    Stub = vpndetection_stub:start(#{<<"9.9.9.9">> => #{status => 500,
                                                        body => #{<<"error">> => <<"lookup failed">>}}}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false, retries => 0}),

    ?assertMatch({error, #{kind := server_error}},
                 vpndetection:lookup(Client, <<"9.9.9.9">>, #{retries => 2})),
    ?assertEqual(3, vpndetection_stub:calls(Stub)),
    vpndetection_stub:stop(Stub).

a_429_is_retried_only_when_it_carries_retry_after_test_() ->
    {timeout, 30, fun() ->
        WithHeader = vpndetection_stub:start(#{
            <<"1.1.1.1">> => #{status => 429, headers => #{<<"Retry-After">> => <<"1">>},
                               body => #{<<"error">> => <<"rate limit exceeded">>}}}),
        Retried = vpndetection:new(#{http => vpndetection_stub:http(WithHeader), cache => false,
                                     retries => 1}),
        ?assertMatch({error, #{kind := rate_limited}}, vpndetection:lookup(Retried, <<"1.1.1.1">>)),
        ?assertEqual(2, vpndetection_stub:calls(WithHeader)),
        vpndetection_stub:stop(WithHeader),

        Spent = vpndetection_stub:start(#{
            <<"1.1.1.1">> => #{status => 429,
                               body => #{<<"error">> => <<"the quota is used until it resets">>}}}),
        Once = vpndetection:new(#{http => vpndetection_stub:http(Spent), cache => false,
                                  retries => 3}),
        ?assertMatch({error, #{kind := quota_exceeded}}, vpndetection:lookup(Once, <<"1.1.1.1">>)),
        ?assertEqual(1, vpndetection_stub:calls(Spent)),
        vpndetection_stub:stop(Spent)
    end}.

%% The database responses nest their payload. `checksums' shipped broken in
%% another binding for exactly this reason: it read a top-level `sha256' that is
%% not there, and returned nothing against a perfectly healthy API.
database_responses_are_unwrapped_at_the_right_depth_test() ->
    Stub = vpndetection_stub:start(#{
        <<"/api/v1/database/checksum">> => #{body => #{
            <<"id">> => <<"vpn_ip_extended_v1">>, <<"format">> => <<"mmdb">>,
            <<"checksums">> => #{<<"md5">> => <<"m">>, <<"sha1">> => <<"s1">>,
                                 <<"sha256">> => <<"s256">>, <<"sha512">> => <<"s512">>}}},
        <<"/api/v1/database/list">> => #{body => #{
            <<"databases">> => [#{
                <<"base">> => <<"vpn_ip_extended">>, <<"name">> => <<"VPN IP Extended">>,
                <<"summary">> => <<"extended rows">>,
                <<"standing">> => <<"licensed">>, <<"in_term">> => true,
                <<"license_type">> => <<"standard">>,
                <<"starts">> => <<"2026-01-01T00:00:00.000Z">>, <<"expires">> => null,
                <<"renews_at">> => null, <<"notice_due_at">> => null, <<"open">> => false,
                <<"versions">> => [#{<<"id">> => <<"vpn_ip_extended_v1">>, <<"version">> => 1,
                                     <<"formats">> => [#{<<"format">> => <<"mmdb">>,
                                                         <<"bytes">> => 42}]}]}]}},
        <<"/api/v1/database/downloads">> => #{body => #{
            <<"downloads">> => [#{<<"dataset_id">> => <<"vpn_ip_extended_v1">>, <<"format">> => <<"mmdb">>,
                                  <<"outcome">> => <<"ok">>, <<"sample">> => false, <<"open">> => false,
                                  <<"bytes">> => 42, <<"http_status">> => 200, <<"apikey_id">> => null,
                                  <<"client_ip">> => null, <<"user_agent">> => null,
                                  <<"created">> => <<"2026-10-01T00:00:00Z">>}]}},
        <<"/api/v1/database/metadata">> => #{body => #{
            <<"id">> => <<"vpn_ip_extended_v1">>, <<"entries">> => 42,
            <<"updated">> => <<"2026-10-01">>, <<"schema">> => #{}}}
    }),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), api_key => <<"k">>}),

    {ok, Sums} = vpndetection:database_checksums(Client, <<"vpn_ip_extended_v1">>, mmdb),
    ?assertEqual(#{<<"md5">> => <<"m">>, <<"sha1">> => <<"s1">>,
                   <<"sha256">> => <<"s256">>, <<"sha512">> => <<"s512">>}, Sums),
    ?assertEqual({ok, <<"s256">>}, maps:find(<<"sha256">>, Sums)),

    %% A license covers a FAMILY, and the ID a download takes lives one level down
    %% under `versions'. The spec used to claim the family carried an `id' and a
    %% `formats' of its own, so a caller who believed it had no way to name a
    %% downloadable dataset at all.
    {ok, [Family]} = vpndetection:database_list(Client),
    ?assertEqual(<<"vpn_ip_extended">>, maps:get(<<"base">>, Family)),
    ?assertEqual(error, maps:find(<<"id">>, Family)),
    ?assertEqual([<<"vpn_ip_extended_v1">>],
                 [maps:get(<<"id">>, V) || V <- maps:get(<<"versions">>, Family)]),
    {ok, [Download]} = vpndetection:database_downloads(Client),
    ?assertEqual(<<"vpn_ip_extended_v1">>, maps:get(<<"dataset_id">>, Download)),
    {ok, Metadata} = vpndetection:database_metadata(Client, <<"vpn_ip_extended_v1">>),
    ?assertEqual(<<"vpn_ip_extended_v1">>, maps:get(<<"id">>, Metadata)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% The limit asked for is the one on the wire, and none goes out unless asked for,
%% so the default and the clamp stay the server's to change.
the_downloads_limit_reaches_the_query_string_only_when_asked_for_test() ->
    Stub = vpndetection_stub:start(#{<<"/api/v1/database/downloads">> =>
        #{body => #{<<"downloads">> => []}}}),
    Http = vpndetection_stub:http(Stub),
    Parent = self(),
    Recording = fun(#{url := Url} = Request) ->
        Parent ! {requested, Url},
        Http(Request)
    end,
    Client = vpndetection:new(#{http => Recording, api_key => <<"k">>, cache => false}),

    {ok, []} = vpndetection:database_downloads(Client, #{limit => 7}),
    {ok, []} = vpndetection:database_downloads(Client),
    {ok, []} = vpndetection:database_downloads(Client, #{timeout_ms => 5000}),

    ?assertEqual([{<<"/api/v1/database/downloads">>, [{<<"limit">>, <<"7">>}]},
                  {<<"/api/v1/database/downloads">>, []},
                  {<<"/api/v1/database/downloads">>, []}],
                 [path_and_query(Url) || Url <- requested([])]),
    vpndetection_stub:stop(Stub).

%% The download endpoint answers 302 to object storage. Following it would pull a
%% dataset that runs to gigabytes into one binary, so the origin here promises
%% five of them and the assertion is that nobody ever asked for it.
the_download_redirect_is_returned_and_never_followed_test_() ->
    {timeout, 60, fun() ->
        Origin = vpndetection_origin:start(#{}),
        Base = vpndetection_origin:base_url(Origin),
        Client = vpndetection:new(#{base_url => Base, api_key => <<"k">>, cache => false,
                                    timeout_ms => 3000, retries => 0}),

        %% The origin points its redirect at the file the requested ID names, and
        %% `huge' is the one that announces five gigabytes and then stalls.
        {ok, Url} = vpndetection:database_download_url(Client, <<"huge">>, mmdb),

        ?assertEqual(<<Base/binary, "/huge">>, Url),
        ?assertEqual(0, vpndetection_origin:hits(Origin, <<"/huge">>)),
        vpndetection_origin:stop(Origin)
    end}.

two_clients_never_share_a_cached_answer_test() ->
    Stub = vpndetection_stub:start(routes([<<"1.1.1.1">>])),
    A = vpndetection:new(#{http => vpndetection_stub:http(Stub), api_key => <<"key-a">>}),
    B = vpndetection:new(#{http => vpndetection_stub:http(Stub), api_key => <<"key-b">>}),

    {ok, _} = vpndetection:lookup(A, <<"1.1.1.1">>),
    {ok, _} = vpndetection:lookup(B, <<"1.1.1.1">>),

    %% Two keys can be on different plans and so entitled to different fields; a
    %% shared cache would serve one of them the other's shape.
    ?assertEqual(2, vpndetection_stub:calls(Stub)),
    vpndetection:close(A),
    vpndetection:close(B),
    vpndetection_stub:stop(Stub).

caching_can_be_turned_off_test() ->
    Stub = vpndetection_stub:start(routes([<<"1.1.1.1">>])),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false}),

    {ok, _} = vpndetection:lookup(Client, <<"1.1.1.1">>),
    {ok, _} = vpndetection:lookup(Client, <<"1.1.1.1">>),

    ?assertEqual(2, vpndetection_stub:calls(Stub)),
    vpndetection_stub:stop(Stub).

a_cached_answer_expires_test() ->
    Stub = vpndetection_stub:start(routes([<<"1.1.1.1">>])),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => #{ttl_ms => 50}}),

    {ok, _} = vpndetection:lookup(Client, <<"1.1.1.1">>),
    {ok, _} = vpndetection:lookup(Client, <<"1.1.1.1">>),
    ?assertEqual(1, vpndetection_stub:calls(Stub)),

    timer:sleep(80),
    {ok, _} = vpndetection:lookup(Client, <<"1.1.1.1">>),
    ?assertEqual(2, vpndetection_stub:calls(Stub)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

the_cache_evicts_the_least_recently_used_entry_test() ->
    Addrs = [<<"9.9.9.1">>, <<"9.9.9.2">>, <<"9.9.9.3">>],
    Stub = vpndetection_stub:start(routes(Addrs)),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => #{max => 2}}),

    {ok, _} = vpndetection:lookup(Client, <<"9.9.9.1">>),
    {ok, _} = vpndetection:lookup(Client, <<"9.9.9.2">>),
    {ok, _} = vpndetection:lookup(Client, <<"9.9.9.1">>),
    {ok, _} = vpndetection:lookup(Client, <<"9.9.9.3">>),
    ?assertEqual(3, vpndetection_stub:calls(Stub)),

    %% 9.9.9.2 was the least recently used when 9.9.9.3 arrived, so it is the one
    %% that had to be fetched again; 9.9.9.1 is still held.
    {ok, _} = vpndetection:lookup(Client, <<"9.9.9.1">>),
    ?assertEqual(3, vpndetection_stub:calls(Stub)),
    {ok, _} = vpndetection:lookup(Client, <<"9.9.9.2">>),
    ?assertEqual(4, vpndetection_stub:calls(Stub)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

errors_are_never_cached_test() ->
    Stub = vpndetection_stub:start(#{<<"1.1.1.1">> => #{status => 500,
                                                        body => #{<<"error">> => <<"lookup failed">>}}}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 0}),

    {error, _} = vpndetection:lookup(Client, <<"1.1.1.1">>),
    {error, _} = vpndetection:lookup(Client, <<"1.1.1.1">>),

    ?assertEqual(2, vpndetection_stub:calls(Stub)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% Decoding a server-supplied key straight to an atom is how an Erlang client
%% gets taken down by a response it does not control: the atom table is capped
%% and never collected. The dataset metadata carries arbitrary keys, so this is
%% not hypothetical.
a_response_full_of_unknown_keys_mints_no_atoms_test() ->
    Client = vpndetection:new(#{cache => false, http => fun(#{url := Url}) ->
        Ip = lists:last(binary:split(Url, <<"/">>, [global])),
        {ok, #{status => 200, headers => [], body => iolist_to_binary(json:encode(
            #{<<"ip">> => Ip, <<"is_vpn">> => false,
              <<"surprise_", Ip/binary>> => #{<<"nested_", Ip/binary>> => 1}}))}}
    end}),
    {ok, _} = vpndetection:lookup(Client, <<"9.9.9.1">>),

    Before = erlang:system_info(atom_count),
    [{ok, _} = vpndetection:lookup(Client, <<"9.9.9.", (integer_to_binary(N))/binary>>)
     || N <- lists:seq(100, 160)],
    ?assertEqual(Before, erlang:system_info(atom_count)).

%% httpc acts on a 503's `Retry-After' itself unless told not to, and from OTP 28.4
%% waits out any value first, so each attempt would run to its 2 s timeout and fail
%% as `network'. Three characters, because OTP 27's httpc loops on one or two in a
%% way no client option stops, and leaves a longer value to the client.
a_503_carrying_retry_after_reaches_the_retry_policy_test_() ->
    {timeout, 60, fun() ->
        Origin = vpndetection_origin:start(#{unavailable => <<"100">>}),
        Client = vpndetection:new(#{base_url => vpndetection_origin:base_url(Origin), api_key => <<"k">>,
                                    retries => 2, timeout_ms => 2000}),
        Calls = [{<<"/api/v1/database/list">>, fun() -> vpndetection:database_list(Client) end},
                 {<<"/unavailable">>, fun() ->
                     vpndetection:database_download_bytes(Client, <<"unavailable">>, mmdb)
                 end}],
        [begin
             {Micros, Answer} = timer:tc(Call),
             ?assertEqual({Path, 3}, {Path, vpndetection_origin:hits(Origin, Path)}),
             ?assertMatch({Path, {error, #{kind := server_error, status := 503}}}, {Path, Answer}),
             ?assertEqual({Path, within}, {Path, within(Micros div 1000, {0, 1500})})
         end || {Path, Call} <- Calls],
        vpndetection_origin:stop(Origin)
    end}.

a_transport_failure_is_an_error_not_a_crash_test() ->
    Client = vpndetection:new(#{base_url => <<"http://127.0.0.1:1">>, cache => false,
                                retries => 0, timeout_ms => 2000}),
    ?assertMatch({error, #{kind := network, retryable := true}},
                 vpndetection:lookup(Client, <<"1.1.1.1">>)).

%% The per-call bound is set BELOW the client's against an origin that stalls
%% past both, so a call that ignored it would wait out the client's bound
%% instead, and the elapsed time says which one fired.
a_per_call_timeout_below_the_clients_is_the_one_that_fires_test_() ->
    {timeout, 60, fun() ->
        Origin = vpndetection_origin:start(#{delay_ms => 8000}),
        Client = vpndetection:new(#{base_url => vpndetection_origin:base_url(Origin),
                                    cache => false, retries => 0, timeout_ms => 4000}),
        PerCall = #{timeout_ms => 300},
        Calls = [
            {lookup, fun() -> vpndetection:lookup(Client, <<"1.1.1.1">>, PerCall) end},
            {my_ip, fun() -> vpndetection:my_ip(Client, PerCall) end},
            {my_entitlement, fun() -> vpndetection:my_entitlement(Client, PerCall) end},
            {lookup_batch, fun() ->
                maps:get(<<"1.1.1.1">>, vpndetection:lookup_batch(Client, [<<"1.1.1.1">>], PerCall))
            end}
        ],

        [begin
             {Micros, Answer} = timer:tc(Call),
             ?assertMatch({Name, {error, #{kind := network, retryable := true}}}, {Name, Answer}),
             ?assertEqual({Name, fired_within_2s}, {Name, elapsed(Micros, 2000000)})
         end || {Name, Call} <- Calls],
        vpndetection_origin:stop(Origin)
    end}.

%% No cap on what one call accepts: chunking to the endpoint's 1000 is the
%% client's job, so 2,500 addresses are three requests rather than an error.
a_batch_of_2500_addresses_is_three_requests_and_one_answer_each_test() ->
    Addrs = [addr(N) || N <- lists:seq(0, 2499)],
    Stub = vpndetection_stub:start(routes(Addrs)),
    Http = vpndetection_stub:http(Stub),
    Parent = self(),
    Recording = fun(#{method := Method, url := Url} = Request) ->
        Ips = maps:get(<<"ips">>, json:decode(maps:get(body, Request, <<"{}">>)), []),
        Parent ! {sent, Method, maps:get(path, uri_string:parse(Url)), length(Ips)},
        Http(Request)
    end,
    Client = vpndetection:new(#{http => Recording, cache => false}),

    Got = vpndetection:lookup_batch(Client, Addrs),

    ?assertEqual([{post, <<"/batch">>, 500}, {post, <<"/batch">>, 1000}, {post, <<"/batch">>, 1000}],
                 lists:sort(sent([]))),
    ?assertEqual(2500, map_size(Got)),
    [?assertMatch({ok, #{ip := Ip}}, maps:get(Ip, Got)) || Ip <- Addrs],
    vpndetection_stub:stop(Stub).

%% A dispatcher that may run nothing waits for ever, so a concurrency below 1 is
%% refused before any request, for every address it was given, and a client's
%% where it is built, as its retries and timeout are.
a_batch_concurrency_below_one_is_refused_before_any_request_test() ->
    Stub = vpndetection_stub:start(#{}),
    Http = vpndetection_stub:http(Stub),
    Client = vpndetection:new(#{http => Http, cache => false}),
    Ips = [<<"9.9.9.9">>, <<"10.0.0.1">>],

    [?assertEqual({Limit, lists:sort(Ips), [bad_request, bad_request]},
                  {Limit, lists:sort(maps:keys(Got)), [Kind || {error, #{kind := Kind}} <- maps:values(Got)]})
     || Limit <- [0, -1, 1.5],
        Got <- [vpndetection:lookup_batch(Client, Ips, #{concurrency => Limit})]],
    [?assertError({badarg, {concurrency, Limit}},
                  vpndetection:new(#{http => Http, cache => false, concurrency => Limit}))
     || Limit <- [0, -1, 1.5, 2.0, nan, infinity, <<"2">>, "2", make_ref()]],
    [?assertMatch(#{concurrency := Limit},
                  vpndetection:new(#{http => Http, cache => false, concurrency => Limit}))
     || Limit <- [1, 64]],
    ?assertEqual(0, vpndetection_stub:calls(Stub)),
    vpndetection_stub:stop(Stub).

%% The bound must cover the BODY: one that stops at the response head lets a body
%% stalled after its headers run for as long as the server likes.
a_body_stalled_after_its_headers_is_bounded_test_() ->
    {timeout, 60, fun() -> assert_body_bounded({stall, 8000}) end}.

%% A byte every 20 ms never leaves one read waiting long, so only a bound on the
%% whole attempt ends it.
a_body_trickled_a_byte_at_a_time_is_bounded_test_() ->
    {timeout, 60, fun() -> assert_body_bounded({trickle, 20}) end}.

%% The runtime lists are written by hand, so each is pinned to the committed spec
%% in BOTH directions: a value the spec gains or drops fails here on the re-pin.
the_exported_vocabularies_are_the_pinned_specs_test() ->
    ?assertEqual(lists:sort(spec_enum(<<"    DatabaseFormat:">>)),
                 lists:sort([atom_to_binary(F) || F <- vpndetection:database_formats()])),
    ?assertEqual(lists:sort(spec_enum(<<"    Standing:">>)), lists:sort(vpndetection:standings())),
    ?assertEqual(lists:sort(spec_license_types()), lists:sort(vpndetection:license_types())).

%% `format()' checks nothing once compiled, so an atom from a flag or a config
%% file has to be refused at runtime, before it costs a request.
an_unpublished_format_is_refused_before_any_request_test() ->
    Stub = vpndetection_stub:start(#{}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false}),
    Dir = list_to_binary(os:getenv("TMPDIR", "/tmp")),
    Path = <<Dir/binary, "/vpndetection-", (integer_to_binary(erlang:unique_integer([positive])))/binary,
             "-refused.mmdb">>,
    Calls = [
        fun(F) -> vpndetection:database_checksums(Client, <<"vpn_ip_v1">>, F) end,
        fun(F) -> vpndetection:database_download_url(Client, <<"vpn_ip_v1">>, F) end,
        fun(F) -> vpndetection:database_download(Client, <<"vpn_ip_v1">>, F, Path) end,
        fun(F) -> vpndetection:database_download_bytes(Client, <<"vpn_ip_v1">>, F) end
    ],

    [?assertMatch({Format, {error, #{kind := bad_request, retryable := false}}},
                  {Format, Call(Format)})
     || Format <- [zip, 'MMDB', <<"mmdb">>, "csvgz"], Call <- Calls],
    ?assertEqual(0, vpndetection_stub:calls(Stub)),
    vpndetection_stub:stop(Stub).

%% The runtime list is written by hand, so it is pinned to the committed spec: a
%% format the spec gains fails here on the re-pin rather than being refused.
every_format_the_pinned_spec_publishes_is_accepted_test() ->
    Published = spec_formats(),
    ?assertNotEqual([], Published),
    Stub = vpndetection_stub:start(#{<<"/api/v1/database/download">> =>
        #{status => 302, headers => #{<<"Location">> => <<"https://storage.example/f">>}}}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false}),

    [?assertEqual({Format, {ok, <<"https://storage.example/f">>}},
                  {Format, vpndetection:database_download_url(Client, <<"vpn_ip_v1">>,
                                                              binary_to_atom(Format))})
     || Format <- Published],
    ?assertEqual(length(Published), vpndetection_stub:calls(Stub)),
    vpndetection_stub:stop(Stub).

%% Each call's own bound (300 ms) fires first, then a call with no override waits
%% for the client's (1 s), and the elapsed time says which one fired.
assert_body_bounded(Pace) ->
    Origin = vpndetection_origin:start(#{body_pace => Pace}),
    Client = vpndetection:new(#{base_url => vpndetection_origin:base_url(Origin),
                                cache => false, retries => 0, timeout_ms => 1000}),
    PerCall = #{timeout_ms => 300},
    Calls = [
        {lookup, {250, 900}, fun() -> vpndetection:lookup(Client, <<"1.1.1.1">>, PerCall) end},
        {lookup_batch, {250, 900}, fun() ->
            maps:get(<<"1.1.1.1">>, vpndetection:lookup_batch(Client, [<<"1.1.1.1">>], PerCall))
        end},
        {oauth_exchange, {250, 900}, fun() ->
            vpndetection:oauth_exchange_device_code(Client, <<"cli">>, <<"mo_dc_x">>, PerCall)
        end},
        {database_downloads, {250, 900}, fun() -> vpndetection:database_downloads(Client, PerCall) end},
        {my_entitlement, {900, 2500}, fun() -> vpndetection:my_entitlement(Client) end},
        {database_list, {900, 2500}, fun() -> vpndetection:database_list(Client) end},
        {database_downloads_default, {900, 2500}, fun() -> vpndetection:database_downloads(Client) end},
        {oauth_metadata, {900, 2500}, fun() -> vpndetection:oauth_metadata(Client) end}
    ],
    [begin
         {Micros, Answer} = timer:tc(Call),
         ?assertMatch({Name, {error, #{kind := network, retryable := true}}}, {Name, Answer}),
         Ms = Micros div 1000,
         ?assertEqual({Name, within, Window}, {Name, within(Ms, Window), Window})
     end || {Name, Window, Call} <- Calls],
    vpndetection_origin:stop(Origin).

within(Ms, {Low, High}) when Ms >= Low, Ms < High -> within;
within(Ms, _Window) -> {took_ms, Ms}.

elapsed(Micros, Limit) when Micros < Limit -> fired_within_2s;
elapsed(Micros, _Limit) -> {took_us, Micros}.

sent(Acc) ->
    receive
        {sent, Method, Path, Size} -> sent([{Method, Path, Size} | Acc])
    after 0 ->
        Acc
    end.

requested(Acc) ->
    receive
        {requested, Url} -> requested([Url | Acc])
    after 0 ->
        lists:reverse(Acc)
    end.

path_and_query(Url) ->
    Parsed = uri_string:parse(Url),
    {maps:get(path, Parsed), uri_string:dissect_query(maps:get(query, Parsed, <<>>))}.

%% The `DatabaseFormat' enum, read by line because OTP ships no YAML parser. The
%% schema's body is every line indented past its name, so another schema's enum
%% cannot be read in its place.
spec_formats() ->
    spec_enum(<<"    DatabaseFormat:">>).

spec_enum(SchemaLine) ->
    [_ | Rest] = lists:dropwhile(fun(Line) -> Line =/= SchemaLine end, spec_lines()),
    Schema = lists:takewhile(fun(Line) -> binary:match(Line, <<"      ">>) =:= {0, 6} end, Rest),
    [Value || <<"        - ", Value/binary>> <- Schema].

%% `license_type' is an inline enum on the family, nullable, so `null' is not one
%% of its values.
spec_license_types() ->
    [_ | Rest] = lists:dropwhile(fun(Line) -> Line =/= <<"        license_type:">> end, spec_lines()),
    Property = lists:takewhile(fun(Line) -> binary:match(Line, <<"          ">>) =:= {0, 10} end, Rest),
    [Value || <<"            - ", Value/binary>> <- Property, Value =/= <<"null">>].

spec_lines() ->
    {ok, Yaml} = file:read_file("spec/openapi.yaml"),
    binary:split(Yaml, <<"\n">>, [global]).

addr(N) ->
    list_to_binary(io_lib:format("9.~b.~b.~b", [1 + N div 65536, (N div 256) rem 256, N rem 256])).

routes(Addrs) ->
    maps:from_list([{Ip, #{body => #{<<"ip">> => Ip, <<"is_vpn">> => false}}} || Ip <- Addrs]).

account_body() ->
    #{<<"org_id">> => <<"85bb51e4-2eb6-4a31-8e4d-02ba8b98fe61">>,
      <<"apikey">> => #{<<"id">> => <<"0ab424cc-7619-4dad-b027-afacdc2cedb0">>,
                        <<"expires">> => null,
                        <<"allowed_cidrs">> => []},
      <<"plan">> => #{<<"key">> => <<"max">>, <<"name">> => <<"Max">>, <<"tier">> => <<"max">>},
      <<"usage">> => #{<<"requests">> => 580,
                       <<"quota">> => 5000000,
                       <<"hard_limit">> => null,
                       <<"window_start">> => <<"2026-09-04T07:00:00Z">>,
                       <<"window_end">> => <<"2026-10-04T07:00:00Z">>}}.

my_ip_classifies_the_calling_address_test() ->
    Stub = vpndetection_stub:start(#{<<"/myip">> =>
        #{body => #{<<"ip">> => <<"45.83.91.1">>, <<"is_vpn">> => true}}}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub)}),

    {ok, Result} = vpndetection:my_ip(Client),

    ?assertEqual(<<"45.83.91.1">>, maps:get(ip, Result)),
    ?assertEqual(true, maps:get(is_vpn, Result)),
    vpndetection_stub:stop(Stub).

%% The cache is keyed by address, and which address this is IS the question.
my_ip_is_not_cached_test() ->
    Stub = vpndetection_stub:start(#{<<"/myip">> =>
        #{body => #{<<"ip">> => <<"45.83.91.1">>, <<"is_vpn">> => true}}}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub)}),

    {ok, _} = vpndetection:my_ip(Client),
    {ok, _} = vpndetection:my_ip(Client),

    ?assertEqual(2, vpndetection_stub:calls(Stub)),
    vpndetection_stub:stop(Stub).

my_entitlement_reports_the_plan_and_the_usage_test() ->
    Stub = vpndetection_stub:start(#{<<"/api/v1/entitlement">> => #{body => account_body()}}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub)}),

    {ok, Account} = vpndetection:my_entitlement(Client),

    ?assertEqual(<<"max">>, maps:get(<<"key">>, maps:get(<<"plan">>, Account))),
    ?assertEqual(<<"max">>, maps:get(<<"tier">>, maps:get(<<"plan">>, Account))),
    Usage = maps:get(<<"usage">>, Account),
    ?assertEqual(580, maps:get(<<"requests">>, Usage)),
    ?assertEqual(5000000, maps:get(<<"quota">>, Usage)),
    %% null means NEVER stop, which is not the same as a limit of zero.
    ?assertEqual(null, maps:get(<<"hard_limit">>, Usage)),
    ?assertEqual([], maps:get(<<"allowed_cidrs">>, maps:get(<<"apikey">>, Account))),
    vpndetection_stub:stop(Stub).

%% The whole point is what has been spent.
my_entitlement_is_not_cached_test() ->
    Stub = vpndetection_stub:start(#{<<"/api/v1/entitlement">> => #{body => account_body()}}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub)}),

    {ok, _} = vpndetection:my_entitlement(Client),
    {ok, _} = vpndetection:my_entitlement(Client),

    ?assertEqual(2, vpndetection_stub:calls(Stub)),
    vpndetection_stub:stop(Stub).

%% Unlike a lookup there is no useful unauthenticated answer.
my_entitlement_surfaces_an_unauthorized_key_test() ->
    Stub = vpndetection_stub:start(#{<<"/api/v1/entitlement">> =>
        #{status => 401, body => #{<<"error">> => <<"invalid API key">>}}}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 0}),

    ?assertMatch({error, #{kind := unauthorized}}, vpndetection:my_entitlement(Client)),
    vpndetection_stub:stop(Stub).

-define(INVALID_TIMEOUTS, [0, -1, 1.5, foo, 4294967296, 1 bsl 64]).

%% httpc fails every call at once on zero, runs one with no bound on a value it
%% ignores, and raises past 2^32 - 1 ms, so none of them may build a client.
a_timeout_out_of_range_is_refused_by_new_test() ->
    [?assertError({badarg, {timeout_ms, V}}, vpndetection:new(#{timeout_ms => V, cache => false}))
     || V <- ?INVALID_TIMEOUTS],
    [?assertMatch(#{timeout_ms := V}, vpndetection:new(#{timeout_ms => V, cache => false}))
     || V <- [1, 4294967295, infinity]].

%% Every path appended starts with `/', so a slash left on the base URL doubles
%% into `//...', which is another path, and a second or third doubles too.
a_trailing_slash_on_the_base_url_never_doubles_into_the_path_test_() ->
    [{"base_url ending " ++ lists:duplicate(N, $/), fun() -> assert_slashes_dropped(N) end}
     || N <- [1, 2, 3]].

assert_slashes_dropped(N) ->
    Parent = self(),
    Recording = fun(#{url := Url}) ->
        Parent ! {slash_requested, Url},
        {ok, #{status => 404, headers => [], body => <<"{}">>}}
    end,
    Base = <<"https://h.example">>,
    Client = vpndetection:new(#{base_url => <<Base/binary, (binary:copy(<<"/">>, N))/binary>>,
                                http => Recording, cache => false}),

    _ = vpndetection:lookup(Client, <<"8.8.8.8">>),
    _ = vpndetection:database_downloads(Client),
    _ = vpndetection:oauth_metadata(Client),
    _ = vpndetection:oauth_device_authorization(Client, <<"cli">>),

    ?assertEqual([<<Base/binary, "/8.8.8.8">>,
                  <<Base/binary, "/api/v1/database/downloads">>,
                  <<Base/binary, "/.well-known/oauth-authorization-server">>,
                  <<Base/binary, "/oauth/device_authorization">>],
                 slash_requested([])).

slash_requested(Acc) ->
    receive
        {slash_requested, Url} -> slash_requested([Url | Acc])
    after 0 ->
        lists:reverse(Acc)
    end.

%% A per-call bound httpc cannot wait on is refused as well, before it costs a
%% request, on every call that takes one.
a_per_call_timeout_out_of_range_is_refused_before_any_request_test() ->
    Stub = vpndetection_stub:start(routes([<<"1.1.1.1">>])),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false}),
    Calls = [
        {lookup, fun(O) -> vpndetection:lookup(Client, <<"1.1.1.1">>, O) end},
        {my_ip, fun(O) -> vpndetection:my_ip(Client, O) end},
        {my_entitlement, fun(O) -> vpndetection:my_entitlement(Client, O) end},
        {database_downloads, fun(O) -> vpndetection:database_downloads(Client, O) end},
        {lookup_batch, fun(O) ->
            #{<<"1.1.1.1">> := Answer} = vpndetection:lookup_batch(Client, [<<"1.1.1.1">>], O),
            Answer
        end}
    ],
    [?assertMatch({Name, V, {error, #{kind := bad_request, retryable := false}}},
                  {Name, V, Call(#{timeout_ms => V})})
     || {Name, Call} <- Calls, V <- ?INVALID_TIMEOUTS],
    ?assertEqual(0, vpndetection_stub:calls(Stub)),
    vpndetection_stub:stop(Stub).

%% Waited out as given, each of these would hold the call for weeks or for ever;
%% past ~24.8 days the client's own backoff is used instead, still a throttle.
a_retry_after_past_the_bound_is_waited_out_on_the_backoff_test_() ->
    [{binary_to_list(RetryAfter), fun() -> assert_backoff_used(RetryAfter) end}
     || RetryAfter <- [<<"2147484">>, <<"9223372036854775807">>, <<"Fri, 31 Dec 9999 23:59:59 GMT">>]].

%% The first answer throttles and the second serves. The call runs in a process
%% killed after 3 s, so a wait as long as the header fails rather than hangs.
assert_backoff_used(RetryAfter) ->
    Served = counters:new(1, []),
    Http = fun(_Request) ->
        counters:add(Served, 1, 1),
        case counters:get(Served, 1) of
            1 -> {ok, #{status => 429, headers => [{<<"retry-after">>, RetryAfter}], body => <<>>}};
            _ -> {ok, #{status => 200, headers => [], body => <<"{\"downloads\":[]}">>}}
        end
    end,
    Client = vpndetection:new(#{api_key => <<"k">>, retries => 1, http => Http, cache => false}),
    Parent = self(),
    Caller = spawn(fun() -> Parent ! {self(), vpndetection:database_downloads(Client)} end),

    Answer = receive
        {Caller, Result} -> Result
    after 3000 ->
        exit(Caller, kill),
        still_waiting_after_3s
    end,

    ?assertEqual({{ok, []}, 2}, {Answer, counters:get(Served, 1)}).

%% A blank key is what an unset secret interpolates to, `false' what
%% `os:getenv/1' answers for an unset variable, and `nil' what Elixir's
%% `System.get_env/1' does; `Bearer' with a blank behind it reads as a wrong key
%% rather than as none.
a_blank_or_unset_key_sends_no_authorization_header_test() ->
    [?assertEqual({Key, false}, {Key, lists:keyfind(<<"authorization">>, 1, headers_sent(Key))})
     || Key <- [<<"   ">>, <<"\t">>, " \r\n ", "", <<>>, false, nil]].

%% `inet:peername/1' and Cowboy's `peer' give an address as a tuple, which
%% crashed `lookup/2' with `function_clause' until 3.6.0.
an_address_given_as_a_tuple_is_looked_up_as_its_text_test() ->
    Parent = self(),
    Http = fun(#{url := Url}) ->
        Parent ! {url, Url},
        Ip = uri_string:percent_decode(lists:last(binary:split(Url, <<"/">>, [global]))),
        {ok, #{status => 200, headers => [],
               body => <<"{\"ip\":\"", Ip/binary, "\",\"is_vpn\":false}">>}}
    end,
    Client = vpndetection:new(#{http => Http, cache => false}),
    Sent = fun() -> receive {url, Url} -> uri_string:percent_decode(lists:last(binary:split(Url, <<"/">>, [global])))
                    after 1000 -> nothing_sent end end,
    {ok, _} = vpndetection:lookup(Client, {45, 83, 91, 1}),
    ?assertEqual(<<"45.83.91.1">>, Sent()),
    {ok, _} = vpndetection:lookup(Client, {16#2606, 16#4700, 16#4700, 0, 0, 0, 0, 16#1111}),
    ?assertEqual(<<"2606:4700:4700::1111">>, Sent()),
    %% A bogon tuple is answered locally, as its text is.
    {ok, Bogon} = vpndetection:lookup(Client, {10, 0, 0, 1}),
    ?assertEqual(<<"10.0.0.1">>, maps:get(ip, Bogon)),
    ?assertEqual(nothing_sent, Sent()),
    ?assertEqual([<<"10.0.0.1">>, <<"45.83.91.1">>],
                 lists:sort(maps:keys(vpndetection:lookup_batch(Client, [{45, 83, 91, 1}, {10, 0, 0, 1}])))),
    [?assertError({badarg, {ip, Bad}}, vpndetection:lookup(Client, Bad))
     || Bad <- [{1, 2, 3}, {256, 0, 0, 1}, {-1, 0, 0, 1}]].

%% A linked process ends with an exiting owner only on an abnormal exit, so a
%% client built per request in a plain process leaked its cache and two ETS
%% tables every time until 3.6.0.
a_cache_ends_with_the_process_that_built_it_test() ->
    Parent = self(),
    [begin
         Owner = spawn(fun() ->
             Parent ! {client, vpndetection:new(#{http => fun(_) -> {error, unused} end})},
             receive go -> exit(Reason) end
         end),
         Client = receive {client, C} -> C after 1000 -> error(no_client) end,
         #{cache := #{pid := Cache}} = Client,
         Monitor = erlang:monitor(process, Cache),
         Owner ! go,
         ?assertEqual({Reason, down}, {Reason, receive {'DOWN', Monitor, process, Cache, _} -> down
                                                after 1000 -> still_running end})
     end || Reason <- [normal, shutdown, kill]].

%% A key read from a file ends with a newline; the blanks around a key are no
%% part of it.
a_key_is_sent_without_the_blanks_around_it_test() ->
    [?assertEqual({Key, {<<"authorization">>, <<"Bearer sekrit">>}},
                  {Key, lists:keyfind(<<"authorization">>, 1, headers_sent(Key))})
     || Key <- [<<"sekrit\n">>, "sekrit\r\n", <<" \tsekrit ">>]].

%% httpc writes a header value out as it is given, so a control character inside
%% the key reached the wire, and a CR LF started a header of its own.
a_key_holding_a_control_character_is_refused_by_new_test() ->
    [?assertError({badarg, {api_key, control_character}},
                  vpndetection:new(#{api_key => Key, cache => false, http => fun(_) -> error(sent) end}))
     || Key <- [<<"sekrit\r\nx-injected: 1">>, "sek\nrit", <<"sek", 1, "rit">>, <<"sek", 0, "rit">>,
                <<"sekrit", 127>>, <<"sek\trit">>]].

headers_sent(Key) ->
    Parent = self(),
    Http = fun(#{headers := Headers}) ->
        Parent ! {headers_sent, Headers},
        {ok, #{status => 200, headers => [], body => <<"{\"ip\":\"1.1.1.1\",\"is_vpn\":false}">>}}
    end,
    {ok, _} = vpndetection:lookup(vpndetection:new(#{api_key => Key, http => Http, cache => false}),
                                  <<"1.1.1.1">>),
    receive {headers_sent, Headers} -> Headers after 1000 -> error(nothing_sent) end.

%% Erlang orders every atom above every number, so `infinity' retried an outage
%% for ever; a call refuses one before any request, as it refuses a bad timeout.
a_retries_that_is_not_a_count_is_refused_test() ->
    Invalid = [infinity, -1, 1.5, foo, "2"],
    [?assertError({badarg, {retries, V}}, vpndetection:new(#{retries => V, cache => false})) || V <- Invalid],
    [?assertMatch(#{retries := V}, vpndetection:new(#{retries => V, cache => false})) || V <- [0, 5]],

    Stub = vpndetection_stub:start(routes([<<"1.1.1.1">>])),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false}),
    Calls = [
        {lookup, fun(O) -> vpndetection:lookup(Client, <<"1.1.1.1">>, O) end},
        {my_ip, fun(O) -> vpndetection:my_ip(Client, O) end},
        {my_entitlement, fun(O) -> vpndetection:my_entitlement(Client, O) end},
        {lookup_batch, fun(O) ->
            #{<<"1.1.1.1">> := Answer} = vpndetection:lookup_batch(Client, [<<"1.1.1.1">>], O),
            Answer
        end}
    ],
    [?assertMatch({Name, V, {error, #{kind := bad_request, retryable := false}}},
                  {Name, V, Call(#{retries => V})})
     || {Name, Call} <- Calls, V <- Invalid],
    ?assertEqual(0, vpndetection_stub:calls(Stub)),
    vpndetection_stub:stop(Stub).

%% A library is seldom started, so the version has to come from loading it.
the_client_names_itself_and_this_release_test() ->
    _ = application:unload(vpndetection),
    Agent = lists:keyfind(<<"user-agent">>, 1, headers_sent(<<"k">>)),
    {ok, Vsn} = application:get_key(vpndetection, vsn),
    ?assertEqual({<<"user-agent">>, iolist_to_binary(["vpndetection-erlang/", Vsn])}, Agent).

%% A proxy's HTML page, a cut-off body, `null' or an object without what a call
%% returns is the server's failure, not an answer: a retried server_error
%% carrying the status, as any outage is.
a_2xx_the_call_cannot_read_is_a_retried_server_error_test_() ->
    Unreadable = [<<"<html>gateway</html>">>, <<"{\"ip\":">>, <<>>, <<"null">>, <<"[]">>, <<"\"ip\"">>,
                  <<"{}">>],
    Calls = [{"lookup", fun(C) -> vpndetection:lookup(C, <<"1.1.1.1">>) end},
             {"my_ip", fun vpndetection:my_ip/1},
             {"my_entitlement", fun vpndetection:my_entitlement/1},
             {"database_list", fun vpndetection:database_list/1},
             {"database_metadata", fun(C) -> vpndetection:database_metadata(C, <<"vpn_ip_v1">>) end},
             {"database_checksums", fun(C) -> vpndetection:database_checksums(C, <<"vpn_ip_v1">>, mmdb) end},
             {"database_downloads", fun vpndetection:database_downloads/1},
             {"lookup_batch", fun(C) ->
                 #{<<"1.1.1.1">> := One, <<"2.2.2.2">> := Two} =
                     vpndetection:lookup_batch(C, [<<"1.1.1.1">>, <<"2.2.2.2">>]),
                 ?assertEqual(One, Two),
                 One
             end}],
    WrongTypes = [{"lookup", <<"{\"is_vpn\":false}">>}, {"lookup", <<"{\"ip\":null,\"is_vpn\":false}">>},
                  {"my_entitlement", <<"{\"org_id\":\"o\",\"apikey\":{},\"plan\":{}}">>},
                  {"database_list", <<"{\"databases\":{}}">>}, {"database_list", <<"{\"databases\":null}">>},
                  {"database_list", <<"{\"databases\":[1]}">>}, {"database_checksums", <<"{\"checksums\":[]}">>},
                  {"database_downloads", <<"{\"downloads\":{}}">>},
                  {"database_downloads", <<"{\"downloads\":[null]}">>},
                  {"database_metadata", <<"{\"id\":\"vpn_ip_v1\",\"entries\":1,\"schema\":{}}">>},
                  {"lookup_batch", <<"{\"results\":[],\"errors\":[]}">>},
                  {"lookup_batch", <<"{\"answers\":{}}">>}],
    [{Name ++ " " ++ binary_to_list(Body), fun() -> assert_unreadable(Body, Call) end}
     || {Name, Call} <- Calls, Body <- Unreadable]
    ++ [{Name ++ " " ++ binary_to_list(Body), fun() -> assert_unreadable(Body, proplists:get_value(Name, Calls)) end}
        || {Name, Body} <- WrongTypes]
    ++ [{"a 2xx in place of the download link's redirect", fun() ->
            assert_unreadable(<<"{}">>, fun(C) -> vpndetection:database_download_url(C, <<"vpn_ip_v1">>, mmdb) end)
        end}].

assert_unreadable(Body, Call) ->
    Sent = counters:new(1, []),
    Http = fun(_Request) ->
        counters:add(Sent, 1, 1),
        {ok, #{status => 200, headers => [], body => Body}}
    end,
    Client = vpndetection:new(#{api_key => <<"k">>, retries => 1, http => Http, cache => false}),

    ?assertMatch({error, #{kind := server_error, retryable := true, status := 200}}, Call(Client)),
    ?assertEqual(2, counters:get(Sent, 1)).

%% A column with no list omits the key. Each choice in a list needs all three strings.
database_metadata_checks_each_choice_test_() ->
    {ok, Raw} = file:read_file("testdata/testdata.json"),
    #{<<"databaseMetadata">> := Metadata} = json:decode(Raw),
    #{<<"id">> := Id, <<"schema">> := #{<<"csvgz">> := [Plain, Features]}} = Metadata,
    #{<<"values">> := [First, Second]} = Features,
    Call = fun(Client) -> vpndetection:database_metadata(Client, Id) end,
    Serve = fun(Values) ->
        Columns = [Plain, Features#{<<"values">> := Values}],
        iolist_to_binary(json:encode(Metadata#{<<"schema">> := #{<<"csvgz">> => Columns}}))
    end,
    Bad = [null, #{}, <<"text">>, [First, null], [First, 1]] ++
        [[First, Broken] || Key <- [<<"value">>, <<"label">>, <<"description">>],
                            Broken <- [maps:remove(Key, Second), Second#{Key := null}, Second#{Key := 7}]],
    [{"columns with and without values", fun() ->
        Http = fun(_) -> {ok, #{status => 200, headers => [], body => Serve([First, Second])}} end,
        Client = vpndetection:new(#{http => Http, cache => false, retries => 0}),
        {ok, #{<<"schema">> := #{<<"csvgz">> := [A, B]}}} = Call(Client),
        ?assertNot(maps:is_key(<<"values">>, A)),
        ?assertEqual([First, Second], maps:get(<<"values">>, B))
    end}] ++
    [{lists:flatten(io_lib:format("bad values ~0p", [Values])), fun() ->
        assert_unreadable(Serve(Values), Call)
    end} || Values <- Bad].

%% A member of the wrong type at any depth, a numeric string where a number is
%% due among them, a null the spec does not allow, a date the spec's format does
%% not name, and a member the spec requires that is missing: each is an answer
%% the call cannot read. Through 3.9.0 every one came back as served. Each case
%% is a well-formed answer with one member changed, and each well-formed answer
%% reads, so a case fails on its one change alone.
-define(LOOKUP_OK, <<"{\"ip\":\"1.1.1.1\",\"is_vpn\":true,\"is_dcproxy\":true,\"is_pubproxy\":true,\"is_bot\":true,"
    "\"vpn\":{\"provider\":\"p\",\"last_seen\":\"2026-10-20\",\"confidence\":\"high\"},"
    "\"dcproxy\":{\"provider\":\"d\",\"first_seen\":\"2026-10-01\",\"last_seen\":\"2026-10-20\",\"hits\":3,"
    "\"hits_days_pct\":10,\"providers_num\":1},"
    "\"pubproxy\":{\"entry\":true,\"exit\":false,\"protocols\":[\"http\"],\"num_ports\":2,\"num_proxies\":0,"
    "\"last_seen\":\"2026-10-20\",\"last_usable\":\"\"},"
    "\"bot\":{\"provider\":\"google\",\"provider_name\":\"Google\",\"agents\":[\"Googlebot\"],"
    "\"categories\":[\"search_engine\"],\"verified\":true,\"identity\":\"verified\",\"verified_by\":\"list\","
    "\"confidence\":\"high\",\"first_seen\":\"2026-11-21\",\"last_seen\":\"2026-11-21\"},"
    "\"asn\":{\"asn\":5,\"name\":\"n\",\"domain\":\"d\",\"type\":\"t\",\"prefix\":\"p\",\"country\":\"US\","
    "\"rpki_status\":\"valid\"}}">>).
-define(ENTITLEMENT_OK, <<"{\"org_id\":\"o\",\"apikey\":{\"id\":\"k\",\"expires\":null,\"allowed_cidrs\":[]},"
    "\"plan\":{\"key\":\"max\",\"name\":\"Max\",\"tier\":\"max\"},\"usage\":{\"requests\":1,\"quota\":10,\"hard_limit\":null,"
    "\"window_start\":\"2026-10-01T00:00:00Z\",\"window_end\":\"2026-11-01T00:00:00.5+02:00\"}}">>).
-define(LIST_OK, <<"{\"databases\":[{\"base\":\"vpn_ip\",\"name\":\"VPN IP\",\"summary\":\"s\","
    "\"license_type\":\"standard\",\"starts\":\"2026-01-01T00:00:00Z\",\"expires\":null,\"renews_at\":null,"
    "\"notice_due_at\":null,\"in_term\":true,\"standing\":\"licensed\",\"open\":false,"
    "\"versions\":[{\"id\":\"vpn_ip_v1\",\"version\":1,\"formats\":[{\"format\":\"mmdb\",\"bytes\":760}]}]}]}">>).
-define(METADATA_OK, <<"{\"id\":\"vpn_ip_v1\",\"update_freq\":\"daily\",\"updated\":\"2026-10-20\",\"entries\":5,"
    "\"schema\":{\"mmdb\":[{\"name\":\"ip\",\"type\":\"string\"}]},\"sample\":{\"csv\":[{\"ip\":\"1.1.1.1\"}]},"
    "\"size\":{\"mmdb\":760},\"sample_entries\":1,\"sample_size\":{\"csv\":10}}">>).
-define(CHECKSUM_OK, <<"{\"id\":\"vpn_ip_v1\",\"format\":\"mmdb\","
    "\"checksums\":{\"md5\":\"a\",\"sha1\":\"b\",\"sha256\":\"c\",\"sha512\":\"d\"}}">>).
-define(DOWNLOADS_OK, <<"{\"downloads\":[{\"dataset_id\":\"vpn_ip_v1\",\"format\":\"mmdb\",\"outcome\":\"ok\","
    "\"sample\":false,\"open\":false,\"bytes\":760,\"http_status\":200,\"apikey_id\":null,\"client_ip\":null,"
    "\"user_agent\":null,\"created\":\"2026-10-20T10:00:00Z\"}]}">>).

an_answer_of_the_wrong_shape_is_a_retried_server_error_test_() ->
    Calls = #{lookup => fun(C) -> vpndetection:lookup(C, <<"1.1.1.1">>) end,
              my_ip => fun vpndetection:my_ip/1,
              my_entitlement => fun vpndetection:my_entitlement/1,
              database_list => fun vpndetection:database_list/1,
              database_metadata => fun(C) -> vpndetection:database_metadata(C, <<"vpn_ip_v1">>) end,
              database_checksums => fun(C) -> vpndetection:database_checksums(C, <<"vpn_ip_v1">>, mmdb) end,
              database_downloads => fun vpndetection:database_downloads/1},
    Good = [{lookup, ?LOOKUP_OK}, {my_ip, ?LOOKUP_OK}, {my_entitlement, ?ENTITLEMENT_OK},
            {database_list, ?LIST_OK}, {database_metadata, ?METADATA_OK},
            {database_checksums, ?CHECKSUM_OK}, {database_downloads, ?DOWNLOADS_OK}],
    Cases = [
        {lookup, <<"\"hits\":3">>, <<"\"hits\":\"3\"">>},
        {lookup, <<"\"num_ports\":2">>, <<"\"num_ports\":\"2\"">>},
        {lookup, <<"\"asn\":5">>, <<"\"asn\":\"5\"">>},
        {lookup, <<"\"is_vpn\":true">>, <<"\"is_vpn\":\"false\"">>},
        {lookup, <<"\"is_dcproxy\":true">>, <<"\"is_dcproxy\":\"yes\"">>},
        {lookup, <<"\"provider\":\"p\"">>, <<"\"provider\":1">>},
        {lookup, <<"[\"http\"]">>, <<"[null]">>},
        {lookup, <<"[\"http\"]">>, <<"[1]">>},
        {lookup, <<"\"asn\":{\"asn\":5,\"name\":\"n\",">>, <<"\"asn\":{\"asn\":5,">>},
        {lookup, <<"\"prefix\":\"p\",\"country\":\"US\",">>, <<"\"prefix\":\"p\",">>},
        {lookup, <<"\"country\":\"US\",\"rpki_status\":\"valid\"">>, <<"\"country\":\"US\"">>},
        {lookup, <<"\"country\":\"US\"">>, <<"\"country\":null">>},
        {lookup, <<"\"rpki_status\":\"valid\"">>, <<"\"rpki_status\":null">>},
        {lookup, <<"\"country\":\"US\"">>, <<"\"country\":1">>},
        {lookup, <<"\"domain\":\"d\",\"type\":\"t\"">>, <<"\"domain\":\"d\",\"type\":null">>},
        {lookup, <<"\"domain\":\"d\",\"type\":\"t\"">>, <<"\"domain\":\"d\",\"type\":1">>},
        {lookup, <<"\"is_bot\":true">>, <<"\"is_bot\":\"true\"">>},
        {lookup, <<"[\"Googlebot\"]">>, <<"\"Googlebot\"">>},
        {lookup, <<"[\"search_engine\"]">>, <<"[1]">>},
        {lookup, <<"\"verified\":true">>, <<"\"verified\":\"yes\"">>},
        {lookup, <<"\"identity\":\"verified\"">>, <<"\"identity\":1">>},
        {lookup, <<"\"last_seen\":\"2026-10-20\",\"confidence\"">>, <<"\"last_seen\":\"x\",\"confidence\"">>},
        {lookup, <<"\"last_seen\":\"2026-10-20\",\"confidence\"">>, <<"\"last_seen\":\"tomorrow\",\"confidence\"">>},
        {lookup, <<"\"last_seen\":\"2026-10-20\",\"confidence\"">>, <<"\"last_seen\":\"monday\",\"confidence\"">>},
        {lookup, <<"\"first_seen\":\"2026-10-01\"">>, <<"\"first_seen\":\"2026-02-30\"">>},
        {lookup, <<"\"first_seen\":\"2026-10-01\"">>, <<"\"first_seen\":\"2026-10-1\"">>},
        {lookup, <<"\"last_seen\":\"2026-10-20\",\"last_usable\"">>,
         <<"\"last_seen\":\"2026-10-20T10:00:00Z\",\"last_usable\"">>},
        {my_ip, <<"\"hits\":3">>, <<"\"hits\":\"3\"">>},
        {my_entitlement, <<"\"requests\":1">>, <<"\"requests\":\"1\"">>},
        {my_entitlement, <<"\"allowed_cidrs\":[]">>, <<"\"allowed_cidrs\":[1]">>},
        {my_entitlement, <<"\"tier\":\"max\"">>, <<"\"tier\":1">>},
        {my_entitlement, <<"\"name\":\"Max\"">>, <<"\"name\":1">>},
        {my_entitlement, <<"\"window_start\":\"2026-10-01T00:00:00Z\"">>, <<"\"window_start\":\"x\"">>},
        {my_entitlement, <<"\"window_start\":\"2026-10-01T00:00:00Z\"">>, <<"\"window_start\":\"2026-10-01T24:00:00Z\"">>},
        {my_entitlement, <<"\"window_start\":\"2026-10-01T00:00:00Z\"">>, <<"\"window_start\":\"2026-10-01T10:00:00\"">>},
        {my_entitlement, <<"\"window_start\":\"2026-10-01T00:00:00Z\"">>, <<"\"window_start\":\"2026-02-30T00:00:00Z\"">>},
        {my_entitlement, <<"\"window_start\":\"2026-10-01T00:00:00Z\"">>, <<"\"window_start\":\"2026-10-01\"">>},
        {my_entitlement, <<"\"expires\":null">>, <<"\"expires\":\"monday\"">>},
        {database_list, <<"\"version\":1">>, <<"\"version\":\"1\"">>},
        {database_list, <<"\"version\":1">>, <<"\"version\":\"x\"">>},
        {database_list, <<"\"bytes\":760">>, <<"\"bytes\":\"760\"">>},
        {database_list, <<"\"open\":false">>, <<"\"open\":\"yes\"">>},
        {database_list, <<"\"open\":false,">>, <<>>},
        {database_list, <<"\"starts\":\"2026-01-01T00:00:00Z\"">>, <<"\"starts\":\"tomorrow\"">>},
        {database_list, <<"\"starts\":\"2026-01-01T00:00:00Z\"">>, <<"\"starts\":\"2026-01-01 00:00:00Z\"">>},
        {database_list, <<"\"formats\":[{\"format\":\"mmdb\",\"bytes\":760}]">>, <<"\"formats\":[{}]">>},
        {database_metadata, <<"\"entries\":5">>, <<"\"entries\":\"5\"">>},
        {database_metadata, <<"\"mmdb\":760">>, <<"\"mmdb\":\"760\"">>},
        {database_metadata, <<"\"mmdb\":760">>, <<"\"mmdb\":[760]">>},
        {database_metadata, <<"\"updated\":\"2026-10-20\"">>, <<"\"updated\":\"x\"">>},
        {database_metadata, <<"\"updated\":\"2026-10-20\"">>, <<"\"updated\":\"2026-02-30\"">>},
        {database_metadata, <<"\"updated\":\"2026-10-20\"">>, <<"\"updated\":\"2026-10-20T10:00:00Z\"">>},
        {database_metadata, <<"[{\"ip\":\"1.1.1.1\"}]">>, <<"[null]">>},
        {database_metadata, <<"\"name\":\"ip\",">>, <<"\"name\":1,">>},
        {database_checksums, <<"\"id\":\"vpn_ip_v1\",">>, <<>>},
        {database_checksums, <<"\"md5\":\"a\"">>, <<"\"md5\":7">>},
        {database_downloads, <<"\"bytes\":760">>, <<"\"bytes\":\"760\"">>},
        {database_downloads, <<"\"client_ip\":null">>, <<"\"client_ip\":5">>},
        {database_downloads, <<"\"created\":\"2026-10-20T10:00:00Z\"">>, <<"\"created\":\"x\"">>},
        {database_downloads, <<"\"created\":\"2026-10-20T10:00:00Z\"">>, <<"\"created\":\"2026-10-20T10:00:00+0500\"">>}],
    [{atom_to_list(Name) ++ " reads its well-formed answer", fun() ->
        Http = fun(_) -> {ok, #{status => 200, headers => [], body => Body}} end,
        Client = vpndetection:new(#{api_key => <<"k">>, retries => 0, http => Http, cache => false}),
        ?assertMatch({ok, _}, (maps:get(Name, Calls))(Client))
     end} || {Name, Body} <- Good]
    ++ [{atom_to_list(Name) ++ " " ++ binary_to_list(To), fun() ->
            Base = proplists:get_value(Name, Good),
            Body = binary:replace(Base, From, To),
            ?assertNotEqual(Base, Body),
            assert_unreadable(Body, maps:get(Name, Calls))
        end} || {Name, From, To} <- Cases].

%% The free plan's answer carries the AS without its `type', a paid plan's member.
%% It reads, and `type' is ABSENT from the AS, never `<<>>', as `raw' shows the API
%% left it out. A `type' that is sent reads as served. Through 3.23.0 an AS
%% without `type' read `<<>>' there.
-define(KEYLESS, <<"{\"ip\":\"1.1.1.1\",\"is_vpn\":false,\"is_relay\":false,\"is_tor\":false,"
    "\"asn\":{\"asn\":13335,\"name\":\"Cloudflare, Inc.\",\"domain\":\"cloudflare.com\","
    "\"prefix\":\"1.1.1.0/24\",\"country\":\"US\",\"rpki_status\":\"valid\"}}">>).

a_keyless_answer_without_the_networks_type_reads_it_absent_test_() ->
    Reads = fun(Client, Result) ->
        ?assertMatch({ok, #{asn := #{asn := 13335, name := <<"Cloudflare, Inc.">>,
                                     prefix := <<"1.1.1.0/24">>, country := <<"US">>}}}, Result),
        {ok, #{asn := Asn, raw := #{<<"asn">> := Wire}}} = Result,
        ?assertEqual(error, maps:find(type, Asn)),
        ?assertEqual(false, maps:is_key(<<"type">>, Wire)),
        vpndetection:close(Client)
    end,
    Client = fun(Body) ->
        vpndetection:new(#{http => fun(_) -> {ok, #{status => 200, headers => [], body => Body}} end,
                           retries => 0, cache => false})
    end,
    [{"lookup", fun() -> C = Client(?KEYLESS), Reads(C, vpndetection:lookup(C, <<"1.1.1.1">>)) end},
     {"my_ip", fun() -> C = Client(?KEYLESS), Reads(C, vpndetection:my_ip(C)) end},
     {"a batch entry", fun() ->
        Body = <<"{\"results\":{\"1.1.1.1\":", ?KEYLESS/binary, "},\"errors\":{}}">>,
        C = Client(Body),
        #{<<"1.1.1.1">> := One} = vpndetection:lookup_batch(C, [<<"1.1.1.1">>]),
        Reads(C, One)
      end},
     {"a type that is sent reads as served", fun() ->
        Body = binary:replace(?KEYLESS, <<"\"prefix\"">>, <<"\"type\":\"hosting\",\"prefix\"">>),
        ?assertNotEqual(?KEYLESS, Body),
        C = Client(Body),
        ?assertMatch({ok, #{asn := #{type := <<"hosting">>}, raw := #{<<"asn">> := #{<<"type">> := <<"hosting">>}}}},
                     vpndetection:lookup(C, <<"1.1.1.1">>)),
        vpndetection:close(C)
      end},
     {"a cached answer still has no type", fun() ->
        C = vpndetection:new(#{http => fun(_) -> {ok, #{status => 200, headers => [], body => ?KEYLESS}} end,
                               retries => 0}),
        {ok, _} = vpndetection:lookup(C, <<"1.1.1.1">>),
        Again = vpndetection:lookup(C, <<"1.1.1.1">>),
        {ok, #{asn := Asn, raw := #{<<"asn">> := Wire}}} = Again,
        ?assertEqual(error, maps:find(type, Asn)),
        ?assertEqual(false, maps:is_key(<<"type">>, Wire)),
        vpndetection:close(C)
      end}].

%% An answer without `is_vpn' reads it ABSENT, never `false', which would say "not a
%% VPN" about an address the answer says nothing of; `raw' shows the API left it
%% out. An `is_vpn' that is sent reads as served, and one that is null or not a
%% boolean is still the retried server_error. A capped answer is such an answer,
%% and raises: it is read through the error's `result' in the capped tests. Through
%% 3.23.0 an answer without `is_vpn' read `false' there.
-define(NO_IS_VPN, <<"{\"ip\":\"1.1.1.1\",\"is_relay\":false,\"is_tor\":false,"
    "\"asn\":{\"asn\":13335,\"name\":\"Cloudflare, Inc.\",\"domain\":\"cloudflare.com\","
    "\"prefix\":\"1.1.1.0/24\",\"country\":\"US\",\"rpki_status\":\"valid\"}}">>).

an_answer_without_is_vpn_reads_it_absent_test_() ->
    Reads = fun(Client, Result) ->
        ?assertMatch({ok, #{ip := <<"1.1.1.1">>, is_relay := false, is_tor := false}}, Result),
        {ok, #{raw := Wire} = Answer} = Result,
        ?assertEqual(error, maps:find(is_vpn, Answer)),
        ?assertEqual(false, maps:is_key(<<"is_vpn">>, Wire)),
        vpndetection:close(Client)
    end,
    Client = fun(Body) ->
        vpndetection:new(#{http => fun(_) -> {ok, #{status => 200, headers => [], body => Body}} end,
                           retries => 0, cache => false})
    end,
    Entry = fun(Body) -> <<"{\"results\":{\"1.1.1.1\":", Body/binary, "},\"errors\":{}}">> end,
    [{"lookup", fun() -> C = Client(?NO_IS_VPN), Reads(C, vpndetection:lookup(C, <<"1.1.1.1">>)) end},
     {"my_ip", fun() -> C = Client(?NO_IS_VPN), Reads(C, vpndetection:my_ip(C)) end},
     {"a batch entry", fun() ->
        C = Client(Entry(?NO_IS_VPN)),
        #{<<"1.1.1.1">> := One} = vpndetection:lookup_batch(C, [<<"1.1.1.1">>]),
        Reads(C, One)
      end},
     {"an is_vpn that is sent reads as served", fun() ->
        Body = binary:replace(?NO_IS_VPN, <<"\"is_relay\"">>, <<"\"is_vpn\":true,\"is_relay\"">>),
        ?assertNotEqual(?NO_IS_VPN, Body),
        C = Client(Body),
        ?assertMatch({ok, #{is_vpn := true, raw := #{<<"is_vpn">> := true}}}, vpndetection:lookup(C, <<"1.1.1.1">>)),
        vpndetection:close(C)
      end},
     {"a cached answer still has no is_vpn", fun() ->
        C = vpndetection:new(#{http => fun(_) -> {ok, #{status => 200, headers => [], body => ?NO_IS_VPN}} end,
                               retries => 0}),
        {ok, _} = vpndetection:lookup(C, <<"1.1.1.1">>),
        Reads(C, vpndetection:lookup(C, <<"1.1.1.1">>))
      end}]
    ++ [{"an is_vpn of " ++ binary_to_list(Wrong) ++ " is refused", fun() ->
            Body = binary:replace(?NO_IS_VPN, <<"\"is_relay\"">>, <<"\"is_vpn\":", Wrong/binary, ",\"is_relay\"">>),
            ?assertNotEqual(?NO_IS_VPN, Body),
            assert_unreadable(Body, fun(C) -> vpndetection:lookup(C, <<"1.1.1.1">>) end),
            assert_unreadable(Body, fun vpndetection:my_ip/1),
            Sent = counters:new(1, []),
            Http = fun(_) -> counters:add(Sent, 1, 1), {ok, #{status => 200, headers => [], body => Entry(Body)}} end,
            C = vpndetection:new(#{retries => 2, http => Http, cache => false}),
            ?assertMatch(#{<<"1.1.1.1">> := {error, #{kind := server_error, status := 200}}},
                         vpndetection:lookup_batch(C, [<<"1.1.1.1">>])),
            ?assertEqual(1, counters:get(Sent, 1))
         end} || Wrong <- [<<"null">>, <<"\"true\"">>, <<"1">>, <<"0">>, <<"[]">>, <<"{}">>]].

%% A 429 with no Retry-After is a keyless lookup past its address's quota, and a
%% free API key answers past it: never sent again, `quota_exceeded' with the API's
%% own message, its link whole, for the address lookup and for the batch's whole
%% call. The origin counts what reaches it, so a retry cannot hide.
a_429_without_retry_after_is_sent_once_and_keeps_the_apis_message_test_() ->
    {timeout, 30, fun() ->
        Message = <<"this address's quota without an API key is used until it resets; "
                    "a free key answers on: https://app.vpndetection.io/auth/signup"
                    "?utm_source=api&utm_medium=referral&utm_campaign=keyless-limit">>,
        Origin = vpndetection_origin:start(#{spent => Message}),
        Client = vpndetection:new(#{base_url => vpndetection_origin:base_url(Origin), retries => 3,
                                    cache => false, timeout_ms => 5000}),
        Want = #{kind => quota_exceeded, retryable => false, status => 429, message => Message},

        ?assertEqual({error, Want}, vpndetection:lookup(Client, <<"45.83.91.1">>)),
        ?assertEqual(1, vpndetection_origin:hits(Origin, <<"/45.83.91.1">>)),
        ?assertEqual({error, Want}, vpndetection:my_ip(Client)),

        Batch = vpndetection:lookup_batch(Client, [<<"45.83.91.1">>, <<"45.83.91.2">>]),
        ?assertEqual(#{<<"45.83.91.1">> => {error, Want}, <<"45.83.91.2">> => {error, Want}}, Batch),
        ?assertEqual(1, vpndetection_origin:hits(Origin, <<"/batch">>)),
        vpndetection:close(Client),
        vpndetection_origin:stop(Origin)
    end}.

%% RFC 3339 allows `t' and `z' in lowercase, and any fraction or offset; through
%% 3.10.1 a lowercase date-time failed the call as unreadable.
every_rfc_3339_form_of_a_date_time_is_read_test_() ->
    Calls = #{my_entitlement => fun vpndetection:my_entitlement/1,
              database_list => fun vpndetection:database_list/1,
              database_downloads => fun vpndetection:database_downloads/1},
    Sites = [{my_entitlement, ?ENTITLEMENT_OK, <<"2026-10-01T00:00:00Z">>},
             {database_list, ?LIST_OK, <<"2026-01-01T00:00:00Z">>},
             {database_downloads, ?DOWNLOADS_OK, <<"2026-10-20T10:00:00Z">>}],
    [{atom_to_list(Name) ++ " " ++ binary_to_list(Form), fun() ->
        Http = fun(_) -> {ok, #{status => 200, headers => [], body => binary:replace(Base, Good, Form)}} end,
        Client = vpndetection:new(#{api_key => <<"k">>, retries => 0, http => Http, cache => false}),
        ?assertMatch({ok, _}, (maps:get(Name, Calls))(Client))
     end} || {Name, Base, Good} <- Sites,
             Form <- [string:lowercase(Good), <<(binary:part(Good, 0, 10))/binary, "t", (binary:part(Good, 11, 8))/binary, "Z">>,
                      <<(binary:part(Good, 0, 19))/binary, "z">>, <<(binary:part(Good, 0, 19))/binary, "-03:30">>,
                      <<(binary:part(Good, 0, 19))/binary, ".123456789Z">>]].

%% A date-time missing any part RFC 3339 requires is unreadable.
a_date_time_missing_a_part_is_a_retried_server_error_test_() ->
    Calls = #{my_entitlement => fun vpndetection:my_entitlement/1,
              database_list => fun vpndetection:database_list/1,
              database_downloads => fun vpndetection:database_downloads/1},
    Sites = [{my_entitlement, ?ENTITLEMENT_OK, <<"2026-10-01T00:00:00Z">>},
             {database_list, ?LIST_OK, <<"2026-01-01T00:00:00Z">>},
             {database_downloads, ?DOWNLOADS_OK, <<"2026-10-20T10:00:00Z">>}],
    Bad = [<<"2026-10-01">>, <<"2026-10-01T10:00:00">>, <<"2026-10-01T10:00:00+05">>, <<"2026-10-01T10:00Z">>,
           <<"2026-10-01T10:00:00+0500">>, <<"2026-10-01T10:00:00+05:00:30">>, <<"2026-10-01T10:00:00UTC">>,
           <<"2026-10-01T10:00:00.Z">>, <<"2026-11-31T10:00:00Z">>, <<"2026-10-01T10:00:00+24:00">>,
           <<"2026-10-01T10:00:00+05:60">>, <<" 2026-10-01T10:00:00Z">>, <<"2026-10-01T10:00:00Z ">>,
           <<"2026-10-1T10:00:00Z">>, <<"2026-12-31T23:59:60Z">>, <<"2026-10-01X10:00:00Z">>,
           <<"2026-10-01T10:00:00x">>],
    [{atom_to_list(Name) ++ " " ++ binary_to_list(V), fun() ->
        assert_unreadable(binary:replace(Base, Good, V), maps:get(Name, Calls))
     end} || {Name, Base, Good} <- Sites, V <- Bad].

%% A batch entry of the wrong shape is that address's error alone, sent once.
a_batch_entry_of_the_wrong_shape_fails_that_address_alone_test() ->
    Sent = counters:new(1, []),
    Body = <<"{\"results\":{\"1.1.1.1\":{\"ip\":\"1.1.1.1\",\"is_vpn\":true,\"dcproxy\":{\"hits\":\"3\"}},"
             "\"8.8.8.8\":{\"ip\":\"8.8.8.8\",\"is_vpn\":true,\"vpn\":{\"last_seen\":\"tomorrow\"}},"
             "\"9.9.9.9\":{\"ip\":\"9.9.9.9\",\"is_vpn\":true,\"vpn\":{\"last_seen\":\"2026-10-20\"}}}}">>,
    Http = fun(_) -> counters:add(Sent, 1, 1), {ok, #{status => 200, headers => [], body => Body}} end,
    Client = vpndetection:new(#{api_key => <<"k">>, retries => 2, http => Http, cache => false}),
    Answers = vpndetection:lookup_batch(Client, [<<"1.1.1.1">>, <<"8.8.8.8">>, <<"9.9.9.9">>]),
    ?assertEqual(1, counters:get(Sent, 1)),
    ?assertMatch({error, #{kind := server_error, status := 200}}, maps:get(<<"1.1.1.1">>, Answers)),
    ?assertMatch({error, #{kind := server_error, status := 200}}, maps:get(<<"8.8.8.8">>, Answers)),
    ?assertMatch({ok, #{ip := <<"9.9.9.9">>}}, maps:get(<<"9.9.9.9">>, Answers)).

%% One entry the batch cannot read is that address's error alone; the rest of the
%% chunk is answered, and nothing is sent again.
a_batch_entry_that_cannot_be_read_fails_only_its_address_test() ->
    Sent = counters:new(1, []),
    Body = <<"{\"results\":{\"1.1.1.1\":{\"ip\":\"1.1.1.1\",\"is_vpn\":false},\"2.2.2.2\":7},\"errors\":{}}">>,
    Http = fun(_Request) ->
        counters:add(Sent, 1, 1),
        {ok, #{status => 200, headers => [], body => Body}}
    end,
    Client = vpndetection:new(#{api_key => <<"k">>, retries => 2, http => Http, cache => false}),

    Answers = vpndetection:lookup_batch(Client, [<<"1.1.1.1">>, <<"2.2.2.2">>]),
    ?assertMatch(#{<<"1.1.1.1">> := {ok, #{ip := <<"1.1.1.1">>}},
                   <<"2.2.2.2">> := {error, #{kind := server_error, status := 200}}}, Answers),
    ?assertEqual(1, counters:get(Sent, 1)).

%% An empty message says nothing, so it gives way to the next, then to the
%% status: it answered a refusal with a message of nothing at all.
an_empty_message_gives_way_to_the_next_and_then_to_the_status_test_() ->
    Status = <<"request failed with status 403">>,
    Cases = [{#{<<"rc">> => <<"UNAUTHORIZED_ID">>}, <<"UNAUTHORIZED_ID">>},
             {#{<<"error">> => <<>>, <<"rc">> => <<"QUOTA_EXCEEDED">>}, <<"QUOTA_EXCEEDED">>},
             {#{<<"error">> => null, <<"rc">> => <<"UNAUTHORIZED_ID">>}, <<"UNAUTHORIZED_ID">>},
             {#{<<"rc">> => <<>>}, Status}, {#{<<"rc">> => null}, Status}, {#{<<"error">> => 7}, Status},
             {#{}, Status}],
    [{binary_to_list(iolist_to_binary(json:encode(Body))), fun() ->
         Stub = vpndetection_stub:start(#{<<"/api/v1/database/list">> => #{status => 403, body => Body}}),
         Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false, api_key => <<"k">>}),
         ?assertMatch({error, #{kind := forbidden, message := Want}}, vpndetection:database_list(Client)),
         vpndetection_stub:stop(Stub)
     end} || {Body, Want} <- Cases].

%% Digits, or an HTTP date in one of RFC 9110's three forms, in GMT, and nothing
%% else. httpd_util read any zone as GMT, a day that does not exist as one that
%% does or as a crash in the caller, and the digits took a sign.
a_retry_after_is_digits_or_an_http_date_and_nothing_else_test_() ->
    At = calendar:system_time_to_universal_time(erlang:system_time(second) + 60, second),
    {{Y, Mo, D}, {H, Mi, S}} = At,
    Day = lists:nth(calendar:day_of_the_week(Y, Mo, D), ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]),
    Weekday = lists:nth(calendar:day_of_the_week(Y, Mo, D),
                        ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]),
    Mon = lists:nth(Mo, ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]),
    Clock = io_lib:format("~2..0b:~2..0b:~2..0b", [H, Mi, S]),
    Imf = io_lib:format("~s, ~2..0b ~s ~b ~s", [Day, D, Mon, Y, Clock]),
    Next = Y + 1,
    Cases = [
        {"0", rate_limited}, {"120", rate_limited}, {" 7 ", rate_limited},
        {[Imf, " GMT"], rate_limited},
        {io_lib:format("~s, ~2..0b-~s-~2..0b ~s GMT", [Weekday, D, Mon, Y rem 100, Clock]), rate_limited},
        {io_lib:format("~s ~s ~2b ~s ~b", [Day, Mon, D, Clock, Y]), rate_limited},
        {[Imf, " +0000"], quota_exceeded}, {[Imf, " +0500"], quota_exceeded},
        {[Imf, " EST"], quota_exceeded}, {[Imf, " PST"], quota_exceeded}, {[Imf, " gmt"], quota_exceeded},
        {io_lib:format("~b-~2..0b-~2..0bT~sZ", [Y, Mo, D, Clock]), quota_exceeded},
        {io_lib:format("Xyz, ~2..0b ~s ~b ~s GMT", [D, Mon, Y, Clock]), quota_exceeded},
        {io_lib:format("~s, ~2..0b Foo ~b ~s GMT", [Day, D, Y, Clock]), quota_exceeded},
        {io_lib:format("~2..0b ~s ~b ~s GMT", [D, Mon, Y, Clock]), quota_exceeded},
        {io_lib:format("Tue, 31 Nov ~b 08:49:37 GMT", [Next]), quota_exceeded},
        {io_lib:format("Mon, 30 Feb ~b 08:49:37 GMT", [Next]), quota_exceeded},
        {io_lib:format("Fri, 01 Jan ~b 25:00:00 GMT", [Next]), quota_exceeded},
        {io_lib:format("Fri, 01 Jan ~b 25:61:61 GMT", [Next]), quota_exceeded},
        {io_lib:format("Fri, 01 Jan ~b 08:61:00 GMT", [Next]), quota_exceeded},
        {"1.5", quota_exceeded}, {"+1", quota_exceeded}, {"-1", quota_exceeded},
        {"0x10", quota_exceeded}, {"1_0", quota_exceeded}, {"1e3", quota_exceeded},
        {"x", quota_exceeded}, {"tomorrow", quota_exceeded}, {"", quota_exceeded}
    ],
    [{lists:flatten(io_lib:format("Retry-After '~s'", [Value])), fun() -> assert_kind(Value, Kind) end}
     || {Value, Kind} <- Cases]
    ++ [{"a date is read as the seconds until it, in GMT", fun() ->
            {error, #{retry_after := Seconds}} = throttled(iolist_to_binary([Imf, " GMT"])),
            ?assert(Seconds >= 55 andalso Seconds =< 60)
        end},
        {"a date already past is a wait of nothing", fun() ->
            ?assertMatch({error, #{kind := rate_limited, retry_after := 0}},
                         throttled(<<"Sun, 06 Nov 1994 08:49:37 GMT">>))
        end}].

assert_kind(Value, Kind) ->
    ?assertMatch({error, #{kind := Kind}}, throttled(iolist_to_binary(Value))).

throttled(Value) ->
    Http = fun(_Request) ->
        {ok, #{status => 429, headers => [{<<"retry-after">>, Value}], body => <<>>}}
    end,
    vpndetection:lookup(vpndetection:new(#{api_key => <<"k">>, retries => 0, http => Http, cache => false}),
                        <<"1.1.1.1">>).
