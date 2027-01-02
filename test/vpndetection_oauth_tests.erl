%% The `oauth_*' functions against the shared corpus, over the real httpc
%% transport and a real socket, so the method, path, headers and form are read
%% where they ARRIVE.
%%
%% Every call runs in a process of its own that the test kills when it has not
%% settled in time: a loop in the code under test must fail the test, never hang
%% it, and the poll's fake wait and the origin both stop answering past a cap.
-module(vpndetection_oauth_tests).

-include_lib("eunit/include/eunit.hrl").

-define(CLIENT_ID, <<"vpndetection-cli">>).
-define(BOUND_MS, 15000).
-define(WAIT_CAP, 30).

each_operation_requests_its_own_method_and_path_test_() ->
    {timeout, 60, fun() ->
        Operations = [
            {<<"metadata">>, <<"metadata">>, #{}},
            {<<"deviceAuthorization">>, <<"deviceAuthorization">>, #{<<"clientId">> => ?CLIENT_ID}},
            {<<"token">>, <<"exchangeDeviceCode">>,
             #{<<"clientId">> => ?CLIENT_ID, <<"deviceCode">> => <<"mo_dc_x">>}},
            {<<"token">>, <<"exchangeRefreshToken">>,
             #{<<"clientId">> => ?CLIENT_ID, <<"refreshToken">> => <<"mo_rt_x">>}},
            {<<"revoke">>, <<"revoke">>, #{<<"clientId">> => ?CLIENT_ID, <<"token">> => <<"mo_rt_x">>}}
        ],
        [begin
             {Origin, Client} = keyless([success_for(Endpoint)]),
             Outcome = bounded(fun() -> call(Client, Operation, Args) end),
             ?assertMatch({Operation, {ok, _}}, {Operation, Outcome}),
             [Seen] = vpndetection_oauth_origin:requests(Origin),
             assert_requested(Endpoint, Seen, Operation),
             vpndetection_oauth_origin:stop(Origin)
         end || {Endpoint, Operation, Args} <- Operations]
    end}.

every_form_leaves_encoded_exactly_as_the_corpus_says_test_() ->
    {timeout, 60, fun() ->
        #{<<"contentType">> := Type, <<"cases">> := Main} = oauth(<<"forms">>),
        Cases = Main ++ maps:get(<<"forms">>, oauth(<<"deferred">>)),
        [begin
             {Origin, Client} = keyless([success_for(Endpoint)]),
             ?assertMatch({Name, {ok, _}}, {Name, bounded(fun() -> call(Client, Operation, Args) end)}),
             [#{headers := Headers, body := Body} = Seen] = vpndetection_oauth_origin:requests(Origin),
             assert_requested(Endpoint, Seen, Name),
             Sent = proplists:get_value(<<"content-type">>, Headers, <<>>),
             ?assertEqual({Name, {0, byte_size(Type)}}, {Name, binary:match(Sent, Type)}),
             Pairs = uri_string:dissect_query(Body),
             ?assertEqual({Name, Fields}, {Name, maps:from_list(Pairs)}),
             ?assertEqual({Name, map_size(Fields)}, {Name, length(Pairs)}),
             vpndetection_oauth_origin:stop(Origin)
         end || #{<<"name">> := Name, <<"operation">> := Operation, <<"endpoint">> := Endpoint,
                  <<"args">> := Args, <<"fields">> := Fields} <- Cases]
    end}.

every_corpus_response_decodes_with_absent_left_absent_test_() ->
    {timeout, 60, fun() ->
        Responses = oauth(<<"responses">>),
        Calls = [
            {<<"metadata">>, fun(Client) -> vpndetection:oauth_metadata(Client) end},
            {<<"deviceAuthorization">>,
             fun(Client) -> vpndetection:oauth_device_authorization(Client, ?CLIENT_ID) end},
            {<<"token">>,
             fun(Client) -> vpndetection:oauth_exchange_device_code(Client, ?CLIENT_ID, <<"mo_dc_x">>) end}
        ],
        [begin
             {Origin, Client} = keyless([Case]),
             {ok, Answer} = bounded(fun() -> Call(Client) end),
             #{<<"present">> := Present, <<"absent">> := Absent} = Expect,
             [?assertEqual({Name, Member, Value}, {Name, Member, maps:get(atom(Member), Answer, missing)})
              || Member := Value <- Present],
             [?assertEqual({Name, Member, error}, {Name, Member, maps:find(atom(Member), Answer)})
              || Member <- Absent],
             vpndetection_oauth_origin:stop(Origin)
         end || {Type, Call} <- Calls,
                #{<<"name">> := Name, <<"expect">> := Expect} = Case <- maps:get(Type, Responses)]
    end}.

revoke_reads_no_body_test_() ->
    {timeout, 60, fun() ->
        [begin
             {Origin, Client} = keyless([Case]),
             ?assertEqual({Name, ok}, {Name, bounded(fun() ->
                 vpndetection:oauth_revoke(Client, ?CLIENT_ID, <<"mo_rt_x">>)
             end)}),
             vpndetection_oauth_origin:stop(Origin)
         end || #{<<"name">> := Name} = Case <- maps:get(<<"revoke">>, oauth(<<"responses">>))]
    end}.

every_corpus_error_is_classified_test_() ->
    {timeout, 60, fun() ->
        [begin
             {Origin, Client} = keyless([Case]),
             {error, Error} = bounded(fun() ->
                 vpndetection:oauth_exchange_device_code(Client, ?CLIENT_ID, <<"mo_dc_x">>)
             end),
             assert_error(Name, Expect, Error),
             vpndetection_oauth_origin:stop(Origin)
         end || #{<<"name">> := Name, <<"expect">> := Expect} = Case <- cases(<<"errors">>)]
    end}.

%% The request count is asserted BEFORE the outcome: an extra retry would pick up
%% the origin's fallback 503 and fail on the error's shape, the wrong reason.
only_the_idempotent_operations_retry_test_() ->
    {timeout, 60, fun() ->
        [begin
             Origin = vpndetection_oauth_origin:start(Responses),
             Client = vpndetection:new(#{base_url => vpndetection_oauth_origin:base_url(Origin),
                                         cache => false, timeout_ms => 2000}),
             Outcome = bounded(fun() -> call(Client, Operation, Args) end),
             ?assertEqual({Name, maps:get(<<"requests">>, Expect)},
                          {Name, length(vpndetection_oauth_origin:requests(Origin))}),
             assert_outcome(Name, Expect, Outcome),
             vpndetection_oauth_origin:stop(Origin)
         end || #{<<"name">> := Name, <<"operation">> := Operation, <<"args">> := Args,
                  <<"responses">> := Responses, <<"expect">> := Expect}
                <- cases(<<"retries">>) ++ maps:get(<<"retries">>, oauth(<<"deferred">>))]
    end}.

poll_device_token_follows_every_corpus_case_test_() ->
    {timeout, 120, fun() ->
        [begin
             {Origin, Client} = keyless(Responses),
             {Clock, Fake} = fake_clock(),
             Outcome = bounded(fun() ->
                 vpndetection:oauth_poll_device_token(Client, ClientId, device(Device), #{clock => Fake})
             end),
             Seen = vpndetection_oauth_origin:requests(Origin),
             ?assertEqual({Name, maps:get(<<"requests">>, Expect)}, {Name, length(Seen)}),
             [assert_polled(Name, ClientId, Device, Request) || Request <- Seen],
             ?assertEqual({Name, [W * 1000 || W <- maps:get(<<"waits">>, Expect)]}, {Name, waits(Clock)}),
             assert_poll_outcome(Name, Expect, Outcome),
             vpndetection_oauth_origin:stop(Origin)
         end || #{<<"name">> := Name, <<"clientId">> := ClientId, <<"device">> := Device,
                  <<"responses">> := Responses, <<"expect">> := Expect} <- cases(<<"poll">>)]
    end}.

no_oauth_request_carries_the_api_key_test_() ->
    {timeout, 60, fun() ->
        #{<<"apiKey">> := Key, <<"forbiddenHeaders">> := Forbidden, <<"forbiddenQuery">> := ForbiddenQuery} =
            oauth(<<"noCredential">>),
        Token = success_for(<<"token">>),
        [Registration | _] = maps:get(<<"cases">>, maps:get(<<"responses">>, oauth(<<"register">>))),
        Script = [success_for(<<"metadata">>), success_for(<<"deviceAuthorization">>), Token, Token,
                  success_for(<<"revoke">>), Token, Token, Registration],
        Origin = vpndetection_oauth_origin:start(Script),
        Client = vpndetection:new(#{api_key => Key, base_url => vpndetection_oauth_origin:base_url(Origin),
                                    cache => false, timeout_ms => 2000}),
        {_Clock, Fake} = fake_clock(),

        Outcome = bounded(fun() ->
            {ok, _} = vpndetection:oauth_metadata(Client),
            {ok, Device} = vpndetection:oauth_device_authorization(Client, ?CLIENT_ID,
                                                                  #{scope => <<"account.read">>}),
            {ok, _} = vpndetection:oauth_exchange_device_code(Client, ?CLIENT_ID, <<"mo_dc_x">>),
            {ok, _} = vpndetection:oauth_exchange_refresh_token(Client, ?CLIENT_ID, <<"mo_rt_x">>),
            ok = vpndetection:oauth_revoke(Client, ?CLIENT_ID, <<"mo_rt_x">>),
            {ok, _} = vpndetection:oauth_poll_device_token(Client, ?CLIENT_ID, Device, #{clock => Fake}),
            {ok, _} = vpndetection:oauth_exchange_authorization_code(Client, ?CLIENT_ID, <<"mo_ac_x">>, <<"v">>,
                                                                     <<"http://127.0.0.1:8765/cb">>),
            vpndetection:oauth_register(Client, [<<"http://127.0.0.1:8765/cb">>], #{client_name => <<"Example CLI">>})
        end),

        ?assertMatch({ok, _}, Outcome),
        {ok, Url} = vpndetection:oauth_authorization_url(Client, ?CLIENT_ID, <<"http://127.0.0.1:8765/cb">>,
                                                         <<"c">>, #{scope => <<"apikeys.use">>, state => <<"s">>}),
        ?assertEqual(nomatch, binary:match(Url, Key)),
        #{query := UrlQuery} = uri_string:parse(Url),
        [?assertNot(lists:keymember(Name, 1, uri_string:dissect_query(UrlQuery))) || Name <- ForbiddenQuery],
        Seen = vpndetection_oauth_origin:requests(Origin),
        ?assertEqual(8, length(Seen)),
        [begin
             [?assertEqual({Path, Name, absent}, {Path, Name, proplists:get_value(Name, Headers, absent)})
              || Name <- Forbidden],
             Params = uri_string:dissect_query(Query),
             [?assertNot(lists:keymember(Name, 1, Params)) || Name <- ForbiddenQuery],
             Carried = [Part || Part <- [Path, Query, Body | [V || {_, V} <- Headers]],
                                binary:match(Part, Key) =/= nomatch],
             ?assertEqual({Path, []}, {Path, Carried})
         end || #{path := Path, query := Query, headers := Headers, body := Body} <- Seen],
        vpndetection:close(Client),
        vpndetection_oauth_origin:stop(Origin)
    end}.

%% The corpus's oauth.register section.
register_posts_exactly_its_json_body_test_() ->
    {timeout, 60, fun() ->
        #{<<"endpoint">> := #{<<"method">> := Method, <<"path">> := Path}, <<"contentType">> := Type,
          <<"bodies">> := #{<<"cases">> := Cases}, <<"responses">> := #{<<"cases">> := [Served | _]}} =
            oauth(<<"register">>),
        [begin
             Origin = vpndetection_oauth_origin:start([Served]),
             Client = vpndetection:new(#{base_url => <<(vpndetection_oauth_origin:base_url(Origin))/binary, "///">>,
                                         timeout_ms => 2000}),
             Options = maps:from_list([{client_name, N} || N <- [maps:get(<<"clientName">>, Args, undefined)],
                                                          N =/= undefined]),
             Uris = maps:get(<<"redirectUris">>, Args),
             ?assertMatch({Name, {ok, _}}, {Name, bounded(fun() -> vpndetection:oauth_register(Client, Uris, Options) end)}),
             [#{method := SentMethod, path := SentPath, headers := Headers, body := Sent}] =
                 vpndetection_oauth_origin:requests(Origin),
             ?assertEqual({Name, Method, Path}, {Name, SentMethod, SentPath}),
             SentType = proplists:get_value(<<"content-type">>, Headers, <<>>),
             ?assertEqual({Name, {0, byte_size(Type)}}, {Name, binary:match(SentType, Type)}),
             ?assertEqual({Name, Body}, {Name, json:decode(Sent)}),
             vpndetection_oauth_origin:stop(Origin)
         end || #{<<"name">> := Name, <<"args">> := Args, <<"body">> := Body} <- Cases]
    end}.

register_refuses_an_empty_uri_before_sending_test_() ->
    {timeout, 60, fun() ->
        Corpus = [Uris || #{<<"args">> := #{<<"redirectUris">> := Uris}}
                              <- maps:get(<<"cases">>, maps:get(<<"refusals">>, oauth(<<"register">>)))],
        Local = [[<<"http://127.0.0.1/cb", 16#ff>>], ["http://127.0.0.1/cb" ++ [16#d800]], <<"http://127.0.0.1/cb">>],
        [begin
             {Origin, Client} = keyless([]),
             ?assertMatch({Uris, {error, #{kind := bad_request}}},
                          {Uris, bounded(fun() -> vpndetection:oauth_register(Client, Uris) end)}),
             ?assertEqual({Uris, []}, {Uris, vpndetection_oauth_origin:requests(Origin)}),
             vpndetection_oauth_origin:stop(Origin)
         end || Uris <- Corpus ++ Local]
    end}.

register_decodes_on_presence_and_refuses_what_it_cannot_read_test_() ->
    {timeout, 60, fun() ->
        #{<<"responses">> := #{<<"cases">> := Responses}, <<"unreadable">> := #{<<"cases">> := Unreadable},
          <<"errors">> := Errors, <<"retries">> := Retries} = oauth(<<"register">>),
        Uris = [<<"http://127.0.0.1/cb">>],
        [begin
             {Origin, Client} = keyless([Case]),
             {ok, Answer} = bounded(fun() -> vpndetection:oauth_register(Client, Uris) end),
             [?assertEqual({Name, Member, Value}, {Name, Member, maps:get(atom(Member), Answer, missing)})
              || Member := Value <- Present],
             [?assertEqual({Name, Member, error}, {Name, Member, maps:find(atom(Member), Answer)})
              || Member <- Absent],
             vpndetection_oauth_origin:stop(Origin)
         end || #{<<"name">> := Name, <<"expect">> := #{<<"present">> := Present, <<"absent">> := Absent}} = Case
                <- Responses],
        [begin
             Origin = vpndetection_oauth_origin:start([Case]),
             Client = vpndetection:new(#{base_url => vpndetection_oauth_origin:base_url(Origin),
                                         timeout_ms => 2000, retries => 0}),
             Outcome = bounded(fun() -> vpndetection:oauth_register(Client, Uris) end),
             ?assertMatch({Name, {error, #{kind := server_error, status := Status}}}, {Name, Outcome}),
             {error, Error} = Outcome,
             ?assertNot(maps:is_key(error_code, Error)),
             ?assertEqual({Name, 1}, {Name, length(vpndetection_oauth_origin:requests(Origin))}),
             vpndetection_oauth_origin:stop(Origin)
         end || #{<<"name">> := Name, <<"status">> := Status} = Case <- Unreadable],
        [begin
             {Origin, Client} = keyless([Case]),
             {error, Error} = bounded(fun() -> vpndetection:oauth_register(Client, Uris) end),
             assert_error(Name, Expect, Error),
             vpndetection_oauth_origin:stop(Origin)
         end || #{<<"name">> := Name, <<"expect">> := Expect} = Case <- Errors],
        [begin
             Origin = vpndetection_oauth_origin:start(Script),
             Client = vpndetection:new(#{base_url => vpndetection_oauth_origin:base_url(Origin),
                                         timeout_ms => 2000}),
             Outcome = bounded(fun() -> vpndetection:oauth_register(Client, maps:get(<<"redirectUris">>, Args)) end),
             ?assertEqual({Name, maps:get(<<"requests">>, Expect)},
                          {Name, length(vpndetection_oauth_origin:requests(Origin))}),
             assert_outcome(Name, Expect, Outcome),
             vpndetection_oauth_origin:stop(Origin)
         end || #{<<"name">> := Name, <<"args">> := Args, <<"responses">> := Script, <<"expect">> := Expect}
                <- Retries]
    end}.

a_2xx_that_is_not_its_type_is_an_ordinary_server_error_test_() ->
    {timeout, 60, fun() ->
        Answers = [
            #{<<"status">> => 200,
              <<"body">> => #{<<"token_type">> => <<"Bearer">>, <<"expires_in">> => 3600}},
            #{<<"status">> => 200, <<"body">> => #{<<"access_token">> => <<"mo_at_x">>,
                                                   <<"token_type">> => <<"Bearer">>,
                                                   <<"expires_in">> => <<"3600">>}},
            #{<<"status">> => 200, <<"rawBody">> => <<"this is not JSON">>}
        ],
        [begin
             {Origin, Client} = keyless([Answer]),
             Outcome = bounded(fun() ->
                 vpndetection:oauth_exchange_device_code(Client, ?CLIENT_ID, <<"mo_dc_x">>)
             end),
             ?assertEqual({Answer, 1}, {Answer, length(vpndetection_oauth_origin:requests(Origin))}),
             ?assertMatch({error, #{kind := server_error, status := 200}}, Outcome),
             {error, Error} = Outcome,
             ?assertNot(maps:is_key(error_code, Error)),
             vpndetection_oauth_origin:stop(Origin)
         end || Answer <- Answers]
    end}.

-define(INVALID_TIMEOUTS, [0, -1, 1.5, foo, 4294967296, 1 bsl 64]).

%% httpc would fail the exchange at once, run it unbounded, or raise, so each is
%% refused as `bad_request' before any request and, by the poll, before a wait.
a_per_call_timeout_out_of_range_is_refused_before_any_request_or_wait_test_() ->
    {timeout, 60, fun() ->
        {Origin, Client} = keyless([]),
        {Clock, Fake} = fake_clock(),
        [#{<<"device">> := Device} | _] = cases(<<"poll">>),
        Calls = [
            {metadata, fun(Options) -> vpndetection:oauth_metadata(Client, Options) end},
            {revoke, fun(Options) ->
                vpndetection:oauth_revoke(Client, ?CLIENT_ID, <<"mo_rt_x">>, Options)
            end},
            {exchange_authorization_code, fun(Options) ->
                vpndetection:oauth_exchange_authorization_code(Client, ?CLIENT_ID, <<"mo_ac_x">>, <<"v">>,
                                                               <<"http://r">>, Options)
            end},
            {poll_device_token, fun(Options) ->
                Polled = Options#{clock => Fake},
                vpndetection:oauth_poll_device_token(Client, ?CLIENT_ID, device(Device), Polled)
            end}
        ],
        [?assertMatch({Name, V, {error, #{kind := bad_request, retryable := false}}},
                      {Name, V, bounded(fun() -> Call(#{timeout_ms => V}) end)})
         || {Name, Call} <- Calls, V <- ?INVALID_TIMEOUTS],
        ?assertEqual([], vpndetection_oauth_origin:requests(Origin)),
        ?assertEqual([], waits(Clock)),
        vpndetection_oauth_origin:stop(Origin)
    end}.

%% No corpus case: every response there decodes. One member left out per case,
%% since a body missing several at once passes against a decoder that defaults
%% any single one of them.
an_answer_missing_any_one_required_member_is_an_ordinary_server_error_test_() ->
    {timeout, 60, fun() ->
        Responses = oauth(<<"responses">>),
        Every = lists:foldl(fun(Type, Acc) ->
            [#{<<"body">> := Body} | _] = maps:get(Type, Responses),
            maps:merge(Acc, Body)
        end, #{}, [<<"metadata">>, <<"deviceAuthorization">>, <<"token">>]),
        Required = [
            {<<"metadata">>, [<<"issuer">>, <<"authorization_endpoint">>, <<"token_endpoint">>]},
            {<<"deviceAuthorization">>, [<<"device_code">>, <<"user_code">>, <<"verification_uri">>,
                                         <<"expires_in">>, <<"interval">>]},
            {<<"exchangeDeviceCode">>, [<<"access_token">>, <<"token_type">>, <<"expires_in">>]}
        ],
        Args = #{<<"clientId">> => ?CLIENT_ID, <<"deviceCode">> => <<"mo_dc_x">>},
        %% Discovery and device authorization take the client's retries, 2 by
        %% default, so an answer they cannot read is sent three times; an exchange
        %% spends what it presents and is sent once.
        Sends = #{<<"metadata">> => 3, <<"deviceAuthorization">> => 3, <<"exchangeDeviceCode">> => 1},
        [begin
             Sent = maps:get(Operation, Sends),
             Answer = #{<<"status">> => 200, <<"body">> => maps:remove(Member, Every)},
             {Origin, Client} = keyless(lists:duplicate(Sent, Answer)),
             Outcome = bounded(fun() -> call(Client, Operation, Args) end),
             ?assertEqual({Operation, Member, Sent},
                          {Operation, Member, length(vpndetection_oauth_origin:requests(Origin))}),
             ?assertMatch({Operation, Member, {error, #{kind := server_error, status := 200, retryable := true}}},
                          {Operation, Member, Outcome}),
             {error, Error} = Outcome,
             ?assertNot(maps:is_key(error_code, Error)),
             vpndetection_oauth_origin:stop(Origin)
         end || {Operation, Members} <- Required, Member <- Members]
    end}.

%% Against an origin that stalls past both bounds, each function's own 300 ms
%% fires rather than the client's 4 s. The poll's bounds its exchange.
every_oauth_function_takes_a_per_call_timeout_test_() ->
    {timeout, 90, fun() ->
        Origin = vpndetection_origin:start(#{delay_ms => 8000}),
        Client = vpndetection:new(#{base_url => vpndetection_origin:base_url(Origin),
                                    cache => false, retries => 0, timeout_ms => 4000}),
        {_Clock, Fake} = fake_clock(),
        [#{<<"device">> := Device} | _] = maps:get(<<"cases">>, oauth(<<"poll">>)),
        PerCall = #{timeout_ms => 300},
        Calls = [
            {metadata, fun() -> vpndetection:oauth_metadata(Client, PerCall) end},
            {device_authorization,
             fun() -> vpndetection:oauth_device_authorization(Client, ?CLIENT_ID, PerCall) end},
            {exchange_device_code,
             fun() -> vpndetection:oauth_exchange_device_code(Client, ?CLIENT_ID, <<"mo_dc">>, PerCall) end},
            {exchange_refresh_token,
             fun() -> vpndetection:oauth_exchange_refresh_token(Client, ?CLIENT_ID, <<"mo_rt">>, PerCall) end},
            {revoke, fun() -> vpndetection:oauth_revoke(Client, ?CLIENT_ID, <<"mo_rt_x">>, PerCall) end},
            {exchange_authorization_code, fun() ->
                vpndetection:oauth_exchange_authorization_code(Client, ?CLIENT_ID, <<"mo_ac">>, <<"v">>,
                                                               <<"http://r">>, PerCall)
            end},
            {poll_device_token, fun() ->
                Options = PerCall#{clock => Fake},
                vpndetection:oauth_poll_device_token(Client, ?CLIENT_ID, device(Device), Options)
            end}
        ],
        [begin
             {Micros, Outcome} = timer:tc(fun() -> bounded(Call) end),
             ?assertMatch({Name, {error, #{kind := network}}}, {Name, Outcome}),
             ?assert(Micros < 2000000)
         end || {Name, Call} <- Calls],
        vpndetection_origin:stop(Origin)
    end}.

%% RFC 7636's vector, then generated pairs: 43 characters of base64url, each its
%% own challenge, never the same verifier twice.
a_pkce_pair_matches_the_rfc_vector_and_is_never_reused_test() ->
    #{<<"verifier">> := Verifier, <<"challenge">> := Challenge, <<"method">> := Method,
      <<"generatedVerifierPattern">> := Pattern} = maps:get(<<"pkce">>, oauth(<<"deferred">>)),
    ?assertEqual(Challenge, vpndetection:oauth_pkce_challenge(Verifier)),
    ?assertEqual(Challenge, vpndetection:oauth_pkce_challenge(binary_to_list(Verifier))),
    Pairs = [vpndetection:oauth_create_pkce() || _ <- [1, 2]],
    [begin
         ?assertMatch({match, _}, re:run(V, Pattern)),
         ?assertEqual(vpndetection:oauth_pkce_challenge(V), C),
         ?assertEqual(Method, M),
         ?assertEqual([challenge, method, verifier], lists:sort(maps:keys(Pair)))
     end || #{verifier := V, challenge := C, method := M} = Pair <- Pairs],
    [#{verifier := First}, #{verifier := Second}] = Pairs,
    ?assertNotEqual(First, Second).

the_authorization_url_is_built_exactly_and_sends_nothing_test_() ->
    {timeout, 30, fun() ->
        [begin
             Client = vpndetection:new(#{base_url => Base}),
             Options = maps:from_list([{Key, V} || {Name, Key} <- [{<<"scope">>, scope}, {<<"state">>, state},
                                                                   {<<"resource">>, resource}],
                                                   {ok, V} <- [maps:find(Name, Case)]]),
             ?assertEqual({Name0, {ok, Expect}},
                          {Name0, vpndetection:oauth_authorization_url(Client, ClientId, Redirect, Challenge,
                                                                       Options)})
         end || #{<<"name">> := Name0, <<"baseUrl">> := Base, <<"clientId">> := ClientId,
                  <<"redirectUri">> := Redirect, <<"codeChallenge">> := Challenge,
                  <<"expect">> := Expect} = Case <- maps:get(<<"authorizationUrl">>, oauth(<<"deferred">>))],
        {Origin, Keyless} = keyless([]),
        {ok, _} = vpndetection:oauth_authorization_url(Keyless, "c", "http://127.0.0.1:8765/cb", "x"),
        ?assertEqual([], vpndetection_oauth_origin:requests(Origin)),
        vpndetection_oauth_origin:stop(Origin)
    end}.

an_empty_option_is_left_out_and_an_empty_or_unencodable_value_refused_test() ->
    Client = vpndetection:new(#{base_url => <<"https://vpndetection.io">>}),
    Url = fun(Id, Redirect, Challenge, Options) ->
        vpndetection:oauth_authorization_url(Client, Id, Redirect, Challenge, Options)
    end,
    ?assertEqual(Url(<<"c">>, <<"r">>, <<"x">>, #{}),
                 Url(<<"c">>, <<"r">>, <<"x">>, #{scope => <<>>, state => "", resource => <<>>})),
    [?assertMatch({error, #{kind := bad_request, retryable := false}}, Url(Id, R, X, #{}))
     || {Id, R, X} <- [{<<>>, <<"r">>, <<"x">>}, {<<"c">>, "", <<"x">>}, {<<"c">>, <<"r">>, <<>>}]],
    [?assertMatch({error, #{kind := bad_request}}, Url(<<"c">>, <<"r">>, <<"x">>, #{state => Bad}))
     || Bad <- [<<16#ff>>, [16#D800], [foo]]].

call(Client, <<"metadata">>, _Args) ->
    vpndetection:oauth_metadata(Client);
call(Client, <<"deviceAuthorization">>, #{<<"clientId">> := ClientId} = Args) ->
    Named = [{<<"scope">>, scope}, {<<"resource">>, resource}],
    Options = maps:from_list([{Key, Value} || {Name, Key} <- Named, Value <- [maps:get(Name, Args, undefined)],
                                              Value =/= undefined]),
    vpndetection:oauth_device_authorization(Client, ClientId, Options);
call(Client, <<"exchangeDeviceCode">>, #{<<"clientId">> := ClientId, <<"deviceCode">> := Code}) ->
    vpndetection:oauth_exchange_device_code(Client, ClientId, Code);
call(Client, <<"exchangeRefreshToken">>, #{<<"clientId">> := ClientId, <<"refreshToken">> := Token}) ->
    vpndetection:oauth_exchange_refresh_token(Client, ClientId, Token);
call(Client, <<"exchangeAuthorizationCode">>, #{<<"clientId">> := ClientId, <<"code">> := Code,
                                                <<"codeVerifier">> := Verifier, <<"redirectUri">> := Uri}) ->
    vpndetection:oauth_exchange_authorization_code(Client, ClientId, Code, Verifier, Uri);
call(Client, <<"revoke">>, #{<<"clientId">> := ClientId, <<"token">> := Token}) ->
    case vpndetection:oauth_revoke(Client, ClientId, Token) of
        ok -> {ok, revoked};
        Other -> Other
    end.

assert_requested(Endpoint, #{method := Method, path := Path}, Name) ->
    #{<<"method">> := Expected, <<"path">> := ExpectedPath} = maps:get(Endpoint, oauth(<<"endpoints">>)),
    ?assertEqual({Name, Expected, ExpectedPath}, {Name, Method, Path}).

assert_polled(Name, ClientId, #{<<"device_code">> := Code}, #{body := Body} = Request) ->
    assert_requested(<<"token">>, Request, Name),
    Fields = #{<<"grant_type">> => <<"urn:ietf:params:oauth:grant-type:device_code">>,
               <<"device_code">> => Code, <<"client_id">> => ClientId},
    ?assertEqual({Name, Fields}, {Name, maps:from_list(uri_string:dissect_query(Body))}).

assert_error(Name, #{<<"type">> := <<"client">>} = Expect, Error) ->
    assert_ordinary(Name, Expect, Error),
    ?assertEqual({Name, false}, {Name, maps:is_key(error_code, Error)});
assert_error(Name, #{<<"type">> := Type} = Expect, Error) ->
    assert_ordinary(Name, Expect, Error),
    Code = maps:get(<<"errorCode">>, Expect),
    ?assertEqual({Name, Code}, {Name, maps:get(error_code, Error, missing)}),
    ?assertEqual({Name, Type}, {Name, type_of(Code)}),
    Description = case maps:get(<<"errorDescription">>, Expect) of
        null -> error;
        Text -> {ok, Text}
    end,
    ?assertEqual({Name, Description}, {Name, maps:find(error_description, Error)}),
    ?assertEqual({Name, maps:get(<<"message">>, Expect)}, {Name, maps:get(message, Error)}).

assert_ordinary(Name, Expect, Error) ->
    ?assertEqual({Name, maps:get(<<"status">>, Expect)}, {Name, maps:get(status, Error, null)}),
    Kind = binary_to_existing_atom(maps:get(<<"kind">>, Expect)),
    ?assertEqual({Name, Kind}, {Name, maps:get(kind, Error)}),
    ?assertEqual({Name, maps:get(<<"retryable">>, Expect)}, {Name, maps:get(retryable, Error)}).

assert_outcome(Name, #{<<"outcome">> := <<"ok">>}, Outcome) ->
    ?assertMatch({Name, {ok, _}}, {Name, Outcome});
assert_outcome(Name, #{<<"outcome">> := <<"client">>, <<"kind">> := Kind}, Outcome) ->
    ?assertMatch({Name, {error, _}}, {Name, Outcome}),
    {error, Error} = Outcome,
    ?assertEqual({Name, binary_to_existing_atom(Kind), false},
                 {Name, maps:get(kind, Error), maps:is_key(error_code, Error)});
assert_outcome(Name, #{<<"outcome">> := <<"oauth">>, <<"errorCode">> := Code}, Outcome) ->
    ?assertMatch({Name, {error, #{error_code := Code}}}, {Name, Outcome}).

%% The corpus's four outcomes. Erlang has no error subtypes, so `accessDenied'
%% and `expiredToken' are the refusals with those codes.
assert_poll_outcome(Name, #{<<"outcome">> := <<"token">>} = Expect, Outcome) ->
    ?assertMatch({Name, {ok, _}}, {Name, Outcome}),
    {ok, Token} = Outcome,
    [?assertEqual({Name, Member, Value}, {Name, Member, maps:get(atom(Member), Token, missing)})
     || Member := Value <- maps:get(<<"token">>, Expect, #{})];
assert_poll_outcome(Name, #{<<"outcome">> := <<"client">>} = Expect, Outcome) ->
    ?assertMatch({Name, {error, _}}, {Name, Outcome}),
    {error, Error} = Outcome,
    Kind = binary_to_existing_atom(maps:get(<<"kind">>, Expect)),
    ?assertEqual({Name, Kind, maps:get(<<"retryable">>, Expect)},
                 {Name, maps:get(kind, Error), maps:get(retryable, Error)}),
    ?assertNot(maps:is_key(error_code, Error));
assert_poll_outcome(Name, #{<<"outcome">> := Type} = Expect, Outcome) ->
    ?assertMatch({Name, {error, #{error_code := _}}}, {Name, Outcome}),
    {error, Error} = Outcome,
    Code = maps:get(error_code, Error),
    case Type of
        <<"oauth">> -> ?assertEqual({Name, maps:get(<<"errorCode">>, Expect)}, {Name, Code});
        _ -> ?assertEqual({Name, Type}, {Name, type_of(Code)})
    end,
    case maps:find(<<"status">>, Expect) of
        {ok, Status} -> ?assertEqual({Name, Status}, {Name, maps:get(status, Error, null)});
        error -> ok
    end.

type_of(<<"access_denied">>) -> <<"accessDenied">>;
type_of(<<"expired_token">>) -> <<"expiredToken">>;
type_of(_Code) -> <<"oauth">>.

keyless(Script) ->
    Origin = vpndetection_oauth_origin:start(Script),
    {Origin, vpndetection:new(#{base_url => vpndetection_oauth_origin:base_url(Origin),
                                cache => false, timeout_ms => 2000})}.

success_for(Endpoint) ->
    [First | _] = maps:get(Endpoint, oauth(<<"responses">>)),
    First.

%% The corpus's device authorization, as `oauth_device_authorization' answers one.
device(Device) ->
    maps:from_list([{atom(K), V} || K := V <- Device]).

%% Runs the call in a process of its own and fails the test from OUTSIDE when it
%% has not settled, killing it: a bound raised inside the loop could be caught.
bounded(Fun) ->
    Parent = self(),
    Ref = make_ref(),
    {Pid, Monitor} = spawn_monitor(fun() -> Parent ! {Ref, Fun()} end),
    receive
        {Ref, Result} ->
            erlang:demonitor(Monitor, [flush]),
            Result;
        {'DOWN', Monitor, process, Pid, Reason} ->
            error({call_crashed, Reason})
    after ?BOUND_MS ->
        exit(Pid, kill),
        error(still_running_after_15s_which_is_a_loop_that_never_ends)
    end.

%% The timer can wake just before the monotonic clock reaches the deadline.
a_wait_to_the_deadline_ends_the_poll_even_if_the_timer_wakes_early_test() ->
    {Clock, {Wait, Now}} = fake_clock(),
    Early = fun(Ms) -> Wait(Ms - 1) end,
    Http = fun(_) -> {ok, #{status => 400, headers => [], body => <<"{\"error\":\"access_denied\"}">>}} end,
    Client = vpndetection:new(#{http => Http, retries => 0, cache => false}),
    Device = #{device_code => <<"mo_dc_x">>, expires_in => 1, interval => 1},
    {error, Error} = vpndetection:oauth_poll_device_token(Client, ?CLIENT_ID, Device, #{clock => {Early, Now}}),
    ?assertEqual([999], waits(Clock)),
    ?assertMatch(#{error_code := <<"expired_token">>}, Error),
    ?assertNot(maps:is_key(status, Error)).

%% A device built by hand may hold a fractional `expires_in'. No sleep takes a float, so
%% the poll raised `timeout_value' at the deadline; it waits whole milliseconds.
a_fractional_expiry_waits_whole_milliseconds_and_expires_test_() ->
    [{lists:flatten(io_lib:format("~p", [ExpiresIn])), fun() ->
        {Clock, Fake} = fake_clock(),
        Http = fun(_) -> {ok, #{status => 400, headers => [],
                                body => <<"{\"error\":\"authorization_pending\"}">>}} end,
        Client = vpndetection:new(#{http => Http, retries => 0}),
        Outcome = bounded(fun() ->
            vpndetection:oauth_poll_device_token(Client, ?CLIENT_ID,
                                                 #{device_code => <<"mo_dc_x">>, expires_in => ExpiresIn, interval => 1},
                                                 #{clock => Fake})
        end),
        ?assertMatch({error, #{error_code := <<"expired_token">>}}, Outcome),
        ?assertEqual(Waits, waits(Clock)),
        [?assert(is_integer(Ms)) || Ms <- waits(Clock)]
     end} || {ExpiresIn, Waits} <- [{0.5, [500]}, {1.5, [1000, 500]}, {2.0, [1000, 1000]}]].

%% Replaces BOTH the poll's wait and its clock, so the waits are asserted exactly
%% and cost nothing. Past ?WAIT_CAP waits it never answers, which parks a runaway
%% poll where `bounded/1' ends it.
fake_clock() ->
    Pid = spawn_link(fun() -> clock(0, []) end),
    {Pid, {fun(Ms) -> ask_clock(Pid, {wait, Ms}) end, fun() -> ask_clock(Pid, now) end}}.

clock(Now, Waits) ->
    receive
        {_From, _Ref, {wait, _Ms}} when length(Waits) >= ?WAIT_CAP ->
            clock(Now, Waits);
        {From, Ref, {wait, Ms}} ->
            From ! {Ref, ok},
            clock(Now + Ms, [Ms | Waits]);
        {From, Ref, now} ->
            From ! {Ref, Now},
            clock(Now, Waits);
        {From, Ref, waits} ->
            From ! {Ref, lists:reverse(Waits)},
            clock(Now, Waits)
    end.

waits(Clock) ->
    ask_clock(Clock, waits).

ask_clock(Pid, Message) ->
    Ref = make_ref(),
    Pid ! {self(), Ref, Message},
    receive
        {Ref, Reply} -> Reply
    end.

oauth(Key) ->
    maps:get(Key, maps:get(<<"oauth">>, testdata())).

cases(Key) ->
    maps:get(<<"cases">>, oauth(Key)).

testdata() ->
    {ok, Raw} = file:read_file("testdata/testdata.json"),
    json:decode(Raw).

%% Corpus member names are the surfaced ones, which the decoder holds as atoms;
%% an existing-atom lookup fails loudly on a name the library never mentions.
atom(Name) ->
    _ = code:ensure_loaded(vpndetection_oauth),
    binary_to_existing_atom(Name).
