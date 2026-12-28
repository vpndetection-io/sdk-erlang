%% Asserts the shared conformance corpus that every VPNDetection SDK asserts.
%%
%% The corpus is generated into testdata/ and is identical across languages, so a
%% behavior that drifts here fails here rather than surfacing as two client
%% libraries quietly disagreeing about the same address.
-module(vpndetection_conformance_tests).

-include_lib("eunit/include/eunit.hrl").

%% The members a lookup case's `expect' and `bogonResponse' compare whole.
-define(LOOKUP_MEMBERS, [<<"vpn">>, <<"hosting">>, <<"resproxy">>, <<"dcproxy">>, <<"mobproxy">>, <<"ispproxy">>,
                         <<"pubproxy">>, <<"bot">>, <<"location">>, <<"asn">>,
                         <<"carrier">>, <<"satellite">>, <<"ssh">>, <<"smtp">>, <<"web">>,
                         <<"dns_resolver">>, <<"bittorrent">>, <<"company">>, <<"hostname">>, <<"abuse">>]).
-define(BOGON_MEMBERS, [<<"location">>, <<"asn">>, <<"web">>, <<"hostname">>, <<"company">>, <<"abuse">>]).

is_bogon_test_() ->
    [{binary_to_list(<<Ip/binary, " (", Why/binary, ")">>),
      ?_assertEqual(Expect, vpndetection:is_bogon(Ip))}
     || #{<<"ip">> := Ip, <<"expect">> := Expect, <<"why">> := Why} <- corpus(<<"isBogon">>)].

%% A server listening on :: sees every IPv4 visitor as ::ffff:a.b.c.d. Read
%% whole that is inside ::ffff:0:0/96, so an SDK that did not unmap answered
%% each one locally as a bogon and never asked.
an_ipv4_mapped_address_is_the_ipv4_address_it_carries_test_() ->
    [{binary_to_list(Ip), fun() -> assert_mapped(C) end}
     || #{<<"ip">> := Ip} = C <- corpus(<<"ipv4Mapped">>)].

assert_mapped(#{<<"ip">> := Ip, <<"carries">> := Carries, <<"expect">> := Expect}) ->
    ?assertEqual(Expect, vpndetection:is_bogon(Ip)),
    Stub = vpndetection_stub:start(#{
        Carries => #{body => #{<<"ip">> => Carries, <<"is_vpn">> => true}}
    }),
    Self = self(),
    Http = fun(Request) ->
        Self ! {sent, maps:get(body, Request, <<>>)},
        (vpndetection_stub:http(Stub))(Request)
    end,
    Client = vpndetection:new(#{http => Http, retries => 0}),
    {ok, Result} = vpndetection:lookup(Client, Ip),
    ?assertEqual(Carries, maps:get(ip, Result)),
    case Expect of
        true ->
            ?assertMatch(#{is_bogon := true}, Result),
            ?assertEqual(0, vpndetection_stub:calls(Stub));
        false ->
            ?assertEqual(1, vpndetection_stub:calls(Stub)),
            {ok, _} = vpndetection:lookup(Client, Carries),
            ?assertEqual(1, vpndetection_stub:calls(Stub)),
            %% The mapped form alone: asked beside its plain form, a batch that
            %% sent the address as given would still have been answered for it.
            flush_sent(),
            Batch = vpndetection:new(#{http => Http, retries => 0}),
            Got = vpndetection:lookup_batch(Batch, [Ip]),
            ?assertEqual([Ip], maps:keys(Got)),
            ?assertMatch({ok, #{ip := Carries}}, maps:get(Ip, Got)),
            ?assertEqual([Carries], sent_ips()),
            vpndetection:close(Batch)
    end,
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

flush_sent() ->
    receive {sent, _} -> flush_sent() after 0 -> ok end.

%% The addresses every POST /batch since the flush carried; a GET has no body.
sent_ips() ->
    receive
        {sent, Body} ->
            case iolist_to_binary(Body) of
                <<>> -> sent_ips();
                Json -> maps:get(<<"ips">>, json:decode(Json)) ++ sent_ips()
            end
    after 0 ->
        []
    end.

bogon_is_answered_locally_in_the_widest_shape_test() ->
    Stub = vpndetection_stub:start(#{}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false}),
    {ok, Result} = vpndetection:lookup(Client, <<"10.0.0.1">>),

    ?assertEqual(true, maps:get(is_bogon, Result)),
    ?assertEqual(<<"10.0.0.1">>, maps:get(ip, Result)),
    #{<<"flagsFalse">> := Flags, <<"emptyObjects">> := Objects} = Bogon = corpus(<<"bogonResponse">>),
    [?assertEqual({F, false}, {F, maps:get(atom(F), Result, missing)}) || F <- Flags],
    [?assertEqual({O, #{}}, {O, maps:get(atom(O), Result, missing)}) || O <- Objects],
    %% Every key is read, so a member the corpus adds cannot pass here unasserted.
    ?assertEqual([], maps:keys(Bogon) -- [<<"why">>, <<"flagsFalse">>, <<"emptyObjects">> | ?BOGON_MEMBERS]),
    [assert_detail(Obj, Bogon, Result) || Obj <- ?BOGON_MEMBERS],
    ?assertEqual(0, vpndetection_stub:calls(Stub)),
    vpndetection_stub:stop(Stub).

lookup_preserves_absent_versus_false_test_() ->
    [{binary_to_list(Name), fun() -> assert_shape(Case) end}
     || #{<<"name">> := Name} = Case <- corpus(<<"lookup">>)].

assert_shape(#{<<"body">> := Body, <<"status">> := Status, <<"expect">> := Expect}) ->
    Ip = maps:get(<<"ip">>, Body),
    Stub = vpndetection_stub:start(#{Ip => #{status => Status, body => Body}}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 3}),
    %% A capped answer raises, and the error carries the answer, which is what the
    %% rest of the case reads; every other answer is returned.
    Result = case maps:find(<<"raises">>, Expect) of
        {ok, Raises} -> assert_raises(Raises, Stub, Client, Ip, Body);
        error -> {ok, Answer} = vpndetection:lookup(Client, Ip), Answer
    end,

    ?assertEqual(maps:get(<<"ip">>, Expect), maps:get(ip, Result)),
    ?assertEqual(maps:get(<<"isBogon">>, Expect), maps:get(is_bogon, Result)),
    maps:foreach(fun(K, V) ->
        ?assertEqual({K, V}, {K, maps:get(atom(K), Result, missing)})
    end, maps:get(<<"present">>, Expect, #{})),
    %% The whole point of the corpus: a plan-gated member the server did not send
    %% must be ABSENT, which is a different answer from present-and-false.
    [assert_left_out(K, Result) || K <- maps:get(<<"absent">>, Expect, [])],
    [?assertEqual({K, #{}}, {K, maps:get(atom(K), Result, missing)})
     || K <- maps:get(<<"emptyPresent">>, Expect, [])],
    %% Every key is read, so an expectation the corpus adds cannot pass here
    %% unasserted.
    ?assertEqual([], maps:keys(Expect) -- [<<"ip">>, <<"isBogon">>, <<"present">>, <<"absent">>,
                                           <<"emptyPresent">>, <<"raises">>, <<"heldAbsent">>
                                           | ?LOOKUP_MEMBERS]),
    [assert_detail(Obj, Expect, Result) || Obj <- ?LOOKUP_MEMBERS],
    [assert_held_absent(Held, Result) || Held <- maps:get(<<"heldAbsent">>, Expect, [])],
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% The call answers the error the case names, with the answer as its `result',
%% typed as the call's own answer, and answers it again from the cache without
%% a request: never retried, however many retries the client has.
assert_raises(Raises, Stub, Client, Ip, Body) ->
    ?assertEqual([<<"kind">>, <<"retryable">>, <<"status">>], lists:sort(maps:keys(Raises))),
    {error, Error} = vpndetection:lookup(Client, Ip),
    ?assertEqual(atom(maps:get(<<"kind">>, Raises)), maps:get(kind, Error)),
    ?assertEqual(maps:get(<<"retryable">>, Raises), maps:get(retryable, Error)),
    ?assertEqual(maps:get(<<"status">>, Raises), maps:get(status, Error)),
    ?assertEqual(<<"the organization's quota is used up; this answer has the basics">>,
                 maps:get(message, Error)),
    #{result := Result} = Error,
    ?assertEqual(Body, maps:get(raw, Result)),
    ?assertMatch(#{ip := Ip, cap_reached := true, is_bogon := false}, Result),
    ?assertEqual({error, Error}, vpndetection:lookup(Client, Ip)),
    ?assertEqual(1, vpndetection_stub:calls(Stub)),
    Result.

%% A member the wire left out is absent from the result map, `is_vpn' and the
%% AS's `type' too, and `raw' agrees that the answer did not carry it.
assert_left_out(K, Result) ->
    ?assertEqual({K, error}, {K, maps:find(atom(K), Result)}).

%% A held member is the language's absence on a basics answer: never `false' or
%% `<<>>' standing for "not in this answer".
assert_held_absent(<<"is_vpn">> = Held, Result) ->
    ?assertEqual({Held, error}, {Held, maps:find(is_vpn, Result)}),
    ?assertEqual({Held, false}, {Held, maps:is_key(<<"is_vpn">>, maps:get(raw, Result))});
assert_held_absent(<<"asn.type">> = Held, Result) ->
    ?assertEqual({Held, error}, {Held, maps:find(type, maps:get(asn, Result))}),
    ?assertEqual({Held, false}, {Held, maps:is_key(<<"type">>, maps:get(<<"asn">>, maps:get(raw, Result)))}).

%% A member the case names: a detail object key for key, a list such as `web'
%% row for row, and a value such as `hostname' as it is.
assert_detail(Obj, Expect, Result) ->
    case maps:find(Obj, Expect) of
        {ok, Want} -> assert_member(Obj, Want, maps:get(atom(Obj), Result, missing));
        error -> ok
    end.

assert_member(Obj, Want, Got) when is_map(Want) ->
    ?assertEqual({Obj, true}, {Obj, is_map(Got)}),
    maps:foreach(fun(K, V) ->
        ?assertEqual({Obj, K, V}, {Obj, K, maps:get(atom(K), Got, missing)})
    end, Want),
    ?assertEqual({Obj, map_size(Want)}, {Obj, map_size(Got)});
assert_member(Obj, Want, Got) when is_list(Want) ->
    ?assertEqual({Obj, length(Want)}, {Obj, length(Got)}),
    lists:foreach(fun({W, G}) -> assert_member(Obj, W, G) end, lists:zip(Want, Got));
assert_member(Obj, Want, Got) ->
    ?assertEqual({Obj, Want}, {Obj, Got}).

errors_are_classified_by_range_and_by_retry_after_test_() ->
    [{binary_to_list(Name), fun() -> assert_error(Case) end}
     || #{<<"name">> := Name} = Case <- corpus(<<"errors">>)].

assert_error(#{<<"status">> := Status, <<"headers">> := Headers, <<"body">> := Body,
               <<"expect">> := Expect}) ->
    Stub = vpndetection_stub:start(#{<<"1.1.1.1">> => #{status => Status, body => Body,
                                                        headers => Headers}}),
    %% No retries, so a retryable failure still surfaces rather than looping.
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 0}),
    {error, Error} = vpndetection:lookup(Client, <<"1.1.1.1">>),

    ?assertEqual(atom(maps:get(<<"kind">>, Expect)), maps:get(kind, Error)),
    ?assertEqual(maps:get(<<"retryable">>, Expect), maps:get(retryable, Error)),
    case maps:find(<<"message">>, Expect) of
        {ok, Message} -> ?assertEqual(Message, maps:get(message, Error));
        error -> ok
    end,
    case maps:find(<<"retryAfterSeconds">>, Expect) of
        {ok, Seconds} -> ?assertEqual(Seconds, maps:get(retry_after, Error));
        error -> ok
    end,
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

batch_dedupes_short_circuits_bogons_and_keys_by_address_test() ->
    Expect = batch_expect(<<"dedup-bogon-and-order-free-keying">>),
    Stub = vpndetection_stub:start(#{
        <<"1.1.1.1">> => #{body => #{<<"ip">> => <<"1.1.1.1">>, <<"is_vpn">> => false}},
        <<"8.8.8.8">> => #{body => #{<<"ip">> => <<"8.8.8.8">>, <<"is_vpn">> => false}}
    }),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub)}),
    Got = vpndetection:lookup_batch(Client, batch_input(<<"dedup-bogon-and-order-free-keying">>)),

    %% Erlang maps carry no insertion order, so the claim is the KEY SET: the
    %% deduplicated input, whatever order it was supplied in.
    ?assertEqual(lists:sort(maps:get(<<"keys">>, Expect)), lists:sort(maps:keys(Got))),
    ?assertEqual(maps:get(<<"httpRequests">>, Expect), vpndetection_stub:calls(Stub)),
    [?assertMatch({ok, #{is_bogon := true}}, maps:get(K, Got))
     || K <- maps:get(<<"bogonKeys">>, Expect)],
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

one_bad_address_does_not_lose_the_rest_of_the_batch_test() ->
    Expect = batch_expect(<<"partial-failure-does-not-fail-the-batch">>),
    Stub = vpndetection_stub:start(#{
        <<"1.1.1.1">> => #{body => #{<<"ip">> => <<"1.1.1.1">>, <<"is_vpn">> => false}}
    }),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 0}),
    Got = vpndetection:lookup_batch(Client, batch_input(<<"partial-failure-does-not-fail-the-batch">>)),

    ?assertEqual(lists:sort(maps:get(<<"keys">>, Expect)), lists:sort(maps:keys(Got))),
    Kinds = maps:get(<<"errorKinds">>, Expect),
    [begin
         {error, #{kind := Kind}} = maps:get(K, Got),
         ?assertEqual(binary_to_atom(maps:get(K, Kinds)), Kind)
     end || K <- maps:get(<<"errorKeys">>, Expect)],
    ?assertMatch({ok, #{is_vpn := false}}, maps:get(<<"1.1.1.1">>, Got)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

a_served_is_bogon_reaches_the_result_test() ->
    Stub = vpndetection_stub:start(#{
        <<"8.8.8.8">> => #{body => #{<<"ip">> => <<"8.8.8.8">>, <<"is_bogon">> => true, <<"is_vpn">> => false}},
        <<"8.8.4.4">> => #{body => #{<<"ip">> => <<"8.8.4.4">>, <<"is_bogon">> => false, <<"is_vpn">> => false}},
        <<"1.1.1.1">> => #{body => #{<<"ip">> => <<"1.1.1.1">>, <<"is_vpn">> => false}}
    }),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false}),

    ?assertMatch({ok, #{is_bogon := true}}, vpndetection:lookup(Client, <<"8.8.8.8">>)),
    ?assertMatch({ok, #{is_bogon := false}}, vpndetection:lookup(Client, <<"1.1.1.1">>)),
    Got = vpndetection:lookup_batch(Client, [<<"8.8.8.8">>, <<"8.8.4.4">>]),
    ?assertMatch({ok, #{is_bogon := true}}, maps:get(<<"8.8.8.8">>, Got)),
    ?assertMatch({ok, #{is_bogon := false}}, maps:get(<<"8.8.4.4">>, Got)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

cache_hit_issues_no_second_request_test() ->
    Name = <<"cache-hit-issues-no-second-request">>,
    Case = case_of(<<"batch">>, Name),
    Expect = maps:get(<<"expect">>, Case),
    Stub = vpndetection_stub:start(#{
        <<"1.1.1.1">> => #{body => #{<<"ip">> => <<"1.1.1.1">>, <<"is_vpn">> => false}}
    }),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub)}),
    Input = maps:get(<<"input">>, Case),
    [vpndetection:lookup_batch(Client, Input)
     || _ <- lists:seq(1, maps:get(<<"repeat">>, Case))],

    ?assertEqual(maps:get(<<"httpRequests">>, Expect), vpndetection_stub:calls(Stub)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

a_large_batch_is_sent_in_chunks_of_a_thousand_test() ->
    Name = <<"chunks-of-one-thousand">>,
    Input = batch_input(Name),
    Expect = batch_expect(Name),
    Stub = vpndetection_stub:start(maps:from_list(
        [{Ip, #{body => #{<<"ip">> => Ip, <<"is_vpn">> => false}}} || Ip <- Input])),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false}),
    Got = vpndetection:lookup_batch(Client, Input),

    ?assertEqual(maps:get(<<"keyCount">>, Expect), map_size(Got)),
    ?assertEqual(maps:get(<<"httpRequests">>, Expect), vpndetection_stub:calls(Stub)),
    [?assertMatch({ok, #{ip := Ip}}, maps:get(Ip, Got)) || Ip <- Input],
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% No cap on what one call takes: the chunking is the client's job.
an_uncapped_batch_is_chunked_rather_than_refused_test() ->
    Name = <<"uncapped-input-is-chunked">>,
    Input = batch_input(Name),
    Expect = batch_expect(Name),
    Stub = vpndetection_stub:start(maps:from_list(
        [{Ip, #{body => #{<<"ip">> => Ip, <<"is_vpn">> => false}}} || Ip <- Input])),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false}),
    Got = vpndetection:lookup_batch(Client, Input),

    ?assertEqual(maps:get(<<"httpRequests">>, Expect), vpndetection_stub:calls(Stub)),
    ?assertEqual(maps:get(<<"keyCount">>, Expect), map_size(Got)),
    [?assertMatch({ok, #{ip := Ip}}, maps:get(Ip, Got)) || Ip <- Input],
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% A per-entry failure carries no headers, so its 429 can only be a spent
%% quota, and a 500 is the server's; neither is retried per entry, because
%% retries belong to the call and the call succeeded.
an_entry_error_is_classified_by_its_status_test() ->
    Name = <<"an-entry-error-is-classified-by-its-status">>,
    Expect = batch_expect(Name),
    Stub = vpndetection_stub:start(#{
        <<"1.1.1.1">> => #{body => #{<<"ip">> => <<"1.1.1.1">>, <<"is_vpn">> => false}},
        <<"8.8.8.8">> => #{status => 429,
                           body => #{<<"error">> => <<"overage cap reached; raise or remove it in Billing">>}},
        <<"9.9.9.9">> => #{status => 500, body => #{<<"error">> => <<"lookup failed">>}}
    }),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 3}),
    Got = vpndetection:lookup_batch(Client, batch_input(Name)),

    ?assertEqual(lists:sort(maps:get(<<"keys">>, Expect)), lists:sort(maps:keys(Got))),
    [begin
         {error, #{kind := Kind}} = maps:get(K, Got),
         ?assertEqual(binary_to_atom(V), Kind)
     end || {K, V} <- maps:to_list(maps:get(<<"errorKinds">>, Expect))],
    ?assertEqual(maps:get(<<"httpRequests">>, Expect), vpndetection_stub:calls(Stub)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% An entry answered with `cap_reached' true is that entry's `quota_exceeded', not
%% retried, carrying the entry's answer, and the other entries still answer.
a_capped_entry_is_that_entrys_error_test() ->
    Name = <<"a-capped-entry-is-that-entrys-error">>,
    #{<<"served">> := Served, <<"expect">> := Expect} = Case = case_of(<<"batch">>, Name),
    ?assertEqual([<<"errorKeys">>, <<"errorKinds">>, <<"errorResultIp">>, <<"errorRetryable">>,
                  <<"errorStatus">>, <<"httpRequests">>, <<"keys">>], lists:sort(maps:keys(Expect))),
    Stub = served_stub(Served),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 3}),
    Got = vpndetection:lookup_batch(Client, maps:get(<<"input">>, Case)),

    ?assertEqual(lists:sort(maps:get(<<"keys">>, Expect)), lists:sort(maps:keys(Got))),
    ErrorKeys = maps:get(<<"errorKeys">>, Expect),
    [begin
         {error, Error} = maps:get(K, Got),
         ?assertEqual({K, atom(maps:get(K, maps:get(<<"errorKinds">>, Expect)))}, {K, maps:get(kind, Error)}),
         ?assertEqual({K, maps:get(K, maps:get(<<"errorRetryable">>, Expect))}, {K, maps:get(retryable, Error)}),
         ?assertEqual({K, maps:get(K, maps:get(<<"errorStatus">>, Expect))}, {K, maps:get(status, Error)}),
         ?assertEqual({K, maps:get(K, maps:get(<<"errorResultIp">>, Expect))},
                      {K, maps:get(ip, maps:get(result, Error))}),
         ?assertEqual({K, maps:get(K, Served)}, {K, maps:get(raw, maps:get(result, Error))})
     end || K <- ErrorKeys],
    [?assertMatch({K, {ok, #{cap_reached := false}}}, {K, maps:get(K, Got)})
     || K <- maps:get(<<"keys">>, Expect), not lists:member(K, ErrorKeys)],
    ?assertEqual(maps:get(<<"httpRequests">>, Expect), vpndetection_stub:calls(Stub)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% The cache holds a capped answer a minute at most, as before, and each hit raises
%% again with no request.
a_capped_answer_raises_again_from_the_cache_test() ->
    Name = <<"a-capped-answer-raises-again-from-cache">>,
    #{<<"served">> := Served, <<"expect">> := Expect} = Case = case_of(<<"batch">>, Name),
    ?assertEqual([<<"errorKeys">>, <<"errorKinds">>, <<"everyCallRaises">>, <<"httpRequests">>,
                  <<"keys">>, <<"maxTtlSeconds">>], lists:sort(maps:keys(Expect))),
    Stub = served_stub(Served),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 3}),
    Input = maps:get(<<"input">>, Case),
    Kinds = maps:get(<<"errorKinds">>, Expect),
    Before = erlang:monotonic_time(millisecond),
    Calls = [vpndetection:lookup_batch(Client, Input) || _ <- lists:seq(1, maps:get(<<"repeat">>, Case))],
    After = erlang:monotonic_time(millisecond),

    ?assert(maps:get(<<"everyCallRaises">>, Expect)),
    [begin
         ?assertEqual(lists:sort(maps:get(<<"keys">>, Expect)), lists:sort(maps:keys(Got))),
         [?assertMatch({K, {error, #{kind := Kind, result := #{cap_reached := true}}}},
                       {K, maps:get(K, Got)})
          || K <- maps:get(<<"errorKeys">>, Expect), Kind <- [atom(maps:get(K, Kinds))]]
     end || Got <- Calls],
    ?assertEqual(maps:get(<<"httpRequests">>, Expect), vpndetection_stub:calls(Stub)),
    #{cache := #{entries := Entries}} = Client,
    MaxMs = maps:get(<<"maxTtlSeconds">>, Expect) * 1000,
    [begin
         [{K, _Result, ExpiresAt, _Seq}] = ets:lookup(Entries, K),
         ?assertEqual({K, true}, {K, ExpiresAt =< After + MaxMs}),
         ?assertEqual({K, true}, {K, ExpiresAt >= Before})
     end || K <- maps:get(<<"errorKeys">>, Expect)],
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

served_stub(Served) ->
    vpndetection_stub:start(maps:map(fun(_Ip, Body) -> #{body => Body} end, Served)).

%% Each case serves a well-formed answer carrying a value no published list
%% holds, and the call hands it back as served. list and downloads unwrap their
%% envelope, so the answer is put back under its wire name for the corpus's
%% paths, which are wire names throughout, a number indexing a list.
a_closed_vocabulary_hands_back_a_value_it_was_not_built_with_test_() ->
    Calls = #{<<"myEntitlement">> => {<<"/api/v1/entitlement">>, fun vpndetection:my_entitlement/1, none},
              <<"listDatabases">> => {<<"/api/v1/database/list">>, fun vpndetection:database_list/1, <<"databases">>},
              <<"listDownloads">> => {<<"/api/v1/database/downloads">>, fun vpndetection:database_downloads/1,
                                      <<"downloads">>}},
    Cases = maps:get(<<"cases">>, corpus(<<"vocabulary">>)),
    [?_assert(length(Cases) >= 6)
     | [{maps:get(<<"name">>, C), fun() ->
            {Path, Call, Wrap, Name} = vocabulary_call(C, Calls),
            Stub = vpndetection_stub:start(#{Path => #{body => maps:get(<<"answer">>, C)}}),
            Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), api_key => <<"k">>, retries => 0}),
            {ok, Got} = Call(Client),
            Answer = case Wrap of none -> Got; Key -> #{Key => Got} end,
            maps:foreach(fun(Member, Want) ->
                Path1 = binary:split(Member, <<".">>, [global]),
                ?assertEqual({Member, Want}, {Member, member(Answer, Path1, Name)})
            end, maps:get(<<"expect">>, C)),
            vpndetection:close(Client),
            vpndetection_stub:stop(Stub)
        end} || C <- Cases]].

%% A lookup case names the address it asks; the others are calls of their own. With each, how a
%% path's step is spelled in the answer: a lookup's result has atom keys where the others keep the
%% wire's names.
vocabulary_call(#{<<"call">> := <<"lookup">>, <<"target">> := Ip}, _Calls) ->
    {Ip, fun(Client) -> vpndetection:lookup(Client, Ip) end, none, fun atom/1};
vocabulary_call(#{<<"call">> := Call}, Calls) ->
    {Path, Run, Wrap} = maps:get(Call, Calls),
    {Path, Run, Wrap, fun(Step) -> Step end}.

a_proxy_match_of_the_wrong_type_is_refused_test_() ->
    [{lists:flatten(io_lib:format("~s ~0p", [Detail, Match])), fun() ->
        Ip = <<"8.8.4.4">>,
        Answer = (vpndetection_stub:answer(Ip))#{Detail => #{<<"match">> => Match}},
        Stub = vpndetection_stub:start(#{Ip => #{body => Answer}}),
        Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 0}),
        ?assertMatch({error, #{kind := server_error, status := 200}}, vpndetection:lookup(Client, Ip)),
        vpndetection:close(Client),
        vpndetection_stub:stop(Stub)
     end} || Detail <- [<<"resproxy">>, <<"mobproxy">>], Match <- [null, 7]].

member(Value, [], _Name) -> Value;
member(List, [Step | Rest], Name) when is_list(List) ->
    member(lists:nth(binary_to_integer(Step) + 1, List), Rest, Name);
member(Map, [Step | Rest], Name) -> member(maps:get(Name(Step), Map), Rest, Name).

corpus(Key) ->
    maps:get(Key, testdata()).

testdata() ->
    {ok, Raw} = file:read_file(testdata_path()),
    json:decode(Raw).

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

case_of(Section, Name) ->
    [Case] = [C || #{<<"name">> := N} = C <- corpus(Section), N =:= Name],
    Case.

batch_expect(Name) ->
    maps:get(<<"expect">>, case_of(<<"batch">>, Name)).

batch_input(Name) ->
    maps:get(<<"input">>, case_of(<<"batch">>, Name)).

%% The corpus names fields the way the wire does. Turning one into the atom the
%% result map uses is an existing-atom lookup on purpose: a corpus key the
%% library never mentions must fail loudly rather than quietly assert that an
%% absent member is absent. Loading is forced because an atom only exists once
%% the module carrying it as a literal has been loaded.
atom(Name) ->
    _ = code:ensure_loaded(vpndetection_result),
    _ = code:ensure_loaded(vpndetection_error),
    binary_to_existing_atom(Name).
