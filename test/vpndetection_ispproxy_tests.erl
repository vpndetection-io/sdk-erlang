%% ISP Proxy IP: `is_ispproxy' and its `ispproxy' detail. Its own shape, with no
%% `hits', `hits_days_pct' or `providers_num', and on a paid plan alone: a free key's
%% answer has neither member, which reads as absent, never `false' or `#{}'.
-module(vpndetection_ispproxy_tests).

-include_lib("eunit/include/eunit.hrl").

-define(IP, <<"45.83.91.1">>).
-define(DETAIL, <<"{\"provider\":\"brightdata\",\"provider_name\":\"Bright Data\","
                  "\"first_seen\":\"2026-08-11\",\"last_seen\":\"2026-09-02\",\"confidence\":\"medium\"}">>).

body(Members) ->
    <<"{\"ip\":\"45.83.91.1\",\"is_vpn\":false", Members/binary, "}">>.

lookup(Body) ->
    Http = fun(_Request) -> {ok, #{status => 200, headers => [], body => Body}} end,
    Client = vpndetection:new(#{api_key => <<"k">>, retries => 0, http => Http, cache => false}),
    Answer = vpndetection:lookup(Client, ?IP),
    vpndetection:close(Client),
    Answer.

a_populated_ispproxy_reads_every_key_and_no_other_test() ->
    {ok, Result} = lookup(body(<<",\"is_ispproxy\":true,\"ispproxy\":", (?DETAIL)/binary>>)),
    ?assertEqual({ok, true}, maps:find(is_ispproxy, Result)),
    ?assertEqual({ok, #{provider => <<"brightdata">>, provider_name => <<"Bright Data">>,
                        first_seen => <<"2026-08-11">>, last_seen => <<"2026-09-02">>,
                        confidence => <<"medium">>}},
                 maps:find(ispproxy, Result)),
    #{<<"ispproxy">> := Wire} = maps:get(raw, Result),
    ?assertEqual([<<"confidence">>, <<"first_seen">>, <<"last_seen">>, <<"provider">>, <<"provider_name">>],
                 lists:sort(maps:keys(Wire))).

a_false_flag_has_an_empty_detail_test() ->
    {ok, Result} = lookup(body(<<",\"is_ispproxy\":false,\"ispproxy\":{}">>)),
    ?assertEqual({ok, false}, maps:find(is_ispproxy, Result)),
    ?assertEqual({ok, #{}}, maps:find(ispproxy, Result)).

%% A free key's answer has neither member: absent, as every paid member is.
an_answer_without_either_member_reads_both_absent_test() ->
    {ok, Result} = lookup(body(<<>>)),
    ?assertEqual(error, maps:find(is_ispproxy, Result)),
    ?assertEqual(error, maps:find(ispproxy, Result)),
    Raw = maps:get(raw, Result),
    ?assertEqual([false, false], [maps:is_key(<<"is_ispproxy">>, Raw), maps:is_key(<<"ispproxy">>, Raw)]).

a_range_no_provider_is_attributed_to_keeps_its_empty_strings_test() ->
    {ok, Result} = lookup(body(<<",\"is_ispproxy\":true,\"ispproxy\":{\"provider\":\"\",\"provider_name\":\"\","
                                 "\"first_seen\":\"2026-12-03\",\"last_seen\":\"2026-12-03\","
                                 "\"confidence\":\"low\"}">>)),
    ?assertMatch(#{ispproxy := #{provider := <<>>, provider_name := <<>>, confidence := <<"low">>}}, Result).

%% The three named values are the ones served today; a fourth is handed back as served.
confidence_reads_each_value_as_served_test_() ->
    [{binary_to_list(Confidence), fun() ->
        Detail = binary:replace(?DETAIL, <<"medium">>, Confidence),
        ?assertMatch({ok, #{ispproxy := #{confidence := Confidence}}},
                     lookup(body(<<",\"is_ispproxy\":true,\"ispproxy\":", Detail/binary>>)))
     end} || Confidence <- [<<"high">>, <<"medium">>, <<"low">>, <<"certain">>, <<>>, <<"HIGH">>]].

%% Each is an answer the call cannot read: the flag is no boolean, the detail no object, a key
%% of the wrong type, a date that is no day, a number for the confidence. A retried server error.
an_ispproxy_of_the_wrong_shape_is_a_retried_server_error_test_() ->
    Wrong = [<<",\"is_ispproxy\":\"yes\"">>,
             <<",\"is_ispproxy\":1">>,
             <<",\"is_ispproxy\":true,\"ispproxy\":[]">>,
             <<",\"is_ispproxy\":true,\"ispproxy\":\"brightdata\"">>,
             detail(<<"\"provider\":\"brightdata\"">>, <<"\"provider\":1">>),
             detail(<<"\"provider_name\":\"Bright Data\"">>, <<"\"provider_name\":[]">>),
             detail(<<"\"confidence\":\"medium\"">>, <<"\"confidence\":1">>),
             detail(<<"\"first_seen\":\"2026-08-11\"">>, <<"\"first_seen\":\"2026-02-30\"">>),
             detail(<<"\"first_seen\":\"2026-08-11\"">>, <<"\"first_seen\":\"2026-8-11\"">>),
             detail(<<"\"first_seen\":\"2026-08-11\"">>, <<"\"first_seen\":\"2026-08-11T10:00:00Z\"">>),
             detail(<<"\"last_seen\":\"2026-09-02\"">>, <<"\"last_seen\":\"tomorrow\"">>),
             detail(<<"\"last_seen\":\"2026-09-02\"">>, <<"\"last_seen\":\"2026-13-02\"">>),
             detail(<<"\"last_seen\":\"2026-09-02\"">>, <<"\"last_seen\":20260902">>)],
    [{binary_to_list(Members), fun() ->
        Sent = counters:new(1, []),
        Http = fun(_Request) ->
            counters:add(Sent, 1, 1),
            {ok, #{status => 200, headers => [], body => body(Members)}}
        end,
        Client = vpndetection:new(#{api_key => <<"k">>, retries => 1, http => Http, cache => false}),
        ?assertMatch({error, #{kind := server_error, retryable := true, status := 200}},
                     vpndetection:lookup(Client, ?IP)),
        ?assertEqual(2, counters:get(Sent, 1)),
        vpndetection:close(Client)
     end} || Members <- Wrong].

detail(From, To) ->
    <<",\"is_ispproxy\":true,\"ispproxy\":", (binary:replace(?DETAIL, From, To))/binary>>.

%% A batch entry is read on its own, as a lookup's answer is.
a_batch_entry_reads_ispproxy_and_one_that_cannot_be_read_fails_alone_test() ->
    Body = <<"{\"results\":{\"45.83.91.1\":{\"ip\":\"45.83.91.1\",\"is_vpn\":false,\"is_ispproxy\":true,"
             "\"ispproxy\":", (?DETAIL)/binary, "},"
             "\"8.8.8.8\":{\"ip\":\"8.8.8.8\",\"is_vpn\":false,\"is_ispproxy\":true,"
             "\"ispproxy\":{\"last_seen\":\"tomorrow\"}}}}">>,
    Http = fun(_Request) -> {ok, #{status => 200, headers => [], body => Body}} end,
    Client = vpndetection:new(#{api_key => <<"k">>, retries => 0, http => Http, cache => false}),
    Answers = vpndetection:lookup_batch(Client, [?IP, <<"8.8.8.8">>]),
    ?assertMatch({ok, #{is_ispproxy := true, ispproxy := #{provider := <<"brightdata">>}}}, maps:get(?IP, Answers)),
    ?assertMatch({error, #{kind := server_error, status := 200}}, maps:get(<<"8.8.8.8">>, Answers)),
    vpndetection:close(Client).

%% A bogon is answered locally with both members, the flag false and the detail empty,
%% as it answers `is_dcproxy' and `dcproxy'.
a_bogon_answers_both_members_locally_test() ->
    {ok, Result} = vpndetection:lookup(vpndetection:new(#{http => fun(_) -> error(sent) end}), <<"10.0.0.1">>),
    ?assertEqual({ok, false}, maps:find(is_ispproxy, Result)),
    ?assertEqual({ok, #{}}, maps:find(ispproxy, Result)),
    Raw = maps:get(raw, Result),
    ?assertEqual({false, #{}}, {maps:get(<<"is_ispproxy">>, Raw), maps:get(<<"ispproxy">>, Raw)}),
    ?assertEqual({ok, false}, maps:find(is_dcproxy, Result)),
    ?assertEqual({ok, #{}}, maps:find(dcproxy, Result)).
