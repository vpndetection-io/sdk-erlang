%% A capped answer raises. An answer with `cap_reached' true has the basics only, so
%% the call answers `quota_exceeded' (never retried, status 200) with that answer
%% as its `result', rather than returning one that reads like a full one with
%% nothing wrong. A bogon and an answer to no key never carry the flag.
%%
%% Through 3.23.0 such an answer came back as `{ok, Result}'.
-module(vpndetection_capped_tests).

-include_lib("eunit/include/eunit.hrl").

-define(IP, <<"146.70.116.130">>).
-define(MESSAGE, <<"the organization's lookups with every field are used; this answer has the basics">>).

%% What the API answers a key past its organization's allowance: the basics, no
%% `is_vpn', no AS `type', and `cap_reached' true.
capped(Ip) ->
    #{<<"ip">> => Ip, <<"is_relay">> => false, <<"is_tor">> => false, <<"relay">> => #{},
      <<"tor">> => #{},
      <<"asn">> => #{<<"asn">> => 9009, <<"name">> => <<"M247 Europe SRL">>,
                     <<"domain">> => <<"m247global.com">>, <<"prefix">> => <<"146.70.116.0/24">>,
                     <<"country">> => <<"US">>, <<"rpki_status">> => <<"valid">>},
      <<"cap_reached">> => true}.

full(Ip) ->
    #{<<"ip">> => Ip, <<"is_vpn">> => true, <<"is_relay">> => false, <<"is_tor">> => false,
      <<"asn">> => #{<<"asn">> => 9009, <<"name">> => <<"M247 Europe SRL">>,
                     <<"domain">> => <<"m247global.com">>, <<"type">> => <<"hosting">>,
                     <<"prefix">> => <<"146.70.116.0/24">>, <<"country">> => <<"US">>,
                     <<"rpki_status">> => <<"valid">>},
      <<"cap_reached">> => false}.

%% What the API answers with no key: no AS `type', and no `cap_reached'.
keyless(Ip) ->
    #{<<"ip">> => Ip, <<"is_vpn">> => true, <<"is_relay">> => false, <<"is_tor">> => false,
      <<"asn">> => #{<<"asn">> => 9009, <<"name">> => <<"M247 Europe SRL">>,
                     <<"domain">> => <<"m247global.com">>, <<"prefix">> => <<"146.70.116.0/24">>,
                     <<"country">> => <<"US">>, <<"rpki_status">> => <<"valid">>}}.

client(Stub, Options) ->
    vpndetection:new(maps:merge(#{http => vpndetection_stub:http(Stub), api_key => <<"k">>}, Options)).

assert_capped_error({error, Error}, Ip) ->
    ?assertEqual(quota_exceeded, maps:get(kind, Error)),
    ?assertEqual(false, maps:get(retryable, Error)),
    ?assertEqual(200, maps:get(status, Error)),
    ?assertEqual(?MESSAGE, maps:get(message, Error)),
    #{result := Result} = Error,
    ?assertMatch(#{ip := Ip, cap_reached := true, is_bogon := false}, Result),
    %% The basics, with what the cap no longer answers absent.
    ?assertEqual(error, maps:find(is_vpn, Result)),
    ?assertEqual(error, maps:find(type, maps:get(asn, Result))),
    ?assertMatch(#{asn := #{asn := 9009}, is_relay := false, is_tor := false}, Result),
    ?assertEqual(capped(Ip), maps:get(raw, Result)).

a_capped_lookup_raises_quota_exceeded_with_the_answer_as_result_test() ->
    Stub = vpndetection_stub:start(#{?IP => #{body => capped(?IP)}}),
    Client = client(Stub, #{}),
    assert_capped_error(vpndetection:lookup(Client, ?IP), ?IP),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

a_capped_lookup_raises_without_a_cache_too_test() ->
    Stub = vpndetection_stub:start(#{?IP => #{body => capped(?IP)}}),
    Client = client(Stub, #{cache => false}),
    assert_capped_error(vpndetection:lookup(Client, ?IP), ?IP),
    assert_capped_error(vpndetection:lookup(Client, ?IP), ?IP),
    ?assertEqual(2, vpndetection_stub:calls(Stub)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% Retries are for a failure that could pass: this one is a 200 and says the same
%% on the next send, so the request goes out once however many retries are allowed,
%% per call and per client.
a_capped_answer_is_never_retried_test() ->
    Stub = vpndetection_stub:start(#{?IP => #{body => capped(?IP)}, <<"/myip">> => #{body => capped(?IP)}}),
    Client = client(Stub, #{retries => 5, cache => false}),
    assert_capped_error(vpndetection:lookup(Client, ?IP), ?IP),
    ?assertEqual(1, vpndetection_stub:calls(Stub)),
    assert_capped_error(vpndetection:lookup(Client, ?IP, #{retries => 9}), ?IP),
    ?assertEqual(2, vpndetection_stub:calls(Stub)),
    ?assertEqual(2, vpndetection_stub:calls(Stub)),
    assert_capped_error(vpndetection:my_ip(Client, #{retries => 9}), ?IP),
    ?assertEqual(3, vpndetection_stub:calls(Stub)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% The cache holds it, a minute at most, and each hit raises it again with no request.
a_capped_answer_raises_again_from_the_cache_without_a_request_test() ->
    Stub = vpndetection_stub:start(#{?IP => #{body => capped(?IP)}}),
    Client = client(Stub, #{}),
    Before = erlang:monotonic_time(millisecond),
    [assert_capped_error(vpndetection:lookup(Client, ?IP), ?IP) || _ <- lists:seq(1, 3)],
    After = erlang:monotonic_time(millisecond),
    ?assertEqual(1, vpndetection_stub:calls(Stub)),
    #{cache := #{entries := Entries}} = Client,
    [{?IP, _Result, ExpiresAt, _Seq}] = ets:lookup(Entries, ?IP),
    ?assert(ExpiresAt >= Before),
    ?assert(ExpiresAt =< After + 60000),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

a_capped_my_ip_with_a_key_raises_test() ->
    Stub = vpndetection_stub:start(#{<<"/myip">> => #{body => capped(?IP)}}),
    Client = client(Stub, #{}),
    assert_capped_error(vpndetection:my_ip(Client), ?IP),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% The flag is false while the answer has every field, and that answer is returned.
an_uncapped_answer_is_returned_test() ->
    Stub = vpndetection_stub:start(#{?IP => #{body => full(?IP)}, <<"/myip">> => #{body => full(?IP)}}),
    Client = client(Stub, #{}),
    ?assertMatch({ok, #{cap_reached := false, is_vpn := true, asn := #{type := <<"hosting">>}}},
                 vpndetection:lookup(Client, ?IP)),
    ?assertMatch({ok, #{cap_reached := false, is_vpn := true}}, vpndetection:my_ip(Client)),
    ?assertMatch(#{?IP := {ok, #{cap_reached := false}}}, vpndetection:lookup_batch(Client, [?IP])),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% An answer to no key carries no flag, and a bogon never reaches the network.
a_keyless_answer_and_a_bogon_never_raise_test() ->
    Stub = vpndetection_stub:start(#{?IP => #{body => keyless(?IP)}, <<"/myip">> => #{body => keyless(?IP)}}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub)}),
    ?assertMatch({ok, #{is_vpn := true, asn := #{asn := 9009}}}, vpndetection:lookup(Client, ?IP)),
    ?assertMatch({ok, #{is_vpn := true}}, vpndetection:my_ip(Client)),
    ?assertMatch({ok, #{is_bogon := true}}, vpndetection:lookup(Client, <<"10.0.0.1">>)),
    ?assertMatch(#{<<"10.0.0.1">> := {ok, #{is_bogon := true}}}, vpndetection:lookup_batch(Client, [<<"10.0.0.1">>])),
    ?assertEqual(2, vpndetection_stub:calls(Stub)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% Nothing turns it off: a made-up option changes nothing.
no_option_turns_it_off_test() ->
    Stub = vpndetection_stub:start(#{?IP => #{body => capped(?IP)}}),
    Client = client(Stub, #{raise_capped => false, quota_exceeded => ignore}),
    assert_capped_error(vpndetection:lookup(Client, ?IP), ?IP),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% A capped entry is that entry's error, as a failing address's is, and the batch
%% returns: the entry beside it still answers.
a_capped_batch_entry_is_that_entrys_error_test() ->
    Other = <<"1.1.1.1">>,
    Stub = vpndetection_stub:start(#{?IP => #{body => capped(?IP)}, Other => #{body => full(Other)}}),
    Client = client(Stub, #{retries => 3}),
    Got = vpndetection:lookup_batch(Client, [?IP, Other, <<"10.0.0.1">>]),
    ?assertEqual(lists:sort([?IP, Other, <<"10.0.0.1">>]), lists:sort(maps:keys(Got))),
    assert_capped_error(maps:get(?IP, Got), ?IP),
    ?assertMatch({ok, #{ip := Other, cap_reached := false}}, maps:get(Other, Got)),
    ?assertMatch({ok, #{is_bogon := true}}, maps:get(<<"10.0.0.1">>, Got)),
    ?assertEqual(1, vpndetection_stub:calls(Stub)),
    %% Again within the minute: the cache serves both and the capped one raises again.
    Again = vpndetection:lookup_batch(Client, [?IP, Other]),
    assert_capped_error(maps:get(?IP, Again), ?IP),
    ?assertMatch({ok, #{ip := Other}}, maps:get(Other, Again)),
    ?assertEqual(1, vpndetection_stub:calls(Stub)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% A batch without a cache raises each entry too.
a_capped_batch_entry_raises_without_a_cache_test() ->
    Stub = vpndetection_stub:start(#{?IP => #{body => capped(?IP)}}),
    Client = client(Stub, #{cache => false}),
    assert_capped_error(maps:get(?IP, vpndetection:lookup_batch(Client, [?IP])), ?IP),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% Callers sharing one request each get the error, a lookup's waiter included.
callers_sharing_a_capped_request_each_get_the_error_test() ->
    Stub = vpndetection_stub:start(#{?IP => #{body => capped(?IP)}}, 50),
    Client = client(Stub, #{}),
    Parent = self(),
    Pids = [spawn_link(fun() -> Parent ! {self(), vpndetection:lookup(Client, ?IP)} end)
            || _ <- lists:seq(1, 6)],
    [begin
         receive {Pid, Answer} -> assert_capped_error(Answer, ?IP) after 5000 -> error(timeout) end
     end || Pid <- Pids],
    ?assertEqual(1, vpndetection_stub:calls(Stub)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).
