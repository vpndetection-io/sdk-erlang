%% A capped answer can change as soon as the organization's day, plan or cap does,
%% so it is cached for a minute at most rather than for the client's TTL. It still
%% raises `quota_exceeded' on every call, so the cache is read off its table.
-module(vpndetection_cache_life_tests).

-include_lib("eunit/include/eunit.hrl").

flags() ->
    #{<<"45.83.91.1">> => #{},
      <<"45.83.91.2">> => #{<<"cap_reached">> => false},
      <<"45.83.91.4">> => #{<<"cap_reached">> => true}}.

cases() ->
    [{<<"45.83.91.1">>, 3600, 3600},
     {<<"45.83.91.2">>, 3600, 3600},
     {<<"45.83.91.4">>, 3600, 60},
     {<<"45.83.91.4">>, 5, 5},
     {<<"45.83.91.1">>, 5, 5}].

stub() ->
    Routes = maps:fold(fun(Ip, Flags, Acc) ->
                           Body = maps:merge(#{<<"ip">> => Ip, <<"is_vpn">> => false}, Flags),
                           Acc#{<<"/", Ip/binary>> => #{body => Body}}
                       end, #{}, flags()),
    vpndetection_stub:start(Routes).

each_looked_up_answer_is_cached_as_long_as_its_flags_allow_test() ->
    assert_lives(fun(Client, Ip) -> answered(vpndetection:lookup(Client, Ip)) end).

each_batch_entry_is_cached_as_long_as_its_flags_allow_test() ->
    assert_lives(fun(Client, Ip) ->
        #{Ip := Answer, <<"45.83.91.1">> := {ok, _}} = vpndetection:lookup_batch(Client, [Ip, <<"45.83.91.1">>]),
        answered(Answer)
    end).

a_capped_answer_is_still_cached_so_a_repeat_sends_nothing_test() ->
    Stub = stub(),
    Client = vpndetection:new(#{api_key => <<"k">>, http => vpndetection_stub:http(Stub)}),
    {error, #{kind := quota_exceeded}} = vpndetection:lookup(Client, <<"45.83.91.4">>),
    {error, Again} = vpndetection:lookup(Client, <<"45.83.91.4">>),
    ?assertMatch(#{kind := quota_exceeded, result := #{cap_reached := true}}, Again),
    ?assertEqual(1, vpndetection_stub:calls(Stub)),
    vpndetection:close(Client),
    vpndetection_stub:stop(Stub).

%% A capped answer is the error carrying it, which the cache still holds.
answered({ok, _}) -> ok;
answered({error, #{kind := quota_exceeded, result := #{cap_reached := true}}}) -> ok.

assert_lives(Call) ->
    Stub = stub(),
    lists:foreach(
        fun({Ip, TtlS, WantS}) ->
            Client = vpndetection:new(#{api_key => <<"k">>, http => vpndetection_stub:http(Stub),
                                        cache => #{max => 100, ttl_ms => TtlS * 1000}}),
            Before = erlang:monotonic_time(millisecond),
            Call(Client, Ip),
            After = erlang:monotonic_time(millisecond),
            #{cache := #{entries := Entries}} = Client,
            [{Ip, _Result, ExpiresAt, _Seq}] = ets:lookup(Entries, Ip),
            Label = {Ip, TtlS},
            ?assertEqual({Label, true}, {Label, ExpiresAt >= Before + WantS * 1000}),
            ?assertEqual({Label, true}, {Label, ExpiresAt =< After + WantS * 1000}),
            vpndetection:close(Client)
        end, cases()),
    vpndetection_stub:stop(Stub).
