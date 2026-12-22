%% A header holds whatever bytes the visitor sent. `string:trim/1' raised `badarg'
%% on some that are no UTF-8, so the request failed rather than being looked up or
%% let through. And an option read from a config file as `null' or left unset is no
%% value: it raised, at build or on every request.
-module(vpndetection_header_bytes_tests).

-include_lib("eunit/include/eunit.hrl").

-define(IP, <<"45.83.91.1">>).

an_agent_of_any_bytes_is_looked_up_test_() ->
    [{lists:flatten(io_lib:format("~w", [Agent])), fun() ->
        {Core, Stub} = core(#{allow_bots => true}),
        ?assertMatch({ok, #{ip := ?IP}}, evaluate(Core, #{<<"x-real-ip">> => ?IP, <<"user-agent">> => Agent})),
        done(Core, Stub)
     end} || Agent <- [<<"Googlebot ", 255>>, <<255, "Googlebot">>, <<"bingbot ", 233>>, <<"Mozilla ", 255>>]].

a_forwarded_address_of_any_bytes_fails_no_request_test_() ->
    [{lists:flatten(io_lib:format("~w", [Value])), fun() ->
        {Core, Stub} = core(#{ip_selector => vpndetection_selectors:xff(1)}),
        ?assertMatch({ok, #{}}, evaluate(Core, #{<<"x-forwarded-for">> => Value})),
        done(Core, Stub)
     end} || Value <- [<<255, ", 45.83.91.1">>, <<"45.83.91.1, ", 255>>, <<255>>]]
    ++ [{lists:flatten(io_lib:format("header ~w", [Value])), fun() ->
        {Core, Stub} = core(#{}),
        ?assertMatch({ok, #{}}, evaluate(Core, #{<<"x-real-ip">> => Value})),
        done(Core, Stub)
     end} || Value <- [<<255>>, <<"45.83.91.1 ", 255>>]].

a_header_is_still_trimmed_test() ->
    ?assertEqual(<<"a b">>, vpndetection_selectors:trim(<<" \t a b \r\n">>)),
    ?assertEqual(<<>>, vpndetection_selectors:trim(<<"  ">>)).

an_unset_client_base_url_or_null_key_is_left_out_test_() ->
    [{lists:flatten(io_lib:format("~p => ~p", [Name, Value])), fun() ->
        {ok, Core} = vpndetection_middleware:new(#{Name => Value, on_warn => fun(_) -> ok end}),
        ?assertMatch(#{client := #{base_url := <<"https://", _/binary>>}}, Core),
        vpndetection_middleware:close(Core)
     end} || {Name, Value} <- [{client, undefined}, {client, null}, {client, nil}, {base_url, undefined},
                               {base_url, null}, {base_url, nil}, {api_key, null}]].

core(Options) ->
    Stub = vpndetection_stub:start(#{?IP => #{body => vpndetection_stub:answer(?IP)}}),
    Client = vpndetection:new(#{api_key => <<"k">>, http => vpndetection_stub:http(Stub), retries => 0}),
    {ok, Core} = vpndetection_middleware:new(maps:merge(#{
        client => Client,
        ip_selector => vpndetection_selectors:header(<<"x-real-ip">>),
        on_warn => fun(_) -> ok end
    }, Options)),
    {Core, Stub}.

done(Core, Stub) ->
    vpndetection_middleware:close(Core),
    vpndetection_stub:stop(Stub).

evaluate(Core, Headers) ->
    View = #{header => fun(Name) -> maps:get(string:lowercase(Name), Headers, undefined) end,
             framework_ip => fun() -> ?IP end},
    vpndetection_middleware:evaluate(Core, View).
