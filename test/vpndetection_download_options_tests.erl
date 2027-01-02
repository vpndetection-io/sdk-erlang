%% What the three download calls read from their options.
-module(vpndetection_download_options_tests).

-include_lib("eunit/include/eunit.hrl").

-define(DOWNLOAD_PATH, <<"/api/v1/database/download">>).

%% A call's own `timeout_ms' bounds the link call, as it does every other call that
%% asks for JSON.
the_download_link_is_asked_for_under_the_calls_own_timeout_test() ->
    Parent = self(),
    Linking = fun(#{timeout_ms := TimeoutMs}) ->
        Parent ! {timeout_ms, TimeoutMs},
        {ok, #{status => 302, headers => [{<<"location">>, <<"https://files.example/x">>}], body => <<>>}}
    end,
    Client = vpndetection:new(#{http => Linking, cache => false}),
    ?assertMatch({ok, _}, vpndetection:database_download_url(Client, <<"bogon_ip_v1">>, csvgz,
                                                             #{timeout_ms => 1234})),
    ?assertMatch({ok, _}, vpndetection:database_download_url(Client, <<"bogon_ip_v1">>, csvgz)),
    ?assertEqual([1234, 30000], timeouts()).

%% A transfer runs as long as the file does, so a `timeout_ms' given to one is
%% refused rather than left to be believed.
a_timeout_no_call_can_keep_is_refused_before_any_request_test() ->
    Stub = vpndetection_stub:start(#{}),
    Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), cache => false}),
    Path = filename:join(os:getenv("TMPDIR", "/tmp"), "vpndetection-refused.csv.gz"),
    Refusals = [
        vpndetection:database_download_url(Client, <<"bogon_ip_v1">>, csvgz, #{timeout_ms => 0}),
        vpndetection:database_download_bytes(Client, <<"bogon_ip_v1">>, csvgz, #{timeout_ms => 5000}),
        vpndetection:database_download(Client, <<"bogon_ip_v1">>, csvgz, Path, #{timeout_ms => 5000}),
        vpndetection:database_download(Client, <<"bogon_ip_v1">>, csvgz, Path, #{build => 20261105})
    ],
    [?assertMatch({error, #{kind := bad_request, retryable := false}}, R) || R <- Refusals],
    ?assertEqual(0, vpndetection_stub:calls(Stub)),
    ?assertEqual([], filelib:wildcard(Path ++ "*.part")),
    vpndetection_stub:stop(Stub).

timeouts() ->
    receive
        {timeout_ms, TimeoutMs} -> [TimeoutMs | timeouts()]
    after 0 ->
        []
    end.
