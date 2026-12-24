%% A download answers a redirect to the file. One with no link in it is the
%% server's fault, retried, and never a link handed back.
-module(vpndetection_redirect_tests).

-include_lib("eunit/include/eunit.hrl").

-define(DOWNLOAD_PATH, <<"/api/v1/database/download">>).

a_redirect_with_no_location_is_a_retried_server_fault_test_() ->
    [{Name, fun() ->
        Stub = vpndetection_stub:start(#{?DOWNLOAD_PATH => #{status => 302, headers => Headers, body => #{}}}),
        Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 1, cache => false}),
        ?assertMatch({error, #{kind := server_error, retryable := true, status := 302}},
                     vpndetection:database_download_url(Client, <<"bogon_ip_v1">>, csvgz)),
        ?assertEqual(2, vpndetection_stub:calls(Stub)),
        vpndetection_stub:stop(Stub)
     end} || {Name, Headers} <- [{"no Location", #{}}, {"an empty one", #{<<"location">> => <<>>}}]].
