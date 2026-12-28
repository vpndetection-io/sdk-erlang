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

%% Only a whole http(s) URL is a link a caller or the transfer can use. The error does not repeat
%% what was served, which may hold a signature.
a_redirect_that_is_no_whole_url_is_a_retried_server_fault_test_() ->
    [{binary_to_list(Location), fun() ->
        Stub = vpndetection_stub:start(#{?DOWNLOAD_PATH => #{status => 302,
                                                             headers => #{<<"location">> => Location},
                                                             body => #{}}}),
        Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 1, cache => false}),
        {error, Error} = vpndetection:database_download_url(Client, <<"bogon_ip_v1">>, csvgz),
        ?assertMatch(#{kind := server_error, retryable := true, status := 302}, Error),
        ?assertEqual(nomatch, binary:match(maps:get(message, Error), <<"sig=s3cret">>)),
        ?assertEqual(2, vpndetection_stub:calls(Stub)),
        vpndetection_stub:stop(Stub)
     end} || Location <- [<<"/dl/x?sig=s3cret">>, <<"//host/x?sig=s3cret">>, <<"x?sig=s3cret">>,
                          <<"http:/x?sig=s3cret">>, <<"https:///x?sig=s3cret">>, <<"http://:80/x?sig=s3cret">>,
                          <<"https://u@/x?sig=s3cret">>, <<"ftp://host/x?sig=s3cret">>,
                          <<"host/https://x?sig=s3cret">>]].

a_whole_url_is_handed_back_as_served_test_() ->
    [{binary_to_list(Location), fun() ->
        Stub = vpndetection_stub:start(#{?DOWNLOAD_PATH => #{status => 302,
                                                             headers => #{<<"location">> => Location},
                                                             body => #{}}}),
        Client = vpndetection:new(#{http => vpndetection_stub:http(Stub), retries => 0, cache => false}),
        ?assertEqual({ok, Location}, vpndetection:database_download_url(Client, <<"bogon_ip_v1">>, csvgz)),
        vpndetection_stub:stop(Stub)
     end} || Location <- [<<"http://s/f">>, <<"HTTPS://s.example:9000/f?a=%2F">>,
                          <<"https://[::1]:9000/f">>, <<"https://u:p@s.example/f">>]].
