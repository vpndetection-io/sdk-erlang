%% A user and password in a base URL go with each request of a client with no key, and never into
%% what the library prints or the link it hands to a visitor's browser.
-module(vpndetection_base_login_tests).

-include_lib("eunit/include/eunit.hrl").

-define(IP, <<"45.83.91.1">>).
-define(SECRET, <<"kept-out-of-logs-7d3a">>).

a_login_is_sent_and_never_printed_or_linked_test() ->
    Ref = make_ref(),
    {Port, Listener} = origin(Ref),
    Base = <<"http://user:", ?SECRET/binary, "@127.0.0.1:", (integer_to_binary(Port))/binary, "/">>,
    Client = vpndetection:new(#{base_url => Base, cache => false, retries => 0}),
    ?assertMatch({ok, #{ip := ?IP}}, vpndetection:lookup(Client, ?IP)),
    %% Tagged with this test's own ref: other modules' tests run in the same process and leave
    %% messages of theirs behind.
    Sent = receive {Ref, Request} -> Request after 5000 -> none end,
    Basic = base64:encode(<<"user:", ?SECRET/binary>>),
    ?assertNotEqual(nomatch, binary:match(Sent, <<"Basic ", Basic/binary>>)),
    {ok, Core} = vpndetection_middleware:new(#{base_url => Base}),
    [?assertEqual(nomatch, binary:match(printed(Term), ?SECRET)) || Term <- [Client, Core]],
    ?assertMatch({ok, <<"http://127.0.0.1:", _/binary>>}, sign_in_link(Client)),
    vpndetection_middleware:close(Core),
    gen_tcp:close(Listener).

a_login_for_the_oauth_host_is_left_out_of_the_link_alone_test() ->
    Client = vpndetection:new(#{base_url => <<"https://", ?SECRET/binary, "@auth.example.com/x">>}),
    ?assertEqual({ok, <<"https://auth.example.com/x/oauth/authorize?response_type=code&client_id=id"
                        "&redirect_uri=https%3A%2F%2Fa.test%2Fcb&code_challenge=c&code_challenge_method=S256">>},
                 sign_in_link(Client)),
    ?assertEqual(<<"https://", ?SECRET/binary, "@auth.example.com/x/.well-known/a">>,
                 url(vpndetection_http:oauth_request(Client, <<"/.well-known/a">>, undefined))),
    vpndetection:close(Client).

%% A client kept from an older release holds its login in the URL.
a_link_from_a_client_built_by_an_older_release_holds_no_login_test() ->
    New = vpndetection:new(#{cache => false}),
    Old = maps:remove(login, New#{base_url := <<"https://user:", ?SECRET/binary, "@auth.example.com">>}),
    {ok, Link} = sign_in_link(Old),
    ?assertEqual(nomatch, binary:match(Link, ?SECRET)).

a_login_the_transport_cannot_send_is_refused_without_printing_it_test_() ->
    [{binary_to_list(Base), fun() ->
        Raised = raised(#{base_url => Base}),
        ?assertMatch({error, {badarg, {base_url, unsendable_login}}, _}, Raised),
        ?assertEqual(nomatch, binary:match(printed(Raised), <<"s3cret">>)),
        %% A transport of the caller's own may send it, so only the default one refuses.
        Custom = vpndetection:new(#{base_url => Base, cache => false, http => fun(_) -> {error, x} end}),
        ?assertEqual(nomatch, binary:match(printed(Custom), <<"s3cret">>)),
        {ok, Link} = sign_in_link(Custom),
        ?assertEqual(nomatch, binary:match(Link, <<"s3cret">>))
     end} || Base <- [<<"http://user:s3cret pw@example.com">>, <<"http://user:s3cret@pw@example.com">>,
                      <<"http://user:s3cret%zz@example.com">>,
                      <<"ftp://user:s3cret@example.com">>, <<"user:s3cret@example.com">>,
                      <<"//user:s3cret@example.com">>, <<"http://us", 233, "r:s3cret@example.com">>,
                      <<"http://user:s3cret%E9@example.com">>, <<"http://user:s3cret%E2%82%AC@example.com">>]].

%% A raw `/', `?' or `#' in a password ends the host early, so the key would go to the user's name,
%% whichever transport sends it. Nothing raised or answered holds any part of the URL.
corpus_a_password_that_ends_the_host_early_is_refused_test_() ->
    #{<<"refused">> := Refused} = base_url_login(),
    Parts = [<<"alice">>, <<"s3cret">>, <<"123">>, <<"456">>, <<"api.vpndetection.io">>, <<"example.com">>],
    [{binary_to_list(Base), fun() -> assert_refused(Base, Parts) end} || Base <- Refused].

%% The same for any `@' past the host: an empty port, a password's own `@' before the `/', a
%% password spread over lines, a login before the host, and an `@' a path means to hold.
an_at_sign_past_the_host_is_refused_test_() ->
    Parts = [<<"alice">>, <<"s3cret">>, <<"456">>, <<"edge">>, <<"corp">>, <<"example.com">>],
    [{binary_to_list(Base), fun() -> assert_refused(Base, Parts) end}
     || Base <- [<<"https://alice:/456@api.example.com">>, <<"https://alice:12@3/456@api.example.com">>,
                 <<"https://alice:123\n/456@api.example.com">>, <<"https://alice:123/45\n6@api.example.com">>,
                 <<"http://user:s3cret/pw@example.com">>, <<"http://user:s3cret#pw@example.com">>,
                 <<"http://user:s3cret?pw@example.com">>, <<"http://user:123/s3cret pw@example.com">>,
                 <<"https://proxy.example.com/v1/@edge">>, <<"https://proxy.example.com/a@b">>,
                 <<"https://proxy.example.com/my team@corp">>,
                 <<"https://proxy.example.com:8443/my team@corp">>,
                 <<"https://[::1]:8443/my team@corp">>, <<"https://proxy.example.com?q=a b@corp">>,
                 <<"localhost:8080/my team@corp">>, <<"https://proxy.example.com:/my team@corp">>,
                 <<"https://user:s3cret@proxy.example.com/my team@corp">>,
                 <<"//proxy.example.com/@edge">>,
                 <<"http:alice:s3cret@example.com">>,
                 <<"HTTPS:alice:s3cret@example.com">>,
                 <<"https:s3cret@example.com">>,
                 <<"https://proxy.example.com\\@other.example.com">>,
                 <<"https://alice:s3cret\t@example.com">>,
                 <<"https://alice:s3cret\r@example.com">>,
                 <<"https://alice:s3cret\n@example.com">>]].

a_six_digit_port_with_a_login_is_a_port_error_test() ->
    Base = <<"https://alice:s3cret@example.com:700000/v1">>,
    ?assertError({badarg, {base_url, port_out_of_range}}, vpndetection:new(#{base_url => Base})),
    ?assertMatch({error, {bad_option, base_url, port_out_of_range, _}},
                 vpndetection_middleware:new(#{base_url => Base, api_key => <<"k">>})).

corpus_a_base_url_with_no_raw_at_sign_past_its_host_builds_test() ->
    #{<<"accepted">> := Accepted} = base_url_login(),
    [vpndetection:close(vpndetection:new(#{base_url => Base}))
     || Base <- Accepted ++ [<<"https://user:pw@proxy.example.test/v1">>,
                             <<"https://proxy.example.test:8443/v1/%40edge?to=%40x">>]].

assert_refused(Base, Parts) ->
    Http = fun(_) -> error(sent) end,
    Options = #{base_url => Base, api_key => <<"vpnd_test-key">>, cache => false},
    Raised = [raised(Options), raised(Options#{http => Http})],
    [?assertMatch({error, {badarg, {base_url, at_sign_not_written_as_percent_40}}, _}, R) || R <- Raised],
    Got = vpndetection_middleware:new(#{base_url => Base, api_key => <<"vpnd_test-key">>}),
    ?assertMatch({error, {bad_option, base_url, at_sign_not_written_as_percent_40, _}}, Got),
    %% The stack names this module, whose name holds `base_login'.
    Said = printed({[{Class, Reason} || {Class, Reason, _} <- Raised], Got}),
    [?assertEqual({Part, nomatch}, {Part, binary:match(Said, Part)}) || Part <- Parts],
    [?assertEqual({Part, nomatch}, {Part, binary:match(printed(Stack), Part)})
     || {_, _, Stack} <- Raised, Part <- [<<"alice:">>, <<"s3cret">>, <<"api.">>, <<"proxy.example">>]].

a_login_holding_a_percent_escape_httpc_decodes_is_taken_test() ->
    Client = vpndetection:new(#{base_url => <<"http://us%40er:s3cret%C3%A9@example.com">>, cache => false}),
    ?assertEqual(<<"http://example.com">>, maps:get(base_url, Client)).

a_middleware_given_such_a_base_url_answers_an_error_without_it_test() ->
    Got = vpndetection_middleware:new(#{base_url => <<"http://user:s3cret pw@example.com">>}),
    ?assertMatch({error, {bad_option, base_url, unsendable_login, _}}, Got),
    ?assertEqual(nomatch, binary:match(printed(Got), <<"s3cret">>)).

a_base_url_that_is_no_text_is_refused_without_printing_it_test() ->
    Raised = try vpndetection:new(#{base_url => "http://user:s3cret" ++ [8364] ++ "@example.com"}) of
        _ -> built
    catch
        Class:Reason:Stack -> {Class, Reason, Stack}
    end,
    ?assertMatch({error, {badarg, {base_url, not_text}}, _}, Raised),
    ?assertEqual(nomatch, binary:match(printed(Raised), <<"s3cret">>)).

%% A client kept from a release that took an `@' past the host still links to the host it sends to.
a_kept_client_s_at_sign_past_the_host_is_no_login_test() ->
    Client = kept(<<"https://proxy.example.com/a@b">>),
    ?assertMatch({ok, <<"https://proxy.example.com/a@b/oauth/authorize?", _/binary>>}, sign_in_link(Client)).

%% An `@' in a kept client's path is no login, and a login with no scheme goes back where it was.
an_unusual_base_url_keeps_its_host_test() ->
    Path = kept(<<"https://proxy.example.com/my team@corp">>),
    ?assertEqual(<<"https://proxy.example.com/my team@corp">>, vpndetection_http:base_url(Path)),
    ?assertMatch({ok, <<"https://proxy.example.com/my team@corp/oauth/", _/binary>>}, sign_in_link(Path)),
    Bare = <<"user:s3cret@example.com//v1">>,
    Login = vpndetection:new(#{base_url => Bare, cache => false, http => fun(_) -> {error, x} end}),
    ?assertEqual(<<"example.com//v1">>, maps:get(base_url, Login)),
    ?assertEqual(Bare, vpndetection_http:base_url(Login)).

an_at_sign_in_the_path_of_an_unreadable_url_moves_no_host_test_() ->
    [{binary_to_list(Base), fun() ->
        Client = kept(Base),
        ?assertEqual(Base, vpndetection_http:base_url(Client)),
        {ok, Link} = sign_in_link(Client),
        ?assertEqual({0, byte_size(Base)}, binary:match(Link, Base))
     end} || Base <- [<<"https://proxy.example.com/my team@corp">>,
                      <<"https://proxy.example.com:8443/my team@corp">>,
                      <<"https://[::1]:8443/my team@corp">>, <<"https://proxy.example.com?q=a b@corp">>,
                      <<"localhost:8080/my team@corp">>]].

%% A login before the host ends there, whatever the path holds, and a key goes to that host.
a_login_before_an_unreadable_path_with_an_at_sign_moves_no_host_test() ->
    Test = self(),
    Http = fun(#{url := Url}) -> Test ! {asked, Url}, {error, x} end,
    New = vpndetection:new(#{base_url => <<"https://user:", ?SECRET/binary, "@proxy.example.com">>,
                             api_key => <<"vpnd_test-key">>, cache => false, retries => 0, http => Http}),
    Client = New#{base_url := <<"https://proxy.example.com/my team@corp">>},
    {ok, Link} = sign_in_link(Client),
    ?assertMatch(<<"https://proxy.example.com/my team@corp/oauth/", _/binary>>, Link),
    {error, _} = vpndetection:lookup(Client, ?IP),
    receive {asked, Url} -> ?assertNotEqual(nomatch, binary:match(Url, <<"@proxy.example.com/my team@corp/">>)) end.

%% Without a login the text before the path can still not be read, so the key is sent to the URL as
%% it was given rather than to what follows the `@'.
a_key_never_goes_to_a_host_guessed_from_an_unreadable_url_test() ->
    Test = self(),
    Http = fun(#{url := Url}) -> Test ! {asked, Url}, {error, x} end,
    Base = <<"https://proxy.example.com:/my team@corp">>,
    New = vpndetection:new(#{api_key => <<"vpnd_test-key">>, cache => false, retries => 0, http => Http}),
    {error, _} = vpndetection:lookup(New#{base_url := Base}, ?IP),
    receive {asked, Url} -> ?assertEqual(<<Base/binary, "/", ?IP/binary>>, Url) end.

%% With an API key, every API request carries that key alone: httpc would send the login as Basic
%% in its place.
a_login_with_a_key_sends_the_key_on_every_api_request_test_() ->
    {timeout, 60, fun() ->
        Key = <<"vpnd_test-key">>,
        {Port, Listener} = recorder(),
        Base = <<"http://user:", ?SECRET/binary, "@127.0.0.1:", (integer_to_binary(Port))/binary>>,
        Client = vpndetection:new(#{api_key => Key, base_url => Base, cache => false, retries => 0}),
        %% As a client kept from a release that left the login in the URL.
        Old = maps:remove(login, Client#{base_url := Base}),
        try
            [begin
                 _ = Call(Held),
                 Sent = receive {recorded, Request} -> Request after 5000 -> error(no_request) end,
                 ?assertEqual({Name, [<<"Bearer ", Key/binary>>]}, {Name, authorizations(Sent)})
             end || Held <- [Client, Old],
                    {Name, Call} <- [
                        {lookup, fun(C) -> vpndetection:lookup(C, ?IP) end},
                        {my_ip, fun vpndetection:my_ip/1},
                        {batch, fun(C) -> vpndetection:lookup_batch(C, [?IP]) end},
                        {entitlement, fun vpndetection:my_entitlement/1},
                        {database, fun vpndetection:database_list/1},
                        {download_url, fun(C) ->
                            vpndetection:database_download_url(C, <<"bogon_ip_v1">>, csvgz)
                        end},
                        {download, fun(C) ->
                            vpndetection:database_download_bytes(C, <<"bogon_ip_v1">>, csvgz)
                        end}]]
        after
            gen_tcp:close(Listener)
        end
    end}.

%% A server answering every request 404, handing the test each request's head.
recorder() ->
    {ok, Listener} = gen_tcp:listen(0, [binary, {active, false}, {ip, {127, 0, 0, 1}}]),
    {ok, Port} = inet:port(Listener),
    Test = self(),
    spawn(fun() -> record(Listener, Test) end),
    {Port, Listener}.

record(Listener, Test) ->
    case gen_tcp:accept(Listener) of
        {ok, Socket} ->
            Test ! {recorded, head(Socket, <<>>)},
            ok = gen_tcp:send(Socket, "HTTP/1.1 404 Not Found\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"),
            _ = gen_tcp:shutdown(Socket, write),
            record(Listener, Test);
        {error, closed} ->
            ok
    end.

%% The value of every Authorization header of a request.
authorizations(Request) ->
    [Value || Line <- binary:split(Request, <<"\r\n">>, [global]),
              [Name, Value] <- [binary:split(Line, <<": ">>)],
              string:lowercase(Name) =:= <<"authorization">>].

%% A client as a release that took any base URL built it.
kept(Base) ->
    New = vpndetection:new(#{cache => false, http => fun(_) -> {error, x} end}),
    New#{base_url := Base}.

raised(Options) ->
    try vpndetection:new(Options) of
        _ -> built
    catch
        Class:Reason:Stack -> {Class, Reason, Stack}
    end.

base_url_login() ->
    Path = case filelib:is_regular("testdata/testdata.json") of
        true -> "testdata/testdata.json";
        false -> filename:join([code:lib_dir(vpndetection), "..", "..", "..", "..", "testdata", "testdata.json"])
    end,
    {ok, Raw} = file:read_file(Path),
    maps:get(<<"baseUrlLogin">>, json:decode(Raw)).

sign_in_link(Client) ->
    vpndetection:oauth_authorization_url(Client, <<"id">>, <<"https://a.test/cb">>, <<"c">>).

url(#{url := Url}) ->
    Url.

printed(Term) ->
    unicode:characters_to_binary(io_lib:format("~0p", [Term])).

%% Answers one lookup, handing the test the request as it arrived.
origin(Ref) ->
    {ok, Listener} = gen_tcp:listen(0, [binary, {active, false}, {ip, {127, 0, 0, 1}}]),
    {ok, Port} = inet:port(Listener),
    Test = self(),
    Body = iolist_to_binary(json:encode(vpndetection_stub:answer(?IP))),
    spawn(fun() ->
        {ok, Socket} = gen_tcp:accept(Listener),
        Test ! {Ref, head(Socket, <<>>)},
        ok = gen_tcp:send(Socket, ["HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: ",
                                   integer_to_list(byte_size(Body)), "\r\n\r\n", Body])
    end),
    {Port, Listener}.

%% A request's header lines, which may arrive in more than one read.
head(Socket, Read) ->
    case binary:match(Read, <<"\r\n\r\n">>) of
        nomatch ->
            {ok, More} = gen_tcp:recv(Socket, 0, 5000),
            head(Socket, <<Read/binary, More/binary>>);
        _ ->
            Read
    end.
