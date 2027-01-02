%% @doc The transport: one httpc profile, retry policy, and response classification.
%%
%% A request either buffers its body or streams it into a SINK. A lookup and a
%% database listing are small enough to hold; a dataset file is not, and the
%% catalog runs to gigabytes, so the sink is a fold that never sees more than one
%% chunk at a time.
-module(vpndetection_http).

-export([ensure_ready/0, httpc_fun/0, get_json/5, post_json/5, get_redirect/4, get_stream/4, escape/1, conforms/2]).
-export([oauth_request/3, oauth_json_request/3, oauth/4]).
-export([split_login/1, base_url/1, without_login/1, port_fits/1, at_past_host/1]).
%% The default transport, which a client names by module so a release upgrade keeps it working.
-export([send/1]).

-export_type([request/0, response/0, result/0, sink/0, fold/0, http_fun/0, member/0]).

-type request() :: #{
    method := get | post,
    url := binary(),
    headers := [{binary(), binary()}],
    timeout_ms := pos_integer() | infinity,
    body => binary(),
    sink => sink()
}.

%% A streamed 2xx carries `written' and `acc' and no `body'; everything else
%% carries `body'. httpc only streams a 2xx, so a refusal arrives whole and small
%% whatever was asked for.
-type result() :: #{
    headers := [{binary(), binary()}],
    status => 100..599,
    body => binary(),
    written => non_neg_integer(),
    acc => term()
}.

-type response() :: {ok, result()} | {error, term()}.

%% Answers `{ok, Acc}' or `{error, Reason}' rather than raising, so a sink that
%% cannot take the bytes (a full disk) stops the transfer as a value instead of
%% unwinding through the receive loop and abandoning the request.
-type fold() :: fun((binary(), term()) -> {ok, term()} | {error, term()}).

-type sink() :: #{fold := fold(), acc := term()}.

-type http_fun() :: fun((request()) -> response()).

%% What a 2xx must hold to be a call's answer: the one member it returns and the
%% shape that member must have; the shape of an answer that is the whole object;
%% or, for a batch chunk, a `results' or an `errors' object.
-type member() :: {binary(), shape()} | {whole, shape()} | chunk.

%% What a JSON value must be, at every depth. An object lists its members as
%% {wire name, shape, required}: a required one must be present and not null,
%% while an optional one may be absent or null, and either is checked when it
%% is there. A member the spec marks nullable is optional here, which is how a
%% null `bytes' on a refused download stays an answer. `plan' is a member only
%% some plans answer: it may be absent, but never null. `date' is RFC 3339's
%% full-date and `date_time' its date-time with a zone, each on a day and at a
%% time that exist.
-type shape() :: string | integer | number | boolean | object | date | date_time
               | {list, shape()} | {map_of, shape()} | {object, [{binary(), shape(), boolean() | plan}]}.

-export_type([shape/0]).

%% Requests go through a profile of our own rather than httpc's default one, so
%% an application that retunes the default profile (a proxy, a different
%% ipfamily, its own timeouts) does not silently reconfigure this client, and
%% this client cannot reconfigure theirs. httpc options are per profile.
-define(PROFILE, vpndetection_httpc).
%% The name httpc registers that profile's manager under.
-define(MANAGER, httpc_vpndetection_httpc).
%% The run of inets, as its profile supervisor, in which this library last started the profile, or
%% `false' where the profile proved to be the application's. Unset, or `true' as 4.6 recorded it, after a hot
%% upgrade, both are taken as this library's own unless the application set its own options.
-define(OWN_PROFILE, {?MODULE, own_profile}).
%% The run of inets in which a profile was last found running: another than the one above once the
%% application has started the profile itself after a restart.
-define(SEEN_PROFILE, {?MODULE, seen_profile}).
%% Set where a profile nothing had recorded looked like the application's. A key of its own, so
%% that writing it never overwrites the record of a caller that has just started the profile,
%% which counts for more.
-define(THEIR_PROFILE, {?MODULE, their_profile}).
%% httpc's defaults for settings the client never changes.
-define(NEVER_SET, [{proxy, {undefined, []}}, {https_proxy, {undefined, []}}, {pipeline_timeout, 0},
                    {max_pipeline_length, 2}, {keep_alive_timeout, 120000}, {cookies, disabled},
                    {verbose, false}, {ipfamily, inet}, {ip, default}, {port, default},
                    {socket_opts, []}, {unix_socket, undefined}, {max_connections_open, infinity}]).
%% How many idle connections to one host are kept for the next request. Past it a
%% request opens a connection of its own and closes it, so none ever waits.
-define(IDLE_CONNECTIONS, 64).
-define(BACKOFF_BASE_MS, 200).
-define(BACKOFF_CAP_MS, 5000).
-define(MAX_RETRY_AFTER_MS, 2147483647).

%% @doc Start what the default transport needs.
%%
%% httpc queues up to five requests behind the one a kept connection is still
%% answering, and keeps two connections a host. A lookup then waited for other
%% callers' answers with its own `timeout_ms' running: eight at once on a client that
%% had already made a request ran three at a time, and a download's transfer held the
%% next one's until it ended. A length of 0 reuses a connection only once it is idle.
%%
%% An application may start the profile itself, to give it a proxy, so whichever of
%% the two still holds httpc's own default is set on every start. Any other value
%% is the application's, and stays.
%%
%% From inets 9.8 `max_connections_open' caps a profile's connections, and every later
%% `set_options' on one whose `max_sessions' is past the cap is refused, the
%% application's own included, so no more than the cap is set.
-spec ensure_ready() -> ok.
ensure_ready() ->
    {ok, _} = application:ensure_all_started(inets),
    {ok, _} = application:ensure_all_started(ssl),
    start_profile().

%% inets stopped and started again comes back without the profile, and a client that outlives the
%% restart never calls `new/1', which started it. While inets is stopped this starts nothing. Nor
%% where the application started the profile itself, before this library or in its place after a
%% restart: a new one would lack its proxy, so the request would leave without it.
restore_profile() ->
    Inets = whereis(httpc_profile_sup),
    case whereis(?MANAGER) of
        undefined ->
            case Inets =/= undefined andalso ours() of
                true -> start_profile();
                false -> ok
            end;
        _ ->
            note(persistent_term:get(?OWN_PROFILE, unset), Inets)
    end.

%% A client kept across a hot upgrade sends its first request here with the record unset or `true'.
%% A profile with the application's settings belongs to it. A profile marked as the
%% application's is left as it is: `ours/0' reads that mark, and a caller that has started the
%% profile since may have written the record that a `false' here would replace.
note(Record, Inets) when Record =:= unset; Record =:= true ->
    Marked = Record =:= unset andalso persistent_term:get(?THEIR_PROFILE, false),
    case Marked orelse set_up_by_another() of
        true when Marked ->
            ok;
        true ->
            persistent_term:put(?OWN_PROFILE, false);
        false when is_pid(Inets) ->
            persistent_term:put(?OWN_PROFILE, Inets),
            seen(Inets);
        false ->
            ok
    end;
%% Noted by each request, so a profile the application started is still known as its own after
%% the next restart. Read first, so that a request writes only when this changes.
note(Started, Inets) when is_pid(Started) ->
    case persistent_term:get(?SEEN_PROFILE, undefined) =:= Inets of
        true -> ok;
        false -> seen(Inets)
    end;
note(_Recorded, _Inets) ->
    ok.

%% Nothing is noted while inets is going down, when it has no profile supervisor.
seen(undefined) -> ok;
seen(Inets) -> persistent_term:put(?SEEN_PROFILE, Inets).

set_up_by_another() ->
    {ok, Held} = httpc:get_options(all, ?PROFILE),
    lists:any(fun set_by_another/1, Held).

set_by_another({max_sessions, Sessions}) ->
    not lists:member(Sessions, [2, ?IDLE_CONNECTIONS]);
set_by_another({max_keep_alive_length, Length}) ->
    not lists:member(Length, [5, 0]);
set_by_another({Name, Value}) ->
    case lists:keyfind(Name, 1, ?NEVER_SET) of
        {_, Default} -> Value =/= Default;
        false -> false
    end.

ours() ->
    case persistent_term:get(?OWN_PROFILE, unset) of
        Started when is_pid(Started) -> persistent_term:get(?SEEN_PROFILE, Started) =:= Started;
        unset -> not persistent_term:get(?THEIR_PROFILE, false);
        Recorded -> Recorded
    end.

start_profile() ->
    case inets:start(httpc, [{profile, ?PROFILE}]) of
        {ok, _} ->
            Inets = whereis(httpc_profile_sup),
            _ = is_pid(Inets) andalso persistent_term:put(?OWN_PROFILE, Inets),
            seen(Inets);
        {error, {already_started, _}} ->
            %% An earlier release already turned off queuing. A profile still queuing
            %% requests or holding other custom settings belongs to the application.
            {ok, Found} = httpc:get_options(all, ?PROFILE),
            _ = persistent_term:get(?OWN_PROFILE, unset) =:= unset
                andalso (not lists:member({max_keep_alive_length, 0}, Found)
                         orelse lists:any(fun set_by_another/1, Found))
                andalso persistent_term:put(?THEIR_PROFILE, true),
            seen(whereis(httpc_profile_sup))
    end,
    %% `all', since inets older than the cap refuses to be asked for it by name.
    {ok, Held} = httpc:get_options(all, ?PROFILE),
    Idle = case proplists:get_value(max_connections_open, Held) of
        Cap when is_integer(Cap) -> min(Cap, ?IDLE_CONNECTIONS);
        _ -> ?IDLE_CONNECTIONS
    end,
    Ours = [{max_keep_alive_length, 5, 0}, {max_sessions, 2, Idle}],
    case [{Name, Value} || {Name, Default, Value} <- Ours, lists:member({Name, Default}, Held)] of
        [] -> ok;
        Options -> httpc:set_options(Options, ?PROFILE)
    end.

%% @doc The default transport, closing over nothing.
-spec httpc_fun() -> http_fun().
httpc_fun() ->
    fun ?MODULE:send/1.

%% @doc Fetch and decode a JSON answer, retrying what is worth retrying. `Member'
%% says what the answer must hold: the one member a call returns, which is what
%% this answers, or the shape of a whole-object answer. A member missing that
%% the spec requires, or of another type than the spec's at any depth, is no
%% answer at all: a version served as `"3"' is the server's fault, never a
%% string handed back where the spec promises an integer.
-spec get_json(map(), binary(), [{binary(), binary()}], non_neg_integer(), member()) ->
    {ok, map() | [map()]} | {error, vpndetection_error:error()}.
get_json(Client, Path, Query, Retries, Member) ->
    with_retry(Client, api_request(Client, Path, Query), Retries, fun(Result) -> answer(Result, Member) end).

%% @doc POST a JSON body and decode the JSON object it answers with. The one
%% request with a body: the batch.
-spec post_json(map(), binary(), binary(), non_neg_integer(), member()) ->
    {ok, map() | [map()]} | {error, vpndetection_error:error()}.
post_json(Client, Path, Body, Retries, Member) ->
    Request = (api_request(Client, Path, []))#{method := post, body => Body},
    with_retry(Client, Request, Retries, fun(Result) -> answer(Result, Member) end).

%% A 2xx is the answer only once it reads as one: a proxy's HTML page, a cut-off,
%% empty or non-object body, or an object without what the call returns is the
%% server's fault, retried and carrying its status, never a value handed back as
%% if it were the answer.
answer(#{status := Status, body := Body}, Member) when Status >= 200, Status < 300 ->
    Decoded = try json:decode(Body) catch _:_ -> unreadable end,
    case read(Decoded, Member) of
        {ok, Answer} -> {ok, Answer};
        {error, Message} -> {error, unreadable(Status, Message)}
    end;
answer(Result, _Member) ->
    {error, failure(Result)}.

read(Object, {whole, Shape}) when is_map(Object) ->
    case conforms(Shape, Object, []) of
        ok -> {ok, Object};
        {error, Message} -> {error, Message}
    end;
read(Object, chunk) when is_map(Object) ->
    case is_map(maps:get(<<"results">>, Object, null)) orelse is_map(maps:get(<<"errors">>, Object, null)) of
        true -> {ok, Object};
        false -> {error, <<"the API answered with neither results nor errors">>}
    end;
read(Object, {Key, Shape}) when is_map(Object) ->
    case maps:get(Key, Object, null) of
        null ->
            {error, <<"the API answered with no ", Key/binary>>};
        Value ->
            case conforms(Shape, Value, [Key]) of
                ok -> {ok, Value};
                {error, Message} -> {error, Message}
            end
    end;
read(_Decoded, _Member) ->
    {error, <<"the API did not answer with a JSON object">>}.

%% @doc ok when `Value' has `Shape' at every depth, or an error naming the first
%% member, by its path, that does not.
-spec conforms(shape(), term()) -> ok | {error, binary()}.
conforms(Shape, Value) ->
    conforms(Shape, Value, []).

conforms(string, Value, _At) when is_binary(Value) -> ok;
conforms(integer, Value, _At) when is_integer(Value) -> ok;
conforms(number, Value, _At) when is_number(Value) -> ok;
conforms(boolean, Value, _At) when is_boolean(Value) -> ok;
conforms(object, Value, _At) when is_map(Value) -> ok;
conforms(date, Value, At) when is_binary(Value) ->
    dated(is_date(Value), At);
conforms(date_time, Value, At) when is_binary(Value) ->
    dated(is_date_time(Value), At);
conforms({list, Shape}, Value, At) when is_list(Value) ->
    each(Shape, lists:zip(lists:seq(0, length(Value) - 1), Value), At);
conforms({map_of, Shape}, Value, At) when is_map(Value) ->
    each(Shape, lists:sort(maps:to_list(Value)), At);
conforms({object, Members}, Value, At) when is_map(Value) ->
    members(Members, Value, At);
conforms(_Shape, _Value, At) ->
    {error, <<"the API answered ", (path(At))/binary, " of the wrong type">>}.

dated(true, _At) -> ok;
dated(false, At) -> {error, <<"the API answered ", (path(At))/binary, " that is not a date in the spec's form">>}.

each(_Shape, [], _At) ->
    ok;
each(Shape, [{Key, Value} | Rest], At) ->
    case conforms(Shape, Value, [Key | At]) of
        ok -> each(Shape, Rest, At);
        Error -> Error
    end.

members([], _Object, _At) ->
    ok;
members([{Key, Shape, plan} | Rest], Object, At) ->
    case maps:is_key(Key, Object) of
        true -> members([{Key, Shape, true} | Rest], Object, At);
        false -> members(Rest, Object, At)
    end;
members([{Key, Shape, Required} | Rest], Object, At) ->
    case {maps:get(Key, Object, null), Required} of
        {null, true} -> {error, <<"the API answered with no ", (path([Key | At]))/binary>>};
        {null, false} -> members(Rest, Object, At);
        {Value, _} ->
            case conforms(Shape, Value, [Key | At]) of
                ok -> members(Rest, Object, At);
                Error -> Error
            end
    end.

path([]) -> <<"the answer">>;
path(At) -> iolist_to_binary(lists:join(<<".">>, [segment(S) || S <- lists:reverse(At)])).

segment(Index) when is_integer(Index) -> integer_to_binary(Index);
segment(Key) -> Key.

%% `YYYY-MM-DD', on a day that exists.
is_date(<<Y:4/binary, $-, M:2/binary, $-, D:2/binary>>) ->
    case {digits(Y), digits(M), digits(D)} of
        {{ok, Year}, {ok, Month}, {ok, Day}} -> calendar:valid_date(Year, Month, Day);
        _ -> false
    end;
is_date(_) ->
    false.

%% `YYYY-MM-DDTHH:MM:SS', an optional fraction, then `Z' or `+HH:MM'/`-HH:MM',
%% at a time that exists: no hour 24, no minute or second 60, in the time and in
%% the zone alike. RFC 3339 allows `t' and `z' in lowercase, so both cases are
%% read.
is_date_time(<<Date:10/binary, T, H:2/binary, $:, Mi:2/binary, $:, S:2/binary, Rest/binary>>)
  when T =:= $T; T =:= $t ->
    is_date(Date) andalso clock(H, 23) andalso clock(Mi, 59) andalso clock(S, 59)
        andalso zone(fraction(Rest));
is_date_time(_) ->
    false.

fraction(<<$., Rest/binary>>) ->
    case string:span(binary_to_list(Rest), "0123456789") of
        0 -> invalid;
        N -> binary:part(Rest, N, byte_size(Rest) - N)
    end;
fraction(Rest) ->
    Rest.

zone(<<Z>>) when Z =:= $Z; Z =:= $z -> true;
zone(<<Sign, H:2/binary, $:, M:2/binary>>) when Sign =:= $+; Sign =:= $- -> clock(H, 23) andalso clock(M, 59);
zone(_) -> false.

clock(Digits, Max) ->
    case digits(Digits) of
        {ok, N} -> N =< Max;
        error -> false
    end.

digits(Bin) ->
    case Bin =/= <<>> andalso lists:all(fun(C) -> C >= $0 andalso C =< $9 end, binary_to_list(Bin)) of
        true -> {ok, binary_to_integer(Bin)};
        false -> error
    end.

unreadable(Status, Message) ->
    #{kind => server_error, retryable => true, status => Status, message => Message}.

%% @doc A request to the authorization server, carrying NO credential whatever
%% the client holds: these endpoints have no use for the API key, and on the
%% token endpoint an `authorization' header reads as client authentication. A form
%% is POSTed, its type riding as the content-type header `whole/1' hands to httpc.
-spec oauth_request(map(), binary(), [{binary(), binary()}] | undefined) -> request().
oauth_request(#{timeout_ms := TimeoutMs, user_agent := Agent} = Client, Path, Form) ->
    Headers = [{<<"accept">>, <<"application/json">>}, {<<"user-agent">>, Agent}],
    Request = #{method => get, url => <<(base_url(Client))/binary, Path/binary>>,
                headers => Headers, timeout_ms => TimeoutMs},
    case Form of
        undefined ->
            Request;
        _ ->
            FormType = {<<"content-type">>, <<"application/x-www-form-urlencoded">>},
            Request#{method := post, headers := Headers ++ [FormType], body => form(Form)}
    end.

%% @private
%% Whether an `@' stands past a URL's host, in its path, query or fragment. A raw `/', `?' or
%% `#' in a password ends the host there, so `https://alice:123/456@api.vpndetection.io' names
%% the host `alice', where the API key would go. No pattern tells that from a path's own `@'.
-spec at_past_host(binary()) -> boolean().
at_past_host(Url) ->
    %% The scheme and its slashes are taken in one piece, or `//user@host' read as a path.
    %% URL parsers disagree on where a host containing a backslash, tab or newline ends.
    Pattern = "^(?>(?:(?:[A-Za-z][A-Za-z0-9+.-]*:)?//)?)[^/?#\\\\\t\r\n]*[/?#\\\\\t\r\n][^@]*@",
    %% Without // a login in an HTTP URL reads as a path and would be printed.
    re:run(Url, Pattern, [{capture, none}]) =:= match
        orelse re:run(Url, "^https?:(?!//)[^@]*@", [caseless, {capture, none}]) =:= match.

%% @doc Take the login (`user:password@') off a base URL, so a client keeps it apart from the URL
%% it prints. `Sendable' says whether httpc can send it: with a login it cannot, such as one
%% holding a space, every call fails.
-spec split_login(binary()) -> {binary(), binary() | undefined, Sendable :: boolean()}.
split_login(Url) ->
    %% Raises on bytes that are no UTF-8, with the URL, and so any login, in the stack.
    Read = try uri_string:parse(Url) catch _:_ -> unreadable end,
    case Read of
        #{scheme := Scheme} = Parsed ->
            case {lists:member(string:lowercase(Scheme), [<<"http">>, <<"https">>]), Parsed} of
                {true, #{userinfo := Login}} ->
                    Bare = iolist_to_binary(string:replace(Url, <<Login/binary, "@">>, <<>>)),
                    {Bare, Login, sendable(Url, Login)};
                {true, _} ->
                    {Url, undefined, true};
                {false, _} ->
                    unsendable(Url)
            end;
        _ ->
            unsendable(Url)
    end.

%% httpc normalizes a URL before reading it, which refuses a broken percent escape a plain parse
%% takes, and then decodes the login to bytes: one that decodes to anything else crashes its
%% handler, with the login in the crash report.
sendable(Url, Login) ->
    try
        #{} = uri_string:normalize(Url, [return_map]),
        lists:all(fun(C) -> C =< 255 end, unicode:characters_to_list(uri_string:percent_decode(Login)))
    catch
        _:_ -> false
    end.

%% An `@' before the first `/', `?' or `#' ends the login there, whatever the path holds. With none
%% there, whatever stands before the last `@' is taken for the login, unless the text up to that
%% mark is a host, with or without a port: then the `@' is in the path, and taking it for a login's
%% end would name another host. `new/1' refuses an `@' past the host before this reads one, so
%% that second case is the sign-in link of a client kept from a release that took such a URL.
unsendable(Url) ->
    Start = "^((?>(?:(?:[A-Za-z][A-Za-z0-9+.-]*:)?//)?))",
    Host = "(?:\\[[^\\]@/?#]*\\]|[^\\[\\]:@/?#]+)",
    Logins = [Start ++ "([^/?#]*)@(.*)$",
              Start ++ "(?!" ++ Host ++ "(?::[0-9]+)?(?:[/?#]|$))(.*)@([^@]*)$"],
    case first_match(Url, Logins) of
        [Prefix, Login, Rest] ->
            {<<Prefix/binary, Rest/binary>>, Login, false};
        nomatch ->
            {Url, undefined, true}
    end.

first_match(_Url, []) ->
    nomatch;
first_match(Url, [Pattern | Rest]) ->
    case re:run(Url, Pattern, [dotall, {capture, all_but_first, binary}]) of
        {match, Parts} -> Parts;
        nomatch -> first_match(Url, Rest)
    end.

%% @doc The base URL requests go to, its login put back.
-spec base_url(map()) -> binary().
base_url(#{base_url := BaseUrl} = Client) ->
    %% A client built by an older release holds its login in the URL and has no `login'.
    case maps:get(login, Client, undefined) of
        undefined ->
            BaseUrl;
        Login ->
            {match, [Prefix, Rest]} = re:run(BaseUrl, <<"^((?:(?:[A-Za-z][A-Za-z0-9+.-]*:)?//)?)(.*)$">>,
                                             [dotall, {capture, all_but_first, binary}]),
            <<Prefix/binary, (Login())/binary, "@", Rest/binary>>
    end.

%% @doc A URL fit to hand to a visitor's browser, or to print: its login left out.
-spec without_login(binary()) -> binary().
without_login(Url) ->
    {Bare, _Login, _Sendable} = split_login(Url),
    Bare.

%% @private
%% Whether a URL's port is one TCP has. httpc takes a larger one, over plain HTTP crashing on it
%% and leaving the call to wait out its timeout. A URL that does not parse is httpc's to refuse.
-spec port_fits(binary()) -> boolean().
port_fits(Url) ->
    %% Read by hand, since `uri_string' reads no URL with a port of six digits or more.
    Pattern = <<"^[A-Za-z][A-Za-z0-9+.-]*://(?:[^/?#@]*@)?(?:\\[[^\\]]*\\]|[^\\[\\]:/?#@]*):([0-9]+)(?:[/?#]|$)">>,
    case re:run(Url, Pattern, [{capture, all_but_first, binary}]) of
        {match, [Port]} -> binary_to_integer(Port) =< 65535;
        nomatch -> true
    end.

%% @doc `oauth_request/3' POSTing a JSON body, `/oauth/register''s. With no
%% content-type header among them, `whole/1' sends the body as JSON.
-spec oauth_json_request(map(), binary(), iodata()) -> request().
oauth_json_request(Client, Path, Json) ->
    Request = oauth_request(Client, Path, undefined),
    Request#{method := post, body => iolist_to_binary(Json)}.

%% @doc Send one OAuth request, attempted again up to `Retries' times. A 2xx goes
%% to `Decode' with its status; a 4xx naming an RFC 6749 `error' is that refusal,
%% which is never retryable; anything else is the ordinary error for its status.
-spec oauth(map(), request(), non_neg_integer(),
            fun((100..599, binary()) -> {ok, term()} | {error, vpndetection_error:error()})) ->
    {ok, term()} | {error, vpndetection_error:error()}.
oauth(Client, Request, Retries, Decode) ->
    with_retry(Client, Request, Retries, fun
        (#{status := Status, body := Body}) when Status >= 200, Status < 300 ->
            Decode(Status, Body);
        (#{status := Status, headers := Headers, body := Body} = Result) when Status >= 400, Status < 500 ->
            case refusal(Body) of
                {Code, Description} ->
                    {error, vpndetection_error:from_oauth(Status, Headers, Code, Description)};
                none -> {error, failure(Result)}
            end;
        (Result) ->
            {error, failure(Result)}
    end).

%% Only a JSON object whose `error' is a STRING is the authorization server's own
%% refusal. A gateway's page, or a 400 in some other shape, names no OAuth code.
refusal(Body) ->
    try json:decode(Body) of
        #{<<"error">> := Code} = Decoded when is_binary(Code) ->
            case maps:get(<<"error_description">>, Decoded, undefined) of
                Description when is_binary(Description) -> {Code, Description};
                _ -> {Code, undefined}
            end;
        _ ->
            none
    catch
        _:_ -> none
    end.

%% @doc Fetch the `Location' of a redirect without following it. A redirect with none,
%% or one that is no whole `http(s)' URL, holds no link: the server's fault, retried.
-spec get_redirect(map(), binary(), [{binary(), binary()}], non_neg_integer()) ->
    {ok, binary()} | {error, vpndetection_error:error()}.
get_redirect(Client, Path, Query, Retries) ->
    with_retry(Client, api_request(Client, Path, Query), Retries, fun
        (#{status := Status, headers := Headers}) when Status >= 300, Status < 400 ->
            case lists:keyfind(<<"location">>, 1, Headers) of
                {_, Location} when Location =/= <<>> ->
                    case whole_url(Location) of
                        true -> {ok, Location};
                        %% Without the value, which may be a signed path.
                        false -> {error, unreadable(Status, <<"redirect's Location is no whole http(s) URL">>)}
                    end;
                _ ->
                    {error, unreadable(Status, <<"redirect carried no Location header">>)}
            end;
        (#{status := Status}) when Status >= 200, Status < 300 ->
            {error, unreadable(Status, <<"expected a redirect to object storage">>)};
        (Result) ->
            {error, failure(Result)}
    end).

%% `http://' or `https://' and a host, which a path or a name alone lacks.
whole_url(Url) ->
    Pattern = <<"^https?://([^/?#]*@)?[^/?#@:][^/?#@]*([/?#]|$)">>,
    re:run(Url, Pattern, [caseless, {capture, none}]) =:= match.

%% @doc Stream one absolute URL through `Sink', answering what it wrote.
%%
%% No credential is attached. This is only ever pointed at the presigned link the
%% download endpoint hands out, which authorizes itself, and forwarding the API
%% key would hand it to a host with no business holding it.
-spec get_stream(map(), binary(), sink(), non_neg_integer()) ->
    {ok, #{written := non_neg_integer(), acc := term()}} | {error, vpndetection_error:error()}.
get_stream(Client, Url, Sink, Retries) ->
    Request = (transfer_request(Client, Url))#{sink => Sink},
    with_retry(Client, Request, Retries, fun
        (#{written := Written, acc := Acc}) ->
            {ok, #{written => Written, acc => Acc}};
        (Result) ->
            Error = failure(Result),
            {error, Error#{message => <<"object storage refused the download link: ",
                                        (maps:get(message, Error))/binary>>}}
    end).

%% @private
-spec send(request()) -> response().
send(#{url := Url} = Request) ->
    case port_fits(Url) of
        true -> over_httpc(Request);
        false -> {error, port_out_of_range}
    end.

over_httpc(#{sink := Sink} = Request) ->
    stream(Request, Sink);
over_httpc(Request) ->
    whole(Request).

whole(#{method := Method, url := Url, headers := Headers, timeout_ms := TimeoutMs} = Request) ->
    %% autoredirect MUST stay false. The download endpoint answers 302 to
    %% object storage, and following it would pull a dataset that routinely
    %% runs to gigabytes into memory as one binary.
    HttpOpts = [{timeout, TimeoutMs}, {connect_timeout, TimeoutMs}, {autoredirect, false} | autoretry()],
    %% httpc sends its body-type argument as the content-type and silently drops
    %% one given among the headers, so a form's type has to be moved there.
    {ContentType, Sent} = case lists:keytake(<<"content-type">>, 1, Headers) of
        {value, {_, Type}, Others} -> {binary_to_list(Type), Others};
        false -> {"application/json", Headers}
    end,
    {UrlString, HeaderList} = httpc_request(Url, Sent),
    HttpcRequest = case Method of
        get -> {UrlString, HeaderList};
        post -> {UrlString, HeaderList, ContentType, maps:get(body, Request, <<>>)}
    end,
    case httpc_call(Method, HttpcRequest, HttpOpts, [{body_format, binary}]) of
        {ok, {{_Version, Status, _Phrase}, RespHeaders, Body}} ->
            {ok, #{status => Status, headers => normalize(RespHeaders), body => Body}};
        {error, Reason} ->
            {error, Reason}
    end.

%% `{stream, {self, once}}' rather than `{stream, self}': the once form makes the
%% handler wait for `httpc:stream_next/1' before sending the next chunk, so the
%% body cannot outrun the sink. Measured on a 192 MB body with a sink slower than
%% the socket, `{stream, self}' grows the binary heap by the whole body while the
%% once form stays flat at one chunk.
%%
%% The whole-request timeout is `infinity' and the bound is per chunk instead: 30
%% seconds is a sane deadline for a lookup and the wrong one for a gigabyte,
%% while a transfer that has stopped making progress is stalled at any size.
stream(#{url := Url, headers := Headers, timeout_ms := TimeoutMs}, Sink) ->
    HttpOpts = [{timeout, infinity}, {connect_timeout, TimeoutMs}, {autoredirect, false} | autoretry()],
    Options = [{sync, false}, {stream, {self, once}}, {body_format, binary}, {receiver, self()}],
    case httpc_call(get, httpc_request(Url, Headers), HttpOpts, Options) of
        {ok, Id} -> await_start(Id, Sink, TimeoutMs);
        {error, Reason} -> {error, Reason}
    end.

await_start(Id, #{fold := Fold, acc := Acc}, IdleMs) ->
    receive
        {http, {Id, stream_start, Headers, Handler}} ->
            httpc:stream_next(Handler),
            drain(Id, Handler, normalize(Headers), Fold, Acc, 0, IdleMs);
        %% Not a 2xx. httpc streams only a successful body, so a refusal arrives
        %% whole, and a refusal body is small by construction.
        {http, {Id, {{_Version, Status, _Phrase}, Headers, Body}}} ->
            {ok, #{status => Status, headers => normalize(Headers), body => Body}};
        {http, {Id, {error, Reason}}} ->
            {error, named(Reason)}
    after IdleMs ->
        cancel(Id),
        {error, timeout}
    end.

drain(Id, Handler, Headers, Fold, Acc, Written, IdleMs) ->
    receive
        {http, {Id, stream, Chunk}} ->
            case Fold(Chunk, Acc) of
                {ok, Next} ->
                    httpc:stream_next(Handler),
                    drain(Id, Handler, Headers, Fold, Next, Written + byte_size(Chunk), IdleMs);
                {error, Reason} ->
                    cancel(Id),
                    {error, {sink_failed, Reason}}
            end;
        {http, {Id, stream_end, _Trailers}} ->
            {ok, #{headers => Headers, written => Written, acc => Acc}};
        %% A body that stops short of its declared content-length reaches here as
        %% an error rather than an early `stream_end', so a truncated transfer
        %% fails instead of quietly producing a short file.
        {http, {Id, {error, Reason}}} ->
            broke(Written, named(Reason))
    after IdleMs ->
        cancel(Id),
        broke(Written, timeout)
    end.

%% Once anything has reached the sink the failure must NOT be retried, whatever
%% the cause: those bytes are written, and a second attempt would append a second
%% copy of the body behind them. Before the first chunk there is nothing to undo,
%% so the plain reason is returned and the usual retry rules apply.
broke(0, Reason) ->
    {error, Reason};
broke(Written, Reason) ->
    {error, {transfer_failed, Written, Reason}}.

%% cancel_request is asynchronous, so chunks already on their way would otherwise
%% be left in the mailbox of whichever process called the library.
cancel(Id) ->
    _ = httpc:cancel_request(Id, ?PROFILE),
    flush(Id).

flush(Id) ->
    receive
        {http, {Id, _}} -> flush(Id);
        {http, {Id, _, _}} -> flush(Id);
        {http, {Id, _, _, _}} -> flush(Id)
    after 0 ->
        ok
    end.

%% httpc re-sends a 503 carrying `Retry-After' before the client sees it. From OTP
%% 28.4 (inets 9.6) it first waits out any value, holding an attempt to its timeout
%% and re-sending after the call returns; `{autoretry, 0}' hands every 503 to
%% `with_retry/4' instead. Older inets logs the option as invalid and ignores it.
autoretry() ->
    try
        {ok, Vsn} = application:get_key(inets, vsn),
        [list_to_integer(Part) || Part <- string:split(Vsn, ".", all)] >= [9, 6]
    of
        true -> [{autoretry, 0}];
        false -> []
    catch
        _:_ -> []
    end.

%% httpc raises rather than answers when a process of inets it calls is gone or dies under the
%% call (inets stopped, say), and what it raises quotes the whole request: the `authorization'
%% header, a form holding a token, a download link's signature. So only the fault's name is kept,
%% as a `network' error like any other.
httpc_call(Method, Request, HttpOpts, Options) ->
    try
        ok = restore_profile(),
        httpc:request(Method, Request, HttpOpts, Options, ?PROFILE)
    of
        {error, Returned} -> {error, named(Returned)};
        Answer -> Answer
    catch
        _:Raised -> {error, {httpc_failed, fault(Raised)}}
    end.

%% A crash in httpc's connection handler is answered as `{shutdown, {{Class, Reason}, Stack}}', and
%% the stack's top frame can hold the call's arguments, the request among them.
named({shutdown, {{_Class, Reason}, Stack}}) when is_list(Stack) -> {httpc_failed, fault(Reason)};
named(Reason) -> Reason.

%% `noproc' of `{noproc, {gen_server, call, [_, Request]}}'.
fault(Reason) when is_atom(Reason) -> Reason;
fault({Reason, _}) -> fault(Reason);
fault(_) -> unknown.

httpc_request(Url, Headers) ->
    {binary_to_list(Url), [{binary_to_list(K), binary_to_list(V)} || {K, V} <- Headers]}.

with_retry(Client, Request, Retries, Handle) ->
    attempt(Client, Request, Retries, Handle, 0).

attempt(#{http := Http} = Client, Request, Retries, Handle, Attempt) ->
    Result = case Http(Request) of
        {ok, Response} -> Handle(Response);
        {error, Reason} -> {error, vpndetection_error:from_transport(Reason)}
    end,
    case Result of
        {error, Error} when Attempt < Retries ->
            case maps:get(retryable, Error, false) of
                true ->
                    timer:sleep(backoff(Error, Attempt)),
                    attempt(Client, Request, Retries, Handle, Attempt + 1);
                false ->
                    Result
            end;
        _ ->
            Result
    end.

%% A server-supplied Retry-After outranks our own schedule, since it is the only
%% party that knows when the limit lifts; one longer than ~24.8 days
%% (`int.MaxValue' ms, the bound .NET uses and perl takes) is waited
%% out on the schedule instead, still `rate_limited', because `timer:sleep' would
%% otherwise hold the call for as long as the header says.
backoff(#{retry_after := Seconds}, _Attempt) when Seconds > 0, Seconds * 1000 =< ?MAX_RETRY_AFTER_MS ->
    Seconds * 1000;
backoff(_Error, Attempt) ->
    min(?BACKOFF_CAP_MS, ?BACKOFF_BASE_MS bsl Attempt).

failure(#{status := Status, headers := Headers} = Result) ->
    vpndetection_error:from_response(Status, Headers, maps:get(body, Result, <<>>)).

api_request(#{timeout_ms := TimeoutMs} = Client, Path, Query) ->
    Url = <<(api_base(Client))/binary, Path/binary, (query_string(Query))/binary>>,
    #{method => get, url => Url, headers => headers(Client), timeout_ms => TimeoutMs}.

%% With a key, a base URL's login is left off: httpc would send it as Basic in the key's place.
%% Only off a URL that parses, so the key never goes to a host guessed from one that does not.
api_base(#{api_key := undefined} = Client) ->
    base_url(Client);
api_base(Client) ->
    Url = base_url(Client),
    try uri_string:parse(Url) of
        #{userinfo := _} -> without_login(Url);
        _ -> Url
    catch
        _:_ -> Url
    end.

transfer_request(#{timeout_ms := TimeoutMs, user_agent := Agent}, Url) ->
    #{method => get, url => Url, timeout_ms => TimeoutMs,
      headers => [{<<"accept">>, <<"*/*">>}, {<<"user-agent">>, Agent}]}.

headers(#{api_key := undefined, user_agent := Agent}) ->
    [{<<"accept">>, <<"application/json">>}, {<<"user-agent">>, Agent}];
headers(#{api_key := Key, user_agent := Agent}) ->
    [{<<"accept">>, <<"application/json">>}, {<<"user-agent">>, Agent},
     {<<"authorization">>, <<"Bearer ", (reveal(Key))/binary>>}].

%% A client built before the key was held as a fun, and kept across a release upgrade,
%% still holds its text: calling that would fail and print the key.
reveal(Key) when is_function(Key, 0) -> Key();
reveal(Key) when is_binary(Key) -> Key.

query_string([]) ->
    <<>>;
query_string(Query) ->
    <<"?", (form(Query))/binary>>.

%% Every byte outside the unreserved set is escaped, so a `+' leaves as `%2B' and
%% cannot arrive as a space.
form(Pairs) ->
    Encoded = [<<(escape(K))/binary, "=", (escape(V))/binary>> || {K, V} <- Pairs],
    iolist_to_binary(lists:join(<<"&">>, Encoded)).

%% Percent-encodes everything outside the unreserved set. IPv6 colons are escaped
%% along with the rest, which the API accepts, so one encoder covers both
%% families and a stray `/' or `?' in caller input cannot rewrite the path.
escape(Value) when is_binary(Value) ->
    <<<<(escape_byte(B))/binary>> || <<B>> <= Value>>.

escape_byte(B) when B >= $a, B =< $z; B >= $A, B =< $Z; B >= $0, B =< $9;
                    B =:= $-; B =:= $.; B =:= $_; B =:= $~ ->
    <<B>>;
escape_byte(B) ->
    <<"%", (hex(B bsr 4))/binary, (hex(B band 15))/binary>>.

hex(N) when N < 10 -> <<($0 + N)>>;
hex(N) -> <<($A + N - 10)>>.

normalize(Headers) ->
    [{list_to_binary(string:lowercase(K)), list_to_binary(V)} || {K, V} <- Headers].
