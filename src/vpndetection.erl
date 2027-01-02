%% @doc The official Erlang client for the VPNDetection API.
%%
%% Build a client once with {@link new/1}, pass the term around, and release it
%% with {@link close/1}. Every call answers `{ok, Term}' or `{error, Error}';
%% nothing here raises for a failure the API can report.
%%
%% <b>Absent is not false.</b> A result is a map whose plan-gated keys are simply
%% MISSING when your plan does not include them, which is a different answer from
%% the key being present and `false'. Use `maps:get(is_hosting, Result,
%% undefined)' or `maps:find(is_hosting, Result)' when the distinction matters,
%% and `maps:get(is_hosting, Result, false)' when it does not.
-module(vpndetection).

-export([new/0, new/1, close/1]).
-export([new/2]).
-export([is_bogon/1, is_bogon/2]).
-export([lookup/2, lookup/3, lookup_batch/2, lookup_batch/3]).
-export([my_ip/1, my_ip/2, my_entitlement/1, my_entitlement/2]).
-export([database_list/1, database_metadata/2, database_checksums/3,
         database_downloads/1, database_downloads/2, database_download_url/3,
         database_download_url/4, database_download/4, database_download/5,
         database_download_bytes/3, database_download_bytes/4]).
-export([database_formats/0, standings/0, license_types/0]).
-export([oauth_metadata/1, oauth_metadata/2, oauth_device_authorization/2,
         oauth_device_authorization/3, oauth_exchange_device_code/3, oauth_exchange_device_code/4,
         oauth_exchange_refresh_token/3, oauth_exchange_refresh_token/4, oauth_revoke/3, oauth_revoke/4,
         oauth_poll_device_token/3, oauth_poll_device_token/4]).
-export([oauth_authorization_url/4, oauth_authorization_url/5, oauth_exchange_authorization_code/5,
         oauth_exchange_authorization_code/6, oauth_create_pkce/0, oauth_pkce_challenge/1]).
-export([oauth_register/2, oauth_register/3]).

-export_type([client/0, options/0, address/0, lookup_options/0, call_options/0, batch_options/0,
              downloads_options/0, download_url_options/0, download_options/0, format/0]).
-export_type([oauth_options/0, device_authorization_options/0, authorization_url_options/0,
              register_options/0]).

-define(DEFAULT_BASE_URL, <<"https://api.vpndetection.io">>).
-define(DEFAULT_CONCURRENCY, 8).
-define(DEFAULT_RETRIES, 2).
-define(DEFAULT_CACHE_MAX, 10000).
-define(DEFAULT_CACHE_TTL_MS, 3600000).
-define(DEFAULT_TIMEOUT_MS, 30000).
%% The longest `timeout_ms' the transport can wait on: httpc's timer and a
%% `receive ... after' both raise `timeout_value' past 2^32 - 1 ms (~49.7 days).
-define(MAX_TIMEOUT_MS, 4294967295).
-define(BATCH_TAG, '$vpndetection_batch').
%% The most addresses POST /batch takes in one call; a larger batch is sent in
%% chunks of this size.
-define(BATCH_MAX, 1000).
%% The longest body POST /batch reads: a longer one is refused whole, with a 413.
-define(BATCH_MAX_BYTES, 3145728).
%% What a lookup answer must be, whatever the plan: `ip' always, and every other
%% member typed wherever it is present, `is_vpn' among them.
-define(LOOKUP, {whole, lookup_shape()}).

-opaque client() :: #{
    %% Never holds a login: `login' does, as a fun, so that printing the client shows neither.
    base_url := binary(),
    login => fun(() -> binary()) | undefined,
    %% A fun, so that printing the client never shows the key.
    api_key := fun(() -> binary()) | undefined,
    cache := vpndetection_cache:cache() | undefined,
    concurrency := pos_integer(),
    retries := non_neg_integer(),
    timeout_ms := pos_integer() | infinity,
    user_agent := binary(),
    http := vpndetection_http:http_fun()
}.

-type options() :: #{
    api_key => binary() | string() | false | nil,
    base_url => binary() | string(),
    cache => #{max => pos_integer(), ttl_ms => pos_integer()} | false,
    concurrency => pos_integer(),
    retries => non_neg_integer(),
    timeout_ms => pos_integer() | infinity,
    http => vpndetection_http:http_fun()
}.

%% An address as text, or as the tuple `inet' and Cowboy hand one over as.
-type address() :: binary() | string() | inet:ip_address().
%% `user_agent' is the `User-Agent' of the request you are deciding on; an empty
%% one is none.
-type lookup_options() :: #{retries => non_neg_integer(), timeout_ms => pos_integer() | infinity,
                            user_agent => binary() | string()}.
-type call_options() :: #{retries => non_neg_integer(), timeout_ms => pos_integer() | infinity}.
%% `user_agents' maps an address, written as it is in the list, to its agent.
-type batch_options() :: #{retries => non_neg_integer(), concurrency => pos_integer(),
                           timeout_ms => pos_integer() | infinity,
                           user_agents => #{address() => binary() | string()}}.
-type downloads_options() :: #{limit => pos_integer(), timeout_ms => pos_integer() | infinity}.
%% `build' is one build of the dataset, by the name a `database.updated' webhook
%% gives it, so the file is the one whose `sha256' the webhook carries. Without
%% it, the build that is live. A build is kept 7 days; one pruned since is a
%% `bad_request' with status 410, sent once.
-type download_options() :: #{build => binary() | string()}.
%% The link call also takes `timeout_ms'; a transfer runs as long as the file does.
-type download_url_options() :: #{build => binary() | string(), timeout_ms => pos_integer() | infinity}.
-type format() :: csvgz | mmdb.
%% The same set at runtime, because `format()' checks nothing once compiled.
-define(FORMATS, [csvgz, mmdb]).

-type oauth_options() :: #{timeout_ms => pos_integer() | infinity}.
-type device_authorization_options() :: #{scope => binary() | string(),
                                          resource => binary() | string(),
                                          timeout_ms => pos_integer() | infinity}.
-type authorization_url_options() :: #{scope => binary() | string(), state => binary() | string(),
                                       resource => binary() | string()}.
-type register_options() :: #{client_name => binary() | string(),
                              timeout_ms => pos_integer() | infinity}.

-spec new() -> client().
new() ->
    new(#{}).

%% @doc Build a client.
%%
%% `api_key' is your API key: create a free one in the console at
%% https://app.vpndetection.io. A free key answers the core answer on its
%% organization's quota: `ip', `is_bogon', `is_vpn', the Tor and relay members,
%% `is_anycast', `hostname', `location' to the country and `asn' without its
%% `type'. Past the quota each lookup answers `{error, #{kind := quota_exceeded}}'
%% until the quota resets (see {@link lookup/3}). A paid plan answers more
%% fields. A batch needs a key on a paid plan. An empty key or one made of
%% whitespace logs a warning. Only ASCII whitespace is trimmed. An empty key,
%% `false' and `nil' all count as unset. The latter two are
%% how `os:getenv/1' and Elixir's `System.get_env/1' report a missing variable. The key
%% is trimmed, so one read from a file with its newline works; one still holding a
%% control character raises `{badarg, {api_key, control_character}}', naming the
%% cause and not the key, and one that is no text raises `{badarg, {api_key,
%% not_text}}', without it. The client holds the key as a fun, so printing a client,
%% or the crash report of a process that keeps one as its state, never shows it, and
%% a client kept while a newer version of the library is loaded still sends it.
%%
%% A login in `base_url' (`https://user:password@host') is sent as httpc sends one, as
%% Basic auth (none at all for a password holding a `:'), by a client with no API key:
%% with one, every API request carries the key and no login. It is
%% left out of a printed client and of {@link oauth_authorization_url/5}'s link. One the
%% default transport cannot send (holding a space, say) raises
%% `{badarg, {base_url, unsendable_login}}' here, without showing it, one with a port past
%% 65535 raises `{badarg, {base_url, port_out_of_range}}', and a `base_url' that is no text
%% raises `{badarg, {base_url, not_text}}'.
%%
%% An `@' anywhere past the host, a path's included, raises `{badarg, {base_url,
%% at_sign_not_written_as_percent_40}}', with a transport of your own too: a password holding
%% a raw `/', `?' or `#' ends the host early, and the API key would go to what is left.
%% Include both slashes after the HTTP scheme. Percent-encode a slash, backslash,
%% `?', `#', tab or newline in the password and write a path's `@' as `%40'.
%%
%% `timeout_ms' is milliseconds from 1 to 4294967295, or `infinity' for no bound,
%% `retries' an integer of 0 or more, `concurrency' an integer of 1 or more, and
%% `cache' `false' or a map whose `max' and `ttl_ms' are integers of 1 or more;
%% anything else raises `badarg' here rather than failing every call. `Options'
%% that are no map, a proplist say, raise `{badarg, {options, not_a_map}}',
%% which does not show them.
%%
%% The cache is per client and never shared, because two clients holding
%% different keys are on different plans and so entitled to different fields.
%% Unless `cache' is `false' this starts a process linked to the caller, which
%% ends when the caller does, so build clients somewhere long lived and `close/1'
%% them when you are done.
-spec new(options()) -> client().
new(Options) ->
    new(Options, fun logger:warning/1).

%% @private
%% Middleware warnings go to the application's on_warn callback.
-spec new(options(), fun((binary()) -> term())) -> client().
new(Options, _) when not is_map(Options) ->
    %% Without the value: a proplist holds the API key, which a `badmap' would print.
    erlang:error({badarg, {options, not_a_map}});
new(Options, OnWarn) ->
    TimeoutMs = maps:get(timeout_ms, Options, ?DEFAULT_TIMEOUT_MS),
    case valid_timeout(TimeoutMs) of
        true -> ok;
        false -> erlang:error({badarg, {timeout_ms, TimeoutMs}})
    end,
    Retries = maps:get(retries, Options, ?DEFAULT_RETRIES),
    case valid_retries(Retries) of
        true -> ok;
        false -> erlang:error({badarg, {retries, Retries}})
    end,
    Concurrency = maps:get(concurrency, Options, ?DEFAULT_CONCURRENCY),
    case is_integer(Concurrency) andalso Concurrency >= 1 of
        true -> ok;
        false -> erlang:error({badarg, {concurrency, Concurrency}})
    end,
    CacheOptions = maps:get(cache, Options, #{}),
    check_cache(CacheOptions),
    Key = api_key(maps:get(api_key, Options, undefined), OnWarn),
    {BaseUrl, Login} = base_url(Options),
    case maps:is_key(http, Options) of
        false -> vpndetection_http:ensure_ready();
        true -> ok
    end,
    #{
        base_url => BaseUrl,
        login => Login,
        api_key => Key,
        cache => cache(CacheOptions),
        concurrency => Concurrency,
        retries => Retries,
        timeout_ms => TimeoutMs,
        user_agent => user_agent(),
        http => maps:get(http, Options, vpndetection_http:httpc_fun())
    }.

%% @doc Release the client's cache. Safe to call on a client that has none.
-spec close(client()) -> ok.
close(#{cache := undefined}) ->
    ok;
close(#{cache := Cache}) ->
    vpndetection_cache:stop(Cache).

%% @doc Whether an address is private, loopback, link-local, documentation,
%% multicast or otherwise not routable, including the IPv6 equivalents and the
%% 6to4 and Teredo ranges. An IPv6 address is judged without its zone (`%eth0').
%%
%% These are the addresses {@link lookup/2} answers locally, so they cost no
%% request and no quota. Usable without a client.
-spec is_bogon(binary() | string()) -> boolean().
is_bogon(Ip) ->
    vpndetection_bogon:is_bogon(Ip).

%% @doc {@link is_bogon/1}, reachable from a client you already hold.
-spec is_bogon(client(), binary() | string()) -> boolean().
is_bogon(_Client, Ip) ->
    vpndetection_bogon:is_bogon(Ip).

-spec lookup(client(), address()) ->
    {ok, vpndetection_result:result()} | {error, vpndetection_error:error()}.
lookup(Client, Ip) ->
    lookup(Client, Ip, #{}).

%% @doc Classify one address.
%%
%% `Ip' is text, or a tuple as `inet:peername/1' and Cowboy's `peer' give it. A
%% bogon is answered locally and never reaches the network. Text that is no IPv4
%% or IPv6 address is `{error, #{kind := bad_request}}' with a message starting
%% `not a valid IP address', and nothing is sent, so there is no `status'.
%% Everything else is served, then cached for this client alone.
%%
%% <b>A spent quota is an error.</b> A key past its organization's quota is refused
%% with a 429, here `{error, #{kind := quota_exceeded}}', never retried: it lasts
%% until the quota resets. An answer whose `cap_reached' is true is the same
%% error with `retryable' false, `status' 200 and the answer as `result', whether
%% it was just served or comes from the cache: the cache holds it for a minute at
%% most, and each hit answers the error again. No option turns it off; match on it
%% to carry on. A bogon never carries the flag.
%%
%% `Options' overrides the client's `retries' and `timeout_ms' for this call
%% alone. `timeout_ms' bounds each attempt, so a retried call can take longer in
%% total.
%%
%% An IPv6 address is cached and sent in its canonical text (RFC 5952), so its
%% spellings (`2A00:1450:0:0:0:0:0:1', `2a00:1450::1') are one entry and one
%% request; an IPv4-mapped address is the IPv4 address it carries.
%%
%% `user_agent' in `Options' sends the `User-Agent' of the request you are
%% deciding on. On a plan that answers it, the answer then carries `user_agent': the agent it names, its kind, and whether
%% this address bears it out (`verdict' is `verified', `spoofed', `unverifiable'
%% or `not_bot'). An empty agent is none. The agent travels in the URL and is sent
%% whole: the API reads its first 1,024 bytes, and one of several thousand can make
%% the URL too long to be served, so cut a visitor's agent there before passing it,
%% or the call fails. The answer is cached apart
%% from the address's plain answer and from another agent's. A bogon is still
%% answered locally, with no `user_agent'.
-spec lookup(client(), address(), lookup_options()) ->
    {ok, vpndetection_result:result()} | {error, vpndetection_error:error()}.
lookup(Client, Ip, Options) ->
    checked(Options, fun() ->
        %% Judged, cached and sent as the address it carries.
        Addr = carried(address(Ip)),
        case {vpndetection_bogon:is_bogon(Addr), vpndetection_bogon:is_address(Addr)} of
            {true, _} -> {ok, vpndetection_result:bogon(Addr)};
            {false, true} -> raised(served(Client, Addr, agent(Options), Options));
            %% The address is a path of its own on the API, so other text is another call:
            %% `myip' answers for the caller. The text stays out of the message, since a
            %% visitor may have written it.
            {false, false} -> refused(<<"not a valid IP address">>)
        end
    end).

-spec my_ip(client()) ->
    {ok, vpndetection_result:result()} | {error, vpndetection_error:error()}.
my_ip(Client) ->
    my_ip(Client, #{}).

%% @doc Classify the address this client is calling from.
%%
%% The same answer {@link lookup/2} would give for that address, counted the same
%% against your quota. The address is the one our edge observed, so a call
%% made through a proxy or a VPN reports the exit it left through - usually the
%% point of asking.
%%
%% Deliberately NOT cached. The cache is keyed by address, and which address this
%% is IS the question: a machine that moves between networks would otherwise be
%% told where it used to be. `user_agent' in `Options' is sent as {@link lookup/3}
%% sends it, and an answer with `cap_reached' true is the same `quota_exceeded'.
-spec my_ip(client(), lookup_options()) ->
    {ok, vpndetection_result:result()} | {error, vpndetection_error:error()}.
my_ip(Client, Options) ->
    checked(Options, fun() ->
        Retries = maps:get(retries, Options, maps:get(retries, Client)),
        Query = agent_query(agent(Options)),
        case vpndetection_http:get_json(bound(Client, Options), <<"/myip">>, Query, Retries, ?LOOKUP) of
            {ok, Body} -> raised({ok, vpndetection_result:from_wire(Body)});
            {error, Error} -> {error, Error}
        end
    end).

-spec my_entitlement(client()) -> {ok, map()} | {error, vpndetection_error:error()}.
my_entitlement(Client) ->
    my_entitlement(Client, #{}).

%% @doc What this client's key is entitled to, and how much of it has been used.
%%
%% Named for what it answers rather than `me', which sits one letter from
%% {@link my_ip/1} and means something quite different: one is which address you
%% are calling FROM, the other is what the key you are calling WITH may spend.
%%
%% It needs an API key: without one the call is an `unauthorized' error.
%%
%% Usage counts against the organization's quota, from `window_start' to
%% `window_end', and it is the same number a lookup is gated on. `hard_limit' is
%% where answers stop (on the free plan, the quota); `null' means never, the
%% normal state of a paid plan with no overage cap, which is not the same as zero.
%%
%% Deliberately NOT cached: the whole point is what has been spent, and a cached
%% answer is a wrong one within seconds of the next request.
-spec my_entitlement(client(), call_options()) ->
    {ok, map()} | {error, vpndetection_error:error()}.
my_entitlement(Client, Options) ->
    checked(Options, fun() ->
        Retries = maps:get(retries, Options, maps:get(retries, Client)),
        Shape = {whole, entitlement_shape()},
        vpndetection_http:get_json(bound(Client, Options), <<"/api/v1/entitlement">>, [], Retries, Shape)
    end).

-spec lookup_batch(client(), [address()]) ->
    #{binary() => {ok, vpndetection_result:result()} | {error, vpndetection_error:error()}}.
lookup_batch(Client, Ips) ->
    lookup_batch(Client, Ips, #{}).

%% @doc Classify many addresses in as few requests as possible.
%%
%% Bogons are answered locally and cached answers are reused; everything else
%% goes to the batch endpoint in chunks of up to 1000 addresses and 3 MB of
%% body, so over-long lines never fail the addresses sent with them, with at most
%% `concurrency' chunks in flight. Keyed by address rather than positional, so
%% duplicates in the input collapse to a single entry and the caller never has
%% to line two lists up. An address that fails carries its `{error, Error}' as
%% its value, an address the quota did not cover its `quota_exceeded' (see
%% {@link lookup/3}), so one bad entry cannot lose the rest of the answers: the API
%% reports a per-entry failure with the status the single lookup would have
%% answered, and a chunk that fails as a whole marks every address in it. The
%% batch endpoint needs a paid plan: a free-plan key's request of two or more is a
%% `bad_request' (HTTP 402). A request of one address is answered as its lookup
%% would be.
%% Erlang maps have no insertion order, so the result is a set of keys rather
%% than a sequence. An address given as a tuple is keyed by its text.
%%
%% `concurrency', `retries' and `timeout_ms' are overridable here, per call, so
%% one large batch does not need a second client built to widen it. One call takes
%% any number of addresses; chunking them is this function's job.
%%
%% `user_agents' maps an address, written as it is in `Ips', to the `User-Agent'
%% to send with it, as {@link lookup/3}'s `user_agent' per address. A chunk
%% sends them only when one of its addresses has one, keyed by the address as
%% sent, so an IPv4-mapped address's agent is keyed by the IPv4 address it
%% carries, and any other IPv6 address's by its canonical text. An address with
%% none, or an empty one, is sent with none. Spellings of one address are one address
%% and take one agent, the one given under its canonical text where there is one: look
%% each agent up on its own with {@link lookup/3} to judge several from one address.
-spec lookup_batch(client(), [address()], batch_options()) ->
    #{binary() => {ok, vpndetection_result:result()} | {error, vpndetection_error:error()}}.
lookup_batch(Client, Ips, Options) ->
    Asked = lists:uniq([address(Ip) || Ip <- Ips]),
    %% An address is sent as the address it carries, once however many of its
    %% spellings were asked, and answered under each one asked.
    Unique = lists:uniq([carried(Ip) || Ip <- Asked]),
    case {maps:get(concurrency, Options, maps:get(concurrency, Client)), check_options(Options)} of
        %% A timeout no attempt can meet, or retries that are no count, fail every
        %% address the same way, before any request.
        {_, {error, Error}} ->
            maps:from_list([{Ip, {error, Error}} || Ip <- Asked]);
        {Concurrency, ok} when is_integer(Concurrency), Concurrency >= 1 ->
            Answers = batch(Client, Unique, agents(Options), Options, Concurrency),
            maps:from_list([{Ip, raised(maps:get(carried(Ip), Answers))} || Ip <- Asked]);
        %% A dispatcher that may run nothing waits for ever, so this is the
        %% caller's mistake to hear about at once.
        {Refused, ok} ->
            Message = iolist_to_binary(io_lib:format("concurrency must be at least 1, not ~p", [Refused])),
            Error = #{kind => bad_request, retryable => false, message => Message},
            maps:from_list([{Ip, {error, Error}} || Ip <- Asked])
    end.

%% @doc Every format a dataset file is published in: the values `format()' takes,
%% for checking one that came from a flag or a config file.
-spec database_formats() -> [format()].
database_formats() ->
    ?FORMATS.

%% @doc Every value a family's `&lt;&lt;"standing"&gt;&gt;' takes in {@link database_list/1}.
-spec standings() -> [binary()].
standings() ->
    [<<"expired">>, <<"licensed">>, <<"unlicensed">>].

%% @doc Every value a family's `&lt;&lt;"license_type"&gt;&gt;' takes when it is not `null'.
-spec license_types() -> [binary()].
license_types() ->
    [<<"evaluation">>, <<"standard">>, <<"redistribute">>].

%% @doc Every dataset FAMILY, whether your organization has a license for it or
%% not: `&lt;&lt;"standing"&gt;&gt;' says which, `licensed', `expired' or `unlicensed'.
%%
%% A license covers a family (`vpn_ip'), while a download names one of its
%% versions (`vpn_ip_v1'), so the IDs {@link database_download/4} and
%% {@link database_checksums/3} take come from a family's `&lt;&lt;"versions"&gt;&gt;'
%% rather than from the family itself.
%%
%% Every database response keeps its wire keys as BINARIES. Only a lookup's and
%% the `oauth_*' answers have atom keys: a dataset's sample rows are keyed by its
%% column names, which are the server's to choose and would otherwise fill the
%% atom table.
-spec database_list(client()) -> {ok, [map()]} | {error, vpndetection_error:error()}.
database_list(Client) ->
    get_json(Client, <<"/api/v1/database/list">>, [], {<<"databases">>, {list, database_shape()}}).

%% @doc The schema, samples, row count and sizes of a database file. A column with a
%% fixed set of choices has a `<<"values">>' list. Each choice gives the `<<"value">>'
%% to match in the file, a `<<"label">>' to display and a `<<"description">>'.
-spec database_metadata(client(), binary() | string()) ->
    {ok, map()} | {error, vpndetection_error:error()}.
database_metadata(Client, Id) ->
    get_json(Client, <<"/api/v1/database/metadata">>, [{<<"id">>, bin(Id)}], {whole, metadata_shape()}).

%% @doc Every digest published for one dataset file.
%%
%% The whole set, not one algorithm: which digests a dataset publishes is the
%% API's choice rather than ours, and they arrive nested under `checksums'.
-spec database_checksums(client(), binary() | string(), format()) ->
    {ok, map()} | {error, vpndetection_error:error()}.
database_checksums(Client, Id, Format) ->
    case format_name(Format) of
        {ok, Name} ->
            Query = [{<<"id">>, bin(Id)}, {<<"format">>, Name}],
            case get_json(Client, <<"/api/v1/database/checksum">>, Query, {whole, checksum_shape()}) of
                {ok, #{<<"checksums">> := Checksums}} -> {ok, Checksums};
                {error, Error} -> {error, Error}
            end;
        {error, Error} ->
            {error, Error}
    end.

-spec database_downloads(client()) -> {ok, [map()]} | {error, vpndetection_error:error()}.
database_downloads(Client) ->
    database_downloads(Client, #{}).

%% @doc Your organization's recent download attempts, newest first.
%%
%% Refusals are listed too: a denial is what answers "it stopped working", and
%% its absence answers nothing. A request whose key was refused is not among them,
%% since nobody knows whose it was. `limit' defaults to 50 and the API clamps it
%% to 200. `timeout_ms' bounds each attempt of this call alone, so a retried
%% call can take longer in total.
-spec database_downloads(client(), downloads_options()) ->
    {ok, [map()]} | {error, vpndetection_error:error()}.
database_downloads(Client, Options) ->
    case maps:find(limit, Options) of
        error ->
            downloads(Client, Options, []);
        {ok, Limit} when is_integer(Limit), Limit >= 1 ->
            downloads(Client, Options, [{<<"limit">>, integer_to_binary(Limit)}]);
        {ok, Limit} ->
            refused(io_lib:format("limit must be an integer of 1 or more, not ~p", [Limit]))
    end.

downloads(Client, Options, Query) ->
    checked(Options, fun() ->
        get_json(bound(Client, Options), <<"/api/v1/database/downloads">>, Query, {<<"downloads">>, {list, download_shape()}})
    end).

%% @doc The time-limited URL for one dataset file.
%%
%% The URL is returned rather than the bytes, so the caller decides how to
%% transfer a file that routinely runs to gigabytes. The link authorizes the
%% START of a transfer, so one already running is not interrupted when it lapses.
-spec database_download_url(client(), binary() | string(), format()) ->
    {ok, binary()} | {error, vpndetection_error:error()}.
database_download_url(Client, Id, Format) ->
    database_download_url(Client, Id, Format, #{}).

%% @doc {@link database_download_url/3}, for the `build' in `Options'. `timeout_ms'
%% bounds each attempt of this call alone.
-spec database_download_url(client(), binary() | string(), format(), download_url_options()) ->
    {ok, binary()} | {error, vpndetection_error:error()}.
database_download_url(Client, Id, Format, Options) ->
    case {format_name(Format), build_param(Options), check_options(maps:with([timeout_ms], Options))} of
        {{ok, Name}, {ok, Build}, ok} ->
            Query = [{<<"id">>, bin(Id)}, {<<"format">>, Name} | Build],
            vpndetection_http:get_redirect(bound(Client, Options), <<"/api/v1/database/download">>, Query,
                                           maps:get(retries, Client));
        {{error, Error}, _, _} ->
            {error, Error};
        {_, {error, Error}, _} ->
            {error, Error};
        {_, _, {error, Error}} ->
            {error, Error}
    end.

%% @doc Download one dataset file to `Path', and answer how many bytes landed.
%%
%% The transfer is streamed, so nothing beyond a single chunk is ever held in
%% memory whatever the dataset weighs. Each transfer writes its own `.part' file
%% beside the destination and renames it once the whole body has arrived.
%% If two transfers finish, the last rename wins.
%%
%% The client's `timeout_ms' bounds the wait between chunks here rather than the
%% whole transfer, because a deadline that suits a lookup is the wrong one for a
%% gigabyte while a stalled transfer is stalled at any size. So `Options' takes no
%% `timeout_ms', and one given is a `bad_request' with nothing sent.
-spec database_download(client(), binary() | string(), format(), binary() | string()) ->
    {ok, non_neg_integer()} | {error, vpndetection_error:error()}.
database_download(Client, Id, Format, Path) ->
    database_download(Client, Id, Format, Path, #{}).

%% @doc {@link database_download/4}, for the `build' in `Options'.
-spec database_download(client(), binary() | string(), format(), binary() | string(),
                        download_options()) ->
    {ok, non_neg_integer()} | {error, vpndetection_error:error()}.
database_download(Client, Id, Format, Path, Options) ->
    case check_transfer_options(Options) of
        ok ->
            Dest = bin(Path),
            Partial = partial(Dest),
            case file:open(Partial, [write, exclusive, binary, raw]) of
                {ok, Fd} ->
                    Watcher = watch(Partial),
                    try to_file(Client, Id, Format, Options, Dest, Partial, Fd)
                    catch
                        Class:Raised:Stack ->
                            _ = file:close(Fd),
                            discard(Partial),
                            erlang:raise(Class, Raised, Stack)
                    after
                        Watcher ! done
                    end;
                {error, Reason} -> {error, io_error(Partial, Reason)}
            end;
        {error, Error} ->
            {error, Error}
    end.

%% @doc Download one dataset file and hand back its bytes.
%%
%% This holds the ENTIRE file in memory, and the published datasets run to
%% gigabytes, so reach for it at the small end and use {@link database_download/4}
%% for anything you have not checked {@link database_metadata/2} for first. It
%% transfers over exactly the same streamed path, so the bytes are the ones
%% {@link database_download/4} would have written.
-spec database_download_bytes(client(), binary() | string(), format()) ->
    {ok, binary()} | {error, vpndetection_error:error()}.
database_download_bytes(Client, Id, Format) ->
    database_download_bytes(Client, Id, Format, #{}).

%% @doc {@link database_download_bytes/3}, for the `build' in `Options'.
-spec database_download_bytes(client(), binary() | string(), format(), download_options()) ->
    {ok, binary()} | {error, vpndetection_error:error()}.
database_download_bytes(Client, Id, Format, Options) ->
    Sink = #{fold => fun(Chunk, Chunks) -> {ok, [Chunk | Chunks]} end, acc => []},
    case check_transfer_options(Options) of
        ok ->
            case transfer(Client, Id, Format, Options, Sink) of
                {ok, #{acc := Chunks}} -> {ok, iolist_to_binary(lists:reverse(Chunks))};
                {error, Error} -> {error, Error}
            end;
        {error, Error} ->
            {error, Error}
    end.

-spec oauth_metadata(client()) ->
    {ok, vpndetection_oauth:metadata()} | {error, vpndetection_error:error()}.
oauth_metadata(Client) ->
    oauth_metadata(Client, #{}).

%% @doc The authorization server's discovery document.
%%
%% Every `oauth_*' call sends NO credential, whatever the client was built with.
%% `timeout_ms' in `Options' bounds each attempt of this call alone.
-spec oauth_metadata(client(), oauth_options()) ->
    {ok, vpndetection_oauth:metadata()} | {error, vpndetection_error:error()}.
oauth_metadata(Client, Options) ->
    checked(Options, fun() -> vpndetection_oauth:metadata(Client, Options) end).

-spec oauth_device_authorization(client(), binary() | string()) ->
    {ok, vpndetection_oauth:device_authorization()} | {error, vpndetection_error:error()}.
oauth_device_authorization(Client, ClientId) ->
    oauth_device_authorization(Client, ClientId, #{}).

%% @doc Start a device sign-in: show the person `user_code' and
%% `verification_uri', then call {@link oauth_poll_device_token/3}.
%%
%% Only a client VPNDetection registered, such as its command line tool, can use
%% the device flow. Any other app uses the authorization code flow
%% ({@link oauth_authorization_url/4}), and its client ID is the https URL of a
%% client metadata document it serves, or the ID that {@link oauth_register/2}
%% returns. `scope' is one space-delimited string, sent as given; the server grants
%% what the client may ask for and silently drops the rest.
-spec oauth_device_authorization(client(), binary() | string(), device_authorization_options()) ->
    {ok, vpndetection_oauth:device_authorization()} | {error, vpndetection_error:error()}.
oauth_device_authorization(Client, ClientId, Options) ->
    Extra = [{atom_to_binary(Name), bin(Value)} || Name <- [scope, resource],
                                                   {ok, Value} <- [maps:find(Name, Options)]],
    checked(Options, fun() -> vpndetection_oauth:device_authorization(Client, bin(ClientId), Extra, Options) end).

-spec oauth_exchange_device_code(client(), binary() | string(), binary() | string()) ->
    {ok, vpndetection_oauth:token_response()} | {error, vpndetection_error:error()}.
oauth_exchange_device_code(Client, ClientId, DeviceCode) ->
    oauth_exchange_device_code(Client, ClientId, DeviceCode, #{}).

%% @doc Exchange a device code for tokens, once. Until the person approves, this
%% answers `{error, #{error_code := <<"authorization_pending">>}}';
%% {@link oauth_poll_device_token/3} is the loop that waits for them.
%%
%% Never retried: the server spends the code when it answers, so a retry after a
%% lost success could only fail and lose the tokens. The answer carries
%% `apikey_id' and `apikey' when the person picked a key.
-spec oauth_exchange_device_code(client(), binary() | string(), binary() | string(), oauth_options()) ->
    {ok, vpndetection_oauth:token_response()} | {error, vpndetection_error:error()}.
oauth_exchange_device_code(Client, ClientId, DeviceCode, Options) ->
    checked(Options, fun() -> vpndetection_oauth:exchange_device_code(Client, bin(ClientId), bin(DeviceCode), Options) end).

-spec oauth_exchange_refresh_token(client(), binary() | string(), binary() | string()) ->
    {ok, vpndetection_oauth:token_response()} | {error, vpndetection_error:error()}.
oauth_exchange_refresh_token(Client, ClientId, RefreshToken) ->
    oauth_exchange_refresh_token(Client, ClientId, RefreshToken, #{}).

%% @doc Exchange a refresh token for a new pair. The token presented is spent, so
%% keep the `refresh_token' this answers. Never retried; the answer may name the
%% key in `apikey_id' but never carries `apikey'.
-spec oauth_exchange_refresh_token(client(), binary() | string(), binary() | string(),
                                   oauth_options()) ->
    {ok, vpndetection_oauth:token_response()} | {error, vpndetection_error:error()}.
oauth_exchange_refresh_token(Client, ClientId, RefreshToken, Options) ->
    checked(Options, fun() ->
        vpndetection_oauth:exchange_refresh_token(Client, bin(ClientId), bin(RefreshToken), Options)
    end).

-spec oauth_revoke(client(), binary() | string(), binary() | string()) ->
    ok | {error, vpndetection_error:error()}.
oauth_revoke(Client, ClientId, Token) ->
    oauth_revoke(Client, ClientId, Token, #{}).

%% @doc Revoke an access or a refresh token. A refresh token ends the whole grant
%% and every token it issued, which is how a machine signs out.
-spec oauth_revoke(client(), binary() | string(), binary() | string(), oauth_options()) ->
    ok | {error, vpndetection_error:error()}.
oauth_revoke(Client, ClientId, Token, Options) ->
    checked(Options, fun() -> vpndetection_oauth:revoke(Client, bin(ClientId), bin(Token), Options) end).

-spec oauth_poll_device_token(client(), binary() | string(), vpndetection_oauth:device_authorization()) ->
    {ok, vpndetection_oauth:token_response()} | {error, vpndetection_error:error()}.
oauth_poll_device_token(Client, ClientId, Device) ->
    oauth_poll_device_token(Client, ClientId, Device, #{}).

%% @doc Wait for the person to approve a device sign-in, and answer its tokens.
%%
%% Waits the device's `interval' seconds before EVERY exchange, the first
%% included, and five seconds longer for good each time the server answers
%% `slow_down'. A refusal answers `error_code' `<<"access_denied">>'; an expired
%% code `<<"expired_token">>', with no `status' when the device's `expires_in'
%% ran out here first. Any other failure, a timeout or an outage included, ends
%% the wait unchanged; calling again with the same device is safe until it expires.
%%
%% It blocks the calling process until one of those outcomes. There is no
%% cancellation handle, so run it in a process you can kill. `timeout_ms' bounds
%% each exchange, never the whole wait.
-spec oauth_poll_device_token(client(), binary() | string(), vpndetection_oauth:device_authorization(),
                              oauth_options()) ->
    {ok, vpndetection_oauth:token_response()} | {error, vpndetection_error:error()}.
oauth_poll_device_token(Client, ClientId, Device, Options) ->
    checked(Options, fun() -> vpndetection_oauth:poll_device_token(Client, bin(ClientId), Device, Options) end).

-spec oauth_authorization_url(client(), binary() | string(), binary() | string(), binary() | string()) ->
    {ok, binary()} | {error, vpndetection_error:error()}.
oauth_authorization_url(Client, ClientId, RedirectUri, CodeChallenge) ->
    oauth_authorization_url(Client, ClientId, RedirectUri, CodeChallenge, #{}).

%% @doc The URL to open in the person's browser for the authorization code flow,
%% from the `challenge' of {@link oauth_create_pkce/0}. Makes no request.
%%
%% Once they decide, the server redirects to `RedirectUri' with a `code' for
%% {@link oauth_exchange_authorization_code/5} and the `state' given here, or with
%% an `error'. `scope', `state' and `resource' are left out when not given or
%% empty. Every value is percent-encoded over UTF-8, leaving only
%% `A-Z a-z 0-9 - . _ ~' literal; an empty required value, or one with no UTF-8
%% form, answers `bad_request'. The client ID can also be the https URL of a
%% client metadata document the app serves.
-spec oauth_authorization_url(client(), binary() | string(), binary() | string(), binary() | string(),
                              authorization_url_options()) ->
    {ok, binary()} | {error, vpndetection_error:error()}.
oauth_authorization_url(Client, ClientId, RedirectUri, CodeChallenge, Options) ->
    Required = [{<<"client_id">>, ClientId}, {<<"redirect_uri">>, RedirectUri},
                {<<"code_challenge">>, CodeChallenge}],
    Optional = [{atom_to_binary(Name), Value} || Name <- [scope, state, resource],
                                                 {ok, Value} <- [maps:find(Name, Options)]],
    vpndetection_oauth:authorization_url(Client, Required, Optional).

-spec oauth_exchange_authorization_code(client(), binary() | string(), binary() | string(),
                                        binary() | string(), binary() | string()) ->
    {ok, vpndetection_oauth:token_response()} | {error, vpndetection_error:error()}.
oauth_exchange_authorization_code(Client, ClientId, Code, CodeVerifier, RedirectUri) ->
    oauth_exchange_authorization_code(Client, ClientId, Code, CodeVerifier, RedirectUri, #{}).

%% @doc Exchange the `code' a sign-in's redirect brought back for tokens, once.
%% `CodeVerifier' is the `verifier' whose challenge went into the authorization
%% URL, and `RedirectUri' that URL's, exactly.
%%
%% Never retried: the server spends the code on first read, before it checks the
%% verifier, so a retry could only be refused.
-spec oauth_exchange_authorization_code(client(), binary() | string(), binary() | string(),
                                        binary() | string(), binary() | string(), oauth_options()) ->
    {ok, vpndetection_oauth:token_response()} | {error, vpndetection_error:error()}.
oauth_exchange_authorization_code(Client, ClientId, Code, CodeVerifier, RedirectUri, Options) ->
    checked(Options, fun() ->
        vpndetection_oauth:exchange_authorization_code(Client, bin(ClientId), bin(Code), bin(CodeVerifier),
                                                       bin(RedirectUri), Options)
    end).

-spec oauth_register(client(), [binary() | string()]) ->
    {ok, vpndetection_oauth:client_registration()} | {error, vpndetection_error:error()}.
oauth_register(Client, RedirectUris) ->
    oauth_register(Client, RedirectUris, #{}).

%% @doc Register a client for the authorization code flow, for an app that cannot
%% serve a Client ID Metadata Document, and get its `client_id' for
%% {@link oauth_authorization_url/5} and {@link oauth_exchange_authorization_code/6}.
%%
%% Each redirect URI must be https on a public host name, or http on a loopback
%% address, which then matches on any port; the server refuses any other with
%% `#{error_code := <<"invalid_redirect_uri">>}'. `client_name' is shown to the
%% person as the client's own claim. Nothing is kept until a person approves the
%% client, so registering again costs nothing, and this is retried like a read.
%% No URI at all, or an empty one, is `bad_request' with nothing sent.
-spec oauth_register(client(), [binary() | string()], register_options()) ->
    {ok, vpndetection_oauth:client_registration()} | {error, vpndetection_error:error()}.
oauth_register(Client, RedirectUris, Options) ->
    checked(Options, fun() ->
        vpndetection_oauth:register(Client, RedirectUris, maps:get(client_name, Options, undefined), Options)
    end).

%% @doc A fresh PKCE pair for one sign-in: 32 bytes from `crypto''s secure random
%% source as a 43-character base64url `verifier', its `S256' `challenge', and the
%% `method'. The challenge goes into the authorization URL, the verifier only to
%% the exchange.
-spec oauth_create_pkce() -> vpndetection_oauth:pkce().
oauth_create_pkce() ->
    vpndetection_oauth:create_pkce().

%% @doc The `S256' challenge for a PKCE verifier: its SHA-256, as unpadded base64url.
-spec oauth_pkce_challenge(binary() | string()) -> binary().
oauth_pkce_challenge(Verifier) ->
    vpndetection_oauth:pkce_challenge(bin(Verifier)).

%% A long destination name may leave no room for a suffix.
partial(Dest) ->
    Suffix = binary:encode_hex(crypto:strong_rand_bytes(12), lowercase),
    case byte_size(filename:basename(Dest)) > 200 of
        true -> filename:join(filename:dirname(Dest), <<"download.", Suffix/binary, ".part">>);
        false -> <<Dest/binary, ".", Suffix/binary, ".part">>
    end.

%% A killed process runs no after clause. Only watch a file we opened exclusively.
watch(Partial) ->
    Caller = self(),
    spawn(fun() ->
        Monitor = erlang:monitor(process, Caller),
        receive
            done -> ok;
            {'DOWN', Monitor, process, Caller, _Reason} -> discard(Partial)
        end
    end).

to_file(Client, Id, Format, Options, Dest, Partial, Fd) ->
    Sink = #{acc => Fd, fold => fun(Chunk, Handle) ->
        case file:write(Handle, Chunk) of
            ok -> {ok, Handle};
            {error, Reason} -> {error, message(Partial, Reason)}
        end
    end},
    Transferred = transfer(Client, Id, Format, Options, Sink),
    Closed = file:close(Fd),
    case {Transferred, Closed} of
        {{ok, #{written := Written}}, ok} ->
            rename(Partial, Dest, Written);
        %% A close that fails is a write that failed: with the file gone the
        %% count says nothing, so this is a failure rather than a short success.
        {{ok, _}, {error, Reason}} ->
            discard(Partial),
            {error, io_error(Dest, Reason)};
        {{error, Error}, _} ->
            discard(Partial),
            {error, Error}
    end.

%% The 302 is followed as a SECOND request that carries no credential: the
%% presigned link authorizes itself, and forwarding the API key would hand it to
%% a host with no business holding it.
transfer(Client, Id, Format, Options, Sink) ->
    case database_download_url(Client, Id, Format, Options) of
        {ok, Url} -> vpndetection_http:get_stream(Client, Url, Sink, maps:get(retries, Client));
        {error, Error} -> {error, Error}
    end.

rename(Partial, Dest, Written) ->
    case file:rename(Partial, Dest) of
        ok ->
            {ok, Written};
        {error, Reason} ->
            discard(Partial),
            {error, io_error(Dest, Reason)}
    end.

discard(Partial) ->
    _ = file:delete(Partial),
    ok.

io_error(Path, Reason) ->
    #{kind => io, retryable => false, message => message(Path, Reason)}.

message(Path, Reason) ->
    iolist_to_binary([Path, ": ", file:format_error(Reason)]).

%% An answer whose `cap_reached' is true is the call's `quota_exceeded', fresh or from
%% the cache, with the answer as its `result'. Raised here, once the answer has
%% come back, so the cache and the board keep holding the answer itself and a
%% transport that retries never sees it.
raised({ok, #{cap_reached := true} = Result}) ->
    {error, vpndetection_error:capped(Result)};
raised(Answer) ->
    Answer.

%% Without a cache nothing is shared, since every lookup is then served.
served(#{cache := undefined} = Client, Addr, Agent, Options) ->
    fetch(Client, Addr, Agent, Options);
served(#{cache := Cache} = Client, Addr, Agent, Options) ->
    case vpndetection_cache:get(Cache, key(Addr, Agent)) of
        {ok, Result} -> {ok, Result};
        miss -> shared(Client, Cache, Addr, Agent, Options)
    end.

%% Concurrent misses for one address share one request, a lookup's or the batch
%% chunk carrying it: the first to board the address leads, under its own
%% options, and every other caller awaits its answer. A leader that dies before
%% answering sends its waiters back to ask again rather than failing them.
shared(Client, Cache, Addr, Agent, Options) ->
    Ref = make_ref(),
    Key = key(Addr, Agent),
    case vpndetection_cache:board(Cache, [Key], Ref) of
        [{Key, {ok, Result}}] ->
            {ok, Result};
        [{Key, lead}] ->
            Answer = leading(Cache, [Key], fun() -> fetch(Client, Addr, Agent, Options) end),
            %% Errors are never cached: a 500 or a rate limit says nothing about the address.
            vpndetection_cache:land(Cache, [{Key, Answer}]),
            Answer;
        [{Key, wait}] ->
            case vpndetection_cache:await(Cache, Ref, [Key]) of
                #{Key := retry} -> shared(Client, Cache, Addr, Agent, Options);
                #{Key := Answer} -> Answer
            end
    end.

%% Runs a leader's requests, taking what it leads off the board if they raise,
%% so a caller that catches the exception cannot leave its waiters hanging.
leading(Cache, Led, Send) ->
    try
        Send()
    catch
        Class:Reason:Stack ->
            vpndetection_cache:abandon(Cache, Led),
            erlang:raise(Class, Reason, Stack)
    end.

fetch(Client, Addr, Agent, Options) ->
    Path = <<"/", (vpndetection_http:escape(Addr))/binary>>,
    Retries = maps:get(retries, Options, maps:get(retries, Client)),
    case vpndetection_http:get_json(bound(Client, Options), Path, agent_query(Agent), Retries, ?LOOKUP) of
        {ok, Body} -> {ok, vpndetection_result:from_wire(Body)};
        {error, Error} -> {error, Error}
    end.

cached(#{cache := undefined}, _Key) ->
    miss;
cached(#{cache := Cache}, Key) ->
    vpndetection_cache:get(Cache, Key).

%% What the cache and the board key an answer on: the address, and the agent sent
%% with it, since that answer carries a verdict the address's plain one lacks.
key(Addr, undefined) -> Addr;
key(Addr, Agent) -> {Addr, Agent}.

batch(Client, Unique, Agents, Options, Concurrency) ->
    {Answered, Pending} = lists:foldl(fun(Ip, {Acc, Rest}) ->
        case unicode:characters_to_binary(Ip) =:= Ip andalso local(Client, Ip, maps:get(Ip, Agents, undefined)) of
            {ok, Result} -> {Acc#{Ip => {ok, Result}}, Rest};
            miss -> {Acc, [Ip | Rest]};
            %% No JSON body can carry it, and it is no address: its own error, never
            %% the error of the addresses sent beside it.
            false -> {Acc#{Ip => refused(<<"not a valid IP address">>)}, Rest}
        end
    end, {#{}, []}, Unique),
    maps:merge(Answered, rounds(Client, lists:reverse(Pending), Agents, Options, Concurrency, #{})).

%% Every address the batch must ask is boarded BEFORE its chunks are built: the
%% ones it leads are sent, landing chunk by chunk, so a lookup arriving meanwhile
%% awaits the chunk carrying its address; the ones a lookup already has in the
%% air are awaited rather than sent again. An address whose leader died is
%% boarded again in the next round.
rounds(_Client, [], _Agents, _Options, _Concurrency, Acc) ->
    Acc;
rounds(#{cache := undefined} = Client, Ips, Agents, Options, Concurrency, Acc) ->
    maps:merge(Acc, send(Client, Ips, Agents, Options, Concurrency, fun(_Chunk, _Answers) -> ok end));
rounds(#{cache := Cache} = Client, Ips, Agents, Options, Concurrency, Acc) ->
    Ref = make_ref(),
    KeyOf = fun(Ip) -> key(Ip, maps:get(Ip, Agents, undefined)) end,
    IpOf = maps:from_list([{KeyOf(Ip), Ip} || Ip <- Ips]),
    Boarded = [{maps:get(Key, IpOf), Outcome}
               || {Key, Outcome} <- vpndetection_cache:board(Cache, [KeyOf(Ip) || Ip <- Ips], Ref)],
    Hits = maps:from_list([{Ip, Hit} || {Ip, {ok, _} = Hit} <- Boarded]),
    Led = [Ip || {Ip, lead} <- Boarded],
    Land = fun(Chunk, Answers) ->
        vpndetection_cache:land(Cache, [{KeyOf(Ip), maps:get(Ip, Answers)} || Ip <- Chunk])
    end,
    Sent = leading(Cache, [KeyOf(Ip) || Ip <- Led],
                   fun() -> send(Client, Led, Agents, Options, Concurrency, Land) end),
    Awaited = vpndetection_cache:await(Cache, Ref, [KeyOf(Ip) || {Ip, wait} <- Boarded]),
    {Again, Answers} = maps:fold(fun
        (Key, retry, {A, D}) -> {[maps:get(Key, IpOf) | A], D};
        (Key, Answer, {A, D}) -> {A, D#{maps:get(Key, IpOf) => Answer}}
    end, {[], #{}}, Awaited),
    rounds(Client, lists:reverse(Again), Agents, Options, Concurrency,
           maps:merge(maps:merge(maps:merge(Acc, Hits), Sent), Answers)).

%% The addresses sent as chunks, each chunk handed to `Land' as it completes.
send(Client, Ips, Agents, Options, Concurrency, Land) ->
    ByChunk = dispatch(fun(Chunk) -> lookup_chunk(Client, Chunk, Agents, Options) end, Land,
                       chunks(Ips, Agents), Concurrency, #{}, #{}, #{}),
    maps:fold(fun(_Chunk, Answers, Acc) -> maps:merge(Acc, Answers) end, #{}, ByChunk).

%% Bounded fan-out. At most `Limit' workers are alive at any moment, so the
%% concurrency setting is the number of requests actually in flight rather than
%% a hint. spawn_monitor rather than spawn, rather than waiting on results alone,
%% so a worker that dies without answering cannot hang the batch.
dispatch(Fun, Land, [Item | Rest], Limit, Pending, Done, Acc) when map_size(Pending) < Limit ->
    Parent = self(),
    {Pid, _Mon} = spawn_monitor(fun() ->
        %% A transport exception can carry the full request, including the key.
        %% Keep it out of the worker's exit report as well as the caller's error.
        try Fun(Item) of
            Result -> Parent ! {?BATCH_TAG, self(), Result}
        catch
            _:_ -> exit(lookup_failed)
        end
    end),
    dispatch(Fun, Land, Rest, Limit, Pending#{Pid => Item}, Done, Acc);
dispatch(_Fun, _Land, [], _Limit, Pending, _Done, Acc) when map_size(Pending) =:= 0 ->
    Acc;
dispatch(Fun, Land, Queue, Limit, Pending, Done, Acc) ->
    receive
        {?BATCH_TAG, Pid, Result} ->
            dispatch(Fun, Land, Queue, Limit, Pending, Done#{Pid => Result}, Acc);
        %% Only a worker's: the caller's own monitors are not this batch's to consume.
        {'DOWN', _Mon, process, Pid, _Reason} when is_map_key(Pid, Pending) ->
            %% Signals between a pair of processes keep their order, so a result
            %% sent before the worker exited is already in Done by now.
            Item = maps:get(Pid, Pending),
            Answers = case maps:find(Pid, Done) of
                {ok, Result} -> Result;
                error -> maps:from_list([{Ip, {error, worker_died()}} || Ip <- Item])
            end,
            Land(Item, Answers),
            dispatch(Fun, Land, Queue, Limit, maps:remove(Pid, Pending), maps:remove(Pid, Done),
                     Acc#{Item => Answers})
    end.

worker_died() ->
    #{kind => network, retryable => false,
      message => <<"lookup worker exited before returning an answer">>}.

%% A bogon or a cached answer costs no request; `miss' is what goes to the API.
local(Client, Ip, Agent) ->
    case vpndetection_bogon:is_bogon(Ip) of
        true -> {ok, vpndetection_result:bogon(Ip)};
        false -> cached(Client, key(Ip, Agent))
    end.

%% The requests a batch is sent in: at most ?BATCH_MAX addresses each, and a body the API reads,
%% so over-long lines never take the rest down with them. One too long on its own is sent alone,
%% and the API's 413 is its error. Measured entry by entry, never by encoding a whole chunk.
chunks(Ips, Agents) ->
    Empty = byte_size(<<"{\"ips\":[],\"user_agents\":{}}">>),
    {Last, _Count, _Bytes, Full} = lists:foldl(fun(Ip, {Chunk, Count, Bytes, Done}) ->
        Entry = entry_bytes(Ip, maps:get(Ip, Agents, undefined)),
        case Count =:= ?BATCH_MAX orelse (Count > 0 andalso Bytes + Entry > ?BATCH_MAX_BYTES) of
            true -> {[Ip], 1, Empty + Entry, [lists:reverse(Chunk) | Done]};
            false -> {[Ip | Chunk], Count + 1, Bytes + Entry, Done}
        end
    end, {[], 0, Empty, []}, Ips),
    lists:reverse([lists:reverse(Last) || Last =/= []] ++ Full).

%% An entry's share of a body: its text and a comma in `ips', and with an agent the text again
%% beside the agent in `user_agents'.
entry_bytes(Ip, undefined) -> json_bytes(Ip) + 1;
entry_bytes(Ip, Agent) -> 2 * json_bytes(Ip) + json_bytes(utf8(Agent)) + 3.

%% A string longer than any body is not encoded to be measured.
json_bytes(Text) when byte_size(Text) > ?BATCH_MAX_BYTES -> byte_size(Text);
json_bytes(Text) -> iolist_size(json:encode(Text)).

%% One POST /batch, mapped back onto the addresses it was asked about. A
%% chunk-level failure - the call refused, the transport failing, the retries
%% exhausted - becomes every address's error, exactly as it would have been had
%% each been looked up alone. `user_agents' goes only with a chunk one of whose
%% addresses has an agent, never as an empty object.
lookup_chunk(Client, Chunk, Agents, Options) ->
    Retries = maps:get(retries, Options, maps:get(retries, Client)),
    Payload = case maps:with(Chunk, Agents) of
        None when map_size(None) =:= 0 -> #{<<"ips">> => Chunk};
        Sent -> #{<<"ips">> => Chunk, <<"user_agents">> => maps:map(fun(_Ip, Agent) -> utf8(Agent) end, Sent)}
    end,
    Body = iolist_to_binary(json:encode(Payload)),
    case vpndetection_http:post_json(bound(Client, Options), <<"/batch">>, Body, Retries, chunk) of
        {ok, Answer} ->
            Results = object(maps:get(<<"results">>, Answer, #{})),
            Errors = object(maps:get(<<"errors">>, Answer, #{})),
            maps:from_list([{Ip, batch_answer(Ip, Results, Errors)} || Ip <- Chunk]);
        {error, Error} ->
            maps:from_list([{Ip, {error, Error}} || Ip <- Chunk])
    end.

object(Value) when is_map(Value) -> Value;
object(_) -> #{}.

%% Text a JSON body can carry: each byte that is no UTF-8 becomes U+FFFD. A visitor
%% writes any byte in a `User-Agent', and one such agent failed its whole chunk.
utf8(Text) ->
    case unicode:characters_to_binary(Text) of
        Valid when is_binary(Valid) ->
            Valid;
        {_, Valid, Rest} ->
            <<_, After/binary>> = iolist_to_binary(Rest),
            <<Valid/binary, 16#FFFD/utf8, (utf8(After))/binary>>
    end.

%% Every address lands in exactly one of `results' and `errors'; an address in
%% neither is the server breaking its own contract, and is reported as such
%% rather than lost.
batch_answer(Ip, Results, Errors) ->
    case {Results, Errors} of
        {#{Ip := Served}, _} when is_map(Served) ->
            case vpndetection_http:conforms(lookup_shape(), Served) of
                ok -> {ok, vpndetection_result:from_wire(Served)};
                {error, Message} -> {error, #{kind => server_error, retryable => false, status => 200, message => Message}}
            end;
        {_, #{Ip := #{<<"status">> := Status, <<"error">> := Message}}}
          when is_integer(Status), is_binary(Message) ->
            {error, vpndetection_error:from_entry(Status, Message)};
        _ ->
            {error, #{kind => server_error, retryable => false, status => 200,
                      message => <<"the batch answer has no readable entry for this address">>}}
    end.

get_json(Client, Path, Query, Member) ->
    vpndetection_http:get_json(Client, Path, Query, maps:get(retries, Client), Member).

%% Each answer's shape, from the pinned spec's schemas: a member the spec
%% requires and never sends as null is required, a nullable or optional one may
%% be absent or null, and every one present has the spec's type. `standing',
%% `license_type', `format', `outcome', `confidence' and `tier' stay strings,
%% since a value the spec gains later must still read, and a sample row is an
%% object whatever its columns. `plan' marks a member that may be absent but is never null: every
%% member of a lookup's answer and of its details that the spec does not require.
lookup_shape() ->
    Class = {object, [{<<"provider">>, string, false}, {<<"confidence">>, string, false},
                      {<<"last_seen">>, date, false}, {<<"provider_name">>, string, false}]},
    Isp = {object, [{<<"provider">>, string, false}, {<<"provider_name">>, string, false},
                    {<<"first_seen">>, date, false}, {<<"last_seen">>, date, false},
                    {<<"confidence">>, string, false}]},
    Proxy = {object, [{<<"match">>, string, false},
                      {<<"provider">>, string, false}, {<<"first_seen">>, date, false},
                      {<<"last_seen">>, date, false}, {<<"hits">>, integer, false},
                      {<<"hits_days_pct">>, integer, false}, {<<"providers_num">>, integer, false},
                      {<<"provider_name">>, string, false}]},
    Flags = [{Flag, boolean, false} || Flag <- [<<"is_bogon">>, <<"is_hosting">>, <<"is_relay">>, <<"is_tor">>, <<"is_cdn">>,
                                                <<"is_bot">>, <<"is_resproxy">>, <<"is_dcproxy">>, <<"is_mobproxy">>,
                                                <<"is_ispproxy">>,
                                                <<"is_pubproxy">>, <<"is_anycast">>, <<"is_carrier">>,
                                                <<"is_satellite">>, <<"is_ssh">>, <<"is_smtp">>, <<"is_web">>,
                                                <<"is_dns_resolver">>, <<"is_bittorrent">>,
                                                <<"cap_reached">>]],
    Bot = {object, [{<<"provider">>, string, false}, {<<"provider_name">>, string, false},
                    {<<"agents">>, {list, string}, false}, {<<"categories">>, {list, string}, false},
                    {<<"verified">>, boolean, false}, {<<"identity">>, string, false},
                    {<<"verified_by">>, string, false}, {<<"confidence">>, string, false},
                    {<<"first_seen">>, date, false}, {<<"last_seen">>, date, false}]},
    Carrier = {object, [{<<"name">>, string, false}, {<<"mcc">>, string, false}, {<<"mnc">>, string, false},
                        {<<"country">>, string, false}, {<<"confidence">>, string, false}]},
    Satellite = {object, [{<<"provider">>, string, false}, {<<"provider_name">>, string, false},
                          {<<"orbit">>, string, false}, {<<"segment">>, string, false},
                          {<<"country">>, string, false}, {<<"asn">>, integer, false},
                          {<<"confidence">>, string, false}]},
    Ssh = {object, [{<<"port">>, integer, false}, {<<"banner">>, string, false},
                    {<<"host_key_fp">>, string, false}, {<<"session_ok">>, boolean, false},
                    {<<"first_seen">>, date, false}, {<<"last_seen">>, date, false}]},
    Smtp = {object, [{<<"port">>, integer, false}, {<<"banner">>, string, false},
                     {<<"session_ok">>, boolean, false}, {<<"first_seen">>, date, false},
                     {<<"last_seen">>, date, false}]},
    Web = {object, [{<<"port">>, integer, true}, {<<"tls_ok">>, boolean, true},
                    {<<"session_ok">>, boolean, true}, {<<"status_code">>, integer, true},
                    {<<"server">>, string, true}, {<<"location">>, string, true},
                    {<<"title">>, string, true}, {<<"cert_subject_cn">>, string, true},
                    {<<"cert_subject_o">>, string, true}, {<<"cert_issuer_dn">>, string, true},
                    {<<"cert_browser_trusted">>, boolean, true}, {<<"tls_version">>, string, true},
                    {<<"first_seen">>, date, true}, {<<"last_seen">>, date, true}]},
    DnsResolver = {object, [{<<"port">>, integer, false}, {<<"recursion_available">>, boolean, false},
                            {<<"rcode">>, integer, false}, {<<"answer_correct">>, boolean, false},
                            {<<"first_seen">>, date, false}, {<<"last_seen">>, date, false}]},
    BitTorrent = {object, [{<<"verified">>, boolean, false}, {<<"id_matches_ip">>, boolean, false},
                           {<<"first_seen">>, date, false}, {<<"last_seen">>, date, false},
                           {<<"last_reachable">>, string, false}, {<<"days_seen">>, integer, false},
                           {<<"num_ports">>, integer, false}, {<<"peak_num_ports">>, integer, false},
                           {<<"indexer">>, boolean, false}, {<<"clients">>, {list, string}, false}]},
    Company = {object, [{<<"name">>, string, true}, {<<"domain">>, string, true},
                        {<<"type">>, string, false}, {<<"country">>, string, false}]},
    Abuse = {object, [{<<"email">>, string, true}, {<<"name">>, string, false},
                      {<<"phone">>, string, false}, {<<"address">>, string, false},
                      {<<"country">>, string, false}, {<<"network">>, string, false},
                      {<<"validated">>, boolean, false}, {<<"unvalidated_since">>, string, false}]},
    Members = [{<<"ip">>, string, true}, {<<"is_vpn">>, boolean, plan} | Flags] ++
             [{<<"vpn">>, {object, [{<<"provider">>, string, false}, {<<"last_seen">>, date, false},
                                     {<<"confidence">>, string, false},
                                     {<<"provider_name">>, string, false}]}, false},
              {<<"hosting">>, Class, false}, {<<"relay">>, Class, false}, {<<"tor">>, Class, false},
              {<<"cdn">>, Class, false}, {<<"bot">>, Bot, false}, {<<"resproxy">>, Proxy, false}, {<<"dcproxy">>, Proxy, false},
              {<<"mobproxy">>, Proxy, false}, {<<"ispproxy">>, Isp, false},
              {<<"pubproxy">>, {object, [{<<"entry">>, boolean, false}, {<<"exit">>, boolean, false},
                                          {<<"protocols">>, {list, string}, false},
                                          {<<"num_ports">>, integer, false}, {<<"num_proxies">>, integer, false},
                                          {<<"last_seen">>, date, false}, {<<"last_usable">>, string, false}]},
               false},
              {<<"carrier">>, Carrier, false}, {<<"satellite">>, Satellite, false},
              {<<"ssh">>, Ssh, false}, {<<"smtp">>, Smtp, false}, {<<"web">>, {list, Web}, false},
              {<<"dns_resolver">>, DnsResolver, false}, {<<"bittorrent">>, BitTorrent, false},
              {<<"company">>, Company, false}, {<<"hostname">>, string, false}, {<<"abuse">>, Abuse, false},
              {<<"user_agent">>, {object, [{<<"agent">>, string, true}, {<<"kind">>, string, true},
                                           {<<"verdict">>, string, true}]}, false},
              {<<"location">>, {object, [{Key, string, true} || Key <- [<<"continent">>, <<"continent_name">>,
                                                                     <<"country">>, <<"country_name">>,
                                                                     <<"timezone">>, <<"currency_code">>,
                                                                     <<"currency_name">>, <<"currency_symbol">>,
                                                                     <<"flag_emoji">>, <<"flag_unicode">>]]
                                        ++ [{<<"region">>, string, false}, {<<"region_code">>, string, false},
                                            {<<"city">>, string, false}, {<<"postal_code">>, string, false},
                                            {<<"latitude">>, number, false}, {<<"longitude">>, number, false},
                                            {<<"accuracy_radius">>, integer, false},
                                            {<<"geoname_id">>, string, false}, {<<"dma_code">>, string, false},
                                            {<<"last_changed">>, string, false}]},
               false},
              {<<"asn">>, {object, [{<<"asn">>, integer, true}, {<<"name">>, string, true},
                                     {<<"domain">>, string, true}, {<<"type">>, string, plan},
                                     {<<"prefix">>, string, true}, {<<"country">>, string, true},
                                     {<<"rpki_status">>, string, true}]}, false}],
    never_null({object, Members}).

%% The API leaves a member out where there is nothing to say, at any depth, and never sends it as
%% null, which would read as a member the plan does not include, or as an empty one.
never_null({object, Members}) ->
    {object, [{Key, never_null(Shape), case Required of true -> true; _ -> plan end}
              || {Key, Shape, Required} <- Members]};
never_null({list, Shape}) ->
    {list, never_null(Shape)};
never_null(Shape) ->
    Shape.

entitlement_shape() ->
    {object, [{<<"org_id">>, string, true},
              {<<"apikey">>, {object, [{<<"id">>, string, true}, {<<"expires">>, date_time, false},
                                        {<<"allowed_cidrs">>, {list, string}, true}]}, true},
              {<<"plan">>, {object, [{<<"key">>, string, true}, {<<"name">>, string, true}, {<<"tier">>, string, true}]}, true},
              {<<"usage">>, {object, [{<<"requests">>, integer, true}, {<<"quota">>, integer, true},
                                       {<<"hard_limit">>, integer, false}, {<<"window_start">>, date_time, true},
                                       {<<"window_end">>, date_time, true}]}, true}]}.

database_shape() ->
    Format = {object, [{<<"format">>, string, true}, {<<"bytes">>, integer, false}]},
    Version = {object, [{<<"id">>, string, true}, {<<"version">>, integer, true}, {<<"summary">>, string, false},
                        {<<"formats">>, {list, Format}, true}, {<<"sample_formats">>, {list, string}, false}]},
    {object, [{<<"base">>, string, true}, {<<"name">>, string, true}, {<<"summary">>, string, true},
              {<<"license_type">>, string, false}, {<<"starts">>, date_time, false},
              {<<"expires">>, date_time, false}, {<<"renews_at">>, date_time, false},
              {<<"notice_due_at">>, date_time, false}, {<<"in_term">>, boolean, true},
              {<<"standing">>, string, true}, {<<"open">>, boolean, true},
              {<<"versions">>, {list, Version}, true}]}.

metadata_shape() ->
    Choice = {object, [{<<"value">>, string, true}, {<<"label">>, string, true},
                       {<<"description">>, string, true}]},
    %% Like a plan field, the list may be absent but never null.
    Column = {object, [{<<"name">>, string, true}, {<<"type">>, string, true},
                       {<<"description">>, string, false}, {<<"values">>, {list, Choice}, plan}]},
    {object, [{<<"id">>, string, true}, {<<"update_freq">>, string, false}, {<<"updated">>, date, true},
              {<<"entries">>, integer, true}, {<<"schema">>, {map_of, {list, Column}}, true},
              {<<"sample">>, {map_of, {list, object}}, false}, {<<"size">>, {map_of, integer}, false},
              {<<"sample_size">>, {map_of, integer}, false}, {<<"sample_entries">>, integer, false}]}.

checksum_shape() ->
    {object, [{<<"id">>, string, true}, {<<"format">>, string, true},
              {<<"checksums">>, {object, [{<<"md5">>, string, true}, {<<"sha1">>, string, true},
                                           {<<"sha256">>, string, true}, {<<"sha512">>, string, true}]},
               true}]}.

download_shape() ->
    {object, [{<<"dataset_id">>, string, true}, {<<"format">>, string, true}, {<<"outcome">>, string, true},
              {<<"sample">>, boolean, true}, {<<"open">>, boolean, true}, {<<"bytes">>, integer, false},
              {<<"http_status">>, integer, false}, {<<"apikey_id">>, string, false},
              {<<"client_ip">>, string, false}, {<<"user_agent">>, string, false},
              {<<"created">>, date_time, true}]}.

%% The client with this call's `timeout_ms' in place of its own, which is the one
%% the transport reads for every request it builds.
bound(Client, Options) ->
    Client#{timeout_ms := maps:get(timeout_ms, Options, maps:get(timeout_ms, Client))}.

%% A call with a timeout no attempt can meet, or retries that are no count, is
%% refused before any request: httpc fails a call at once on zero, runs it with
%% no bound on a value it ignores, and raises in the caller past ?MAX_TIMEOUT_MS;
%% and Erlang orders every atom above every number, so `infinity' retries would
%% retry an outage for ever.
checked(Options, Call) ->
    case check_options(Options) of
        ok -> Call();
        {error, Error} -> {error, Error}
    end.

check_options(Options) ->
    TimeoutMs = maps:get(timeout_ms, Options, infinity),
    Retries = maps:get(retries, Options, 0),
    Agent = maps:get(user_agent, Options, undefined),
    Agents = maps:get(user_agents, Options, #{}),
    case {valid_timeout(TimeoutMs), valid_retries(Retries), agent_text(Agent), valid_agents(Agents)} of
        {true, true, {ok, _}, true} ->
            ok;
        {false, _, _, _} ->
            refused(io_lib:format("timeout_ms must be infinity or an integer from 1 to ~b, not ~p",
                                  [?MAX_TIMEOUT_MS, TimeoutMs]));
        {true, false, _, _} ->
            refused(io_lib:format("retries must be an integer of 0 or more, not ~p", [Retries]));
        {true, true, error, _} ->
            refused(<<"user_agent must be a binary or a string">>);
        {true, true, {ok, _}, false} ->
            refused(<<"user_agents must be a map of address to agent">>)
    end.

%% The agent to send, `undefined' for none: an empty one is none, as the API
%% reads `user_agent='. One past the spec's 1024 characters is sent whole, since
%% the API cuts it there and answers.
agent_text(undefined) ->
    {ok, undefined};
agent_text(<<>>) ->
    {ok, undefined};
agent_text(Agent) when is_binary(Agent) ->
    {ok, Agent};
agent_text(Agent) when is_list(Agent) ->
    try unicode:characters_to_binary(Agent) of
        Text when is_binary(Text) -> agent_text(Text);
        _ -> error
    catch
        error:_ -> error
    end;
agent_text(_) ->
    error.

valid_agents(Agents) when is_map(Agents) ->
    lists:all(fun({Ip, Agent}) ->
        (is_binary(Ip) orelse is_list(Ip) orelse is_tuple(Ip)) andalso agent_text(Agent) =/= error
    end, maps:to_list(Agents));
valid_agents(_) ->
    false.

%% A call's own agent, once `check_options/1' has passed it.
agent(Options) ->
    {ok, Agent} = agent_text(maps:get(user_agent, Options, undefined)),
    Agent.

agent_query(undefined) -> [];
agent_query(Agent) -> [{<<"user_agent">>, Agent}].

%% Each address's agent, keyed by the address as sent: an IPv4-mapped address's
%% by the IPv4 address it carries, any other IPv6 address's by its canonical text.
%% The address as sent wins over another spelling of it, so its own entry is the
%% one kept.
agents(Options) ->
    Given = [{address(Ip), Agent} || {Ip, Value} <- maps:to_list(maps:get(user_agents, Options, #{})),
                                     {ok, Agent} <- [agent_text(Value)], Agent =/= undefined],
    Respelled = [{carried(Ip), Agent} || {Ip, Agent} <- Given, carried(Ip) =/= Ip],
    maps:merge(maps:from_list(Respelled), maps:from_list([{Ip, Agent} || {Ip, Agent} <- Given,
                                                          carried(Ip) =:= Ip])).

%% The address a call judges, caches and sends for the one it was handed: the
%% IPv4 address a mapped one carries, and an IPv6 address in its canonical text,
%% which the API answers it in whatever the spelling. A bogon is answered locally
%% and stays as passed, bar the unmapping, so its answer's `ip' is what it always
%% was.
carried(Ip) ->
    Unmapped = vpndetection_bogon:unmapped(Ip),
    case vpndetection_bogon:is_bogon(Unmapped) of
        true -> Unmapped;
        false -> vpndetection_bogon:canonical(Unmapped)
    end.

%% A transfer refuses a `timeout_ms' rather than spending it on the link call alone,
%% where a caller would read it as bounding the transfer, which nothing does; and a
%% bad `build' before a `.part' file is opened.
check_transfer_options(#{timeout_ms := _}) ->
    refused(<<"a transfer takes no timeout_ms: it runs as long as the file does">>);
check_transfer_options(Options) ->
    case build_param(Options) of
        {ok, _} -> ok;
        {error, Error} -> {error, Error}
    end.

%% The build query parameter, none for the live build. A build that is not a
%% string is refused here rather than crashing the caller in bin/1.
build_param(Options) ->
    case maps:find(build, Options) of
        error -> {ok, []};
        {ok, Build} when is_binary(Build); is_list(Build) -> {ok, [{<<"build">>, bin(Build)}]};
        {ok, Build} -> refused(io_lib:format("build must be a binary or a string, not ~p", [Build]))
    end.

refused(Message) ->
    {error, #{kind => bad_request, retryable => false, message => iolist_to_binary(Message)}}.

valid_timeout(infinity) -> true;
valid_timeout(Ms) -> is_integer(Ms) andalso Ms >= 1 andalso Ms =< ?MAX_TIMEOUT_MS.

valid_retries(Retries) -> is_integer(Retries) andalso Retries >= 0.

%% Every one, not only the last: each path appended starts with its own `/', and
%% `//api/...' is another path, one the API answers with a redirect.
trim_slashes(<<>>) ->
    <<>>;
trim_slashes(Url) ->
    case binary:last(Url) of
        $/ -> trim_slashes(binary:part(Url, 0, byte_size(Url) - 1));
        _ -> Url
    end.

%% An unpublished format is refused here rather than sent, where it would cost a
%% round trip and come back a 400 naming nothing the caller can act on.
format_name(Format) ->
    case lists:member(Format, ?FORMATS) of
        true ->
            {ok, atom_to_binary(Format)};
        false ->
            Message = io_lib:format("~p is not a published format; expected one of ~p",
                                    [Format, ?FORMATS]),
            {error, #{kind => bad_request, retryable => false,
                      message => iolist_to_binary(Message)}}
    end.

%% A TTL that is no count crashed the cache's process, and with it the caller it
%% is linked to, on the first answer it stored; a `max' below 1 crashed its
%% eviction, and 0 for either cached nothing.
check_cache(false) ->
    ok;
check_cache(Options) when is_map(Options) ->
    lists:foreach(fun(Name) ->
        case maps:find(Name, Options) of
            {ok, V} when not is_integer(V); V < 1 -> erlang:error({badarg, {cache, {Name, V}}});
            _ -> ok
        end
    end, [max, ttl_ms]);
check_cache(Other) ->
    erlang:error({badarg, {cache, Other}}).

cache(false) ->
    undefined;
cache(Options) ->
    {ok, Cache} = vpndetection_cache:start_link(maps:get(max, Options, ?DEFAULT_CACHE_MAX),
                                                maps:get(ttl_ms, Options, ?DEFAULT_CACHE_TTL_MS)),
    Cache.

%% Blank counts as absent: it is what an unset `${{ secrets.X }}' interpolates
%% to, as `false' is what `os:getenv/1' answers for an unset variable, and sent,
%% `Bearer' with nothing after it reads as a wrong key rather than as none. httpc
%% writes a header value out as given, so a control character left inside would
%% reach the wire with every call, and a CR LF would start a header of its own. A
%% key read from a file ends with a newline, which the trim takes.
api_key(Key, _) when Key =:= undefined; Key =:= false; Key =:= nil ->
    undefined;
api_key(Key, OnWarn) ->
    Trimmed = trim_blank(key_text(Key)),
    case {Trimmed, lists:any(fun(C) -> C < 32 orelse C =:= 127 end, binary_to_list(Trimmed))} of
        {<<>>, _} ->
            _ = OnWarn(<<"api_key is blank, so no API key is set. A middleware block_condition "
                         "may never match. Check your settings or create a free key at "
                         "https://app.vpndetection.io">>),
            undefined;
        {<<First, _/binary>>, false} when First >= 128 ->
            %% A header can carry non-ASCII spaces. Keep the bytes the caller set.
            Text = case unicode:characters_to_binary(Trimmed) of
                Trimmed -> Trimmed;
                _ -> binary_to_list(Trimmed)
            end,
            %% string:trim/1 leaves a nonbreaking space in place.
            case re:run(Text, "^\\s+$", [unicode, ucp, {capture, none}]) of
                match -> _ = OnWarn(<<"api_key contains only whitespace. Check your settings.">>);
                nomatch -> ok
            end,
            vpndetection_key:wrap(Trimmed);
        {_, false} -> vpndetection_key:wrap(Trimmed);
        {_, true} -> erlang:error({badarg, {api_key, control_character}})
    end.

%% The base URL apart from its login, which is held as the key is. A login httpc cannot send
%% would fail every call, so it is refused here, without the URL.
base_url(Options) ->
    Url = try
        trim_slashes(bin(maps:get(base_url, Options, ?DEFAULT_BASE_URL)))
    catch
        %% The stack of a failed conversion holds the URL, and so any login.
        error:_ -> erlang:error({badarg, {base_url, not_text}})
    end,
    case vpndetection_http:at_past_host(Url) of
        true -> erlang:error({badarg, {base_url, at_sign_not_written_as_percent_40}});
        false -> ok
    end,
    %% Check the port first. A six-digit port can make the login unreadable too.
    case maps:is_key(http, Options) orelse vpndetection_http:port_fits(Url) of
        true -> ok;
        false -> erlang:error({badarg, {base_url, port_out_of_range}})
    end,
    {Bare, Login, Sendable} = vpndetection_http:split_login(Url),
    case Sendable orelse maps:is_key(http, Options) of
        false -> erlang:error({badarg, {base_url, unsendable_login}});
        true when Login =:= undefined -> {Bare, undefined};
        true -> {Bare, vpndetection_key:wrap(Login)}
    end.

%% Refused here without the value: the `function_clause' or `badarg' of converting one that
%% is no text carries it into the crash report.
key_text(Key) ->
    try
        bin(Key)
    catch
        error:_ -> erlang:error({badarg, {api_key, not_text}})
    end.

trim_blank(<<C, Rest/binary>>) when C =:= $\s; C >= $\t, C =< $\r ->
    trim_blank(Rest);
trim_blank(Value) ->
    Size = byte_size(Value),
    case Size > 0 andalso binary:last(Value) of
        C when C =:= $\s; C >= $\t, C =< $\r -> trim_blank(binary:part(Value, 0, Size - 1));
        _ -> Value
    end.

%% Loaded first: a library is seldom started, and an application that is not
%% loaded has no `vsn' to read.
user_agent() ->
    _ = application:load(vpndetection),
    Version = case application:get_key(vpndetection, vsn) of
        {ok, Vsn} -> list_to_binary(Vsn);
        undefined -> <<"dev">>
    end,
    <<"vpndetection-erlang/", Version/binary>>.

bin(Value) when is_binary(Value) -> Value;
bin(Value) when is_list(Value) -> list_to_binary(Value).

%% A tuple that is no address raises `badarg' naming it, as a malformed option
%% does in `new/1'.
address(Ip) when is_tuple(Ip) ->
    case inet:ntoa(Ip) of
        {error, einval} -> erlang:error({badarg, {ip, Ip}});
        Text -> list_to_binary(Text)
    end;
address(Ip) ->
    bin(Ip).
