# [<img src="https://s3.vpndetection.io/vpndetection-public/brand/mark.svg" alt="VPNDetection" height="28"/>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-erlang) VPNDetection Erlang Client Library

[![hex.pm](https://img.shields.io/hexpm/v/vpndetection.svg)](https://hex.pm/packages/vpndetection)
[![license](https://img.shields.io/hexpm/l/vpndetection.svg)](LICENSE)

VPN, proxy and Tor checks for Erlang and Elixir with no other dependency: an answer is a map, and a key that isn't in it was never checked. This is the official client for the [VPNDetection](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-erlang) API, built on the HTTP client and the JSON decoder that OTP already has.

## Getting Started

```erlang
%% rebar.config
{deps, [vpndetection]}.
```

Name `vpndetection` under `applications` in your `.app.src` too. Without that line everything works until you build a release, which leaves the library out, and the first call dies with `undef`. You need OTP 27 or newer, and an API key in `VPNDETECTION_API_KEY`. [A key is free](https://app.vpndetection.io/auth/signup?utm_source=readme&utm_medium=referral&utm_campaign=sdk-erlang), no card needed.

Somebody logs in to your chat server with the right password, on a device their account has never used. It may be a new phone, or a stolen password. Where they connect from helps to tell which:

```erlang
-module(chat_door).
-export([decide/2]).

%% The password was right, and the device is new to this account.
decide(Client, Address) ->
    case vpndetection:lookup(Client, Address) of
        {ok, #{is_relay := true}} -> allow;   % an office, or iCloud Private Relay
        {ok, #{is_tor := true}} -> ask;
        {ok, #{is_vpn := true}} -> ask;
        {ok, #{}} -> allow;
        {error, #{kind := Kind}} ->
            logger:warning("new device at ~p not checked: ~p", [Address, Kind]),
            ask
    end.
```

On `ask`, your server mails a code to the account's owner before it lets them in. Try it in `rebar3 shell`:

```erlang
1> Client = vpndetection:new(#{api_key => os:getenv("VPNDETECTION_API_KEY")}), ok.
ok
2> chat_door:decide(Client, {141, 98, 213, 194}).
ask
```

That's Proton VPN in Seoul. An address can be a tuple, as `inet:peername/1` gives it to you, or text. Clauses are tried from the top, so the order you write them in is the order of the checks. Relays go first because the people on them hide nothing on purpose, and on a paid plan many of them would match a clause about servers too. The last clause asks as well, since a new device is reason enough when nobody can say where it is.

If `api_key` is empty or contains only whitespace, the client warns you once when you build it. Check the value of `VPNDETECTION_API_KEY`. The client trims ASCII whitespace at both ends. Other spaces stay in the key.

## Let your supervisor own the client

`vpndetection:new/1` starts a process that remembers the last hour's answers. It lives as long as the process that called `new/1`. Make a client in a request handler, and that memory is gone with the request. Make one in the shell, and it's gone after your first exception, since the shell then goes on in a new process. Lookups still work afterwards, but every one goes out to us again, and nothing tells you. So give the client to a process that stays:

```erlang
-module(chat_door).
-behaviour(gen_server).
-export([start_link/0, decide/1]).
-export([init/1, handle_call/3, handle_cast/2]).

start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

init([]) ->
    Client = vpndetection:new(#{
        api_key => os:getenv("VPNDETECTION_API_KEY"),
        timeout_ms => 2500,
        retries => 0
    }),
    persistent_term:put(?MODULE, Client),
    {ok, no_state}.

handle_call(_, _, State) -> {reply, ok, State}.
handle_cast(_, State) -> {noreply, State}.

decide(Address) ->
    decide(persistent_term:get(?MODULE), Address).

%% decide/2 as above
```

Add `#{id => chat_door, start => {chat_door, start_link, []}}` to your supervisor's list of children. If the cache ever dies, this server dies with it, and the supervisor starts both again.

The server only holds the client. Each lookup runs in the process of whoever is logging in, so a slow one keeps one person waiting. Send them through `gen_server:call/2` and they'd stand in line.

Printing the client never shows your key, so a crash report of your own process can't leak it. OTP writes one that can: if a damaged TLS record reaches `httpc`, its report of the crash holds the whole request, key included. The library can't stop that from outside your logger, and this drops it:

```erlang
logger:add_primary_filter(httpc_crash, {fun
    (#{msg := {report, #{label := {gen_server, terminate}, process_label := {https, _, _}}}}, _) -> stop;
    (_, _) -> ignore
end, none}).
```

The two options are for somebody who is waiting. Without them, a lookup gets three tries of up to 30 seconds each. And `new/1` says nothing about a variable that isn't set, where `os:getenv/1` gives you `false`, so check for that yourself.

## A field that isn't in the map

A free key's answer has `is_vpn` in it and no `is_hosting`, since your plan decides what is looked up. What happens next depends on how you read it:

| You write | When the field isn't there |
| --- | --- |
| `#{is_hosting := true}` in a clause | the next clause gets its turn, and nobody hears that the rule never ran |
| `maps:get(is_hosting, Answer)` | the process crashes with `{badkey, is_hosting}` |
| `maps:get(is_hosting, Answer, not_asked)` | you get `not_asked`, and can say so |

A rule on servers or proxies deserves a test of its own, run with the key you use in production:

```erlang
{ok, #{is_hosting := true}} = vpndetection:lookup(Client, <<"8.8.8.8">>).
```

One pattern can reach inside an object: `{ok, #{vpn := #{provider_name := Name}}}`. An empty `Name` there is a VPN that we can't put a name to. All text comes as binaries. Fields that are newer than your copy of the library have binary keys, `<<"like_this">>`, and so does everything the account and database calls return.

`resproxy` and `mobproxy` also say in `match` how the address got there. `<<"address">>` means this very address was in the proxy network. `<<"block">>`, for IPv6 alone, means another address of the same home or phone was, in the last 7 days, and the days and counts beside it are that block's.

## The same door in Elixir

Add `{:vpndetection, "~> 4.8"}` to `deps` in `mix.exs`, and the module is `:vpndetection`. Mix puts it in your releases by itself.

```elixir
defmodule ChatDoor do
  use GenServer

  def start_link(_), do: GenServer.start_link(__MODULE__, nil, name: __MODULE__)

  @impl true
  def init(nil) do
    key = System.fetch_env!("VPNDETECTION_API_KEY")
    client = :vpndetection.new(%{api_key: key, timeout_ms: 2500, retries: 0})
    :persistent_term.put(__MODULE__, client)
    {:ok, nil}
  end

  def decide(address) do
    case :vpndetection.lookup(:persistent_term.get(__MODULE__), address) do
      {:ok, %{is_relay: true}} -> :allow
      {:ok, %{is_tor: true}} -> :ask
      {:ok, %{is_vpn: true}} -> :ask
      {:ok, _} -> :allow
      {:error, _} -> :ask
    end
  end
end
```

`conn.remote_ip` is a tuple that `decide/1` takes as it is, but behind a proxy it's the proxy's address until you [put that right](https://docs.vpndetection.io/get-started/visitor-address?utm_source=readme&utm_medium=referral&utm_campaign=sdk-erlang). `answer.is_hosting` raises a `KeyError` when the field isn't there, and `answer[:is_hosting]` is `nil`. For Cowboy and `Plug.Cowboy` there is [a middleware](https://docs.vpndetection.io/sdks/cowboy?utm_source=readme&utm_medium=referral&utm_campaign=sdk-erlang).

## When no answer comes

What went wrong is a map with a `kind`, a `message` and `retryable`, and with the `status` when the API answered at all.

| `kind` | It means | Then |
| --- | --- | --- |
| `quota_exceeded` | your organization's quota is used, and stays so until it resets | tell a person; on a paid plan they can turn overage on |
| `rate_limited` | a burst, and `retry_after` has the seconds to wait | fewer processes at once |
| `unauthorized` | a key that is wrong, revoked or out of date | swap the key |
| `forbidden` | a good key without this permission, or used from an address it doesn't allow | change its settings in the console |
| `bad_request` | text that is no address, or a list sent with a free key | correct the caller |
| `server_error`, `network` | our fault, or the network's | decide without us |
| `io` | your disk, while a database was being written | look at the disk |

`retryable` says whether another try could help, and by then the client has made as many as `retries` allows. If you ever see `quota_exceeded` with status `200`, the answer is under `result`, though the API sends no such thing today. Failures never raise. Only a mistake in the code does, with `badarg`: an option that `new/1` can't use, or a tuple that isn't an address. A login asks when there is no answer. [The go-live checklist](https://docs.vpndetection.io/get-started/production?utm_source=readme&utm_medium=referral&utm_campaign=sdk-erlang) says what other moments should do.

## Go through last night's logins

`lookup_batch/2` takes any number of addresses and needs a [paid plan](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-erlang). It gives you a map with an `{ok, Answer}` or an `{error, Error}` for each, so two comprehensions sort them out:

```erlang
Answers = vpndetection:lookup_batch(Client, Addresses),
Tor = [Ip || Ip := {ok, #{is_tor := true}} <- Answers],
Unchecked = #{Ip => Kind || Ip := {error, #{kind := Kind}} <- Answers}.
```

The keys are your addresses as binaries, whatever you passed in, and the order of your list is lost. One bad address spoils nothing for the others. A free key can't send a list, and gets `bad_request` for each address it would have looked up. `lookup_batch/3` takes `concurrency`, `retries` and `timeout_ms` for a single call.

## Is that crawler Google's?

If your public rooms can be read on the web, crawlers will come, and some of them only claim to be Google's. Pass on the user agent, on a [plan that answers it](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-erlang), and you learn whether the crawler's owner vouches for the address:

```erlang
%% Send the first 1,024 bytes, all we read. A very long one would fail the lookup.
Sent = binary:part(Agent, 0, min(byte_size(Agent), 1024)),
case vpndetection:lookup(Client, Address, #{user_agent => Sent}) of
    {ok, #{user_agent := #{verdict := <<"spoofed">>}}} -> refuse;
    _ -> allow
end
```

The real one is `<<"verified">>`. [Verify a crawler](https://docs.vpndetection.io/guides/verify-crawlers?utm_source=readme&utm_medium=referral&utm_campaign=sdk-erlang) says what to make of `<<"unverifiable">>` and `<<"not_bot">>`. In a batch, `user_agents` is a map from each address to its agent. Answers are kept by address and agent together, so a made-up agent always costs a lookup.

## What it does unless you say otherwise

| Option of `new/1` | Default | What it does |
| --- | --- | --- |
| `cache` | `#{max => 10000, ttl_ms => 3600000}` | how many answers to remember and for how long; `false` starts no process at all |
| `retries` | `2` | tries again after a rate limit, a server error or a network failure |
| `timeout_ms` | `30000` | ends one try |
| `concurrency` | `8` | how many chunks of a list, up to 1,000 addresses and 3 MB each, are under way at once |

`lookup/3`, `my_ip/2` and `my_entitlement/2` take `retries` and `timeout_ms` too, for one call. A hundred processes that ask about one address together cost one lookup. Private addresses are answered on the spot, for nothing, with `is_bogon` true and every other flag false, and `vpndetection:is_bogon(<<"10.0.0.7">>)` is that check alone. `vpndetection:close(Client)` ends the process, for a client you're done with.

## What the key may still spend

```erlang
{ok, #{<<"plan">> := Plan, <<"usage">> := Usage}} = vpndetection:my_entitlement(Client),
#{<<"requests">> := Used, <<"quota">> := Quota, <<"window_end">> := Resets} = Usage.
```

Answers stop at `<<"hard_limit">>`, and a `null` there means they go on. Match on `<<"key">>` in `Plan`, because the `<<"name">>` can change. `vpndetection:my_ip(Client)` looks up the address your node calls from, always afresh, and is counted like any lookup.

## Let relays in without asking us

Whoever comes through a relay is let in whatever else we'd say, so you can keep that list yourself. The Relay IP database is open to every organization, with any key that has the **Download databases** permission. Fetch it when there's a new one:

```erlang
refresh(Path) ->
    Client = vpndetection:new(#{api_key => os:getenv("VPNDETECTION_API_KEY"), cache => false}),
    {ok, #{<<"sha256">> := Newest}} = vpndetection:database_checksums(Client, <<"relay_ip_v1">>, csvgz),
    case sha256(Path) of
        Newest -> {ok, unchanged};
        _ -> vpndetection:database_download(Client, <<"relay_ip_v1">>, csvgz, Path)
    end.

sha256(Path) ->
    case file:read_file(Path) of
        {ok, Bytes} -> binary:encode_hex(crypto:hash(sha256, Bytes), lowercase);
        {error, enoent} -> none
    end.
```

It's a CSV of ranges, and an ordered ETS table finds the one an address could be in:

```erlang
load(Path) ->
    {ok, Zipped} = file:read_file(Path),
    [_Header | Rows] = binary:split(zlib:gunzip(Zipped), <<"\n">>, [global, trim_all]),
    Relays = ets:new(relays, [ordered_set, {read_concurrency, true}]),
    true = ets:insert(Relays, [range(Row) || Row <- Rows]),
    Relays.

range(Row) ->
    [First, Last | _] = binary:split(Row, <<",">>, [global]),
    {parse(First), parse(Last)}.

parse(Text) ->
    {ok, Address} = inet:parse_strict_address(binary_to_list(Text)),
    Address.

%% A listener on `::` sees IPv4 visitors as mapped addresses.
is_relay(Relays, {0, 0, 0, 0, 0, 16#ffff, _, _} = Mapped) ->
    is_relay(Relays, inet:ipv4_mapped_ipv6_address(Mapped));
is_relay(Relays, Address) ->
    ets:member(Relays, Address) orelse
        case ets:prev_lookup(Relays, Address) of
            {_, [{_, Last}]} -> tuple_size(Last) =:= tuple_size(Address) andalso Address =< Last;
            '$end_of_table' -> false
        end.
```

Refresh it daily, and build the new table before you delete the old one. Do that in the process that holds the client, because an ETS table dies with its owner as well. Each download writes its own temporary file beside `Path` and renames it when it's whole. If two downloads finish, the last one to rename its file wins. The client's `timeout_ms` is the longest wait between two pieces of the file.

If the whole VM stops during a download, check the directory for a leftover file before you try again. Its name ends in a dot, 24 hexadecimal digits and `.part`. The prefix is the destination name, or `download` for names longer than 200 bytes. Older versions used `Path.part`. Remove a file only once you've checked that no download is still writing it.

`database_download_url/3` gives you the link alone, which soon expires. `database_list/1` has every database, with a `<<"standing">>` of `<<"licensed">>` on the ones you may fetch, and [an evaluation](https://vpndetection.io/contact?purpose=evaluation&subject=Evaluation+license&utm_source=readme&utm_medium=referral&utm_campaign=sdk-erlang) gets you a look at the rest. `database_download/5` takes the `build` that one of our webhooks names, for up to seven days. `database_downloads/1` lists the last 50 times someone tried to fetch a file, refusals included, and `database_downloads/2` takes a `limit` of up to 200. [The database API](https://docs.vpndetection.io/integrations/database-api?utm_source=readme&utm_medium=referral&utm_campaign=sdk-erlang) and [the formats](https://docs.vpndetection.io/database/formats?utm_source=readme&utm_medium=referral&utm_campaign=sdk-erlang) have the details.

`vpndetection:database_metadata(Client, <<"vpn_provider_v3">>)` gives you the columns under `<<"schema">>`, grouped by file format. The `features` column has a `<<"values">>` list. Each entry gives you the `<<"value">>` to match in the file, such as `<<"kill_switch">>`, a `<<"label">>` to show a reader and a `<<"description">>`. A column with no fixed set of choices leaves out the list.

## For apps that sign people in

People who have a VPNDetection account can sign in to a program of yours with it. None of the calls below sends your key. The [scopes and tokens](https://docs.vpndetection.io/api/auth?utm_source=readme&utm_medium=referral&utm_campaign=sdk-erlang#oauth-tokens) are explained once, for every language.

Keep sign-in replies out of logs. Erlang prints every field in the map, including the access token, refresh token and any API key the person picked.

### Sign in with OAuth (device flow)

For a program in a terminal that we have registered, as our own command line tool is:

```erlang
{ok, Device} = vpndetection:oauth_device_authorization(Client, <<"your-client-id">>,
    #{scope => <<"account.read apikeys.read apikeys.reveal">>}),
io:format("Open ~s and enter ~s~n", [maps:get(verification_uri, Device), maps:get(user_code, Device)]),
case vpndetection:oauth_poll_device_token(Client, <<"your-client-id">>, Device) of
    {ok, #{apikey := Key}} -> vpndetection:new(#{api_key => Key});
    {ok, #{}} -> no_key_picked;
    {error, #{error_code := <<"access_denied">>}} -> refused;
    {error, #{error_code := <<"expired_token">>}} -> too_late
end.
```

The poll blocks its process until the person has decided, so run it in one that you can kill. To sign the machine out, give the `refresh_token` to `oauth_revoke/3`.

### Sign in with OAuth (authorization code)

For everything else, by way of the person's browser:

```erlang
#{verifier := Verifier, challenge := Challenge} = vpndetection:oauth_create_pkce(),
{ok, Url} = vpndetection:oauth_authorization_url(Client, ClientId, RedirectUri, Challenge,
    #{scope => <<"apikeys.use">>, state => State}),
%% Send the browser to Url. It returns to RedirectUri with a code and your state.
{ok, Token} = vpndetection:oauth_exchange_authorization_code(Client, ClientId, Code, Verifier, RedirectUri).
```

Match the returned state against `State` first. A code is good for one exchange. `Token` has no `apikey` in it, since what it opens is our [MCP server](https://docs.vpndetection.io/integrations/mcp?utm_source=readme&utm_medium=referral&utm_campaign=sdk-erlang), where lookups run on the key the person chose.

### Register a client

`ClientId` is either an https address where your app publishes its metadata, or an ID that you ask for:

```erlang
{ok, #{client_id := ClientId}} = vpndetection:oauth_register(Client,
    [<<"http://127.0.0.1:8765/callback">>], #{client_name => <<"Your app">>}).
```

Redirects go to https, or to http on a loopback address with any port. We store nothing before someone approves the app, so a lost ID costs one more call.

## What a missing field means

Your plan doesn't answer it. It's no verdict on the visitor.

```erlang
maps:get(is_resproxy, Answer, false).   % a no, or not asked
maps:is_key(is_resproxy, Answer).       % was it asked?
```

[Plans and fields](https://docs.vpndetection.io/get-started/plans-and-fields?utm_source=readme&utm_medium=referral&utm_campaign=sdk-erlang#a-missing-field-is-not-false) shows which rule needs which plan.

## Other Libraries

There are official VPNDetection client libraries available for many languages including PHP, Python, Go, Java, Ruby, and many popular frameworks such as Django, Rails, and Laravel. See our GitHub at https://github.com/vpndetection-io for more.

## About VPNDetection

VPN Detection API: Accurate anonymity detection identifying VPNs, residential proxies, hosting servers, Tor nodes, CDNs, relays and more.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.vpndetection.io/vpndetection-public/brand/logo-dark.svg"><img src="https://s3.vpndetection.io/vpndetection-public/brand/logo.svg" alt="VPNDetection" height="40"/></picture>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-erlang)

## License

This project is licensed under the [MIT License](LICENSE).
