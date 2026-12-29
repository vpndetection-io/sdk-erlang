%% @doc How the client address is decided.
%%
%% There is no portable default: a framework's own accessor may return the
%% socket peer, or may already have walked a proxy chain, depending on the
%% framework and on how the application configured it. You know your framework
%% and your edge, so this is yours to choose - and anything of this shape works,
%% so an edge we have never heard of is a fun rather than a feature request:
%%
%% ```
%% fun(View) -> (maps:get(header, View))(<<"x-real-ip">>) end
%% '''
-module(vpndetection_selectors).

-export([framework_ip/0, xff/1, header/1, proxy_protocol/1, resolve/2, trim/1]).
%% The core reads every selector's answer through this.
-export([without_port/1]).
%% What the selectors above do, exported so each is called by name: a core that holds one
%% keeps working when a newer version of this module is loaded.
-export([framework_address/1, from_xff/2, from_header/2, from_proxy_protocol/2]).

-export_type([view/0, selector/0]).

%% Longer than any address a proxy writes with its port, brackets and a zone included.
-define(MAX_PORTED_BYTES, 128).

%% Enough of an incoming request for a selector to work with, whatever framework
%% it came from. An adapter supplies one of these per request.
-type view() :: #{
    %% A request header by name (lowercase), or `undefined' when absent.
    header := fun((binary()) -> binary() | undefined),
    %% The framework's own client-address accessor.
    framework_ip := fun(() -> binary() | undefined),
    %% The source address a PROXY protocol header carried, where the adapter
    %% can read one (Cowboy's `proxy_header'), or `undefined' when none came.
    proxy_address => fun(() -> binary() | undefined)
}.

-type selector() :: fun((view()) -> binary() | undefined).

%% @doc The framework's own client-address accessor. The default.
-spec framework_ip() -> selector().
framework_ip() ->
    fun ?MODULE:framework_address/1.

%% @private
-spec framework_address(view()) -> binary() | undefined.
framework_address(View) ->
    (maps:get(framework_ip, View))().

%% @doc An address from `X-Forwarded-For'.
%%
%% The LEFT-MOST entry (`Depth' 0) is whatever the caller sent, because proxies
%% append to this header, so a visitor who sets it themselves appears first and
%% this returns their forgery. It is only trustworthy when an edge you control
%% overwrites the header. When you know how many proxies sit in front, count
%% from the right: depth 1 is the address your nearest proxy saw.
%%
%% Raises `{badarg, {depth, Depth}}' for a depth that is no integer of 0 or more,
%% where the selector it built would fail every request that carried a chain.
-spec xff(non_neg_integer()) -> selector().
xff(Depth) when not is_integer(Depth); Depth < 0 ->
    error({badarg, {depth, Depth}});
xff(Depth) ->
    vpndetection_selector_funs:xff(Depth).

%% @private
-spec from_xff(non_neg_integer(), view()) -> binary() | undefined.
from_xff(Depth, View) ->
    Raw =
        case (maps:get(header, View))(<<"x-forwarded-for">>) of
            undefined -> <<>>;
            Value -> Value
        end,
    Chain = [
        E
     || E <- [trim(P) || P <- binary:split(iolist_to_binary(Raw), <<",">>, [global])], E =/= <<>>
    ],
    case Chain of
        [] -> framework_address(View);
        _ -> lists:nth(index(Depth, length(Chain)), Chain)
    end.

%% @doc An address from a single-value header your edge writes -
%% `header(<<"cf-connecting-ip">>)' behind Cloudflare. Falls back to the
%% framework's accessor when the header is absent.
-spec header(binary() | string()) -> selector().
header(Name) ->
    vpndetection_selector_funs:header(string:lowercase(iolist_to_binary(Name))).

%% @private
-spec from_header(binary(), view()) -> binary() | undefined.
from_header(Name, View) ->
    case (maps:get(header, View))(Name) of
        undefined ->
            framework_address(View);
        Value ->
            case trim(Value) of
                <<>> -> framework_address(View);
                Trimmed -> Trimmed
            end
    end.

%% @private
%% Some proxies write the address they saw with its port, `45.83.91.1:51234' or
%% `[2001:db8::1]:443', which is no address: its lookup failed and the request was let
%% through. Only these forms are cut, so a bare IPv6 address is read whole, and a longer
%% text is left alone unread, since a visitor writes these headers.
-spec without_port(binary()) -> binary().
without_port(Value) when byte_size(Value) > ?MAX_PORTED_BYTES ->
    Value;
without_port(<<$[, Bracketed/binary>> = Value) ->
    case binary:split(Bracketed, <<"]">>) of
        [V6, After] ->
            case (After =:= <<>> orelse is_port_suffix(After)) andalso is_ipv6(V6) of
                true -> vpndetection_bogon:unmapped(V6);
                false -> Value
            end;
        _ ->
            Value
    end;
without_port(Value) ->
    case binary:split(Value, <<":">>) of
        [V4, Port] ->
            case is_port_number(Port) andalso is_ipv4(V4) of
                true -> V4;
                false -> Value
            end;
        _ ->
            Value
    end.

is_port_suffix(<<$:, Port/binary>>) -> is_port_number(Port);
is_port_suffix(_) -> false.

is_port_number(Digits) ->
    byte_size(Digits) >= 1 andalso byte_size(Digits) =< 5
        andalso lists:all(fun(C) -> C >= $0 andalso C =< $9 end, binary_to_list(Digits)).

is_ipv4(Text) ->
    element(1, inet:parse_ipv4strict_address(binary_to_list(Text))) =:= ok.

is_ipv6(Text) ->
    element(1, inet:parse_ipv6strict_address(binary_to_list(vpndetection_bogon:unzoned(Text)))) =:= ok.

%% @doc A header's value without the whitespace around it, byte by byte: a visitor
%% writes these, and `string:trim/1' raises `badarg' on a byte that is no UTF-8,
%% which failed the request.
-spec trim(iodata()) -> binary().
trim(Value) ->
    trim_front(iolist_to_binary(Value)).

trim_front(<<C, Rest/binary>>) when C =:= $\s; C >= $\t, C =< $\r ->
    trim_front(Rest);
trim_front(Value) ->
    trim_back(Value).

trim_back(<<>>) ->
    <<>>;
trim_back(Value) ->
    case binary:last(Value) of
        C when C =:= $\s; C >= $\t, C =< $\r -> trim_back(binary:part(Value, 0, byte_size(Value) - 1));
        _ -> Value
    end.

%% @doc The source address of a PROXY protocol header (v1 or v2), read only on a
%% connection from `Trusted', a list of addresses or CIDR blocks your balancers
%% send from. For a listener started with `proxy_header => true' behind a
%% balancer that speaks the protocol, such as nginx's stream module with
%% `proxy_protocol on' or HAProxy's `send-proxy'.
%%
%% The header is whatever the connecting peer wrote, so on a connection from
%% anywhere else, or one whose header names no source (a balancer's own health
%% check), this answers the socket peer. Raises `{badarg, {trusted, Spec}}' for
%% an entry that is not an address or a CIDR block.
-spec proxy_protocol([binary() | string()]) -> selector().
proxy_protocol(Trusted) when is_list(Trusted) ->
    vpndetection_selector_funs:proxy_protocol([trusted_range(Spec) || Spec <- Trusted]).

%% @private
-spec from_proxy_protocol([tuple()], view()) -> binary() | undefined.
from_proxy_protocol(Ranges, View) ->
    Peer = framework_address(View),
    Source = case Peer of
        undefined -> undefined;
        _ -> without_port(Peer)
    end,
    case in_ranges(Source, Ranges) of
        true -> proxied(View, Peer);
        false -> Peer
    end.

proxied(View, Peer) ->
    case maps:get(proxy_address, View, undefined) of
        undefined ->
            Peer;
        Read ->
            case Read() of
                undefined -> Peer;
                Address -> Address
            end
    end.

trusted_range(Spec) ->
    Bin = iolist_to_binary(Spec),
    {Address, Bits} =
        case binary:split(Bin, <<"/">>) of
            [A] -> {A, undefined};
            [A, B] -> {A, prefix_bits(B)}
        end,
    case inet:parse_strict_address(binary_to_list(Address)) of
        {ok, Parsed} ->
            Width = width(Parsed),
            Prefix =
                case Bits of
                    undefined -> Width;
                    N when is_integer(N), N >= 0, N =< Width -> N;
                    _ -> error({badarg, {trusted, Spec}})
                end,
            {Width, Prefix, to_int(Parsed) bsr (Width - Prefix)};
        {error, _} ->
            error({badarg, {trusted, Spec}})
    end.

prefix_bits(Bits) ->
    try
        binary_to_integer(Bits)
    catch
        error:badarg -> invalid
    end.

in_ranges(undefined, _Ranges) ->
    false;
in_ranges(Peer, Ranges) ->
    case inet:parse_strict_address(binary_to_list(vpndetection_bogon:unmapped(Peer))) of
        {ok, Parsed} ->
            Width = width(Parsed),
            Int = to_int(Parsed),
            lists:any(
                fun({W, Prefix, Net}) -> W =:= Width andalso Int bsr (Width - Prefix) =:= Net end,
                Ranges
            );
        {error, _} ->
            false
    end.

width(Address) when tuple_size(Address) =:= 4 -> 32;
width(Address) when tuple_size(Address) =:= 8 -> 128.

to_int(Address) ->
    Step = width(Address) div tuple_size(Address),
    lists:foldl(fun(Part, Acc) -> (Acc bsl Step) bor Part end, 0, tuple_to_list(Address)).

%% @doc Run a selector over one request view.
-spec resolve(selector(), view()) -> binary() | undefined.
resolve(Selector, View) ->
    Selector(View).

%% Past the chain's length the depth is meaningless, so this falls back to the
%% left-most rather than indexing off the end.
index(Depth, Length) when Depth =:= 0; Depth > Length -> 1;
index(Depth, Length) -> Length - Depth + 1.
