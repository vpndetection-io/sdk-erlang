%% @doc Local classification of addresses that can never be VPN or proxy infrastructure.
-module(vpndetection_bogon).

-export([is_bogon/1, is_address/1, unmapped/1, canonical/1, unzoned/1, public/1]).

-define(RANGES, {?MODULE, ranges}).

%% @doc Whether an address is private, loopback, link-local, documentation,
%% multicast or otherwise not routable on the public internet, including the
%% IPv6 equivalents and the 6to4 and Teredo ranges that wrap them.
%%
%% An IPv6 address's zone (`%eth0') is dropped before judging, so `fe80::1%eth0'
%% is judged as `fe80::1'.
%%
%% Anything that is not a well-formed address is `false': answering `true' would
%% hand back a clean answer where the lookup refuses the text. So it is read
%% strictly: `9009', `10.1', `0x0a.0.0.1' and `+10.0.0.1' are none.
-spec is_bogon(binary() | string()) -> boolean().
is_bogon(Ip) when is_binary(Ip) ->
    is_bogon(binary_to_list(Ip));
is_bogon(Ip) when is_list(Ip) ->
    {V4, V6} = ranges(),
    %% An IPv4-mapped address is judged as the IPv4 address it carries.
    case strict(unzoned(Ip)) of
        {ok, {0, 0, 0, 0, 0, 16#ffff, Hi, Lo}} -> in_any(to_int(v4_of(Hi, Lo), 8), V4);
        {ok, Addr} when tuple_size(Addr) =:= 4 -> in_any(to_int(Addr, 8), V4);
        {ok, Addr} when tuple_size(Addr) =:= 8 -> in_any(to_int(Addr, 16), V6);
        {error, _} -> false
    end;
is_bogon(_) ->
    false.

%% @doc Whether text is an IPv4 or IPv6 address, an IPv6 one with or without a
%% zone, read as strictly as `is_bogon/1' reads it.
%% @private
-spec is_address(binary()) -> boolean().
is_address(Ip) ->
    case strict(binary_to_list(unzoned(Ip))) of
        {ok, _} -> true;
        {error, _} -> false
    end.

%% @doc The text without its zone, which names an interface and is no part of the
%% address: any text may follow the `%'. Only an IPv6 address has one.
%%
%% Cut here because `inet:parse_address/1' reads a zone on a link-local address
%% alone (OTP 27 to 29) and refuses `::1%lo'.
-spec unzoned(binary()) -> binary(); (string()) -> string().
unzoned(Ip) when is_binary(Ip) ->
    list_to_binary(unzoned(binary_to_list(Ip)));
unzoned(Ip) ->
    case lists:splitwith(fun(C) -> C =/= $% end, Ip) of
        {Address, [$%, _ | _]} ->
            case lists:member($:, Address) of
                true -> Address;
                false -> Ip
            end;
        _ ->
            Ip
    end.

%% @doc The IPv4 address an IPv4-mapped IPv6 address (`::ffff:a.b.c.d', in any
%% spelling) carries, dotted, and any other address as given.
%%
%% A server listening on `::' sees every IPv4 visitor in that form, which read
%% whole is inside `::ffff:0:0/96', so judging it whole would answer every such
%% visitor locally as a bogon. `::a.b.c.d' is IPv4-compatible rather than
%% mapped, and stays IPv6.
-spec unmapped(binary()) -> binary().
unmapped(Ip) when is_binary(Ip) ->
    case binary:match(Ip, <<":">>) =/= nomatch andalso inet:parse_address(binary_to_list(Ip)) of
        {ok, {0, 0, 0, 0, 0, 16#ffff, Hi, Lo}} -> list_to_binary(inet:ntoa(v4_of(Hi, Lo)));
        _ -> Ip
    end.

%% @doc The text the API answers an address in, which a cache, a board of requests
%% in the air and a bound on an address read as the address: an IPv4-mapped
%% address as the IPv4 address it carries, and any other IPv6 address in RFC 5952's
%% form (lowercase hex, no leading zeros, the first longest run of two or more zero
%% groups as `::'). `2A00:1450:0:0:0:0:0:1' and `2a00:1450::1' are one address and
%% so one text. An IPv4 address, an address with a zone (`fe80::1%eth0') and text
%% that is no address are returned as given.
%%
%% `inet:ntoa/1' is not used for the IPv6 text: it writes an IPv4-compatible address
%% with a dotted tail (`::1.2.3.4', `::0.10.0.11'), which RFC 5952 does not.
-spec canonical(binary()) -> binary().
canonical(Ip) when is_binary(Ip) ->
    case binary:match(Ip, <<":">>) =/= nomatch andalso binary:match(Ip, <<"%">>) =:= nomatch
         andalso inet:parse_address(binary_to_list(Ip)) of
        {ok, {0, 0, 0, 0, 0, 16#ffff, Hi, Lo}} -> list_to_binary(inet:ntoa(v4_of(Hi, Lo)));
        {ok, Addr} when tuple_size(Addr) =:= 8 -> ipv6_text(Addr);
        _ -> Ip
    end.

%% @doc The one text a public address is held under, whatever its spelling or its
%% zone, or `undefined' for an address that is not public and text that is none.
-spec public(binary()) -> binary() | undefined.
public(Ip) ->
    Address = unzoned(Ip),
    case strict(binary_to_list(Address)) of
        {ok, Parsed} ->
            case is_bogon(Address) of
                true -> undefined;
                false when tuple_size(Parsed) =:= 4 -> list_to_binary(inet:ntoa(Parsed));
                false -> canonical(Address)
            end;
        {error, _} ->
            undefined
    end.

%% `inet:parse_address/1' also reads `9009', `10.1' and `0x0a.0.0.1' as IPv4, and
%% `inet:parse_strict_address/1' still reads a signed part (`+10.0.0.1').
strict(Ip) ->
    case lists:any(fun(C) -> C =:= $+ orelse C =:= $- end, Ip) of
        true -> {error, einval};
        false -> inet:parse_strict_address(Ip)
    end.

ipv6_text(Addr) ->
    Groups = tuple_to_list(Addr),
    case zero_run(Groups, 0, {0, 0}, {0, 0}) of
        {Start, Len} when Len >= 2 ->
            {Head, Rest} = lists:split(Start, Groups),
            iolist_to_binary([hex(Head), "::", hex(lists:nthtail(Len, Rest))]);
        _ ->
            iolist_to_binary(hex(Groups))
    end.

hex(Groups) ->
    lists:join(":", [io_lib:format("~.16b", [Group]) || Group <- Groups]).

%% The start and length of the first longest run of zero groups: a later run only
%% replaces it by being longer.
zero_run([], _Index, Best, Run) ->
    longer(Run, Best);
zero_run([0 | Rest], Index, Best, {_, 0}) ->
    zero_run(Rest, Index + 1, Best, {Index, 1});
zero_run([0 | Rest], Index, Best, {Start, Len}) ->
    zero_run(Rest, Index + 1, Best, {Start, Len + 1});
zero_run([_ | Rest], Index, Best, Run) ->
    zero_run(Rest, Index + 1, longer(Run, Best), {0, 0}).

longer({_, Len} = Run, {_, Longest}) when Len > Longest -> Run;
longer(_Run, Best) -> Best.

v4_of(Hi, Lo) ->
    {Hi bsr 8, Hi band 16#ff, Lo bsr 8, Lo band 16#ff}.

%% The parsed table is derived from a compile-time constant and never changes,
%% so it is computed once and read without copying thereafter. Parsing it on
%% every call would re-walk 80 CIDRs to answer a question with a fixed answer.
ranges() ->
    case persistent_term:get(?RANGES, undefined) of
        undefined ->
            Parsed = {parse(vpndetection_bogons:v4(), 32), parse(vpndetection_bogons:v6(), 128)},
            persistent_term:put(?RANGES, Parsed),
            Parsed;
        Parsed ->
            Parsed
    end.

parse(Cidrs, Width) ->
    [parse_one(C, Width) || C <- Cidrs].

parse_one(Cidr, Width) ->
    [Net, BitsBin] = binary:split(Cidr, <<"/">>),
    Bits = binary_to_integer(BitsBin),
    {ok, Addr} = inet:parse_address(binary_to_list(Net)),
    Step = Width div tuple_size(Addr),
    Mask = mask(Bits, Width),
    {to_int(Addr, Step) band Mask, Mask}.

mask(0, _Width) ->
    0;
mask(Bits, Width) ->
    ((1 bsl Bits) - 1) bsl (Width - Bits).

to_int(Addr, Step) ->
    lists:foldl(fun(Part, Acc) -> (Acc bsl Step) bor Part end, 0, tuple_to_list(Addr)).

in_any(Addr, Ranges) ->
    lists:any(fun({Net, Mask}) -> (Addr band Mask) =:= Net end, Ranges).
