%% @doc Deciding whether an answer is worth blocking.
%%
%% A condition is written in the shape of a served answer and keyed by the same
%% names the API uses, so what you write here reads like what you get back.
%% Atom and binary keys both work, which is what lets a condition come out of
%% `json:decode/1' on an app's config file as readily as out of source:
%%
%% ```
%% #{is_vpn => true}
%% #{is_vpn => true, vpn => #{provider => <<"nordvpn">>}}
%% #{dcproxy => #{hits => #{gte => 5}}}
%% #{location => #{country => [<<"CU">>, <<"IR">>, <<"KP">>]}}
%% [#{is_vpn => true}, #{is_tor => true}] % a list is OR
%% '''
%%
%% A rule on residential proxies or hosting also refuses people on iCloud Private
%% Relay, Apple's service for iPhone and Mac users, whose addresses are often seen
%% as both. Write one in your handler, after `is_relay' has let them through.
%%
%% A value may be a scalar (equality, strings without regard to case), a list
%% meaning any-of, a map of `gte'/`gt'/`lte'/`lt' bounding a number, or a nested
%% condition. A member set to `false', `null' or `undefined' is ignored entirely
%% - a condition states the positive signals you act on, so there is no way to
%% write "block when this is false", which would otherwise read as blocking
%% everybody.
%%
%% WRITE STRINGS AS BINARIES. An Erlang string is a list of codepoints, so
%% `"nordvpn"' and an any-of of those numbers are the same term and no library
%% can tell them apart. A bare string is accepted anyway - `io_lib' decides,
%% exactly as it does when printing - but that makes an any-of of small
%% printable integers unreachable. Binaries have no such ambiguity, and are what
%% `json:decode/1' produces.
-module(vpndetection_condition).

-export([matches/2, missing_members/2, under_a_value/2, validate/1, bad_limit/1, constraint_count/1,
         operators/0, objects/1]).

-export_type([condition/0, conditions/0]).

-type condition() :: #{atom() | binary() => term()}.
-type conditions() :: condition() | [condition()].

-define(BOUND_KEYS, [<<"gte">>, <<"gt">>, <<"lte">>, <<"lt">>]).

%% @doc Whether an answer satisfies the condition, and should therefore be blocked.
-spec matches(conditions(), vpndetection_result:result()) -> boolean().
matches(Condition, Result) ->
    Raw = maps:get(raw, Result, #{}),
    lists:any(fun(One) -> matches_object(One, Raw) end, wrap(Condition)).

%% @doc The members a condition names that this answer did not carry: a top-level
%% member, or one inside an object every plan gets, by its path (`asn.type'). Each
%% term of a condition nested in a number, a string or a flag is one too: a
%% misspelled bound operator reads as such a condition, and is reported by its path
%% (`resproxy.hits.gtee').
%%
%% A field your plan does not include is absent rather than false, so a condition
%% naming one can never match and the block would silently never fire. An empty
%% detail object is a real answer, meaning the flag above it is false, so nothing
%% inside one is reported: `vpn' present but `#{}' is not a plan gap. Inside a
%% populated object a member the answer left out is one: the AS's `type' is the Data
%% plan's, so `#{asn => #{type => <<"hosting">>}}' on a free key's answer is reported
%% as `asn.type' and never matches.
%%
%% A bogon's answer reports nothing missing: it is synthesized in the widest
%% shape, so every member is present but a user agent's verdict, which the API
%% answers for a bogon and the client does not, and which no plan gap explains.
-spec missing_members(conditions(), vpndetection_result:result()) -> [binary()].
missing_members(_Condition, #{is_bogon := true}) ->
    [];
missing_members(Condition, Result) ->
    Raw = maps:get(raw, Result, #{}),
    lists:foldl(fun(One, Acc) -> collect_missing(One, Raw, <<>>, Acc) end, [], wrap(Condition)).

%% @doc Whether a missing path goes on past a number, a string or a flag the answer holds, as
%% a misspelled bound operator does: no plan would serve it.
-spec under_a_value(binary(), vpndetection_result:result()) -> boolean().
under_a_value(Path, Result) ->
    past_a_value(binary:split(Path, <<".">>, [global]), maps:get(raw, Result, #{})).

past_a_value([Name | Rest], Served) when is_map(Served) ->
    case maps:find(Name, Served) of
        {ok, Got} -> past_a_value(Rest, Got);
        error -> false
    end;
past_a_value([_ | _], Got) ->
    is_number(Got) orelse is_binary(Got) orelse is_boolean(Got);
past_a_value([], _Got) ->
    false.

collect_missing(Condition, Served, Prefix, Missing) ->
    maps:fold(
        fun(Member, Want, Acc) ->
            Path = <<Prefix/binary, (key(Member))/binary>>,
            case constraint_count(Want) of
                0 -> Acc;
                _ -> descend(Want, maps:find(key(Member), Served), Path, Acc)
            end
        end,
        Missing,
        Condition
    ).

descend(_Want, error, Path, Missing) ->
    case lists:member(Path, Missing) of
        true -> Missing;
        false -> Missing ++ [Path]
    end;
descend(Want, {ok, Got}, Path, Missing) when is_map(Want), is_map(Got), map_size(Got) > 0 ->
    case is_bound(Want) of
        true -> Missing;
        false -> collect_missing(Want, Got, <<Path/binary, ".">>, Missing)
    end;
%% A number, a string or a flag holds no members, so every term nested in one is missing.
descend(Want, {ok, Got}, Path, Missing) when is_map(Want),
                                             is_number(Got) orelse is_binary(Got) orelse is_boolean(Got) ->
    case is_bound(Want) of
        true -> Missing;
        false -> collect_missing(Want, #{}, <<Path/binary, ".">>, Missing)
    end;
descend(_Want, {ok, _Got}, _Path, Missing) ->
    Missing.

%% @doc Refuse a condition that constrains nothing.
%%
%% Ignoring `false' means `#{is_vpn => false}' and `#{}' have no terms left to
%% satisfy, so they would match every answer and block all traffic. Nobody
%% writes that on purpose, and failing when the middleware is built beats
%% discovering it in production.
-spec validate(conditions() | undefined) -> ok | {error, {constrains_nothing, condition() | []}}.
validate(undefined) ->
    ok;
%% A list of none blocks nothing, while the middleware would report itself blocking.
validate([]) ->
    {error, {constrains_nothing, []}};
validate(Condition) ->
    case lists:dropwhile(fun(One) -> constraint_count(One) > 0 end, wrap(Condition)) of
        [] -> ok;
        [Empty | _] -> {error, {constrains_nothing, Empty}}
    end.

%% @doc The first bound in a condition whose limit is no number, as its path and
%% the limit, or `none'.
%%
%% Erlang orders every atom, binary, list and map above every number, so a limit
%% that is none never fails to compare: `lt' and `lte' against one hold for every
%% answer that carries the member, and a condition built on it blocks every
%% request, while `gt' and `gte' against one hold for none.
-spec bad_limit(conditions()) -> none | {binary(), term()}.
bad_limit(Condition) ->
    first_bad([bad_limit(One, <<>>) || One <- wrap(Condition)]).

bad_limit(Value, Path) when is_map(Value) ->
    case is_bound(Value) of
        true ->
            first_bad([{join(Path, key(Op)), Limit} || {Op, Limit} <- lists:sort(maps:to_list(Value)),
                                                       not is_number(Limit)]);
        false ->
            first_bad([bad_limit(Member, join(Path, key(Name))) || {Name, Member} <- lists:sort(maps:to_list(Value))])
    end;
bad_limit(Value, Path) when is_list(Value) ->
    case is_string(Value) of
        true -> none;
        false -> first_bad([bad_limit(Entry, Path) || Entry <- Value])
    end;
bad_limit(_Value, _Path) ->
    none.

%% @doc The bound operators, `gte', `gt', `lte' and `lt'.
-spec operators() -> [atom()].
operators() -> [gte, gt, lte, lt].

%% @doc Every object a condition holds below its members, as its path (`resproxy.hits')
%% and the object, in key order: a nested condition, a bound, or the entry of an
%% any-of that is one. A condition's own members are not among them.
-spec objects(conditions()) -> [{binary(), map()}].
objects(Condition) ->
    lists:append([members(One, <<>>) || One <- wrap(Condition)]).

members(Condition, Path) ->
    lists:append([objects_in(Want, join(Path, key(Member)))
                  || {Member, Want} <- lists:sort(maps:to_list(Condition))]).

objects_in(Value, Path) when is_map(Value) ->
    [{Path, Value} | members(Value, Path)];
objects_in(Value, Path) when is_list(Value) ->
    case is_string(Value) of
        true -> [];
        false -> lists:append([objects_in(Entry, Path) || Entry <- Value])
    end;
objects_in(_Value, _Path) ->
    [].

first_bad(Found) ->
    case [Bad || Bad <- Found, Bad =/= none] of
        [First | _] -> First;
        [] -> none
    end.

join(<<>>, Name) -> Name;
join(Path, Name) -> <<Path/binary, ".", Name/binary>>.

%% @doc How many leaf constraints a condition actually carries.
-spec constraint_count(term()) -> non_neg_integer().
constraint_count(undefined) -> 0;
constraint_count(null) -> 0;
constraint_count(false) -> 0;
constraint_count(Value) when is_map(Value) ->
    case is_bound(Value) of
        true -> 1;
        false -> lists:sum([constraint_count(V) || V <- maps:values(Value)])
    end;
constraint_count(Value) when is_list(Value) ->
    case is_string(Value) of
        true -> 1;
        false -> lists:sum([constraint_count(V) || V <- Value])
    end;
constraint_count(_) -> 1.

wrap(Condition) when is_map(Condition) -> [Condition];
wrap(Condition) when is_list(Condition) -> Condition.

matches_object(Condition, Value) when is_map(Condition) ->
    maps:fold(
        fun
            (_Member, _Want, false) ->
                false;
            (Member, Want, true) ->
                constraint_count(Want) =:= 0
                    orelse matches_value(Want, member(key(Member), Value))
        end,
        true,
        Condition
    ).

%% An ABSENT member arrives here as the `absent' marker, which is exactly what
%% "not in your plan" looks like. Every clause below must therefore reject it,
%% which is what makes an unserved member fail a match rather than pass it. A
%% bare `undefined' would be ambiguous: it is also a value a caller can write.
member(Name, Value) when is_map(Value) -> maps:get(Name, Value, absent);
member(_Name, _Value) -> absent.

matches_value(_Want, absent) ->
    false;
%% A member the answer holds as a list (`protocols', a `web' row, `agents')
%% matches when any one element does, so an object term must hold on a single
%% element. A JSON string decodes to a binary, so a list here is always an array.
matches_value(Want, Got) when is_list(Got) ->
    lists:any(fun(Element) -> matches_value(Want, Element) end, Got);
%% Reachable only inside an any-of, since a bare one is dropped by its zero
%% constraint count. It is a term that was written to be ignored, so it matches
%% nothing rather than comparing as the atom it happens to be.
matches_value(Want, _Got) when Want =:= undefined; Want =:= null ->
    false;
matches_value(Want, Got) when is_map(Want) ->
    case is_bound(Want) of
        true -> matches_bound(Want, Got);
        false -> is_map(Got) andalso matches_object(Want, Got)
    end;
matches_value(Want, Got) when is_list(Want) ->
    case is_string(Want) of
        %% A string written as a list rather than a binary, which is what a
        %% caller who typed "nordvpn" without the sigil produces.
        true -> matches_value(list_to_binary(Want), Got);
        false -> lists:any(fun(Entry) -> matches_value(Entry, Got) end, Want)
    end;
matches_value(Want, Got) when is_binary(Want) ->
    %% Providers are lowercase slugs on the wire and a caller should not have to
    %% know that, so a string compares without case.
    is_binary(Got) andalso string:equal(Want, Got, true);
matches_value(Want, Got) when is_atom(Want), Want =/= true, Want =/= false ->
    matches_value(atom_to_binary(Want, utf8), Got);
matches_value(Want, Got) when is_number(Want) ->
    is_number(Got) andalso Want == Got;
matches_value(Want, Got) ->
    Want =:= Got.

matches_bound(Bound, Got) when is_number(Got) ->
    maps:fold(
        fun
            (_Key, _Limit, false) -> false;
            (Key, Limit, true) -> holds(key(Key), Got, Limit)
        end,
        true,
        Bound
    );
matches_bound(_Bound, _Got) ->
    false.

holds(<<"gte">>, Got, Limit) -> Got >= Limit;
holds(<<"gt">>, Got, Limit) -> Got > Limit;
holds(<<"lte">>, Got, Limit) -> Got =< Limit;
holds(<<"lt">>, Got, Limit) -> Got < Limit.

is_bound(Value) when is_map(Value) ->
    map_size(Value) > 0
        andalso lists:all(
            fun(K) -> lists:member(key(K), ?BOUND_KEYS) end, maps:keys(Value)
        ).

%% See the module doc: this is the ambiguity binaries avoid. `io_lib' is the
%% same judge the shell uses to decide whether to print a list as "abc" or as
%% [97,98,99], so a caller who has seen one has seen the other.
is_string([]) -> false;
is_string(Value) -> io_lib:printable_unicode_list(Value).

key(Key) when is_binary(Key) -> Key;
key(Key) when is_atom(Key) -> atom_to_binary(Key, utf8);
key(Key) when is_list(Key) -> list_to_binary(Key).
