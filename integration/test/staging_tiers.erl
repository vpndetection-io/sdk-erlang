%% Which plan tiers this run can observe, and the secret each one needs.
%%
%% A tier is observable only when its secret holds something non-empty. Actions
%% interpolates a secret that does not exist to an EMPTY STRING rather than
%% leaving the variable unset, and a client built with an empty key sends no
%% authorization header at all, so an empty key runs as a second unauthenticated
%% client and every comparison against it is vacuously true.
-module(staging_tiers).

-export([rungs/0, unauth/0, free/0, paid/0, max/0, observable/0, key/1, skip_reason/1, ladder_skip/0, notice/1]).

-export_type([rung/0]).

-type rung() :: #{tier := binary(), secret := binary() | undefined, widens := boolean()}.

%% Ascending, one rung per plan tier. `widens' is what the rung promises against
%% whichever observable rung sits below it: the first paid tier serves strictly
%% more than no key; each paid plan answers its tier's fields, but a higher paid
%% tier need only keep what the one under it serves. The free rung's key is on the
%% free plan: it answers the core answer on its organization's quota and no paid
%% field, so it promises nothing and is never the rung a later one is compared
%% against. A free key whose organization has spent its quota is refused with a
%% 429 until the quota resets, which says nothing of the shape of an answer, so
%% that rung is passed over as an unset key's is.
%%
%% Field COUNTS are deliberately absent. Pinning "starter answers seven fields"
%% turns a pricing change into a red SDK build; the relation between the tiers is
%% what the client actually has to keep.
-spec rungs() -> [rung()].
rungs() ->
    [
        #{tier => <<"unauth">>, secret => undefined, widens => false},
        #{tier => <<"free">>, secret => "VPNDETECTION_STAGING_KEY_FREE", widens => false},
        #{tier => <<"starter">>, secret => "VPNDETECTION_STAGING_KEY_STARTER", widens => true},
        #{tier => <<"scale">>, secret => "VPNDETECTION_STAGING_KEY_SCALE", widens => false},
        #{tier => <<"max">>, secret => "VPNDETECTION_STAGING_KEY_MAX", widens => false}
    ].

-spec unauth() -> rung().
unauth() ->
    hd(rungs()).

-spec free() -> rung().
free() ->
    lists:nth(2, rungs()).

%% @doc The cheapest rung a batch can run on: POST /batch needs a paid plan.
-spec paid() -> rung().
paid() ->
    lists:nth(3, rungs()).

-spec max() -> rung().
max() ->
    lists:last(rungs()).

-spec observable() -> [rung()].
observable() ->
    [R || R <- rungs(), skip_reason(R) =:= undefined].

%% @doc The key for a rung, or `undefined' when it has none to present.
-spec key(rung()) -> binary() | undefined.
key(#{secret := undefined}) ->
    undefined;
key(#{secret := Secret}) ->
    case string:trim(os:getenv(Secret, "")) of
        "" -> undefined;
        Key -> list_to_binary(Key)
    end.

%% @doc A reason to skip, or `undefined' when the rung can be exercised.
-spec skip_reason(rung()) -> string() | undefined.
skip_reason(#{secret := undefined}) ->
    undefined;
skip_reason(#{secret := Secret, tier := Tier} = Rung) ->
    case key(Rung) of
        undefined ->
            lists:flatten(io_lib:format("~s is not set, so the ~s tier cannot be exercised",
                                        [Secret, Tier]));
        _ ->
            case spent(Rung) of
                true ->
                    lists:flatten(io_lib:format("the ~s tier's organization has spent its quota, so it "
                                                "is refused until the quota resets", [Tier]));
                false ->
                    undefined
            end
    end.

%% Only the free plan's key can be refused for it: no other rung may be.
spent(#{tier := <<"free">>} = Rung) ->
    maps:get(spent, staging_fixtures:answer(Rung), false);
spent(_Rung) ->
    false.

%% @doc The ladder needs two rungs to say anything. The unauthenticated one is
%% always there, so this only fires when no tier secret at all is configured.
-spec ladder_skip() -> string() | undefined.
ladder_skip() ->
    case length(observable()) > 1 of
        true -> undefined;
        false -> "no tier secret is set, so there is no ladder to compare"
    end.

%% @doc Surfaced on the workflow run itself, so a skip is visible without opening
%% the log and reading to the end of it.
-spec notice(string()) -> ok.
notice(Message) ->
    case os:getenv("GITHUB_ACTIONS") of
        "true" -> io:format("::notice title=Integration::~s~n", [Message]);
        _ -> io:format("==> ~s~n", [Message])
    end.
