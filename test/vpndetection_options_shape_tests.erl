%% Options given as a proplist rather than a map were refused with `badmap', which
%% carries them, the API key among them, into the crash report.
-module(vpndetection_options_shape_tests).

-include_lib("eunit/include/eunit.hrl").

-define(KEY, <<"vpnd_kept-out-of-logs-9b1e">>).

a_client_given_options_that_are_no_map_is_refused_without_printing_them_test() ->
    Raised = try vpndetection:new([{api_key, ?KEY}]) of
        _ -> built
    catch
        Class:Reason:Stack -> {Class, Reason, Stack}
    end,
    ?assertMatch({error, {badarg, {options, not_a_map}}, _}, Raised),
    ?assertEqual(nomatch, binary:match(printed(Raised), ?KEY)).

a_core_given_options_that_are_no_map_is_refused_without_printing_them_test() ->
    Got = try vpndetection_middleware:new([{api_key, ?KEY}])
    catch
        Class:Reason:Stack -> {Class, Reason, Stack}
    end,
    ?assertMatch({error, {bad_option, options, not_a_map, _}}, Got),
    ?assertEqual(nomatch, binary:match(printed(Got), ?KEY)).

printed(Term) ->
    unicode:characters_to_binary(io_lib:format("~0p", [Term])).
