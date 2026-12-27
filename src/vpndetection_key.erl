%% @doc Holds a client's API key, or its base URL's login, as a fun of no arguments, which prints
%% as `#Fun<...>', so a client printed to the shell or written into a crash report never shows it.
%%
%% Nothing else belongs in this module: a fun dies once two newer versions of the module
%% that made it are loaded, so this one has to compile the same from one release to the
%% next, and a client kept across a release upgrade keeps its key.
%% @private
-module(vpndetection_key).

-export([wrap/1]).

-spec wrap(binary()) -> fun(() -> binary()).
wrap(Key) ->
    fun() -> Key end.
