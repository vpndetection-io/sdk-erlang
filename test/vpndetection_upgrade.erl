%% A release upgrade's loads of the library's modules, for tests of what is built before
%% one and used after it.
-module(vpndetection_upgrade).

-export([load_changed/1, load_unchanged/1, restore/1]).

%% Load a version of the module that differs from the one running, twice, so the
%% version anything already built came from is gone. Answers what `restore/1' takes.
load_changed(Module) ->
    {Module, Beam, File} = code:get_object_code(Module),
    {ok, {Module, [{abstract_code, {raw_abstract_v1, Forms}}]}} = beam_lib:chunks(Beam, [abstract_code]),
    Added = {function, 1, added_by_an_upgrade, 0, [{clause, 1, [], [], [{atom, 1, ok}]}]},
    {ok, Module, Changed} = compile:forms([F || F <- Forms, element(1, F) =/= eof] ++ [Added],
                                          [debug_info, export_all, nowarn_export_all]),
    load_twice(Module, File, Changed),
    {Module, Beam, File}.

%% The same two loads of a module a release left as it was.
load_unchanged(Module) ->
    {Module, Beam, File} = code:get_object_code(Module),
    load_twice(Module, File, Beam),
    {Module, Beam, File}.

restore({Module, Beam, File}) ->
    code:purge(Module),
    {module, Module} = code:load_binary(Module, File, Beam),
    code:purge(Module).

load_twice(Module, File, Beam) ->
    [begin
         code:purge(Module),
         {module, Module} = code:load_binary(Module, File, Beam)
     end || _ <- [1, 2]].
