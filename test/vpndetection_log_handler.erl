%% A logger handler that sends each event it is handed to a process, so a test can
%% read what the library logged. Added with `logger:add_handler/3' and its
%% `config' naming the process.
-module(vpndetection_log_handler).

-export([log/2]).

log(#{level := Level, msg := Msg}, #{config := #{pid := Pid}}) ->
    Pid ! {logged, Level, flat(Msg)},
    ok.

flat({string, Text}) -> iolist_to_binary(Text);
flat({Format, Args}) when is_list(Format) -> iolist_to_binary(io_lib:format(Format, Args));
flat({report, Report}) -> iolist_to_binary(io_lib:format("~p", [Report])).
