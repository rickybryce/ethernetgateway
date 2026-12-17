#!/usr/bin/env bash
# Stop any harness processes left running (gateway, tcpser, VICE, socat).
#
# A process is this harness's when it was started from this directory, the same
# test the other scripts here use.  It used to stop whatever owned port 2323,
# which is the program's default port and so most likely your everyday gateway.
set -uo pipefail

for name in x64sc ethernetgateway tcpser socat; do
    for p in $(pgrep -x "$name" 2>/dev/null); do
        case "$(readlink "/proc/$p/cwd" 2>/dev/null)" in
            *punter-vice-harness*) kill "$p" 2>/dev/null && echo "stopped $name (pid $p)" ;;
        esac
    done
done
echo "done"
