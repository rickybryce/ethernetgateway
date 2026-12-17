#!/usr/bin/env bash
# Reverse direction: the two machines of run-peer.sh with their roles swapped.
#   run-rev.sh <protocol> [savename]
#
# A wrapper, not a copy: the copy kept the overlap run-peer.sh was cured of
# (reading one C64's screen while the other transfers stops it mid-handshake).
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
A="${SENDER:-192.168.1.141}"; B="${RECEIVER:-192.168.1.64}"
P="${1:?protocol}"
SENDER="$B" RECEIVER="$A" exec "$HERE/run-peer.sh" "$P" "${2:-revrecv}"
