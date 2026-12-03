#!/usr/bin/env bash
# rvrun - run the daemon with DNS protection that lives exactly as long as it.
#
#   sudo ./tools/rvrun.sh --config etc/best/x.conf --interface enp7s0
#
# This is the "dns_enforce = while_bypass" behaviour, available today:
#   start daemon -> install the DNS redirect -> run the watchdog -> on exit
#   (Ctrl+C, crash, SIGTERM) remove the redirect and stop the watchdog.
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
BIN="$ROOT/build/rawveil"
CFG=""
ARGS=()
WATCH_PID=""

while [ $# -gt 0 ]; do
    case "$1" in
        --config) shift; CFG=${1:-} ;;
        *) ARGS+=("$1") ;;
    esac
    shift
done
[ -n "$CFG" ] || { echo "usage: $0 --config <file> [rawveil flags]" >&2; exit 1; }
[ -x "$BIN" ] || { echo "build first: make" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "rvrun: run as root (sudo)" >&2; exit 1; }

cleanup() {
    [ -n "$WATCH_PID" ] && kill "$WATCH_PID" 2>/dev/null
    "$ROOT/tools/rvdns.sh" remove >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

# 1. redirect first, so the first queries after start are already protected
"$ROOT/tools/rvdns.sh" apply || true

# 2. watchdog: keeps the redirect while the proxy answers, removes it when not
"$ROOT/tools/rvdns.sh" watchdog >/tmp/rvdns-watch.log 2>&1 &
WATCH_PID=$!

# 3. the daemon itself (foreground; Ctrl+C stops everything)
exec_marker=/tmp/.rvrun.$$
"$BIN" on --config "$CFG" "${ARGS[@]}"
rc=$?
cleanup
WATCH_PID=""
exit $rc
