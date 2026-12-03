#!/usr/bin/env bash
# stop - stop RawVeil whatever pid file the running instance uses.
#
#   sudo ./tools/stop.sh
#
# Tries the CLI first (several likely pid-file locations), then falls back to
# signals, and finally removes the nftables table.
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
BIN="$ROOT/build/rawveil"
[ -x "$BIN" ] || { echo "build first: make" >&2; exit 1; }

pidfiles=(
    /run/rawveil.pid
    /var/run/rawveil.pid
    /run/rawveil/rawveil.pid
    /var/run/rawveil/rawveil.pid
    /tmp/rawveil.pid
    "$ROOT/rawveil.pid"
)

for pf in "${pidfiles[@]}"; do
    [ -f "$pf" ] || continue
    [ -s "$pf" ] || continue
    echo "off --pid-file $pf"
    "$BIN" off --pid-file "$pf" >/dev/null 2>&1 && \
        echo "  stopped via $pf"
done

# Kill whatever the pid files point at, even if a different binary path.
for pf in "${pidfiles[@]}"; do
    [ -s "$pf" ] || continue
    pid=$(tr -dc '0-9' < "$pf" 2>/dev/null)
    [ -n "$pid" ] || continue
    if [ -d "/proc/$pid" ] && tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q rawveil; then
        echo "killing pid $pid (from $pf)"
        kill -TERM "$pid" 2>/dev/null || true
        for _ in $(seq 1 20); do [ -d "/proc/$pid" ] || break; sleep 0.1; done
        [ -d "/proc/$pid" ] && kill -KILL "$pid" 2>/dev/null || true
    fi
    [ -d "/proc/$pid" ] || rm -f "$pf" 2>/dev/null || true
done

if pgrep -f "$BIN on" >/dev/null 2>&1; then
    echo "signalling remaining processes"
    pkill -TERM -f "$BIN on" >/dev/null 2>&1 || true
    for _ in $(seq 1 20); do
        pgrep -f "$BIN on" >/dev/null 2>&1 || break
        sleep 0.1
    done
    pkill -KILL -f "$BIN on" >/dev/null 2>&1 || true
fi

nft delete table inet rawveil >/dev/null 2>&1 && echo "nft table removed"
conntrack -F >/dev/null 2>&1 || true

echo
echo "processes:"
pgrep -af rawveil || echo "  none"
echo "nft tables:"
nft list tables 2>/dev/null | grep rawveil || echo "  none"
