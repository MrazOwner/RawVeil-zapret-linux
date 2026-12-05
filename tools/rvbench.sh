#!/bin/bash
# rvbench - run every RawVeil config and report which sites work.
#
#   sudo ./tools/rvbench.sh                 # etc/*.conf + etc/presets/*.conf
#   sudo ./tools/rvbench.sh --baseline      # also check the plain network
#   sudo ./tools/rvbench.sh --only youtube  # only configs matching a substring
#   sudo ./tools/rvbench.sh --keep-logs     # keep per-config logs
#   sudo ./tools/rvbench.sh -s my_sites.txt # custom site list
#   sudo ./tools/rvbench.sh --no-flush      # do not run 'conntrack -F'
#   sudo ./tools/rvbench.sh --save-best     # copy the winning config to
#                                           # etc/presets/best.conf
#
# For each config: start daemon -> wait ready -> check sites -> stop daemon ->
# remove leftovers.  One config failing never aborts the run, and cleanup runs
# on EXIT/INT/TERM, so nothing is left in the kernel.
set -u

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# defaults for every optional flag (set -u is on later)
ONLY=""
DOH=0
IFACE=""
SAVE_BEST=0
BASELINE=0
FLUSH=1
KEEP_LOGS=0
JOBS="6"
SITES=""
BIN=""

BIN=${BIN:-$ROOT/build/rawveil}
SITES=${SITES:-$ROOT/tools/check_sites.txt}
OUTDIR=${OUTDIR:-/tmp/rvbench}
START_WAIT=10
BASELINE=0
ONLY=""
KEEP_LOGS=0
FLUSH=1

while [ $# -gt 0 ]; do
    case "$1" in
        --baseline) BASELINE=1 ;;
        --only) shift; ONLY=${1:-} ;;
        --keep-logs) KEEP_LOGS=1 ;;
        --no-flush) FLUSH=0 ;;
        --save-best) SAVE_BEST=1 ;;
        --dns-doh) DOH=1 ;;
        -j|--jobs) shift; JOBS=${1:-6} ;;
        -i|--interface) shift; IFACE=${1:-} ;;
        -s|--sites) shift; SITES=${1:-} ;;
        -b|--bin) shift; BIN=${1:-} ;;
        -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "rvbench: unknown option '$1'" >&2; exit 2 ;;
    esac
    shift
done

[ -x "$BIN" ] || { echo "rvbench: $BIN not found (run make first)" >&2; exit 2; }
[ -f "$SITES" ] || { echo "rvbench: site list $SITES not found" >&2; exit 2; }
mkdir -p "$OUTDIR" || exit 2

if [ "${RV_NO_ROOT_CHECK:-0}" != 1 ] && [ "$(id -u)" -ne 0 ]; then
    [ "${RV_REEXEC:-0}" = 1 ] && { echo "rvbench: root is required" >&2; exit 2; }
    exec sudo -- env RV_REEXEC=1 "$0" "$@"
fi

RV_PID=""
CURRENT=""

leftovers() {
    nft delete table inet rawveil 2>/dev/null || true
    if [ "$FLUSH" = 1 ] && command -v conntrack >/dev/null 2>&1; then
        conntrack -F >/dev/null 2>&1 || true
    fi
}

stop_daemon() {
    if [ -n "$RV_PID" ] && kill -0 "$RV_PID" 2>/dev/null; then
        kill -TERM "$RV_PID" 2>/dev/null || true
        for _ in $(seq 1 50); do
            kill -0 "$RV_PID" 2>/dev/null || break
            sleep 0.1
        done
        kill -0 "$RV_PID" 2>/dev/null && kill -KILL "$RV_PID" 2>/dev/null
        wait "$RV_PID" 2>/dev/null
    fi
    RV_PID=""
    # Remove stale pid files / leftover instances; otherwise the next config
    # dies with "another rawveil instance holds /var/run/rawveil.pid".
    "$ROOT/tools/stop.sh" >/dev/null 2>&1 || true
    leftovers
}

cleanup() {
    stop_daemon
    if [ "$KEEP_LOGS" = 0 ] && [ -n "$CURRENT" ]; then
        rm -f "$OUTDIR/$CURRENT.log"
    fi
}
trap cleanup EXIT INT TERM

summarize() {
    python3 -c '
import json, sys
data = json.load(sys.stdin)
ok = [d for d, r in data.items() if r.get("status") == "ok"]
bad = [d for d, r in data.items() if r.get("status") != "ok"]
print("ok_count=%d total=%d failing=%s" % (len(ok), len(data), ",".join(bad)))
'
}

CHECK_STATS=""
run_check() {
    local tag=$1 json table
    json=$OUTDIR/$tag.json
    table=$OUTDIR/$tag.table
    python3 "$ROOT/tools/rvcheck.py" -s "$SITES" --timeout 3 \
        --json-out "$json" -j "${JOBS:-6}" >"$table" 2>"$OUTDIR/$tag.err" || true
    cat "$table"          # stream the per-site table right away
    if [ -s "$json" ]; then
        CHECK_STATS=$(summarize <"$json")
    else
        CHECK_STATS="ok_count=0 total=0 failing=checker-failed"
    fi
}

collect_configs() {
    local f
    for f in "$ROOT"/etc/*.conf "$ROOT"/etc/presets/*.conf \
             "$ROOT"/etc/matrix/*.conf "$ROOT"/etc/matrix-ws/*.conf \
             "$ROOT"/etc/matrix-deep/*.conf "$ROOT"/etc/matrix-zapret/*.conf \
             "$ROOT"/etc/matrix-pipeline/*.conf \
             "$ROOT"/etc/matrix-quick/*.conf \
             "$ROOT"/etc/variants/*.conf \
             "$ROOT"/etc/video/*.conf \
             "$ROOT"/etc/best/*.conf; do
        [ -f "$f" ] || continue
        f=${f#"$ROOT"/}
        if [ -n "$ONLY" ]; then
            case "$f" in *"$ONLY"*) ;; *) continue ;; esac
        fi
        printf '%s\n' "$f"
    done
}

BASE_LINE=""
if [ "$BASELINE" = 1 ]; then
    stop_daemon
    echo "=== baseline (no RawVeil) ==="
    run_check baseline
    BASE_LINE="baseline (no RawVeil)|$CHECK_STATS"
fi

ROWS=()
BEST_CFG=""
BEST_OK=-1
top_ok() { printf '%s' "$1" | sed -n 's/.*ok_count=\([0-9]*\).*//p'; }
while IFS= read -r cfg; do
    tag=$(printf '%s' "$cfg" | tr '/' '_')
    CURRENT=$tag
    log=$OUTDIR/$tag.log

    stop_daemon
    "$BIN" on --foreground --config "$cfg" --log-level info \
        $([ "${DOH:-0}" = 1 ] && printf -- '--dns-doh') \
        $([ -n "${IFACE:-}" ] && printf -- "--interface %s" "$IFACE") >"$log" 2>&1 &
    RV_PID=$!
    started=0
    for _ in $(seq 1 $((START_WAIT * 10))); do
        if grep -q "started; SIGTERM=stop" "$log" 2>/dev/null; then
            started=1; break
        fi
        kill -0 "$RV_PID" 2>/dev/null || break
        sleep 0.1
    done
    if [ "$started" = 0 ]; then
        printf '  %-36s %s\n' "$cfg" \
            "START-FAIL: $(tail -1 "$log" 2>/dev/null | cut -c1-70)"
        stop_daemon
        CURRENT=""
        continue
    fi
    sleep 1
    echo
    echo "=== $cfg ==="
    run_check "$tag"
    ROWS+=("$cfg|$CHECK_STATS")
    _ok=$(top_ok "$CHECK_STATS")
    if [ "${_ok:-0}" -gt "${BEST_OK:--1}" ]; then
        BEST_OK=$_ok
        BEST_CFG=$cfg
    fi
    stop_daemon
    CURRENT=""
done < <(collect_configs)

echo
printf '%-38s %-8s %s\n' "config" "ok/total" "failing"
emit_row() {
    local cfg=${1%%|*} stats=${1#*|} okc tot fail
    okc=$(printf '%s' "$stats" | sed -n 's/.*ok_count=\([0-9]*\).*/\1/p')
    tot=$(printf '%s' "$stats" | sed -n 's/.*total=\([0-9]*\).*/\1/p')
    fail=$(printf '%s' "$stats" | sed -n 's/.*failing=//p')
    [ -z "$fail" ] && fail="-"
    printf '%-38s %-8s %s\n' "$cfg" "${okc:-0}/${tot:-0}" "${fail:0:70}"
}
{
    for row in ${ROWS[@]:+"${ROWS[@]}"}; do
        okc=$(printf '%s' "${row#*|}" | sed -n 's/.*ok_count=\([0-9]*\).*/\1/p')
        printf '%03d|%s\n' "${okc:-0}" "$row"
    done
} | sort -t'|' -k1,1nr | cut -d'|' -f2- | while IFS= read -r row; do
    emit_row "$row"
done
[ -n "$BASE_LINE" ] && emit_row "$BASE_LINE"
echo
if [ "$SAVE_BEST" = 1 ] && [ -n "$BEST_CFG" ]; then
    mkdir -p "$ROOT/etc/presets"
    cp "$ROOT/$BEST_CFG" "$ROOT/etc/presets/best.conf"
    {
        for row in ${ROWS[@]:+"${ROWS[@]}"}; do
            okc=$(top_ok "${row#*|}")
            printf '%03d|%s\n' "${okc:-0}" "${row%%|*}"
        done
    } | sort -t'|' -k1,1nr | cut -d'|' -f2- >"$ROOT/etc/presets/best-ranking.txt"
    echo "best: $BEST_CFG (ok=$BEST_OK)"
    echo "saved: etc/presets/best.conf + etc/presets/best-ranking.txt"
fi
echo "logs: $OUTDIR   (--keep-logs keeps them)"
echo "safety: nft delete table inet rawveil + conntrack -F after every run"
