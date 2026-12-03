#!/usr/bin/env bash
# rvvideo - run the video-host probe for every video config, printing results
# for each config as soon as it finishes (same idea as rvcheck/rvbench).
#
#   sudo ./tools/rvvideo.sh                 # baseline + etc/video/*.conf
#   sudo ./tools/rvvideo.sh --only quic
#   sudo ./tools/rvvideo.sh --no-doh --runs 2
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
BIN="$ROOT/build/rawveil"
HOSTS="$ROOT/tools/video_hosts.txt"
DOH=1
ONLY=""
IFACE=""
OUT=$(mktemp -d "${TMPDIR:-/tmp}/rvvideo.XXXXXX")

while [ $# -gt 0 ]; do
    case "$1" in
        --only) shift; ONLY=${1:-} ;;
        --no-doh) DOH=0 ;;
        --hosts) shift; HOSTS=${1:-} ;;
        -i|--interface) shift; IFACE=${1:-} ;;
        -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown arg: $1" >&2; exit 1 ;;
    esac
    shift
done

[ -x "$BIN" ] || { echo "build first: make" >&2; exit 1; }
[ -f "$HOSTS" ] || { echo "missing host list: $HOSTS" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 required" >&2; exit 1; }
SUDO=""; [ "$(id -u)" = 0 ] || SUDO="sudo"

stop_all() {
    "$ROOT/tools/stop.sh" >/dev/null 2>&1 || true
}

run_probe() {
    local tag=$1 cfg=$2 started=0
    local log="$OUT/$tag.log"
    if [ -n "$cfg" ]; then
        stop_all
        $SUDO "$BIN" on --config "$cfg" $([ "$DOH" = 1 ] && echo --dns-doh) $([ -n "$IFACE" ] && echo --interface "$IFACE") >"$log" 2>&1 &
        for _ in $(seq 1 60); do
            grep -q 'started; SIGTERM=stop' "$log" 2>/dev/null && { started=1; break; }
            sleep 0.1
        done
        if [ "$started" = 0 ]; then
            echo
            echo "=== $tag === START-FAIL"
            echo "--- last lines of the daemon log ---"
            tail -25 "$log" 2>/dev/null | sed 's/^/  /'
            echo "--- end ---"
            echo "--- diagnostic run (--foreground, 8s) ---"
            timeout 8 $SUDO "$BIN" on --config "$cfg" \
                    $([ "$DOH" = 1 ] && echo --dns-doh) \
                    $([ -n "$IFACE" ] && echo --interface "$IFACE") \
                    --foreground 2>&1 | tail -25 | sed 's/^/  /'
            echo "  rc=$?"
            echo "--- end diagnostic ---"
            echo "  log kept at: $log"
            stop_all
            echo "$tag|0|0" >> "$OUT/summary.txt"
            return
        fi
        sleep 1
    fi
    echo
    echo "=== $tag ==="
    python3 "$ROOT/tools/videocheck.py" -s "$HOSTS" --timeout 3 \
            --json-out "$OUT/$tag.json" $([ -n "$IFACE" ] && echo --interface "$IFACE") | sed 's/^/  /'
    grep -o '[0-9]*/[0-9]* OK' "$OUT/$tag.json" 2>/dev/null >/dev/null || true
    python3 - "$OUT/$tag.json" "$tag" >> "$OUT/summary.txt" <<'PY'
import json, sys
path, tag = sys.argv[1], sys.argv[2]
d = json.load(open(path))
ok = sum(1 for r in d.values() if r.get("status") == "ok")
print("%s|%d|%d" % (tag, ok, len(d)))
PY
    [ -n "$cfg" ] && stop_all
}

: > "$OUT/summary.txt"
run_probe baseline ""
for cfg in "$ROOT"/etc/video/*.conf; do
    [ -f "$cfg" ] || continue
    case "$cfg" in *"$ONLY"*) ;; *) continue ;; esac
    run_probe "$(basename "$cfg" .conf)" "$cfg"
done

echo
echo "summary (config | ok | total)"
if command -v sort >/dev/null; then
    while IFS='|' read -r tag ok tot; do
        [ -z "$tag" ] && continue
        printf '%-46s %3s/%-3s\n' "$tag" "$ok" "$tot"
    done < <(sort -t'|' -k2,2nr "$OUT/summary.txt")
fi
echo
echo "logs: $OUT"
