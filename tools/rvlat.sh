#!/usr/bin/env bash
# Measure the real price of RawVeil's packet path.
#
# "Стало медленнее" без числа — это не факт, а ощущение. Скрипт гоняет один и
# тот же набор запросов дважды: с выключенным демоном и с включённым, и печатает
# медиану connect/TTFB плюс дельту.  Если дельта маленькая — тормозит не
# RawVeil, а провайдер/сайт, и дальше искать надо не в конфигах.
#
#   sudo ./tools/rvlat.sh -i enp7s0 --config etc/presets/best-video.conf
#
set -u

IFACE=""
CONFIG="etc/presets/best.conf"
RUNS=5
URLS=(
    "https://www.google.com/generate_204"
    "https://www.cloudflare.com/cdn-cgi/trace"
    "https://github.com/"
    "https://www.youtube.com/"
)

usage() {
    cat <<EOF
usage: $0 [-i iface] [-c config] [-n runs]
  -i iface   interface for the raw sender (required with most configs)
  -c config  config to start (default $CONFIG)
  -n runs    requests per URL (default $RUNS)
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        -i|--interface) shift; IFACE=${1:-} ;;
        -c|--config) shift; CONFIG=${1:-} ;;
        -n|--runs) shift; RUNS=${1:-5} ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage; exit 2 ;;
    esac
    shift
done

BIN="./build/rawveil"
[ -x "$BIN" ] || { echo "build first: make" >&2; exit 1; }
[ "$(id -u)" = "0" ] || { echo "run as root (sudo $0 ...)" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

median() {
    sort -n | awk '{a[NR]=$1} END{if (NR==0) {print "n/a"; exit} print a[int((NR+1)/2)]}'
}

# $1 = tag; prints "tag ttfb_ms connect_ms" medians over all URLs
measure() {
    local tag=$1
    : >"$tmp/$tag"
    local url i
    for url in "${URLS[@]}"; do
        for i in $(seq "$RUNS"); do
            curl -o /dev/null -s --max-time 10 \
                 -w '%{time_starttransfer} %{time_connect}\n' "$url" \
                 >>"$tmp/$tag" 2>/dev/null || true
        done
    done
    if [ ! -s "$tmp/$tag" ]; then
        echo "$tag n/a n/a"
        return
    fi
    local ttfb conn
    ttfb=$(awk '{printf "%.0f\n", $1*1000}' "$tmp/$tag" | median)
    conn=$(awk '{printf "%.0f\n", $2*1000}' "$tmp/$tag" | median)
    echo "$tag $ttfb $conn"
}

echo "== RawVeil packet-path latency =="
"$BIN" off >/dev/null 2>&1 || true
sleep 1

read -r _ base_ttfb base_conn <<EOF
$(measure baseline)
EOF

start_args=(on --config "$CONFIG")
if [ -n "$IFACE" ]; then
    start_args+=(-i "$IFACE")
fi
if ! "$BIN" "${start_args[@]}" >"$tmp/start.log" 2>&1; then
    echo "daemon failed to start: see $tmp/start.log" >&2
    tail -5 "$tmp/start.log" >&2
    exit 1
fi
sleep 2

read -r _ on_ttfb on_conn <<EOF
$(measure with-rawveil)
EOF

"$BIN" off >/dev/null 2>&1 || true

printf '%-14s %10s %10s\n' "" "TTFB, ms" "connect, ms"
printf '%-14s %10s %10s\n' "baseline" "$base_ttfb" "$base_conn"
printf '%-14s %10s %10s\n' "with RawVeil" "$on_ttfb" "$on_conn"

if [ "$base_ttfb" != "n/a" ] && [ "$on_ttfb" != "n/a" ]; then
    awk -v b="$base_ttfb" -v o="$on_ttfb" -v bc="$base_conn" -v oc="$on_conn" \
        'BEGIN {
            printf "%-14s %+10.0f %+10.0f\n", "delta", o - b, oc - bc;
            d = (b > 0) ? (o - b) * 100 / b : 0;
            printf "\nRawVeil adds %+.0f%% to time-to-first-byte.\n", d;
            if (d < 10)
                print "Verdict: overhead is negligible (<10%). Slowness is NOT RawVeil.";
            else if (d < 35)
                print "Verdict: noticeable but normal for a userspace queue (<35%).";
            else
                print "Verdict: RawVeil is the bottleneck. Try a config without\n         data_escalate/capture, and/or set queue_packets lower.";
        }'
fi
