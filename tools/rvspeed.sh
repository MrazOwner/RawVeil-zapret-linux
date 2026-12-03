#!/usr/bin/env bash
# rvspeed - measure real download throughput through the current setup.
#
#   ./tools/rvspeed.sh                  # 3 runs per URL, current state
#   ./tools/rvspeed.sh --runs 5
#   ./tools/rvspeed.sh --url https://.../50MB.bin
#
# Run it twice: with the daemon stopped (baseline) and with the daemon +
# config running.  The numbers tell whether RawVeil's data phase helps, hurts,
# or whether the network itself is throttled.
set -u
RUNS=3
URLS=(
  "https://speed.cloudflare.com/__down?bytes=10000000"
  "https://proof.ovh.net/files/10Mb.dat"
)

while [ $# -gt 0 ]; do
    case "$1" in
        --runs) shift; RUNS=${1:-3} ;;
        --url) shift; URLS=("${1:-}") ;;
        -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 1 ;;
    esac
    shift
 done 2>/dev/null || true

command -v curl >/dev/null || { echo "curl is required" >&2; exit 1; }

printf '%-58s %10s %10s %8s\n' "url" "MB/s" "Mbit/s" "http"
for url in "${URLS[@]}"; do
    for i in $(seq 1 "$RUNS"); do
        out=$(curl -sS -o /dev/null --max-time 20 \
              -w '%{speed_download} %{http_code}' "$url" 2>/dev/null) || true
        bps=${out%% *}
        code=${out##* }
        [ -z "$bps" ] && bps=0
        mbps=$(awk -v b="$bps" 'BEGIN{printf "%.2f", b/1000000}')
        mbits=$(awk -v b="$bps" 'BEGIN{printf "%.1f", b*8/1000000}')
        printf '%-58s %10s %10s %8s\n' "$(echo "$url" | cut -c1-56)" \
               "$mbps" "$mbits" "${code:-ERR}"
    done
done
echo
echo "hint: run once with 'sudo ./build/rawveil off', once with the config on"
