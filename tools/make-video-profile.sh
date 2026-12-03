#!/usr/bin/env bash
# make-video-profile - build "<config>.video.conf" from a working config.
#
#   ./tools/make-video-profile.sh etc/best/tls-midsld-rev1-s3-fake0.conf
#
# Adds exactly what YouTube video needs on top of a TLS-only config:
#   1) quic_block   - browsers stop waiting for a dead HTTP/3 handshake
#   2) data profile for googlevideo/ytimg/ggpht with data_escalate + capture,
#      so throttling after the handshake is detected and the window is cut
# The original file is not modified.
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

[ $# -ge 1 ] || { echo "usage: $0 <config.conf>" >&2; exit 1; }
src=$1
[ -f "$src" ] || { echo "no such config: $src" >&2; exit 1; }
dir=$(dirname -- "$src")
base=$(basename -- "$src" .conf)
out="$dir/$base.video.conf"
touch "$dir/.rv-w" 2>/dev/null || out="$PWD/$base.video.conf"
rm -f "$dir/.rv-w" 2>/dev/null || true

cp "$src" "$out" || exit 1
{
    printf '\n# --- injected by tools/make-video-profile.sh ---\n'
    if ! grep -q '^\[profile\.quic_block\]' "$src"; then
        printf '[profile.quic_block]\n'
        printf 'enabled = true\n'
        printf 'filter_proto = udp\n'
        printf 'filter_ports = 443\n'
        printf 'filter_l7 = quic_initial\n'
        printf 'strategy = quic_block\n'
        printf 'replace_original = false\n\n'
    fi
    if ! grep -q '^\[profile\.video_data\]' "$src"; then
        printf '# Video hosts: keep the flow captured after the handshake and cut\n'
        printf '# the window when the rate stays low (DPI throttling).\n'
        printf '[profile.video_data]\n'
        printf 'enabled = true\n'
        printf 'filter_proto = tcp\n'
        printf 'filter_ports = 443\n'
        printf 'filter_l7 = tls\n'
        printf 'filter_sni = googlevideo.com,ytimg.com,ggpht.com\n'
        printf 'strategy = multisplit\n'
        printf 'split_sni = midsld\n'
        printf 'split_reverse = true\n'
        printf 'segments = 3\n'
        printf 'desync_data_packets = 2\n'
        printf 'desync_data_bytes = 65536\n'
        printf 'wssize_min = 1200\n'
        printf 'wssize_max = 3600\n'
        printf 'data_escalate = true\n'
        printf 'data_slow_kbps = 300\n'
        printf 'data_min_bytes = 500000\n'
        printf 'replace_original = true\n'
        printf 'on_verified = capture\n'
        printf 'on_rst = next\n'
        printf 'on_timeout = bypass\n'
    fi
} >> "$out"

echo "written: $out"
echo "run:  sudo $ROOT/build/rawveil on --config '$out' --dns-doh"
