#!/usr/bin/env bash
# add-quicblock - copy a config and force browsers off QUIC (UDP/443) for it.
#
#   ./tools/add-quicblock.sh etc/best/tls-midsld-rev1-s3-fake0.conf
#   -> writes ...fake0.qb.conf next to the original (or into $PWD)
#
# Why: YouTube video streams over HTTP/3 first.  When UDP/443 is dropped (not
# rejected) the player waits for its QUIC timeout before falling back to TCP,
# which looks like "the page loads but the video never starts".  Blocking QUIC
# in the proxy makes the browser use TCP from the first byte.
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

if [ $# -lt 1 ]; then
    echo "usage: $0 <config.conf> [out.conf]" >&2
    exit 1
fi

src=$1
[ -f "$src" ] || { echo "no such config: $src" >&2; exit 1; }
out=${2:-}
if [ -z "$out" ]; then
    dir=$(dirname -- "$src")
    base=$(basename -- "$src" .conf)
    out="$dir/$base.qb.conf"
    if ! touch "$dir/.rv-write-test" 2>/dev/null; then
        out="$PWD/$base.qb.conf"
    else
        rm -f "$dir/.rv-write-test"
    fi
fi

if grep -q '^\[profile\.quic_block\]' "$src"; then
    echo "already has a [profile.quic_block] block: $src"
    exit 0
fi

cp "$src" "$out" || exit 1
{
    printf '\n# --- injected by tools/add-quicblock.sh ---\n'
    printf '# Force TCP: browsers stop trying HTTP/3, so video starts without the\n'
    printf '# QUIC handshake timeout.\n'
    printf '[profile.quic_block]\n'
    printf 'enabled = true\n'
    printf 'filter_proto = udp\n'
    printf 'filter_ports = 443\n'
    printf 'filter_l7 = quic_initial\n'
    printf 'strategy = quic_block\n'
    printf 'replace_original = false\n'
} >> "$out"

echo "written: $out"
echo "run:  sudo $ROOT/build/rawveil on --config '$out' --dns-doh"
