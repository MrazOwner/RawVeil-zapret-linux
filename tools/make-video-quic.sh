#!/usr/bin/env bash
# make-video-quic - "<config>.quic.conf": keep QUIC ENABLED and help it work.
#
#   ./tools/make-video-quic.sh <config.conf> [out.conf]
#
# The opposite of make-video-profile.sh: instead of blocking HTTP/3 we split
# the Initial's CRYPTO frame (which carries the SNI), reverse the two halves,
# add a decoy Initial with a low TTL and rotate the DCID.  Use it when the
# hypothesis is "QUIC is throttled, not blocked".
#
# The SNI inside a QUIC Initial is encrypted, so this profile cannot be limited
# to youtube by hostname - it applies to every QUIC flow.
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
[ $# -ge 1 ] || { echo "usage: $0 <config.conf> [out.conf]" >&2; exit 1; }
src=$1
[ -f "$src" ] || { echo "no such config: $src" >&2; exit 1; }

base=$(basename -- "$src" .conf)
out=${2:-}
if [ -z "$out" ]; then
    out="$(dirname -- "$src")/$base.quic.conf"
fi
if ! touch "$out" 2>/dev/null; then
    out="$PWD/$base.quic.conf"
    touch "$out" || exit 1
fi

cp "$src" "$out" || exit 1
{
    printf '\n# --- injected by tools/make-video-quic.sh ---\n'
    printf '[profile.quic_help]\n'
    printf 'enabled = true\n'
    printf 'filter_proto = udp\n'
    printf 'filter_ports = 443\n'
    printf 'filter_l7 = quic_initial\n'
    printf 'strategy = quic_crypto_split\n'
    printf 'quic_crypto_split_sni = true\n'
    printf 'quic_crypto_reverse = true\n'
    printf 'fake_quic_initial = true\n'
    printf 'fake_quic_repeats = 3\n'
    printf 'quic_dcid_rotate = true\n'
    printf 'quic_ttl = 4\n'
    printf 'replace_original = true\n'
    printf 'on_verified = bypass\n'
    printf 'on_rst = next\n'
    printf 'on_timeout = bypass\n'
} >> "$out"
echo "written: $out"
echo "run:  sudo $ROOT/build/rawveil on --config '$out' --dns-doh"
