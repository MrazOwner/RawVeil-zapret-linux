#!/usr/bin/env bash
# gen-video-matrix - build ~24 video-focused configs from a working base.
#
#   ./tools/gen-video-matrix.sh [base.conf]
#
# Every generated file = base config + exactly one hypothesis about why
# YouTube video does not play.  Output goes to etc/video/.
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
OUT="$ROOT/etc/video"
base=${1:-}
if [ -z "$base" ]; then
    base=$(ls "$ROOT"/etc/best/*.conf 2>/dev/null | head -1)
fi
[ -n "$base" ] && [ -f "$base" ] || { echo "no base config (pass one)" >&2; exit 1; }
mkdir -p "$OUT" 2>/dev/null || { echo "cannot create $OUT" >&2; exit 1; }

QUIC_BLOCK='[profile.v_quic_block]
enabled = true
filter_proto = udp
filter_ports = 443
filter_l7 = quic_initial
strategy = quic_block
replace_original = false'

QUIC_HELP='[profile.v_quic_help]
enabled = true
filter_proto = udp
filter_ports = 443
filter_l7 = quic_initial
strategy = quic_crypto_split
quic_crypto_split_sni = true
quic_crypto_reverse = true
fake_quic_initial = true
fake_quic_repeats = 3
quic_dcid_rotate = true
quic_ttl = 4
replace_original = true
on_verified = bypass'

QUIC_FRAG='[profile.v_quic_frag]
enabled = true
filter_proto = udp
filter_ports = 443
filter_l7 = quic_initial
strategy = quic_fragment
frag_pos = 24
frag_reverse = true
quic_ttl = 3
replace_original = true'

video_profile() {
    local name=$1 split_pos=$2 segs=$3 rev=$4 extra=$5
    cp "$base" "$OUT/$name.conf" || return 1
    {
        printf '\n[profile.v_video_%s]\n' "$name"
        printf 'enabled = true\nfilter_proto = tcp\nfilter_ports = 443\n'
        printf 'filter_l7 = tls\n'
        printf 'filter_sni = googlevideo.com,ytimg.com,ggpht.com\n'
        printf 'strategy = multisplit\n'
        if [ -n "$split_pos" ]; then printf 'split_sni = %s\n' "$split_pos"; fi
        printf 'segments = %s\nsplit_reverse = %s\nreplace_original = true\n' "$segs" "$rev"
        [ -n "$extra" ] && printf '%s\n' "$extra"
    } >> "$OUT/$name.conf"
}

n=0
add() { printf '%s\n' "$2" >> "$OUT/$1.conf"; n=$((n + 1)); }

# 1-3: QUIC handling only
cp "$base" "$OUT/v01-base.conf"; n=$((n + 1))
cp "$base" "$OUT/v02-quic-block.conf"; add v02-quic-block "$QUIC_BLOCK"
cp "$base" "$OUT/v03-quic-help.conf"; add v03-quic-help "$QUIC_HELP"
cp "$base" "$OUT/v04-quic-frag.conf"; add v04-quic-frag "$QUIC_FRAG"

# 5-10: data-phase capture with different thresholds
for t in 100 300 600; do
    for mb in 200000 500000; do
        name="v05-datacap-$t-$mb"
        video_profile "$name" midsld 3 true "data_escalate = true
data_slow_kbps = $t
data_min_bytes = $mb
on_verified = capture"
        n=$((n + 1))
    done
done

# 11-13: data phase plus QUIC blocked
for p in 1 2 3; do
    name="v11-desync-$p-qb"
    video_profile "$name" midsld 3 true "desync_data_packets = $p
desync_data_bytes = 65536
wssize_min = 1200
wssize_max = 3600
on_verified = capture"
    add "$name" "$QUIC_BLOCK"
    n=$((n + 1))
    mv "$OUT/$name.conf" "$OUT/$name.conf.tmp" && cat "$OUT/$name.conf.tmp" > "$OUT/$name.conf" && rm -f "$OUT/$name.conf.tmp"
done

# 14-15: wssize extremes
video_profile v14-wssize-tight midsld 3 true "wssize_min = 1200
wssize_max = 1500
on_verified = capture"
n=$((n + 1))
video_profile v15-wssize-wide midsld 3 true "wssize_min = 3000
wssize_max = 65535
on_verified = capture"
n=$((n + 1))

# 16-21: split positions/orders for the video hosts
video_profile v16-pos1-s2 no 2 false "";              n=$((n + 1))
video_profile v17-pos1-s2-rev no 2 true "";           n=$((n + 1))
video_profile v18-middle-s2 true 2 true "";           n=$((n + 1))
video_profile v19-sni-mid-s3 true 3 true "";          n=$((n + 1))
video_profile v20-midsld-s2 true 2 false "";          n=$((n + 1))
video_profile v21-midsld-s4 true 4 true "";           n=$((n + 1))

# 22-24: fake-based video profile
video_profile v22-video-fake midsld 3 true "strategy = fakedsplit
fake_count = 2
fake_ttl = 4
fake_sni = www.wikipedia.org"; n=$((n + 1))
video_profile v23-video-fake-qb midsld 3 true "strategy = fakedsplit
fake_count = 2
fake_ttl = 4
fake_sni = www.wikipedia.org"; add v23-video-fake-qb "$QUIC_BLOCK"; n=$((n + 1))
video_profile v24-video-seqovl midsld 2 true "seqovl = 652"; n=$((n + 1))

echo "generated $n configs in etc/video (base: $base)"
