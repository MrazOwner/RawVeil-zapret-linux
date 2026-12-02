#!/usr/bin/env bash
# gen-matrix - generate a matrix of split configs into etc/matrix/.
#
#   ./tools/gen-matrix.sh            # 32 configs
#   sudo ./tools/rvbench.sh --baseline --save-best --dns-doh
#
# Each file differs in exactly one dimension, so after one rvbench run you can
# see which dimension actually matters on your provider.
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
OUT="${RV_MATRIX_DIR:-$ROOT/etc/matrix}"
VAR="${RV_VARIANTS_DIR:-$ROOT/etc/variants}"

# Files may belong to root after a previous sudo run of rvbench.
mkdir -p "$VAR"
if [ -d "$OUT" ] && [ ! -w "$OUT" ]; then
    exec sudo -- "$0" "$@"   # re-exec under sudo
fi
rm -rf "$OUT"
mkdir -p "$OUT"

n=0
for pos in p1 p2 middle midsld; do
  for rev in 0 1; do
    for seg in 2 3; do
      for fake in 0 1; do
        name="tls-${pos}-rev${rev}-s${seg}-fake${fake}"
        f="$OUT/$name.conf"
        {
          printf '[global]\ninterface = auto\ntx_mark = 0x5256\nauto_ttl = true\nqueue_num = 200\nlog_level = info\n\n'
          printf '[profile.m_split]\nenabled = true\nfilter_proto = tcp\nfilter_ports = 443\nfilter_l7 = tls\nstrategy = multisplit\n'
          case "$pos" in
            p1) printf 'split_pos = 1\n' ;;
            p2) printf 'split_pos = 2\n' ;;
            middle) printf 'split_sni = middle\n' ;;
            midsld) printf 'split_sni = midsld\n' ;;
          esac
          printf 'segments = %s\nsplit_reverse = %s\nreplace_original = true\non_verified = bypass\non_rst = next\non_timeout = bypass\n' "$seg" "$rev"
          [ "$fake" = 1 ] && printf 'next_on_fail = m_fake\n'
          if [ "$fake" = 1 ]; then
            printf '\n[profile.m_fake]\nenabled = true\nfilter_proto = tcp\nfilter_ports = 443\nfilter_l7 = tls\nstrategy = fakedsplit\nsegments = %s\nfake_count = 2\nfake_ttl = 4\nfake_sni = www.wikipedia.org\nreplace_original = true\non_verified = bypass\non_rst = bypass\non_timeout = bypass\n' "$seg"
          fi
        } > "$f"
        n=$((n + 1))
      done
    done
  done
done

# Two variants that force TCP by blocking QUIC (useful when QUIC is broken).
for pos in middle p1; do
  f="$OUT/tcp-${pos}-quicblock.conf"
  {
    printf '[global]\ninterface = auto\ntx_mark = 0x5256\nauto_ttl = true\nqueue_num = 200\nlog_level = info\n\n'
    printf '[profile.m_split]\nenabled = true\nfilter_proto = tcp\nfilter_ports = 443\nfilter_l7 = tls\nstrategy = multisplit\n'
    if [ "$pos" = p1 ]; then printf 'split_pos = 1\n'; else printf 'split_sni = middle\n'; fi
    printf 'segments = 2\nreplace_original = true\non_verified = bypass\non_rst = next\non_timeout = bypass\n\n'
    printf '[profile.quic_block]\nenabled = true\nfilter_proto = udp\nfilter_ports = 443\nfilter_l7 = quic_initial\nstrategy = quic_block\nreplace_original = false\n'
  } > "$f"
  n=$((n + 1))
done


# Two video-focused variants.  YouTube pages load but the stream does not:
# either googlevideo is throttled after the handshake, or QUIC is broken and
# the fallback is slow.  One config attacks each theory.
cat > "$OUT/video-data-escalate.conf" <<'CONF'
[global]
interface = auto
tx_mark = 0x5256
auto_ttl = true
queue_num = 200
log_level = info

[profile.video]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
filter_sni = googlevideo.com,ytimg.com,ggpht.com
strategy = multisplit
split_sni = midsld
split_reverse = true
segments = 3
replace_original = true
data_escalate = true
data_slow_kbps = 200
data_min_bytes = 500000
on_verified = capture
on_rst = next
on_timeout = bypass

[profile.video_fake]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
filter_sni = googlevideo.com,ytimg.com,ggpht.com
strategy = fakedsplit
split_sni = midsld
segments = 3
fake_count = 2
fake_ttl = 4
fake_sni = www.wikipedia.org
replace_original = true
on_verified = bypass
on_rst = bypass
on_timeout = bypass
CONF

cat > "$OUT/video-quicblock.conf" <<'CONF'
[global]
interface = auto
tx_mark = 0x5256
auto_ttl = true
queue_num = 200
log_level = info

[profile.tls_generic]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = multisplit
split_sni = midsld
split_reverse = true
segments = 3
replace_original = true
on_verified = bypass
on_rst = next
on_timeout = bypass

[profile.quic_block]
enabled = true
filter_proto = udp
filter_ports = 443
filter_l7 = quic_initial
strategy = quic_block
replace_original = false
CONF

n=$((n + 2))

# ----------------------------------------------------------------
# Variations of the winning architecture:
#   split_sni = midsld, split_reverse = 1, segments = 3
# Each file adds exactly one extra lever, so the ranking shows which one
# actually helps (especially for the video stream, which lives on
# *.googlevideo.com and is a long-lived flow).
# ----------------------------------------------------------------
adv_base() {
    cat <<'CONF'
[global]
interface = auto
tx_mark = 0x5256
auto_ttl = true
queue_num = 200
log_level = info

[profile.tls_main]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = multisplit
split_sni = midsld
split_reverse = true
segments = 3
replace_original = true
on_verified = bypass
on_rst = next
on_timeout = bypass
CONF
}

# 1. data-phase escalation on the main profile (throttling hypothesis)
{
    adv_base | sed 's/^on_verified = bypass$/data_escalate = true\ndata_slow_kbps = 100\ndata_min_bytes = 300000\non_verified = capture/'
} > "$VAR/tls-midsld-rev1-s3-datacap.conf"

# 2. video hosts get their own profile with data-phase desync
{
    adv_base
    cat <<'CONF'

[profile.video]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
filter_sni = googlevideo.com,ytimg.com,ggpht.com
strategy = multisplit
split_sni = midsld
split_reverse = true
segments = 3
desync_data_packets = 2
desync_data_bytes = 65536
wssize_min = 1200
wssize_max = 3600
replace_original = true
on_verified = capture
on_rst = next
on_timeout = bypass
CONF
} > "$VAR/tls-midsld-rev1-s3-video-desync.conf"

# 3. force TCP: block QUIC (broken-QUIC hypothesis)
{
    adv_base
    cat <<'CONF'

[profile.quic_block]
enabled = true
filter_proto = udp
filter_ports = 443
filter_l7 = quic_initial
strategy = quic_block
replace_original = false
CONF
} > "$VAR/tls-midsld-rev1-s3-quicblock.conf"

# 4. leave Cloudflare/CDN hosts untouched
{
    adv_base | sed 's/^replace_original = true$/filter_sni_exclude = discord.gg,discord.com,cloudflare.com,sndcdn.com,soundcloud.com,fastly.net\nreplace_original = true/'
    cat <<'CONF'

[profile.cf_passthrough]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
filter_sni = discord.gg,discord.com,cloudflare.com,sndcdn.com,soundcloud.com,fastly.net
strategy = none
replace_original = true
on_verified = bypass
on_rst = bypass
on_timeout = bypass
CONF
} > "$VAR/tls-midsld-rev1-s3-excl-cf.conf"

# 5. four segments instead of three
{
    adv_base | sed 's/^segments = 3$/segments = 4/'
} > "$VAR/tls-midsld-rev1-s4.conf"

# 6. same architecture, no reverse (control for the 3s stall)
{
    adv_base | sed 's/^split_reverse = true$/split_reverse = false/'
} > "$VAR/tls-midsld-rev0-s3.conf"

n=$((n + 6))

# 7. small delay between segments
{
    adv_base | sed 's/^segments = 3$/segments = 3\nsplit_jitter_us = 150/'
} > "$VAR/tls-midsld-rev1-s3-jitter.conf"

# 8. winning architecture plus a fake-split fallback stage
{
    adv_base | sed 's/^on_timeout = bypass$/on_timeout = bypass\nnext_on_fail = tls_fake\n/'
    cat <<'CONF'

[profile.tls_fake]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = fakedsplit
split_sni = midsld
split_reverse = true
segments = 3
fake_count = 2
fake_ttl = 4
fake_sni = www.wikipedia.org
replace_original = true
on_verified = bypass
on_rst = bypass
on_timeout = bypass
CONF
} > "$VAR/tls-midsld-rev1-s3-fake.conf"

# 9. fakes interleaved between the split segments
{
    adv_base | sed 's/^on_timeout = bypass$/on_timeout = bypass\nnext_on_fail = tls_fake\n/'
    cat <<'CONF'

[profile.tls_fake]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = fakedsplit
split_sni = midsld
split_reverse = true
segments = 3
fake_count = 2
fake_ttl = 4
fake_sni = www.wikipedia.org
fake_order = interleave
replace_original = true
on_verified = bypass
on_rst = bypass
on_timeout = bypass
CONF
} > "$VAR/tls-midsld-rev1-s3-fake-interleave.conf"

# 10. rotating fake SNI picked from real RX feedback
{
    adv_base | sed 's/^on_timeout = bypass$/on_timeout = bypass\nnext_on_fail = tls_fake\n/'
    cat <<'CONF'

[profile.tls_fake]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = fakedsplit
split_sni = midsld
split_reverse = true
segments = 3
fake_count = 2
fake_ttl = 4
fake_sni_auto = true
replace_original = true
on_verified = bypass
on_rst = bypass
on_timeout = bypass
CONF
} > "$VAR/tls-midsld-rev1-s3-fake-auto.conf"

# 11. control: cut in the middle of the SNI instead of the second-level domain
{
    adv_base | sed 's/^split_sni = midsld$/split_sni = middle/'
} > "$VAR/tls-sni-mid-rev1-s3.conf"

# 12. sequence-overlap fallback instead of a fake
{
    adv_base | sed 's/^on_timeout = bypass$/on_timeout = bypass\nnext_on_fail = tls_seqovl\n/'
    cat <<'CONF'

[profile.tls_seqovl]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = multisplit
split_pos = 1
segments = 2
split_reverse = true
seqovl = 652
replace_original = true
on_verified = bypass
on_rst = bypass
on_timeout = bypass
CONF
} > "$VAR/tls-midsld-rev1-s3-seqovl.conf"

n=$((n + 6))
echo "generated $((n - 12)) configs in etc/matrix"
echo "generated 12 variant configs in etc/variants"
