#!/usr/bin/env bash
# gen-deep-matrix - expand the best split from etc/matrix-ws with the three
# dimensions that were missing there.
#
#   ./tools/gen-deep-matrix.sh
#   sudo ./tools/rvbench.sh -i enp7s0 --only matrix-deep -j 3 --baseline
#
# База: split_sni = midsld, segments = 3, split_reverse = 1 — лучший результат
# в прогоне matrix-ws (29/35).  Дальше три булевы оси:
#   f: вторая стадия fakedsplit (next_on_fail = m_fake)
#   d: десинк первых пакетов данных (desync_data_packets = 2)
#   x: исключить googleapis.com/gvt1.com из обработки (filter_sni_exclude)
# Ось x отвечает на вопрос "googleapis таймаутит из-за нас или из-за сети".
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
OUT="${RV_DEEP_DIR:-$ROOT/etc/matrix-deep}"

mkdir -p "$OUT" 2>/dev/null || true
if [ ! -w "$OUT" ]; then
    exec sudo -- "$0" "$@"
fi
rm -rf "$OUT"
mkdir -p "$OUT"

GLOBAL='[global]
interface = auto
tx_mark = 0x5256
auto_ttl = true
queue_num = 200
log_level = info
'

XG="googleapis.com,gvt1.com"

n=0
for f in 0 1; do
  for d in 0 1; do
    for x in 0 1; do
      name="deep-midsld-s3-f${f}-d${d}-x${x}"
      {
        printf '%s\n' "$GLOBAL"
        printf '[profile.m_split]\nenabled = true\nfilter_proto = tcp\n'
        printf 'filter_ports = 443\nfilter_l7 = tls\nstrategy = multisplit\n'
        printf 'split_sni = midsld\nsegments = 3\nsplit_reverse = 1\n'
        printf 'replace_original = true\n'
        [ "$d" = 1 ] && printf 'desync_data_packets = 2\ndesync_data_bytes = 65536\n'
        [ "$x" = 1 ] && printf 'filter_sni_exclude = %s\n' "$XG"
        printf 'on_verified = bypass\non_rst = next\non_timeout = bypass\n'
        [ "$f" = 1 ] && printf 'next_on_fail = m_fake\n'
        if [ "$f" = 1 ]; then
          printf '\n[profile.m_fake]\nenabled = true\nfilter_proto = tcp\n'
          printf 'filter_ports = 443\nfilter_l7 = tls\nstrategy = fakedsplit\n'
          printf 'segments = 3\nfake_count = 2\nfake_ttl = 4\n'
          printf 'fake_sni = www.wikipedia.org\nreplace_original = true\n'
          printf 'on_verified = bypass\non_rst = bypass\non_timeout = bypass\n'
        fi
      } >"$OUT/$name.conf"
      n=$((n + 1))
    done
  done
done

# Видео: тот же сплит + окно 4..8 + QUIC заблокирован, googleapis не трогаем.
for f in 0 1; do
  name="deepq-f${f}-ws4-8-x1-qb"
  {
    printf '%s\n' "$GLOBAL"
    printf '[profile.m_split]\nenabled = true\nfilter_proto = tcp\n'
    printf 'filter_ports = 443\nfilter_l7 = tls\nstrategy = multisplit\n'
    printf 'split_sni = midsld\nsegments = 3\nsplit_reverse = 1\n'
    printf 'wssize_min = 4\nwssize_max = 8\nreplace_original = true\n'
    printf 'filter_sni_exclude = %s\n' "$XG"
    printf 'on_verified = bypass\non_rst = next\non_timeout = bypass\n'
    [ "$f" = 1 ] && printf 'next_on_fail = m_fake\n'
    if [ "$f" = 1 ]; then
      printf '\n[profile.m_fake]\nenabled = true\nfilter_proto = tcp\n'
      printf 'filter_ports = 443\nfilter_l7 = tls\nstrategy = fakedsplit\n'
      printf 'segments = 3\nfake_count = 2\nfake_ttl = 4\n'
      printf 'fake_sni = www.wikipedia.org\nreplace_original = true\n'
      printf 'on_verified = bypass\non_rst = bypass\non_timeout = bypass\n'
    fi
    printf '\n[profile.quic_block]\nenabled = true\nfilter_proto = udp\n'
    printf 'filter_ports = 443\nfilter_l7 = quic_initial\n'
    printf 'strategy = quic_block\nreplace_original = false\n'
  } >"$OUT/$name.conf"
  n=$((n + 1))
done

printf 'generated %d configs in %s\n' "$n" "$OUT"
