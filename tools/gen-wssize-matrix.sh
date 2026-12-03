#!/usr/bin/env bash
# gen-wssize-matrix - matrix of split configs with the zapret-style tiny TCP
# window (--wssize 4..8), ready for rvbench.
#
#   ./tools/gen-wssize-matrix.sh
#   sudo ./tools/rvbench.sh -i enp7s0 --only matrix-ws -j 3
#
# Идея: крошечное окно заставляет сервер резать ответ на мелкие сегменты, и DPI
# не видит целиком TLS-запись/заголовок.  Каждый конфиг отличается одной
# переменной, чтобы после одного прогона было видно, что именно работает.
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
OUT="${RV_WS_DIR:-$ROOT/etc/matrix-ws}"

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

# split_pos_line <pos>
split_pos_line() {
    case "$1" in
        p1)    printf 'split_pos = 1\n' ;;
        p2)    printf 'split_pos = 2\n' ;;
        middle) printf 'split_sni = middle\n' ;;
        midsld) printf 'split_sni = midsld\n' ;;
    esac
}

n=0
for pos in p1 p2 middle midsld; do
    for seg in 2 3; do
        # control: exactly the same split, no window trick
        f="$OUT/ctl-$pos-s$seg.conf"
        {
            printf '%s\n' "$GLOBAL"
            printf '[profile.m_split]\nenabled = true\nfilter_proto = tcp\n'
            printf 'filter_ports = 443\nfilter_l7 = tls\nstrategy = multisplit\n'
            split_pos_line "$pos"
            printf 'segments = %s\nsplit_reverse = 1\nreplace_original = true\n' "$seg"
            printf 'on_verified = bypass\non_rst = next\non_timeout = bypass\n'
        } >"$f"
        n=$((n + 1))

        # zapret-style tiny window range 4..8
        f="$OUT/ws-$pos-s$seg-r1-ws4-8.conf"
        {
            printf '%s\n' "$GLOBAL"
            printf '[profile.m_split]\nenabled = true\nfilter_proto = tcp\n'
            printf 'filter_ports = 443\nfilter_l7 = tls\nstrategy = multisplit\n'
            split_pos_line "$pos"
            printf 'segments = %s\nsplit_reverse = 1\nreplace_original = true\n' "$seg"
            printf 'wssize_min = 4\nwssize_max = 8\n'
            printf 'on_verified = bypass\non_rst = next\non_timeout = bypass\n'
        } >"$f"
        n=$((n + 1))
    done
done

# fixed window values, in case the range is too random on some providers
for ws in 4 8; do
    for pos in middle midsld; do
        f="$OUT/ws-$pos-s2-fix$ws.conf"
        {
            printf '%s\n' "$GLOBAL"
            printf '[profile.m_split]\nenabled = true\nfilter_proto = tcp\n'
            printf 'filter_ports = 443\nfilter_l7 = tls\nstrategy = multisplit\n'
            split_pos_line "$pos"
            printf 'segments = 2\nsplit_reverse = 1\nreplace_original = true\n'
            printf 'wssize = %s\n' "$ws"
            printf 'on_verified = bypass\non_rst = next\non_timeout = bypass\n'
        } >"$f"
        n=$((n + 1))
    done
done

# video oriented: force TCP (QUIC blocked) + tiny window
for pos in middle midsld; do
    f="$OUT/wsq-$pos-s2-ws4-8-qb.conf"
    {
        printf '%s\n' "$GLOBAL"
        printf '[profile.m_split]\nenabled = true\nfilter_proto = tcp\n'
        printf 'filter_ports = 443\nfilter_l7 = tls\nstrategy = multisplit\n'
        split_pos_line "$pos"
        printf 'segments = 2\nsplit_reverse = 1\nreplace_original = true\n'
        printf 'wssize_min = 4\nwssize_max = 8\n'
        printf 'on_verified = bypass\non_rst = next\non_timeout = bypass\n\n'
        printf '[profile.quic_block]\nenabled = true\nfilter_proto = udp\n'
        printf 'filter_ports = 443\nfilter_l7 = quic_initial\n'
        printf 'strategy = quic_block\nreplace_original = false\n'
    } >"$f"
    n=$((n + 1))
done

printf 'generated %d configs in %s\n' "$n" "$OUT"
