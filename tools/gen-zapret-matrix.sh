#!/usr/bin/env bash
# gen-zapret-matrix - конфиги в стиле zapret-профилей, но на наших ключах.
#
#   ./tools/gen-zapret-matrix.sh
#   sudo ./tools/rvbench.sh -i enp7s0 --only matrix-zapret -j 3 --baseline
#
# Каждый файл отличается одной-двумя переменными, чтобы после прогона было
# видно, что именно даёт эффект: ip_id=zero, tcp_ts, blob, seqovl, udplen.
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
OUT="${RV_ZA_DIR:-$ROOT/etc/matrix-zapret}"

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

# общий «zapret-обвес» для TCP-фейков
tcp_bells() {
    printf 'ip_id = zero\n'
    printf 'fake_ts_offset = -600000\n'
}

n=0
emit() { # emit <file> <body>
    printf '%s\n' "$GLOBAL" >"$OUT/$1"
    printf '%s\n' "$2" >>"$OUT/$1"
    n=$((n + 1))
}

# 1) Youtube-ish multisplit + seqovl + zero-blob + ip_id/ts
emit z01-yt-msplit-z4.conf "[profile.m_split]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
lists = ../lists/broad.txt
strategy = multisplit
split_sni = midsld
segments = 3
split_reverse = 1
seqovl = 600
replace_original = true
on_verified = bypass
on_rst = next
on_timeout = bypass"

# 2) то же + ip_id/ts (проверяем именно вклад этих двух)
emit z02-yt-msplit-z4-ipid.conf "[profile.m_split]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
lists = ../lists/broad.txt
strategy = multisplit
split_sni = midsld
segments = 3
split_reverse = 1
seqovl = 600
$(tcp_bells)
replace_original = true
on_verified = bypass"

# 3) fake с zero4-блобом и пачкой повторов (как fake:blob=zero4:repeats=11)
emit z03-yt-fake-zero4.conf "[profile.m_fake]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
lists = ../lists/broad.txt
strategy = fake
fake_blob = zero4
fake_count = 11
fake_ttl = 4
fake_len = 4
$(tcp_bells)
replace_original = true
on_verified = bypass"

# 4) fake с TLS-заголовком вместо нулей
emit z04-yt-fake-tls.conf "[profile.m_fake]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
lists = ../lists/broad.txt
strategy = fake
fake_blob = tls_hdr
fake_count = 6
fake_ttl = 4
$(tcp_bells)
replace_original = true
on_verified = bypass"

# 5) fakedsplit + zero4 + ip_id/ts
emit z05-yt-fakedsplit-zero4.conf "[profile.m_split]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
lists = ../lists/broad.txt
strategy = fakedsplit
split_sni = midsld
segments = 2
fake_count = 4
fake_blob = zero4
fake_ttl = 4
$(tcp_bells)
replace_original = true
on_verified = bypass"

# 6) домен-безопасный: те же трюки, но googleapis не трогаем
emit z06-yt-exclude-googleapis.conf "[profile.m_split]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
lists = ../lists/broad.txt
filter_sni_exclude = googleapis.com,gvt1.com
strategy = multisplit
split_sni = midsld
segments = 3
split_reverse = 1
$(tcp_bells)
replace_original = true
on_verified = bypass"

# 7) QUIC: фейковый Initial + padding (zapret udplen)
emit z07-quic-fake-pad.conf "[profile.q]
enabled = true
filter_proto = udp
filter_ports = 443
filter_l7 = quic_initial
lists = ../lists/broad.txt
strategy = fake_quic_initial
fake_quic_repeats = 4
udp_pad_min = 1200
udp_pad_max = 1300
replace_original = false"

# 8) QUIC: блокировка с VN (наш надёжный вариант для видео)
emit z08-quic-block.conf "[profile.q]
enabled = true
filter_proto = udp
filter_ports = 443
filter_l7 = quic_initial
lists = ../lists/broad.txt
strategy = quic_block
replace_original = false"

# 9) Discord voice: НЕ трогаем (только сужаем область) — проверка, что голос
#    работает лучше без вмешательства, чем с ним.
emit z09-discord-voice-passthrough.conf "[profile.voice]
enabled = true
filter_proto = udp
filter_ports = 19294-19344,50000-50100
filter_l7 = stun
lists = ../lists/discord.txt
strategy = none
replace_original = false"

# 10) всё вместе: split + ip_id/ts + QUIC-блок для видео-сценария
emit z10-video-combo.conf "[profile.m_split]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
lists = ../lists/broad.txt
strategy = multisplit
split_sni = midsld
segments = 3
split_reverse = 1
seqovl = 600
$(tcp_bells)
replace_original = true
on_verified = bypass

[profile.q]
enabled = true
filter_proto = udp
filter_ports = 443
filter_l7 = quic_initial
lists = ../lists/broad.txt
strategy = quic_block
replace_original = false"

printf 'generated %d configs in %s\n' "$n" "$OUT"
