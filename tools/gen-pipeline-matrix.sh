#!/usr/bin/env bash
# gen-pipeline-matrix - configs that use [pipeline.*] with inline steps and blobs.
#
#   ./tools/gen-pipeline-matrix.sh
#   sudo ./tools/rvbench.sh -i enp7s0 --only matrix-pipeline -j 3 --baseline
#
# Каждый файл — рабочая комбинация из существующих действий: пайплайн
# выполняет шаги по порядку на одном пакете (фейки, затем разрез), плюс
# отдельный профиль для QUIC.
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
OUT="${RV_PIPE_DIR:-$ROOT/etc/matrix-pipeline}"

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

PROFILES='[profile.m_midsld]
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
on_rst = bypass
on_timeout = bypass

[profile.m_pos2]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
lists = ../lists/broad.txt
strategy = multisplit
split_pos = 2
segments = 2
seqovl = 652
replace_original = true
on_verified = bypass
on_rst = bypass
on_timeout = bypass

[profile.m_seqovl_sni]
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
seqovl_sni = www.google.com
fake_ttl = 4
replace_original = true
on_verified = bypass
on_rst = bypass
on_timeout = bypass

[profile.q_block]
enabled = true
filter_proto = udp
filter_ports = 443
filter_l7 = quic_initial
lists = ../lists/broad.txt
strategy = quic_block
replace_original = false
'

n=0
emit() { # emit <name> <pipeline steps>
    {
        printf '%s\n' "$GLOBAL"
        printf '%s\n' "$PROFILES"
        printf '[pipeline.web]\nfilter_proto = tcp\nfilter_ports = 443\n'
        printf 'filter_l7 = tls\nlists = ../lists/broad.txt\n'
        printf '%s\n' "$2"
    } >"$OUT/$1.conf"
    n=$((n + 1))
}

# 1-3: fake step (разные блобы) -> разрез midsld
emit pl01-fake-zero4-6 "$(printf 'step = fake:blob=zero4:count=6:ttl=4:ip_id=zero\nstep = m_midsld')"
emit pl02-fake-zero4-11 "$(printf 'step = fake:blob=zero4:count=11:ttl=3\nstep = m_midsld')"
emit pl03-fake-tlshdr-6 "$(printf 'step = fake:blob=tls_hdr:count=6:ttl=4\nstep = m_midsld')"

# 4-5: разрез pos2 как control и с фейком
emit pl04-pos2-control "$(printf 'step = m_pos2')"
emit pl05-fake-zero4-pos2 "$(printf 'step = fake:blob=zero4:count=6:ttl=4\nstep = m_pos2')"

# 6-7: decoy SNI в перекрытии
emit pl06-seqovl-sni "$(printf 'step = m_seqovl_sni')"
emit pl07-fake-seqovl-sni "$(printf 'step = fake:blob=zero4:count=4:ttl=4\nstep = m_seqovl_sni')"

# 8: control без фейков
emit pl08-midsld-control "$(printf 'step = m_midsld')"

# 9: три шага
emit pl09-three-steps "$(printf 'step = fake:blob=zero4:count=4:ttl=4\nstep = m_pos2\nstep = m_midsld')"

# 10: инлайн-разрез + pattern (без профиля)
emit pl10-inline-split-pattern "$(printf 'step = split:pos=2:seqovl=652:pattern=google_ch\nstep = m_midsld')"

printf 'generated %d configs in %s\n' "$n" "$OUT"
