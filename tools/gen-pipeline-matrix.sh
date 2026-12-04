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

PROF_MIDSLD='[profile.m_midsld]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = multisplit
split_sni = midsld
segments = 3
split_reverse = 1
seqovl = 600
replace_original = true
on_verified = bypass
on_rst = bypass
on_timeout = bypass
'

PROF_POS2='[profile.m_pos2]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = multisplit
split_pos = 2
segments = 2
seqovl = 652
replace_original = true
on_verified = bypass
on_rst = bypass
on_timeout = bypass
'

PROF_SEQOVL='[profile.m_seqovl_sni]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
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
'

PROF_QBLOCK='[profile.q_block]
enabled = true
filter_proto = udp
filter_ports = 443
filter_l7 = quic_initial
lists = ../lists/broad.txt
strategy = quic_block
replace_original = false
'

n=0

# emit <name> "<extra profiles>" "<pipeline steps>"
#
# Only the profiles a pipeline actually references are written: a helper
# profile left in the file would also match on its own and shadow the pipeline.
emit() {
    {
        printf '%s\n' "$GLOBAL"
        [ -n "$2" ] && printf '%s\n' "$2"
        printf '[pipeline.web]\nfilter_proto = tcp\nfilter_ports = 443\n'
        printf 'filter_l7 = tls\nlists = ../lists/broad.txt\n'
        printf '%s\n' "$3"
        printf '\n'
        printf '%s\n' "$PROF_QBLOCK"
    } >"$OUT/$1.conf"
    n=$((n + 1))
}

# 1-3: fake step (разные блобы) -> разрез midsld
emit pl01-fake-zero4-6 "$PROF_MIDSLD" "$(printf 'step = fake:blob=zero4:count=6:ttl=4:ip_id=zero\nstep = m_midsld')"
emit pl02-fake-zero4-11 "$PROF_MIDSLD" "$(printf 'step = fake:blob=zero4:count=11:ttl=3\nstep = m_midsld')"
emit pl03-fake-tlshdr-6 "$PROF_MIDSLD" "$(printf 'step = fake:blob=tls_hdr:count=6:ttl=4\nstep = m_midsld')"

# 4-5: разрез pos2 как control и с фейком
emit pl04-pos2-control "$PROF_POS2" "$(printf 'step = m_pos2')"
emit pl05-fake-zero4-pos2 "$PROF_POS2" "$(printf 'step = fake:blob=zero4:count=6:ttl=4\nstep = m_pos2')"

# 6-7: decoy SNI в перекрытии
emit pl06-seqovl-sni "$PROF_SEQOVL" "$(printf 'step = m_seqovl_sni')"
emit pl07-fake-seqovl-sni "$PROF_SEQOVL" "$(printf 'step = fake:blob=zero4:count=4:ttl=4\nstep = m_seqovl_sni')"

# 8: control без фейков
emit pl08-midsld-control "$PROF_MIDSLD" "$(printf 'step = m_midsld')"

# 9: три шага
emit pl09-three-steps "$PROF_MIDSLD
$PROF_POS2" "$(printf 'step = fake:blob=zero4:count=4:ttl=4\nstep = m_pos2\nstep = m_midsld')"

# 10: инлайн-разрез с pattern + midsld
emit pl10-inline-split-pattern "$PROF_MIDSLD" "$(printf 'step = split:pos=2:seqovl=652:pattern=google_ch\nstep = m_midsld')"

printf 'generated %d configs in %s\n' "$n" "$OUT"
