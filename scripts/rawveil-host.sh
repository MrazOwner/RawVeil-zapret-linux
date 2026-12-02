#!/bin/bash
#
# RawVeil host supervisor.
#
# The nftables table `inet rawveil` (and its NFQUEUE 200) is owned by the
# RawVeil process.  This helper only starts/stops the daemon and keeps
# pid/stats state; it never creates dummy interfaces or nftables rules.
set -u
[ -n "${RAWVEIL_DEBUG:-}" ] && set -x

PROGRAM=${0##*/}
CONFIG=${RAWVEIL_CONFIG:-/etc/rawveil/rawveil.conf}
BIN=${RAWVEIL_BIN:-/usr/local/bin/rawveil}
STATE_DIR=${RAWVEIL_STATE_DIR:-/run/rawveil-host}
PID_FILE=${RAWVEIL_PID_FILE:-$STATE_DIR/rawveil.pid}
STATS_FILE=${RAWVEIL_STATS_FILE:-$STATE_DIR/rawveil.stats}
IFACE=${RAWVEIL_IFACE:-auto}
TX_MARK=${RAWVEIL_TX_MARK:-0x5256}
QUIC_MODE=${RAWVEIL_QUIC_MODE:-pass}
DNS_MODE=${RAWVEIL_DNS_MODE:-off}
DNS_PORT=${RAWVEIL_DNS_PORT:-5353}
LOG_LEVEL=${RAWVEIL_LOG_LEVEL:-info}

log() { printf '%s: %s\n' "$PROGRAM" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

need_root() {
    [ "$(id -u)" -eq 0 ] || die "run as root"
}

cleanup() {
    if [ -f "$PID_FILE" ]; then
        pid=$(cat "$PID_FILE" 2>/dev/null || true)
        if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid" 2>/dev/null || true
            for _ in $(seq 1 50); do
                kill -0 "$pid" 2>/dev/null || break
                sleep 0.1
            done
            kill -KILL "$pid" 2>/dev/null || true
        fi
    fi
    rm -f "$PID_FILE" "$STATS_FILE" 2>/dev/null || true
}

check() {
    [ -x "$BIN" ] || die "rawveil binary not found: $BIN"
    [ -r "$CONFIG" ] || die "config not found: $CONFIG"
    case "$QUIC_MODE" in
        pass|block|fragment|fake) ;;
        *) die "RAWVEIL_QUIC_MODE must be pass, block, fragment or fake" ;;
    esac
    case "$DNS_MODE" in
        off|system|dot|doh) ;;
        *) die "RAWVEIL_DNS_MODE must be off, system, dot or doh" ;;
    esac
    if ! mark_num=$((TX_MARK)) 2>/dev/null; then
        die "RAWVEIL_TX_MARK must be a non-zero integer"
    fi
    [ "$mark_num" -gt 0 ] || die "RAWVEIL_TX_MARK must be non-zero"
}

run() {
    need_root
    check
    mkdir -p "$STATE_DIR"

    trap 'rc=$?; cleanup; exit $rc' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    QUIC_ARGS=()
    case "$QUIC_MODE" in
        fragment)
            QUIC_ARGS+=(--profile quic_fragment.enabled=true
                        --profile quic_fragment.filter_proto=udp
                        --profile quic_fragment.filter_ports=443
                        --profile quic_fragment.filter_l7=quic_initial
                        --profile quic_fragment.strategy=quic_fragment
                        --profile quic_fragment.frag_pos=24
                        --profile quic_fragment.frag_count=2
                        --profile quic_fragment.replace_original=true
                        --profile youtube_quic.enabled=false)
            ;;
        fake)
            QUIC_ARGS+=(--profile quic_fragment.enabled=false
                        --profile youtube_quic.enabled=true
                        --profile youtube_quic.filter_proto=udp
                        --profile youtube_quic.filter_ports=443
                        --profile youtube_quic.filter_l7=quic
                        --profile youtube_quic.strategy=fake_quic_initial
                        --profile youtube_quic.fake_count=1
                        --profile youtube_quic.fake_ttl=0
                        --profile youtube_quic.session_freeze_after=2
                        --profile youtube_quic.replace_original=true)
            ;;
        block|pass)
            QUIC_ARGS+=(--profile quic_fragment.enabled=false
                        --profile youtube_quic.enabled=false)
            ;;
    esac

    "$BIN" on --foreground \
        --config "$CONFIG" \
        --interface "$IFACE" \
        --tx-mark "$TX_MARK" \
        --doh-mode "$DNS_MODE" \
        --dns-listen "127.0.0.1:$DNS_PORT" \
        --pid-file "$PID_FILE" \
        --stats-file "$STATS_FILE" \
        --log-level "$LOG_LEVEL" \
        --profile discord_tls.enabled=true \
        --profile discord_tls.filter_proto=tcp \
        --profile discord_tls.filter_ports=443 \
        --profile discord_tls.filter_l7=tls \
        --profile discord_tls.strategy=multisplit \
        --profile discord_tls.split_sni=middle \
        --profile discord_tls.split_reverse=true \
        --profile discord_tls.desync_data_packets=64 \
        --profile discord_tls.segments=2 \
        "${QUIC_ARGS[@]}" &
    child=$!

    wait "$child"
    rc=$?
    exit "$rc"
}

stop() {
    need_root
    cleanup
    log "stopped; TC hook is detached by the RawVeil process"
}

status() {
    if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE" 2>/dev/null)" 2>/dev/null; then
        log "rawveil is running (pid $(cat "$PID_FILE"))"
    else
        log "rawveil is not running"
    fi
}

usage() {
    cat >&2 <<EOF
Usage: $0 {run|start|stop|status|cleanup}

  run/start   run RawVeil in the foreground (eBPF TC egress)
  stop        stop RawVeil; TC hook is detaching on exit
  status      show process state
  cleanup     remove pid/stats state without starting RawVeil

Environment:
  RAWVEIL_IFACE       TC/capture interface (default: auto)
  RAWVEIL_CONFIG      config path (default: /etc/rawveil/rawveil.conf)
  RAWVEIL_TX_MARK     SO_MARK / TC loop guard (default: 0x5256)
  RAWVEIL_QUIC_MODE   pass (default), block, fragment, fake
  RAWVEIL_DNS_MODE    off (default), system, dot, doh
  RAWVEIL_DNS_PORT    local DNS proxy port (default: 5353)
  RAWVEIL_LOG_LEVEL   log level (default: info)
EOF
}

case "${1:-run}" in
    run|start) run ;;
    stop) stop ;;
    status) status ;;
    cleanup) need_root; cleanup; log "cleanup done" ;;
    -h|--help|help) usage ;;
    *) usage; exit 2 ;;
esac

