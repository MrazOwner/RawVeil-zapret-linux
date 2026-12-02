#!/bin/bash
# soak - start/stop RawVeil N times inside an isolated network namespace and
# verify that nothing is left behind.  The host network is never touched:
# nftables tables, conntrack and NFQUEUE are per-netns, so your music stream
# (and the host firewall) stay untouched even if something goes wrong.
#
#   sudo ./tools/soak.sh                      # 20 cycles, presets/youtube.conf
#   sudo ./tools/soak.sh -c etc/rawveil.conf  # other config
#   sudo ./tools/soak.sh -n 50                # more cycles
#   sudo ./tools/soak.sh --keep                # keep the namespace/logs
#
# Requires: ip (iproute2), nft, and an existing build (make).
set -u

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
BIN=${BIN:-$ROOT/build/rawveil}
CFG=${CFG:-etc/presets/youtube.conf}
CYCLES=${CYCLES:-20}
KEEP=0
NS=rvsoak
VH=rv-veth-host
VN=rv-veth-ns
HOST_IP=10.200.66.1
NS_IP=10.200.66.2
OUTDIR=${OUTDIR:-/tmp/rvsoak}
FAILS=0

while [ $# -gt 0 ]; do
    case "$1" in
        -c|--config) shift; CFG=${1:-} ;;
        -n|--cycles) shift; CYCLES=${1:-20} ;;
        --keep) KEEP=1 ;;
        -b|--bin) shift; BIN=${1:-} ;;
        -h|--help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "soak: unknown option '$1'" >&2; exit 2 ;;
    esac
    shift
done

[ "$(id -u)" -eq 0 ] || { echo "soak: run as root (sudo)" >&2; exit 2; }
[ -x "$BIN" ] || { echo "soak: $BIN not found (run make)" >&2; exit 2; }
[ -f "$ROOT/$CFG" ] || { echo "soak: config $CFG not found" >&2; exit 2; }
mkdir -p "$OUTDIR" || exit 2

UPLINK=$(ip route show default 2>/dev/null | awk '{print $5; exit}')
[ -n "$UPLINK" ] || { echo "soak: no default route" >&2; exit 2; }
OLD_FWD=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)

cleanup() {
    ip netns del "$NS" 2>/dev/null
    ip link del "$VH" 2>/dev/null
    iptables -t nat -D POSTROUTING -s 10.200.66.0/24 -o "$UPLINK" -j MASQUERADE 2>/dev/null
    iptables -D FORWARD -i "$VH" -o "$UPLINK" -j ACCEPT 2>/dev/null
    iptables -D FORWARD -i "$UPLINK" -o "$VH" -m conntrack \
        --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
    sysctl -qw net.ipv4.ip_forward="$OLD_FWD" 2>/dev/null
    if [ "$KEEP" = 0 ]; then
        rm -rf "$OUTDIR"
    fi
}
trap cleanup EXIT INT TERM

echo "soak: namespace $NS, uplink $UPLINK, config $CFG, cycles $CYCLES"

# --- isolated network ---------------------------------------------------
ip netns add "$NS" || exit 2
ip link add "$VH" type veth peer name "$VN" || exit 2
ip link set "$VN" netns "$NS"
ip addr add "$HOST_IP/24" dev "$VH"
ip link set "$VH" up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add "$NS_IP/24" dev "$VN"
ip netns exec "$NS" ip link set "$VN" up
ip netns exec "$NS" ip route add default via "$HOST_IP"
sysctl -qw net.ipv4.ip_forward=1
iptables -t nat -A POSTROUTING -s 10.200.66.0/24 -o "$UPLINK" -j MASQUERADE
iptables -A FORWARD -i "$VH" -o "$UPLINK" -j ACCEPT
iptables -A FORWARD -i "$UPLINK" -o "$VH" -m conntrack \
    --ctstate RELATED,ESTABLISHED -j ACCEPT

if ! ip netns exec "$NS" python3 -c \
        "import socket; socket.create_connection(('1.1.1.1', 443), 4)" 2>/dev/null; then
    echo "soak: no connectivity inside the namespace (NAT blocked?)" >&2
    exit 2
fi
echo "soak: namespace connectivity OK"

# --- cycles -------------------------------------------------------------
for i in $(seq 1 "$CYCLES"); do
    log=$OUTDIR/cycle-$i.log
    ip netns exec "$NS" "$BIN" on --foreground --config "$ROOT/$CFG" \
        --log-level info >"$log" 2>&1 &
    pid=$!
    ready=0
    for _ in $(seq 1 100); do
        grep -q "started; SIGTERM=stop" "$log" 2>/dev/null && { ready=1; break; }
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    net=0
    if [ "$ready" = 1 ]; then
        if ip netns exec "$NS" python3 -c \
                "import socket; socket.create_connection(('1.1.1.1', 443), 4)" \
                2>/dev/null; then
            net=1
        fi
    fi
    kill -TERM "$pid" 2>/dev/null
    for _ in $(seq 1 60); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null

    table=ok
    if ip netns exec "$NS" nft list table inet rawveil >/dev/null 2>&1; then
        table=LEFTOVER
        FAILS=$((FAILS + 1))
    fi
    daemon=down
    if ip netns exec "$NS" pgrep -f "$BIN" >/dev/null 2>&1; then
        daemon=ALIVE
        FAILS=$((FAILS + 1))
    fi
    [ "$ready" = 1 ] || FAILS=$((FAILS + 1))
    [ "$net" = 1 ] || FAILS=$((FAILS + 1))
    printf 'cycle %2d/%d: ready=%s net=%s nft=%s daemon=%s\n' \
        "$i" "$CYCLES" "$ready" "$net" "$table" "$daemon"
done

echo
if [ "$FAILS" = 0 ]; then
    echo "SOAK OK: $CYCLES/$CYCLES cycles, no leftovers, network alive"
else
    echo "SOAK FAILED: $FAILS problem(s); logs in $OUTDIR"
    KEEP=1
fi
[ "$FAILS" = 0 ]
