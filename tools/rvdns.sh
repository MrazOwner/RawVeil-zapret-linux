#!/usr/bin/env bash
# rvdns - system-wide DNS redirect to the local DoH proxy, with a watchdog.
#
#   sudo ./tools/rvdns.sh apply      # install the nft table (idempotent)
#   sudo ./tools/rvdns.sh remove     # remove it
#   ./tools/rvdns.sh status          # what is installed + is the proxy alive
#   sudo ./tools/rvdns.sh watchdog   # keep it applied while the proxy answers
#
# Design rules:
#   * the table is separate (inet rawveil_dns) so "rawveil on/off" cannot
#     touch it and vice versa;
#   * loopback, our own mark and RFC1918 destinations are never redirected
#     (no loops, no captive-portal breakage);
#   * if the proxy stops answering, watchdog removes the table, so the system
#     falls back to its own resolver instead of losing DNS entirely.
set -u
TABLE=${RV_DNS_TABLE:-rawveil_dns}
PORT=${RV_DNS_PORT:-5353}
PROBE=${RV_DNS_PROBE:-example.com}
INTERVAL=${RV_DNS_INTERVAL:-2}
FAILS_MAX=${RV_DNS_FAILS:-3}

port_busy() {
    # Try to bind the port: failure means somebody already owns it.
    python3 - "$PORT" <<'PY' 2>/dev/null
import socket, sys
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.bind(('127.0.0.1', port))
except OSError:
    sys.exit(0)  # busy
sys.exit(1)      # free
PY
}

local_resolver_present() {
    ss -lun 2>/dev/null | awk '{print $5}' | grep -qE '127\.0\.0\.(53|5353):53$|:53$'
}

need_root() { [ "$(id -u)" = 0 ] || { echo "rvdns: run as root" >&2; exit 1; }; }

probe_ok() {
    # Strict: send a real DNS query and match the response ID + QR bit.
    python3 - "$PORT" "$PROBE" <<'PY' 2>/dev/null
import random, socket, struct, sys
port = int(sys.argv[1]); name = sys.argv[2]
txid = random.randrange(65536)
q = struct.pack('>HHHHHH', txid, 0x0100, 1, 0, 0, 0)
for part in name.split('.'):
    q += bytes([len(part)]) + part.encode()
q += b'\x00' + struct.pack('>HH', 1, 1)
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.0)
    s.sendto(q, ('127.0.0.1', port))
    data, _ = s.recvfrom(4096)
except Exception:
    sys.exit(1)
if len(data) < 12:
    sys.exit(1)
rid, flags = struct.unpack('>HH', data[:4])
if rid != txid or not (flags & 0x8000):
    sys.exit(1)
sys.exit(0)
PY
}

apply() {
    need_root
    if port_busy; then
        # Occupied is fine when the occupant actually answers DNS (that is our
        # own proxy).  Refuse only when something else holds the port.
        if probe_ok; then
            : # our proxy is up, redirect makes sense
        elif [ "${RV_DNS_ALLOW_BUSY:-0}" = 1 ]; then
            echo "rvdns: port $PORT is held by something that does not answer "
            echo "       DNS; redirecting anyway because RV_DNS_ALLOW_BUSY=1" >&2
        else
            echo "rvdns: port $PORT is busy and does not answer DNS - "                 "DNS left untouched" >&2
            echo "       (start the DNS proxy first, or set "                 "RV_DNS_ALLOW_BUSY=1)" >&2
            return 1
        fi
    else
        echo "note: nothing answers on 127.0.0.1:$PORT yet; redirect will"             " start working once the proxy is up" >&2
    fi
    if local_resolver_present; then
        echo "rvdns: local resolver detected on port 53; redirect will still" >&2
        echo "       take effect for non-local destinations only" >&2
    fi
    if nft list table inet "$TABLE" >/dev/null 2>&1; then
        echo "already applied: inet $TABLE"
        return 0
    fi
    nft -f - <<NFT

table inet $TABLE {
    chain output {
        type nat hook output priority -100; policy accept;
        meta mark 0x5256 accept
        ip  daddr 127.0.0.0/8 accept
        ip6 daddr ::1 accept
        ip  daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept
        ip6 daddr { fc00::/7, fe80::/10 } accept
        udp dport 53 redirect to :$PORT
        tcp dport 53 redirect to :$PORT
    }
}
NFT
    echo "applied: inet $TABLE -> 127.0.0.1:$PORT"
}

remove() {
    need_root
    if nft delete table inet "$TABLE" 2>/dev/null; then
        echo "removed: inet $TABLE"
    else
        echo "nothing to remove"
    fi
}

status() {
    echo "table: inet $TABLE"
    nft list table inet "$TABLE" 2>/dev/null | sed 's/^/  /' || echo "  not installed"
    echo "proxy 127.0.0.1:$PORT: $(probe_ok && echo answering || echo DEAD)"
    echo "system resolver: $(dig +short +time=1 +tries=1 "$PROBE" 2>/dev/null | head -1 || echo '?')"
    echo "via proxy:       $(dig +short +time=1 +tries=1 @127.0.0.1 -p "$PORT" "$PROBE" 2>/dev/null | head -1 || echo '?')"
}

watchdog() {
    need_root
    local fails=0
    trap 'remove; exit 0' INT TERM
    while :; do
        if probe_ok; then
            fails=0
            nft list table inet "$TABLE" >/dev/null 2>&1 || apply >/dev/null
        else
            fails=$((fails + 1))
            echo "probe failed ($fails/$FAILS_MAX)"
            if [ "$fails" -ge "$FAILS_MAX" ]; then
                echo "proxy is dead: removing redirect so DNS keeps working"
                remove >/dev/null 2>&1 || true
                fails=0
            fi
        fi
        sleep "$INTERVAL"
    done
}

case "${1:-status}" in
    apply) apply ;;
    remove) remove ;;
    status) status ;;
    watchdog) watchdog ;;
    *) echo "usage: $0 apply|remove|status|watchdog" >&2; exit 2 ;;
esac
