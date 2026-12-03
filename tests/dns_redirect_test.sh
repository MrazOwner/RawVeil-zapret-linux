#!/usr/bin/env bash
# dns_redirect_test - safety checks for tools/rvdns.sh.
#
#   sudo ./tests/dns_redirect_test.sh
#
# Proves the three properties we care about:
#   1. apply refuses to touch an occupied port (unless forced);
#   2. apply/remove are idempotent and leave no table behind;
#   3. the watchdog removes the redirect when the proxy is dead, so DNS keeps
#      working instead of pointing at a dead port.
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
RDNS="$ROOT/tools/rvdns.sh"
TABLE=rvtest_dns
fails=0

ok() { echo "ok:   $*"; }
bad() { echo "FAIL: $*"; fails=$((fails + 1)); }

[ -x "$RDNS" ] || { echo "FAIL: $RDNS missing"; exit 1; }
command -v nft >/dev/null || { echo "SKIP: nft not installed"; exit 0; }
if [ "$(id -u)" != 0 ]; then
    echo "SKIP: needs root";
    exit 0
fi

export RV_DNS_TABLE=$TABLE

# 1. port busy -> refuse
python3 - <<'PY' &
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', 5599))
time.sleep(6)
PY
BUSY_PID=$!
sleep 0.5
if RV_DNS_PORT=5599 "$RDNS" apply >/tmp/rvtest1.log 2>&1; then
    bad "apply must refuse an occupied port"
else
    ok "apply refuses an occupied port"
fi
kill "$BUSY_PID" 2>/dev/null || true

# 2. apply/remove roundtrip on a free port
if RV_DNS_PORT=5598 "$RDNS" apply >/tmp/rvtest2.log 2>&1; then
    nft list table inet "$TABLE" >/dev/null 2>&1 \
        && ok "apply creates the table" \
        || bad "apply did not create the table"
    RV_DNS_PORT=5598 "$RDNS" remove >/dev/null 2>&1
    nft list table inet "$TABLE" >/dev/null 2>&1 \
        && bad "remove left the table behind" \
        || ok "remove deletes the table"
else
    bad "apply failed on a free port"
fi

# 3. port already in use by our own table -> apply is idempotent
RV_DNS_PORT=5598 "$RDNS" apply >/dev/null 2>&1
RV_DNS_PORT=5598 "$RDNS" apply >/tmp/rvtest3.log 2>&1
if grep -q 'already applied' /tmp/rvtest3.log; then
    ok "apply is idempotent"
else
    bad "second apply was not reported as idempotent"
fi
RV_DNS_PORT=5598 "$RDNS" remove >/dev/null 2>&1

# 4. watchdog removes the redirect when the proxy is dead
RV_DNS_PORT=5597 RV_DNS_INTERVAL=1 RV_DNS_FAILS=1 "$RDNS" watchdog \
    >/tmp/rvtest4.log 2>&1 &
WPID=$!
sleep 4
if nft list table inet "$TABLE" >/dev/null 2>&1; then
    bad "watchdog kept the table over a dead proxy"
else
    ok "watchdog removed the table over a dead proxy"
fi
kill "$WPID" 2>/dev/null || true
RV_DNS_PORT=5597 "$RDNS" remove >/dev/null 2>&1 || true

rm -f /tmp/rvtest*.log
if [ "$fails" -eq 0 ]; then
    echo "PASS"
    exit 0
fi
echo "FAIL ($fails)"
exit 1
