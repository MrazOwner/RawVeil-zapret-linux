#!/usr/bin/env bash
# dns-install - install/remove the system-wide DNS redirect ("always" mode).
#
#   sudo ./tools/dns-install.sh install
#   sudo ./tools/dns-install.sh uninstall
#   ./tools/dns-install.sh status
#
# Installs rvdns.sh to /usr/local/bin, the systemd unit, enables it and
# verifies that the redirect works.  Nothing in the system resolver is touched.
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
UNIT=rv-dns-watch.service

need_root() { [ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }; }

install_all() {
    need_root
    install -m 0755 "$ROOT/tools/rvdns.sh" /usr/local/bin/rvdns.sh
    install -m 0644 "$ROOT/scripts/$UNIT" "/etc/systemd/system/$UNIT"
    systemctl daemon-reload
    systemctl enable --now "$UNIT"
    sleep 1
    /usr/local/bin/rvdns.sh status | sed 's/^/  /'
    echo
    echo "verify:  dig @8.8.8.8 +short example.com"
}

uninstall_all() {
    need_root
    systemctl disable --now "$UNIT" 2>/dev/null || true
    /usr/local/bin/rvdns.sh remove 2>/dev/null || true
    rm -f "/etc/systemd/system/$UNIT"
    systemctl daemon-reload
    echo "removed: $UNIT (rvdns.sh left in /usr/local/bin)"
}

case "${1:-status}" in
    install) install_all ;;
    uninstall) uninstall_all ;;
    status)
        systemctl is-active "$UNIT" 2>/dev/null || true
        "$ROOT/tools/rvdns.sh" status 2>/dev/null | sed 's/^/  /'
        ;;
    *) echo "usage: $0 install|uninstall|status" >&2; exit 2 ;;
esac
