#!/bin/bash
#
# RawVeil host installer / service wrapper.
#
#   sudo ./install.sh install
#   sudo ./install.sh start
#   sudo ./install.sh stop
#   sudo ./install.sh status
#   sudo ./install.sh uninstall
#
# install does not start RawVeil and does not enable it at boot.  RawVeil owns
# the nftables table `inet rawveil` and removes it on a clean shutdown; the
# queue rules use `bypass` + NFQA_CFG_F_FAIL_OPEN, so a crash cannot take the
# network down.
#
set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
PREFIX=${PREFIX:-/usr/local}
BIN_DIR=$PREFIX/bin
SBIN_DIR=$PREFIX/sbin
CONF_DIR=/etc/rawveil
CONF=$CONF_DIR/rawveil.conf
STATE_DIR=/var/lib/rawveil
BACKUP_DIR=$STATE_DIR/backups
STATE_FILE=$STATE_DIR/install.state
UNIT=/etc/systemd/system/rawveil-host.service
ENV_FILE=/etc/default/rawveil-host
HOST_HELPER=$SBIN_DIR/rawveil-host


log() { printf 'rawveil-install: %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
need_root() { [ "$(id -u)" -eq 0 ] || die "run as root"; }
need_systemd() {
    command -v systemctl >/dev/null 2>&1 ||
        die "systemd is required (systemctl not found)"
    [ -d /run/systemd/system ] ||
        die "systemd is not running (RawVeil install is systemd-only)"
}

check_deps() {
    command -v make >/dev/null 2>&1 || die "make is required"
    command -v cc >/dev/null 2>&1 || die "C compiler is required"
    command -v pkg-config >/dev/null 2>&1 || die "pkg-config is required"
    pkg-config --exists libnetfilter_queue 2>/dev/null ||
        [ -f /usr/include/libnetfilter_queue/libnetfilter_queue.h ] ||
        die "libnetfilter_queue development headers are required (pacman -S libnetfilter_queue)"
    command -v nft >/dev/null 2>&1 ||
        die "nftables is required (pacman -S nftables)"
}

backup_config_once() {
    mkdir -p "$STATE_DIR" "$BACKUP_DIR"
    if [ -f "$STATE_FILE" ]; then
        return
    fi
    if [ -e "$CONF" ]; then
        backup=$BACKUP_DIR/rawveil.conf.$(date +%Y%m%d-%H%M%S)
        cp -a "$CONF" "$backup"
        printf 'original=%s\n' "$backup" > "$STATE_FILE"
        log "backed up existing config to $backup"
    else
        # Fresh install: use the verified preset.  Its lists paths are
        # relative to etc/presets ("../lists/..."); the installed lists live
        # in /etc/rawveil/lists next to the config.
        default_conf="$ROOT_DIR/etc/presets/best.conf"
        if [ ! -f "$default_conf" ]; then
            default_conf="$ROOT_DIR/etc/rawveil.conf"
        fi
        [ -f "$default_conf" ] || die "no default config found"
        sed -E 's#^([[:space:]]*lists[[:space:]]*=[[:space:]]*)\.\./lists/#\1lists/#' \
            "$default_conf" | install -Dm644 /dev/stdin "$CONF"
        printf 'original=\n' > "$STATE_FILE"
        log "installed default config $CONF (from ${default_conf#"$ROOT_DIR"/})"
    fi
}

install_unit() {
    install -Dm644 /dev/stdin "$UNIT" <<EOF
[Unit]
Description=RawVeil host DPI bypass
After=network-online.target nftables.service
Wants=network-online.target nftables.service
StartLimitBurst=3
StartLimitIntervalSec=60

[Service]
Type=simple
EnvironmentFile=-$ENV_FILE
ExecStart=$HOST_HELPER run
ExecStop=$HOST_HELPER stop
ExecStopPost=$HOST_HELPER cleanup
Restart=on-failure
RestartSec=2
KillMode=mixed
TimeoutStopSec=15

[Install]
WantedBy=multi-user.target
EOF
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || true
    fi
}

do_install() {
    need_root
    need_systemd
    check_deps
    log "building RawVeil"
    make -C "$ROOT_DIR" -j"$(nproc 2>/dev/null || echo 2)"
    [ -x "$ROOT_DIR/build/rawveil" ] || die "build failed"

    install -Dm755 "$ROOT_DIR/build/rawveil" "$BIN_DIR/rawveil"
    install -Dm755 "$ROOT_DIR/scripts/rawveil-host.sh" "$HOST_HELPER"
    install -d "$CONF_DIR" "$STATE_DIR" "$BACKUP_DIR" "$SBIN_DIR"
    if [ ! -f "$ENV_FILE" ]; then
        install -Dm644 /dev/stdin "$ENV_FILE" <<'EOF'
# Optional rawveil-host overrides.
# RAWVEIL_QUIC_MODE=pass|block|fragment|fake
# RAWVEIL_DNS_MODE=off|system|dot|doh
# RAWVEIL_TX_MARK=0x5256
# RAWVEIL_IFACE=auto
# RAWVEIL_LOG_LEVEL=info
EOF
    fi

    # The shipped config drops privileges to "rawveil" after opening sockets.
    if ! getent passwd rawveil >/dev/null 2>&1 &&
       command -v useradd >/dev/null 2>&1; then
        useradd --system --no-create-home --shell /usr/sbin/nologin rawveil \
            2>/dev/null || true
    fi

    backup_config_once
    if [ -d "$ROOT_DIR/etc/lists" ]; then
        install -d "$CONF_DIR/lists"
        for list_file in "$ROOT_DIR"/etc/lists/*; do
            [ -f "$list_file" ] || continue
            dest="$CONF_DIR/lists/${list_file##*/}"
            [ -e "$dest" ] || install -Dm644 "$list_file" "$dest"
        done
    fi
    if [ -d "$ROOT_DIR/etc/blobs" ]; then
        install -d "$CONF_DIR/blobs"
        for blob in "$ROOT_DIR"/etc/blobs/*; do
            [ -f "$blob" ] || continue
            dest="$CONF_DIR/blobs/${blob##*/}"
            [ -e "$dest" ] || install -Dm644 "$blob" "$dest"
        done
        log "blobs:     $CONF_DIR/blobs (existing files kept)"
    fi
    install_unit

    log "installed: $BIN_DIR/rawveil"
    log "installed: $HOST_HELPER"
    log "config:    $CONF"
    log "service is NOT enabled and NOT started (safe default)"
    log "start:     sudo systemctl start rawveil-host"
    log "stop:      sudo $0 stop"
}

do_stop() {
    need_root
    need_systemd
    systemctl stop rawveil-host.service 2>/dev/null || true
    if [ -x "$HOST_HELPER" ]; then
        "$HOST_HELPER" stop || true
    fi
    log "stopped; capture rules removed"
}

do_start() {
    need_root
    need_systemd
    [ -x "$HOST_HELPER" ] || die "run '$0 install' first"
    systemctl start rawveil-host.service
    log "rawveil-host.service started"
    log "logs: sudo journalctl -u rawveil-host -f"
}

do_restart() {
    need_root
    need_systemd
    do_stop
    do_start
}

do_status() {
    need_systemd
    systemctl status rawveil-host.service --no-pager 2>/dev/null || true
    [ -x "$HOST_HELPER" ] && "$HOST_HELPER" status || true
}

do_reset() {
    if [ "${1:-}" != "--yes" ]; then
        log "reset is destructive: it stops RawVeil, uninstalls it and removes"
        log "its runtime state and backups.  System DNS is NOT modified."
        log "run: sudo $0 reset --yes"
        exit 1
    fi
    need_root
    need_systemd
    do_stop
    do_uninstall
    rm -rf /run/rawveil-host /var/lib/rawveil
    log "reset complete"
    log "  nftables table: inet rawveil (removed on stop)"
    log "  rawveil-host service/helper: removed"
    log "  rawveil config: restored or removed by uninstall"
    log "  runtime state + backups: removed"
    log "  system DNS: untouched"
}

do_uninstall() {
    need_root
    do_stop
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable rawveil-host.service >/dev/null 2>&1 || true
    fi
    rm -f "$UNIT" "$ENV_FILE" "$BIN_DIR/rawveil" "$HOST_HELPER"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || true
    fi

    if [ -f "$STATE_FILE" ]; then
        original=$(sed -n 's/^original=//p' "$STATE_FILE" | head -n1)
        if [ -n "$original" ] && [ -f "$original" ]; then
            install -Dm644 "$original" "$CONF"
            log "restored original config from $original"
        else
            rm -f "$CONF"
            log "removed generated config (no original existed)"
        fi
        rm -f "$STATE_FILE"
    fi
    log "uninstalled; backups remain in $BACKUP_DIR"
}

usage() {
    cat >&2 <<EOF
Usage: $0 {install|start|stop|restart|status|uninstall|reset|cleanup}

  install     build and install binary/helper/service; back up existing config
  start       start the systemd service (rawveil-host)
  stop        stop RawVeil and remove the nftables capture rules
  restart     stop then start RawVeil
  status      show service/process state
  uninstall   stop, remove files, restore original config if one was backed up
  reset --yes stop + uninstall + remove runtime state and backups
              (destructive; system DNS is not modified)
  cleanup     remove pid/stats state without starting RawVeil
EOF
}

case "${1:-install}" in
    install) do_install ;;
    start) do_start ;;
    stop) do_stop ;;
    restart) do_restart ;;
    status) do_status ;;
    uninstall) do_uninstall ;;
    reset) do_reset "${2:-}" ;;
    cleanup)
        need_root
        [ -x "$HOST_HELPER" ] && "$HOST_HELPER" cleanup
        ;;
    -h|--help|help) usage ;;
    *) usage; exit 2 ;;
esac

