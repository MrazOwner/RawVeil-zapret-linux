#!/usr/bin/env bash
# rvservice - установка RawVeil как systemd-сервиса с автоперезапуском.
#
# Зачем: убитый/упавший демон оставлял осиротевшие nft-таблицы, и потом
# "конфиг, который работал, почти не работает". Юнит снимает их перед стартом
# (ExecStartPre) и после остановки (ExecStopPost), а Restart=on-failure держит
# обход живым.
#
#   sudo ./tools/rvservice.sh install [-c /path/to/rawveil.conf]
#   sudo ./tools/rvservice.sh status
#   sudo ./tools/rvservice.sh uninstall
set -u

UNIT=/etc/systemd/system/rawveil.service
CONF=/etc/rawveil/rawveil.conf
ACTION=${1:-}
CONF_ARG=""

[ $# -gt 0 ] && shift
while [ $# -gt 0 ]; do
    case "$1" in
        -c|--config) shift; CONF_ARG=${1:-} ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done
[ -n "$CONF_ARG" ] && CONF=$CONF_ARG

usage() { sed -n '3,12p' "$0"; }
need_root() { [ "$(id -u)" = 0 ] || { echo "нужен root" >&2; exit 1; }; }

find_bin() {
    for p in ./build/rawveil /usr/local/bin/rawveil /usr/bin/rawveil; do
        [ -x "$p" ] && { printf '%s' "$p"; return; }
    done
    printf '/usr/local/bin/rawveil'
}

case "$ACTION" in
    install)
        need_root
        [ -f ./scripts/rawveil.service ] || { echo "нет scripts/rawveil.service" >&2; exit 1; }
        [ -f "$CONF" ] || { echo "нет конфига $CONF (укажи -c)" >&2; exit 1; }
        bin=$(find_bin)
        sed -e "s#/usr/local/bin/rawveil#$bin#" \
            -e "s#/etc/rawveil/rawveil.conf#$CONF#" \
            ./scripts/rawveil.service >"$UNIT"
        chmod 644 "$UNIT"
        systemctl daemon-reload
        systemctl enable --now rawveil.service
        sleep 1
        systemctl --no-pager --lines=5 status rawveil.service || true
        ;;
    status)
        need_root
        systemctl --no-pager status rawveil.service || true
        echo
        echo "--- остатки состояния ---"
        nft list tables 2>/dev/null | grep rawveil || echo "nft-таблиц rawveil нет"
        for f in /run/rawveil.pidfile /var/run/rawveil.pid; do
            [ -f "$f" ] && echo "pid-файл: $f -> $(head -1 "$f")"
        done
        ;;
    uninstall)
        need_root
        systemctl disable --now rawveil.service 2>/dev/null || true
        rm -f "$UNIT"
        systemctl daemon-reload
        nft delete table inet rawveil 2>/dev/null || true
        nft delete table inet rawveil_dns 2>/dev/null || true
        echo "сервис удалён, nft-таблицы сняты"
        ;;
    *)
        usage
        exit 2
        ;;
esac
