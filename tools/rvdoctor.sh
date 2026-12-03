#!/usr/bin/env bash
# rvdoctor - диагностика состояния RawVeil.
#
# Отвечает на вопрос "конфиг, который работал, теперь почти не работает".
# В 9 случаях из 10 причина не в конфиге, а в остатках от убитого демона:
#   * висит таблица `inet rawveil` -> трафик уходит в очередь, которую никто
#     не читает (bypass спасает, но правила desync уже не применяются);
#   * висит `inet rawveil_dns` -> :53 перенаправлен в мёртвый прокси,
#     и тогда "не работает вообще ничего";
#   * мёртвый pid-файл -> `rawveil off`/`on` ведут себя странно.
#
# Ничего не меняет: только читает и печатает готовые команды.
#
#   sudo ./tools/rvdoctor.sh
set -u

BIN="./build/rawveil"
CONFIG="etc/presets/best-video-clean.conf"
problems=0
fixes=()

say()  { printf '%s\n' "$*"; }
ok()   { printf 'ok:    %s\n' "$*"; }
bad()  { printf 'FAIL:  %s\n' "$*"; problems=$((problems + 1)); }
warn() { printf 'warn:  %s\n' "$*"; }
need() { fixes+=("$1"); }

while [ $# -gt 0 ]; do
    case "$1" in
        -c|--config) shift; CONFIG=${1:-} ;;
        -b|--bin) shift; BIN=${1:-} ;;
        -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

is_root=0
[ "$(id -u)" = 0 ] && is_root=1

# ---------------------------------------------------------------- binary
if [ -x "$BIN" ]; then
    ok "binary: $BIN ($("$BIN" --version 2>/dev/null | head -1))"
else
    bad "binary: $BIN отсутствует"
    need "make"
fi

# ---------------------------------------------------------------- daemon
running_pid=""
for pidfile in /run/rawveil.pidfile /var/run/rawveil.pid /run/rawveil.pid; do
    [ -f "$pidfile" ] || continue
    pid=$(head -1 "$pidfile" 2>/dev/null | tr -dc '0-9')
    [ -n "$pid" ] || continue
    if kill -0 "$pid" 2>/dev/null && grep -qa rawveil "/proc/$pid/cmdline" 2>/dev/null; then
        ok "демон работает: pid $pid ($pidfile)"
        running_pid=$pid
    else
        bad "мёртвый pid-файл: $pidfile (pid $pid не существует)"
        need "sudo rm -f $pidfile"
    fi
done
if [ -z "$running_pid" ]; then
    warn "демон не запущен"
fi

# ---------------------------------------------------------------- nftables
if command -v nft >/dev/null 2>&1; then
    tables=$(nft list tables 2>/dev/null | awk '{print $3, $4}')
    for tbl in "inet rawveil" "inet rawveil_dns"; do
        if printf '%s\n' "$tables" | grep -qx "$tbl"; then
            if [ -n "$running_pid" ]; then
                ok "nft-таблица $tbl на месте (демон работает)"
            else
                bad "осиротевшая nft-таблица $tbl: демона нет, правила остались"
                need "sudo nft delete table ${tbl% *} ${tbl#* }"
            fi
        fi
    done
    if [ -z "$running_pid" ] && [ ${#tables} -gt 0 ]; then
        others=$(printf '%s\n' "$tables" | grep -v '^inet rawveil' || true)
        [ -n "$others" ] && warn "прочие таблицы (не наши): $(printf '%s ' $others)"
    fi
else
    warn "nft не найден: перехват работать не будет"
fi

# ---------------------------------------------------------------- dns sanity
say ""
say "— DNS —"
if [ -r /etc/resolv.conf ]; then
    nameservers=$(awk '/^nameserver/{print $2}' /etc/resolv.conf | head -3)
    if [ -z "$nameservers" ]; then
        bad "/etc/resolv.conf без nameserver"
    else
        ok "nameservers: $(printf '%s ' $nameservers)"
    fi
    for ns in $nameservers; do
        case "$ns" in
            127.*)   target="${ns}:53" ;;
            *)       target="$ns" ;;
        esac
        if command -v dig >/dev/null 2>&1; then
            if dig +time=2 +tries=1 +short @"$ns" example.com A >/dev/null 2>&1; then
                ok "резолвер $ns отвечает"
            else
                bad "резолвер $ns не отвечает (мёртвый DNS = 'ничего не грузится')"
                need "sudo systemctl restart ${RESOLVER_SERVICE:-bare-resolver}"
            fi
        fi
    done
else
    bad "/etc/resolv.conf недоступен"
fi

# ---------------------------------------------------------------- leftover state
if [ -f /run/rawveil.interface ]; then
    iface=$(cat /run/rawveil.interface 2>/dev/null)
    if [ -n "$running_pid" ]; then
        ok "интерфейс прошлого запуска: $iface"
    else
        warn "остался маркер интерфейса ($iface) без демона"
        need "sudo rm -f /run/rawveil.interface"
    fi
fi

# ---------------------------------------------------------------- config
if [ -n "$CONFIG" ] && [ -f "$CONFIG" ]; then
    profiles=$(grep -c '^\[profile\.' "$CONFIG" 2>/dev/null || echo 0)
    ok "конфиг $CONFIG: $profiles профил(ей)"
else
    [ -n "$CONFIG" ] && warn "конфиг не найден: $CONFIG"
fi

# ---------------------------------------------------------------- verdict
say ""
if [ "$problems" -eq 0 ]; then
    say "Вердикт: состояние чистое, остатков нет."
    [ -z "$running_pid" ] && say "         Демон не запущен — это нормально, если ты его не включал."
    exit 0
fi

say "Вердикт: найдено проблем: $problems"
say "Починить (сначала прочитай, потом выполняй):"
for f in "${fixes[@]}"; do
    say "  $f"
done
exit 1
