#!/usr/bin/env bash
# rvzapret-ab - сравнить zapret и RawVeil на одном канале, без ручных путей.
#
# Что делает сам:
#   1) находит или собирает zapret (nfqws) в ~/zapret;
#   2) берёт pattern-блоб из etc/blobs/google_ch.bin (создаёт, если нет);
#   3) гасит наш демон, запускает zapret с правилом multisplit+seqovl;
#   4) прогоняет curl по всем A-адресам хоста;
#   5) повторяет то же с нашим конфигом;
#   6) печатает таблицу и гасит всё за собой.
#
#   sudo ./tools/rvzapret-ab.sh -i enp7s0
#   sudo ./tools/rvzapret-ab.sh -i enp7s0 -d youtubei.googleapis.com -c etc/presets/zapret-exact.conf
set -u

IFACE=""
HOST="youtubei.googleapis.com"
CONF="etc/presets/zapret-exact.conf"
QNUM=200
ZDIR="$HOME/zapret"

while [ $# -gt 0 ]; do
    case "$1" in
        -i|--interface) shift; IFACE=${1:-} ;;
        -d|--domain) shift; HOST=${1:-} ;;
        -c|--config) shift; CONF=${1:-} ;;
        -q|--qnum) shift; QNUM=${1:-200} ;;
        -z|--zapret-dir) shift; ZDIR=${1:-} ;;
        -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT" || exit 1

[ "$(id -u)" = 0 ] || { echo "нужен root: sudo $0 ..." >&2; exit 1; }
command -v curl >/dev/null || { echo "нужен curl" >&2; exit 1; }

if [ -z "$IFACE" ]; then
    IFACE=$(ip route show default 2>/dev/null | awk '{print $5; exit}')
fi
[ -n "$IFACE" ] || { echo "не смог определить интерфейс, укажи -i" >&2; exit 1; }

BIN=./build/rawveil
[ -x "$BIN" ] || { echo "сначала: make" >&2; exit 1; }

# ---- pattern-блоб ---------------------------------------------------------
BLOB="$ROOT/etc/blobs/google_ch.bin"
if [ ! -s "$BLOB" ]; then
    mkdir -p "$ROOT/etc/blobs"
    echo "== беру ClientHello для pattern =="
    "$BIN" grab-hello www.google.com -o "$BLOB" || {
        echo "не удалось захватить ClientHello" >&2; exit 1; }
fi
echo "pattern: $BLOB ($(stat -c%s "$BLOB") bytes)"

# ---- zapret ---------------------------------------------------------------
find_nfqws() {
    for c in nfqws2 nfqws; do
        if command -v "$c" >/dev/null 2>&1; then command -v "$c"; return; fi
    done
    for c in "$ZDIR/nfqws2" "$ZDIR/nfqws" "$ZDIR/nfq/nfqws"              "$ZDIR/nfq/nfqws2" "$ZDIR/nfq2/nfqws2"; do
        [ -x "$c" ] && { printf '%s' "$c"; return; }
    done
    # последний шанс: поискать по каталогу
    local found
    found=$(find "$ZDIR" -maxdepth 2 -type f -name 'nfqws*' -perm -u+x 2>/dev/null | head -1)
    [ -n "$found" ] && printf '%s' "$found"
}
NFQWS=$(find_nfqws)
if [ -z "$NFQWS" ]; then
    echo "== zapret не найден, собираю в $ZDIR =="
    if [ ! -d "$ZDIR" ]; then
        git clone --depth 1 https://github.com/bol-van/zapret "$ZDIR" || {
            echo "git clone не удался" >&2; exit 1; }
    fi
    make -C "$ZDIR" || { echo "сборка zapret не удалась (нужны libnetfilter_queue headers)" >&2; exit 1; }
    NFQWS=$(find_nfqws)
fi
[ -n "$NFQWS" ] || { echo "nfqws так и не появился" >&2; exit 1; }
echo "zapret: $NFQWS"

# ---- подготовка -----------------------------------------------------------
stop_all() {
    "$BIN" off >/dev/null 2>&1 || true
    pkill -f "$(basename "$NFQWS")" 2>/dev/null || true
    sleep 1
}
trap 'stop_all' EXIT

HOSTLIST=/tmp/rv-ab-hosts.txt
printf '%s\n' "$HOST" >"$HOSTLIST"

test_host() { # test_host <tag>
    local tag=$1 ip code
    echo "--- $tag ---"
    for ip in $(dig +short "$HOST" A 2>/dev/null | head -3); do
        code=$(curl -s -o /dev/null -w '%{http_code} %{time_total}s' --max-time 5 \
                    --resolve "$HOST:443:$ip" "https://$HOST/")
        printf '  %-16s %s\n' "$ip" "$code"
    done
}

# ---- zapret ---------------------------------------------------------------
stop_all
ZAP_ARGS=(--qnum="$QNUM" --wf-tcp-out=443
          --hostlist="$HOSTLIST"
          --dpi-desync=multisplit --dpi-desync-split-pos=2
          --dpi-desync-split-seqovl=652)
if "$NFQWS" --help 2>&1 | grep -q 'split-seqovl-pattern'; then
    ZAP_ARGS+=("--dpi-desync-split-seqovl-pattern=$BLOB")
fi
if "$NFQWS" --help 2>&1 | grep -q 'dpi-desync-ip-id'; then
    ZAP_ARGS+=(--dpi-desync-ip-id=zero)
fi
echo "== запуск zapret =="
"$NFQWS" "${ZAP_ARGS[@]}" >/tmp/rv-ab-zapret.log 2>&1 &
sleep 2
test_host "zapret"
stop_all

# ---- RawVeil --------------------------------------------------------------
echo "== запуск RawVeil ($CONF) =="
"$BIN" on --config "$CONF" -i "$IFACE" >/tmp/rv-ab-rawveil.log 2>&1 || {
    echo "RawVeil не стартовал, см. /tmp/rv-ab-rawveil.log" >&2; exit 1; }
sleep 2
test_host "RawVeil"
stop_all

echo
echo "логи: /tmp/rv-ab-zapret.log  /tmp/rv-ab-rawveil.log"
