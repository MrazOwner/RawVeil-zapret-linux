#!/usr/bin/env bash
# rvresolver - найти и сбросить залипший кэш твоего DNS-резолвера.
#
# Симптом: после рестарта сервиса резолвер всё равно отдаёт старый/подменённый
# IP (например 78.29.1.40 для soundcloud.com), хотя DoH отдаёт правильные.
# Причина: кэш лежит на диске, и рестарт его не чистит.
#
#   sudo ./tools/rvresolver.sh show            # показать конфиг и файлы кэша
#   sudo ./tools/rvresolver.sh clear           # остановить, убрать кэш, запустить
#   sudo ./tools/rvresolver.sh clear --domain soundcloud.com
set -u

SERVICE="${RV_RESOLVER_SERVICE:-bare-resolver}"
DOMAIN="soundcloud.com"

ACTION=${1:-show}
shift || true
while [ $# -gt 0 ]; do
    case "$1" in
        -d|--domain) shift; DOMAIN=${1:-} ;;
        -s|--service) shift; SERVICE=${1:-bare-resolver} ;;
        -h|--help) sed -n '3,14p' "$0"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done


CONF=""
for c in /etc/"$SERVICE"/config.toml /etc/"$SERVICE".toml /etc/"$SERVICE"/config.yaml; do
    [ -f "$c" ] && { CONF=$c; break; }
done

# каталоги, где резолверы обычно держат persistent cache
CANDIDATES=("/var/lib/$SERVICE" "/var/cache/$SERVICE" "/var/lib/private/$SERVICE"
            "/run/$SERVICE" "/var/db/$SERVICE")

verify_state() {
    # Сравнивает ответ резолвера с эталоном, полученным по DoT напрямую.
    local domain=$1 local_ips ref_ips
    local_ips=$(dig +short +time=2 +tries=1 "$domain" 2>/dev/null | grep -E '^[0-9.]+$' | sort | tr '\n' ' ')
    ref_ips=$(dig +short +tls-ca +tls-hostname=mozilla.cloudflare-dns.com \
                  @1.1.1.1 "$domain" 2>/dev/null | grep -E '^[0-9.]+$' | sort | tr '\n' ' ')
    printf 'resolver: %s\n' "${local_ips:-<нет ответа>}"
    printf 'DoT ref : %s\n' "${ref_ips:-<нет ответа>}"
    if [ -z "$ref_ips" ]; then
        echo "вердикт: DoT недоступен, сравнивать не с чем"
        return 1
    fi
    if [ "$local_ips" = "$ref_ips" ]; then
        echo "вердикт: резолвер отвечает верно"
        return 0
    fi
    echo "вердикт: резолвер отдаёт НЕ то, что DoT"
    echo "  -> кэш на диске (попробуй: $0 clear) или plain-фолбэк внутри резолвера"
    return 1
}

show_state() {
    [ "$(id -u)" = 0 ] || echo "(не root: часть файлов может быть не видна)"
    echo "== сервис: $SERVICE =="
    systemctl is-active "$SERVICE" 2>/dev/null || true
    pgrep -a -f "$SERVICE" 2>/dev/null | head -3 || true
    echo
    if [ -n "$CONF" ]; then
        echo "== конфиг: $CONF =="
        grep -Ev '^\s*(#|$)' "$CONF" | head -40
        echo
        echo "-- подозрительные ключи (upstream/fallback/cache/persist) --"
        grep -nEi 'upstream|fallback|plain|cache|persist|file|db|hosts' "$CONF" \
            | head -20 || echo "(нет)"
    else
        echo "конфиг $SERVICE не найден (укажи --service)"
    fi
    echo
    echo "== файлы состояния/кэша =="
    local found=0 d
    for d in "${CANDIDATES[@]}"; do
        [ -d "$d" ] || continue
        find "$d" -maxdepth 3 -type f ! -name '*.pem' ! -name '*.crt' \
             ! -name '*.key' -printf '%TY-%Tm-%Td %10s %p\n' 2>/dev/null \
            | sort -r | head -12
        found=1
    done
    [ "$found" = 0 ] && echo "(каталоги состояния не найдены)"
    echo
    echo "== что отдаёт сейчас =="
    dig +short +time=2 +tries=1 "$DOMAIN" 2>/dev/null | head -5
}

clear_state() {
    [ "$(id -u)" = 0 ] || { echo "clear требует root" >&2; exit 1; }
    echo "останавливаю $SERVICE"
    systemctl stop "$SERVICE" 2>/dev/null || pkill -f "$SERVICE" || true
    sleep 1
    local stamp moved=0 d
    stamp=$(date +%Y%m%d-%H%M%S)
    for d in "${CANDIDATES[@]}"; do
        [ -d "$d" ] || continue
        while IFS= read -r f; do
            [ -n "$f" ] || continue
            mv "$f" "$f.bak.$stamp" 2>/dev/null && {
                echo "убран в $f.bak.$stamp"
                moved=$((moved + 1))
            }
        done < <(find "$d" -maxdepth 3 -type f ! -name '*.pem' ! -name '*.crt' \
                      ! -name '*.key' ! -name '*.toml' ! -name '*.yaml' 2>/dev/null)
    done
    echo "перемещено файлов: $moved"
    echo "запускаю $SERVICE"
    systemctl start "$SERVICE" 2>/dev/null || true
    sleep 2
    echo
    echo "== после сброса =="
    dig +short +time=2 +tries=1 "$DOMAIN" 2>/dev/null | head -5
    echo
    echo "Если IP всё ещё подменённый — резолвер ходит НЕзашифрованным upstream:"
    echo "  правь его конфиг (upstream = DoH/DoT) и запрети plain-фолбэк."
}

case "$ACTION" in
    show) show_state ;;
    clear) clear_state ;;
    verify) verify_state "$DOMAIN" ;;
    *) sed -n '3,14p' "$0" ;;
esac
