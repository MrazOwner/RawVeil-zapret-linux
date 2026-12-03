#!/usr/bin/env bash
# rvdnsdiag - кто именно подменяет DNS: резолвер, сеть или TLS.
#
# Сравнивает один и тот же домен, спрошенный четырьмя путями:
#   1) локальный резолвер из /etc/resolv.conf   (как ходит система)
#   2) публичный plain-DNS 1.1.1.1:53           (что видит провайдер)
#   3) 8.8.8.8:53                               (второй plain-источник)
#   4) DoH https://cloudflare-dns.com           (шифрованный эталон)
#
#   ./tools/rvdnsdiag.sh soundcloud.com
#   ./tools/rvdnsdiag.sh soundcloud.com youtube.com
set -u

DOMAINS=("${@:-soundcloud.com}")
[ $# -eq 0 ] && DOMAINS=(soundcloud.com)

have() { command -v "$1" >/dev/null 2>&1; }

if ! have dig; then
    echo "нужен dig (bind): sudo pacman -S bind" >&2
    exit 2
fi
if ! have curl; then
    echo "нужен curl" >&2
    exit 2
fi

resolver=$(awk '/^nameserver/{print $2; exit}' /etc/resolv.conf 2>/dev/null)
[ -n "${resolver:-}" ] || resolver="127.0.0.53"

# --- DoH-эталон: JSON API Cloudflare (без ручного разбора бинарного DNS) ---
doh_query() {
    curl -s --max-time 8 -H 'accept: application/dns-json' \
        "https://cloudflare-dns.com/dns-query?name=$1&type=A" 2>/dev/null \
    | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    print("doh-fail")
    sys.exit()
ips = [a["data"] for a in d.get("Answer", []) if a.get("type") == 1]
print(" ".join(ips) if ips else "no-A")
' 2>/dev/null || echo "doh-fail"
}

ask() { # ask <label> <server|-> <domain>
    local label=$1 server=$2 domain=$3 out
    if [ "$server" = "-" ]; then
        out=$(dig +short +time=3 +tries=1 "$domain" 2>/dev/null | grep -E '^[0-9.]+$' | tr '\n' ' ')
    else
        out=$(dig +short +time=3 +tries=1 @"$server" "$domain" 2>/dev/null | grep -E '^[0-9.]+$' | tr '\n' ' ')
    fi
    printf '%-22s %s\n' "$label" "${out:-<нет ответа>}"
}

printf 'resolver from /etc/resolv.conf: %s\n\n' "$resolver"
for d in "${DOMAINS[@]}"; do
    echo "=== $d ==="
    sys=$(dig +short +time=3 +tries=1 @"$resolver" "$d" 2>/dev/null | grep -E '^[0-9.]+$' | tr '\n' ' ')
    ask "local resolver" "$resolver" "$d"
    ask "plain 1.1.1.1" "1.1.1.1" "$d"
    ask "plain 8.8.8.8" "8.8.8.8" "$d"
    doh=$(doh_query "$d")
    printf '%-22s %s\n' "DoH cloudflare" "$doh"

    echo "-- вердикт --"
    if [ -z "${sys:-}" ]; then
        echo "резолвер не отвечает на этот домен"
    elif printf '%s' "$doh" | grep -qx 'doh-fail.*'; then
        echo "DoH недоступен (%s); сравнивать не с чем" "$doh"
    elif printf '%s\n' "$doh" | tr ' ' '\n' | grep -qx "${sys%% *}"; then
        echo "IP совпадает с шифрованным эталоном -> подмены нет"
    elif [ "$sys" = "$(dig +short +time=3 +tries=1 @1.1.1.1 "$d" 2>/dev/null | grep -E '^[0-9.]+$' | tr '\n' ' ')" ]; then
        echo "локальный ответ = ответ plain-DNS провайдера, но отличается от DoH"
        echo "=> подмена на пути к plain-DNS. Резолвер использует НЕзашифрованный upstream"
        echo "   или откатывается на него. Лечение: включить DoT/DoH и запретить plain-фолбэк."
    else
        echo "локальный ответ отличается и от plain, и от DoH"
        echo "=> кэш/фолбэк самого резолвера. Перезапусти его без кэша и проверь снова."
    fi
    echo
done
