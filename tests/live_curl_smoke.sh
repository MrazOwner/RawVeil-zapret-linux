#!/bin/sh
# Small live smoke test for a running RawVeil instance.
# It does not need root and does not change routes or firewall rules.
set -u

URLS=${RV_CURL_URLS:-"https://www.youtube.com/ https://discord.com/ https://soundcloud.com/"}
TIMEOUT=${RV_CURL_TIMEOUT:-15}
failed=0

if ! command -v curl >/dev/null 2>&1; then
    echo "SKIP: curl is not installed"
    exit 0
fi

check_one() {
    url=$1
    shift
    title=$1
    shift
    if curl -fsS --noproxy '*' --max-time "$TIMEOUT" "$@" \
        -o /dev/null -w "ok:   $title %{http_code} %{time_total}s\n" "$url"; then
        :
    else
        echo "FAIL: $title $url"
        failed=$((failed + 1))
    fi
}

for url in $URLS; do
    check_one "$url" "HTTP/2" --http2
    check_one "$url" "HTTP/1.1" --http1.1
done

if curl -V 2>/dev/null | grep -qi 'HTTP3'; then
    check_one "https://cloudflare-quic.com/" "HTTP/3" --http3
else
    echo "SKIP: this curl has no HTTP/3 support"
fi

if command -v dig >/dev/null 2>&1; then
    if dig @127.0.0.1 -p 5353 example.com +time=2 +tries=1 +short \
        >/tmp/rawveil-dig.out 2>/tmp/rawveil-dig.err; then
        if [ -s /tmp/rawveil-dig.out ]; then
            echo "ok:   local DNS listener returned an answer"
        else
            echo "WARN: local DNS listener returned no address"
        fi
    else
        echo "WARN: local DNS listener query failed"
    fi
else
    echo "SKIP: dig is not installed"
fi

if [ "$failed" -ne 0 ]; then
    echo "$failed curl test(s) failed"
    exit 1
fi
echo "all live curl smoke tests passed"
