#!/usr/bin/env bash
# rvytcheck - измеряет реальную скорость googlevideo с RawVeil и без него.
#
# Это ответ на вопрос "видео по 10 секунд - это мы или провайдер":
#   * с демоном медленнее в разы  -> виноват RawVeil (путь пакета/конфиг);
#   * одинаково медленно в обе стороны -> троттлинг провайдера или YouTube,
#     и никакой конфиг RawVeil этого не исправит.
#
#   sudo ./tools/rvytcheck.sh -i enp7s0 -u 'https://www.youtube.com/shorts/XXXX'
#   sudo ./tools/rvytcheck.sh -i enp7s0 --url 'https://rr3---sn-....googlevideo.com/videoplayback?...'
#
# URL медиафайла можно взять заранее:  yt-dlp -g -f 'bv*[height<=720]' <ссылка>
set -u

IFACE=""
CONFIG="etc/presets/best-video-clean.conf"
YT_URL=""
MEDIA_URL="${RV_MEDIA_URL:-}"
BYTES=$((20 * 1024 * 1024))
RUNS=2

usage() {
    cat <<EOF
usage: $0 [-i iface] [-c config] [-u youtube-url | --url media-url] [-n runs]
  -i iface       интерфейс для raw-отправителя
  -c config      конфиг (default $CONFIG)
  -u youtube-url ссылка на видео (нужен yt-dlp, чтобы достать медиа-URL)
  --url media    готовый googlevideo-URL (можно вместо -u)
  -n runs        попыток на режим (default $RUNS, берётся лучшая)
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        -i|--interface) shift; IFACE=${1:-} ;;
        -c|--config) shift; CONFIG=${1:-} ;;
        -u|--yt) shift; YT_URL=${1:-} ;;
        --url) shift; MEDIA_URL=${1:-} ;;
        -n|--runs) shift; RUNS=${1:-2} ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage; exit 2 ;;
    esac
    shift
done

BIN="./build/rawveil"
[ -x "$BIN" ] || { echo "сначала: make" >&2; exit 1; }
[ "$(id -u)" = "0" ] || { echo "нужен root: sudo $0 ..." >&2; exit 1; }

if [ -z "$MEDIA_URL" ]; then
    if [ -z "$YT_URL" ]; then
        usage
        exit 2
    fi
    command -v yt-dlp >/dev/null 2>&1 || {
        echo "yt-dlp не установлен; передай готовый URL через --url" >&2
        exit 2
    }
    MEDIA_URL=$(yt-dlp -g -f 'bv*[height<=720]/b[height<=720]' "$YT_URL" \
                | head -n 1)
    [ -n "$MEDIA_URL" ] || { echo "не удалось получить медиа-URL" >&2; exit 1; }
fi

# $1 = tag -> печатает лучшую скорость в КБ/с
fetch_speed() {
    local tag=$1 best=0 i out
    for i in $(seq "$RUNS"); do
        out=$(curl -s -o /dev/null --max-time 15 \
                   -r "0-$((BYTES - 1))" \
                   -w '%{speed_download} %{size_download}' \
                   "$MEDIA_URL" 2>/dev/null) || continue
        best=$(printf '%s %s\n' "$best" "${out%% *}" \
               | awk '{b=$1; for(i=2;i<=NF;i++) if($i>b) b=$i; print b}')
    done
    awk -v b="$best" 'BEGIN{printf "%.0f", b/1024}'
}

start_daemon() {
    local args=(on --config "$CONFIG")
    [ -n "$IFACE" ] && args+=(-i "$IFACE")
    "$BIN" "${args[@]}" >/tmp/rvytcheck-start.log 2>&1 || {
        echo "демон не стартовал:" >&2
        tail -3 /tmp/rvytcheck-start.log >&2
        exit 1
    }
    sleep 2
}

echo "== googlevideo throughput =="
echo "media host: $(printf '%s' "$MEDIA_URL" | awk -F/ '{print $3}')"
echo "range: $((BYTES / 1024 / 1024)) MiB, runs: $RUNS"
echo

"$BIN" off >/dev/null 2>&1 || true
sleep 1
base=$(fetch_speed baseline)

start_daemon
on=$(fetch_speed with-rawveil)
"$BIN" off >/dev/null 2>&1 || true

printf '%-14s %12s KB/s\n' "baseline" "$base"
printf '%-14s %12s KB/s\n' "with RawVeil" "$on"

awk -v b="$base" -v o="$on" 'BEGIN {
    if (b + 0 <= 0) { print "\nbaseline не измерен (сеть/URL)."; exit }
    r = (b > 0) ? o / b * 100 : 0;
    printf "%-14s %11.0f %%\n", "ratio", r;
    print "";
    if (b < 512)
        print "Verdict: медиа качается медленно даже БЕЗ RawVeil (<512 KB/s).\n         Это троттлинг провайдера/YouTube, не наш конфиг.";
    else if (r < 60)
        print "Verdict: RawVeil режет медиа в " sprintf("%.1f", b/(o>0?o:1)) "x.\n         Проблема в конфиге/пути пакета, а не в провайдере.";
    else
        print "Verdict: RawVeil почти не влияет на медиа. Значит медленно из-за\n         провайдера/YouTube, а не из-за десинка.";
}'
