#!/usr/bin/env bash
# rv-tui-run - build (if needed), sanity-check and start the TUI.
#
#   ./tools/rv-tui-run.sh            # rebuilds, escalates with sudo, runs
#
# Whatever goes wrong, this prints the reason instead of a blank screen.
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
BIN="$ROOT/build/rv-tui"

if ! make -C "$ROOT" tui; then
    echo "rv-tui-run: build failed (see the compiler output above)" >&2
    exit 1
fi
if [ ! -x "$BIN" ]; then
    echo "rv-tui-run: $BIN was not produced" >&2
    exit 1
fi

if ldd "$BIN" 2>/dev/null | grep -qE 'ncurses|tinfo'; then
    echo "rv-tui-run: binary still links ncurses - run: rm -f $BIN && make tui" >&2
    exit 1
fi

echo "rv-tui: $( "$BIN" --version 2>/dev/null )"
echo "rv-tui: terminal TERM=${TERM:-unset}, size $(tput cols 2>/dev/null || echo '?')x$(tput lines 2>/dev/null || echo '?')"

if [ ! -t 0 ]; then
    echo "rv-tui-run: stdin is not a terminal - run it from a normal shell" >&2
    exit 1
fi

if [ "$(id -u)" != 0 ]; then
    exec sudo -- "$BIN" "$@"
fi
exec "$BIN" "$@"
