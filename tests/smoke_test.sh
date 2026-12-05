#!/bin/sh
# RawVeil smoke tests.
#
# Default: safe, unprivileged CLI/config tests only.  Capture (nftables +
# NFQUEUE) needs root, so it is not exercised here; `rawveil --help` and the
# config parser paths are.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
BIN="$ROOT/build/rawveil"
BASIC_TMP=""
CAPTURE_TMP=""
DAEMON_PID=""

cleanup() {
    if [ -n "$DAEMON_PID" ] && kill -0 "$DAEMON_PID" 2>/dev/null; then
        kill -TERM "$DAEMON_PID" 2>/dev/null || true
        wait "$DAEMON_PID" 2>/dev/null || true
    fi
    if [ -n "$BASIC_TMP" ]; then
        rm -rf "$BASIC_TMP"
    fi
    if [ -n "$CAPTURE_TMP" ]; then
        rm -rf "$CAPTURE_TMP"
    fi
    return 0
}
trap cleanup EXIT INT TERM

fail() {
    echo "FAIL: $*" >&2
    if [ -n "${CAPTURE_TMP:-}" ] &&
       [ -f "$CAPTURE_TMP/daemon.log" ]; then
        echo "--- daemon.log (tail) ---" >&2
        tail -100 "$CAPTURE_TMP/daemon.log" >&2 || true
        echo "--- end daemon.log ---" >&2
    fi
    exit 1
}

if [ ! -x "$BIN" ]; then
    echo "FAIL: $BIN is missing; run 'make' first" >&2
    exit 1
fi

run_basic_tests() {
    BASIC_TMP=$(mktemp -d "${TMPDIR:-/tmp}/rawveil-basic.XXXXXX")

    "$BIN" --version | grep -q '^rawveil ' ||
        fail "--version output"
    "$BIN" --help | grep -q 'Usage:' ||
        fail "--help output"

    printf '[global]\nthreads = nope\n' > "$BASIC_TMP/bad.conf"
    if "$BIN" on --foreground --config "$BASIC_TMP/bad.conf" \
            >"$BASIC_TMP/bad.log" 2>&1; then
        fail "invalid config was accepted"
    fi

    printf '[doh]\nenabled = true\nmode = builtin\n' \
        > "$BASIC_TMP/doh.conf"
    if "$BIN" on --foreground --config "$BASIC_TMP/doh.conf" \
            >"$BASIC_TMP/doh.log" 2>&1; then
        fail "unimplemented doh mode was accepted"
    fi

    if "$BIN" on --foreground --config "$BASIC_TMP/bad.conf" \
            --profile broken >"$BASIC_TMP/profile.log" 2>&1; then
        fail "malformed --profile was accepted"
    fi

    cat > "$BASIC_TMP/badprofile.conf" <<EOF
[profile.bad]
enabled = true
filter_proto = tcp
filter_ports = 443
filter_l7 = tls
strategy = multisplit
split_pos = nope
EOF
    if "$BIN" on --foreground --config "$BASIC_TMP/badprofile.conf" \
            --pid-file "$BASIC_TMP/badprofile.pid" \
            >"$BASIC_TMP/badprofile.log" 2>&1; then
        fail "invalid strategy value was accepted"
    fi

    if "$BIN" status --pid-file "$BASIC_TMP/missing.pid" \
            >"$BASIC_TMP/status.log" 2>&1; then
        fail "status reported a missing daemon as running"
    fi
    grep -q 'not running' "$BASIC_TMP/status.log" ||
        fail "status message"

    echo "basic CLI/config tests passed"
}

run_asset_tests() {
    # Cheap, non-root: repository assets referenced by install.sh, README and
    # tools/soak.sh must exist after the stabilization restore (bdd1d05 moved
    # them into etc/archive by mistake).
    for asset in etc/rawveil.conf etc/presets/youtube.conf; do
        [ -f "$ROOT/$asset" ] ||
            fail "missing required asset: $asset"
    done
    [ -d "$ROOT/etc/lists" ] || fail "missing required directory: etc/lists"

    # Every "lists = lists/..." in the default config (relative to the config
    # directory) must resolve next to it.
    for rel in $(sed -n \
            's/^[[:space:]]*lists[[:space:]]*=[[:space:]]*\([^[:space:]]*\).*/\1/p' \
            "$ROOT/etc/rawveil.conf"); do
        [ -f "$ROOT/etc/$rel" ] ||
            fail "missing list file: etc/$rel (from etc/rawveil.conf)"
    done

    echo "asset/config presence tests passed"
}

run_basic_tests
run_asset_tests

echo "NOTE: nftables/NFQUEUE capture needs root; run it manually with sudo"
