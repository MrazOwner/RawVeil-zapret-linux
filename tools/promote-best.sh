#!/usr/bin/env bash
# promote-best - move configs into etc/best/ (the folder rvauto treats as
# "known winners").  Works whether the files are yours or root-owned.
#
#   sudo ./tools/promote-best.sh tls-midsld-rev1-s3-datacap tls-midsld-rev1-s3-fake
#   ./tools/promote-best.sh tls-midsld-rev1-s3-datacap      # without sudo, if allowed
#
# Each name is looked up in etc/variants, etc/matrix and etc/ (with or without
# the .conf suffix) and moved to etc/best/.
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
BEST="$ROOT/etc/best"

if [ $# -eq 0 ]; then
    echo "usage: $0 <config-name> [...]" >&2
    exit 1
fi

mkdir -p "$BEST" 2>/dev/null || sudo mkdir -p "$BEST"

move_one() {
    local name=$1 src="" dir cand
    case "$name" in *.conf) ;; *) name="$name.conf" ;; esac
    for dir in variants matrix .; do
        cand="$ROOT/etc/$dir/$name"
        [ -f "$cand" ] && src="$cand" && break
    done
    if [ -z "$src" ]; then
        echo "missing: $name" >&2
        return 1
    fi
    if [ "$src" = "$BEST/$name" ]; then
        echo "already in best: $name"
        return 0
    fi
    if mv "$src" "$BEST/$name" 2>/dev/null; then
        echo "moved: $name"
    elif sudo mv "$src" "$BEST/$name"; then
        echo "moved (sudo): $name"
    else
        echo "failed to move: $name" >&2
        return 1
    fi
}

rc=0
for n in "$@"; do
    move_one "$n" || rc=1
done
exit $rc
