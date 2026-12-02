#!/usr/bin/env bash
# rvauto - one command: generate the config matrix, measure every config,
# rank them and save the winner.
#
#   sudo ./tools/rvauto.sh              # full run (34 configs, ~8 minutes)
#   sudo ./tools/rvauto.sh --no-doh     # without the built-in DoH proxy
#   sudo ./tools/rvauto.sh --only rev1  # subset by filename substring
#
# Result:
#   etc/presets/best.conf          - winning config, ready to run
#   etc/presets/best-ranking.txt   - full ranking
#   /tmp/rawveil-bench-*/          - per-config rvcheck tables and daemon logs
set -u
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

ARGS=(--baseline --save-best)
for a in "$@"; do
    case "$a" in
        --no-doh) : ;;
        *) ARGS+=("$a") ;;
    esac
done
case " $* " in *" --no-doh "*) : ;; *) ARGS+=(--dns-doh) ;; esac

"$ROOT/tools/gen-matrix.sh" || exit 1
echo "running rvbench (${ARGS[*]}) ..."
exec sudo "$ROOT/tools/rvbench.sh" "${ARGS[@]}"
