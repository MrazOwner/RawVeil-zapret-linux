#!/usr/bin/env python3
"""rvgen - build a per-domain config from rvbench results.

Reads the JSON files rvbench leaves in /tmp/rvbench (one per config), finds the
fastest config that made each domain work, and emits one config with [route.*]
entries pointing at the winning strategies.

    ./tools/rvgen.py
    ./tools/rvgen.py --bench /tmp/rvbench --out etc/presets/auto-routes.conf
    ./tools/rvgen.py --min-ms 900      # ignore slow "ok" results
"""
import argparse
import glob
import json
import os
import re
import sys

SECTION_RE = re.compile(r"^\[([^\]]+)\]\s*$")
PROFILE_PREFIX = "profile."


def parse_config(path):
    """Return [(section_name, [lines])] preserving order."""
    sections = [("__pre__", [])]
    current = sections[0][1]
    try:
        with open(path, "r", encoding="utf-8") as fp:
            for line in fp:
                m = SECTION_RE.match(line)
                if m:
                    sections.append((m.group(1).strip(), []))
                    current = sections[-1][1]
                else:
                    current.append(line.rstrip("\n"))
    except OSError:
        return None
    return sections


def sanitize(name):
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:40]


def bench_results(bench_dir):
    """{config_tag: {domain: (status, ms)}}"""
    out = {}
    for path in sorted(glob.glob(os.path.join(bench_dir, "*.json"))):
        tag = os.path.basename(path)[:-len(".json")]
        try:
            with open(path, "r", encoding="utf-8") as fp:
                data = json.load(fp)
        except (OSError, ValueError):
            continue
        out[tag] = {d: (r.get("status"), r.get("ms", 10 ** 6))
                    for d, r in data.items()}
    return out


def merge_profiles(rel, path, out_profiles, primary, quic):
    """Copy [profile.*] of one config, renamed to be unique."""
    sections = parse_config(path)
    if sections is None:
        return
    stem = sanitize(os.path.basename(rel).rsplit(".", 1)[0])
    rename = {}
    for name, _lines in sections:
        if name.startswith(PROFILE_PREFIX):
            old = name[len(PROFILE_PREFIX):]
            rename[old] = "%s_%s" % (stem, sanitize(old))
    for name, lines in sections:
        if not name.startswith(PROFILE_PREFIX):
            continue
        old = name[len(PROFILE_PREFIX):]
        new = rename[old]
        fixed = []
        for line in lines:
            line = re.sub(r"^(next_on_fail\s*=\s*)(\S+)",
                          lambda m: m.group(1) + rename.get(m.group(2),
                                                            m.group(2)),
                          line)
            fixed.append(line)
        out_profiles.append((new, fixed))
        body = "\n".join(fixed)
        if "quic_block" in body or "filter_proto = udp" in body:
            quic[rel] = new
        elif rel not in primary:
            primary[rel] = new


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bench", default="/tmp/rvbench")
    ap.add_argument("--out", default="etc/presets/auto-routes.conf")
    ap.add_argument("--root", default=".")
    ap.add_argument("--min-ms", type=int, default=1500,
                    help="an 'ok' slower than this is not a win")
    ap.add_argument("--min-domains", type=int, default=1)
    args = ap.parse_args()

    patterns = ["etc/matrix/*.conf", "etc/matrix-ws/*.conf",
                "etc/matrix-deep/*.conf", "etc/matrix-quick/*.conf",
                "etc/video/*.conf",
                "etc/presets/*.conf", "etc/best/*.conf", "etc/variants/*.conf"]
    configs = {}
    for pat in patterns:
        for path in sorted(glob.glob(os.path.join(args.root, pat))):
            rel = os.path.relpath(path, args.root)
            if os.path.abspath(path) == os.path.abspath(args.out):
                continue
            configs[rel] = path

    bench = bench_results(args.bench)
    if not bench:
        print("rvgen: no rvbench JSON in %s (run rvbench first)" % args.bench,
              file=sys.stderr)
        return 2

    best = {}                        # domain -> (config, ms)
    for rel, path in configs.items():
        results = bench.get(rel.replace("/", "_"))
        if not results:
            continue
        for domain, (status, ms) in results.items():
            if status != "ok" or ms > args.min_ms:
                continue
            cur = best.get(domain)
            if cur is None or ms < cur[1]:
                best[domain] = (rel, ms)

    if not best:
        print("rvgen: every domain failed or was too slow", file=sys.stderr)
        return 1

    per_config = {}
    for domain, (rel, _ms) in best.items():
        per_config.setdefault(rel, []).append(domain)
    winners = {r: d for r, d in per_config.items()
               if len(d) >= args.min_domains}
    if not winners:
        return 1
    default_rel = max(winners, key=lambda r: len(winners[r]))

    profiles, primary, quic = [], {}, {}
    for rel in sorted(winners):
        merge_profiles(rel, configs[rel], profiles, primary, quic)
    if not primary:
        print("rvgen: winning configs have no usable profiles", file=sys.stderr)
        return 1

    out = ["# Generated by tools/rvgen.py from rvbench results.",
           "# Re-run rvgen instead of editing by hand.", "",
           "[global]", "interface = auto", "tx_mark = 0x5256",
           "auto_ttl = true", "queue_num = 200", "log_level = info",
           "default_profile = %s" % primary[default_rel], ""]
    for name, lines in profiles:
        out.append("[profile.%s]" % name)
        out.extend(lines)
        out.append("")

    chunk = 12
    for rel, domains in sorted(winners.items()):
        if rel not in primary:
            continue
        stem = sanitize(os.path.basename(rel).rsplit(".", 1)[0])
        for i in range(0, len(domains), chunk):
            part = ", ".join(sorted(domains[i:i + chunk]))
            out.append("[route.%s]" % stem if i == 0
                       else "[route.%s_%d]" % (stem, i // chunk))
            out.append("sni = " + part)
            out.append("profile = %s" % primary[rel])
            out.append("")
            if rel in quic:
                out.append("[route.%s_quic]" % stem if i == 0
                           else "[route.%s_quic_%d]" % (stem, i // chunk))
                out.append("sni = " + part)
                out.append("profile = %s" % quic[rel])
                out.append("")

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fp:
        fp.write("\n".join(out) + "\n")

    print("rvgen: %d domains routed from %d config(s)" %
          (len(best), len(winners)))
    for rel in sorted(winners, key=lambda r: -len(winners[r])):
        print("  %-50s %2d domains%s" % (rel, len(winners[rel]),
                                         "  (default)"
                                         if rel == default_rel else ""))
    print("rvgen: wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

