#!/usr/bin/env python3
"""gen-quick-matrix - small targeted config matrix for the current goal.

Goal: make YouTube video (youtubei.googleapis.com etc.) work while keeping
SoundCloud and Discord on the known-working base profile:

  base      = multisplit, split_sni=midsld, segments=3, split_reverse=1
  quic_block= udp/443 quic_initial -> quic_block (force TCP fallback)

Each variant adds a [profile.api] plus a [route.youtube_api] for the YouTube
API hosts (variant 12 also routes googlevideo/gvt1 media hosts to [profile.media]).
The variants differ in exactly one or two dimensions (seqovl, pattern, SNI
poison, disorder, fakedsplit, TLS record split, URG, MSS, QUIC crypto split,
...) so one `rvbench --only quick` run shows what actually helps.

Usage:
  ./tools/gen-quick-matrix.py
  ./tools/gen-quick-matrix.py --keep            # do not delete old quick-*
  ./tools/gen-quick-matrix.py --out-dir /tmp/q --prefix trial

Default --clean removes only <prefix>-*.conf in the output directory.
Every generated config is validated before the script reports success:
config load + validate + expand_args + rv_engine_create_offline, using a
throwaway harness compiled in a temp dir (no root, no daemon).

Then run, with VPN off:
  sudo ./tools/rvbench.sh --only quick -j 3 --baseline
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT_DIR = ROOT / "etc" / "matrix-quick"
BLOB = ROOT / "etc" / "blobs" / "google_ch.bin"

YOUTUBE_API_SNIS = "youtubei.googleapis.com, youtube.googleapis.com, play.googleapis.com"
YOUTUBE_MEDIA_SNIS = "googlevideo.com, gvt1.com"

GLOBAL_BASE = [
    ("interface", "auto"),
    ("tx_mark", "0x5256"),
    ("auto_ttl", "true"),
    ("queue_num", "200"),
    ("log_level", "info"),
]

# Known-working default used for SoundCloud/Discord and for the YouTube page.
BASE_FIELDS = [
    ("enabled", "true"),
    ("filter_proto", "tcp"),
    ("filter_ports", "443"),
    ("filter_l7", "tls"),
    ("strategy", "multisplit"),
    ("split_sni", "midsld"),
    ("segments", "3"),
    ("split_reverse", "1"),
    ("replace_original", "true"),
    ("on_verified", "bypass"),
    ("on_rst", "next"),
    ("on_timeout", "bypass"),
]

QUIC_BASE_FIELDS = [
    ("enabled", "true"),
    ("filter_proto", "udp"),
    ("filter_ports", "443"),
    ("filter_l7", "quic_initial"),
    ("strategy", "quic_block"),
    ("replace_original", "false"),
]

HARNESS_SOURCE = r"""
#include "config.h"
#include "strategies.h"

#include <stdio.h>
#include <string.h>

static void config_dir(const char *path, char *out, size_t outsz)
{
    const char *slash = strrchr(path, '/');
    size_t n;

    if (slash == NULL) {
        snprintf(out, outsz, ".");
        return;
    }
    n = (size_t)(slash - path);
    if (n == 0) {
        n = 1;
    }
    if (n >= outsz) {
        n = outsz - 1;
    }
    memcpy(out, path, n);
    out[n] = '\0';
}

int main(int argc, char **argv)
{
    int i;
    int failures = 0;

    for (i = 1; i < argc; i++) {
        rv_config cfg;
        char err[512] = {0};
        char dir[1024];
        rv_engine *engine;

        rv_config_defaults(&cfg);
        if (rv_config_load(&cfg, argv[i], 1) != 0) {
            printf("FAIL load %s\n", argv[i]);
            failures++;
            rv_config_free(&cfg);
            continue;
        }
        if (rv_config_validate(&cfg) != 0) {
            printf("FAIL validate %s\n", argv[i]);
            failures++;
            rv_config_free(&cfg);
            continue;
        }
        if (rv_config_expand_args(&cfg, argv[i]) != 0) {
            printf("FAIL expand_args %s\n", argv[i]);
            failures++;
            rv_config_free(&cfg);
            continue;
        }
        config_dir(argv[i], dir, sizeof(dir));
        err[0] = '\0';
        engine = rv_engine_create_offline(&cfg, dir, err, sizeof(err));
        if (engine == NULL) {
            printf("FAIL engine %s: %s\n", argv[i], err);
            failures++;
        } else {
            rv_engine_destroy(engine);
        }
        rv_config_free(&cfg);
    }
    printf("validated %d config(s), %d failure(s)\n", argc - 1, failures);
    return failures == 0 ? 0 : 1;
}
"""


def api_fields(overrides: dict) -> list[tuple[str, str]]:
    """BASE_FIELDS with replacements/removals, then extra keys.

    A dict value of None drops that BASE_FIELDS key; keys that are not part of
    BASE_FIELDS (seqovl, fake_*, disorder_order, tls_record_split, ...) are
    appended in insertion order.
    """
    base_keys = {key for key, _ in BASE_FIELDS}
    fields: list[tuple[str, str]] = []
    for key, value in BASE_FIELDS:
        if key in overrides:
            if overrides[key] is None:
                continue
            fields.append((key, overrides[key]))
        else:
            fields.append((key, value))
    for key, value in overrides.items():
        if key not in base_keys and value is not None:
            fields.append((key, value))
    return fields


def quic_fields(strategy: str) -> list[tuple[str, str]]:
    return [(key, strategy if key == "strategy" else value)
            for key, value in QUIC_BASE_FIELDS]


def sequence_pattern_fields(blob_rel: str) -> list[tuple[str, str]]:
    return [("seqovl_pattern", "fake"), ("fake_blob", blob_rel)]


def render_config(global_extra: list[tuple[str, str]],
                  profiles: list[tuple[str, list[tuple[str, str]]]],
                  routes: list[tuple[str, str, str]]) -> str:
    lines: list[str] = ["[global]"]
    for key, value in GLOBAL_BASE + global_extra:
        lines.append(f"{key} = {value}")
    lines.append("")
    for name, fields in profiles:
        lines.append(f"[profile.{name}]")
        for key, value in fields:
            lines.append(f"{key} = {value}")
        lines.append("")
    for name, sni, profile in routes:
        lines.append(f"[route.{name}]")
        lines.append(f"sni = {sni}")
        lines.append(f"profile = {profile}")
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def build_variants(blob_rel: str) -> list[dict]:
    """Variant table; every entry is one generated quick-*.conf."""
    seq = sequence_pattern_fields(blob_rel)
    api_route = [("youtube_api", YOUTUBE_API_SNIS, "api")]
    media_route = [("youtube_media", YOUTUBE_MEDIA_SNIS, "media")]

    variants: list[dict] = []

    def add(slug: str, api: dict | None, *, api_extra: list | None = None,
            quic: str = "quic_block", media: bool = False,
            routes: bool = True, global_extra: list | None = None) -> None:
        variants.append({
            "slug": slug,
            "api": api,
            "api_extra": api_extra or [],
            "quic": quic,
            "media": media,
            "routes": routes,
            "global_extra": global_extra or [],
        })

    # 00 control: known-working base + quic_block, no youtube-api route.
    add("00-control", None, routes=False)

    # 01-13: YouTube API gets its own profile + route.
    add("01-api-seqovl600-zero", {"seqovl": "600"})
    add("02-api-seqovl600-fake", {"seqovl": "600"}, api_extra=seq)
    add("03-api-seqovl600-sni", {"seqovl": "600",
                                 "seqovl_sni": "www.google.com"})
    add("04-api-seqovl300-fake", {"seqovl": "300"}, api_extra=seq)
    add("05-api-seqovl1200-fake", {"seqovl": "1200"}, api_extra=seq)
    add("06-api-disorder-seqovl600",
        {"seqovl": "600", "split_reverse": "0",
         "disorder_order": "custom:2,0,1"}, api_extra=seq)
    add("07-api-fakedsplit-seqovl600",
        {"seqovl": "600", "strategy": "fakedsplit", "segments": "3",
         "split_reverse": "1", "fake_count": "2", "fake_ttl": "4",
         "fake_order": "before", "fake_sni": "www.wikipedia.org"},
        api_extra=seq)
    add("08-api-recsplit-seqovl600",
        {"seqovl": "600", "tls_record_split": "2"}, api_extra=seq)
    add("09-api-urg-seqovl600",
        {"seqovl": "600", "tcp_urg_oob": "true"}, api_extra=seq)
    add("10-api-mss-seqovl600", {"seqovl": "600"}, api_extra=seq,
        global_extra=[("mss", "1360")])
    add("11-api-quiccrypto-seqovl600", {"seqovl": "600"}, api_extra=seq,
        quic="quic_crypto")
    add("12-api-media-seqovl600", {"seqovl": "600"}, api_extra=seq,
        media=True)
    add("13-api-pos1-seqovl600",
        {"split_sni": None, "split_pos": "1", "segments": "2",
         "seqovl": "600"}, api_extra=seq)
    return variants


def render_variant(variant: dict, blob_rel: str) -> str:
    profiles: list[tuple[str, list[tuple[str, str]]]] = [
        ("base", list(BASE_FIELDS)),
    ]
    routes: list[tuple[str, str, str]] = []

    api = variant["api"]
    if api is not None:
        profiles.append(("api", api_fields(api) + variant["api_extra"]))
        if variant["routes"]:
            routes.append(("youtube_api", YOUTUBE_API_SNIS, "api"))
    if variant["quic"] == "quic_block":
        profiles.append(("quic_block", quic_fields("quic_block")))
    elif variant["quic"] == "quic_crypto":
        profiles.append(("quic_crypto", quic_fields("quic_crypto_split")))
    else:
        raise ValueError(f"unknown quic variant: {variant['quic']}")

    if variant["media"]:
        profiles.append(("media", api_fields({"seqovl": "600"})
                         + sequence_pattern_fields(blob_rel)))
        routes.append(("youtube_media", YOUTUBE_MEDIA_SNIS, "media"))

    return render_config(variant["global_extra"], profiles, routes)


def clean_output(out_dir: Path, prefix: str) -> int:
    removed = 0
    for path in sorted(out_dir.glob(f"{prefix}-*.conf")):
        path.unlink()
        removed += 1
    return removed


def validate_configs(configs: list[Path]) -> int:
    """Compile the offline harness in a temp dir and validate every config."""
    cc = os.environ.get("CC", "cc")
    sources = [
        ROOT / "src" / "engine.c",
        ROOT / "src" / "hostlist.c",
        ROOT / "src" / "dataphase.c",
        ROOT / "src" / "tls_parser.c",
        ROOT / "src" / "l7.c",
        ROOT / "src" / "quic.c",
        ROOT / "src" / "netbuild.c",
        ROOT / "src" / "sender.c",
        ROOT / "src" / "tracker.c",
        ROOT / "src" / "config.c",
        ROOT / "src" / "log.c",
        ROOT / "src" / "packet.c",
    ] + sorted((ROOT / "src" / "actions").glob("*.c"))

    with tempfile.TemporaryDirectory(prefix="rv-quick-verify-") as tmp:
        tmp_dir = Path(tmp)
        harness_c = tmp_dir / "quick_validate.c"
        harness_bin = tmp_dir / "quick_validate"
        harness_c.write_text(HARNESS_SOURCE)

        cmd = [
            cc, "-D_GNU_SOURCE", f"-I{ROOT / 'include'}", "-std=c11",
            "-O0", "-g", "-pthread", "-o", str(harness_bin),
            str(harness_c), *[str(src) for src in sources],
            "-pthread", "-lssl", "-lcrypto",
        ]
        build = subprocess.run(cmd, capture_output=True, text=True)
        if build.returncode != 0:
            print("offline validation harness failed to build:",
                  file=sys.stderr)
            print(build.stderr.strip(), file=sys.stderr)
            return -1

        run = subprocess.run([str(harness_bin)] + [str(c) for c in configs],
                             capture_output=True, text=True)
        output = (run.stdout + run.stderr).strip()
        if run.returncode != 0:
            print("offline validation FAILED:", file=sys.stderr)
            print(output, file=sys.stderr)
            return -1
        lines = output.splitlines()
        summary = next((line for line in reversed(lines)
                        if line.startswith("validated ")),
                       lines[-1] if lines else "(no output)")
        print(f"offline validation: {summary}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Generate the quick YouTube/SoundCloud/Discord matrix.")
    ap.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR),
                    help=f"output directory (default: {DEFAULT_OUT_DIR})")
    ap.add_argument("--prefix", default="quick",
                    help="generated file prefix, only <prefix>-*.conf is "
                         "cleaned (default: quick)")
    ap.add_argument("--keep", action="store_true",
                    help="do not remove previously generated <prefix>-*.conf")
    args = ap.parse_args()

    out_dir = Path(args.out_dir).expanduser()
    if not out_dir.is_absolute():
        out_dir = (Path.cwd() / out_dir).resolve()
    if not BLOB.is_file():
        print(f"error: missing fake blob {BLOB}", file=sys.stderr)
        return 1

    out_dir.mkdir(parents=True, exist_ok=True)

    removed = 0
    if not args.keep:
        removed = clean_output(out_dir, args.prefix)
    blob_rel = os.path.relpath(BLOB, out_dir)

    variants = build_variants(blob_rel)
    written: list[Path] = []
    for variant in variants:
        path = out_dir / f"{args.prefix}-{variant['slug']}.conf"
        path.write_text(render_variant(variant, blob_rel))
        written.append(path)

    print(f"generated {len(written)} config(s) in {out_dir}")
    print(f"clean: removed {removed} old {args.prefix}-*.conf "
          f"({'--keep' if args.keep else 'default'})")
    print(f"fake_blob: {blob_rel} (relative to the output dir)")

    rc = validate_configs(written)
    if rc != 0:
        return 1

    print()
    print("Next (run with VPN off):")
    print("  sudo ./tools/rvbench.sh --only quick -j 3 --baseline")
    return 0


if __name__ == "__main__":
    sys.exit(main())
