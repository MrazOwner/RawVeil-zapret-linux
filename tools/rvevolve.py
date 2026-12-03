#!/usr/bin/env python3
"""rvevolve - evolutionary search for desync strategies.

A strategy is a small genome; the generator materialises it into a normal
RawVeil config, evaluates it, then breeds the next generation (tournament
selection + uniform crossover + mutation, with elitism).

Evaluation is pluggable:

  # 1) real measurement on this machine (needs root, runs rawveil + rvcheck)
  sudo ./tools/rvevolve.py --probe 'sudo ./build/rawveil on --config {cfg} -i enp7s0 --dns-off && python3 tools/rvcheck.py -s tools/check_sites.txt -j 3 --json-out {json}; sudo ./build/rawveil off'

  # 2) offline: reuse rvbench JSONs already in /tmp/rvbench
  ./tools/rvevolve.py --offline /tmp/rvbench

  # 3) dry run: no network, deterministic model (for testing the search)
  ./tools/rvevolve.py --fake-fitness
"""
import argparse
import glob
import hashlib
import json
import os
import random
import subprocess
import sys
import time

SPLIT_MODES = ["pos1", "pos2", "middle", "midsld"]
WSSIZES = ["none", "range48", "fix8"]
LISTS = ""
DATA = ["none", "d2"]


def random_genome(rng):
    return {
        "split": rng.choice(SPLIT_MODES),
        "segments": rng.randint(2, 5),
        "reverse": rng.randint(0, 1),
        "fake": rng.choice(["none", "fake2", "fake3"]),
        "wssize": rng.choice(WSSIZES),
        "data": rng.choice(DATA),
        "fake_ttl": rng.choice([3, 4, 6, 8]),
        "badseq": rng.choice([0, 0, 1, 2, 3]),
        "psh": rng.choice([0, 1]),
        "ack": rng.choice([0, 1]),
        "split_all": rng.choice([0, 0, 1]),
        "seqovl": rng.choice([0, 0, 1, 8, 32, 64]),
        "quic_vn": rng.choice([0, 1, 2]),
        "tls_split": rng.choice([0, 1]),
        "badcksum": rng.choice([0, 0, 1]),
        "payload": rng.choice(["synthetic", "synthetic", "blob"]),
        "quic": rng.choice(["block", "block", "fragment", "crypto"]),
        "mss": rng.choice([0, 0, 1200, 1360, 1400]),
    }


def mutate(g, rng, rate=0.35):
    out = dict(g)
    for key in list(out):
        if rng.random() >= rate:
            continue
        if key == "split":
            out[key] = rng.choice(SPLIT_MODES)
        elif key == "segments":
            out[key] = min(5, max(2, out[key] + rng.choice([-1, 1])))
        elif key == "reverse":
            out[key] = 1 - out[key]
        elif key == "fake":
            out[key] = rng.choice(["none", "fake2", "fake3"])
        elif key == "wssize":
            out[key] = rng.choice(WSSIZES)
        elif key == "data":
            out[key] = rng.choice(DATA)
        elif key == "fake_ttl":
            out[key] = rng.choice([3, 4, 6, 8])
        elif key == "badseq":
            out[key] = rng.choice([0, 1, 2, 3])
        elif key in ("psh", "ack", "badcksum"):
            out[key] = 1 - out[key]
        elif key == "split_all":
            out[key] = 1 - out[key]
        elif key == "seqovl":
            out[key] = rng.choice([0, 1, 8, 32, 64])
        elif key == "quic_vn":
            out[key] = rng.choice([0, 1, 2])
        elif key == "tls_split":
            out[key] = 1 - out[key]
        elif key == "payload":
            out[key] = rng.choice(["synthetic", "blob"])
        elif key == "quic":
            out[key] = rng.choice(["block", "fragment", "crypto"])
        elif key == "mss":
            out[key] = rng.choice([0, 1200, 1360, 1400])
    return out


def crossover(a, b, rng):
    return {k: (a[k] if rng.random() < 0.5 else b[k]) for k in a}


def split_line(g):
    if g["split"] == "pos1":
        return "split_pos = 1"
    if g["split"] == "pos2":
        return "split_pos = 2"
    return "split_sni = %s" % g["split"]


def to_config(g):
    lines = ["[global]", "interface = auto", "tx_mark = 0x5256",
             "auto_ttl = true", "queue_num = 200", "log_level = info"]
    if g.get("mss"):
        lines.append("mss = %d" % g["mss"])
    lines += ["",
              "[profile.gen]", "enabled = true", "filter_proto = tcp",
              "filter_ports = 443", "filter_l7 = tls"]
    if g["fake"] == "none":
        lines.append("strategy = multisplit")
        lines.append(split_line(g))
    else:
        lines.append("strategy = fakedsplit")
        lines.append(split_line(g))
        lines.append("fake_count = %s" % g["fake"][-1])
        lines.append("fake_sni = www.wikipedia.org")
    if LISTS:
        lines.append("lists = %s" % LISTS)
    lines.append("segments = %d" % g["segments"])
    lines.append("split_reverse = %d" % g["reverse"])
    if g["wssize"] == "range48":
        lines += ["wssize_min = 4", "wssize_max = 8"]
    elif g["wssize"] == "fix8":
        lines.append("wssize = 8")
    if g["data"] == "d2":
        lines += ["desync_data_packets = 2", "desync_data_bytes = 65536"]
    if g["fake"] != "none":
        lines.append("fake_ttl = %d" % g["fake_ttl"])
    if g["badseq"]:
        lines.append("badseq = %d" % g["badseq"])
    if g["psh"]:
        lines.append("psh_disorder = 1")
    if g["ack"]:
        lines.append("ack_disorder = 1")
    if g["split_all"]:
        lines.append("split_all = 1")
    if g["seqovl"]:
        lines.append("seqovl = %d" % g["seqovl"])
    if g["tls_split"]:
        lines.append("tls_record_split = 1")
    if g["badcksum"]:
        lines.append("fake_bad_checksum = 1")
    if g["payload"] == "blob" and g["fake"] != "none":
        lines.append("fake_payload_type = blob")
        lines.append("fake_blob = /tmp/rv-hello.bin")
    lines += ["replace_original = true", "on_verified = bypass",
              "on_rst = bypass", "on_timeout = bypass", "",
              "[profile.gen_quic]", "enabled = true", "filter_proto = udp",
              "filter_ports = 443", "filter_l7 = quic_initial",
              "strategy = quic_%s" % ("block" if g["quic"] == "block"
                                      else g["quic"]),
              "replace_original = false"]
    if g["quic_vn"]:
        lines.append("quic_vn = %d" % g["quic_vn"])
    lines.append("")
    return "\n".join(lines)


def genome_id(g):
    blob = json.dumps(g, sort_keys=True).encode()
    return hashlib.sha1(blob).hexdigest()[:10]


# ---------------------------------------------------------------- evaluation

def fake_fitness(g):
    """Deterministic stand-in used to test the search itself."""
    score = 0.0
    score += 0.40 if g["split"] == "midsld" else 0.0
    score += 0.25 if g["split"] == "middle" else 0.0
    score += 0.30 if g["segments"] == 3 else -0.05 * abs(g["segments"] - 3)
    score += 0.10 if g["reverse"] else 0.0
    score += 0.08 if g["fake"] == "fake2" else 0.0
    score += 0.05 if g["wssize"] == "range48" else 0.0
    score -= 0.10 if g["data"] == "d2" else 0.0
    noise = int(genome_id(g)[:2], 16) / 255.0 * 0.10
    return score + noise


def broken_domains(baseline):
    """Domains that do NOT work without RawVeil: only those are worth fixing."""
    if not baseline:
        return None
    return {d for d, r in baseline.items() if r.get("status") != "ok"}


def score_against(results, broken, baseline=None):
    """Fraction of baseline-broken domains fixed, minus a regression penalty.

    Breaking a domain that used to work is worse than failing to fix one: the
    first is a visible regression for the user, the second is the status quo.
    """
    if broken:
        fixed = sum(1 for d in broken
                    if results.get(d, {}).get("status") == "ok")
        score = fixed / max(1, len(broken))
    else:
        ok = sum(1 for r in results.values() if r.get("status") == "ok")
        score = ok / max(1, len(results))

    good = {d for d, r in (baseline or {}).items()
            if r.get("status") == "ok"}
    if good:
        broke = sum(1 for d in good
                    if d in results and results[d].get("status") != "ok")
        score -= 0.5 * broke / max(1, len(good))
    return max(0.0, min(1.0, score))


def offline_fitness(g, bench, broken, baseline=None):
    """Score against rvbench JSONs: how many broken domains this config fixed."""
    cfg = to_config(g)
    if cfg in bench:
        data = {d: {"status": st} for d, (st, _ms) in bench[cfg].items()}
        return score_against(data, broken, baseline)
    return 0.0


def load_bench(path):
    out = {}
    for p in glob.glob(os.path.join(path, "*.json")):
        try:
            with open(p, "r", encoding="utf-8") as fp:
                out[os.path.basename(p)[:-5]] = json.load(fp)
        except (OSError, ValueError):
            continue
    return out


def probe_fitness(g, template, workdir, timeout=180, broken=None,
                  baseline=None):
    """Run the real measurement: template is a shell command with {cfg}/{json}."""
    cfg_path = os.path.join(workdir, "gen-%s.conf" % genome_id(g))
    json_path = cfg_path[:-5] + ".json"
    with open(cfg_path, "w", encoding="utf-8") as fp:
        fp.write(to_config(g))
    cmd = (template.replace("{cfg}", cfg_path)
                    .replace("{json}", json_path))
    log_path = cfg_path + ".log"
    try:
        with open(log_path, "w", encoding="utf-8") as log:
            subprocess.run(cmd, shell=True, check=False, timeout=timeout,
                           start_new_session=True,
                           stdout=log, stderr=subprocess.STDOUT)
    except subprocess.TimeoutExpired:
        print("      probe timed out after %ds (see %s)" % (timeout, log_path))
        subprocess.run("sudo ./build/rawveil off >/dev/null 2>&1", shell=True)
        return 0.0
    try:
        with open(json_path, "r", encoding="utf-8") as fp:
            data = json.load(fp)
    except (OSError, ValueError):
        print("      probe produced no result; last log lines:")
        try:
            with open(log_path, "r", encoding="utf-8") as log:
                for line in log.readlines()[-3:]:
                    print("        " + line.rstrip())
        except OSError:
            pass
        return 0.0
    return score_against(data, broken, baseline)


# ------------------------------------------------------------------- search

def evolve(args):
    rng = random.Random(args.seed)
    bench = load_bench(args.offline) if args.offline else {}
    broken = None
    baseline = {}
    if args.baseline:
        try:
            with open(args.baseline, "r", encoding="utf-8") as fp:
                baseline = json.load(fp)
                broken = broken_domains(baseline)
                print("baseline: %d broken domain(s) to fix" % len(broken))
        except (OSError, ValueError) as exc:
            print("baseline unreadable (%s); scoring all domains" % exc)

    def fitness(g):
        if args.fake_fitness:
            return fake_fitness(g)
        if args.offline:
            return offline_fitness(g, bench, broken, baseline)
        return probe_fitness(g, args.probe, args.workdir,
                             args.probe_timeout, broken, baseline)

    population = [random_genome(rng) for _ in range(args.population)]
    seen = {}

    for gen in range(args.generations):
        scored = []
        for idx, g in enumerate(population, 1):
            key = genome_id(g)
            if key not in seen:
                started = time.time()
                seen[key] = fitness(g)
                print("  gen %d eval %d/%d: %.3f (%.0fs)" %
                      (gen + 1, idx, len(population), seen[key],
                       time.time() - started), flush=True)
            scored.append((seen[key], g))
        scored.sort(key=lambda x: -x[0])
        best_score, best = scored[0]
        print("gen %2d: best %.3f  %s" %
              (gen + 1, best_score, json.dumps(best, sort_keys=True)))

        elite = [g for _s, g in scored[:args.elite]]
        next_pop = list(elite)
        while len(next_pop) < args.population:
            a = max(rng.sample(scored, min(3, len(scored))), key=lambda x: x[0])[1]
            b = max(rng.sample(scored, min(3, len(scored))), key=lambda x: x[0])[1]
            child = crossover(a, b, rng)
            if rng.random() < args.mutation:
                child = mutate(child, rng)
            next_pop.append(child)
        population = next_pop

    for g in population:
        key = genome_id(g)
        if key not in seen:
            seen[key] = fitness(g)
    scored = sorted(((seen[genome_id(g)], g) for g in population),
                    key=lambda x: -x[0])
    best_score, best = scored[0]
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fp:
        fp.write(to_config(best))
    print("\nbest fitness: %.3f" % best_score)
    print("genome: %s" % json.dumps(best, sort_keys=True))
    print("written: %s" % args.out)
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="etc/presets/evolved-best.conf")
    ap.add_argument("--population", type=int, default=8)
    ap.add_argument("--generations", type=int, default=5)
    ap.add_argument("--elite", type=int, default=2)
    ap.add_argument("--mutation", type=float, default=0.35)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--fake-fitness", action="store_true",
                    help="no network: deterministic model, tests the search")
    ap.add_argument("--offline", metavar="BENCH_DIR",
                    help="score against rvbench JSONs (no network)")
    ap.add_argument("--probe", metavar="CMD",
                    help="shell command with {cfg} and {json} placeholders")
    ap.add_argument("--workdir", default="/tmp/rvevolve")
    ap.add_argument("--interface", default="",
                    help="interface for the built-in probe template")
    ap.add_argument("--sites", default="tools/check_sites.txt")
    ap.add_argument("--probe-timeout", type=int, default=180)
    ap.add_argument("--baseline", default="",
                    help="rvcheck JSON taken WITHOUT RawVeil; only domains "
                         "broken there count toward the score")
    ap.add_argument("--lists", default="",
                    help="inject 'lists = <path>' into generated profiles")
    args = ap.parse_args()

    if not args.probe and args.interface:
        args.probe = (
            "sudo ./build/rawveil on --config {cfg} -i " + args.interface +
            " --dns-off && python3 tools/rvcheck.py -s " + args.sites +
            " -j 3 -t 3 --json-out {json}; sudo ./build/rawveil off")
    if not (args.fake_fitness or args.offline or args.probe):
        ap.error("give --interface, or one of --fake-fitness/--offline/--probe")
    global LISTS
    LISTS = ""
    if args.lists:
        cand = os.path.abspath(args.lists)
        if not os.path.isfile(cand):
            alt = os.path.abspath(os.path.join("etc", "lists",
                                               os.path.basename(args.lists)))
            if os.path.isfile(alt):
                cand = alt
            else:
                ap.error("list file not found: %s (try etc/lists/broad.txt)"
                         % args.lists)
        LISTS = cand
    os.makedirs(args.workdir, exist_ok=True)
    if args.probe:
        print("note: --probe runs rawveil and needs root + interface set\n")
    return evolve(args)


if __name__ == "__main__":
    sys.exit(main())

