#!/usr/bin/env python3
"""rvcheck - RawVeil connectivity checker.

Checks whether a list of sites actually works through the current network path
(with or without RawVeil enabled) and classifies the failure.  Stdlib only.

    ./tools/rvcheck.py                     # all sites from tools/check_sites.txt
    ./tools/rvcheck.py -d youtube.com -d vk.com
    ./tools/rvcheck.py --repeat 3 --json
    ./tools/rvcheck.py --sites my_sites.txt

Site list format (tools/check_sites.txt), one per line:

    # comment
    youtube.com
    soundcloud.com          # optional trailing comment
    discord.com

Exit code: 0 when every site is OK, 1 otherwise (handy for CI / before-after
comparisons: ./tools/rvcheck.py > before.txt ... > after.txt; diff).
"""
import os
import argparse
import json
import socket
from concurrent.futures import ThreadPoolExecutor
import ssl
import sys
import time

BIND_IFACE = ""
DEFAULT_SITES = "tools/check_sites.txt"
STATUS_ORDER = ["ok", "dns_fail", "tcp_fail", "tcp_timeout", "tls_fail",
                "tls_timeout", "cert_mismatch", "error"]


def load_sites(path, extra):
    sites = []
    try:
        with open(path, "r", encoding="utf-8") as fp:
            for line in fp:
                line = line.split("#", 1)[0].strip()
                if line:
                    sites.append(line.split()[0])
    except OSError as exc:
        if extra:
            print("rvcheck: cannot read %s: %s" % (path, exc), file=sys.stderr)
        elif not extra:
            print("rvcheck: cannot read %s: %s" % (path, exc), file=sys.stderr)
    for item in extra or []:
        sites.append(item.strip())
    seen = set()
    unique = []
    for site in sites:
        if site and site not in seen:
            seen.add(site)
            unique.append(site)
    return unique


def check_site(domain, port, timeout):
    """Return dict(status, ms, detail)."""
    started = time.monotonic()

    def elapsed():
        return int((time.monotonic() - started) * 1000)

    try:
        infos = socket.getaddrinfo(domain, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        return {"status": "dns_fail", "ms": elapsed(), "detail": str(exc)}

    last = {"status": "tcp_fail", "detail": "no address"}
    for family, socktype, proto, _canon, addr in infos:
        sock = None
        try:
            sock = socket.socket(family, socktype, proto)
            if BIND_IFACE:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, 25,
                                    BIND_IFACE.encode() + b"\0")
                except OSError:
                    pass
            sock.settimeout(timeout)
            sock.connect(addr)
        except (socket.timeout, TimeoutError):
            last = {"status": "tcp_timeout", "detail": str(addr[0])}
            if sock:
                sock.close()
            continue
        except OSError as exc:
            last = {"status": "tcp_fail", "detail": "%s (%s)" % (exc, addr[0])}
            if sock:
                sock.close()
            continue

        ctx = ssl.create_default_context()
        try:
            with ctx.wrap_socket(sock, server_hostname=domain) as tls:
                tls.getpeercert()
            return {"status": "ok", "ms": elapsed(), "detail": addr[0]}
        except ssl.SSLCertVerificationError as exc:
            last = {"status": "cert_mismatch",
                    "detail": "%s (%s)" % (exc.verify_message, addr[0])}
        except socket.timeout:
            last = {"status": "tls_timeout",
                    "detail": "tls handshake (%s)" % (addr[0],)}
        except (ssl.SSLError, OSError) as exc:
            last = {"status": "tls_fail",
                    "detail": "%s (%s)" % (exc, addr[0])}
        try:
            sock.close()
        except OSError:
            pass
        # Dual-stack: a broken IPv6 path must not mask a working IPv4 one.
        continue

    out = dict(last)
    out["ms"] = elapsed()
    return out


def run_checks(sites, port, timeout, repeat, jobs):
    """Check all sites in parallel; keep the best result per site."""
    results = {}

    def one(domain):
        best = None
        for _ in range(max(1, repeat)):
            res = check_site(domain, port, timeout)
            if best is None or STATUS_ORDER.index(res["status"]) < \
                    STATUS_ORDER.index(best["status"]):
                best = res
            if best["status"] == "ok":
                break
        return best

    workers = max(1, min(jobs, len(sites)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for domain, res in zip(sites, pool.map(one, sites)):
            results[domain] = res
    return results


def print_table(results, stream=sys.stdout):
    width = max(len(d) for d in results)
    for domain, res in results.items():
        print("%-*s  %-13s %5d ms  %s" % (width, domain, res["status"],
                                          res["ms"], res["detail"]),
              file=stream)
    bad = [d for d, r in results.items() if r["status"] != "ok"]
    hijack = [d for d, r in results.items()
              if r["status"] == "cert_mismatch"]
    print("\n%d/%d OK" % (len(results) - len(bad), len(results)), file=stream)
    if bad:
        print("failing: " + ", ".join(bad), file=stream)
    if hijack:
        print("HIJACK:  " + ", ".join(hijack) +
              "  -> wrong certificate: DNS/route interception; "
              "try --dns-doh / --dns-dot", file=stream)


def main(argv):
    parser = argparse.ArgumentParser(
        description="RawVeil connectivity checker (DPI/TLS reachability)")
    parser.add_argument("-s", "--sites", default=DEFAULT_SITES,
                        help="site list file (default: %s)" % DEFAULT_SITES)
    parser.add_argument("-d", "--domain", action="append", default=[],
                        help="extra domain to check (repeatable)")
    parser.add_argument("-p", "--port", type=int, default=443)
    parser.add_argument("-i", "--interface", default="",
                        help="bind probes to this interface (root)")
    parser.add_argument("-t", "--timeout", type=float, default=3.0)
    parser.add_argument("-j", "--jobs", type=int, default=16,
                        help="parallel checks (default: 16)")
    parser.add_argument("--repeat", type=int, default=1,
                        help="repeat each check N times, keep the best result")
    parser.add_argument("--json", action="store_true",
                        help="JSON on stdout instead of the table")
    parser.add_argument("--json-out", metavar="PATH",
                        help="write JSON to PATH and still print the table")
    args = parser.parse_args(argv)

    sites = load_sites(args.sites, args.domain)
    if not sites:
        print("rvcheck: no sites to check", file=sys.stderr)
        return 2

    results = run_checks(sites, args.port, args.timeout, args.repeat, args.jobs)

    payload = json.dumps(results, indent=2, ensure_ascii=False)
    if args.json_out:
        try:
            with open(args.json_out, "w", encoding="utf-8") as fp:
                fp.write(payload)
        except OSError as exc:
            print("rvcheck: cannot write %s: %s" % (args.json_out, exc),
                  file=sys.stderr)
    if args.json:
        print(payload)
    else:
        print_table(results)

    return 0 if all(r["status"] == "ok" for r in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
