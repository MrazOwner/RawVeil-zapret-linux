#!/usr/bin/env python3
"""videocheck - probe video/CDN hosts the way rvcheck probes sites.

  ./videocheck.py [-s hosts.txt] [--timeout 3] [-j] [--json-out FILE]

For every host: DNS, TCP:443, TLS handshake (SNI), then a minimal HTTP GET to
measure the time to the first byte.  Lines are printed as results arrive.
"""
import argparse, json, socket, ssl, sys, time

BIND_IFACE = ""
from concurrent.futures import ThreadPoolExecutor, as_completed


def bind_iface(sock):
    if not BIND_IFACE:
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, 25, BIND_IFACE.encode() + b"\0")
    except OSError:
        pass


def probe(host, timeout):
    res = {"host": host, "status": "ok", "dns_ms": 0, "tls_ms": 0,
           "ttfb_ms": 0, "ip": "", "detail": ""}
    t0 = time.time()
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
        infos = [i for i in infos if i[0] == socket.AF_INET] or infos
        ip = infos[0][4][0]
        res["ip"] = ip
    except Exception as e:
        res["status"] = "dns_fail"
        res["detail"] = str(e)[:60]
        return res
    res["dns_ms"] = int((time.time() - t0) * 1000)

    family = socket.AF_INET6 if ":" in res["ip"] else socket.AF_INET
    t1 = time.time()
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        bind_iface(sock)
        sock.settimeout(timeout)
        sock.connect((res["ip"], 443))
    except Exception as e:
        res["status"] = "tcp_fail"
        res["detail"] = str(e)[:60]
        return res
    res["tcp_ms"] = int((time.time() - t1) * 1000)

    ctx = ssl.create_default_context()
    t2 = time.time()
    try:
        ss = ctx.wrap_socket(sock, server_hostname=host)
        cert = ss.getpeercert()
        names = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        if names and not any(n == host or (n.startswith("*.") and
                             host.endswith(n[1:])) for n in names):
            res["status"] = "cert_mismatch"
            res["detail"] = "cert for " + ",".join(names[:2])
    except ssl.SSLCertVerificationError as e:
        res["status"] = "cert_mismatch"
        res["detail"] = (e.verify_message or str(e))[:60]
        return res
    except Exception as e:
        res["status"] = "tls_fail"
        res["detail"] = str(e)[:60]
        return res
    res["tls_ms"] = int((time.time() - t2) * 1000)

    t3 = time.time()
    try:
        ss.sendall(b"GET / HTTP/1.1\r\nHost: " + host.encode() +
                   b"\r\nConnection: close\r\nUser-Agent: rv-check\r\n\r\n")
        data = ss.recv(64)
        res["ttfb_ms"] = int((time.time() - t3) * 1000)
        if not data:
            res["status"] = "tls_fail"
            res["detail"] = "empty response"
    except Exception as e:
        res["status"] = "tls_fail"
        res["detail"] = str(e)[:60]
    finally:
        try:
            ss.close()
        except Exception:
            pass
    return res


def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("-s", "--sites", default="tools/video_hosts.txt")
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("-j", "--jobs", type=int, default=16)
    ap.add_argument("-i", "--interface", default="")
    ap.add_argument("--json-out")
    args = ap.parse_args()
    global BIND_IFACE
    BIND_IFACE = args.interface

    hosts = []
    with open(args.sites) as fh:
        for line in fh:
            line = line.split("#", 1)[0].strip()
            if line:
                hosts.append(line)
    if not hosts:
        print("no hosts in", args.sites, file=sys.stderr)
        return 1

    results = {}
    ok = 0
    with ThreadPoolExecutor(max_workers=args.jobs) as ex:
        futs = {ex.submit(probe, h, args.timeout): h for h in hosts}
        for fut in as_completed(futs):
            r = fut.result()
            results[r["host"]] = r
            if r["status"] == "ok":
                ok += 1
            print("%-40s %-14s %6s ms  tls %5s ms  ttfb %5s ms  %s" % (
                r["host"], r["status"], r.get("dns_ms", 0),
                r.get("tls_ms", 0), r.get("ttfb_ms", 0),
                r["ip"] or r["detail"]), flush=True)

    print("\n%d/%d OK" % (ok, len(results)))
    bad = sorted(h for h, r in results.items() if r["status"] != "ok")
    if bad:
        print("failing:", ", ".join(bad))
    if args.json_out:
        with open(args.json_out, "w") as fh:
            json.dump(results, fh, indent=1)
    return 0 if bad == [] else 2


if __name__ == "__main__":
    sys.exit(main())
