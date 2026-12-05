#!/usr/bin/env python3
"""grab-quic-blob - capture QUIC Initial client packets into raw blob files.

RawWar/ALT11 fake QUIC needs one or two *captured* client-to-server QUIC
Initial datagrams (e.g. quic_google2.bin / quic_google3.bin).  `grab-hello`
only works for TLS records, so this tool grabs the UDP side:

  sudo ./tools/grab-quic-blob.py --out etc/blobs/quic_google2.bin \
                                 --out2 etc/blobs/quic_google3.bin

It starts `tcpdump -i any -U -w <tmp> 'udp port 443'`, asks you to open
YouTube and play a video, waits --timeout seconds (default 15), stops tcpdump
with SIGINT and parses the resulting classic pcap.  Two *distinct* Initials
are written: the first to --out, the second to --out2.

Offline mode (no root, useful for tests/known captures):

  ./tools/grab-quic-blob.py --pcap /tmp/quic.pcap --out /tmp/blob.bin

Only classic pcap is supported (pcapng is rejected with a clear message).
The SNI stays encrypted inside a QUIC Initial, so this tool matches on the
wire header only (version, DCID, Initial packet type, sizes).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import signal
import struct
import subprocess
import sys
import tempfile

QUIC_VERSION_1 = 0x00000001
QUIC_VERSION_2 = 0x6b3343cf

PCAP_MAGIC_LE = b"\xd4\xc3\xb2\xa1"
PCAP_MAGIC_BE = b"\xa1\xb2\xc3\xd4"
PCAP_MAGIC_NS_LE = b"\x4d\x3c\xb2\xa1"
PCAP_MAGIC_NS_BE = b"\xa1\xb2\x3c\x4d"
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LOOPBACK = 0
LINKTYPE_LINUX_SLL2 = 276

ETH_TYPE_IPV4 = 0x0800
ETH_TYPE_IPV6 = 0x86DD
VLAN_ETHERTYPES = (0x8100, 0x88A8, 0x9100)


class ParseError(Exception):
    pass


# --------------------------------------------------------------------------
# pcap container
# --------------------------------------------------------------------------

def _pcap_endianness(header: bytes) -> tuple[str, bool]:
    magic = header[:4]
    if magic == PCAPNG_MAGIC:
        raise ParseError("pcapng is not supported; convert it with "
                         "`editcap -F pcap in.pcapng out.pcap`")
    if magic == PCAP_MAGIC_LE:
        return ("<", False)
    if magic == PCAP_MAGIC_BE:
        return (">", False)
    if magic == PCAP_MAGIC_NS_LE:
        return ("<", True)
    if magic == PCAP_MAGIC_NS_BE:
        return (">", True)
    raise ParseError("not a classic pcap file (unknown magic %s)"
                     % magic.hex())


def iter_pcap_packets(path: str):
    """Yield (linktype, packet_bytes) for every record of a classic pcap."""
    try:
        fp = open(path, "rb")
    except OSError as exc:
        raise ParseError("cannot open %s: %s" % (path, exc)) from exc
    with fp:
        header = fp.read(24)
        if len(header) < 24:
            raise ParseError("%s: truncated pcap header" % path)
        endian, _nano = _pcap_endianness(header)
        linktype = struct.unpack(endian + "I", header[20:24])[0]
        while True:
            rec = fp.read(16)
            if not rec:
                break
            if len(rec) < 16:
                raise ParseError("%s: truncated pcap record header" % path)
            _ts_sec, _ts_frac, incl_len, _orig_len = struct.unpack(
                endian + "IIII", rec)
            if incl_len > 0x4000000:
                raise ParseError("%s: implausible packet length %u"
                                 % (path, incl_len))
            data = fp.read(incl_len)
            if len(data) < incl_len:
                raise ParseError("%s: truncated pcap record" % path)
            yield linktype, data


# --------------------------------------------------------------------------
# L2/L3/L4 parsing
# --------------------------------------------------------------------------

def _loopback_family(data: bytes) -> int:
    if len(data) < 4:
        return -1
    for endian in ("<", ">"):
        family = struct.unpack(endian + "I", data[:4])[0]
        if family in (2, 10, 24, 28, 30):
            return family
    return -1


def l3_from_packet(linktype: int, data: bytes):
    """Return (ethertype_or_version, l3_bytes) or None for non-IP frames."""
    if linktype == LINKTYPE_ETHERNET:
        if len(data) < 14:
            return None
        off = 14
        ethertype = struct.unpack(">H", data[12:14])[0]
        while ethertype in VLAN_ETHERTYPES:
            if len(data) < off + 4:
                return None
            ethertype = struct.unpack(">H", data[off + 2:off + 4])[0]
            off += 4
        if ethertype not in (ETH_TYPE_IPV4, ETH_TYPE_IPV6):
            return None
        return ethertype, data[off:]
    if linktype == LINKTYPE_RAW:
        if not data:
            return None
        version = data[0] >> 4
        if version == 4:
            return ETH_TYPE_IPV4, data
        if version == 6:
            return ETH_TYPE_IPV6, data
        return None
    if linktype == LINKTYPE_LINUX_SLL:
        if len(data) < 16:
            return None
        ethertype = struct.unpack(">H", data[14:16])[0]
        if ethertype not in (ETH_TYPE_IPV4, ETH_TYPE_IPV6):
            return None
        return ethertype, data[16:]
    if linktype == LINKTYPE_LINUX_SLL2:
        if len(data) < 20:
            return None
        ethertype = struct.unpack(">H", data[0:2])[0]
        if ethertype not in (ETH_TYPE_IPV4, ETH_TYPE_IPV6):
            return None
        return ethertype, data[20:]
    if linktype == LINKTYPE_LOOPBACK:
        family = _loopback_family(data)
        if family == 2:
            return ETH_TYPE_IPV4, data[4:]
        if family in (10, 24, 28, 30):
            return ETH_TYPE_IPV6, data[4:]
        return None
    return None


def parse_ipv4(data: bytes):
    if len(data) < 20 or (data[0] >> 4) != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl:
        return None
    total = struct.unpack(">H", data[2:4])[0]
    if total < ihl:
        return None
    total = min(total, len(data))
    frag = struct.unpack(">H", data[6:8])[0]
    if (frag & 0x3FFF) != 0:
        return None  # fragment (offset or MF): QUIC Initial must be whole
    proto = data[9]
    return proto, data[12:16], data[16:20], data[ihl:total]


def parse_ipv6(data: bytes):
    if len(data) < 40 or (data[0] >> 4) != 6:
        return None
    next_hdr = data[6]
    payload_len = struct.unpack(">H", data[4:6])[0]
    end = min(40 + payload_len, len(data))
    pos = 40
    while next_hdr in (0, 43, 60, 51):
        if pos + 2 > end:
            return None
        hdr_len = (data[pos + 1] + 1) * 8 if next_hdr != 51 \
            else (data[pos + 1] + 2) * 4
        if pos + hdr_len > end:
            return None
        next_hdr = data[pos]
        pos += hdr_len
    if next_hdr == 44:  # fragment header: cannot trust a partial datagram
        return None
    return next_hdr, data[8:24], data[24:40], data[pos:end]


def parse_udp(l4: bytes):
    if len(l4) < 8:
        return None
    sport, dport, ulen, _csum = struct.unpack(">HHHH", l4[:8])
    if ulen < 8:
        return None
    end = min(ulen, len(l4))
    return sport, dport, l4[8:end]


def _read_varint(data: bytes, pos: int):
    if pos >= len(data):
        return None, pos
    first = data[pos]
    length = 1 << (first >> 6)
    if pos + length > len(data):
        return None, pos
    value = first & 0x3F
    for i in range(1, length):
        value = (value << 8) | data[pos + i]
    return value, pos + length


def parse_quic_initial(payload: bytes, min_len: int):
    """Return (version, dcid, packet_len) for a client QUIC Initial, else None."""
    if len(payload) < min_len or len(payload) < 7:
        return None
    b0 = payload[0]
    if not (b0 & 0x80) or not (b0 & 0x40):  # long header + fixed bit
        return None
    version = struct.unpack(">I", payload[1:5])[0]
    if version not in (QUIC_VERSION_1, QUIC_VERSION_2):
        return None  # version negotiation (0) and other versions are skipped
    pos = 5
    dcid_len = payload[pos]
    pos += 1
    if dcid_len < 8 or dcid_len > 20 or pos + dcid_len > len(payload):
        return None
    dcid = payload[pos:pos + dcid_len]
    pos += dcid_len
    if pos >= len(payload):
        return None
    scid_len = payload[pos]
    pos += 1
    if scid_len > 20 or pos + scid_len > len(payload):
        return None
    pos += scid_len
    token_len, pos = _read_varint(payload, pos)
    if token_len is None or pos + token_len > len(payload):
        return None
    pos += token_len
    packet_len, pos = _read_varint(payload, pos)
    if packet_len is None or packet_len == 0 or pos + packet_len > len(payload):
        return None
    pkt_type = (b0 >> 4) & 0x03
    # RFC 9000: v1 Initial = type 0; RFC 9369: v2 Initial = type 1.
    if version == QUIC_VERSION_1 and pkt_type != 0:
        return None
    if version == QUIC_VERSION_2 and pkt_type != 1:
        return None
    return version, dcid, pos + packet_len


# --------------------------------------------------------------------------
# capture
# --------------------------------------------------------------------------

def _run_tcpdump(iface: str, timeout: float):
    tmpdir = tempfile.mkdtemp(prefix="grab-quic-")
    pcap_path = os.path.join(tmpdir, "capture.pcap")
    cmd = ["tcpdump", "-i", iface, "-U", "-w", pcap_path, "udp port 443"]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
    except FileNotFoundError as exc:
        raise ParseError("tcpdump not found; install tcpdump or use --pcap")\
            from exc
    print("listening on %s for %ss: open YouTube and play a video..."
          % (iface, timeout), flush=True)
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        pass
    # Graceful stop: SIGINT lets tcpdump flush the pcap; only then SIGTERM.
    if proc.poll() is None:
        try:
            proc.send_signal(signal.SIGINT)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    stderr = b""
    if proc.stderr is not None:
        stderr = proc.stderr.read() or b""
    if not os.path.exists(pcap_path) or os.path.getsize(pcap_path) <= 24:
        raise ParseError("tcpdump captured nothing%s"
                         % (": " + stderr.decode("utf-8", "replace").strip()
                            if stderr else ""))
    return pcap_path, tmpdir


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

def extract_initials(pcap_path: str, min_len: int):
    found = []
    seen = set()
    for linktype, packet in iter_pcap_packets(pcap_path):
        l3 = l3_from_packet(linktype, packet)
        if l3 is None:
            continue
        ethertype, l3_data = l3
        if ethertype == ETH_TYPE_IPV4:
            ip = parse_ipv4(l3_data)
        else:
            ip = parse_ipv6(l3_data)
        if ip is None:
            continue
        proto, src, dst, l4 = ip
        if proto != 17:  # UDP
            continue
        udp = parse_udp(l4)
        if udp is None:
            continue
        sport, dport, payload = udp
        if dport != 443:
            continue
        info = parse_quic_initial(payload, min_len)
        if info is None:
            continue
        version, dcid, packet_len = info
        blob = payload[:packet_len]
        digest = hashlib.sha256(blob).digest()
        if digest in seen:
            continue
        seen.add(digest)
        found.append({
            "payload": blob,
            "version": version,
            "dcid": dcid,
            "sport": sport,
            "dport": dport,
            "src": ".".join(str(b) for b in src) if len(src) == 4
                   else ":".join("%02x" % b for b in src),
            "dst": ".".join(str(b) for b in dst) if len(dst) == 4
                   else ":".join("%02x" % b for b in dst),
        })
    return found


def save_blob(entry: dict, path: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "wb") as fp:
        fp.write(entry["payload"])
    version = "v1" if entry["version"] == QUIC_VERSION_1 else "v2"
    print("%s: %d bytes, QUIC %s, DCID len=%d, %s:%d -> %s:%d"
          % (path, len(entry["payload"]), version,
             len(entry["dcid"]), entry["src"], entry["sport"],
             entry["dst"], entry["dport"]))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Grab client QUIC Initial datagrams into raw blob files "
                    "(classic pcap; no Python dependencies).",
        epilog="Example: sudo %(prog)s --out etc/blobs/quic_google2.bin "
               "--out2 etc/blobs/quic_google3.bin")
    ap.add_argument("--pcap", metavar="FILE",
                    help="parse an existing classic pcap instead of capturing")
    ap.add_argument("--out", metavar="FILE", required=True,
                    help="write the first distinct QUIC Initial here")
    ap.add_argument("--out2", metavar="FILE",
                    help="write the second distinct QUIC Initial here")
    ap.add_argument("--timeout", type=float, default=15.0,
                    help="capture duration in seconds (default: 15)")
    ap.add_argument("--iface", default="any",
                    help="tcpdump interface (default: any)")
    ap.add_argument("--min-len", type=int, default=1200,
                    help="minimum UDP payload length (default: 1200)")
    ap.add_argument("--keep-pcap", action="store_true",
                    help="keep the temporary capture file and print its path")
    args = ap.parse_args(argv)

    if args.min_len < 1:
        print("error: --min-len must be positive", file=sys.stderr)
        return 2
    if not args.pcap and os.geteuid() != 0:
        print("error: capture mode needs root (or use --pcap FILE)",
              file=sys.stderr)
        return 2

    tmpdir = None
    pcap_path = args.pcap
    try:
        if pcap_path is None:
            pcap_path, tmpdir = _run_tcpdump(args.iface, args.timeout)
        found = extract_initials(pcap_path, args.min_len)
        if not found:
            print("error: no client QUIC Initial (dport 443, >=%d bytes) found"
                  % args.min_len, file=sys.stderr)
            return 1
        save_blob(found[0], args.out)
        if args.out2 is not None:
            if len(found) < 2:
                print("error: only one distinct QUIC Initial found; cannot "
                      "write a second blob to %s" % args.out2, file=sys.stderr)
                return 1
            save_blob(found[1], args.out2)
        print("captured %d distinct QUIC Initial(s)" % len(found))
        return 0
    except ParseError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    finally:
        if tmpdir is not None:
            if args.keep_pcap:
                print("capture kept at %s" % pcap_path)
            else:
                for name in os.listdir(tmpdir):
                    try:
                        os.unlink(os.path.join(tmpdir, name))
                    except OSError:
                        pass
                try:
                    os.rmdir(tmpdir)
                except OSError:
                    pass


if __name__ == "__main__":
    sys.exit(main())
