"""Minimal hand-written DNS client (UDP) used to time resolvers.

Only what is needed: build an A/AAAA query, parse a response defensively
(compressed names, NXDOMAIN, truncation). Garbage never raises anything but
:class:`DnsParseError`.
"""
import os
import socket
import struct
import time
from dataclasses import dataclass, field
from typing import List, Optional

TYPE_A, TYPE_AAAA, TYPE_CNAME = 1, 28, 5
RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


class DnsParseError(ValueError):
    pass


def encode_name(name):
    out = b""
    name = name.rstrip(".")
    if name:
        for label in name.split("."):
            b = label.encode("idna") if not label.isascii() else label.encode("ascii")
            if not 0 < len(b) <= 63:
                raise ValueError("bad label in %r" % name)
            out += bytes([len(b)]) + b
    if len(out) + 1 > 255:
        raise ValueError("name too long")
    return out + b"\x00"


def build_query(name, qtype=TYPE_A, qid=None):
    if qid is None:
        qid = int.from_bytes(os.urandom(2), "big")
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)     # RD set
    return header + encode_name(name) + struct.pack("!HH", qtype, 1)


def parse_name(data, off):
    """Return (name, offset_after_name_in_original_position)."""
    labels, end, jumps, pos = [], None, 0, off
    while True:
        if pos >= len(data):
            raise DnsParseError("name runs past end of packet")
        ln = data[pos]
        if ln == 0:
            pos += 1
            break
        if ln & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                raise DnsParseError("truncated pointer")
            ptr = ((ln & 0x3F) << 8) | data[pos + 1]
            if end is None:
                end = pos + 2
            jumps += 1
            if jumps > 32 or ptr >= len(data):
                raise DnsParseError("bad compression pointer")
            pos = ptr
            continue
        if ln & 0xC0:
            raise DnsParseError("bad label type")
        if pos + 1 + ln > len(data):
            raise DnsParseError("label runs past end of packet")
        labels.append(data[pos + 1:pos + 1 + ln].decode("ascii", "replace"))
        pos += 1 + ln
        if len(labels) > 127:
            raise DnsParseError("too many labels")
    return ".".join(labels), (end if end is not None else pos)


@dataclass
class DnsResponse:
    qid: int
    rcode: int
    truncated: bool
    answers: List[tuple] = field(default_factory=list)   # (name, type, ttl, rdata_str)

    @property
    def rcode_name(self):
        return RCODE_NAMES.get(self.rcode, "RCODE%d" % self.rcode)

    @property
    def addresses(self):
        return sorted(a[3] for a in self.answers if a[1] in (TYPE_A, TYPE_AAAA))


def parse_response(data):
    if not isinstance(data, (bytes, bytearray)) or len(data) < 12:
        raise DnsParseError("packet too short")
    qid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    if not flags & 0x8000:
        raise DnsParseError("not a response")
    resp = DnsResponse(qid, flags & 0xF, bool(flags & 0x0200))
    off = 12
    try:
        for _ in range(qd):
            _, off = parse_name(data, off)
            if off + 4 > len(data):
                raise DnsParseError("truncated question")
            off += 4
        if resp.truncated:
            return resp
        for _ in range(an):
            name, off = parse_name(data, off)
            if off + 10 > len(data):
                raise DnsParseError("truncated record")
            rtype, _cls, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            if off + rdlen > len(data):
                raise DnsParseError("rdata runs past end of packet")
            rd = data[off:off + rdlen]
            if rtype == TYPE_A and rdlen == 4:
                val = socket.inet_ntop(socket.AF_INET, rd)
            elif rtype == TYPE_AAAA and rdlen == 16:
                val = socket.inet_ntop(socket.AF_INET6, rd)
            elif rtype == TYPE_CNAME:
                val = parse_name(data, off)[0]
            else:
                val = rd.hex()
            resp.answers.append((name, rtype, ttl, val))
            off += rdlen
    except (struct.error, IndexError) as e:
        raise DnsParseError(str(e))
    return resp


def parse_resolv_conf(text):
    servers = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].split(";", 1)[0].strip()
        f = line.split()
        if len(f) >= 2 and f[0] == "nameserver":
            addr = f[1].split("%", 1)[0]
            if addr not in servers:
                servers.append(addr)
    return servers


def udp_transport(server, packet, timeout):
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        s.sendto(packet, (server, 53))
        data, _ = s.recvfrom(4096)
        return data
    finally:
        s.close()


@dataclass
class ResolverResult:
    resolver: str
    ms: Optional[float] = None
    status: str = "ok"          # ok | slow | failing
    rcode: str = ""
    addresses: List[str] = field(default_factory=list)
    error: str = ""
    truncated: bool = False

    def as_dict(self):
        return dict(self.__dict__)


def query_resolver(server, name, timeout=2.0, transport=udp_transport, clock=time.perf_counter,
                   slow_ms=300.0):
    r = ResolverResult(server)
    try:
        pkt = build_query(name)
        qid = struct.unpack("!H", pkt[:2])[0]
        t0 = clock()
        data = transport(server, pkt, timeout)
        r.ms = round((clock() - t0) * 1000.0, 3)
        resp = parse_response(data)
        if resp.qid != qid:
            raise DnsParseError("transaction id mismatch")
    except (OSError, socket.timeout) as e:
        r.status, r.error = "failing", "timeout" if isinstance(e, socket.timeout) else str(e)
        return r
    except (DnsParseError, ValueError) as e:
        r.status, r.error = "failing", "bad response: %s" % e
        return r
    r.rcode, r.addresses, r.truncated = resp.rcode_name, resp.addresses, resp.truncated
    if resp.rcode in (2, 5, 1, 4):          # SERVFAIL / REFUSED / FORMERR / NOTIMP
        r.status, r.error = "failing", resp.rcode_name
    elif resp.rcode == 3:
        r.status, r.error = "failing", "NXDOMAIN"
    elif r.ms > slow_ms:
        r.status = "slow"
    return r


def system_resolver(name, clock=time.perf_counter, slow_ms=300.0, getaddrinfo=socket.getaddrinfo):
    r = ResolverResult("system")
    t0 = clock()
    try:
        infos = getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
        r.ms = round((clock() - t0) * 1000.0, 3)
        r.addresses = sorted({i[4][0] for i in infos})
        r.rcode = "NOERROR"
        if r.ms > slow_ms:
            r.status = "slow"
    except OSError as e:
        r.ms = round((clock() - t0) * 1000.0, 3)
        r.status, r.error = "failing", str(e)
    return r


def check_all(system, cfg, transport=udp_transport, clock=time.perf_counter,
              getaddrinfo=socket.getaddrinfo):
    """Query every resolver in resolv.conf and the system resolver for each name.

    -> {"results": [{name, resolvers: [...]}], "inconsistent": bool, "issues": [...]}
    """
    servers = parse_resolv_conf(system.read_resolv_conf())
    slow, timeout = cfg.get("dns_slow_ms", 300.0), cfg.get("dns_timeout", 2.0)
    out, issues, inconsistent = [], [], False
    for name in cfg.get("dns_names", ["example.com"]):
        rs = [query_resolver(s, name, timeout, transport, clock, slow) for s in servers]
        rs.append(system_resolver(name, clock, slow, getaddrinfo))
        for r in rs:
            if r.status != "ok":
                issues.append({"name": name, "resolver": r.resolver, "status": r.status,
                               "error": r.error})
        good = [r for r in rs if r.status != "failing" and r.addresses]
        bad = [r for r in rs if r.status == "failing"]
        if good and bad:
            inconsistent = True
        out.append({"name": name, "resolvers": [r.as_dict() for r in rs]})
    if not servers:
        issues.append({"name": "", "resolver": "resolv.conf", "status": "failing",
                       "error": "no nameserver configured"})
    return {"results": out, "inconsistent": inconsistent, "issues": issues}
