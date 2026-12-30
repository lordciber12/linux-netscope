"""Listening ports from /proc/net/{tcp,tcp6,udp,udp6}.

Process names come from /proc/<pid>/fd (socket inode -> pid). Reading other
users' fds needs root; without it, those ports are listed with an unknown
process. Nothing is sniffed or blocked here.
"""
import ipaddress
import os
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


@dataclass
class Listener:
    proto: str            # tcp | tcp6 | udp | udp6
    addr: str
    port: int
    inode: int
    uid: int = 0
    pid: Optional[int] = None
    process: str = ""

    @property
    def exposure(self):
        return classify_exposure(self.addr)

    @property
    def key(self):
        return (self.proto, self.addr, self.port)

    def as_dict(self):
        d = {"proto": self.proto, "addr": self.addr, "port": self.port, "pid": self.pid,
             "process": self.process, "uid": self.uid, "exposure": self.exposure}
        return d


def decode_addr(hexaddr, ipv6):
    """Decode the hex address field of /proc/net/* (kernel byte order)."""
    if not ipv6:
        if len(hexaddr) != 8:
            raise ValueError("bad ipv4 hex")
        return str(ipaddress.IPv4Address(bytes.fromhex(hexaddr)[::-1]))
    if len(hexaddr) != 32:
        raise ValueError("bad ipv6 hex")
    raw = b"".join(bytes.fromhex(hexaddr[i:i + 8])[::-1] for i in range(0, 32, 8))
    return str(ipaddress.IPv6Address(raw))


def classify_exposure(addr):
    """exposed = wildcard (all interfaces) | local = loopback only | interface = one specific address."""
    ip = ipaddress.ip_address(addr)
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    if ip.is_unspecified:
        return "exposed"
    if ip.is_loopback:
        return "local"
    return "interface"


def parse_proc_net(text, proto):
    """Parse one /proc/net/<proto> file; return listening sockets only.

    TCP: state 0A (LISTEN). UDP: state 07 with no remote peer (bound, unconnected).
    """
    ipv6 = proto.endswith("6")
    want = "0A" if proto.startswith("tcp") else "07"
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 10:
            continue
        try:
            local, remote, state = f[1], f[2], f[3].upper()
            if state != want:
                continue
            if proto.startswith("udp") and int(remote.rsplit(":", 1)[1], 16) != 0:
                continue
            ahex, phex = local.rsplit(":", 1)
            out.append(Listener(proto, decode_addr(ahex, ipv6), int(phex, 16),
                                int(f[9]), int(f[7])))
        except (ValueError, IndexError):
            continue
    return out


def build_inode_map(proc_root):
    """-> ({inode: (pid, comm)}, denied_count). denied_count>0 means root is needed for full info."""
    mapping, denied = {}, 0
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return mapping, 0
    for ent in entries:
        if not ent.isdigit():
            continue
        fddir = os.path.join(proc_root, ent, "fd")
        try:
            fds = os.listdir(fddir)
        except PermissionError:
            denied += 1
            continue
        except OSError:
            continue                    # process vanished
        comm = ""
        for fd in fds:
            try:
                tgt = os.readlink(os.path.join(fddir, fd))
            except OSError:
                continue
            if tgt.startswith("socket:[") and tgt.endswith("]"):
                try:
                    ino = int(tgt[8:-1])
                except ValueError:
                    continue
                if not comm:
                    try:
                        with open(os.path.join(proc_root, ent, "comm")) as f:
                            comm = f.read().strip()
                    except OSError:
                        comm = "?"
                mapping.setdefault(ino, (int(ent), comm))
    return mapping, denied


def scan(system):
    """-> (listeners, denied_count)"""
    listeners = []
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        listeners += parse_proc_net(system.read_proc("net/" + proto), proto)
    imap, denied = build_inode_map(system.proc_root)
    for l in listeners:
        if l.inode in imap:
            l.pid, l.process = imap[l.inode]
    listeners.sort(key=lambda l: (l.port, l.proto, l.addr))
    return listeners, denied


class PortStore:
    """Keeps the last snapshot; `update` returns what is new since then."""

    def __init__(self, conn):
        self.conn = conn

    def snapshot_keys(self):
        return {(r[0], r[1], r[2]) for r in self.conn.execute(
            "SELECT proto, addr, port FROM port_snapshot")}

    def update(self, listeners):
        """-> (new_listeners, closed_keys, baseline)"""
        old = self.snapshot_keys()
        baseline = self.conn.execute(
            "SELECT 1 FROM meta WHERE k='ports_baseline'").fetchone() is None
        self.conn.execute("INSERT OR REPLACE INTO meta VALUES ('ports_baseline', '1')")
        cur = {l.key: l for l in listeners}
        new = [] if baseline else [l for k, l in cur.items() if k not in old]
        closed = [] if baseline else sorted(old - set(cur))
        self.conn.execute("DELETE FROM port_snapshot")
        self.conn.executemany("INSERT OR REPLACE INTO port_snapshot VALUES (?,?,?,?,?)",
                              [(l.proto, l.addr, l.port, l.pid, l.process) for l in cur.values()])
        self.conn.commit()
        return new, closed, baseline


def diff(old_keys, new_keys):
    return sorted(set(new_keys) - set(old_keys)), sorted(set(old_keys) - set(new_keys))
