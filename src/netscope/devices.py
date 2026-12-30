"""LAN device tracking.

Passive by default: reads the kernel neighbour table (/proc/net/arp and
``ip neigh``). Devices that never talked to this machine are not visible.

Optional active sweep (explicit flag, off by default): sends one small UDP
datagram to each host of the *local private* subnet so the kernel resolves
ARP, then re-reads the neighbour table. Refuses anything that is not
RFC1918 and anything larger than a /22; rate-limited.
"""
import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import List, Optional

# PARTIAL, hand-picked subset of IEEE OUI prefixes (a few dozen well-known
# vendors). NOT the full registry and not verified against it: an unknown
# vendor here only means "not in this small list".
OUI_PARTIAL = {
    "B827EB": "Raspberry Pi Foundation", "DCA632": "Raspberry Pi Trading",
    "E45F01": "Raspberry Pi Trading",
    "005056": "VMware", "000C29": "VMware", "080027": "VirtualBox (Oracle)",
    "525400": "QEMU/KVM", "00155D": "Microsoft Hyper-V",
    "000393": "Apple", "000A95": "Apple", "001B63": "Apple", "001CB3": "Apple",
    "00000C": "Cisco", "001B21": "Intel", "001302": "Intel",
    "001247": "Samsung", "000A27": "Apple",
    "002719": "TP-Link", "14CC20": "TP-Link", "50C7BF": "TP-Link",
    "00095B": "Netgear", "00146C": "Netgear",
    "44650D": "Amazon", "240AC4": "Espressif", "30AEA4": "Espressif",
    "001422": "Dell", "3C5AB4": "Google", "F4F5D8": "Google",
    "002722": "Ubiquiti", "F09FC2": "Ubiquiti",
}

_MAC_RE = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", re.I)


def normalize_mac(mac):
    mac = (mac or "").strip().lower().replace("-", ":")
    return mac if _MAC_RE.match(mac) else None


def vendor_for(mac):
    mac = normalize_mac(mac)
    if not mac:
        return ""
    return OUI_PARTIAL.get(mac.replace(":", "")[:6].upper(), "")


def is_randomized(mac):
    """Locally administered bit set (typical of private/randomized Wi-Fi MACs)."""
    mac = normalize_mac(mac)
    return bool(mac and int(mac[:2], 16) & 0x02)


@dataclass
class Neighbor:
    ip: str
    mac: str
    iface: str = ""


def parse_proc_arp(text):
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 6:
            continue
        ip, flags, mac, dev = f[0], f[2], normalize_mac(f[3]), f[5]
        if not mac or mac == "00:00:00:00:00:00" or flags == "0x0":
            continue
        out.append(Neighbor(ip, mac, dev))
    return out


def parse_ip_neigh(text):
    out = []
    for line in text.splitlines():
        f = line.split()
        if not f or "lladdr" not in f:
            continue
        i = f.index("lladdr")
        if i + 1 >= len(f) or f[-1] in ("FAILED", "INCOMPLETE"):
            continue
        mac = normalize_mac(f[i + 1])
        dev = f[f.index("dev") + 1] if "dev" in f and f.index("dev") + 1 < len(f) else ""
        if mac:
            out.append(Neighbor(f[0], mac, dev))
    return out


def read_neighbors(system):
    """Merge /proc/net/arp and `ip neigh` (IPv4 + IPv6), de-duplicated by (mac, ip)."""
    found = parse_proc_arp(system.read_proc("net/arp"))
    rc, out = system.runner(["ip", "neigh", "show"], 5)
    if rc == 0:
        found += parse_ip_neigh(out)
    seen, res = set(), []
    for n in found:
        if (n.mac, n.ip) not in seen:
            seen.add((n.mac, n.ip))
            res.append(n)
    return res


# ------------------------------------------------------------------ store
@dataclass
class Device:
    mac: str
    ip: str
    iface: str
    vendor: str
    name: str
    known: bool
    first_seen: float
    last_seen: float
    randomized: bool = False

    def as_dict(self):
        return dict(self.__dict__)


@dataclass
class Observation:
    new: List[Device]
    baseline: bool         # True when the table was empty (first scan): nothing is "new"


class DeviceStore:
    COLS = "mac, ip, iface, vendor, name, known, first_seen, last_seen"

    def __init__(self, conn):
        self.conn = conn

    def _row(self, r):
        return Device(r[0], r[1], r[2], r[3], r[4] or "", bool(r[5]), r[6], r[7], is_randomized(r[0]))

    def all(self):
        return [self._row(r) for r in self.conn.execute(
            "SELECT %s FROM devices ORDER BY ip" % self.COLS)]

    def observe(self, neighbors, now):
        baseline = self.conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0
        new = []
        for n in neighbors:
            mac = normalize_mac(n.mac)
            if not mac:
                continue
            row = self.conn.execute("SELECT mac FROM devices WHERE mac=?", (mac,)).fetchone()
            if row:
                self.conn.execute("UPDATE devices SET ip=?, iface=?, last_seen=? WHERE mac=?",
                                  (n.ip, n.iface, now, mac))
            else:
                self.conn.execute(
                    "INSERT INTO devices (%s) VALUES (?,?,?,?,?,?,?,?)" % self.COLS,
                    (mac, n.ip, n.iface, vendor_for(mac), "", 1 if baseline else 0, now, now))
                if not baseline:
                    new.append(self.get(mac))
        self.conn.commit()
        return Observation(new, baseline)

    def get(self, mac):
        r = self.conn.execute("SELECT %s FROM devices WHERE mac=?" % self.COLS,
                              (normalize_mac(mac),)).fetchone()
        return self._row(r) if r else None

    def set_name(self, mac, name):
        cur = self.conn.execute("UPDATE devices SET name=? WHERE mac=?", (name, normalize_mac(mac)))
        self.conn.commit()
        return cur.rowcount > 0

    def set_known(self, mac, known=True):
        cur = self.conn.execute("UPDATE devices SET known=? WHERE mac=?",
                                (1 if known else 0, normalize_mac(mac)))
        self.conn.commit()
        return cur.rowcount > 0


# ------------------------------------------------------------ active sweep
class ScanRefused(Exception):
    """Raised when an active sweep is not allowed (message is a stable key)."""


PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
MAX_SWEEP_PREFIX = 22


def validate_sweep_network(cidr):
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        raise ScanRefused("scan_bad_network")
    if net.version != 4 or not any(net.subnet_of(p) for p in PRIVATE_NETS):
        raise ScanRefused("scan_not_private")
    if net.prefixlen < MAX_SWEEP_PREFIX:
        raise ScanRefused("scan_too_large")
    return net


def local_private_networks(system):
    """Local IPv4 networks (from `ip -4 -o addr`) that are RFC1918."""
    rc, out = system.runner(["ip", "-4", "-o", "addr", "show"], 5)
    nets = []
    if rc != 0:
        return nets
    for line in out.splitlines():
        f = line.split()
        if "inet" in f and f.index("inet") + 1 < len(f):
            try:
                ifc = ipaddress.ip_interface(f[f.index("inet") + 1])
            except ValueError:
                continue
            if any(ifc.network.subnet_of(p) for p in PRIVATE_NETS):
                nets.append((ifc.network, ifc.ip))
    return nets


def udp_poke(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(0.2)
        s.sendto(b"", (ip, 9))
    except OSError:
        pass
    finally:
        s.close()


def active_sweep(system, enabled, network=None, rate_per_sec=20, poke=udp_poke):
    """Probe the local private subnet to fill the ARP table. Returns #hosts poked.

    ``enabled`` must be True (explicit opt-in). ``network`` (CIDR) defaults to
    the first local RFC1918 interface network.
    """
    if not enabled:
        raise ScanRefused("scan_disabled")
    own = None
    if network:
        net = validate_sweep_network(network)
    else:
        cands = [(n, ip) for n, ip in local_private_networks(system) if n.prefixlen >= MAX_SWEEP_PREFIX]
        if not cands:
            raise ScanRefused("scan_no_network")
        net, own = cands[0]
    delay = 1.0 / max(1, min(int(rate_per_sec), 200))
    count = 0
    for host in net.hosts():
        if own is not None and host == own:
            continue
        poke(str(host))
        count += 1
        system.sleep(delay)
    system.sleep(0.5)
    return count
