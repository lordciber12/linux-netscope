"""Latency / availability probes.

Default method is a TCP connect timing (needs no root). A connection that is
*refused* still proves the host is alive (it answered with a RST), so it is
counted as reachable. Optionally the system ``ping`` binary is used.

Note: for hostnames, the time of the name lookup is part of the measurement.
"""
import re
import socket
import time
from dataclasses import dataclass, field
from typing import List, Optional


# ---------------------------------------------------------------- gateway
def parse_default_gateway(route_text):
    """Return the default gateway IPv4 string from /proc/net/route text, or None."""
    best = None
    for line in route_text.splitlines()[1:]:
        f = line.split()
        if len(f) < 8:
            continue
        try:
            dest, gw, flags, metric = int(f[1], 16), int(f[2], 16), int(f[3], 16), int(f[6])
        except ValueError:
            continue
        if dest != 0 or not (flags & 0x2) or gw == 0:   # RTF_GATEWAY
            continue
        ip = socket.inet_ntoa(gw.to_bytes(4, "little"))
        if best is None or metric < best[0]:
            best = (metric, ip)
    return best[1] if best else None


def default_gateway(system):
    return parse_default_gateway(system.read_proc("net/route"))


# ------------------------------------------------------------------ stats
@dataclass
class Stats:
    sent: int = 0
    received: int = 0
    loss_pct: float = 100.0
    min_ms: Optional[float] = None
    avg_ms: Optional[float] = None
    max_ms: Optional[float] = None
    jitter_ms: Optional[float] = None

    def as_dict(self):
        return dict(self.__dict__)


def compute_stats(samples):
    """samples: list of latency in ms, or None for a lost probe (in order)."""
    sent = len(samples)
    ok = [s for s in samples if s is not None]
    if sent == 0:
        return Stats()
    st = Stats(sent=sent, received=len(ok), loss_pct=round(100.0 * (sent - len(ok)) / sent, 2))
    if ok:
        st.min_ms, st.max_ms = min(ok), max(ok)
        st.avg_ms = sum(ok) / len(ok)
        # jitter: mean absolute difference between consecutive successful samples
        diffs = [abs(b - a) for a, b in zip(ok, ok[1:])]
        st.jitter_ms = sum(diffs) / len(diffs) if diffs else 0.0
        for k in ("min_ms", "avg_ms", "max_ms", "jitter_ms"):
            setattr(st, k, round(getattr(st, k), 3))
    return st


class HostTracker:
    """Up/down with a consecutive-failure threshold (avoids flapping on one lost probe)."""

    def __init__(self, threshold=3):
        self.threshold = max(1, int(threshold))
        self.consecutive_failures = 0
        self.up = True

    def feed(self, samples):
        for s in samples:
            if s is None:
                self.consecutive_failures += 1
                if self.consecutive_failures >= self.threshold:
                    self.up = False
            else:
                self.consecutive_failures = 0
                self.up = True
        return self.up


# ----------------------------------------------------------------- probing
_PING_RE = re.compile(r"time[=<]\s*([0-9.]+)\s*ms")


def real_connect(host, port, timeout):
    s = socket.create_connection((host, port), timeout=timeout)
    s.close()


def tcp_probe(host, ports, timeout, connect=real_connect, clock=time.perf_counter):
    """One TCP probe. Returns latency in ms or None. Tries ports in order."""
    for port in ports:
        t0 = clock()
        try:
            connect(host, port, timeout)
        except ConnectionRefusedError:
            pass                       # RST received: host is alive
        except (OSError, socket.timeout):
            continue
        return (clock() - t0) * 1000.0
    return None


def ping_probe(host, timeout, runner):
    """One ICMP probe through the system ``ping``. Returns ms or None."""
    rc, out = runner(["ping", "-n", "-c", "1", "-W", str(max(1, int(round(timeout)))), host],
                     timeout + 2)
    if rc != 0:
        return None
    m = _PING_RE.search(out)
    return float(m.group(1)) if m else None


@dataclass
class Target:
    name: str
    host: str
    role: str = "external"             # "gateway" | "external"
    ports: tuple = (443, 80, 53)


@dataclass
class ProbeResult:
    target: Target
    samples: List[Optional[float]] = field(default_factory=list)
    stats: Stats = field(default_factory=Stats)
    up: bool = True
    method: str = "tcp"

    def as_dict(self):
        d = {"name": self.target.name, "host": self.target.host, "role": self.target.role,
             "up": self.up, "method": self.method}
        d.update(self.stats.as_dict())
        return d


class Prober:
    def __init__(self, system, method="tcp", timeout=2.0, connect=real_connect,
                 clock=time.perf_counter, pause=0.2):
        self.system = system
        self.method = method
        self.timeout = timeout
        self.connect = connect
        self.clock = clock
        self.pause = pause

    def once(self, target):
        m = self.method
        if m in ("tcp", "auto"):
            v = tcp_probe(target.host, target.ports, self.timeout, self.connect, self.clock)
            if v is not None or m == "tcp":
                return v, "tcp"
        if self.system.which("ping"):
            return ping_probe(target.host, self.timeout, self.system.runner), "ping"
        return None, "tcp"

    def probe(self, target, count=4, tracker=None):
        samples, used = [], self.method
        for i in range(count):
            v, used = self.once(target)
            samples.append(v)
            if i < count - 1 and self.pause:
                self.system.sleep(self.pause)
        if tracker is None:
            tracker = HostTracker(min(3, max(1, count)))
        tracker.feed(samples)
        return ProbeResult(target, samples, compute_stats(samples), tracker.up, used)


def build_targets(system, cfg):
    ports = tuple(cfg.get("probe_ports") or (443, 80, 53))
    targets = []
    gw = default_gateway(system)
    if gw:
        targets.append(Target("gateway", gw, "gateway", (80, 443, 53, 22)))
    for ip in cfg.get("external_ips", []):
        targets.append(Target(ip, ip, "external", ports))
    for h in cfg.get("hosts", []):
        if isinstance(h, str) and h.strip():
            targets.append(Target(h.strip(), h.strip(), "external", ports))
    return targets


def diagnose(results):
    """Return a diagnosis key (translated by the caller):

    healthy | lan_problem | isp_problem | partial | gateway_quiet | no_gateway | no_data
    """
    if not results:
        return "no_data"
    gw = [r for r in results if r.target.role == "gateway"]
    ext = [r for r in results if r.target.role != "gateway"]
    ext_up = [r for r in ext if r.up]
    if not gw:
        if not ext_up:
            return "no_gateway"
        return "healthy" if len(ext_up) == len(ext) else "partial"
    if not gw[0].up:
        # Gateway unreachable. If the internet still works, the gateway merely
        # ignores our probes; otherwise it is a LAN/router problem.
        return "gateway_quiet" if ext_up else "lan_problem"
    if not ext:
        return "healthy"
    if not ext_up:
        return "isp_problem"
    if len(ext_up) < len(ext):
        return "partial"
    return "healthy"


def record(conn, results, ts):
    for r in results:
        s = r.stats
        conn.execute("INSERT INTO probe_log VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                     (ts, r.target.name, r.target.host, int(r.up), s.sent, s.received,
                      s.loss_pct, s.min_ms, s.avg_ms, s.max_ms, s.jitter_ms))
    conn.commit()
