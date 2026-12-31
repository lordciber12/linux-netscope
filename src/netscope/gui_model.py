"""Pure logic behind ``netscope gui`` (NO tkinter import here, so it is unit-testable).

* view helpers (rows, labels, rates, diagnosis colours),
* the firewall banner / tracking / countdown logic,
* the confirmed-privilege runner (exact command shown, pkexec only after explicit confirmation),
* a background worker thread that samples and talks to the UI ONLY through queues.
"""
import json
import os
import queue
import shlex
import shutil
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import List, Optional

from . import (alerts, block_model, blocker, config, db, devices, dnscheck, i18n, paths, ports,
               probes, usage)
from .usage import human_bytes

THEME = {
    "bg": "#0d1117", "panel": "#161b22", "accent": "#22d3ee", "green": "#3fb950",
    "red": "#f85149", "purple": "#8b5cf6", "text": "#e6edf3", "muted": "#8b949e",
    "amber": "#d29922", "border": "#30363d",
}

# Expiry choices offered by the GUI. "forever" needs a typed sentence: terminal only.
GUI_EXPIRIES = ("5m", "15m", "1h", "24h")
GUI_PROTOS = ("both", "tcp", "udp")
HISTORY_POINTS = 120

DIAG_COLOR = {"healthy": "green", "lan_problem": "red", "isp_problem": "red", "partial": "amber",
              "gateway_quiet": "amber", "no_gateway": "red", "no_data": "muted"}
# Which side is at fault, in one word (badge next to the plain-language line).
DIAG_SCOPE = {"healthy": "ok", "lan_problem": "lan", "isp_problem": "internet", "partial": "internet",
              "gateway_quiet": "lan", "no_gateway": "lan", "no_data": "none"}


# ------------------------------------------------------------ small view helpers
def diagnosis_view(key, lang="en"):
    """-> (text, theme colour name, scope badge i18n key)."""
    return (i18n.t("diag_" + key, lang), DIAG_COLOR.get(key, "muted"),
            "gui_scope_" + DIAG_SCOPE.get(key, "none"))


def format_rate(bytes_per_sec):
    return human_bytes(max(0.0, bytes_per_sec or 0.0)) + "/s"


def rate_line(rx, tx, lang="en"):
    return i18n.t("gui_rate_line", lang, rx=format_rate(rx), tx=format_rate(tx))


def total_rate(sample):
    """UsageTracker.sample() result -> (rx B/s, tx B/s) summed over interfaces."""
    return (sum(v.get("rx_rate", 0.0) for v in sample.values()),
            sum(v.get("tx_rate", 0.0) for v in sample.values()))


def usage_chart_rows(rows):
    """UsageTracker.totals() is newest first; charts want chronological (label, rx, tx)."""
    return [(b, rx, tx) for b, rx, tx in reversed(rows)]


class LatencyHistory:
    """Rolling latency samples per target (None = lost probe) for the line chart."""

    def __init__(self, maxlen=HISTORY_POINTS):
        self.maxlen = maxlen
        self.series = {}

    def feed(self, results):
        for r in results:
            dq = self.series.setdefault(r.target.name, deque(maxlen=self.maxlen))
            dq.extend(r.samples)

    def names(self):
        return list(self.series)

    def get(self, name):
        return list(self.series.get(name, ()))

    def default_name(self, results=()):
        """Prefer the first external target (the 'internet' line), else the first one."""
        for r in results:
            if r.target.role != "gateway":
                return r.target.name
        return next(iter(self.series), None)


def probe_rows(results, lang="en"):
    rows = []
    for r in results:
        s = r.stats
        name = ("%s (%s)" % (i18n.t("gateway", lang), r.target.host) if r.target.role == "gateway"
                else r.target.name)
        rows.append((name, i18n.t("up" if r.up else "down", lang), "%.0f%%" % s.loss_pct,
                     "-" if s.avg_ms is None else "%.1f" % s.avg_ms))
    return rows


def dns_rows(report, lang="en"):
    rows = []
    for item in (report or {}).get("results", []):
        for r in item["resolvers"]:
            rows.append((item["name"], r["resolver"], i18n.t("dns_" + r["status"], lang),
                         "-" if r["ms"] is None else "%.1f" % r["ms"],
                         r["error"] or ", ".join(r["addresses"][:3])))
    return rows


def dns_summary(report, lang="en"):
    if not report:
        return ""
    if report.get("inconsistent"):
        return i18n.t("dns_inconsistent", lang)
    return "" if report.get("issues") else i18n.t("dns_all_ok", lang)


def device_label(d, lang="en"):
    return d.name or d.vendor or (i18n.t("randomized_mac", lang) if d.randomized else "?")


def device_rows(devs, lang="en"):
    """-> [(mac, ip, label, known text, last seen)], unknown devices first."""
    rows = []
    for d in sorted(devs, key=lambda d: (d.known, d.ip)):
        rows.append((d.mac, d.ip, device_label(d, lang), i18n.t("yes" if d.known else "no", lang),
                     time.strftime("%Y-%m-%d %H:%M", time.localtime(d.last_seen))))
    return rows


def port_rows(listeners, lang="en"):
    """-> [(proto, addr, port, exposure text, process, exposed?)], exposed first."""
    rows = []
    for l in sorted(listeners, key=lambda l: (l.exposure != "exposed", l.port, l.proto)):
        rows.append((l.proto, l.addr, l.port, i18n.t("exp_" + l.exposure, lang),
                     ("%s (%s)" % (l.process, l.pid)) if l.pid else "?", l.exposure == "exposed"))
    return rows


def alert_text(item, lang="en"):
    """Fresh in-memory alert tuple -> rendered text in the GUI language."""
    return i18n.t(item[3], lang, **item[4])


def read_alert_log(path, limit=200):
    """alerts.log lines (ts<TAB>severity<TAB>kind<TAB>key<TAB>text) -> newest first dicts."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()[-limit:]
    except OSError:
        return []
    out = []
    for line in reversed(lines):
        p = line.split("\t", 4)
        if len(p) == 5:
            out.append({"ts": p[0], "severity": p[1], "kind": p[2], "key": p[3], "text": p[4]})
    return out


def scan_target(system):
    """Network the optional scan button would sweep (private, <= /22) or an i18n error key."""
    cands = [n for n, _ip in devices.local_private_networks(system)
             if n.prefixlen >= devices.MAX_SWEEP_PREFIX]
    return (str(cands[0]), None) if cands else (None, "scan_no_network")


# -------------------------------------------------------------- firewall: banner
@dataclass
class Tracked:
    port: int
    proto: str
    deadline: Optional[float]      # when the kernel removes it (None = until restored)
    pending: bool                  # still inside the 60 s keep-or-revert window
    expiry: str = blocker.DEFAULT_EXPIRY


class BlockTracker:
    """Blocks THIS window applied. Used for the banner only while the real firewall state is
    unreadable (not root); when the state is readable, the kernel state wins."""

    def __init__(self):
        self.items = []

    def add(self, ports_, protos, now, expiry=blocker.DEFAULT_EXPIRY):
        keys = {(t.port, t.proto) for t in self.items}
        for p in ports_:
            for pr in protos:
                if (p, pr) not in keys:
                    self.items.append(Tracked(p, pr, now + blocker.WINDOW_SECONDS, True, expiry))

    def keep(self, now, ports_=None):
        for t in self.items:
            if t.pending and (not ports_ or t.port in ports_):
                secs = blocker.EXPIRIES.get(t.expiry)
                t.pending = False
                t.deadline = None if secs is None else now + secs

    def remove(self, ports_=None):
        """Forget these ports (all when ``ports_`` is None)."""
        self.items = [] if ports_ is None else [t for t in self.items if t.port not in ports_]

    def active(self, now):
        self.items = [t for t in self.items if t.deadline is None or now < t.deadline]
        return list(self.items)

    def count(self, now):
        return len({t.port for t in self.active(now)})


@dataclass
class Banner:
    level: str          # "red" | "none"
    text: str
    color: str          # THEME key

    @property
    def visible(self):
        return self.level != "none"


def banner_state(state, tracker, now, lang="en"):
    """What the persistent top banner must show.

    * kernel state readable and blocks exist -> RED, exact count
    * kernel state readable, none            -> hidden
    * unreadable (no root) but this window applied blocks that are still alive -> RED ("may be")
    * unreadable otherwise                   -> hidden (the Firewall tab explains why)
    """
    if state and state.get("active") is True:
        return Banner("red", i18n.t("block_active_banner", lang, n=state["count"]), "red")
    if state and state.get("active") is False:
        return Banner("none", "", "bg")
    n = tracker.count(now) if tracker else 0
    if n:
        return Banner("red", i18n.t("gui_banner_tracked", lang, n=n), "red")
    return Banner("none", "", "bg")


def firewall_status_key(state):
    """i18n key explaining what the GUI cannot know about the firewall right now (or None)."""
    if not state:
        return "gui_fw_unknown"
    if not state.get("available"):
        return "block_unavailable"
    st = state.get("status")
    if st == "denied":
        return "gui_fw_state_denied"
    if st == "foreign":
        return "block_table_foreign"
    if st == "error":
        return "block_state_unknown"
    return None


def parse_list_json(text):
    """Output of ``netscope block list --json`` -> a state dict like Guard.state(), or None."""
    try:
        d = json.loads(text)
        if not isinstance(d, dict) or "blocks" not in d:
            return None
        blocks = [blocker.Block(b["port"], b["proto"], b.get("remaining"), bool(b.get("pending")))
                  for b in d["blocks"]]
    except (ValueError, KeyError, TypeError):
        return None
    d["blocks"] = blocks
    d["pending"] = [b for b in blocks if b.pending]
    return d


def block_rows(state, lang="en"):
    """-> [(proto, port, remaining text)] for the active-blocks table."""
    rows = []
    for b in (state or {}).get("blocks", []):
        if b.pending:
            rem = i18n.t("block_list_pending", lang, t=blocker.fmt_remaining(b.remaining or 0))
        elif b.remaining is None:
            rem = i18n.t("block_list_forever", lang)
        else:
            rem = i18n.t("block_list_remaining", lang, t=blocker.fmt_remaining(b.remaining))
        rows.append((b.proto.upper(), b.port, rem))
    return rows


class Countdown:
    """Keep-or-revert window. Pure: the caller passes the clock."""

    def __init__(self, deadline):
        self.deadline = deadline

    def remaining(self, now):
        return max(0, int(self.deadline - now + 0.999))

    def expired(self, now):
        return now >= self.deadline

    def label(self, now, lang="en"):
        return i18n.t("gui_countdown", lang, sec=self.remaining(now))


# ------------------------------------------------- firewall: plan view + commands
def src_path_if_source_run():
    """PYTHONPATH root when running from a source tree (root's python would not find netscope)."""
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return None if ("site-packages" in here or "dist-packages" in here) else here


def privileged_argv(action, ports_=(), expiry=blocker.DEFAULT_EXPIRY, proto="both", all_=False,
                    src_path=None, python=None):
    """Exact argv for a user-confirmed pkexec run (shown verbatim before it is used)."""
    if action == "list":
        argv = ["pkexec", python or sys.executable, "-m", "netscope", "block", "list", "--json"]
    else:
        argv = block_model.privileged_command(action, ports_, expiry, proto, python, all_)
        if action == "apply":
            argv = argv + ["--no-wait"]
    if src_path:
        argv = argv[:1] + ["env", "PYTHONPATH=" + src_path] + argv[1:]
    return argv


def sudo_argv(argv):
    """The same command for a terminal (sudo instead of pkexec)."""
    return ["sudo"] + list(argv[1:]) if argv and argv[0] == "pkexec" else list(argv)


def command_text(argv):
    return " ".join(shlex.quote(a) for a in argv)


def validate_privileged(argv):
    """Return the action; raise ValueError unless argv is exactly a NetScope block command via pkexec."""
    a = list(argv)
    if len(a) < 6 or a[0] != "pkexec":
        raise ValueError("not a pkexec command")
    i = 1
    if a[i] == "env":
        if not a[i + 1].startswith("PYTHONPATH="):
            raise ValueError("unexpected env")
        i += 2
    if len(a) < i + 5 or a[i + 1:i + 4] != ["-m", "netscope", "block"]:
        raise ValueError("not a netscope block command")
    action = a[i + 4]
    if action not in ("apply", "keep", "restore", "list"):
        raise ValueError("unknown action")
    return action


@dataclass
class PrivResult:
    ok: bool
    rc: int
    out: str = ""
    err: str = ""
    key: str = ""          # i18n key summarising the outcome
    state: Optional[dict] = None


def default_priv_runner(argv, timeout=180):
    try:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout, universal_newlines=True)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", "not found"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except OSError as e:
        return 126, "", str(e)


def run_privileged(argv, confirmed, runner=None, which=None):
    """Run ``argv`` through pkexec ONLY when the user explicitly confirmed it in the GUI."""
    if confirmed is not True:
        raise PermissionError("explicit confirmation required")
    action = validate_privileged(argv)
    if not (which or shutil.which)("pkexec"):
        return PrivResult(False, 127, key="gui_no_pkexec")
    rc, out, err = (runner or default_priv_runner)(list(argv))
    if rc == 0:
        res = PrivResult(True, 0, out, err, "gui_priv_ok")
        if action == "list":
            res.state = parse_list_json(out)
        return res
    key = {126: "gui_priv_dismissed", 127: "gui_priv_denied"}.get(rc, "gui_priv_failed")
    return PrivResult(False, rc, out, err, key)


@dataclass
class PlanView:
    ok: bool
    text: str                          # plain-language plan: owners, refusals, impact, warnings
    commands: List[str] = field(default_factory=list)   # nft commands exactly as the CLI prints them
    apply_argv: List[str] = field(default_factory=list)
    run_text: str = ""                 # exact command the Apply button runs via pkexec ("" if root)
    sudo_text: str = ""                # what to run by hand in a terminal instead
    ports: List[int] = field(default_factory=list)


def plan_view(plan, lang, expiry, proto, is_root, src_path=None, python=None):
    lines = []
    if plan.ports:
        lines.append(i18n.t("block_h_owners", lang))
        for o in plan.owners:
            if o["proto"] is None:
                lines.append(i18n.t("block_owner_none", lang, port=o["port"]))
            else:
                lines.append(i18n.t("block_owner", lang, port=o["port"], proto=o["proto"], addr=o["addr"],
                                    process=("%s (%s)" % (o["process"], o["pid"])) if o["pid"] else "?",
                                    exposure=i18n.t("exp_" + o["exposure"], lang)))
    for head, msgs in (("block_h_refused", plan.refusals), ("block_h_impact", plan.impact if plan.ports else []),
                       ("block_h_warnings", plan.warnings), ("block_h_notes", plan.notes)):
        if msgs:
            lines.append(i18n.t(head, lang))
            lines += ["  " + m.render(lang) for m in msgs]
    lines.append(i18n.t("block_scope", lang))
    pv = PlanView(plan.ok, "\n".join(lines), list(plan.commands), ports=list(plan.ports))
    if plan.ok:
        argv = privileged_argv("apply", plan.ports, expiry, proto, src_path=src_path, python=python)
        pv.apply_argv = argv
        pv.sudo_text = command_text(sudo_argv(argv))
        pv.run_text = "" if is_root else command_text(argv)
    return pv


def can_apply(pv, confirmed, busy=False):
    """Apply is enabled only for an OK plan, a ticked confirmation and no running job."""
    return bool(pv and pv.ok and confirmed and not busy)


# ------------------------------------------------------------- background worker
@dataclass
class Snapshot:
    ts: float
    results: list
    diagnosis: str
    rx_rate: float = 0.0
    tx_rate: float = 0.0
    usage: dict = field(default_factory=dict)
    dns: Optional[dict] = None
    devices: Optional[list] = None
    listeners: Optional[list] = None
    ports_denied: int = 0
    block: Optional[dict] = None
    fresh_alerts: list = field(default_factory=list)


class Worker(threading.Thread):
    """Samples in the background and sends results to the UI through ``out`` (a queue.Queue).

    The UI sends commands through ``submit``; the sqlite connection lives only in this thread.
    Messages: ("snapshot", Snapshot)  ("result", op, payload)  ("error", text).
    """

    def __init__(self, system, out, interval=None, deps=None, cfg=None):
        super().__init__(name="netscope-sampler", daemon=True)
        self.system = system
        self.out = out
        self.cmds = queue.Queue()
        self.stop_event = threading.Event()
        self.deps = deps or {}
        self.cfg = cfg or config.load(paths.config_path(system.env))
        self.interval = interval or self.cfg["monitor_interval_sec"]
        self.n = 0
        self.conn = None
        self.history = LatencyHistory()
        self.trackers = {}
        self._fresh = []
        self.model = None

    # -- control (called from the UI thread)
    def submit(self, op, **kw):
        self.cmds.put((op, kw))

    def stop(self):
        self.stop_event.set()
        self.cmds.put(("stop", {}))

    # -- setup / loop (worker thread)
    def setup(self):
        env = self.system.env
        paths.ensure_dir(paths.data_dir(env))
        self.conn = db.connect(paths.db_path(env))
        kw = {k: self.deps[k] for k in ("connect", "clock") if k in self.deps}
        self.prober = probes.Prober(self.system, self.cfg["probe_method"], self.cfg["probe_timeout"],
                                    pause=self.deps.get("pause", 0.2), **kw)
        self.usage = usage.UsageTracker(self.conn, self.system)
        sinks = [self._collect_alert, alerts.FileSink(paths.alerts_log_path(env))]
        if self.cfg["notify"]:
            sinks.append(alerts.NotifySink(self.system))
        self.engine = alerts.AlertEngine(sinks, "en", self.cfg["alert_cooldown_sec"], self.system.now)
        d = self.deps
        self.model = block_model.BlockModel(self.system, self.cfg, d.get("nft_backend"),
                                            d.get("geteuid"), d.get("pw"), d.get("chown"))

    def _collect_alert(self, alert, text, ts):
        self._fresh.append((alert.severity, alert.kind, alert.key, alert.msg_key, dict(alert.params)))

    def run(self):
        try:
            self.setup()
            self.cycle()
            while not self.stop_event.is_set():
                try:
                    op, kw = self.cmds.get(timeout=self.interval)
                except queue.Empty:
                    self.cycle()
                    continue
                if op == "stop":
                    break
                self.handle(op, kw)
        except Exception as e:          # never die silently: tell the UI
            self.out.put(("error", "%s: %s" % (type(e).__name__, e)))
        finally:
            if self.conn is not None:
                self.conn.close()

    # -- one sampling cycle
    def cycle(self, force_deep=False):
        cfg, sysm = self.cfg, self.system
        results = []
        for t in probes.build_targets(sysm, cfg):
            tr = self.trackers.setdefault(t.host, probes.HostTracker(cfg["down_after_failures"]))
            results.append(self.prober.probe(t, min(cfg["probe_count"], 3), tr))
        probes.record(self.conn, results, sysm.now())
        self.history.feed(results)
        self.engine.emit(alerts.probe_alerts(results, cfg))
        cur = self.usage.sample()
        self.engine.emit(alerts.quota_alerts(self.usage.today_total(), self.usage.month_total(), cfg))
        rx, tx = total_rate(cur)
        snap = Snapshot(sysm.now(), results, probes.diagnose(results), rx, tx)
        snap.usage = {"hour": self.usage.totals("hour", 24), "day": self.usage.totals("day", 31),
                      "month": self.usage.totals("month", 12)}
        n = self.n
        if force_deep or n % max(1, cfg["monitor_dns_every"]) == 0:
            kw = {k: self.deps[k] for k in ("transport", "clock", "getaddrinfo") if k in self.deps}
            snap.dns = dnscheck.check_all(sysm, cfg, **kw)
            self.engine.emit(alerts.dns_alerts(snap.dns))
        if force_deep or n % max(1, cfg["monitor_devices_every"]) == 0:
            store = devices.DeviceStore(self.conn)
            obs = store.observe(devices.read_neighbors(sysm), sysm.now())
            self.engine.emit(alerts.device_alerts(obs))
            snap.devices = store.all()
        if force_deep or n % max(1, cfg["monitor_ports_every"]) == 0:
            listeners, snap.ports_denied = ports.scan(sysm)
            new, _closed, _base = ports.PortStore(self.conn).update(listeners)
            self.engine.emit(alerts.port_alerts(new))
            snap.listeners = listeners
        snap.block = self.model.state
        snap.fresh_alerts, self._fresh = self._fresh, []
        self.n += 1
        self.out.put(("snapshot", snap))
        return snap

    # -- commands from the UI
    def handle(self, op, kw):
        fn = getattr(self, "op_" + op, None)
        if fn is None:
            self.out.put(("error", "unknown op " + op))
            return
        try:
            self.out.put(("result", op, fn(**kw)))
        except Exception as e:
            self.out.put(("error", "%s: %s" % (type(e).__name__, e)))

    def op_refresh(self):
        self.cycle(force_deep=True)
        return True

    def op_rename(self, mac, name):
        ok = bool(name.strip()) and devices.DeviceStore(self.conn).set_name(mac, name.strip())
        self.cycle(force_deep=True)
        return ok

    def op_known(self, mac, known=True):
        ok = devices.DeviceStore(self.conn).set_known(mac, known)
        self.cycle(force_deep=True)
        return ok

    def op_scan(self):
        """Optional active sweep: private subnet only, <= /22, rate limited (devices.active_sweep)."""
        try:
            n = devices.active_sweep(self.system, True, None, self.cfg["scan_rate_per_sec"],
                                     self.deps.get("poke", devices.udp_poke))
        except devices.ScanRefused as e:
            return {"ok": False, "key": str(e), "n": 0}
        self.cycle(force_deep=True)
        return {"ok": True, "key": "scan_done", "n": n}

    def op_plan(self, ports, proto="both", expiry=blocker.DEFAULT_EXPIRY):
        return self.model.plan(ports, proto, expiry)

    def op_apply_root(self, ports, proto, expiry, confirmed=False):
        if confirmed is not True:
            raise PermissionError("explicit confirmation required")
        return self.model.apply(ports, proto, expiry, assume_yes=True)

    def op_keep_root(self, ports=None):
        return self.model.keep(ports)

    def op_restore_root(self, port=None, all_=False):
        return self.model.restore(port, all_)

    def op_priv(self, argv, confirmed=False):
        return run_privileged(argv, confirmed, self.deps.get("priv_runner"), self.deps.get("which"))

    def op_history(self):
        return self.model.history()
