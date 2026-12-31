"""Local alert rules, cooldown/dedup and outputs.

Nothing leaves the machine: outputs are the terminal, an append-only log in
the state dir and, if installed, the local ``notify-send`` desktop notifier.
"""
import os
import time
from dataclasses import dataclass, field

from . import i18n
from .usage import human_bytes


@dataclass
class Alert:
    kind: str            # host_down | loss | latency | dns | new_device | new_port | quota
    key: str             # what it is about (host, mac, port...) - used for dedup
    severity: str        # info | warning | critical
    msg_key: str
    params: dict = field(default_factory=dict)


# ---------------------------------------------------------------- rules
def probe_alerts(results, cfg):
    out = []
    for r in results:
        name, s = r.target.name, r.stats
        if not r.up:
            out.append(Alert("host_down", name, "critical", "alert_host_down",
                             {"host": name, "loss": s.loss_pct}))
            continue
        if s.loss_pct >= cfg.get("loss_alert_pct", 20.0) and s.sent:
            out.append(Alert("loss", name, "warning", "alert_loss",
                             {"host": name, "loss": s.loss_pct}))
        lim = cfg.get("latency_alert_ms", 250.0)
        if s.avg_ms is not None and s.avg_ms >= lim:
            out.append(Alert("latency", name, "warning", "alert_latency",
                             {"host": name, "ms": round(s.avg_ms, 1), "limit": lim}))
    return out


def dns_alerts(report):
    out = []
    for i in report.get("issues", []):
        if i["status"] == "failing":
            out.append(Alert("dns", i["resolver"], "warning", "alert_dns_failing",
                             {"resolver": i["resolver"], "name": i["name"], "error": i["error"]}))
    if report.get("inconsistent"):
        out.append(Alert("dns", "inconsistent", "warning", "alert_dns_inconsistent", {}))
    return out


def device_alerts(observation):
    return [Alert("new_device", d.mac, "warning", "alert_new_device",
                  {"mac": d.mac, "ip": d.ip, "vendor": d.vendor or "?"})
            for d in observation.new if not d.known]


def port_alerts(new_listeners):
    return [Alert("new_port", "%s/%s/%d" % l.key, "warning" if l.exposure == "exposed" else "info",
                  "alert_new_port",
                  {"proto": l.proto, "addr": l.addr, "port": l.port,
                   "process": l.process or "?", "exposure": l.exposure})
            for l in new_listeners]


def quota_alerts(day_bytes, month_bytes, cfg):
    out = []
    dq, mq = cfg.get("daily_quota_bytes", 0), cfg.get("monthly_quota_bytes", 0)
    if dq and day_bytes >= dq:
        out.append(Alert("quota", "day", "warning", "alert_quota",
                         {"period": "day", "used": human_bytes(day_bytes), "limit": human_bytes(dq)}))
    if mq and month_bytes >= mq:
        out.append(Alert("quota", "month", "warning", "alert_quota",
                         {"period": "month", "used": human_bytes(month_bytes),
                          "limit": human_bytes(mq)}))
    return out


# -------------------------------------------------------------- outputs
class TerminalSink:
    def __init__(self, stream):
        self.stream = stream

    def __call__(self, alert, text, ts):
        self.stream.write("[ALERT %s] %s\n" % (alert.severity.upper(), text))
        try:
            self.stream.flush()
        except Exception:
            pass


class FileSink:
    """Append-only log file (mode 0600)."""

    def __init__(self, path):
        self.path = path

    def __call__(self, alert, text, ts):
        os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a") as f:
            f.write("%s\t%s\t%s\t%s\t%s\n" % (
                time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts)),
                alert.severity, alert.kind, alert.key, text.replace("\n", " ")))


class NotifySink:
    """Desktop notification through notify-send, only when it is installed."""

    def __init__(self, system):
        self.system = system

    def __call__(self, alert, text, ts):
        exe = self.system.which("notify-send")
        if exe:
            urgency = "critical" if alert.severity == "critical" else "normal"
            self.system.runner([exe, "-a", "NetScope", "-u", urgency, "--", "NetScope", text], 5)


class AlertEngine:
    def __init__(self, sinks, lang="en", cooldown=900, now=time.time):
        self.sinks = list(sinks)
        self.lang = lang
        self.cooldown = cooldown
        self.now = now
        self._last = {}

    def emit(self, alerts):
        """Deliver alerts not seen within the cooldown. Returns delivered alerts."""
        ts = self.now()
        delivered = []
        for a in alerts:
            k = (a.kind, a.key)
            last = self._last.get(k)
            if last is not None and ts - last < self.cooldown:
                continue
            self._last[k] = ts
            text = i18n.t(a.msg_key, self.lang, **a.params)
            for sink in self.sinks:
                try:
                    sink(a, text, ts)
                except Exception:       # one broken output must not stop the others
                    pass
            delivered.append(a)
        return delivered
