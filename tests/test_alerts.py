import io
import os
import tempfile
import unittest

from netscope import alerts as al
from netscope.probes import ProbeResult, Target, compute_stats
from .helpers import FakeRunner, make_system, Clock


def res(name, samples, up=True):
    return ProbeResult(Target(name, name), samples, compute_stats(samples), up)


CFG = {"loss_alert_pct": 20.0, "latency_alert_ms": 100.0, "daily_quota_bytes": 1000,
       "monthly_quota_bytes": 5000}


class Rules(unittest.TestCase):
    def test_probe_rules(self):
        out = al.probe_alerts([res("a", [None, None, None], up=False),
                               res("b", [10.0, None, 10.0, 10.0, None]),
                               res("c", [300.0, 200.0]), res("d", [5.0, 5.0])], CFG)
        self.assertEqual([(a.kind, a.key) for a in out],
                         [("host_down", "a"), ("loss", "b"), ("latency", "c")])

    def test_dns_rules(self):
        rep = {"issues": [{"name": "x.com", "resolver": "1.1.1.1", "status": "failing", "error": "timeout"},
                          {"name": "x.com", "resolver": "2.2.2.2", "status": "slow", "error": ""}],
               "inconsistent": True}
        self.assertEqual([a.key for a in al.dns_alerts(rep)], ["1.1.1.1", "inconsistent"])

    def test_quota(self):
        self.assertEqual(al.quota_alerts(10, 10, CFG), [])
        self.assertEqual([a.key for a in al.quota_alerts(1000, 6000, CFG)], ["day", "month"])
        self.assertEqual(al.quota_alerts(10**12, 10**12, {}), [])      # disabled


class Cooldown(unittest.TestCase):
    def test_dedup_and_expiry(self):
        clock = Clock()
        got = []
        eng = al.AlertEngine([lambda a, t, ts: got.append(t)], "en", cooldown=60, now=clock.now)
        a = al.Alert("host_down", "h", "critical", "alert_host_down", {"host": "h", "loss": 100})
        b = al.Alert("host_down", "other", "critical", "alert_host_down", {"host": "o", "loss": 100})
        self.assertEqual(len(eng.emit([a, b])), 2)
        clock.sleep(30)
        self.assertEqual(eng.emit([a]), [])           # within cooldown
        clock.sleep(31)
        self.assertEqual(len(eng.emit([a])), 1)       # expired
        self.assertEqual(len(got), 3)

    def test_failing_sink_does_not_block_others(self):
        got = []

        def boom(*a):
            raise RuntimeError("x")
        eng = al.AlertEngine([boom, lambda a, t, ts: got.append(t)])
        eng.emit([al.Alert("loss", "h", "warning", "alert_loss", {"host": "h", "loss": 50})])
        self.assertEqual(len(got), 1)


class Sinks(unittest.TestCase):
    def test_terminal_file_notify(self):
        d = tempfile.mkdtemp()
        log = os.path.join(d, "state", "alerts.log")
        buf = io.StringIO()
        runner = FakeRunner({"notify-send": (0, "")})
        sysm = make_system(runner=runner, which=lambda n: "/usr/bin/notify-send")
        eng = al.AlertEngine([al.TerminalSink(buf), al.FileSink(log), al.NotifySink(sysm)], "es")
        a = al.Alert("host_down", "gw", "critical", "alert_host_down", {"host": "gw", "loss": 100})
        eng.emit([a])
        self.assertIn("CAÍDO", buf.getvalue())
        eng2 = al.AlertEngine([al.FileSink(log)], "en")
        eng2.emit([a])
        lines = open(log).read().splitlines()
        self.assertEqual(len(lines), 2)                # appended, not truncated
        self.assertIn("host_down", lines[0])
        self.assertEqual(oct(os.stat(log).st_mode & 0o777), "0o600")
        self.assertEqual(runner.calls[0][0], "/usr/bin/notify-send")
        self.assertIn("--", runner.calls[0])

    def test_notify_absent(self):
        runner = FakeRunner()
        sink = al.NotifySink(make_system(runner=runner))
        sink(al.Alert("loss", "h", "info", "alert_loss"), "x", 0)
        self.assertEqual(runner.calls, [])


if __name__ == "__main__":
    unittest.main()
