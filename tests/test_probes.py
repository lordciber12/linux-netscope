import socket
import threading
import unittest

from netscope import probes
from netscope.probes import (HostTracker, Prober, ProbeResult, Target, compute_stats, diagnose,
                             parse_default_gateway, tcp_probe, ping_probe)
from .helpers import FakeRunner, make_proc, make_system

ROUTE = ("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
         "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
         "wlan0\t00000000\t0100000A\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
         "eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n")


class Stats(unittest.TestCase):
    def test_basic(self):
        s = compute_stats([10.0, 20.0, None, 40.0])
        self.assertEqual((s.sent, s.received, s.loss_pct), (4, 3, 25.0))
        self.assertEqual((s.min_ms, s.max_ms), (10.0, 40.0))
        self.assertAlmostEqual(s.avg_ms, 23.333, places=2)
        self.assertEqual(s.jitter_ms, 15.0)       # (|20-10| + |40-20|) / 2

    def test_all_lost_and_empty(self):
        s = compute_stats([None, None])
        self.assertEqual(s.loss_pct, 100.0)
        self.assertIsNone(s.avg_ms)
        self.assertEqual(compute_stats([]).sent, 0)

    def test_single_sample_jitter_zero(self):
        self.assertEqual(compute_stats([5.0]).jitter_ms, 0.0)


class Tracker(unittest.TestCase):
    def test_threshold(self):
        t = HostTracker(3)
        self.assertTrue(t.feed([None, None]))        # 2 failures: still up
        self.assertFalse(t.feed([None]))             # 3rd consecutive: down
        self.assertTrue(t.feed([5.0]))               # recovery
        self.assertTrue(t.feed([None, None, 5.0, None, None]))   # not consecutive


class Gateway(unittest.TestCase):
    def test_lowest_metric(self):
        self.assertEqual(parse_default_gateway(ROUTE), "192.168.1.1")

    def test_none_and_garbage(self):
        self.assertIsNone(parse_default_gateway(""))
        self.assertIsNone(parse_default_gateway("x\nfoo bar\n"))

    def test_via_system(self):
        sysm = make_system(proc=make_proc({"net/route": ROUTE}))
        self.assertEqual(probes.default_gateway(sysm), "192.168.1.1")


class Probing(unittest.TestCase):
    def test_tcp_probe_timing_and_refused(self):
        ticks = iter([0.0, 0.025, 1.0, 1.010])
        clock = lambda: next(ticks)

        def connect(host, port, timeout):
            if port == 1:
                raise ConnectionRefusedError()
        self.assertAlmostEqual(tcp_probe("h", [80], 1, connect, clock), 25.0)
        self.assertAlmostEqual(tcp_probe("h", [1], 1, connect, clock), 10.0)  # refused = alive

    def test_tcp_probe_failure_falls_through_ports(self):
        calls = []

        def connect(host, port, timeout):
            calls.append(port)
            if port != 53:
                raise socket.timeout()
        self.assertIsNotNone(tcp_probe("h", [443, 80, 53], 1, connect))
        self.assertEqual(calls, [443, 80, 53])
        self.assertIsNone(tcp_probe("h", [443], 1, lambda *a: (_ for _ in ()).throw(OSError("x"))))

    def test_ping_parse(self):
        r = FakeRunner({"ping": (0, "64 bytes from x: icmp_seq=1 ttl=64 time=12.3 ms\n")})
        self.assertEqual(ping_probe("x", 2, r), 12.3)
        self.assertEqual(r.calls[0][:3], ["ping", "-n", "-c"])
        self.assertIsNone(ping_probe("x", 2, FakeRunner({"ping": (1, "")})))
        self.assertIsNone(ping_probe("x", 2, FakeRunner({"ping": (0, "garbage")})))

    def test_prober_auto_falls_back_to_ping(self):
        sysm = make_system(runner=FakeRunner({"ping": (0, "time=7.5 ms")}), which=lambda n: "/bin/ping")

        def bad(*a):
            raise socket.timeout()
        p = Prober(sysm, "auto", 1, connect=bad, pause=0)
        res = p.probe(Target("x", "x"), 2)
        self.assertEqual(res.stats.received, 2)
        self.assertEqual(res.method, "ping")

    def test_real_loopback_server(self):
        # real socket on 127.0.0.1 (sandbox only)
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]
        try:
            p = Prober(make_system(), "tcp", 1, pause=0)
            res = p.probe(Target("lo", "127.0.0.1", "external", (port,)), 3)
            self.assertTrue(res.up)
            self.assertEqual(res.stats.loss_pct, 0.0)
        finally:
            srv.close()


def result(role, up, name="t"):
    return ProbeResult(Target(name, name, role), [], compute_stats([1.0] if up else [None]), up)


class Diagnosis(unittest.TestCase):
    def test_cases(self):
        g_up, g_dn = result("gateway", True), result("gateway", False)
        e_up, e_dn = result("external", True), result("external", False)
        self.assertEqual(diagnose([g_dn, e_dn, e_dn]), "lan_problem")
        self.assertEqual(diagnose([g_up, e_dn, e_dn]), "isp_problem")
        self.assertEqual(diagnose([g_up, e_up, e_up]), "healthy")
        self.assertEqual(diagnose([g_up, e_up, e_dn]), "partial")
        self.assertEqual(diagnose([g_dn, e_up]), "gateway_quiet")
        self.assertEqual(diagnose([e_dn]), "no_gateway")
        self.assertEqual(diagnose([]), "no_data")


if __name__ == "__main__":
    unittest.main()
