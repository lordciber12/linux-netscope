import json
import os
import queue
import unittest

from netscope import block_model, blocker, config, gui_model as gm, probes
from netscope.blocker import FakeBackend
from .block_helpers import WEB, make_host
from .test_cli import build


def result(name, role, samples, up=True):
    return probes.ProbeResult(probes.Target(name, name, role), samples, probes.compute_stats(samples), up)


class Views(unittest.TestCase):
    def test_diagnosis_view_colours_and_scope(self):
        text, color, scope = gm.diagnosis_view("lan_problem", "en")
        self.assertIn("LAN", text)
        self.assertEqual((color, scope), ("red", "gui_scope_lan"))
        self.assertEqual(gm.diagnosis_view("healthy")[1:], ("green", "gui_scope_ok"))
        self.assertEqual(gm.diagnosis_view("isp_problem")[2], "gui_scope_internet")
        self.assertIn("proveedor", gm.diagnosis_view("isp_problem", "es")[0])
        for key in gm.DIAG_COLOR:
            self.assertIn(gm.DIAG_COLOR[key], gm.THEME)

    def test_theme_colours(self):
        self.assertEqual((gm.THEME["bg"], gm.THEME["panel"], gm.THEME["accent"]), ("#0d1117", "#161b22", "#22d3ee"))
        self.assertEqual((gm.THEME["green"], gm.THEME["red"], gm.THEME["purple"]), ("#3fb950", "#f85149", "#8b5cf6"))

    def test_rates(self):
        self.assertEqual(gm.format_rate(2048), "2.00 KiB/s")
        self.assertEqual(gm.format_rate(-5), "0 B/s")
        self.assertEqual(gm.total_rate({"a": {"rx_rate": 1, "tx_rate": 2}, "b": {"rx_rate": 3, "tx_rate": 4}}), (4, 6))
        self.assertIn("1.00 KiB/s", gm.rate_line(1024, 0, "en"))
        self.assertIn("descarga", gm.rate_line(1, 1, "es"))

    def test_usage_rows_chronological(self):
        self.assertEqual(gm.usage_chart_rows([("b", 1, 2), ("a", 3, 4)]), [("a", 3, 4), ("b", 1, 2)])

    def test_latency_history_keeps_losses_and_bounds(self):
        h = gm.LatencyHistory(maxlen=4)
        h.feed([result("gw", "gateway", [1.0, None, 3.0]), result("1.1.1.1", "external", [5.0, 6.0, 7.0])])
        h.feed([result("gw", "gateway", [4.0, 5.0])])
        self.assertEqual(h.get("gw"), [None, 3.0, 4.0, 5.0])
        self.assertEqual(h.get("nope"), [])
        self.assertEqual(h.default_name([result("gw", "gateway", []), result("1.1.1.1", "external", [])]), "1.1.1.1")
        self.assertEqual(h.default_name(), "gw")

    def test_probe_dns_device_port_rows(self):
        rows = gm.probe_rows([result("gw", "gateway", [1.0, None]), result("x", "external", [None], up=False)], "en")
        self.assertEqual(rows[0][0], "gateway (gw)")
        self.assertEqual(rows[0][2], "50%")
        self.assertEqual(rows[1][1:], ("DOWN", "100%", "-"))
        rep = {"inconsistent": False, "issues": [], "results": [{"name": "example.com", "resolvers": [
            {"resolver": "1.1.1.1", "status": "ok", "ms": 12.34, "error": "", "addresses": ["1.2.3.4"]},
            {"resolver": "9.9.9.9", "status": "failing", "ms": None, "error": "timeout", "addresses": []}]}]}
        r = gm.dns_rows(rep, "en")
        self.assertEqual(r[0], ("example.com", "1.1.1.1", "ok", "12.3", "1.2.3.4"))
        self.assertEqual(r[1][2:], ("FAILING", "-", "timeout"))
        self.assertEqual(gm.dns_summary(rep), gm.dns_summary(rep, "en"))
        self.assertEqual(gm.dns_summary({}, "en"), "")
        self.assertIn("answer", gm.dns_summary({"inconsistent": True}, "en"))

    def test_device_and_port_rows_order(self):
        from netscope.devices import Device
        from netscope.ports import Listener
        devs = [Device("aa", "10.0.0.5", "eth0", "V", "", True, 1.0, 2.0),
                Device("bb", "10.0.0.2", "eth0", "", "", False, 1.0, 2.0, randomized=True)]
        rows = gm.device_rows(devs, "en")
        self.assertEqual([r[0] for r in rows], ["bb", "aa"])           # unknown first
        self.assertEqual(rows[0][2], "(randomized MAC)")
        ls = [Listener("tcp", "127.0.0.1", 631, 1, 0, 9, "cupsd"), Listener("tcp", "0.0.0.0", 80, 2, 0, None, "")]
        p = gm.port_rows(ls, "en")
        self.assertEqual([r[2] for r in p], [80, 631])                  # exposed first
        self.assertTrue(p[0][5] and not p[1][5])
        self.assertEqual(p[0][4], "?")
        self.assertEqual(p[1][4], "cupsd (9)")

    def test_alert_log_newest_first_and_missing_file(self):
        import tempfile
        d = tempfile.mkdtemp()
        path = os.path.join(d, "alerts.log")
        self.assertEqual(gm.read_alert_log(path), [])
        with open(path, "w") as f:
            f.write("t1\twarning\tloss\tgw\tloss one\nbroken line\nt2\tcritical\thost_down\tx\tdown\n")
        items = gm.read_alert_log(path)
        self.assertEqual([i["ts"] for i in items], ["t2", "t1"])
        self.assertEqual(items[0]["severity"], "critical")

    def test_scan_target_only_private_small(self):
        from .helpers import FakeRunner, make_system
        ok = make_system(runner=FakeRunner({"ip": (0, "2: eth0    inet 192.168.1.20/24 brd 192.168.1.255 scope global eth0\n")}))
        self.assertEqual(gm.scan_target(ok), ("192.168.1.0/24", None))
        big = make_system(runner=FakeRunner({"ip": (0, "2: eth0    inet 10.1.2.3/16 brd x scope global eth0\n")}))
        self.assertEqual(gm.scan_target(big), (None, "scan_no_network"))
        pub = make_system(runner=FakeRunner({"ip": (0, "2: eth0    inet 8.8.4.4/24 brd x scope global eth0\n")}))
        self.assertEqual(gm.scan_target(pub), (None, "scan_no_network"))


class BannerState(unittest.TestCase):
    def state(self, active, count=0):
        return {"active": active, "count": count}

    def test_red_when_kernel_state_has_blocks(self):
        b = gm.banner_state(self.state(True, 2), gm.BlockTracker(), 0, "en")
        self.assertEqual((b.level, b.color, b.visible), ("red", "red", True))
        self.assertIn("2 port block(s) active", b.text)
        self.assertIn("activo", gm.banner_state(self.state(True, 2), gm.BlockTracker(), 0, "es").text)

    def test_hidden_when_readable_and_empty_even_if_tracker_stale(self):
        t = gm.BlockTracker()
        t.add([80], ["tcp"], 0)
        b = gm.banner_state(self.state(False), t, 1, "en")
        self.assertFalse(b.visible)

    def test_tracker_drives_banner_when_state_unreadable(self):
        t = gm.BlockTracker()
        for st in (None, self.state(None)):
            self.assertFalse(gm.banner_state(st, t, 0).visible)
        t.add([8080, 9090], ["tcp", "udp"], 100.0, "5m")
        b = gm.banner_state(self.state(None), t, 101.0, "en")
        self.assertEqual((b.level, b.visible), ("red", True))
        self.assertIn("2 port block(s)", b.text)
        # trial window passes without keep -> kernel removed it (the tracker mirrors the deadline)
        self.assertFalse(gm.banner_state(None, t, 100.0 + blocker.WINDOW_SECONDS + 1).visible)

    def test_keep_extends_and_remove_clears(self):
        t = gm.BlockTracker()
        t.add([80], ["tcp"], 0, "5m")
        t.keep(30.0)
        self.assertEqual(t.count(299.0), 1)
        self.assertEqual(t.count(331.0), 0)
        t.add([81], ["tcp"], 0)
        t.add([82], ["tcp"], 0)
        t.remove([81])
        self.assertEqual(sorted(i.port for i in t.items), [82])
        t.remove()
        self.assertEqual(t.items, [])

    def test_status_key_and_rows(self):
        self.assertEqual(gm.firewall_status_key(None), "gui_fw_unknown")
        self.assertEqual(gm.firewall_status_key({"available": False}), "block_unavailable")
        self.assertEqual(gm.firewall_status_key({"available": True, "status": "denied"}), "gui_fw_state_denied")
        self.assertIsNone(gm.firewall_status_key({"available": True, "status": "absent"}))
        st = {"blocks": [blocker.Block(80, "tcp", 600, False), blocker.Block(81, "udp", 40, True),
                         blocker.Block(82, "tcp", None, False)]}
        rows = gm.block_rows(st, "en")
        self.assertEqual(rows[0], ("TCP", 80, "remaining 10m 00s"))
        self.assertIn("TRIAL", rows[1][2])
        self.assertEqual(rows[2][2], "until restored")

    def test_parse_list_json(self):
        text = json.dumps({"available": True, "status": "ok", "count": 1, "active": True,
                           "blocks": [{"port": 80, "proto": "tcp", "remaining": 50, "pending": True}]})
        st = gm.parse_list_json(text)
        self.assertTrue(st["active"])
        self.assertEqual(st["pending"][0].port, 80)
        for bad in ("", "[]", "{}", "{\"blocks\": [{}]}"):
            self.assertIsNone(gm.parse_list_json(bad))


class CountdownTests(unittest.TestCase):
    def test_countdown(self):
        c = gm.Countdown(100.0)
        self.assertEqual(c.remaining(40.0), 60)
        self.assertEqual(c.remaining(99.2), 1)
        self.assertFalse(c.expired(99.9))
        self.assertTrue(c.expired(100.0))
        self.assertEqual(c.remaining(500), 0)
        self.assertIn("60 s", c.label(40.0, "en"))
        self.assertIn("60 s", c.label(40.0, "es"))


class Privileged(unittest.TestCase):
    def test_argv_shapes(self):
        a = gm.privileged_argv("apply", [8080], "15m", "tcp", python="/usr/bin/python3")
        self.assertEqual(a[:5], ["pkexec", "/usr/bin/python3", "-m", "netscope", "block"])
        self.assertEqual(a[5:], ["apply", "--yes", "--proto", "tcp", "--expiry", "15m", "8080", "--no-wait"])
        s = gm.privileged_argv("restore", all_=True, src_path="/src/x", python="py")
        self.assertEqual(s[:3], ["pkexec", "env", "PYTHONPATH=/src/x"])
        self.assertEqual(s[-2:], ["restore", "--all"])
        self.assertEqual(gm.sudo_argv(a)[:2], ["sudo", "/usr/bin/python3"])
        self.assertIn("block list --json", gm.command_text(gm.privileged_argv("list", python="py")))
        with self.assertRaises(ValueError):
            gm.privileged_argv("apply", [80], "forever")           # needs the typed sentence: terminal only
        self.assertNotIn("forever", gm.GUI_EXPIRIES)

    def test_validate_accepts_only_netscope_block(self):
        for argv in (gm.privileged_argv("apply", [80]), gm.privileged_argv("keep", [80]),
                     gm.privileged_argv("restore", [80], src_path="/s"), gm.privileged_argv("list")):
            self.assertIn(gm.validate_privileged(argv), ("apply", "keep", "restore", "list"))
        for bad in (["pkexec", "rm", "-rf", "/", "x", "y"], ["sudo", "python3", "-m", "netscope", "block", "list"],
                    ["pkexec", "python3", "-m", "netscope", "report", "x"],
                    ["pkexec", "python3", "-m", "netscope", "block", "purge"],
                    ["pkexec", "env", "FOO=1", "python3", "-m", "netscope", "block", "list"], []):
            with self.assertRaises(ValueError, msg=bad):
                gm.validate_privileged(bad)

    def test_never_runs_without_explicit_confirmation(self):
        calls = []
        runner = lambda argv: calls.append(argv) or (0, "", "")
        argv = gm.privileged_argv("apply", [80])
        for conf in (False, None, 1, "yes"):
            with self.assertRaises(PermissionError):
                gm.run_privileged(argv, conf, runner, lambda n: "/usr/bin/pkexec")
        self.assertEqual(calls, [])
        r = gm.run_privileged(argv, True, runner, lambda n: "/usr/bin/pkexec")
        self.assertTrue(r.ok)
        self.assertEqual(calls, [argv])

    def test_invalid_command_never_runs_even_when_confirmed(self):
        calls = []
        with self.assertRaises(ValueError):
            gm.run_privileged(["pkexec", "sh", "-c", "id", "x", "y"], True, lambda a: calls.append(a), lambda n: "p")
        self.assertEqual(calls, [])

    def test_outcomes(self):
        argv = gm.privileged_argv("apply", [80])
        which = lambda n: "/usr/bin/pkexec"
        self.assertEqual(gm.run_privileged(argv, True, lambda a: (126, "", ""), which).key, "gui_priv_dismissed")
        self.assertEqual(gm.run_privileged(argv, True, lambda a: (127, "", ""), which).key, "gui_priv_denied")
        self.assertEqual(gm.run_privileged(argv, True, lambda a: (2, "o", "e"), which).key, "gui_priv_failed")
        none = gm.run_privileged(argv, True, lambda a: self.fail("ran"), lambda n: None)
        self.assertEqual((none.ok, none.key), (False, "gui_no_pkexec"))
        lst = gm.run_privileged(gm.privileged_argv("list"), True, lambda a: (0, json.dumps(
            {"blocks": [], "active": False, "count": 0}), ""), which)
        self.assertFalse(lst.state["active"])


class Plans(unittest.TestCase):
    def setUp(self):
        sysm, clock = make_host(**WEB)
        self.model = block_model.BlockModel(sysm, config.load("/nonexistent"), FakeBackend(clock.now),
                                            geteuid=lambda: 1000, pw=lambda k, v: None)

    def test_plan_view_nonroot_shows_exact_command(self):
        plan = self.model.plan(["8080"], "tcp", "15m")
        pv = gm.plan_view(plan, "en", "15m", "tcp", False, "/src", "python3")
        self.assertTrue(pv.ok)
        self.assertIn("python3", pv.text + pv.run_text)
        self.assertTrue(pv.run_text.startswith("pkexec env PYTHONPATH=/src python3 -m netscope block apply --yes"))
        self.assertTrue(pv.sudo_text.startswith("sudo env"))
        self.assertIn("8080", pv.run_text)
        self.assertIn("8080", pv.text)                       # owner line
        self.assertIn("will be dropped", pv.text)            # impact text
        self.assertEqual(len(pv.commands), 3)
        self.assertEqual(pv.ports, [8080])

    def test_plan_view_root_has_no_pkexec(self):
        plan = self.model.plan(["8080"])
        pv = gm.plan_view(plan, "es", "15m", "both", True)
        self.assertEqual(pv.run_text, "")
        self.assertIn("descartar", pv.text)

    def test_refused_plan_cannot_apply(self):
        plan = self.model.plan(["all"])
        pv = gm.plan_view(plan, "en", "15m", "both", False)
        self.assertFalse(pv.ok)
        self.assertIn("Refused", pv.text)
        self.assertEqual((pv.apply_argv, pv.run_text), ([], ""))
        self.assertFalse(gm.can_apply(pv, True))

    def test_can_apply_needs_ok_plan_confirmation_and_idle(self):
        pv = gm.plan_view(self.model.plan(["8080"]), "en", "15m", "both", False)
        self.assertFalse(gm.can_apply(None, True))
        self.assertFalse(gm.can_apply(pv, False))
        self.assertFalse(gm.can_apply(pv, True, busy=True))
        self.assertTrue(gm.can_apply(pv, True))


class WorkerTests(unittest.TestCase):
    def make(self, root=False):
        sysm, deps, state, proc = build()
        sysm.env = dict(sysm.env)
        clock_now = sysm.now
        deps.update(nft_backend=FakeBackend(clock_now), geteuid=(lambda: 0) if root else (lambda: 1000),
                    pw=lambda k, v: None, chown=lambda *a: None)
        out = queue.Queue()
        w = gm.Worker(sysm, out, interval=0.05, deps=deps)
        w.setup()
        return w, out, state, sysm

    def drain(self, out):
        items = []
        while not out.empty():
            items.append(out.get_nowait())
        return items

    def test_cycle_builds_snapshot_and_history(self):
        w, out, state, sysm = self.make()
        w.model.guard.backend.deny = True                           # what a non-root `nft list` does
        snap = w.cycle()
        self.assertEqual(snap.diagnosis, "healthy")
        self.assertTrue(snap.dns["results"] and snap.devices is not None and snap.listeners)
        self.assertEqual(snap.block["active"], None)               # not root: state unreadable
        self.assertEqual(w.history.names()[0], "gateway")
        self.assertEqual(self.drain(out)[0][0], "snapshot")
        state["fail"] = {"1.1.1.1", "8.8.8.8"}
        snap = w.cycle()
        self.assertEqual(snap.diagnosis, "isp_problem")
        self.assertTrue(snap.fresh_alerts)
        self.assertIn(None, w.history.get("1.1.1.1"))
        w.conn.close()

    def test_device_ops_and_scan_limits(self):
        w, out, state, sysm = self.make()
        w.cycle()
        mac = w.conn.execute("SELECT mac FROM devices").fetchone()[0]
        w.handle("rename", {"mac": mac, "name": "  My PC "})
        w.handle("known", {"mac": mac})
        res = [m for m in self.drain(out) if m[0] == "result"]
        self.assertEqual([(m[1], m[2]) for m in res], [("rename", True), ("known", True)])
        w.handle("rename", {"mac": mac, "name": "   "})
        self.assertEqual(self.drain(out)[-1][2], False)
        w.handle("scan", {})                                       # fake `ip` returns nothing -> refused
        last = [m for m in self.drain(out) if m[0] == "result"][-1]
        self.assertEqual(last[2], {"ok": False, "key": "scan_no_network", "n": 0})
        w.conn.close()

    def test_apply_root_requires_confirmation_flag(self):
        w, out, state, sysm = self.make(root=True)
        w.handle("apply_root", {"ports": ["8080"], "proto": "tcp", "expiry": "5m"})
        err = self.drain(out)[-1]
        self.assertEqual(err[0], "error")
        self.assertEqual(w.model.state["count"], 0)
        w.handle("apply_root", {"ports": ["8080"], "proto": "tcp", "expiry": "5m", "confirmed": True})
        res = self.drain(out)[-1]
        self.assertTrue(res[2].ok, res)
        self.assertEqual(w.model.state["count"], 1)
        self.assertTrue(w.model.state["blocks"][0].pending)
        snap = w.cycle()
        b = gm.banner_state(snap.block, gm.BlockTracker(), sysm.now(), "en")
        self.assertEqual((b.level, b.visible), ("red", True))
        w.handle("restore_root", {"all_": True})
        self.assertTrue(self.drain(out)[-1][2].ok)
        self.assertFalse(gm.banner_state(w.cycle().block, gm.BlockTracker(), 0).visible)
        w.conn.close()

    def test_priv_op_needs_confirmed_true_and_valid_argv(self):
        w, out, state, sysm = self.make()
        ran = []
        w.deps["priv_runner"] = lambda argv: ran.append(argv) or (0, "", "")
        w.deps["which"] = lambda n: "/usr/bin/pkexec"
        w.handle("priv", {"argv": gm.privileged_argv("restore", all_=True)})
        w.handle("priv", {"argv": gm.privileged_argv("restore", all_=True), "confirmed": True})
        w.handle("priv", {"argv": ["pkexec", "id", "a", "b", "c", "d"], "confirmed": True})
        msgs = self.drain(out)
        self.assertEqual([m[0] for m in msgs], ["error", "result", "error"])
        self.assertEqual(len(ran), 1)
        w.conn.close()

    def test_unknown_op_and_thread_roundtrip(self):
        sysm, deps, state, proc = build()
        out = queue.Queue()
        w = gm.Worker(sysm, out, interval=0.05, deps=deps)
        w.start()
        kinds = []
        try:
            first = out.get(timeout=10)
            self.assertEqual(first[0], "snapshot")
            w.submit("nope")
            w.submit("plan", ports=["8080"])
            for _ in range(200):
                m = out.get(timeout=10)
                kinds.append(m[0])
                if m[0] == "result":
                    break
        finally:
            w.stop()
            w.join(10)
        self.assertFalse(w.is_alive())
        self.assertIn("error", kinds)
        self.assertEqual(kinds[-1], "result")


if __name__ == "__main__":
    unittest.main()
