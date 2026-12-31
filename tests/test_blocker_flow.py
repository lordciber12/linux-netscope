import os
import unittest

from netscope import blocker, config, i18n, paths
from netscope.blocker import FakeBackend, Guard
from .block_helpers import WEB, make_guard, make_host
from .helpers import FakeRunner, make_system


class Flow(unittest.TestCase):
    def setUp(self):
        self.sysm, self.clock = make_host(**WEB)
        self.g, self.be = make_guard(self.sysm, self.clock)

    def apply(self, ports=("8080",), **kw):
        kw.setdefault("typed_ports", " ".join(ports))
        return self.g.apply(list(ports), **kw)

    def test_confirmation_token_required(self):
        for typed in (None, "", "8081", "yes", "8080 9090"):
            r = self.g.apply(["8080"], typed_ports=typed)
            self.assertEqual((r.ok, r.code), (False, 2), typed)
        self.assertEqual(self.be.scripts, [])
        self.assertIsNone(self.be.table)
        self.assertEqual(self.g.history().count("result=cancelled"), 5)

    def test_apply_dryrun_first_then_apply(self):
        r = self.apply()
        self.assertTrue(r.ok)
        self.assertEqual([c for c, _ in self.be.scripts], [True, False])
        self.assertEqual(self.be.scripts[0][1], self.be.scripts[1][1])
        self.assertEqual(self.be.elements("tcp"), {8080: self.clock.now() + 60})
        self.assertEqual(self.be.elements("udp"), {8080: self.clock.now() + 60})
        self.assertEqual(r.deadline, self.clock.now() + 60)

    def test_only_our_table_and_no_flush_in_anything_sent_to_nft(self):
        self.apply()
        self.g.keep()
        self.g.restore("8080")
        self.g.restore(all_=True)
        sent = "\n".join(s for _c, s in self.be.scripts)
        self.assertNotIn("flush", sent)
        self.assertNotIn("ruleset", sent)
        for _c, s in self.be.scripts:
            for line in s.splitlines():
                self.assertIn("inet netscope", line)

    def test_yes_skips_typing_for_explicit_ports_only(self):
        self.assertTrue(self.g.apply(["8080"], assume_yes=True).ok)
        for tok in ("8000-8100", "all", "0", "80,81"):
            r = self.g.apply([tok], assume_yes=True)
            self.assertEqual((r.ok, r.code), (False, 2), tok)

    def test_auto_revert_in_kernel_after_60s(self):
        self.apply()
        self.clock.sleep(59)
        self.assertEqual(self.g.state()["count"], 1)
        self.assertTrue(self.g.state()["blocks"][0].pending)
        self.clock.sleep(2)                    # the app is "closed": nobody calls anything
        self.assertEqual(self.be.elements("tcp"), {})
        st = self.g.state()
        self.assertEqual((st["blocks"], st["active"]), ([], False))
        self.assertIn("reverted-by-kernel", self.g.history())
        self.assertEqual(self.g._load_pending(), [])

    def test_keep_extends_to_chosen_expiry(self):
        for name, secs in (("5m", 300), ("15m", 900), ("1h", 3600), ("24h", 86400)):
            sysm, clock = make_host(**WEB)
            g, be = make_guard(sysm, clock)
            self.assertTrue(g.apply(["8080"], expiry=name, typed_ports="8080").ok)
            clock.sleep(30)
            self.assertTrue(g.keep().ok, name)
            self.assertEqual(be.elements("tcp"), {8080: clock.now() + secs})
            self.assertFalse(g.state()["blocks"][0].pending)
            clock.sleep(secs - 1)
            self.assertEqual(len(be.elements("tcp")), 1)
            clock.sleep(2)
            self.assertEqual(be.elements("tcp"), {})       # kernel expiry, app never involved

    def test_default_expiry_is_15_minutes(self):
        self.apply()
        self.g.keep()
        self.assertEqual(self.be.elements("tcp"), {8080: self.clock.now() + 900})

    def test_forever_needs_extra_sentence(self):
        for sentence in (None, "", "yes", "I understand"):
            r = self.g.apply(["8080"], expiry="forever", typed_ports="8080", forever_sentence=sentence)
            self.assertEqual((r.ok, r.code), (False, 2))
        self.assertFalse(self.g.apply(["8080"], expiry="forever", assume_yes=True).ok)   # --yes can't
        self.assertIsNone(self.be.table)
        sentence = i18n.t("block_forever_sentence", "en")
        self.assertTrue(self.g.apply(["8080"], expiry="forever", typed_ports="8080",
                                     forever_sentence=sentence.upper()).ok)
        self.assertTrue(self.g.keep().ok)
        self.assertEqual(self.be.elements("tcp"), {8080: None})
        self.clock.sleep(10 ** 7)
        self.assertEqual(self.be.elements("tcp"), {8080: None})
        row = self.g.state()["blocks"][0]
        self.assertEqual((row.remaining, row.pending), (None, False))

    def test_keep_after_window_expired_changes_nothing(self):
        self.apply()
        self.clock.sleep(61)
        r = self.g.keep()
        self.assertEqual((r.ok, r.msgs[0].key), (False, "block_keep_none"))
        self.assertEqual(self.be.elements("tcp"), {})

    def test_keep_only_named_ports(self):
        self.g.apply(["8080", "9090"], proto="tcp", typed_ports="8080 9090")
        self.assertTrue(self.g.keep(["8080"]).ok)
        e = self.be.elements("tcp")
        self.assertEqual(e[8080], self.clock.now() + 900)
        self.assertEqual(e[9090], self.clock.now() + 60)

    def test_restore_one_port_keeps_others(self):
        self.g.apply(["8080", "9090"], proto="tcp", typed_ports="8080 9090")
        self.g.keep()
        self.assertTrue(self.g.restore("8080").ok)
        self.assertEqual(sorted(self.be.elements("tcp")), [9090])
        r = self.g.restore("8080")
        self.assertEqual((r.ok, r.msgs[0].key), (False, "block_restore_none"))
        self.assertEqual(self.g.restore("0").code, 2)

    def test_restore_all_deletes_whole_table(self):
        self.apply()
        self.assertTrue(self.g.restore(all_=True).ok)
        self.assertIsNone(self.be.table)
        self.assertEqual(self.be.scripts[-1], (False, "delete table inet netscope"))
        self.assertEqual(self.g.restore(all_=True).msgs[0].key, "block_restore_all_none")
        self.assertEqual(self.g.state()["active"], False)

    def test_second_apply_reuses_table(self):
        self.apply()
        self.g.keep()
        self.g.system, _ = make_host(listen=[(8080, 111), (9090, 112)], procs={500: ("x", [111, 112])})
        self.assertTrue(self.g.apply(["9090"], typed_ports="9090").ok)
        self.assertEqual(self.be.scripts[-1][1],
                         "add element inet netscope blocked_tcp { 9090 timeout 60s }\n"
                         "add element inet netscope blocked_udp { 9090 timeout 60s }")
        r = self.g.apply(["8080"], typed_ports="8080")           # already blocked
        self.assertEqual((r.ok, r.code), (False, 2))

    def test_foreign_table_with_our_name_is_not_touched_by_apply(self):
        self.be.table = {"sets": {}, "rules": [], "chain": False}      # someone else's table
        r = self.apply()
        self.assertEqual((r.ok, r.code, r.msgs[0].key), (False, 2, "block_table_foreign"))
        self.assertEqual(self.be.scripts, [])

    def test_refused_ssh_logged_and_not_applied(self):
        sysm, clock = make_host(listen=[(22, 1)], established=[(22, 2)],
                                procs={900: ("sshd", [1]), 901: ("sshd", [2])})
        g, be = make_guard(sysm, clock)
        r = g.apply(["22"], typed_ports="22", assume_yes=True)
        self.assertEqual((r.ok, r.code, r.msgs[0].key), (False, 2, "block_refuse_ssh_session"))
        self.assertEqual(be.scripts, [])
        self.assertIn("result=refused", g.history())

    def test_plan_shows_owner_impact_rollback_and_changes_nothing(self):
        p = self.g.plan(["8080"])
        self.assertTrue(p.ok)
        self.assertEqual([(o["port"], o["proto"], o["process"], o["pid"]) for o in p.owners],
                         [(8080, "tcp", "python3", 500)])
        self.assertEqual(p.rollback, "sudo nft delete table inet netscope")
        self.assertIn("OTHER machines to TCP and UDP port 8080", p.impact[0].render("en"))
        self.assertIn("nft -c -f -", p.commands[0])
        self.assertEqual(self.be.scripts, [])
        for c in p.scripts:
            blocker.validate_script(c)


class ChangeLogTests(unittest.TestCase):
    def setUp(self):
        self.sysm, self.clock = make_host(**WEB)

    def test_failure_is_logged_with_commands_and_error(self):
        g, be = make_guard(self.sysm, self.clock)
        be.fail_with = (1, "Error: kaboom")
        r = g.apply(["8080"], typed_ports="8080")
        self.assertEqual((r.ok, r.code), (False, 1))
        h = g.history()
        self.assertIn("action=apply result=failed ports=8080", h)
        for needle in ("kaboom", "add table inet netscope", "user="):
            self.assertIn(needle, h)
        self.assertIsNone(be.table)

    def test_dryrun_failure_applies_nothing_and_is_logged(self):
        g, be = make_guard(self.sysm, self.clock)
        be.fail_check_with = (1, "Error: syntax")
        r = g.apply(["8080"], typed_ports="8080")
        self.assertEqual((r.ok, r.msgs[0].key), (False, "block_dryrun_failed"))
        self.assertEqual([c for c, _ in be.scripts], [True])
        self.assertIn("result=failed", g.history())

    def test_log_records_every_action_in_a_visible_file(self):
        g, be = make_guard(self.sysm, self.clock)
        g.apply(["8080"], typed_ports="8080")
        g.keep()
        g.restore("8080")
        g.restore(all_=True)
        path = paths.firewall_log_path(self.sysm.env)
        self.assertTrue(path.endswith(".local/state/netscope/firewall-changes.log"))
        with open(path) as f:
            text = f.read()
        for needle in ("action=apply result=ok", "action=keep result=ok", "action=restore result=ok",
                       "action=restore --all result=ok", "sudo nft", "delete element"):
            self.assertIn(needle, text)
        self.assertEqual(text, g.history())

    def test_not_root_is_logged_and_explains_sudo(self):
        g, be = make_guard(self.sysm, self.clock, euid=1000)
        for call in (lambda: g.apply(["8080"], typed_ports="8080"), g.keep,
                     lambda: g.restore("8080"), lambda: g.restore(all_=True)):
            r = call()
            self.assertEqual((r.ok, r.code, r.msgs[0].key), (False, 4, "block_need_root"))
            self.assertIn("sudo", r.msgs[0].render("en"))
        self.assertEqual(be.scripts, [])
        self.assertEqual(g.history().count("result=not-root"), 4)

    def test_kernel_permission_denied_maps_to_unprivileged_error(self):
        g, be = make_guard(self.sysm, self.clock)
        be.deny = True
        r = g.apply(["8080"], typed_ports="8080")
        self.assertEqual((r.ok, r.code, r.msgs[0].key), (False, 4, "block_need_root"))
        self.assertIn("result=not-root", g.history())
        st = g.state()
        self.assertEqual((st["status"], st["active"]), ("denied", None))

    def test_nft_missing(self):
        be = FakeBackend(self.clock.now, available=False)
        g, _ = make_guard(self.sysm, self.clock, backend=be)
        r = g.apply(["8080"], typed_ports="8080")
        self.assertEqual((r.ok, r.code, r.msgs[0].key), (False, 3, "block_unavailable"))
        self.assertIn("result=nft-missing", g.history())
        self.assertEqual(be.scripts, [])
        self.assertEqual(g.state()["available"], False)
        self.assertEqual((g.keep().code, g.restore(all_=True).code), (3, 3))

    def test_unwritable_log_prevents_any_change(self):
        g, be = make_guard(self.sysm, self.clock)
        os.makedirs(g.log.path)              # a directory where the file should be
        r = g.apply(["8080"], typed_ports="8080")
        self.assertEqual((r.ok, r.msgs[0].key), (False, "block_log_unwritable"))
        self.assertEqual(be.scripts, [])

    def test_sudo_logs_to_invoking_users_home_and_hands_over_ownership(self):
        owned = []
        home = os.path.join(self.sysm.env["HOME"], "alice")
        env = dict(self.sysm.env, SUDO_USER="alice", HOME="/root-fake")
        sysm = make_system(proc=self.sysm.proc_root, clock=self.clock, env=env,
                           runner=FakeRunner({"systemctl": (3, "")}))
        g = Guard(sysm, config.load("/nonexistent"), FakeBackend(self.clock.now), geteuid=lambda: 0,
                  pw=lambda k, v: {"name": "alice", "uid": 1000, "gid": 1000, "home": home},
                  chown=lambda p, u, gid: owned.append((p, u, gid)))
        self.assertTrue(g.apply(["8080"], typed_ports="8080").ok)
        self.assertEqual(g.log.path, os.path.join(home, ".local/state/netscope/firewall-changes.log"))
        self.assertIn("user=alice", g.history())
        self.assertTrue(owned and all((u, gid) == (1000, 1000) for _p, u, gid in owned))
        self.assertTrue(any(p.endswith("firewall-changes.log") for p, _u, _g in owned))

    def test_other_firewalls_warn_and_are_never_touched(self):
        calls = []

        def runner(argv, timeout=5.0):
            calls.append(list(argv))
            active = argv[:2] == ["systemctl", "is-active"] and argv[2] in ("ufw", "firewalld")
            return (0, "active\n") if active else (3, "")
        sysm, clock = make_host(runner=runner, **WEB)
        g, be = make_guard(sysm, clock)
        p = g.plan(["8080"])
        self.assertEqual(sorted(m.params["name"] for m in p.warnings if m.key == "block_warn_other_fw"),
                         ["firewalld", "ufw"])
        self.assertTrue(p.ok)                                  # a warning, not a refusal
        g.apply(["8080"], typed_ports="8080")
        self.assertTrue(all(c[:2] == ["systemctl", "is-active"] for c in calls))
        sysm, clock = make_host(**WEB)
        self.assertEqual([m for m in make_guard(sysm, clock)[0].plan(["8080"]).warnings
                          if m.key == "block_warn_other_fw"], [])


if __name__ == "__main__":
    unittest.main()
