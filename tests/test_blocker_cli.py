import ast
import io
import json
import os
import re
import shutil
import string
import subprocess
import unittest

from netscope import block_model, blocker, cli, config, i18n, paths
from netscope.blocker import FakeBackend
from .block_helpers import WEB, make_guard, make_host


def run(argv, sysm, be, inp="", euid=0):
    out = io.StringIO()
    deps = {"nft_backend": be, "geteuid": lambda: euid, "pw": lambda k, v: None,
            "install_signals": False}
    rc = cli.main(argv, system=sysm, out=out, inp=io.StringIO(inp), deps=deps)
    return rc, out.getvalue()


class Cli(unittest.TestCase):
    def setUp(self):
        self.sysm, self.clock = make_host(**WEB)
        self.be = FakeBackend(self.clock.now)

    def go(self, *argv, **kw):
        return run(list(argv), self.sysm, self.be, **kw)

    def test_plan_output(self):
        rc, out = self.go("block", "plan", "8080")
        self.assertEqual(rc, 0)
        for needle in ("python3 (500)", "Connections from OTHER machines to TCP and UDP port 8080 on this "
                       "computer will be dropped; local use from this machine is not affected; outbound "
                       "traffic is not affected.", "sudo nft delete table inet netscope",
                       "sudo nft -c -f -", "add element inet netscope blocked_tcp { 8080 timeout 60s }",
                       "Scope: inbound traffic to THIS computer only"):
            self.assertIn(needle, out)
        self.assertNotIn("flush", out)
        self.assertEqual(self.be.scripts, [])

    def test_plan_works_without_root_and_without_nft_and_in_spanish(self):
        rc, out = run(["block", "plan", "8080", "--lang", "es"], self.sysm, self.be, euid=1000)
        self.assertEqual(rc, 0)
        self.assertIn("Las conexiones desde OTRAS máquinas", out)
        self.assertIn("sudo nft delete table inet netscope", out)
        rc, out = run(["block", "plan", "8080"], self.sysm, FakeBackend(available=False))
        self.assertEqual(rc, 0)
        self.assertIn("'nft' (nftables) was not found", out)

    def test_plan_refusals_exit_2_json(self):
        for bad in ("0", "1-5", "all", "70000"):
            self.assertEqual(self.go("block", "plan", bad)[0], 2, bad)
        rc, out = self.go("block", "plan", "0", "--json")
        self.assertEqual(json.loads(out)["refusals"][0]["key"], "block_err_port0")
        rc, out = self.go("block", "plan", *[str(p) for p in range(2000, 2021)])
        self.assertIn("more than 20", out)

    def test_apply_unprivileged_explains_sudo_and_logs(self):
        rc, out = run(["block", "apply", "8080", "--yes"], self.sysm, self.be, euid=1000)
        self.assertEqual(rc, 4)
        self.assertIn("sudo netscope block apply 8080", out)
        self.assertEqual(self.be.scripts, [])
        rc, hist = run(["block", "history"], self.sysm, self.be, euid=1000)
        self.assertIn("result=not-root", hist)

    def test_apply_nft_missing_disables_feature_but_monitoring_works(self):
        be = FakeBackend(available=False)
        rc, out = run(["block", "apply", "8080", "--yes"], self.sysm, be)
        self.assertEqual(rc, 3)
        self.assertIn("Firewall guard is disabled", out)
        self.assertEqual(run(["block", "list"], self.sysm, be)[0], 3)
        self.assertEqual(run(["ports"], self.sysm, be)[0], 0)

    def test_apply_requires_typed_ports_then_prompt_keep(self):
        rc, out = self.go("block", "apply", "8080", inp="9999\n")
        self.assertEqual(rc, 2)
        self.assertIn("Cancelled", out)
        self.assertIsNone(self.be.table)
        rc, out = self.go("block", "apply", "8080", "--expiry", "1h", inp="8080\nkeep\n")
        self.assertEqual(rc, 0, out)
        self.assertIn("Kept: port(s) 8080 stay blocked for 1h", out)
        self.assertEqual(self.be.elements("tcp"), {8080: self.clock.now() + 3600})

    def test_apply_without_keep_reverts(self):
        rc, out = self.go("block", "apply", "8080", inp="8080\n\n")
        self.assertEqual(rc, 0)
        self.assertIn("kernel will remove the block", out)
        self.clock.sleep(61)
        self.assertEqual(self.be.elements("tcp"), {})

    def test_no_wait_then_separate_keep_command(self):
        rc, out = self.go("block", "apply", "8080", "--yes", "--no-wait", "--proto", "tcp")
        self.assertEqual(rc, 0)
        self.assertIn("sudo netscope block keep", out)
        self.assertEqual(self.be.elements("udp"), {})
        rc, out = self.go("block", "list")
        self.assertIn("TRIAL: reverts in 1m 00s unless kept", out)
        self.clock.sleep(20)
        self.assertEqual(self.go("block", "keep")[0], 0)
        rc, out = self.go("block", "list")
        self.assertIn("TCP  port 8080  remaining 15m 00s", out)
        self.assertEqual(self.go("block", "keep")[0], 1)

    def test_yes_never_accepts_range_or_all(self):
        for bad in ("8000-8100", "all", "0"):
            rc, out = self.go("block", "apply", bad, "--yes")
            self.assertEqual(rc, 2, bad)
            self.assertIsNone(self.be.table)

    def test_forever_asks_for_sentence_even_with_yes(self):
        rc, out = self.go("block", "apply", "8080", "--yes", "--no-wait", "--expiry", "forever", inp="\n")
        self.assertEqual(rc, 2)
        self.assertIsNone(self.be.table)
        sentence = i18n.t("block_forever_sentence", "en")
        rc, out = self.go("block", "apply", "8080", "--yes", "--no-wait", "--expiry", "forever",
                          inp=sentence + "\n")
        self.assertEqual(rc, 0, out)
        self.assertIn(sentence, out)
        self.go("block", "keep")
        self.assertIn("until restored", self.go("block", "list")[1])

    def test_refuses_ssh_session_via_cli(self):
        sysm, clock = make_host(listen=[(22, 1)], established=[(22, 2)],
                                procs={900: ("sshd", [1]), 901: ("sshd", [2])})
        be = FakeBackend(clock.now)
        rc, out = run(["block", "apply", "22", "--yes"], sysm, be)
        self.assertEqual(rc, 2)
        self.assertIn("established SSH session", out)
        self.assertIn("There is no override", out)
        self.assertIsNone(be.table)
        self.assertFalse([a for a in cli.build_parser()._actions if "override" in str(a.option_strings)])

    def test_restore_list_history(self):
        self.go("block", "apply", "8080", "--yes", "--no-wait")
        self.go("block", "keep")
        self.assertIn("UDP  port 8080", self.go("block", "list")[1])
        self.assertEqual(self.go("block", "restore")[0], 2)
        self.assertEqual(self.go("block", "restore", "8080", "--all")[0], 2)
        self.assertEqual(self.go("block", "restore", "8080")[0], 0)
        self.assertIn("No active blocks", self.go("block", "list")[1])
        self.go("block", "apply", "8080", "--yes", "--no-wait")
        rc, out = self.go("block", "restore", "--all")
        self.assertEqual(rc, 0)
        self.assertIsNone(self.be.table)
        rc, hist = self.go("block", "history")
        for needle in ("action=apply", "action=keep", "action=restore --all", "sudo nft"):
            self.assertIn(needle, hist)

    def test_history_empty_and_list_json(self):
        self.assertIn("No firewall changes recorded", self.go("block", "history")[1])
        self.go("block", "apply", "8080", "--yes", "--no-wait", "--proto", "tcp")
        d = json.loads(self.go("block", "list", "--json")[1])
        self.assertEqual((d["active"], d["blocks"][0]["port"], d["blocks"][0]["pending"]), (True, 8080, True))

    def test_list_unprivileged(self):
        be = FakeBackend(self.clock.now)
        be.deny = True
        rc, out = run(["block", "list"], self.sysm, be, euid=1000)
        self.assertEqual(rc, 4)
        self.assertIn("sudo netscope block list", out)

    def test_bare_block_prints_help(self):
        rc, out = self.go("block")
        self.assertEqual(rc, 0)
        self.assertIn("plan,apply,keep,list,restore,history", out)


class Model(unittest.TestCase):
    def mk(self, **kw):
        sysm, clock = make_host(**WEB)
        be = kw.pop("be", None) or FakeBackend(clock.now)
        return block_model.BlockModel(sysm, config.load("/nonexistent"), be,
                                      geteuid=kw.pop("geteuid", lambda: 0), pw=lambda k, v: None), clock

    def test_banner_and_flow(self):
        m, clock = self.mk()
        self.assertEqual((m.state["active"], m.banner()), (False, ""))
        self.assertTrue(m.plan(["8080"]).ok)
        self.assertTrue(m.apply(["8080"], typed_ports="8080").ok)
        st = m.state
        self.assertEqual((st["active"], st["count"], len(st["pending"])), (True, 1, 2))
        self.assertIn("1 port block(s) active", m.banner())
        self.assertIn("1 bloqueo", m.banner("es"))
        self.assertTrue(m.keep().ok)
        self.assertEqual(m.state["pending"], [])
        self.assertTrue(m.restore("8080").ok)
        self.assertEqual(m.banner(), "")
        self.assertIn("action=apply", m.history())
        self.assertEqual(m.expiry_choices()["24h"], 86400)

    def test_state_unknown_when_unprivileged_or_missing(self):
        sysm, clock = make_host()
        be = FakeBackend(clock.now)
        be.deny = True
        m = block_model.BlockModel(sysm, config.load("/nonexistent"), be, geteuid=lambda: 1000,
                                   pw=lambda k, v: None)
        self.assertIsNone(m.state["active"])
        m = block_model.BlockModel(sysm, config.load("/nonexistent"), FakeBackend(available=False),
                                   geteuid=lambda: 0, pw=lambda k, v: None)
        self.assertEqual((m.state["available"], m.state["active"]), (False, None))

    def test_privileged_command_is_only_built_never_run(self):
        cmd = block_model.privileged_command("apply", [8080], "1h", python="/usr/bin/python3")
        self.assertEqual(cmd, ["pkexec", "/usr/bin/python3", "-m", "netscope", "block", "apply",
                               "--yes", "--proto", "both", "--expiry", "1h", "8080"])
        with self.assertRaises(ValueError):
            block_model.privileged_command("apply", [8080], "forever")
        self.assertEqual(block_model.privileged_command("restore", all_=True, python="p")[-2:],
                         ["restore", "--all"])

    def test_model_has_no_gui_import(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "src", "netscope", "block_model.py")) as f:
            tree = ast.parse(f.read())
        mods = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        mods |= {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
        self.assertFalse({m.split(".")[0] for m in mods} & {"tkinter", "gi", "PyQt5", "PySide6"})


class I18n(unittest.TestCase):
    def test_new_keys_exist_in_both_languages_with_same_placeholders(self):
        root = os.path.join(os.path.dirname(__file__), "..", "src", "netscope")
        used = set()
        for fn in ("blocker.py", "block_model.py", "cli.py"):
            with open(os.path.join(root, fn)) as f:
                text = f.read()
            used |= set(re.findall(r'"(block_[a-z0-9_]+)"', text))
        used -= {"block_cmd", "block_parser", "block_model", "block"}
        self.assertGreater(len(used), 40)
        self.assertEqual(sorted(k for k in used if k not in i18n.EN), [])
        self.assertEqual(sorted(k for k in used if k not in i18n.ES), [])
        blocks = [k for k in i18n.EN if k.startswith("block_")]
        fields = lambda s: {x[1] for x in string.Formatter().parse(s) if x[1]}
        for k in blocks:
            self.assertEqual(fields(i18n.EN[k]), fields(i18n.ES[k]), k)
        self.assertEqual(sorted(k for k in blocks if k not in used), [], "unused i18n keys")

    def test_impact_statement_wording(self):
        self.assertEqual(i18n.t("block_impact", "en", protos="TCP", port=8080),
                         "Connections from OTHER machines to TCP port 8080 on this computer will be "
                         "dropped; local use from this machine is not affected; outbound traffic is "
                         "not affected.")


class RealNftBackend(unittest.TestCase):
    def test_commands_sent_to_nft(self):
        calls = []

        def runner(argv, stdin=None, timeout=0):
            calls.append((argv, stdin))
            return 0, "", ""
        be = blocker.RealNft(which=lambda n: "/usr/sbin/nft", runner=runner)
        script = blocker.build_apply_script([80], ["tcp"], False)
        be.run(script, check_only=True)
        be.run(script)
        self.assertEqual(calls[0][0], ["nft", "-c", "-f", "-"])
        self.assertEqual(calls[1][0], ["nft", "-f", "-"])
        self.assertEqual(calls[1][1], script + "\n")
        self.assertTrue(be.available())
        self.assertFalse(blocker.RealNft(which=lambda n: None).available())

    def test_list_table_status_mapping(self):
        def mk(rc, err):
            return blocker.RealNft(which=lambda n: "x", runner=lambda a, s=None, t=0: (rc, "{}", err))
        self.assertEqual(mk(0, "").list_table().status, "ok")
        self.assertEqual(mk(1, "Error: No such file or directory").list_table().status, "absent")
        self.assertEqual(mk(1, "Operation not permitted (you must be root)").list_table().status, "denied")
        self.assertEqual(mk(1, "weird").list_table().status, "error")

    def test_parse_listing_real_shape(self):
        text = json.dumps({"nftables": [{"set": {"name": "blocked_tcp", "elem": [
            {"elem": {"val": 8080, "timeout": 60, "expires": 41}}, 9090]}}]})
        self.assertEqual(blocker.parse_listing(text)["sets"]["blocked_tcp"], {8080: 41, 9090: None})


def real_nft():
    return shutil.which("nft") or next((p for p in ("/usr/sbin/nft", "/sbin/nft") if os.path.exists(p)), None)


class RealNftSyntax(unittest.TestCase):
    """Only runs `nft -c` (syntax check, never applies). Skipped when nft is not installed."""

    @unittest.skipUnless(real_nft(), "nft not installed: generated rulesets NOT verified against real nftables")
    def test_generated_rulesets_pass_nft_check(self):
        def check(s):
            return subprocess.run([real_nft(), "-c", "-f", "-"], input=s + "\n", universal_newlines=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        pre = "\n".join(blocker.CREATE_LINES)
        scripts = [blocker.build_apply_script([8080, 9090], ["tcp", "udp"], False),
                   blocker.build_apply_script([53], ["udp"], False),
                   pre + "\n" + blocker.build_apply_script([80], ["tcp"], True) + "\n" +
                   blocker.build_keep_script([("tcp", 80)], 86400),
                   pre + "\n" + blocker.build_apply_script([80], ["tcp", "udp"], True) + "\n" +
                   blocker.build_keep_script([("tcp", 80), ("udp", 80)], None) + "\n" +
                   blocker.build_restore_script([("tcp", 80)]),
                   pre + "\n" + blocker.build_delete_table_script()]
        bad = check("add elemnt inet netscope x { 1 }")
        if "operation not permitted" in bad.stderr.lower():
            self.skipTest("nft present but not permitted to run here")
        self.assertNotEqual(bad.returncode, 0)          # the checker really rejects bad syntax
        for s in scripts:
            p = check(s)
            self.assertEqual(p.returncode, 0, "%s\n%s" % (s, p.stderr))


if __name__ == "__main__":
    unittest.main()
