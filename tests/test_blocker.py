import unittest

from netscope import blocker, config
from netscope.blocker import BlockError, FakeBackend
from .block_helpers import make_host


class Parsing(unittest.TestCase):
    def refused(self, tokens, key):
        with self.assertRaises(BlockError) as cm:
            blocker.parse_ports(tokens)
        self.assertEqual(cm.exception.msg.key, key)

    def test_valid(self):
        self.assertEqual(blocker.parse_ports(["8080", "9090", "8080"]), [8080, 9090])
        self.assertEqual(blocker.parse_ports(["1", "65535"]), [1, 65535])

    def test_refusals(self):
        self.refused(["0"], "block_err_port0")
        for rng in ("8000-8100", "8000:8100", "80,81", "80;81", "80 81", "8000..8100", "-1"):
            self.refused([rng], "block_err_range")
        for word in ("all", "ALL", "todos", "*", "any"):
            self.refused([word], "block_err_all")
        for bad in ("65536", "99999999", "abc", "8o80", "", "0x50", "1.5"):
            self.refused([bad], "block_err_invalid")
        self.refused([], "block_err_no_ports")

    def test_max_20(self):
        self.assertEqual(len(blocker.parse_ports([str(p) for p in range(1000, 1020)])), 20)
        self.refused([str(p) for p in range(1000, 1021)], "block_err_too_many")

    def test_expiry_choices(self):
        self.assertEqual(blocker.EXPIRIES, {"5m": 300, "15m": 900, "1h": 3600, "24h": 86400,
                                            "forever": None})
        self.assertEqual(blocker.parse_expiry(None), ("15m", 900))
        with self.assertRaises(BlockError):
            blocker.parse_expiry("2d")

    def test_durations(self):
        self.assertEqual([blocker.fmt_duration(s) for s in (60, 300, 900, 3600, 86400, 90)],
                         ["60s", "5m", "15m", "1h", "24h", "90s"])


class Scripts(unittest.TestCase):
    def test_exact_apply_script_new_table(self):
        s = blocker.build_apply_script([8080, 9090], ["tcp", "udp"], False)
        self.assertEqual(s, "\n".join([
            "add table inet netscope",
            "add set inet netscope blocked_tcp { type inet_service; flags timeout; }",
            "add set inet netscope blocked_udp { type inet_service; flags timeout; }",
            "add chain inet netscope input { type filter hook input priority -10; policy accept; }",
            'add rule inet netscope input iifname != "lo" tcp dport @blocked_tcp counter drop',
            'add rule inet netscope input iifname != "lo" udp dport @blocked_udp counter drop',
            "add element inet netscope blocked_tcp { 8080 timeout 60s, 9090 timeout 60s }",
            "add element inet netscope blocked_udp { 8080 timeout 60s, 9090 timeout 60s }"]))

    def test_exact_scripts_existing_table(self):
        self.assertEqual(blocker.build_apply_script([53], ["udp"], True),
                         "add element inet netscope blocked_udp { 53 timeout 60s }")
        self.assertEqual(blocker.build_keep_script([("tcp", 80), ("tcp", 81)], 900),
                         "delete element inet netscope blocked_tcp { 80, 81 }\n"
                         "add element inet netscope blocked_tcp { 80 timeout 15m, 81 timeout 15m }")
        self.assertEqual(blocker.build_keep_script([("udp", 80)], None),
                         "delete element inet netscope blocked_udp { 80 }\n"
                         "add element inet netscope blocked_udp { 80 }")
        self.assertEqual(blocker.build_restore_script([("tcp", 80), ("udp", 80)]),
                         "delete element inet netscope blocked_tcp { 80 }\n"
                         "delete element inet netscope blocked_udp { 80 }")
        self.assertEqual(blocker.build_delete_table_script(), "delete table inet netscope")
        self.assertEqual(blocker.ROLLBACK_COMMAND, "sudo nft delete table inet netscope")

    def test_everything_stays_in_our_table_and_never_flushes(self):
        scripts = [blocker.build_apply_script([1, 2], ["tcp", "udp"], t) for t in (True, False)]
        scripts += [blocker.build_keep_script([("tcp", 1), ("udp", 2)], t) for t in (60, None, 86400)]
        scripts += [blocker.build_restore_script([("tcp", 1)]), blocker.build_delete_table_script()]
        for s in scripts:
            for line in blocker.validate_script(s):
                self.assertIn("inet netscope", line)
                self.assertNotIn("flush", line)
                self.assertNotIn("ruleset", line)

    def test_validator_refuses_foreign_statements(self):
        for bad in ("flush ruleset", "add table ip filter", "delete table inet filter",
                    "add rule inet filter input drop", "flush table inet netscope",
                    "delete table inet netscope; flush ruleset",
                    "add element inet netscope blocked_tcp { 80 timeout 60s }; flush ruleset",
                    "add rule inet netscope input accept", "", "list ruleset"):
            with self.assertRaises(ValueError, msg=bad):
                blocker.validate_script(bad)
        with self.assertRaises(ValueError):
            FakeBackend().run("flush ruleset")
        with self.assertRaises(ValueError):
            blocker.RealNft(which=lambda n: "/x/nft", runner=lambda *a: (0, "", "")).run("flush ruleset")


class Assessment(unittest.TestCase):
    cfg = config.load("/nonexistent")

    def refusals(self, sysm, ports, cfg=None):
        return [m.key for m in blocker.assess(sysm, cfg or self.cfg, ports).refusals]

    def test_ssh_with_established_session_via_proc(self):
        sysm, _ = make_host(listen=[(22, 1)], established=[(22, 2)],
                            procs={900: ("sshd", [1]), 901: ("sshd", [2])})
        self.assertEqual(self.refusals(sysm, [22]), ["block_refuse_ssh_session"])

    def test_ssh_nonstandard_port_and_socket_activated(self):
        # listener owned by systemd (socket activation), session socket owned by sshd
        sysm, _ = make_host(listen=[(2222, 1)], established=[(2222, 2)],
                            procs={1: ("systemd", [1]), 901: ("sshd", [2])})
        self.assertEqual(self.refusals(sysm, [2222]), ["block_refuse_ssh_session"])

    def test_ssh_listener_without_session_only_warns(self):
        sysm, _ = make_host(listen=[(22, 1)], procs={900: ("sshd", [1])})
        a = blocker.assess(sysm, self.cfg, [22])
        self.assertEqual(([m.key for m in a.refusals], [m.key for m in a.warnings]),
                         ([], ["block_warn_ssh"]))

    def test_ssh_via_env(self):
        for var, val in (("SSH_CONNECTION", "10.0.0.10 50000 10.0.0.9 2200"),
                         ("SSH_CLIENT", "10.0.0.10 50000 2200")):
            sysm, _ = make_host(env={"HOME": "/tmp", var: val})
            self.assertEqual(self.refusals(sysm, [2200]), ["block_refuse_ssh_env"], var)
            self.assertEqual(self.refusals(sysm, [2201]), [])

    def test_protected_port_from_config(self):
        sysm, _ = make_host()
        cfg = dict(self.cfg, protected_ports=[8443])
        self.assertEqual(self.refusals(sysm, [8443], cfg), ["block_refuse_protected"])
        self.assertEqual(self.refusals(sysm, [8444], cfg), [])

    def test_dns_only_local_resolver(self):
        sysm, _ = make_host(resolv="nameserver 127.0.0.53\n")
        self.assertEqual(self.refusals(sysm, [53]), ["block_refuse_dns"])
        sysm, _ = make_host(resolv="nameserver 127.0.0.53\nnameserver 1.1.1.1\n")
        a = blocker.assess(sysm, self.cfg, [53])
        self.assertEqual(([m.key for m in a.refusals], [m.key for m in a.warnings]),
                         ([], ["block_warn_dns"]))

    def test_dhcp_client(self):
        sysm, _ = make_host()
        self.assertEqual(self.refusals(sysm, [68]), ["block_refuse_dhcp"])

    def test_rdp_vnc(self):
        sysm, _ = make_host(established=[(3389, 5), (5901, 6)])
        self.assertEqual(self.refusals(sysm, [3389, 5901]),
                         ["block_refuse_remote", "block_refuse_remote"])
        sysm, _ = make_host()
        a = blocker.assess(sysm, self.cfg, [3389, 5900, 5909, 5910])
        self.assertEqual(a.refusals, [])
        self.assertEqual([m.params["port"] for m in a.warnings], [3389, 5900, 5909])


if __name__ == "__main__":
    unittest.main()
