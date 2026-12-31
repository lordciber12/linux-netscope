import os
import unittest

from netscope import alerts, ports as pt
from .helpers import make_proc, make_system, mem_db, write_proc

HDR = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
TCP = HDR + (
    "   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0 100 0 0 10 0\n"
    "   1: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22222 1 0 100 0 0 10 0\n"
    "   2: 0100007F:9C40 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 33333 1 0 100 0 0 10 0\n"
    "   3: 0A01A8C0:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 44444 1 0 100 0 0 10 0\n")
TCP6 = HDR + (
    "   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 55555 1 0 100 0 0 10 0\n"
    "   1: 00000000000000000000000001000000:0CEA 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000   100        0 66666 1 0 100 0 0 10 0\n"
    "   2: 0000000000000000FFFF00000100007F:1F91 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000   100        0 77777 1 0 100 0 0 10 0\n")
UDP = HDR + (
    "  10: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 88888 2 0 0\n"
    "  11: 0100007F:E000 0100007F:0035 01 00000000:00000000 00:00000000 00000000     0        0 99999 2 0 0\n")


class Parsing(unittest.TestCase):
    def test_decode(self):
        self.assertEqual(pt.decode_addr("0100007F", False), "127.0.0.1")
        self.assertEqual(pt.decode_addr("0A01A8C0", False), "192.168.1.10")
        self.assertEqual(pt.decode_addr("0" * 32, True), "::")
        self.assertEqual(pt.decode_addr("00000000000000000000000001000000", True), "::1")
        self.assertEqual(pt.decode_addr("0000000000000000FFFF00000100007F", True), "::ffff:127.0.0.1")
        # fe80::1 in kernel byte order
        self.assertEqual(pt.decode_addr("000080FE00000000000000000100" + "0000", True), "fe80::1")
        with self.assertRaises(ValueError):
            pt.decode_addr("xyz", False)

    def test_tcp_listening_only(self):
        l = pt.parse_proc_net(TCP, "tcp")
        self.assertEqual([(x.addr, x.port, x.inode, x.uid) for x in l],
                         [("0.0.0.0", 8080, 11111, 1000), ("127.0.0.1", 631, 22222, 0),
                          ("192.168.1.10", 22, 44444, 0)])
        self.assertEqual([x.exposure for x in l], ["exposed", "local", "interface"])

    def test_tcp6(self):
        l = pt.parse_proc_net(TCP6, "tcp6")
        self.assertEqual([(x.addr, x.port) for x in l],
                         [("::", 443), ("::1", 3306), ("::ffff:127.0.0.1", 8081)])
        self.assertEqual([x.exposure for x in l], ["exposed", "local", "local"])

    def test_udp_unconnected_only(self):
        l = pt.parse_proc_net(UDP, "udp")
        self.assertEqual([(x.addr, x.port) for x in l], [("0.0.0.0", 68)])

    def test_garbage(self):
        self.assertEqual(pt.parse_proc_net("x\nfoo bar\n1: zz:zz zz 0A a b c d e f\n", "tcp"), [])
        self.assertEqual(pt.parse_proc_net("", "udp6"), [])


class InodeMap(unittest.TestCase):
    def test_map_and_scan(self):
        root = make_proc({
            "net/tcp": TCP, "net/tcp6": TCP6, "net/udp": UDP, "net/udp6": HDR,
            "100/comm": "nginx\n", "100/fd/3": ("l", "socket:[11111]"), "100/fd/4": ("l", "/dev/null"),
            "200/comm": "cupsd\n", "200/fd/7": ("l", "socket:[22222]"),
            "self/fd/0": ("l", "socket:[1]"), "notpid": "x"})
        m, denied = pt.build_inode_map(root)
        self.assertEqual(m, {11111: (100, "nginx"), 22222: (200, "cupsd")})
        self.assertEqual(denied, 0)
        listeners, _ = pt.scan(make_system(proc=root))
        by = {(l.proto, l.port): l for l in listeners}
        self.assertEqual(by[("tcp", 8080)].process, "nginx")
        self.assertEqual(by[("tcp", 631)].pid, 200)
        self.assertIsNone(by[("tcp", 22)].pid)

    @unittest.skipIf(os.geteuid() == 0, "root can read everything")
    def test_permission_denied_counted(self):
        root = make_proc({"300/fd/3": ("l", "socket:[1]")})
        os.chmod(os.path.join(root, "300/fd"), 0)
        try:
            m, denied = pt.build_inode_map(root)
            self.assertEqual(denied, 1)
        finally:
            os.chmod(os.path.join(root, "300/fd"), 0o700)

    def test_missing_root(self):
        self.assertEqual(pt.build_inode_map("/nonexistent-xyz"), ({}, 0))


class Diff(unittest.TestCase):
    def test_snapshot_diff_and_alert(self):
        store = pt.PortStore(mem_db())
        a = pt.parse_proc_net(TCP, "tcp")
        new, closed, base = store.update(a)
        self.assertTrue(base)
        self.assertEqual((new, closed), ([], []))
        new, closed, base = store.update(a)
        self.assertEqual((new, closed, base), ([], [], False))
        extra = pt.parse_proc_net(TCP6, "tcp6")[:1]
        new, closed, _ = store.update(a[:2] + extra)
        self.assertEqual([x.port for x in new], [443])
        self.assertEqual(closed, [("tcp", "192.168.1.10", 22)])
        al = alerts.port_alerts(new)
        self.assertEqual((al[0].kind, al[0].severity), ("new_port", "warning"))   # exposed
        self.assertEqual(alerts.port_alerts(pt.parse_proc_net(TCP, "tcp")[1:2])[0].severity, "info")

    def test_empty_first_snapshot_is_still_baseline(self):
        store = pt.PortStore(mem_db())
        self.assertTrue(store.update([])[2])
        new, _, base = store.update(pt.parse_proc_net(TCP, "tcp"))
        self.assertFalse(base)
        self.assertEqual(len(new), 3)

    def test_diff_helper(self):
        self.assertEqual(pt.diff({1, 2}, {2, 3}), ([3], [1]))


if __name__ == "__main__":
    unittest.main()
