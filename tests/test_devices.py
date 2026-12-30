import unittest

from netscope import alerts, devices as dv
from .helpers import FakeRunner, make_proc, make_system, mem_db

ARP = ("IP address       HW type     Flags       HW address            Mask     Device\n"
       "192.168.1.1      0x1         0x2         b8:27:eb:11:22:33     *        eth0\n"
       "192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        eth0\n"
       "192.168.1.60     0x1         0x2         02:aa:bb:cc:dd:ee     *        eth0\n")
NEIGH = ("192.168.1.1 dev eth0 lladdr b8:27:eb:11:22:33 REACHABLE\n"
         "192.168.1.77 dev eth0 lladdr 52:54:00:aa:bb:cc STALE\n"
         "192.168.1.99 dev eth0  FAILED\n"
         "fe80::1 dev eth0 lladdr 52:54:00:aa:bb:cc router STALE\n")


class Parsing(unittest.TestCase):
    def test_arp(self):
        n = dv.parse_proc_arp(ARP)
        self.assertEqual([(x.ip, x.mac) for x in n],
                         [("192.168.1.1", "b8:27:eb:11:22:33"), ("192.168.1.60", "02:aa:bb:cc:dd:ee")])

    def test_ip_neigh(self):
        n = dv.parse_ip_neigh(NEIGH)
        self.assertEqual([x.ip for x in n], ["192.168.1.1", "192.168.1.77", "fe80::1"])
        self.assertEqual(dv.parse_ip_neigh("garbage\n\nlladdr\n"), [])

    def test_merge_dedup(self):
        sysm = make_system(proc=make_proc({"net/arp": ARP}), runner=FakeRunner({"ip": (0, NEIGH)}))
        n = dv.read_neighbors(sysm)
        self.assertEqual(len([x for x in n if x.ip == "192.168.1.1"]), 1)

    def test_vendor_and_random(self):
        self.assertEqual(dv.vendor_for("B8-27-EB-00-00-01"), "Raspberry Pi Foundation")
        self.assertEqual(dv.vendor_for("zz"), "")
        self.assertTrue(dv.is_randomized("02:aa:bb:cc:dd:ee"))
        self.assertFalse(dv.is_randomized("b8:27:eb:11:22:33"))


class Tracking(unittest.TestCase):
    def test_baseline_then_new_device_alert(self):
        store = dv.DeviceStore(mem_db())
        n1 = [dv.Neighbor("192.168.1.1", "b8:27:eb:11:22:33", "eth0")]
        o = store.observe(n1, 100.0)
        self.assertTrue(o.baseline)
        self.assertEqual(o.new, [])
        self.assertTrue(store.get("b8:27:eb:11:22:33").known)
        # same device later: last_seen updates, first_seen stays
        n1[0].ip = "192.168.1.2"
        o = store.observe(n1, 200.0)
        d = store.get("b8:27:eb:11:22:33")
        self.assertEqual((d.first_seen, d.last_seen, d.ip), (100.0, 200.0, "192.168.1.2"))
        # a stranger appears
        o = store.observe(n1 + [dv.Neighbor("192.168.1.9", "de:ad:be:ef:00:01", "eth0")], 300.0)
        self.assertEqual([x.mac for x in o.new], ["de:ad:be:ef:00:01"])
        al = alerts.device_alerts(o)
        self.assertEqual(al[0].kind, "new_device")
        # not alerted again on next observation
        self.assertEqual(store.observe(n1, 400.0).new, [])

    def test_names_and_known(self):
        store = dv.DeviceStore(mem_db())
        store.observe([dv.Neighbor("1.1.1.1", "aa:aa:aa:aa:aa:01")], 1.0)
        o = store.observe([dv.Neighbor("1.1.1.2", "aa:aa:aa:aa:aa:02")], 2.0)
        self.assertFalse(store.get("aa:aa:aa:aa:aa:02").known)
        self.assertTrue(store.set_name("AA:AA:AA:AA:AA:02", "Printer"))
        self.assertTrue(store.set_known("aa:aa:aa:aa:aa:02"))
        d = store.get("aa:aa:aa:aa:aa:02")
        self.assertEqual((d.name, d.known), ("Printer", True))
        self.assertFalse(store.set_name("nonsense", "x"))
        # a device marked known produces no alert even if listed as new
        o.new[0].known = True
        self.assertEqual(alerts.device_alerts(o), [])


class Sweep(unittest.TestCase):
    def test_validation(self):
        v = dv.validate_sweep_network
        self.assertEqual(str(v("192.168.1.0/24")), "192.168.1.0/24")
        self.assertEqual(str(v("10.1.0.0/22")), "10.1.0.0/22")
        for bad, key in (("8.8.8.0/24", "scan_not_private"), ("10.0.0.0/8", "scan_too_large"),
                         ("192.168.0.0/16", "scan_too_large"), ("10.0.0.0/21", "scan_too_large"),
                         ("0.0.0.0/0", "scan_not_private"), ("172.15.0.0/24", "scan_not_private"),
                         ("fd00::/64", "scan_not_private"), ("junk", "scan_bad_network"),
                         ("100.64.0.0/24", "scan_not_private"), ("169.254.0.0/24", "scan_not_private")):
            with self.assertRaises(dv.ScanRefused, msg=bad) as cm:
                v(bad)
            self.assertEqual(str(cm.exception), key)

    def test_disabled_by_default(self):
        with self.assertRaises(dv.ScanRefused):
            dv.active_sweep(make_system(), False, "192.168.1.0/24", poke=lambda ip: None)

    def test_sweep_pokes_hosts_rate_limited(self):
        sysm = make_system()
        poked = []
        n = dv.active_sweep(sysm, True, "192.168.1.0/24", rate_per_sec=10, poke=poked.append)
        self.assertEqual(n, 254)
        self.assertEqual(poked[0], "192.168.1.1")
        # 254 pokes at 10/s = ~25.4 s of (fake) sleeping
        self.assertGreaterEqual(sysm.now() - 1_700_000_000.0, 25.0)

    def test_local_network_detected_and_own_ip_skipped(self):
        out = ("2: eth0    inet 192.168.5.20/24 brd 192.168.5.255 scope global eth0\n"
               "3: ppp0    inet 8.8.4.4/24 scope global ppp0\n"
               "4: br0    inet 10.0.0.1/16 scope global br0\n")
        sysm = make_system(runner=FakeRunner({"ip": (0, out)}))
        self.assertEqual([str(n) for n, _ in dv.local_private_networks(sysm)],
                         ["192.168.5.0/24", "10.0.0.0/16"])
        poked = []
        dv.active_sweep(sysm, True, None, 200, poked.append)
        self.assertNotIn("192.168.5.20", poked)
        self.assertEqual(len(poked), 253)

    def test_no_eligible_network(self):
        out = "2: eth0 inet 10.0.0.1/16 scope global eth0\n"
        with self.assertRaises(dv.ScanRefused):
            dv.active_sweep(make_system(runner=FakeRunner({"ip": (0, out)})), True, None, 10, lambda i: 0)


if __name__ == "__main__":
    unittest.main()
