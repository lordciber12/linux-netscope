import unittest

from netscope.usage import UsageTracker, counter_delta, parse_net_dev, bucket, human_bytes
from .helpers import make_proc, make_system, mem_db, net_dev, write_proc, Clock


class Parse(unittest.TestCase):
    def test_parse(self):
        d = parse_net_dev(net_dev(eth0=(100, 200), lo=(5, 5)))
        self.assertEqual(d, {"eth0": (100, 200), "lo": (5, 5)})

    def test_garbage(self):
        self.assertEqual(parse_net_dev("garbage\nfoo: a b c\n"), {})


class Delta(unittest.TestCase):
    def test_normal_wrap_reset(self):
        self.assertEqual(counter_delta(100, 150), 50)
        self.assertEqual(counter_delta(2 ** 32 - 10, 5), 15)       # 32-bit wrap
        self.assertEqual(counter_delta(5_000_000, 1234), 1234)     # reset
        self.assertEqual(counter_delta(2 ** 40, 77), 77)           # 64-bit counter reset


class Tracking(unittest.TestCase):
    def setUp(self):
        self.clock = Clock(1_700_000_000.0)
        self.proc = make_proc({"net/dev": net_dev(eth0=(1000, 2000), lo=(1, 1))})
        self.sysm = make_system(proc=self.proc, clock=self.clock)
        self.tr = UsageTracker(mem_db(), self.sysm, utc=True)

    def feed(self, **ifaces):
        write_proc(self.proc, "net/dev", net_dev(**ifaces))

    def test_baseline_then_delta_and_rate(self):
        self.assertEqual(self.tr.sample()["eth0"]["rx"], 0)       # baseline
        self.clock.sleep(10)
        self.feed(eth0=(11000, 3000), lo=(9, 9))
        r = self.tr.sample()
        self.assertEqual((r["eth0"]["rx"], r["eth0"]["tx"]), (10000, 1000))
        self.assertAlmostEqual(r["eth0"]["rx_rate"], 1000.0)
        self.assertNotIn("lo", r)
        rows = self.tr.totals("day")
        self.assertEqual(rows[0][1:], (10000, 1000))

    def test_reset_counts_new_value(self):
        self.tr.sample()
        self.clock.sleep(5)
        self.feed(eth0=(500, 100))                # reboot / interface recreated
        r = self.tr.sample()
        self.assertEqual((r["eth0"]["rx"], r["eth0"]["tx"]), (500, 100))

    def test_wrap32(self):
        self.feed(eth0=(2 ** 32 - 100, 0))
        self.tr.sample()
        self.clock.sleep(1)
        self.feed(eth0=(50, 0))
        self.assertEqual(self.tr.sample()["eth0"]["rx"], 150)

    def test_interface_appears_and_disappears(self):
        self.tr.sample()
        self.clock.sleep(5)
        self.feed(eth0=(1000, 2000), wlan0=(700, 300))   # appears: counted in full
        r = self.tr.sample()
        self.assertEqual(r["wlan0"]["rx"], 700)
        self.clock.sleep(5)
        self.feed(eth0=(1100, 2000))                      # wlan0 vanished
        r = self.tr.sample()
        self.assertNotIn("wlan0", r)
        self.assertEqual(r["eth0"]["rx"], 100)
        self.clock.sleep(5)
        self.feed(eth0=(1100, 2000), wlan0=(10, 10))      # back with fresh counters
        self.assertEqual(self.tr.sample()["wlan0"]["rx"], 10)

    def test_buckets_hour_day_month(self):
        self.tr.sample(now=1_700_000_000)                 # 2023-11-14 22:13 UTC
        self.feed(eth0=(2000, 2000))
        self.tr.sample(now=1_700_000_100)
        self.feed(eth0=(3000, 2000))
        self.tr.sample(now=1_700_000_000 + 86400 * 20)    # 2023-12-04
        self.assertEqual(bucket(1_700_000_000, True), "2023-11-14 22")
        self.assertEqual([r[0] for r in self.tr.totals("month")], ["2023-12", "2023-11"])
        self.assertEqual(self.tr.totals("month")[1][1], 1000)
        self.assertEqual(len(self.tr.totals("day")), 2)
        self.assertEqual(self.tr.totals("hour")[0][0], "2023-12-04 22")
        self.assertEqual(self.tr.month_total(1_700_000_000), 1000)

    def test_human(self):
        self.assertEqual(human_bytes(512), "512 B")
        self.assertEqual(human_bytes(2048), "2.00 KiB")


if __name__ == "__main__":
    unittest.main()
