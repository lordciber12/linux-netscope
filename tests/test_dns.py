import socket
import struct
import unittest

from netscope import dnscheck as d
from .helpers import make_system


def make_response(qid, rcode=0, answers=(), qname="example.com", compress=True, tc=False):
    flags = 0x8180 | rcode | (0x0200 if tc else 0)
    pkt = struct.pack("!HHHHHH", qid, flags, 1, len(answers), 0, 0)
    pkt += d.encode_name(qname) + struct.pack("!HH", 1, 1)
    for ip in answers:
        name = b"\xc0\x0c" if compress else d.encode_name(qname)
        pkt += name + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    return pkt


class Build(unittest.TestCase):
    def test_build_query(self):
        q = d.build_query("www.example.com", qid=0x1234)
        self.assertEqual(q[:2], b"\x12\x34")
        self.assertEqual(q[2:4], b"\x01\x00")
        self.assertEqual(q[12:], b"\x03www\x07example\x03com\x00\x00\x01\x00\x01")

    def test_bad_names(self):
        with self.assertRaises(ValueError):
            d.build_query("a" * 64 + ".com")
        with self.assertRaises(ValueError):
            d.build_query("a..b")


class Parse(unittest.TestCase):
    def test_compressed_answer(self):
        r = d.parse_response(make_response(7, answers=["93.184.216.34", "1.2.3.4"]))
        self.assertEqual((r.qid, r.rcode_name), (7, "NOERROR"))
        self.assertEqual(r.addresses, ["1.2.3.4", "93.184.216.34"])
        self.assertEqual(r.answers[0][0], "example.com")

    def test_uncompressed(self):
        r = d.parse_response(make_response(1, answers=["1.1.1.1"], compress=False))
        self.assertEqual(r.addresses, ["1.1.1.1"])

    def test_nxdomain(self):
        r = d.parse_response(make_response(1, rcode=3))
        self.assertEqual(r.rcode_name, "NXDOMAIN")
        self.assertEqual(r.answers, [])

    def test_truncated_flag(self):
        r = d.parse_response(make_response(1, tc=True))
        self.assertTrue(r.truncated)

    def test_garbage_only_raises_parse_error(self):
        good = make_response(1, answers=["1.2.3.4"])
        samples = [b"", b"\x00", b"x" * 11, b"\xff" * 64, good[:20], good[:-2], good[:30],
                   good[:12] + b"\xc0\x0c" * 5]
        for s in samples:
            with self.assertRaises(d.DnsParseError, msg=repr(s)):
                d.parse_response(s)

    def test_pointer_loop(self):
        pkt = struct.pack("!HHHHHH", 1, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c" + b"\x00\x01\x00\x01"
        with self.assertRaises(d.DnsParseError):
            d.parse_response(pkt)

    def test_query_not_response(self):
        with self.assertRaises(d.DnsParseError):
            d.parse_response(d.build_query("a.com"))

    def test_fuzz_no_other_exception(self):
        import random
        rnd = random.Random(1)
        base = make_response(1, answers=["1.2.3.4"])
        for _ in range(500):
            b = bytearray(base)
            for _ in range(rnd.randint(1, 6)):
                b[rnd.randrange(len(b))] = rnd.randrange(256)
            try:
                d.parse_response(bytes(b))
            except d.DnsParseError:
                pass


class Resolvers(unittest.TestCase):
    def test_parse_resolv_conf(self):
        txt = "# c\nnameserver 192.168.1.1\nnameserver 1.1.1.1 # x\nnameserver fe80::1%eth0\nsearch lan\nnameserver 1.1.1.1\n"
        self.assertEqual(d.parse_resolv_conf(txt), ["192.168.1.1", "1.1.1.1", "fe80::1"])

    def transport(self, behaviour):
        def tr(server, pkt, timeout):
            qid = struct.unpack("!H", pkt[:2])[0]
            b = behaviour[server]
            if b == "timeout":
                raise socket.timeout()
            if b == "garbage":
                return b"\x01\x02"
            if b == "nx":
                return make_response(qid, rcode=3)
            if b == "wrongid":
                return make_response(qid ^ 1, answers=["1.1.1.1"])
            return make_response(qid, answers=["93.184.216.34"])
        return tr

    def run_check(self, behaviour, ticks=None, **cfgx):
        sysm = make_system(resolv="".join("nameserver %s\n" % s for s in behaviour))
        cfg = {"dns_names": ["example.com"], "dns_slow_ms": 300.0, "dns_timeout": 1.0}
        cfg.update(cfgx)
        t = [0.0]

        def clock():
            t[0] += (ticks or {}).get("step", 0.01)
            return t[0]
        gai = lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))]
        return d.check_all(sysm, cfg, self.transport(behaviour), clock, gai)

    def test_all_ok(self):
        rep = self.run_check({"10.0.0.1": "ok", "1.1.1.1": "ok"})
        self.assertEqual(rep["issues"], [])
        self.assertFalse(rep["inconsistent"])

    def test_failing_and_inconsistent(self):
        rep = self.run_check({"10.0.0.1": "timeout", "1.1.1.1": "ok"})
        st = {r["resolver"]: r["status"] for r in rep["results"][0]["resolvers"]}
        self.assertEqual(st["10.0.0.1"], "failing")
        self.assertEqual(st["1.1.1.1"], "ok")
        self.assertTrue(rep["inconsistent"])

    def test_garbage_nx_wrongid_are_failing(self):
        rep = self.run_check({"1.1.1.1": "garbage", "2.2.2.2": "nx", "3.3.3.3": "wrongid"})
        st = [r["status"] for r in rep["results"][0]["resolvers"]]
        self.assertEqual(st[:3], ["failing"] * 3)

    def test_slow(self):
        rep = self.run_check({"1.1.1.1": "ok"}, ticks={"step": 0.5}, dns_slow_ms=300.0)
        self.assertEqual(rep["results"][0]["resolvers"][0]["status"], "slow")

    def test_no_nameserver(self):
        rep = self.run_check({})
        self.assertTrue(any(i["resolver"] == "resolv.conf" for i in rep["issues"]))


if __name__ == "__main__":
    unittest.main()
