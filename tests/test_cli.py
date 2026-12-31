import csv
import io
import json
import os
import socket
import struct
import unittest

from netscope import cli, paths
from .helpers import FakeRunner, make_proc, make_system, net_dev, write_proc, Clock
from .test_devices import ARP
from .test_dns import make_response
from .test_ports import TCP, TCP6, HDR, UDP
from .test_probes import ROUTE


def fake_dns(server, pkt, timeout):
    return make_response(struct.unpack("!H", pkt[:2])[0], answers=["93.184.216.34"])


def build(clock=None, **kw):
    clock = clock or Clock()
    proc = make_proc({"net/dev": net_dev(eth0=(1000, 1000), lo=(1, 1)), "net/route": ROUTE,
                      "net/arp": ARP, "net/tcp": TCP, "net/tcp6": TCP6, "net/udp": UDP,
                      "net/udp6": HDR})
    sysm = make_system(proc=proc, clock=clock, resolv="nameserver 192.168.1.1\n",
                       runner=FakeRunner({"ip": (0, "")}))
    state = {"fail": set()}

    def connect(host, port, timeout):
        if host in state["fail"]:
            raise socket.timeout()
    deps = {"connect": connect, "transport": fake_dns, "pause": 0, "install_signals": False,
            "getaddrinfo": lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))]}
    return sysm, deps, state, proc


def run(argv, sysm, deps, inp=""):
    out = io.StringIO()
    rc = cli.main(argv, system=sysm, out=out, inp=io.StringIO(inp), deps=deps)
    return rc, out.getvalue()


class Commands(unittest.TestCase):
    def setUp(self):
        self.sysm, self.deps, self.state, self.proc = build()

    def test_probe_healthy_and_lan_down_json(self):
        rc, out = run(["probe", "--json"], self.sysm, self.deps)
        d = json.loads(out)
        self.assertEqual((rc, d["diagnosis"]), (0, "healthy"))
        self.assertEqual(d["results"][0]["role"], "gateway")
        self.state["fail"] = {"192.168.1.1", "1.1.1.1", "8.8.8.8"}
        _, out = run(["probe", "--json"], self.sysm, self.deps)
        self.assertEqual(json.loads(out)["diagnosis"], "lan_problem")
        self.state["fail"] = {"1.1.1.1", "8.8.8.8"}
        _, out = run(["probe", "--lang", "es"], self.sysm, self.deps)
        self.assertIn("proveedor", out)

    def test_report_json_and_text(self):
        rc, out = run(["report", "--json"], self.sysm, self.deps)
        d = json.loads(out)
        self.assertEqual(rc, 0)
        self.assertEqual(sorted(d["interfaces"]), ["eth0", "lo"])
        self.assertEqual(len(d["devices"]), 2)
        self.assertEqual(d["listeners"][0]["exposure"] in ("exposed", "local", "interface"), True)
        rc, out = run(["report"], self.sysm, self.deps)
        self.assertIn("Listening ports", out)
        self.assertIn("Raspberry Pi", out)

    def test_usage_command(self):
        rc, out = run(["usage", "--json", "--interval", "2"], self.sysm, self.deps)
        self.assertEqual(rc, 0)
        write_proc(self.proc, "net/dev", net_dev(eth0=(5000, 1000)))
        rc, out = run(["usage", "--json", "--interval", "0"], self.sysm, self.deps)
        self.assertEqual(json.loads(out)["day"][0][1], 4000)
        rc, out = run(["usage"], self.sysm, self.deps)
        self.assertIn("not know which process", out)

    def test_dns_and_ports_and_devices(self):
        self.assertIn("All resolvers", run(["dns"], self.sysm, self.deps)[1])
        rc, out = run(["ports"], self.sysm, self.deps)
        self.assertIn("EXPOSED", out)
        write_proc(self.proc, "net/tcp", TCP + "   9: 00000000:2742 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 99998 1 0 100 0 0 10 0\n")
        out = run(["ports", "--json"], self.sysm, self.deps)[1]
        self.assertEqual([p["port"] for p in json.loads(out)["new"]], [10050])
        run(["devices"], self.sysm, self.deps)
        rc, out = run(["devices", "--name", "b8:27:eb:11:22:33=Pi"], self.sysm, self.deps)
        self.assertEqual(rc, 0)
        self.assertIn("Pi", run(["devices"], self.sysm, self.deps)[1])
        self.assertEqual(run(["devices", "--known", "00:11:22:33:44:55"], self.sysm, self.deps)[0], 1)

    def test_scan_refusals(self):
        rc, out = run(["devices", "--scan", "--network", "8.8.8.0/24"], self.sysm, self.deps)
        self.assertEqual(rc, 2)
        self.assertIn("RFC1918", out)
        rc, out = run(["devices", "--scan", "--network", "10.0.0.0/16"], self.sysm, self.deps)
        self.assertEqual((rc, "larger than /22" in out), (2, True))
        poked = []
        self.deps["poke"] = poked.append
        rc, out = run(["devices", "--scan", "--network", "192.168.9.0/29"], self.sysm, self.deps)
        self.assertEqual((rc, len(poked)), (0, 6))

    def test_export_csv_and_purge(self):
        write_proc(self.proc, "net/dev", net_dev(eth0=(1000, 1000)))
        run(["usage", "--interval", "0"], self.sysm, self.deps)
        write_proc(self.proc, "net/dev", net_dev(eth0=(3000, 1500)))
        run(["usage", "--interval", "0"], self.sysm, self.deps)
        rc, out = run(["export", "--csv"], self.sysm, self.deps)
        rows = list(csv.reader(io.StringIO(out)))
        self.assertEqual(rows[0], ["hour", "iface", "rx_bytes", "tx_bytes"])
        self.assertEqual(rows[1][2:], ["2000", "500"])
        run(["probe"], self.sysm, self.deps)
        self.assertGreater(len(run(["export", "--csv", "--table", "probes"], self.sysm, self.deps)[1].splitlines()), 1)
        data = paths.data_dir(self.sysm.env)
        self.assertTrue(os.path.isdir(data))
        rc, out = run(["purge"], self.sysm, self.deps, inp="no\n")
        self.assertEqual(rc, 1)
        self.assertTrue(os.path.isdir(data))
        rc, out = run(["purge"], self.sysm, self.deps, inp="yes\n")
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(data))
        self.assertIn("Nothing", run(["purge", "--yes"], self.sysm, self.deps)[1])

    def test_purge_only_touches_netscope_dirs(self):
        env = dict(self.sysm.env)
        home = env["HOME"]
        env["XDG_DATA_HOME"] = os.path.join(home, "xdg")      # basename of data dir is still 'netscope'
        self.sysm.env = env
        keep = os.path.join(home, "xdg", "other")
        os.makedirs(keep)
        run(["probe"], self.sysm, self.deps)
        self.assertTrue(os.path.isdir(os.path.join(home, "xdg", "netscope")))
        run(["purge", "--yes"], self.sysm, self.deps)
        self.assertTrue(os.path.isdir(keep))
        self.assertFalse(os.path.exists(os.path.join(home, "xdg", "netscope")))

    def test_monitor_alerts_and_log(self):
        self.state["fail"] = {"1.1.1.1", "8.8.8.8"}
        run(["devices"], self.sysm, self.deps)              # baseline
        run(["ports"], self.sysm, self.deps)
        rc, out = run(["monitor", "--cycles", "2", "--interval", "1"], self.sysm, self.deps)
        self.assertEqual(rc, 0)
        self.assertIn("1.1.1.1 is DOWN", out)
        self.assertEqual(out.count("1.1.1.1 is DOWN"), 1)    # cooldown dedup across cycles
        log = paths.alerts_log_path(self.sysm.env)
        self.assertIn("host_down", open(log).read())
        # new device + new port get reported in the next run
        write_proc(self.proc, "net/arp", ARP + "192.168.1.70      0x1         0x2         de:ad:be:ef:00:01     *        eth0\n")
        write_proc(self.proc, "net/tcp", TCP + "   9: 00000000:2742 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 99998 1 0 100 0 0 10 0\n")
        _, out = run(["monitor", "--cycles", "1"], self.sysm, self.deps)
        self.assertIn("de:ad:be:ef:00:01", out)
        self.assertIn("10050", out)

    def test_lang_detection_and_config(self):
        self.assertEqual(cli.detect_lang({"LANG": "es_ES.UTF-8"}), "es")
        self.assertEqual(cli.detect_lang({"LANG": "C"}), "en")
        rc, out = run(["config", "--init"], self.sysm, self.deps)
        self.assertTrue(os.path.exists(paths.config_path(self.sysm.env)))

    def test_config_hosts_probed(self):
        run(["config", "--init"], self.sysm, self.deps)
        p = paths.config_path(self.sysm.env)
        cfg = json.load(open(p))
        cfg["hosts"] = ["example.org"]
        json.dump(cfg, open(p, "w"))
        out = json.loads(run(["probe", "--json"], self.sysm, self.deps)[1])
        self.assertIn("example.org", [r["name"] for r in out["results"]])


class Paths(unittest.TestCase):
    def test_xdg(self):
        self.assertEqual(paths.data_dir({"HOME": "/h"}), "/h/.local/share/netscope")
        self.assertEqual(paths.state_dir({"HOME": "/h"}), "/h/.local/state/netscope")
        self.assertEqual(paths.data_dir({"HOME": "/h", "XDG_DATA_HOME": "/x"}), "/x/netscope")
        self.assertEqual(paths.state_dir({"HOME": "/h", "XDG_STATE_HOME": "rel"}), "/h/.local/state/netscope")


if __name__ == "__main__":
    unittest.main()
