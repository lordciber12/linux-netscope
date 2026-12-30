"""SANDBOX integration: real /proc of the machine running the tests and a real TCP
connection to a local 127.0.0.1 server. This is NOT a real LAN/ISP test."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def run_cli(args, home, cfg):
    d = os.path.join(home, ".local", "share", "netscope")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "config.json"), "w") as f:
        json.dump(cfg, f)
    env = {"PATH": os.environ.get("PATH", ""), "HOME": home,
           "PYTHONPATH": os.path.join(ROOT, "src"), "NETSCOPE_LANG": "en"}
    p = subprocess.run([sys.executable, "-m", "netscope"] + args, env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
    return p


class SandboxIntegration(unittest.TestCase):
    def test_real_probe_to_loopback_and_report(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]
        home = tempfile.mkdtemp()
        cfg = {"external_ips": [], "hosts": ["127.0.0.1"], "probe_ports": [port],
               "dns_names": ["localhost"], "dns_timeout": 1.0}
        try:
            p = run_cli(["probe", "--json", "--count", "3"], home, cfg)
            self.assertEqual(p.returncode, 0, p.stderr)
            res = [r for r in json.loads(p.stdout)["results"] if r["host"] == "127.0.0.1"][0]
            self.assertTrue(res["up"])
            self.assertEqual(res["loss_pct"], 0.0)
            self.assertLess(res["max_ms"], 1000)
            p = run_cli(["report", "--json"], home, cfg)
            self.assertEqual(p.returncode, 0, p.stderr)
            rep = json.loads(p.stdout)
            self.assertIn("interfaces", rep)
            self.assertIn("listeners", rep)
            self.assertTrue(any(l["port"] == port and l["addr"] == "127.0.0.1" and l["exposure"] == "local"
                                for l in rep["listeners"]), "test server should show as local-only")
        finally:
            srv.close()


if __name__ == "__main__":
    unittest.main()
