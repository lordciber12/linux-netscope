"""Part 3B: assets, docs, packaging. Everything is local; SANDBOX-verified only."""
import glob
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def p(*parts):
    return os.path.join(ROOT, *parts)


def read(*parts):
    with open(p(*parts), encoding="utf-8") as f:
        return f.read()


def slurp(path, mode="r"):
    with open(path, mode) as f:
        return f.read()


def run(argv, env=None, timeout=180):
    e = dict(os.environ)
    e.update(env or {})
    return subprocess.run(argv, cwd=ROOT, env=e, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True, timeout=timeout)


class Assets(unittest.TestCase):
    SVGS = (["assets/logo.svg", "assets/banner.svg", "assets/social-preview.svg"]
            + ["docs/images/mockup-%s-%s.svg" % (n, l)
               for n in ("dashboard", "devices", "ports", "firewall") for l in ("en", "es")])

    def test_files_exist(self):
        for rel in self.SVGS + ["assets/icon.png"]:
            self.assertTrue(os.path.isfile(p(rel)), rel)

    def test_svgs_parse(self):
        for rel in self.SVGS:
            root = ET.parse(p(rel)).getroot()
            self.assertTrue(root.tag.endswith("svg"), rel)

    def test_mockups_say_illustration(self):
        for rel in self.SVGS:
            if "mockup" in rel:
                data = read(rel)
                self.assertTrue("NOT A SCREENSHOT" in data or "NO ES UNA CAPTURA" in data, rel)

    def test_firewall_mockup_has_warning_countdown_banner(self):
        for lang, words in (("en", ("Warning", "left", "ACTIVE BLOCK", "#8e1519")),
                            ("es", ("Aviso", "quedan", "BLOQUEO ACTIVO", "#8e1519"))):
            data = read("docs/images/mockup-firewall-%s.svg" % lang)
            for w in words:
                self.assertIn(w, data)

    def test_icon_is_valid_png(self):
        import struct
        import zlib
        data = slurp(p("assets/icon.png"), "rb")
        self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n")
        w, h = struct.unpack(">II", data[16:24])
        self.assertEqual((w, h), (256, 256))
        i, idat = 8, b""
        while i < len(data):
            n = struct.unpack(">I", data[i:i + 4])[0]
            tag = data[i + 4:i + 8]
            body = data[i + 8:i + 8 + n]
            self.assertEqual(struct.unpack(">I", data[i + 8 + n:i + 12 + n])[0],
                             zlib.crc32(tag + body) & 0xFFFFFFFF)
            if tag == b"IDAT":
                idat += body
            i += 12 + n
        self.assertEqual(len(zlib.decompress(idat)), h * (1 + 4 * w))

    def test_assets_up_to_date(self):
        r = run([sys.executable, "scripts/make_assets.py", "--check"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class Docs(unittest.TestCase):
    def md_files(self):
        return [p("README.md")] + glob.glob(p("docs", "*.md")) + [
            p(x) for x in ("CONTRIBUTING.md", "SECURITY.md", "ROADMAP.md", "CHANGELOG.md")]

    def test_required_docs_exist(self):
        for rel in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "ROADMAP.md", "CHANGELOG.md",
                    "docs/prior-art.md", "docs/SUPPORT_LINKS.md", "docs/FUNDING.yml.example",
                    "docs/netscope-monitor.service", "packaging/netscope.desktop",
                    "ci/github-workflows/tests.yml", "install.sh", "scripts/build_zipapp.py"):
            self.assertTrue(os.path.isfile(p(rel)), rel)

    def test_relative_links_exist(self):
        bad = []
        for f in self.md_files():
            text = slurp(f)
            text = re.sub(r"```.*?```", "", text, flags=re.S)
            targets = re.findall(r"\]\(([^)\s]+)\)", text) + re.findall(r'src="([^"]+)"', text)
            for t in targets:
                if re.match(r"^[a-z][a-z0-9+.-]*:", t) or t.startswith("#"):
                    continue
                path = t.split("#")[0]
                if path and not os.path.exists(os.path.join(os.path.dirname(f), path)):
                    bad.append((os.path.relpath(f, ROOT), t))
        self.assertEqual(bad, [])

    def test_readme_anchors_exist(self):
        text = read("README.md")
        ids = set(re.findall(r'<a id="([^"]+)"', text))
        for a in re.findall(r"\]\(#([^)]+)\)", text) + re.findall(r'href="#([^"]+)"', text):
            self.assertIn(a, ids, a)
        for a in ("es", "en", "es-firewall", "en-firewall", "es-support", "en-support"):
            self.assertIn(a, ids)

    def test_readme_content(self):
        t = read("README.md")
        self.assertLess(t.index('id="es"'), t.index('id="en"'))
        self.assertTrue(t.lstrip().startswith('<p align="center"><img src="assets/banner.svg"'))
        for needle in ("sudo nft delete table inet netscope", "./install.sh",
                       "python3 dist/netscope.pyz", "scripts/build_zipapp.py",
                       "https://github.com/lordciber12/linux-netscope/releases/latest",
                       "netscope purge", "NO son capturas", "NOT screenshots",
                       "Uptime Kuma", "SmokePing", "ntopng", "Netdata", "LibreNMS", "Pi-hole",
                       "NetAlertX", "Nmap", "OpenSnitch", "vnStat"):
            self.assertIn(needle, t)

    def test_license(self):
        t = read("LICENSE")
        self.assertTrue(t.startswith("MIT License"))
        self.assertIn("Copyright (c) 2026 Anthony Atencio / Elementx Corporation", t)

    def test_no_invented_donation_urls(self):
        pat = re.compile(r"ko-fi\.com|paypal\.me|paypal\.com|github\.com/sponsors|buymeacoffee|patreon",
                         re.I)
        files = self.md_files() + [p("docs", "FUNDING.yml.example")] + glob.glob(p("*.toml"))
        hits = []
        for f in files:
            for n, line in enumerate(slurp(f).splitlines(), 1):
                if pat.search(line):
                    hits.append((os.path.relpath(f, ROOT), n))
        self.assertEqual(hits, [])
        self.assertIn("TO BE FILLED", read("docs/SUPPORT_LINKS.md"))
        self.assertFalse(os.path.exists(p(".github", "FUNDING.yml")))

    def test_funding_example_is_all_comments(self):
        for line in read("docs/FUNDING.yml.example").splitlines():
            self.assertTrue(line.strip() == "" or line.lstrip().startswith("#"), line)

    def test_github_dir_untouched_and_template_present(self):
        self.assertFalse(os.path.exists(p(".github")))
        self.assertIn("unittest", read("ci/github-workflows/tests.yml"))

    def test_dist_ignored(self):
        self.assertIn("dist/", read(".gitignore").splitlines())


class Packaging(unittest.TestCase):
    def test_zipapp_runs_report_json(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "netscope.pyz")
            r = run([sys.executable, "scripts/build_zipapp.py", "--output", out])
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertTrue(os.path.getsize(out) > 1000)
            env = {"HOME": tmp, "XDG_DATA_HOME": tmp + "/d", "XDG_STATE_HOME": tmp + "/s",
                   "PYTHONPATH": ""}
            r = run([sys.executable, out, "report", "--json"], env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            data = json.loads(r.stdout)
            self.assertEqual(data["version"], "0.1.0")
            self.assertIn("diagnosis", data)

    def test_zipapp_default_output_is_dist(self):
        src = read("scripts/build_zipapp.py")
        self.assertIn('"dist"', src)

    def test_install_and_uninstall_in_temp_home(self):
        with tempfile.TemporaryDirectory() as home:
            env = {"HOME": home, "NETSCOPE_ALLOW_ROOT": "1", "PYTHONPATH": ""}
            env.pop("NETSCOPE_PREFIX", None)
            r = run(["sh", "install.sh"], env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            launcher = os.path.join(home, ".local", "bin", "netscope")
            pyz = os.path.join(home, ".local", "lib", "netscope", "netscope.pyz")
            self.assertTrue(os.path.isfile(pyz))
            self.assertTrue(os.stat(launcher).st_mode & stat.S_IXUSR)
            self.assertIn("==>", r.stdout)
            r = run([launcher, "--version"], dict(env, XDG_DATA_HOME=home + "/d"))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("netscope 0.1.0", r.stdout)
            # user data must survive an uninstall
            data = os.path.join(home, ".local", "share", "netscope")
            os.makedirs(data)
            with open(os.path.join(data, "keep.txt"), "w") as f:
                f.write("x")
            r = run(["sh", "install.sh", "--uninstall"], env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertFalse(os.path.exists(launcher))
            self.assertFalse(os.path.exists(pyz))
            self.assertTrue(os.path.exists(os.path.join(data, "keep.txt")))
            # nothing else was created outside ~/.local
            self.assertEqual(sorted(os.listdir(home)), [".local"])
            # uninstall twice is harmless
            self.assertEqual(run(["sh", "install.sh", "--uninstall"], env).returncode, 0)

    def test_install_does_not_overwrite_foreign_launcher(self):
        with tempfile.TemporaryDirectory() as home:
            os.makedirs(os.path.join(home, ".local", "bin"))
            foreign = os.path.join(home, ".local", "bin", "netscope")
            with open(foreign, "w") as f:
                f.write("#!/bin/sh\necho mine\n")
            env = {"HOME": home, "NETSCOPE_ALLOW_ROOT": "1"}
            self.assertNotEqual(run(["sh", "install.sh"], env).returncode, 0)
            self.assertIn("mine", slurp(foreign))
            run(["sh", "install.sh", "--uninstall"], env)
            self.assertTrue(os.path.exists(foreign))

    def test_install_rejects_bad_option(self):
        r = run(["sh", "install.sh", "--bogus"], {"HOME": tempfile.gettempdir(), "NETSCOPE_ALLOW_ROOT": "1"})
        self.assertNotEqual(r.returncode, 0)

    def test_install_script_has_no_sudo_and_first_line(self):
        t = read("install.sh")
        self.assertEqual(t.splitlines()[0], "#!/bin/sh")
        code = "\n".join(l for l in t.splitlines() if not l.lstrip().startswith("#"))
        self.assertNotIn("sudo ", code.replace("no sudo", ""))

    def test_desktop_and_service_files(self):
        d = read("packaging/netscope.desktop")
        for k in ("[Desktop Entry]", "Type=Application", "Exec=netscope gui", "Icon=netscope"):
            self.assertIn(k, d)
        s = read("docs/netscope-monitor.service")
        self.assertIn("ExecStart=%h/.local/bin/netscope monitor", s)
        self.assertIn("WantedBy=default.target", s)


if __name__ == "__main__":
    unittest.main()
