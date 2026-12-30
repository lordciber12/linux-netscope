import ast
import os
import unittest

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "netscope")
FORBIDDEN = ("urllib", "http", "requests", "ftplib", "smtplib", "xmlrpc", "telnetlib", "poplib",
             "imaplib", "nntplib", "httpx", "aiohttp", "urllib3")


def parse(fn):
    with open(os.path.join(SRC, fn)) as f:
        return ast.parse(f.read(), fn)


def imported_modules(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                yield a.name
        elif isinstance(node, ast.ImportFrom):
            yield ("." * node.level) + (node.module or "")
        elif isinstance(node, ast.Call) and getattr(node.func, "id", "") in ("__import__",):
            if node.args and isinstance(node.args[0], ast.Constant):
                yield str(node.args[0].value)
        elif isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "import_module":
            if node.args and isinstance(node.args[0], ast.Constant):
                yield str(node.args[0].value)


class NoTelemetry(unittest.TestCase):
    def test_no_network_client_imports(self):
        found = []
        for fn in sorted(os.listdir(SRC)):
            if not fn.endswith(".py"):
                continue
            tree = parse(fn)
            for mod in imported_modules(tree):
                top = mod.split(".")[0]
                if top in FORBIDDEN:
                    found.append((fn, mod))
        self.assertEqual(found, [], "forbidden network-client imports")

    def test_guard_detects_violations(self):
        tree = ast.parse("import urllib.request\nfrom http.client import HTTPConnection\n"
                         "import smtplib as s\n__import__('ftplib')\n")
        mods = [m.split(".")[0] for m in imported_modules(tree)]
        self.assertEqual(sorted(mods), ["ftplib", "http", "smtplib", "urllib"])

    def test_only_stdlib_dependencies(self):
        import sys
        std = set(getattr(sys, "stdlib_module_names", ())) if hasattr(sys, "stdlib_module_names") else None
        for fn in sorted(os.listdir(SRC)):
            if fn.endswith(".py"):
                tree = parse(fn)
                for mod in imported_modules(tree):
                    if not mod.startswith(".") and std is not None:
                        self.assertIn(mod.split(".")[0], std, (fn, mod))


if __name__ == "__main__":
    unittest.main()
