#!/usr/bin/env python3
"""Build dist/netscope.pyz: a single-file, stdlib-only zipapp of NetScope.

Usage:  python3 scripts/build_zipapp.py [--output PATH]
Run it afterwards with:  python3 dist/netscope.pyz report
"""
import argparse
import os
import shutil
import sys
import tempfile
import zipapp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN = "import sys\nfrom netscope.cli import main\n\nsys.exit(main())\n"


def build(output):
    src = os.path.join(ROOT, "src", "netscope")
    if not os.path.isdir(src):
        raise SystemExit("source package not found: " + src)
    output = os.path.abspath(output)
    os.makedirs(os.path.dirname(output), exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copytree(src, os.path.join(tmp, "netscope"),
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        with open(os.path.join(tmp, "__main__.py"), "w") as f:
            f.write(MAIN)
        zipapp.create_archive(tmp, output, interpreter="/usr/bin/env python3", compressed=True)
    os.chmod(output, 0o755)
    return output


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--output", default=os.path.join(ROOT, "dist", "netscope.pyz"))
    a = ap.parse_args(argv)
    print("built " + build(a.output))
    return 0


if __name__ == "__main__":
    sys.exit(main())
