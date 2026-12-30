"""Injection point for everything that touches the real machine.

Production code receives a :class:`System`; tests build one with fake /proc
roots, a fake command runner and a fake clock so nothing real is touched.
"""
import os
import shutil
import subprocess
import time


def default_runner(argv, timeout=5.0):
    """Run a command (no shell). Returns ``(returncode, stdout_text)``.

    127 = program missing, 124 = timeout.
    """
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=timeout, universal_newlines=True)
        return p.returncode, p.stdout
    except FileNotFoundError:
        return 127, ""
    except subprocess.TimeoutExpired:
        return 124, ""
    except OSError:
        return 126, ""


class System:
    def __init__(self, proc_root="/proc", resolv_conf="/etc/resolv.conf", runner=None,
                 which=None, now=None, sleep=None, env=None):
        self.proc_root = proc_root
        self.resolv_conf = resolv_conf
        self.runner = runner or default_runner
        self.which = which or shutil.which
        self.now = now or time.time
        self.sleep = sleep or time.sleep
        self.env = os.environ if env is None else env

    def read_proc(self, rel):
        """Read a file under the proc root; '' if unreadable."""
        try:
            with open(os.path.join(self.proc_root, rel), "r", errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    def read_resolv_conf(self):
        try:
            with open(self.resolv_conf, "r", errors="replace") as f:
                return f.read()
        except OSError:
            return ""
