import os
import sqlite3
import tempfile

from netscope import db
from netscope.system import System


class Clock:
    def __init__(self, t=1_700_000_000.0):
        self.t = t

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


def net_dev(**ifaces):
    lines = ["Inter-|   Receive                                                |  Transmit",
             " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed"]
    for name, (rx, tx) in ifaces.items():
        lines.append("%6s: %d 1 0 0 0 0 0 0 %d 1 0 0 0 0 0 0" % (name, rx, tx))
    return "\n".join(lines) + "\n"


def make_proc(files=None, root=None):
    """Create a fake /proc tree. files: {"net/dev": text, "123/fd/4": ("symlink", target), ...}"""
    root = root or tempfile.mkdtemp(prefix="fakeproc")
    for rel, content in (files or {}).items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if isinstance(content, tuple):
            os.symlink(content[1], path)
        else:
            with open(path, "w") as f:
                f.write(content)
    return root


def write_proc(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


class FakeRunner:
    """Scripted command runner: maps argv[0] (or tuple prefix) to (rc, stdout)."""

    def __init__(self, table=None):
        self.table = table or {}
        self.calls = []

    def __call__(self, argv, timeout=5.0):
        self.calls.append(list(argv))
        return self.table.get(argv[0], (127, ""))


def make_system(proc=None, runner=None, clock=None, resolv="", which=None, env=None):
    clock = clock or Clock()
    tmp = tempfile.mkdtemp(prefix="nshome")
    rc = os.path.join(tmp, "resolv.conf")
    with open(rc, "w") as f:
        f.write(resolv)
    env = env or {"HOME": tmp}
    return System(proc_root=proc or make_proc(), resolv_conf=rc, runner=runner or FakeRunner(),
                  which=which or (lambda n: None), now=clock.now, sleep=clock.sleep, env=env)


def mem_db():
    return db.connect(":memory:")
