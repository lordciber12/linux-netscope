"""Fake machine + guard builders shared by the firewall-guard tests."""
from netscope import config
from netscope.blocker import FakeBackend, Guard
from .helpers import Clock, FakeRunner, make_proc, make_system
from .test_ports import HDR

ANY = "00000000"
PEER = "0A00000A:C350"        # 10.0.0.10:50000
NOPEER = "00000000:0000"
WEB = dict(listen=[(8080, 111)], procs={500: ("python3", [111])})


def tcp_line(i, addr, port, remote, state, inode, uid=0):
    return ("  %2d: %s:%04X %s %s 00000000:00000000 00:00000000 00000000 %5d        0 %d 1 0 100 0 0 10 0\n"
            % (i, addr, port, remote, state, uid, inode))


def make_host(listen=(), established=(), procs=None, resolv="nameserver 192.168.1.1\n", env=None,
              runner=None):
    """Fake machine. listen: [(port, inode)]; established: [(local port, inode)];
    procs: {pid: (comm, [inodes])} (becomes /proc/<pid>/fd symlinks)."""
    rows = [tcp_line(i, ANY, port, NOPEER, "0A", ino) for i, (port, ino) in enumerate(listen)]
    rows += [tcp_line(50 + i, "0900000A", port, PEER, "01", ino)
             for i, (port, ino) in enumerate(established)]
    files = {"net/tcp": HDR + "".join(rows), "net/tcp6": HDR, "net/udp": HDR, "net/udp6": HDR}
    for pid, (comm, inodes) in (procs or {}).items():
        files["%d/comm" % pid] = comm + "\n"
        for n, ino in enumerate(inodes):
            files["%d/fd/%d" % (pid, n + 3)] = ("symlink", "socket:[%d]" % ino)
    clock = Clock()
    sysm = make_system(proc=make_proc(files), clock=clock, resolv=resolv, env=env,
                       runner=runner or FakeRunner({"systemctl": (3, "inactive\n")}))
    return sysm, clock


def make_guard(sysm, clock, backend=None, euid=0, cfg=None, chown=None):
    backend = backend or FakeBackend(clock.now)
    g = Guard(sysm, cfg or config.load("/nonexistent"), backend, geteuid=lambda: euid,
              pw=lambda kind, v: None, chown=chown)
    return g, backend
