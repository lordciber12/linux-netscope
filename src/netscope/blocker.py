"""Firewall guard: visible, reversible, user-initiated inbound port blocks (nftables only).

Scope (be honest about it): inbound traffic to THIS host only. It is not a router/LAN
firewall, it does not filter outbound traffic and it never affects other devices.

Hard design rules (all enforced in code and covered by tests):

* Everything lives in ONE dedicated table ``inet netscope``. No other table or chain is
  touched, user rules are never edited, ``flush ruleset`` is never emitted. Every script is
  validated line by line before it reaches ``nft`` (:func:`validate_script`).
* Blocked ports are elements of sets with a per-element ``timeout``: the KERNEL removes
  them, even if NetScope is closed or crashes. A new block first lives for 60 s (trial
  window); only an explicit ``keep`` extends it to the chosen expiry.
* Every change is appended to a plain-text log (``firewall-changes.log``) with timestamp,
  user, the exact commands and the result - also when it fails or is refused.
* Admin-connection protections are hard refusals with no override flag.
* Root is required; NetScope never escalates silently and never stores a password.
* Every script can be reproduced by hand (``sudo nft -f - <<'EOF' ...``) and the whole
  feature undone with ``sudo nft delete table inet netscope``.

``nft`` is reached only through a backend (``RealNft`` or ``FakeBackend``).
"""
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import List, Optional

from . import config, i18n, paths, ports as ports_mod

TABLE_FAMILY = "inet"
TABLE_NAME = "netscope"
TABLE = TABLE_FAMILY + " " + TABLE_NAME
SETS = {"tcp": "blocked_tcp", "udp": "blocked_udp"}
CHAIN = "input"
MAX_PORTS = 20
WINDOW_SECONDS = 60
DEFAULT_EXPIRY = "15m"
EXPIRIES = {"5m": 300, "15m": 900, "1h": 3600, "24h": 86400, "forever": None}
ROLLBACK_COMMAND = "sudo nft delete table " + TABLE
FOREVER_KEY = "block_forever_sentence"

CREATE_LINES = [
    "add table " + TABLE,
    "add set %s %s { type inet_service; flags timeout; }" % (TABLE, SETS["tcp"]),
    "add set %s %s { type inet_service; flags timeout; }" % (TABLE, SETS["udp"]),
    "add chain %s %s { type filter hook input priority -10; policy accept; }" % (TABLE, CHAIN),
    'add rule %s %s iifname != "lo" tcp dport @%s counter drop' % (TABLE, CHAIN, SETS["tcp"]),
    'add rule %s %s iifname != "lo" udp dport @%s counter drop' % (TABLE, CHAIN, SETS["udp"]),
]

PROTECTED_RDP = (3389,)
PROTECTED_VNC = tuple(range(5900, 5910))
DHCP_CLIENT_PORT = 68


# ---------------------------------------------------------------- messages
@dataclass
class Msg:
    """A translatable message: i18n key + parameters (rendered by the caller)."""
    key: str
    params: dict = field(default_factory=dict)

    def render(self, lang="en"):
        return i18n.t(self.key, lang, **self.params)

    def as_dict(self):
        return {"key": self.key, "params": dict(self.params)}


class BlockError(Exception):
    def __init__(self, key, **params):
        Exception.__init__(self, key)
        self.msg = Msg(key, params)


# ---------------------------------------------------------- input parsing
_ALL_WORDS = {"all", "any", "*", "todos", "todo", "todas"}


def parse_ports(tokens):
    """Validate user input -> unique ints in input order. Ranges/lists/0/>20 are refused."""
    tokens = [str(t).strip() for t in (tokens or [])]
    if not tokens:
        raise BlockError("block_err_no_ports")
    if len(tokens) > MAX_PORTS:
        raise BlockError("block_err_too_many", max=MAX_PORTS)
    out = []
    for tok in tokens:
        if tok.lower() in _ALL_WORDS:
            raise BlockError("block_err_all", value=tok)
        if re.search(r"[-:,;/\s]", tok) or ".." in tok:
            raise BlockError("block_err_range", value=tok)
        if not re.fullmatch(r"[0-9]{1,6}", tok):
            raise BlockError("block_err_invalid", value=tok)
        n = int(tok)
        if n == 0:
            raise BlockError("block_err_port0")
        if n > 65535:
            raise BlockError("block_err_invalid", value=tok)
        if n not in out:
            out.append(n)
    return out


def parse_expiry(name):
    name = (name or DEFAULT_EXPIRY).strip().lower()
    if name not in EXPIRIES:
        raise BlockError("block_err_expiry", value=name, choices=", ".join(EXPIRIES))
    return name, EXPIRIES[name]


def protos_for(proto):
    proto = (proto or "both").lower()
    if proto == "both":
        return ["tcp", "udp"]
    if proto in SETS:
        return [proto]
    raise BlockError("block_err_proto", value=proto)


def fmt_duration(sec):
    """nft duration literal: 60 -> 60s, 900 -> 15m, 3600 -> 1h."""
    if sec <= WINDOW_SECONDS:
        return "%ds" % sec
    if sec % 3600 == 0:
        return "%dh" % (sec // 3600)
    if sec % 60 == 0:
        return "%dm" % (sec // 60)
    return "%ds" % sec


def fmt_remaining(sec):
    sec = int(max(0, sec))
    if sec >= 3600:
        return "%dh %02dm" % (sec // 3600, (sec % 3600) // 60)
    if sec >= 60:
        return "%dm %02ds" % (sec // 60, sec % 60)
    return "%ds" % sec


# --------------------------------------------------------- script building
def element_stmt(verb, proto, items):
    """items: [(port, timeout_seconds_or_None)] (timeout is ignored for delete)."""
    parts = []
    for port, timeout in items:
        if verb == "delete" or timeout is None:
            parts.append(str(port))
        else:
            parts.append("%d timeout %s" % (port, fmt_duration(timeout)))
    return "%s element %s %s { %s }" % (verb, TABLE, SETS[proto], ", ".join(parts))


def _ports_of(entries, proto):
    return sorted(p for pr, p in entries if pr == proto)


def build_apply_script(ports, protos, table_exists):
    lines = [] if table_exists else list(CREATE_LINES)
    for proto in protos:
        lines.append(element_stmt("add", proto, [(p, WINDOW_SECONDS) for p in ports]))
    return "\n".join(lines)


def build_keep_script(entries, timeout):
    """entries: [(proto, port)]. delete + add in ONE atomic transaction (this extends the
    timeout); if the element already expired the delete fails and nothing changes."""
    lines = [element_stmt("delete", pr, [(p, None) for p in _ports_of(entries, pr)])
             for pr in ("tcp", "udp") if _ports_of(entries, pr)]
    lines += [element_stmt("add", pr, [(p, timeout) for p in _ports_of(entries, pr)])
              for pr in ("tcp", "udp") if _ports_of(entries, pr)]
    return "\n".join(lines)


def build_restore_script(entries):
    return "\n".join(element_stmt("delete", pr, [(p, None) for p in _ports_of(entries, pr)])
                     for pr in ("tcp", "udp") if _ports_of(entries, pr))


def build_delete_table_script():
    return "delete table " + TABLE


_ALLOWED = [
    re.compile(r"^add table inet netscope$"),
    re.compile(r"^add set inet netscope blocked_(tcp|udp) \{ type inet_service; flags timeout; \}$"),
    re.compile(r"^add chain inet netscope input \{ type filter hook input priority -10; "
               r"policy accept; \}$"),
    re.compile(r'^add rule inet netscope input iifname != "lo" (tcp|udp) dport '
               r"@blocked_(tcp|udp) counter drop$"),
    re.compile(r"^add element inet netscope blocked_(tcp|udp) \{ [0-9]+( timeout [0-9]+[smh])?"
               r"(, [0-9]+( timeout [0-9]+[smh])?)* \}$"),
    re.compile(r"^delete element inet netscope blocked_(tcp|udp) \{ [0-9]+(, [0-9]+)* \}$"),
    re.compile(r"^delete table inet netscope$"),
]


def validate_script(script):
    """Defence in depth: refuse any statement that is not one of the exact shapes above."""
    lines = [l for l in script.splitlines() if l.strip()]
    if not lines:
        raise ValueError("empty nft script")
    for line in lines:
        if "flush" in line or not any(rx.match(line) for rx in _ALLOWED):
            raise ValueError("statement outside table %s refused: %r" % (TABLE, line))
    return lines


def render_command(script, check_only=False):
    """The exact shell command a user can paste to reproduce what NetScope runs."""
    return "sudo nft %s-f - <<'EOF'\n%s\nEOF" % ("-c " if check_only else "", script)


# ----------------------------------------------------------------- backends
@dataclass
class BackendResult:
    rc: int
    out: str = ""
    err: str = ""

    @property
    def ok(self):
        return self.rc == 0

    @property
    def denied(self):
        e = self.err.lower()
        return self.rc != 0 and ("operation not permitted" in e or "permission denied" in e
                                 or "must be root" in e)


@dataclass
class TableListing:
    status: str                  # ok | absent | denied | error
    text: str = ""
    err: str = ""


def default_nft_runner(argv, stdin=None, timeout=15.0):
    """-> (rc, stdout, stderr). 127 = nft missing, 124 = timeout."""
    try:
        p = subprocess.run(argv, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout, universal_newlines=True)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", "nft: not found"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except OSError as e:
        return 126, "", str(e)


class RealNft:
    """Runs the real ``nft`` binary. Only validated, table-scoped scripts are ever sent."""

    def __init__(self, which=None, runner=None):
        self.which = which or shutil.which
        self.runner = runner or default_nft_runner

    def available(self):
        return self.which("nft") is not None

    def run(self, script, check_only=False):
        validate_script(script)
        argv = ["nft"] + (["-c"] if check_only else []) + ["-f", "-"]
        rc, out, err = self.runner(argv, script + "\n", 15.0)
        return BackendResult(rc, out, err)

    def list_table(self):
        rc, out, err = self.runner(["nft", "-j", "list", "table", TABLE_FAMILY, TABLE_NAME],
                                   None, 10.0)
        if rc == 0:
            return TableListing("ok", out)
        low = err.lower()
        if "operation not permitted" in low or "permission denied" in low or "must be root" in low:
            return TableListing("denied", "", err)
        if "no such file or directory" in low:
            return TableListing("absent", "", err)
        return TableListing("error", "", err)


def _dur(text):
    m = re.fullmatch(r"([0-9]+)([smh])", text)
    if not m:
        raise KeyError("duration " + text)
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600}[m.group(2)]


class FakeBackend:
    """In-memory nftables stand-in for tests: strict grammar, atomic scripts, kernel-like expiry."""

    def __init__(self, now=None, available=True):
        self.now = now or time.time
        self._available = available
        self.table = None        # None or {"sets": {name: {port: expires_at|None}}, "rules": [], "chain": bool}
        self.scripts = []        # every script given to run(): (check_only, script)
        self.fail_with = None    # (rc, stderr) for the next real (non-check) run
        self.fail_check_with = None
        self.deny = False        # simulate "Operation not permitted"

    def available(self):
        return self._available

    def elements(self, proto):
        """{port: expires_at|None} currently in the kernel set."""
        self._expire()
        return dict(self.table["sets"][SETS[proto]]) if self.table else {}

    def _expire(self):
        if self.table:
            t = self.now()
            for s in self.table["sets"].values():
                for port in [p for p, e in s.items() if e is not None and e <= t]:
                    del s[port]

    def _copy(self):
        if not self.table:
            return None
        return {"sets": {k: dict(v) for k, v in self.table["sets"].items()},
                "rules": list(self.table["rules"]), "chain": self.table["chain"]}

    def run(self, script, check_only=False):
        validate_script(script)
        self.scripts.append((check_only, script))
        if self.deny:
            return BackendResult(1, "", "Error: Could not process rule: Operation not permitted")
        if check_only and self.fail_check_with:
            return BackendResult(self.fail_check_with[0], "", self.fail_check_with[1])
        if not check_only and self.fail_with:
            rc, err = self.fail_with
            self.fail_with = None
            return BackendResult(rc, "", err)
        self._expire()
        try:
            work = self._exec(self._copy(), script)
        except KeyError as e:
            return BackendResult(1, "", "Error: No such file or directory: %s" % e)
        if not check_only:
            self.table = work
        return BackendResult(0)

    def _exec(self, table, script):
        now = self.now()
        for line in script.splitlines():
            line = line.strip()
            if not line:
                continue
            if line == "add table " + TABLE:
                table = table or {"sets": {}, "rules": [], "chain": False}
            elif line == "delete table " + TABLE:
                if table is None:
                    raise KeyError("table")
                table = None
            else:
                if table is None:
                    raise KeyError("table")
                if line.startswith("add set "):
                    table["sets"].setdefault(line.split()[4], {})
                elif line.startswith("add chain "):
                    table["chain"] = True
                elif line.startswith("add rule "):
                    table["rules"].append(line)
                else:
                    verb, rest = line.split(" ", 1)
                    name = rest.split()[3]
                    body = rest[rest.index("{") + 1:rest.rindex("}")]
                    s = table["sets"].get(name)
                    if s is None:
                        raise KeyError(name)
                    for item in body.split(","):
                        f = item.split()
                        port = int(f[0])
                        if verb == "delete":
                            if port not in s:
                                raise KeyError("element %d" % port)
                            del s[port]
                        else:
                            s[port] = (now + _dur(f[2])) if len(f) == 3 else None
        return table

    def list_table(self):
        if self.deny:
            return TableListing("denied", "", "Operation not permitted (you must be root)")
        self._expire()
        if self.table is None:
            return TableListing("absent", "", "Error: No such file or directory")
        now = self.now()
        items = [{"metainfo": {"version": "1.1.3"}},
                 {"table": {"family": TABLE_FAMILY, "name": TABLE_NAME, "handle": 1}}]
        if self.table["chain"]:
            items.append({"chain": {"family": TABLE_FAMILY, "table": TABLE_NAME, "name": CHAIN,
                                    "type": "filter", "hook": "input", "prio": -10,
                                    "policy": "accept"}})
        for r in self.table["rules"]:
            items.append({"rule": {"family": TABLE_FAMILY, "table": TABLE_NAME, "chain": CHAIN,
                                   "expr": [r]}})
        for name, elems in sorted(self.table["sets"].items()):
            d = {"family": TABLE_FAMILY, "table": TABLE_NAME, "name": name,
                 "type": "inet_service", "flags": ["timeout"]}
            if elems:       # nft prints timed elements as objects, permanent ones as bare numbers
                d["elem"] = [p if e is None else
                             {"elem": {"val": p, "timeout": 60, "expires": int(e - now)}}
                             for p, e in sorted(elems.items())]
            items.append({"set": d})
        return TableListing("ok", json.dumps({"nftables": items}))


def parse_listing(text):
    """nft -j list table -> {"sets": {name: {port: remaining|None}}, "chain": bool, "rules": n}."""
    data = json.loads(text)
    out = {"sets": {}, "chain": False, "rules": 0}
    for item in data.get("nftables", []):
        if "set" in item:
            s = item["set"]
            elems = {}
            for e in s.get("elem", []) or []:
                if isinstance(e, int):
                    elems[e] = None
                elif isinstance(e, dict):
                    inner = e.get("elem", e)
                    val = inner.get("val") if isinstance(inner, dict) else None
                    if isinstance(val, int):
                        elems[val] = inner.get("expires", inner.get("timeout"))
            out["sets"][s.get("name")] = elems
        elif "chain" in item and item["chain"].get("name") == CHAIN:
            out["chain"] = item["chain"].get("hook") == "input"
        elif "rule" in item:
            out["rules"] += 1
    return out


def looks_like_ours(parsed):
    return set(SETS.values()) <= set(parsed["sets"]) and parsed["chain"] and parsed["rules"] >= 2


# -------------------------------------------------------------- the log
def _mkdirs_owned(path, owner, chown):
    """makedirs(0700) that hands every directory it creates to `owner` (uid, gid)."""
    missing, p = [], path
    while p and not os.path.isdir(p):
        missing.append(p)
        parent = os.path.dirname(p)
        if parent == p:
            break
        p = parent
    for d in reversed(missing):
        os.mkdir(d, 0o700)
        if owner:
            try:
                chown(d, owner[0], owner[1])
            except OSError:
                pass


class ChangeLog:
    """Append-only, human-readable record of every firewall change (nothing hidden)."""

    def __init__(self, path, now, user, owner=None, chown=None):
        self.path = path
        self.now = now
        self.user = user
        self.owner = owner
        self.chown = chown or os.chown

    def _open(self):
        _mkdirs_owned(os.path.dirname(self.path), self.owner, self.chown)
        existed = os.path.exists(self.path)
        f = open(self.path, "a", encoding="utf-8")
        if not existed:
            try:
                os.chmod(self.path, 0o644)
                if self.owner:
                    self.chown(self.path, self.owner[0], self.owner[1])
            except OSError:
                pass
        return f

    def writable(self):
        try:
            self._open().close()
            return True
        except OSError:
            return False

    def append(self, action, result, detail="", ports=None, commands=None):
        ts = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(self.now()))
        head = "[%s] user=%s action=%s result=%s" % (ts, self.user, action, result)
        if ports:
            head += " ports=%s" % ",".join(str(p) for p in ports)
        lines = [head]
        for l in str(detail or "").splitlines():
            if l.strip():
                lines.append("    note: " + l)
        for c in commands or []:
            lines += ["    " + l for l in c.splitlines()]
        try:
            with self._open() as f:
                f.write("\n".join(lines) + "\n")
            return True
        except OSError:
            return False

    def read(self):
        try:
            with open(self.path, "r", encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return ""


# ----------------------------------------------------------- safety checks
@dataclass
class Assessment:
    refusals: List[Msg] = field(default_factory=list)
    warnings: List[Msg] = field(default_factory=list)


def established_local_ports(system):
    """{local port: number of ESTABLISHED tcp sockets} from /proc/net/tcp{,6}."""
    counts = {}
    for name in ("net/tcp", "net/tcp6"):
        for line in system.read_proc(name).splitlines()[1:]:
            f = line.split()
            if len(f) < 4 or f[3] != "01":
                continue
            try:
                port = int(f[1].rsplit(":", 1)[1], 16)
            except (ValueError, IndexError):
                continue
            counts[port] = counts.get(port, 0) + 1
    return counts


def ssh_session_ports(system):
    """Local ports of ESTABLISHED sockets owned by an sshd process (covers socket-activated
    sshd and non-standard ports; needs root to see other users' processes)."""
    socks = {}
    for name in ("net/tcp", "net/tcp6"):
        for line in system.read_proc(name).splitlines()[1:]:
            f = line.split()
            if len(f) < 10 or f[3] != "01":
                continue
            try:
                socks[int(f[9])] = int(f[1].rsplit(":", 1)[1], 16)
            except (ValueError, IndexError):
                continue
    if not socks:
        return set()
    imap, _denied = ports_mod.build_inode_map(system.proc_root)
    return {port for ino, port in socks.items() if imap.get(ino, (0, ""))[1].startswith("sshd")}


def _nameservers(system):
    out = []
    for line in system.read_resolv_conf().splitlines():
        f = line.split()
        if len(f) >= 2 and f[0] == "nameserver":
            out.append(f[1].split("%")[0])
    return out


def _is_loopback(addr):
    try:
        return ipaddress.ip_address(addr).is_loopback
    except ValueError:
        return False


def _env_ssh_ports(env):
    """Server port of the SSH session this very command runs in (SSH_CONNECTION / SSH_CLIENT)."""
    found = []
    for var, idx in (("SSH_CONNECTION", 3), ("SSH_CLIENT", 2)):
        fields = (env.get(var) or "").split()
        if len(fields) > idx and fields[idx].isdigit() and 1 <= int(fields[idx]) <= 65535:
            if int(fields[idx]) not in found:
                found.append(int(fields[idx]))
    return found


def assess(system, cfg, port_list, listeners=None, established=None):
    """Admin-connection protections. Refusals have NO override; warnings are informational."""
    a = Assessment()
    if listeners is None:
        listeners, _denied = ports_mod.scan(system)
    if established is None:
        established = established_local_ports(system)
    sshd_ports = {l.port for l in listeners if l.process.startswith("sshd")}
    sshd_ports |= ssh_session_ports(system)
    env_ports = _env_ssh_ports(system.env)
    protected = {p for p in cfg.get("protected_ports", [])
                 if isinstance(p, int) and not isinstance(p, bool)}
    nameservers = _nameservers(system)
    only_local_resolver = len(nameservers) == 1 and _is_loopback(nameservers[0])
    for port in port_list:
        sessions = established.get(port, 0)
        if port in sshd_ports or port == 22:
            if sessions:
                a.refusals.append(Msg("block_refuse_ssh_session", {"port": port, "n": sessions}))
            elif port in sshd_ports:
                a.warnings.append(Msg("block_warn_ssh", {"port": port}))
        if port in env_ports:
            a.refusals.append(Msg("block_refuse_ssh_env", {"port": port}))
        if port in protected:
            a.refusals.append(Msg("block_refuse_protected", {"port": port}))
        if port == 53:
            if only_local_resolver:
                a.refusals.append(Msg("block_refuse_dns", {"resolver": nameservers[0]}))
            else:
                a.warnings.append(Msg("block_warn_dns"))
        if port == DHCP_CLIENT_PORT:
            a.refusals.append(Msg("block_refuse_dhcp", {"port": port}))
        if port in PROTECTED_RDP or port in PROTECTED_VNC:
            name = "RDP" if port in PROTECTED_RDP else "VNC"
            if sessions:
                a.refusals.append(Msg("block_refuse_remote",
                                      {"name": name, "port": port, "n": sessions}))
            else:
                a.warnings.append(Msg("block_warn_remote", {"name": name, "port": port}))
    return a


def other_firewalls(system):
    """Names of ufw / firewalld when active (read-only `systemctl is-active`)."""
    found = []
    for svc in ("ufw", "firewalld"):
        rc, out = system.runner(["systemctl", "is-active", svc])
        if rc == 0 and out.strip() == "active":
            found.append(svc)
    return found


# --------------------------------------------------------- invoking user
def _default_pw(kind, value):
    import pwd
    try:
        e = pwd.getpwnam(value) if kind == "name" else pwd.getpwuid(int(value))
    except (KeyError, ValueError):
        return None
    return {"name": e.pw_name, "uid": e.pw_uid, "gid": e.pw_gid, "home": e.pw_dir}


def invoking_user(env, euid, pw):
    """The human behind the command (sudo / pkexec aware)."""
    if euid == 0:
        sudo_user, pk_uid = env.get("SUDO_USER"), env.get("PKEXEC_UID")
        ent = None
        if sudo_user and sudo_user != "root":
            ent = pw("name", sudo_user)
        elif pk_uid and pk_uid != "0":
            ent = pw("uid", pk_uid)
        if ent:
            return dict(ent, escalated=True)
    name = env.get("USER") or env.get("LOGNAME") or ("uid%d" % euid if euid else "root")
    return {"name": name, "home": env.get("HOME") or os.path.expanduser("~"),
            "uid": euid, "gid": None, "escalated": False}


# ------------------------------------------------------------ results
@dataclass
class Block:
    port: int
    proto: str
    remaining: Optional[int]         # seconds; None = until restored
    pending: bool = False            # still inside the 60 s trial window

    def as_dict(self):
        return {"port": self.port, "proto": self.proto, "remaining": self.remaining,
                "pending": self.pending}


@dataclass
class PlanResult:
    ok: bool
    ports: List[int] = field(default_factory=list)
    protos: List[str] = field(default_factory=list)
    expiry: str = DEFAULT_EXPIRY
    refusals: List[Msg] = field(default_factory=list)
    warnings: List[Msg] = field(default_factory=list)
    owners: List[dict] = field(default_factory=list)
    impact: List[Msg] = field(default_factory=list)
    notes: List[Msg] = field(default_factory=list)
    commands: List[str] = field(default_factory=list)   # [dry-run, apply, keep] as paste-able shell
    scripts: List[str] = field(default_factory=list)    # the same as raw nft scripts
    rollback: str = ROLLBACK_COMMAND
    table_exists: Optional[bool] = None

    def as_dict(self):
        d = dict(self.__dict__)
        for k in ("refusals", "warnings", "impact", "notes"):
            d[k] = [m.as_dict() for m in d[k]]
        return d


@dataclass
class Result:
    ok: bool
    code: int = 0        # CLI exit code: 0 ok, 1 failed, 2 refused/cancelled, 3 no nft, 4 not root
    msgs: List[Msg] = field(default_factory=list)
    plan: Optional[PlanResult] = None
    deadline: Optional[float] = None
    ports: List[int] = field(default_factory=list)

    def as_dict(self):
        return {"ok": self.ok, "code": self.code, "msgs": [m.as_dict() for m in self.msgs],
                "deadline": self.deadline, "ports": self.ports}


def _plist(ports_):
    return ", ".join(str(p) for p in ports_)


# ----------------------------------------------------------------- guard
class Guard:
    """All firewall-guard logic. Every dependency is injected (system, backend, euid, pw)."""

    def __init__(self, system, cfg, backend=None, geteuid=None, pw=None, chown=None):
        self.system = system
        self.cfg = cfg
        self.backend = backend or RealNft(system.which)
        self.geteuid = geteuid or os.geteuid
        self.user = invoking_user(system.env, self.geteuid(), pw or _default_pw)
        env = system.env
        self._owner = None
        if self.user["escalated"]:      # log in the HUMAN's home, not /root, and give it back to them
            env = {"HOME": self.user["home"]}
            self._owner = (self.user["uid"], self.user["gid"])
            self.cfg = config.load(paths.config_path(env))      # their protected_ports, not root's
        self._chown = chown or os.chown
        self.log = ChangeLog(paths.firewall_log_path(env), system.now, self.user["name"],
                             self._owner, self._chown)
        self.pending_path = paths.firewall_pending_path(env)

    # ---- helpers
    def is_root(self):
        return self.geteuid() == 0

    def available(self):
        return self.backend.available()

    def ready(self, cmd="netscope block ..."):
        """None when nft exists and we are root; otherwise the failure Result (not logged)."""
        if not self.available():
            return Result(False, 3, [Msg("block_unavailable")])
        if not self.is_root():
            return Result(False, 4, [Msg("block_need_root", {"cmd": cmd})])
        return None

    def _log(self, action, result, detail="", ports=None, commands=None):
        return self.log.append(action, result, detail, ports, commands)

    def _refuse_not_ready(self, action, pre, ports=None):
        self._log(action, "not-root" if pre.code == 4 else "nft-missing",
                  "\n".join(m.render("en") for m in pre.msgs), ports)
        return pre

    # ---- pending trial-window records
    def _load_pending(self):
        try:
            with open(self.pending_path, "r", encoding="utf-8") as f:
                return [e for e in json.load(f).get("entries", []) if isinstance(e, dict)]
        except (OSError, ValueError, AttributeError):
            return []

    def _save_pending(self, entries):
        try:
            _mkdirs_owned(os.path.dirname(self.pending_path), self._owner, self._chown)
            with open(self.pending_path, "w", encoding="utf-8") as f:
                json.dump({"entries": entries}, f, indent=2)
                f.write("\n")
            if self._owner:
                try:
                    self._chown(self.pending_path, self._owner[0], self._owner[1])
                except OSError:
                    pass
            return True
        except OSError:
            return False

    # ---- kernel state
    def _table(self):
        """-> (status, parsed|None, err); status: ok | absent | denied | error | foreign."""
        lst = self.backend.list_table()
        if lst.status != "ok":
            return lst.status, None, lst.err
        try:
            parsed = parse_listing(lst.text)
        except (ValueError, AttributeError):
            return "error", None, "unparseable nft output"
        return ("ok" if looks_like_ours(parsed) else "foreign"), parsed, ""

    def state(self):
        """Snapshot for `block list` and the GUI banner; active is None when unknowable
        (not root / nft missing). Also logs trial windows that the kernel already reverted."""
        st = {"available": self.available(), "root": self.is_root(), "status": "unavailable",
              "blocks": [], "active": None, "count": 0, "banner": None, "error": ""}
        if not st["available"]:
            return st
        status, parsed, err = self._table()
        st["status"], st["error"] = status, err.strip()
        if status in ("denied", "error", "foreign"):
            return st
        kernel = {}
        for proto, name in SETS.items():
            for port, rem in (parsed["sets"].get(name, {}) if parsed else {}).items():
                kernel[(proto, port)] = rem
        now = self.system.now()
        pending = self._load_pending()
        live = [e for e in pending if (e.get("proto"), e.get("port")) in kernel
                and now <= e.get("deadline", 0) + 2]
        gone = [e for e in pending if (e.get("proto"), e.get("port")) not in kernel]
        if len(live) != len(pending) and self.is_root():
            for e in gone:
                self._log("auto-revert", "reverted-by-kernel",
                          "trial window of %s/%s was not confirmed; the kernel removed the block"
                          % (e.get("port"), e.get("proto")), [e.get("port")])
            self._save_pending(live)
        pend = {(e["proto"], e["port"]) for e in live}
        st["blocks"] = sorted((Block(port, proto, rem, (proto, port) in pend)
                               for (proto, port), rem in kernel.items()),
                              key=lambda b: (b.port, b.proto))
        st["count"] = len({b.port for b in st["blocks"]})
        st["active"] = bool(st["blocks"])
        if st["active"]:
            st["banner"] = Msg("block_active_banner", {"n": st["count"]})
        return st

    # ---- plan
    def plan(self, tokens, proto="both", expiry=DEFAULT_EXPIRY):
        try:
            port_list = parse_ports(tokens)
            protos = protos_for(proto)
            expiry_name, expiry_sec = parse_expiry(expiry)
        except BlockError as e:
            return PlanResult(False, refusals=[e.msg])
        p = PlanResult(True, port_list, protos, expiry_name)
        listeners, denied = ports_mod.scan(self.system)
        a = assess(self.system, self.cfg, port_list, listeners)
        p.refusals += a.refusals
        p.warnings += a.warnings
        for port in port_list:
            ls = [l for l in listeners if l.port == port and l.proto.rstrip("6") in protos]
            if not ls:
                p.owners.append({"port": port, "proto": None, "addr": None, "process": "",
                                 "pid": None, "exposure": None})
                p.warnings.append(Msg("block_warn_nolistener", {"port": port}))
            for l in ls:
                p.owners.append({"port": port, "proto": l.proto, "addr": l.addr,
                                 "process": l.process, "pid": l.pid, "exposure": l.exposure})
            if ls and all(l.exposure == "local" for l in ls):
                p.warnings.append(Msg("block_warn_loopback_only", {"port": port}))
        if denied:
            p.notes.append(Msg("ports_need_root", {"n": denied}))
        if not self.available():
            p.notes.append(Msg("block_unavailable"))
        elif not self.is_root():
            p.notes.append(Msg("block_plan_unprivileged"))
        else:
            status, parsed, err = self._table()
            if status == "foreign":
                p.refusals.append(Msg("block_table_foreign"))
            elif status in ("denied", "error"):
                p.notes.append(Msg("block_state_unknown", {"error": err.strip()[:200]}))
            else:
                p.table_exists = status == "ok"
                if p.table_exists:
                    for pr in protos:
                        for port in port_list:
                            if port in parsed["sets"].get(SETS[pr], {}):
                                p.refusals.append(Msg("block_err_already",
                                                      {"port": port, "proto": pr.upper()}))
        for svc in other_firewalls(self.system):
            p.warnings.append(Msg("block_warn_other_fw", {"name": svc}))
        pl = "TCP and UDP" if len(protos) == 2 else protos[0].upper()
        p.impact = [Msg("block_impact", {"protos": pl, "port": port}) for port in port_list]
        p.impact.append(Msg("block_impact_forever") if expiry_sec is None
                        else Msg("block_impact_expiry", {"expiry": expiry_name}))
        p.impact.append(Msg("block_impact_trial", {"sec": WINDOW_SECONDS}))
        script = build_apply_script(port_list, protos, bool(p.table_exists))
        keep = build_keep_script([(pr, pt) for pr in protos for pt in port_list], expiry_sec)
        p.scripts = [script, script, keep]
        p.commands = [render_command(script, True), render_command(script), render_command(keep)]
        p.ok = not p.refusals
        return p

    # ---- apply
    def apply(self, tokens, proto="both", expiry=DEFAULT_EXPIRY, typed_ports=None,
              forever_sentence=None, assume_yes=False, lang="en"):
        raw = [str(t) for t in (tokens or [])]
        logged_ports = [int(t) for t in raw if re.fullmatch(r"[0-9]{1,5}", t)]
        pre = self.ready("netscope block apply " + " ".join(raw))
        if pre:
            return self._refuse_not_ready("apply", pre, logged_ports)
        plan = self.plan(raw, proto, expiry)
        if not plan.ok:
            self._log("apply", "refused", "\n".join(m.render("en") for m in plan.refusals), logged_ports)
            return Result(False, 2, plan.refusals, plan)
        ports_ = plan.ports
        expiry_sec = EXPIRIES[plan.expiry]
        # --yes skips only the typed port confirmation. Ranges / "all" were refused by the parser.
        if not assume_yes:
            typed = set(re.split(r"[\s,]+", (typed_ports or "").strip())) - {""}
            if typed != {str(p) for p in ports_}:
                self._log("apply", "cancelled", "port confirmation missing or different", ports_)
                return Result(False, 2, [Msg("block_cancelled")], plan)
        if expiry_sec is None:          # never skippable, not even with --yes
            accepted = {i18n.t(FOREVER_KEY, l).lower() for l in i18n.TABLES}
            if (forever_sentence or "").strip().lower() not in accepted:
                self._log("apply", "cancelled", "'until I restore' sentence missing or different", ports_)
                return Result(False, 2, [Msg("block_cancelled")], plan)
        if not self.log.writable():     # nothing may be hidden: no log, no change
            return Result(False, 1, [Msg("block_log_unwritable", {"path": self.log.path})], plan)
        script = plan.scripts[0]
        chk = self.backend.run(script, check_only=True)
        if not chk.ok:
            return self._fail("apply", chk, plan, ports_, "block_dryrun_failed", plan.commands[:1])
        res = self.backend.run(script)
        if not res.ok:
            return self._fail("apply", res, plan, ports_, "block_apply_failed", plan.commands[:2])
        now = self.system.now()
        deadline = now + WINDOW_SECONDS
        keys = {(pr, pt) for pr in plan.protos for pt in ports_}
        entries = [e for e in self._load_pending() if (e.get("proto"), e.get("port")) not in keys]
        entries += [{"port": pt, "proto": pr, "expiry": plan.expiry, "applied_at": now,
                     "deadline": deadline} for pr, pt in sorted(keys)]
        self._save_pending(entries)
        self._log("apply", "ok", "trial window %d s: the kernel reverts it unless kept (chosen "
                  "expiry: %s)" % (WINDOW_SECONDS, plan.expiry), ports_, plan.commands[:2])
        return Result(True, 0, [Msg("block_applied", {"ports": _plist(ports_),
                                                      "protos": "+".join(plan.protos),
                                                      "sec": WINDOW_SECONDS})],
                      plan, deadline, ports_)

    def _fail(self, action, res, plan, ports_, key, commands):
        err = (res.err or res.out or "rc=%d" % res.rc).strip()
        if res.denied:
            self._log(action, "not-root", err, ports_, commands)
            return Result(False, 4, [Msg("block_need_root", {"cmd": "netscope block " + action})], plan)
        self._log(action, "failed", err, ports_, commands)
        return Result(False, 1, [Msg(key, {"error": err[:500]})], plan)

    # ---- keep (end of the trial window)
    def keep(self, tokens=None, expiry=None):
        pre = self.ready("netscope block keep")
        if pre:
            return self._refuse_not_ready("keep", pre)
        try:
            want = parse_ports(tokens) if tokens else None
            override = parse_expiry(expiry)[0] if expiry else None
        except BlockError as e:
            self._log("keep", "refused", e.msg.render("en"))
            return Result(False, 2, [e.msg])
        st = self.state()
        if st["status"] == "denied":
            self._log("keep", "not-root", st["error"])
            return Result(False, 4, [Msg("block_need_root", {"cmd": "netscope block keep"})])
        pend = [b for b in st["blocks"] if b.pending and (want is None or b.port in want)]
        if not pend:
            self._log("keep", "nothing-pending", "no block is inside its trial window")
            return Result(False, 1, [Msg("block_keep_none")])
        records = {(e["proto"], e["port"]): e for e in self._load_pending()}
        groups = {}
        for b in pend:
            name = override or records.get((b.proto, b.port), {}).get("expiry", DEFAULT_EXPIRY)
            groups.setdefault(name, []).append((b.proto, b.port))
        msgs, done = [], set()
        for name, entries in sorted(groups.items()):
            script = build_keep_script(entries, EXPIRIES[name])
            cmd = render_command(script)
            ports_ = sorted({p for _pr, p in entries})
            chk = self.backend.run(script, check_only=True)
            res = chk if not chk.ok else self.backend.run(script)
            if not res.ok:
                err = res.err.strip()
                self._log("keep", "not-root" if res.denied else "failed", err, ports_, [cmd])
                if res.denied:
                    return Result(False, 4, [Msg("block_need_root", {"cmd": "netscope block keep"})])
                return Result(False, 1, [Msg("block_keep_failed", {"error": err[:500]})])
            self._log("keep", "ok", "extended to " + name, ports_, [cmd])
            msgs.append(Msg("block_kept", {"ports": _plist(ports_), "expiry": name}))
            done.update(entries)
        self._save_pending([e for e in self._load_pending()
                            if (e.get("proto"), e.get("port")) not in done])
        return Result(True, 0, msgs, ports=sorted({p for _pr, p in done}))

    # ---- restore
    def restore(self, token=None, all_=False):
        action = "restore --all" if all_ else "restore"
        pre = self.ready("netscope block " + action + ("" if all_ else " " + str(token or "")))
        if pre:
            return self._refuse_not_ready(action, pre)
        status, parsed, err = self._table()
        if status == "denied":
            self._log(action, "not-root", err.strip())
            return Result(False, 4, [Msg("block_need_root", {"cmd": "netscope block " + action})])
        if all_:
            if status == "absent":
                self._log(action, "nothing", "table %s does not exist" % TABLE)
                return Result(True, 0, [Msg("block_restore_all_none")])
            script = build_delete_table_script()      # the manual rollback command, run for you
            return self._run_restore(action, script, None, Msg("block_restored_all"), True)
        if status in ("error", "foreign"):
            self._log(action, "failed", status)
            key = "block_table_foreign" if status == "foreign" else "block_state_unknown"
            return Result(False, 1, [Msg(key, {"error": err.strip()[:200]})])
        try:
            ports_ = parse_ports([token] if token is not None else [])
        except BlockError as e:
            self._log(action, "refused", e.msg.render("en"))
            return Result(False, 2, [e.msg])
        entries = [(pr, ports_[0]) for pr, name in SETS.items()
                   if parsed and ports_[0] in parsed["sets"].get(name, {})]
        if not entries:
            self._log(action, "nothing", "port %d is not blocked" % ports_[0], ports_)
            return Result(False, 1, [Msg("block_restore_none", {"port": ports_[0]})], ports=ports_)
        return self._run_restore(action, build_restore_script(entries), ports_,
                                 Msg("block_restored", {"ports": _plist(ports_)}), False)

    def _run_restore(self, action, script, ports_, ok_msg, everything):
        cmd = render_command(script)
        res = self.backend.run(script)
        if not res.ok:
            err = res.err.strip()
            self._log(action, "not-root" if res.denied else "failed", err, ports_, [cmd])
            if res.denied:
                return Result(False, 4, [Msg("block_need_root", {"cmd": "netscope block " + action})])
            return Result(False, 1, [Msg("block_restore_failed", {"error": err[:500]})])
        if everything:
            self._save_pending([])
        else:
            self._save_pending([e for e in self._load_pending() if e.get("port") != ports_[0]])
        self._log(action, "ok", "deleted the whole table " + TABLE if everything else "", ports_, [cmd])
        return Result(True, 0, [ok_msg], ports=ports_ or [])

    def history(self):
        return self.log.read()
