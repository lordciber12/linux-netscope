"""GUI-ready model of the Firewall guard (no tkinter, no printing, no prompts).

A GUI (Part 3) owns the dialogs; this class owns the rules. Every method returns plain data
(PlanResult / Result / dicts) whose messages are i18n keys (``Msg``), so the view can render
them in any language.

The GUI never gets root silently: :func:`privileged_command` only BUILDS the exact argv a
user-confirmed dialog may hand to ``pkexec``. This module never runs it and never stores a
password.
"""
import sys

from . import blocker, i18n
from .blocker import Msg


def privileged_command(action, ports=(), expiry=blocker.DEFAULT_EXPIRY, proto="both",
                       python=None, all_=False):
    """Exact argv for ``pkexec`` AFTER the user confirmed in the GUI (shown to them verbatim).

    ``--yes`` is used because the GUI already collected the typed port confirmation; it still
    only accepts explicit port numbers, and "until I restore" can never be confirmed this way.
    """
    base = ["pkexec", python or sys.executable, "-m", "netscope", "block"]
    ports = [str(p) for p in ports]
    if action == "apply":
        if expiry == "forever":
            raise ValueError("'until I restore' needs the typed sentence; use the terminal")
        return base + ["apply", "--yes", "--proto", proto, "--expiry", expiry] + ports
    if action == "keep":
        return base + ["keep"] + ports
    if action == "restore":
        return base + (["restore", "--all"] if all_ else ["restore"] + ports)
    raise ValueError("unknown action: %s" % action)


class BlockModel:
    def __init__(self, system, cfg, backend=None, geteuid=None, pw=None, chown=None):
        self.guard = blocker.Guard(system, cfg, backend, geteuid, pw, chown)

    # thin on purpose: the rules live in blocker.Guard
    def plan(self, ports, proto="both", expiry=blocker.DEFAULT_EXPIRY):
        return self.guard.plan(ports, proto, expiry)

    def apply(self, ports, proto="both", expiry=blocker.DEFAULT_EXPIRY, typed_ports=None,
              forever_sentence=None, assume_yes=False, lang="en"):
        return self.guard.apply(ports, proto, expiry, typed_ports, forever_sentence,
                                assume_yes, lang)

    def keep(self, ports=None, expiry=None):
        return self.guard.keep(ports, expiry)

    def restore(self, port=None, all_=False):
        return self.guard.restore(port, all_)

    def history(self):
        return self.guard.history()

    @property
    def state(self):
        """dict: available, root, status, blocks [Block], active (True/False/None=unknown),
        count, banner (Msg or None), pending (blocks still inside the 60 s trial window)."""
        st = self.guard.state()
        st["pending"] = [b for b in st["blocks"] if b.pending]
        return st

    def banner(self, lang="en"):
        """Text for the "blocks active" banner, or '' when nothing is blocked / unknown."""
        b = self.state["banner"]
        return b.render(lang) if b else ""

    @staticmethod
    def expiry_choices():
        return dict(blocker.EXPIRIES)

    @staticmethod
    def forever_sentence(lang="en"):
        return i18n.t(blocker.FOREVER_KEY, lang)
