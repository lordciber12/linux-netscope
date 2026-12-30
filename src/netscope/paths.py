"""Data locations. Only two directories are ever used (XDG aware):

* ``$XDG_DATA_HOME/netscope``  (default ``~/.local/share/netscope``)  - database, config
* ``$XDG_STATE_HOME/netscope`` (default ``~/.local/state/netscope``)  - alerts.log,
  firewall-changes.log, firewall-pending.json
"""
import os

APP = "netscope"


def _home(env):
    return env.get("HOME") or os.path.expanduser("~")


def data_dir(env=None):
    env = os.environ if env is None else env
    base = env.get("XDG_DATA_HOME")
    if not base or not os.path.isabs(base):
        base = os.path.join(_home(env), ".local", "share")
    return os.path.join(base, APP)


def state_dir(env=None):
    env = os.environ if env is None else env
    base = env.get("XDG_STATE_HOME")
    if not base or not os.path.isabs(base):
        base = os.path.join(_home(env), ".local", "state")
    return os.path.join(base, APP)


def db_path(env=None):
    return os.path.join(data_dir(env), "netscope.db")


def config_path(env=None):
    return os.path.join(data_dir(env), "config.json")


def alerts_log_path(env=None):
    return os.path.join(state_dir(env), "alerts.log")


def firewall_log_path(env=None):
    return os.path.join(state_dir(env), "firewall-changes.log")


def firewall_pending_path(env=None):
    return os.path.join(state_dir(env), "firewall-pending.json")


def ensure_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path
