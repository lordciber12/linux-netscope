"""User configuration (JSON, in the data dir). All keys optional."""
import copy
import json
import os

DEFAULTS = {
    # extra hostnames/IPs to probe besides gateway, 1.1.1.1 and 8.8.8.8
    "hosts": [],
    "external_ips": ["1.1.1.1", "8.8.8.8"],
    "probe_ports": [443, 80, 53],
    "probe_method": "tcp",          # tcp | ping | auto
    "probe_count": 4,
    "probe_timeout": 2.0,
    "down_after_failures": 3,
    "loss_alert_pct": 20.0,
    "latency_alert_ms": 250.0,
    "dns_names": ["example.com"],
    "dns_slow_ms": 300.0,
    "dns_timeout": 2.0,
    "daily_quota_bytes": 0,         # 0 = disabled
    "monthly_quota_bytes": 0,
    "active_scan": False,           # active LAN sweep: off unless explicitly enabled
    "scan_rate_per_sec": 20,
    "alert_cooldown_sec": 900,
    "monitor_interval_sec": 30,
    "monitor_dns_every": 10,        # every N monitor cycles
    "monitor_devices_every": 2,
    "monitor_ports_every": 2,
    "notify": True,
    # Firewall guard: ports NetScope must never block (extra to the built-in protections)
    "protected_ports": [],
}


def _compatible(default, value):
    if isinstance(default, bool):
        return isinstance(value, bool)
    if isinstance(default, (int, float)):
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return isinstance(value, type(default))


def load(path):
    cfg = copy.deepcopy(DEFAULTS)
    try:
        with open(path, "r") as f:
            user = json.load(f)
        if isinstance(user, dict):
            for k, v in user.items():
                if k in DEFAULTS and _compatible(DEFAULTS[k], v):
                    cfg[k] = v
    except (OSError, ValueError):
        pass
    return cfg


def write_default(path):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    if os.path.exists(path):
        return False
    with open(path, "w") as f:
        json.dump(DEFAULTS, f, indent=2, sort_keys=True)
        f.write("\n")
    return True
