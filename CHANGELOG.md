# Changelog

## 0.1.0 - unreleased (part 1 of 3: CLI + core)

- CLI: `report`, `probe`, `usage`, `dns`, `devices [--scan]`, `ports`, `monitor`,
  `export --csv`, `purge`, `config`; `--lang es|en`, `--json`.
- Probes: TCP-connect and optional `ping` latency, loss, min/avg/max/jitter, up/down with
  consecutive-failure threshold, gateway/ISP/healthy diagnosis.
- Usage: `/proc/net/dev` deltas in SQLite (hour/day/month), counter wrap/reset handling.
- DNS: hand-written UDP DNS client/parser; resolver timing and consistency checks.
- Devices: passive ARP / `ip neigh` tracking, partial OUI list, new-device alert, optional
  guarded active sweep (RFC1918 only, max /22, rate limited, off by default).
- Ports: `/proc/net/{tcp,tcp6,udp,udp6}` parsing, process lookup, exposed/local, new-port alert.
- Alerts: rules, cooldown/dedup, terminal + local log + `notify-send`.
- Not included yet: GUI, firewall / port blocking (later parts).
- License: MIT, Copyright (c) 2026 Anthony Atencio / Elementx Corporation.
