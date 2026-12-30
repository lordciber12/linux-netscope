# Changelog

## 0.3.0 - unreleased (part 3A of 3: GUI)

- `netscope gui`: tkinter window with a dark theme (bg `#0d1117`, panels `#161b22`, cyan/green/red/purple
  accents). Tabs: Dashboard (plain-language internet-vs-LAN diagnosis, latency line chart with red
  loss markers on a Canvas, current rate), Data usage (stacked bar chart per hour/day/month), DNS,
  Devices (rename, mark known, optional private-subnet scan with confirmation), Ports (exposed vs
  local, owning process, "plan a block"), Alerts, Firewall guard (+ History of `firewall-changes.log`).
- Firewall guard in the GUI: plan -> impact text -> confirmation checkbox -> Apply -> 60 s
  keep/revert countdown. A persistent RED banner shows while any block is active and a
  "Restore all" button is always visible. The GUI never escalates silently: it shows the exact
  command and runs `pkexec` only after the explicit confirmation (checkbox + button, or a dialog
  that prints the command); otherwise it tells you to run the printed `sudo` command.
  "Until I restore" stays terminal-only.
- ES/EN switch inside the GUI (`gui_*` strings, parity tested). Clear message if tkinter or a
  display is missing (exit code 1); the terminal commands keep working.
- Background sampling runs in a worker thread and talks to the UI only through queues.
- New modules: `charts.py` (pure chart geometry), `gui_model.py` (pure logic, no tkinter), `gui.py`.
- Tests: chart geometry, GUI model/banner/countdown/privilege guard/worker, i18n parity incl. GUI
  keys, GUI wiring against a fake tkinter.
- NOT verified: the window was never rendered in the development sandbox (no tkinter, no
  display), and `pkexec`/real nftables were not exercised there.

## 0.2.0 - unreleased (part 2 of 3: Firewall guard)

- `netscope block plan|apply|keep|list|restore|history`: visible, reversible, user-initiated
  inbound port blocks with nftables (see `docs/firewall-guard.md`).
- One dedicated table `inet netscope`; blocked ports are set elements with a per-element
  `timeout`, so the kernel enforces expiry. Never `flush ruleset`, never other tables/chains;
  every nft statement is validated against an allow-list before it is sent.
- Expiry 5m / 15m (default) / 1h / 24h / until restored (extra typed sentence). `nft -c`
  dry-run first, then a 60-second keep-or-revert window (`block keep`).
- Hard refusals (no override): established sshd session, `SSH_CONNECTION`/`SSH_CLIENT` port,
  `protected_ports` (config), only-resolver DNS 53, DHCP client UDP 68, RDP/VNC with an
  established session; port 0, ranges, "all", >20 ports, invalid ports. Warns about
  ufw/firewalld; needs root (never escalates itself); disabled with a message without `nft`.
- Append-only change log `~/.local/state/netscope/firewall-changes.log`, also on failures/refusals.
- `src/netscope/block_model.py`: GUI-ready model (no tkinter) for Part 3.
- New config key `protected_ports`; new ES/EN strings (parity tested).
- Verification: unit tests with a fake nft backend and fake /proc; generated rulesets checked
  with `nft -c` when `nft` is installed. NOT verified: applying to a real nftables, real lockout
  recovery.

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
