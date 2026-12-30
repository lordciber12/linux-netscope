# Prior art / Related tools

Research notes behind the comparison table in the README. They summarise the projects' public descriptions; they are **not a benchmark**. NetScope was not tested head-to-head with any of them, and features change, so check each project. Where another tool is better, we say so.

| Tool | Source | What it is | Better than NetScope at | How NetScope differs |
|---|---|---|---|---|
| Uptime Kuma | https://github.com/louislam/uptime-kuma | Self-hosted web monitor of service uptime (HTTP, TCP, ping, DNS ...) with status pages and many notification providers. | Service monitoring; external notifications; multi-user web UI. | No server; desktop; alerts never leave the machine; adds LAN/ports/firewall views. |
| SmokePing | https://oss.oetiker.ch/smokeping/ | Latency and packet-loss measurement with RRDtool graphs of latency distribution. | Long-term latency history; many probe types. | No web server/RRD; short-term view tied to a LAN-vs-internet diagnosis. |
| ntopng | https://www.ntop.org/ | Web traffic analysis: hosts, flows, protocols, deep packet inspection. | **Deep traffic analysis**, per-flow/host/protocol visibility. | NetScope is not a packet sniffer; no per-flow or per-process bandwidth. |
| Netdata | https://github.com/netdata/netdata | Real-time per-second monitoring of systems and applications with a large collector catalogue. | Server/application metrics, real-time depth. | Narrower scope: network-focused, nothing to deploy, plain-language diagnosis. |
| LibreNMS (Zabbix is in the same class) | https://github.com/librenms/librenms | SNMP-based auto-discovering network monitoring system. | **SNMP fleets**, switches/routers, history, enterprise alerting. | One host and its LAN; no SNMP; no database server. |
| Pi-hole / AdGuard Home | https://pi-hole.net , https://github.com/AdguardTeam/AdGuardHome | Network-wide DNS sinkholes (ad/tracker blocking, query logs). | Filtering DNS for the whole network. | NetScope only measures resolvers; it does not resolve or filter for others. |
| NetAlertX / WatchYourLAN | https://github.com/jokob-sk/NetAlertX , https://github.com/aceberg/WatchYourLAN | LAN device presence / new-device detection with notifications, usually in Docker. | Notification integrations; always-on scanning. | New-device alert is one view among six; passive by default; local alerts only. |
| Nmap / Angry IP Scanner | https://nmap.org , https://angryip.org | Network and port scanners. | Scanning depth (OS/service detection, scripts). | NetScope's optional sweep is minimal, private-subnet only, rate-limited. |
| Gufw / UFW | https://gufw.org | Gufw is a GTK front-end for UFW, the Uncomplicated Firewall. | Persistent rule management and profiles. | NetScope makes temporary inbound blocks the kernel removes by itself. |
| OpenSnitch | https://github.com/evilsocket/opensnitch | Interactive per-application outbound firewall for Linux. | **Per-application outbound** control. | Inbound only, per port, this host only. |
| vnStat | https://humdi.net/vnstat/ | Lightweight console traffic monitor with per-interface history. | Long retention of per-interface usage; tiny footprint. | Usage is one view among six, with quotas and local alerts. |
| nftables | https://wiki.nftables.org | The Linux packet-filtering framework NetScope drives. | - | NetScope uses one dedicated table and a set with per-element `timeout` (see the wiki's pages on sets and timeouts). |

## Design principle from practice: timed rollback
Remote-administration practice for risky network changes is a **timed rollback**: apply the change, wait for the operator to confirm, and revert automatically if no confirmation arrives (the "commit confirmed" idea in router operating systems is the classic example). NetScope applies that best practice to its firewall guard, with two refinements:

1. **Kernel-enforced expiry.** The revert is not a userspace timer that can die with the process; the blocked port is an nftables set element with a `timeout`, so the kernel removes it.
2. **Lockout prevention before the timer.** Ports that would cut your own admin connection (SSH session, protected ports, ...) are refused up front instead of relying only on the rollback.

Everything is written to a visible history. See [firewall-guard.md](firewall-guard.md).

## Honest limits of this research
- Summarised from public project pages; versions and features move.
- NetScope was **sandbox-tested only**; no comparative testing on real networks was done.
- Not being listed here does not mean a tool is worse or absent: many others exist.

## Differentiator in one sentence
One zero-dependency desktop app that combines latency, usage, DNS, devices, ports and a firewall guard, explains "internet vs LAN" in plain language, keeps alerts strictly local, and makes risky firewall changes self-expiring (kernel), lockout-protected and fully logged.
