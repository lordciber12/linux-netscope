# Firewall guard (`netscope block`)

## Scope
Inbound traffic to **this computer** only. It is **not** a router/LAN firewall, it does **not**
filter outbound traffic and it does **not** block other devices. Every action can be reproduced
and undone by hand. / Solo tráfico entrante a **este equipo**; no es un firewall de router/LAN,
no filtra tráfico saliente y no bloquea a otros dispositivos. Toda acción se puede reproducir y
deshacer a mano.

## What is created
Only this (shown by `netscope block plan`, exactly as it is run):

```
add table inet netscope
add set inet netscope blocked_tcp { type inet_service; flags timeout; }
add set inet netscope blocked_udp { type inet_service; flags timeout; }
add chain inet netscope input { type filter hook input priority -10; policy accept; }
add rule inet netscope input iifname != "lo" tcp dport @blocked_tcp counter drop
add rule inet netscope input iifname != "lo" udp dport @blocked_udp counter drop
add element inet netscope blocked_tcp { 8080 timeout 60s }
```

* Loopback (`iifname "lo"`) is never matched: use from this machine is not affected.
  Outbound traffic is not touched (input hook only).
* The chain has priority -10 and policy `accept`: it only drops listed ports; other
  firewalls (ufw, firewalld, your own nftables tables) keep working and are never modified. A
  drop in any of them blocks the traffic.
* Nothing else is ever sent to `nft`: `netscope.blocker.validate_script` rejects any statement
  that is not one of these exact shapes (no `flush ruleset`, no other table).

## Flow
1. `netscope block plan PORT...` - read-only. Prints the process owning each port, the impact,
   warnings/refusals, the three exact commands (dry-run, apply, keep) and the rollback.
2. `sudo netscope block apply PORT... [--proto tcp|udp|both] [--expiry 5m|15m|1h|24h|forever]`
   - you must type the port number(s) (`--yes` skips only that, and only for explicit ports);
   - `forever` ("until I restore") also needs a typed sentence (never skipped by `--yes`);
   - `nft -c -f -` dry-run, then `nft -f -`;
   - elements are created with a **60 s** timeout (trial window).
3. Inside the 60 s: type `keep` at the prompt or run `sudo netscope block keep` (the element is
   deleted and re-added in one atomic nft transaction with the chosen timeout). Otherwise the
   kernel removes it. `--no-wait` skips the prompt.
4. `sudo netscope block list` shows each block with the remaining time (`TRIAL` while in the window).
5. `sudo netscope block restore PORT` or `restore --all` (= `sudo nft delete table inet netscope`).
6. `netscope block history` prints `~/.local/state/netscope/firewall-changes.log`.

Exit codes: 0 ok, 1 failed, 2 refused/cancelled, 3 `nft` missing, 4 root required.

## Refusals (no override flag exists)
| Situation | Rule |
|---|---|
| SSH | sshd listener port, or any port with an established socket owned by sshd, or 22, when an established session exists on it; any port in `SSH_CONNECTION` / `SSH_CLIENT` |
| Protected | any port in `protected_ports` of `~/.local/share/netscope/config.json` |
| DNS | port 53 when `/etc/resolv.conf` has a single, loopback nameserver (otherwise warning) |
| DHCP | UDP 68 |
| Remote desktop | RDP 3389, VNC 5900-5909 with an established session (otherwise strong warning) |
| Input | port 0, ranges/lists, "all", more than 20 ports, invalid ports, already-blocked ports |

## Privileges
Changing the firewall needs root. NetScope never escalates by itself and never stores a
password; run it with `sudo`. When started through `sudo`/`pkexec` the log is written to the
home of the invoking user (not `/root`) and handed back to them. The future GUI may only
*build* the exact `pkexec` command (`block_model.privileged_command`) and show it for
confirmation.

## Log format
```
[2026-01-01T12:00:00+0000] user=alice action=apply result=ok ports=8080
    note: trial window 60 s: the kernel reverts it unless kept (chosen expiry: 15m)
    sudo nft -f - <<'EOF'
    ...
    EOF
```
Results: `ok`, `refused`, `cancelled`, `failed`, `not-root`, `nft-missing`, `nothing`,
`nothing-pending`, `reverted-by-kernel` (a trial window that expired; recorded the next time
NetScope looks, the removal itself was done by the kernel).

If the log cannot be written, nothing is changed ("nothing hidden").

## Limitations
* Verified in a sandbox with a fake nft backend and `nft -c` syntax checks only. **Not** verified
  by applying rules to a real nftables, nor by recovering from a real accidental lockout.
* Blocking is by destination port, tcp/udp, on every non-loopback interface; no address filters.
* `sudo` may strip `SSH_CONNECTION`; the SSH protection therefore also uses established sshd
  sockets from `/proc` (needs root to see sshd's sockets, which `block apply` always has).
* Blocks live in the kernel until they expire; reboot clears them (nothing is persisted).
* Docker/Kubernetes published ports are usually forwarded (forward hook), not delivered to the
  input hook, so this feature will not block them.
