# NetScope

Monitor gratuito de red LAN e internet para Linux / Free Linux LAN & internet monitor.
Python 3.9+ (solo biblioteca estándar / standard library only). MIT. Sin telemetría / No telemetry.

> **Estado / Status:** parte 3A de 3 (CLI + núcleo + guardián de firewall + interfaz gráfica tkinter) /
> Part 3A of 3 (CLI + core + Firewall guard + tkinter GUI). La interfaz aún no se ha probado dibujada en una pantalla real /
> The GUI has not yet been verified rendered on a real display.

---

## Español

### Qué hace
- **Latencia y disponibilidad** (`netscope probe`): conexión TCP temporizada (sin root) o `ping`; pérdida %, mín/prom/máx/jitter; caído/arriba tras N fallos consecutivos. Destinos: puerta de enlace (de `/proc/net/route`), 1.1.1.1, 8.8.8.8 y los nombres que añada en la configuración. Diagnóstico: puerta de enlace caída = problema de LAN/router; puerta de enlace bien y externos caídos = problema del proveedor; todo bien = sano.
- **Consumo** (`netscope usage`): deltas de `/proc/net/dev` en SQLite, totales por hora/día/mes y velocidad actual. Maneja reinicios/desbordes de contador e interfaces que aparecen o desaparecen.
- **DNS** (`netscope dns`): consulta UDP propia a cada resolutor de `/etc/resolv.conf` y al resolutor del sistema; marca lentos, fallidos o inconsistentes.
- **Dispositivos** (`netscope devices`): pasivo (`/proc/net/arp`, `ip neigh`); nombres propios, "conocido", primera/última vez visto, alerta de dispositivo nuevo desconocido. Barrido activo **opcional** con `--scan` (solo la subred privada local RFC1918, máximo /22, con límite de velocidad; desactivado por defecto).
- **Puertos** (`netscope ports`): puertos en escucha TCP/UDP (IPv4/IPv6), expuestos (0.0.0.0/::) frente a solo locales, proceso asociado si hay permiso, alerta de puerto nuevo.
- **Alertas**: terminal, registro `~/.local/state/netscope/alerts.log` y `notify-send` si está instalado. Nada sale de la máquina.
- `netscope report [--json]`, `netscope monitor` (bucle en primer plano, Ctrl+C; apto para unidad `systemd --user`, ver `contrib/netscope.service`), `netscope export --csv [--table usage|probes|devices]`, `netscope purge` (borra solo los directorios de datos de NetScope, con confirmación), `--lang es|en`.

### Instalación
```
git clone https://github.com/lordciber12/linux-netscope && cd linux-netscope
pip install --user .          # crea el comando `netscope`
# o sin instalar:
PYTHONPATH=src python3 -m netscope report
```

### Uso rápido
```
netscope report
netscope probe --count 5
netscope devices --scan --network 192.168.1.0/24    # barrido activo explícito
netscope monitor
netscope config --init       # crea ~/.local/share/netscope/config.json (hosts, umbrales, cuotas)
```
Datos: solo `~/.local/share/netscope` y `~/.local/state/netscope` (respeta `XDG_DATA_HOME` / `XDG_STATE_HOME`).

### Interfaz gráfica (`netscope gui`)
Requiere `tkinter` (Debian/Ubuntu: `sudo apt install python3-tk`) y una sesión gráfica. Pestañas: Panel (diagnóstico en lenguaje claro LAN/internet, gráfico de latencia con marcas de pérdida, velocidad actual), Consumo (barras por hora/día/mes), DNS, Dispositivos (renombrar, marcar conocido, escaneo opcional de la subred privada), Puertos, Alertas y Guardián de firewall (plan → impacto → confirmación → aplicar → cuenta atrás de 60 s para conservar/revertir, historial). Selector ES/EN en la ventana. Un **banner rojo** permanente aparece mientras haya algún bloqueo activo y el botón **Restaurar todo** está siempre visible. La interfaz **nunca escala en silencio**: muestra el comando exacto y solo usa `pkexec` tras su confirmación explícita; si no, le indica el comando `sudo` para ejecutar usted. Sin root la ventana no puede leer el estado del firewall: solo conoce los bloqueos aplicados desde ella misma (botón «Comprobar estado» para leerlo con permiso).

### Guardián de firewall (`netscope block`)
Control **visible, reversible e iniciado por usted** del nftables local. Bloquea tráfico **entrante** a puertos TCP/UDP concretos de **este equipo**.

**Alcance (léalo antes de usarlo):** solo tráfico entrante a ESTE equipo. **No** es un firewall de router/LAN, **no** filtra tráfico saliente y **no** bloquea a otros dispositivos. Toda acción puede reproducirse y deshacerse a mano.

```
netscope block plan 8080                 # no cambia nada: quién usa el puerto, impacto exacto, comandos nft, reversión
sudo netscope block apply 8080           # pide escribir el número de puerto; prueba de 60 s
sudo netscope block apply 8080 9090 --expiry 1h --proto tcp
sudo netscope block keep                 # confirma antes de que acaben los 60 s
sudo netscope block list                 # bloqueos activos y tiempo restante
sudo netscope block restore 8080         # o: restore --all (borra la tabla entera)
netscope block history                   # ~/.local/state/netscope/firewall-changes.log
```
- **Solo nftables y una única tabla propia `inet netscope`.** Nunca toca otras tablas ni cadenas, nunca ejecuta `flush ruleset`, nunca edita reglas suyas. ufw/firewalld activos se detectan y se avisa; jamás se modifican.
- **El kernel hace cumplir la caducidad:** los puertos bloqueados son elementos de un set con `timeout`; desaparecen solos aunque cierre NetScope o falle. Caducidades: 5 min / **15 min (por defecto)** / 1 h / 24 h / "hasta que restaure" (exige escribir una frase de confirmación adicional; `--yes` no la omite).
- **Flujo seguro:** `plan` → `apply` (hay que teclear el/los puerto(s); `--yes` solo con números explícitos, nunca rangos ni "all") → comprobación en seco `nft -c` → aplicación → **ventana de 60 s**: el bloqueo se crea con 60 s de vida y solo `block keep` (o responder `keep` al aviso) lo extiende a la caducidad elegida; si no, el kernel lo revierte.
- **Protección de la conexión de administración (rechazo duro, sin opción para forzarlo):** puerto(s) de sshd con sesión establecida, puerto de `SSH_CONNECTION`/`SSH_CLIENT`, puertos marcados como protegidos (`protected_ports` en la configuración), DNS 53 si es el único resolutor, cliente DHCP UDP 68, RDP 3389 / VNC 5900-5909 con sesión entrante establecida (con aviso fuerte si no la hay). También se rechazan el puerto 0, rangos, "all", más de 20 puertos y puertos inválidos.
- **Root:** hace falta `sudo`. NetScope nunca escala privilegios en silencio ni guarda contraseñas. Sin `nft` instalado la función queda desactivada con un mensaje claro; la monitorización sigue funcionando.
- **Reversión manual:** `sudo nft delete table inet netscope` quita todo.
- Detalles: [docs/firewall-guard.md](docs/firewall-guard.md).

### Limitaciones
- **No es un sniffer de paquetes.** No captura ni inspecciona tráfico.
- **Sin ancho de banda por proceso:** el consumo es por interfaz (`/proc/net/dev`).
- Para ver el proceso de cada puerto de otros usuarios hace falta **root**; sin root se muestra `?`.
- La vista de dispositivos es pasiva: solo ve vecinos ya presentes en la tabla ARP/neighbour de esta máquina. La lista de fabricantes (OUI) es **un subconjunto pequeño y parcial**, sin verificar contra el registro IEEE.
- Con TCP, una conexión rechazada cuenta como "arriba" (el host respondió). Para nombres de host el tiempo incluye la resolución DNS.
- **Solo probado en sandbox** (ver CHANGELOG / PR): no se ha verificado en una LAN real ni con un proveedor real.
- **Guardián de firewall:** solo entrante y solo este equipo; no es un firewall de router/LAN. Las reglas generadas se comprobaron con `nft -c` (sintaxis) pero **no se aplicaron contra un nftables real**, ni se probó la recuperación tras un bloqueo accidental real. Con `sudo` el entorno puede perder `SSH_CONNECTION`; la protección SSH también usa `/proc` (sesiones establecidas de sshd). Con ufw/firewalld activos, un descarte en cualquiera de las reglas bloquea el tráfico.
- Sin GUI en esta parte (el modelo listo para GUI es `src/netscope/block_model.py`).

---

## English

### What it does
- **Latency & availability** (`netscope probe`): timed TCP connect (no root) or system `ping`; loss %, min/avg/max/jitter; up/down after N consecutive failures. Targets: default gateway (from `/proc/net/route`), 1.1.1.1, 8.8.8.8 and any hostnames you add to the config. Diagnosis: gateway down = LAN/router problem; gateway up + external down = ISP/internet problem; all up = healthy.
- **Usage** (`netscope usage`): `/proc/net/dev` deltas stored in SQLite, totals per hour/day/month and current rate. Handles counter wrap/reset and interfaces appearing/disappearing.
- **DNS** (`netscope dns`): own minimal UDP DNS query against every resolver in `/etc/resolv.conf` plus the system resolver; flags slow, failing or inconsistent resolvers.
- **Devices** (`netscope devices`): passive (`/proc/net/arp`, `ip neigh`); user names, "known" flag, first/last seen, new-unknown-device alert. **Optional** active sweep with `--scan` (local private RFC1918 subnet only, max /22, rate-limited; off by default).
- **Ports** (`netscope ports`): listening TCP/UDP ports (IPv4/IPv6), exposed (0.0.0.0/::) vs local-only, owning process when permitted, new-port alert.
- **Alerts**: terminal, append-only `~/.local/state/netscope/alerts.log`, and `notify-send` if installed. Nothing leaves the machine.
- `netscope report [--json]`, `netscope monitor` (foreground loop, Ctrl+C; suitable for a `systemd --user` unit, see `contrib/netscope.service`), `netscope export --csv [--table usage|probes|devices]`, `netscope purge` (deletes only NetScope's own data dirs, after confirmation), `--lang es|en`.

### Install
```
git clone https://github.com/lordciber12/linux-netscope && cd linux-netscope
pip install --user .          # provides the `netscope` command
# or without installing:
PYTHONPATH=src python3 -m netscope report
```

### Quick usage
```
netscope report
netscope probe --count 5
netscope devices --scan --network 192.168.1.0/24    # explicit active sweep
netscope monitor
netscope config --init       # writes ~/.local/share/netscope/config.json (hosts, thresholds, quotas)
```
Data lives only in `~/.local/share/netscope` and `~/.local/state/netscope` (honours `XDG_DATA_HOME` / `XDG_STATE_HOME`).

### Tests
```
PYTHONPATH=src python3 -m unittest discover -s tests -t . -v
```

### GUI (`netscope gui`)
Needs `tkinter` (Debian/Ubuntu: `sudo apt install python3-tk`) and a graphical session; otherwise it prints a clear message and exits with code 1. Tabs: Dashboard (plain-language LAN-vs-internet diagnosis, latency line chart with loss markers, current rate), Data usage (hour/day/month bars), DNS, Devices (rename, mark known, optional private-subnet scan), Ports (exposed vs local, owning process), Alerts and Firewall guard (plan -> impact -> confirmation -> apply -> 60 s keep/revert countdown, change history). ES/EN switch in the window. A persistent **red banner** shows while any block is active and **Restore all** is always visible. The GUI **never escalates silently**: it shows the exact command and uses `pkexec` only after your explicit confirmation; otherwise it tells you to run the printed `sudo` command. Without root the window cannot read the firewall state: it only knows blocks applied from itself (use "Check firewall state" to read it with your permission). "Until I restore" blocks remain terminal-only.

### Firewall guard (`netscope block`)
A **visible, reversible, user-initiated** control of the local nftables. It blocks **inbound** traffic to specific TCP/UDP ports on **this computer**.

**Scope (read before use):** inbound traffic to THIS host only. It is **not** a router/LAN firewall, **not** outbound filtering and it does **not** block other devices. Every action can be reproduced and undone by hand.

```
netscope block plan 8080                 # changes nothing: port owner, exact impact, nft commands, rollback
sudo netscope block apply 8080           # asks you to type the port number; 60 s trial
sudo netscope block apply 8080 9090 --expiry 1h --proto tcp
sudo netscope block keep                 # confirm before the 60 s are over
sudo netscope block list                 # active blocks with remaining time
sudo netscope block restore 8080         # or: restore --all (deletes the whole table)
netscope block history                   # ~/.local/state/netscope/firewall-changes.log
```
- **nftables only, in ONE dedicated table `inet netscope`.** It never touches other tables or chains, never runs `flush ruleset`, never edits your rules. Active ufw/firewalld are detected and warned about, never modified.
- **The kernel enforces expiry:** blocked ports are elements of a set with a per-element `timeout`, so they disappear by themselves even if NetScope is closed or crashes. Expiries: 5 min / **15 min (default)** / 1 h / 24 h / "until I restore" (needs an extra typed confirmation sentence; `--yes` does not skip it).
- **Safe flow:** `plan` -> `apply` (you must type the port number(s); `--yes` only with explicit numbers, never ranges or "all") -> `nft -c` dry-run -> apply -> **60-second window**: the block is created with a 60 s timeout and only `block keep` (or answering `keep` at the prompt) extends it to the chosen expiry; otherwise the kernel reverts it.
- **Admin-connection protection (hard refusal, no override flag):** sshd port(s) with an established session, the port in `SSH_CONNECTION`/`SSH_CLIENT`, ports you mark as protected (`protected_ports` in the config), DNS 53 when it is the only resolver, DHCP client UDP 68, RDP 3389 / VNC 5900-5909 with an established inbound session (strong warning otherwise). Port 0, ranges, "all", more than 20 ports and invalid ports are also refused.
- **Root:** needs `sudo`. NetScope never escalates silently and never stores a password. Without `nft` the feature is disabled with a clear message; monitoring keeps working.
- **Manual rollback:** `sudo nft delete table inet netscope` removes everything.
- Details: [docs/firewall-guard.md](docs/firewall-guard.md).

### Limitations
- **Not a packet sniffer.** It does not capture or inspect traffic.
- **No per-process bandwidth:** usage is per interface (`/proc/net/dev`).
- Process names for other users' ports need **root**; without root they show as `?`.
- The device view is passive: it only sees neighbours already in this machine's ARP/neighbour table. The vendor (OUI) list is a **small, partial subset**, not checked against the IEEE registry.
- With TCP probes a refused connection counts as "up" (the host answered). For hostnames the time includes the DNS lookup.
- **Sandbox-tested only** (see CHANGELOG / PR): not verified on a real LAN or against a real ISP.
- **Firewall guard:** inbound only and this host only; not a router/LAN firewall. Generated rulesets were syntax-checked with `nft -c` but **never applied to a real nftables**, and recovery from a real accidental lockout was not tested. Under `sudo` the environment may lose `SSH_CONNECTION`; SSH protection also uses `/proc` (established sshd sessions). With ufw/firewalld active, a drop in either rule set blocks the traffic.
- No GUI in this part (the GUI-ready model is `src/netscope/block_model.py`).

## License
MIT - Copyright (c) 2026 Anthony Atencio / Elementx Corporation
