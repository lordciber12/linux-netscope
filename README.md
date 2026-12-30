# NetScope

Monitor gratuito de red LAN e internet para Linux / Free Linux LAN & internet monitor.
Python 3.9+ (solo biblioteca estándar / standard library only). MIT. Sin telemetría / No telemetry.

> **Estado / Status:** parte 1 de 3 (CLI + núcleo). Sin interfaz gráfica ni firewall todavía /
> Part 1 of 3 (CLI + core). No GUI and no firewall yet.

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

### Limitaciones
- **No es un sniffer de paquetes.** No captura ni inspecciona tráfico.
- **Sin ancho de banda por proceso:** el consumo es por interfaz (`/proc/net/dev`).
- Para ver el proceso de cada puerto de otros usuarios hace falta **root**; sin root se muestra `?`.
- La vista de dispositivos es pasiva: solo ve vecinos ya presentes en la tabla ARP/neighbour de esta máquina. La lista de fabricantes (OUI) es **un subconjunto pequeño y parcial**, sin verificar contra el registro IEEE.
- Con TCP, una conexión rechazada cuenta como "arriba" (el host respondió). Para nombres de host el tiempo incluye la resolución DNS.
- **Solo probado en sandbox** (ver CHANGELOG / PR): no se ha verificado en una LAN real ni con un proveedor real.
- Sin GUI ni firewall en esta parte.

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

### Limitations
- **Not a packet sniffer.** It does not capture or inspect traffic.
- **No per-process bandwidth:** usage is per interface (`/proc/net/dev`).
- Process names for other users' ports need **root**; without root they show as `?`.
- The device view is passive: it only sees neighbours already in this machine's ARP/neighbour table. The vendor (OUI) list is a **small, partial subset**, not checked against the IEEE registry.
- With TCP probes a refused connection counts as "up" (the host answered). For hostnames the time includes the DNS lookup.
- **Sandbox-tested only** (see CHANGELOG / PR): not verified on a real LAN or against a real ISP.
- No GUI and no firewall in this part.

## License
MIT - Copyright (c) 2026 Anthony Atencio / Elementx Corporation
