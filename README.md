<p align="center"><img src="assets/banner.svg" alt="NetScope" width="100%"></p>

<p align="center">
<img src="https://img.shields.io/badge/license-MIT-22d3ee" alt="MIT">
<img src="https://img.shields.io/badge/python-3.9%2B-3fb950" alt="Python 3.9+">
<img src="https://img.shields.io/badge/dependencies-none%20(stdlib)-3fb950" alt="stdlib only">
<img src="https://img.shields.io/badge/telemetry-none-22d3ee" alt="no telemetry">
<img src="https://img.shields.io/badge/platform-Linux-a371f7" alt="Linux">
<img src="https://img.shields.io/badge/status-sandbox--tested%20only-d29922" alt="sandbox-tested only">
</p>

<p align="center"><a href="#es">Español</a> · <a href="#en">English</a></p>

> **Estado honesto / Honest status:** probado **solo en un sandbox** (no en redes, nftables ni escritorios reales; la interfaz gráfica **nunca se ha dibujado**). /
> Tested **in a sandbox only** (not on real networks, real nftables or a real desktop; the GUI has **never been rendered**). See [Limitaciones](#es-limits) / [Limitations](#en-limits).

---

<a id="es"></a>

# Español

**NetScope** es un monitor de red para Linux en una sola aplicación de escritorio sin dependencias (solo la biblioteca estándar de Python 3.9+): latencia y caídas, consumo, DNS, dispositivos de la LAN, puertos en escucha y alertas, con un diagnóstico en lenguaje claro de **«¿es mi internet o mi red local?»**, alertas estrictamente locales y un **guardián de firewall** reversible. Sin telemetría. MIT.

Contenido: [Descargar](#es-download) · [Funciones](#es-features) · [Uso](#es-usage) · [Interfaz](#es-gui) · [Guardián de firewall](#es-firewall) · [Por qué NetScope](#es-why) · [Limitaciones](#es-limits) · [Privacidad](#es-privacy) · [Uso responsable](#es-responsible) · [Apoya el proyecto](#es-support) · [Contribuir](#es-contribute)

### Ilustraciones (NO son capturas de pantalla)
Las imágenes siguientes son **ilustraciones/maquetas dibujadas por un script** ([`scripts/make_assets.py`](scripts/make_assets.py)). **No son capturas de pantalla:** la interfaz gráfica todavía no se ha dibujado (en el sandbox de desarrollo no había tkinter ni pantalla). Cada imagen lo indica en su pie. Lo que vea realmente puede diferir.

| Panel | Guardián de firewall |
|---|---|
| ![Maqueta del panel (ilustración)](docs/images/mockup-dashboard-es.svg) | ![Maqueta del guardián (ilustración)](docs/images/mockup-firewall-es.svg) |

También: [dispositivos](docs/images/mockup-devices-es.svg) · [puertos](docs/images/mockup-ports-es.svg).

<a id="es-download"></a>
### Descargar

**Opción 1: clonar e instalar (usuario, sin sudo)**
```
git clone https://github.com/lordciber12/linux-netscope
cd linux-netscope
./install.sh                 # instala en ~/.local (lib + bin); muestra cada paso
netscope report
./install.sh --uninstall     # quita lo instalado; sus datos se conservan
```
`install.sh` no usa sudo, no toca nada fuera de su carpeta personal y no instala el archivo `.desktop` ni la unidad de systemd. Si `~/.local/bin` no está en su `PATH`, el script se lo indica.

**Opción 2: un solo archivo `netscope.pyz`**
```
git clone https://github.com/lordciber12/linux-netscope
cd linux-netscope
python3 scripts/build_zipapp.py        # crea dist/netscope.pyz (dist/ está en .gitignore)
python3 dist/netscope.pyz report
python3 dist/netscope.pyz gui          # necesita tkinter y una sesión gráfica
```

**Opción 3: sin instalar**
```
PYTHONPATH=src python3 -m netscope report
# o: pip install --user .   (crea el comando `netscope`)
```

**Versiones publicadas:** <https://github.com/lordciber12/linux-netscope/releases/latest>. *Nota honesta: todavía no se ha publicado ninguna versión (release); esa página puede estar vacía. Hoy la forma de obtener NetScope es clonar el repositorio.*

Extras opcionales que **no** se instalan solos: [`packaging/netscope.desktop`](packaging/netscope.desktop) (lanzador de escritorio; instrucciones dentro del archivo) y [`docs/netscope-monitor.service`](docs/netscope-monitor.service) (unidad **de usuario** de systemd de ejemplo para `netscope monitor`).

<a id="es-features"></a>
### Funciones

| Vista | Comando | Qué hace |
|---|---|---|
| Latencia y disponibilidad | `netscope probe` | TCP temporizado (sin root) o `ping`; pérdida %, mín/prom/máx/jitter; caído/arriba tras N fallos seguidos. Destinos: puerta de enlace (de `/proc/net/route`), 1.1.1.1, 8.8.8.8 y los que añada. **Diagnóstico:** puerta de enlace caída = LAN/router; puerta bien y externos caídos = proveedor; todo bien = sano. |
| Consumo | `netscope usage` | Deltas de `/proc/net/dev` en SQLite; totales por hora/día/mes y velocidad actual; maneja reinicios/desbordes de contador. |
| DNS | `netscope dns` | Consulta UDP propia a cada resolutor de `/etc/resolv.conf` y al del sistema; marca lentos, fallidos o inconsistentes. |
| Dispositivos | `netscope devices` | Pasivo (`/proc/net/arp`, `ip neigh`); nombres propios, «conocido», primera/última vez visto, alerta de dispositivo nuevo. Barrido activo **opcional** con `--scan` (solo RFC1918, máx. /22, con límite de velocidad; desactivado por defecto). |
| Puertos | `netscope ports` | Puertos TCP/UDP en escucha (IPv4/IPv6), expuestos frente a solo locales, proceso asociado si hay permiso, alerta de puerto nuevo. |
| Alertas | (automático) | Terminal, `~/.local/state/netscope/alerts.log` y `notify-send` si existe. Nada sale de la máquina. |
| Guardián de firewall | `netscope block` | Bloqueo **entrante** temporal y reversible de puertos de **este** equipo con nftables. [Más abajo](#es-firewall). |
| Interfaz gráfica | `netscope gui` | Las vistas anteriores en pestañas (tkinter). [Más abajo](#es-gui). |
| Otros | `report [--json]`, `monitor`, `export --csv`, `purge`, `config --init`, `--lang es\|en` | Resumen, bucle en primer plano, exportación, borrado de datos, configuración. |

<a id="es-usage"></a>
### Uso rápido
```
netscope report
netscope probe --count 5
netscope devices --scan --network 192.168.1.0/24    # barrido activo explícito
netscope monitor                                     # Ctrl+C para salir
netscope config --init       # crea ~/.local/share/netscope/config.json (hosts, umbrales, cuotas)
```
Datos: solo `~/.local/share/netscope` y `~/.local/state/netscope` (respeta `XDG_DATA_HOME` / `XDG_STATE_HOME`).
Pruebas: `PYTHONPATH=src python3 -m unittest discover -s tests -t . -v`

<a id="es-gui"></a>
### Interfaz gráfica (`netscope gui`)
Requiere `tkinter` (Debian/Ubuntu: `sudo apt install python3-tk`) y una sesión gráfica (X11, o XWayland bajo Wayland); si falta algo imprime un mensaje claro y sale con código 1. Pestañas: Panel (diagnóstico LAN/internet, gráfico de latencia con marcas de pérdida, velocidad actual), Consumo, DNS, Dispositivos, Puertos, Alertas y Guardián de firewall (plan → impacto → confirmación → aplicar → cuenta atrás de 60 s para conservar o revertir, historial). Selector ES/EN. Un **banner rojo** permanente aparece mientras haya un bloqueo activo y **Restaurar todo** siempre está visible. **Nunca escala en silencio:** muestra el comando exacto y usa `pkexec` solo tras su confirmación explícita; si no, le da el comando `sudo` para ejecutar usted. **Esta interfaz nunca se ha visto dibujada** (solo se probó con un tkinter simulado).

<a id="es-firewall"></a>
### Guardián de firewall (`netscope block`)
Control **visible, reversible e iniciado por usted** del nftables local.

> **Alcance:** solo tráfico **entrante a ESTE equipo**. **No** es un firewall de router/LAN, **no** filtra tráfico saliente y **no** bloquea a otros dispositivos.
> **Deshacer a mano:** `sudo nft delete table inet netscope`

```
netscope block plan 8080                 # no cambia nada: quién usa el puerto, impacto, comandos nft, reversión
sudo netscope block apply 8080           # pide escribir el número de puerto; prueba de 60 s
sudo netscope block apply 8080 9090 --expiry 1h --proto tcp
sudo netscope block keep                 # confirma antes de que acaben los 60 s
sudo netscope block list                 # bloqueos activos y tiempo restante
sudo netscope block restore 8080         # o: restore --all (borra la tabla entera)
netscope block history                   # ~/.local/state/netscope/firewall-changes.log
```
- **Una única tabla propia `inet netscope`.** Nunca `flush ruleset`, nunca otras tablas ni cadenas; ufw/firewalld activos se detectan y se avisa, jamás se modifican.
- **El kernel hace cumplir la caducidad:** los puertos son elementos de un set con `timeout`; desaparecen solos aunque NetScope se cierre o falle. Caducidades: 5 min / **15 min (por defecto)** / 1 h / 24 h / «hasta que restaure» (frase de confirmación extra; `--yes` no la omite).
- **Ventana de 60 s:** el bloqueo nace con 60 s de vida; solo `block keep` lo extiende a la caducidad elegida.
- **Protección de la conexión de administración (rechazo duro, sin opción para forzarlo):** sshd con sesión establecida, puerto de `SSH_CONNECTION`/`SSH_CLIENT`, `protected_ports` de su configuración, DNS 53 si es el único resolutor, DHCP UDP 68, RDP/VNC con sesión entrante. También se rechazan el puerto 0, rangos, «all», más de 20 puertos y puertos inválidos.
- **Historial completo y visible:** cada acción (también fallos y rechazos) se anota; si no se puede anotar, no se cambia nada.
- Necesita `sudo`; nunca escala en silencio ni guarda contraseñas. Sin `nft` la función se desactiva con un mensaje; la monitorización sigue.
- Detalles: [docs/firewall-guard.md](docs/firewall-guard.md).

<a id="es-why"></a>
### Por qué NetScope / en qué se diferencia
Hay herramientas excelentes que hacen **una** parte de esto mejor. NetScope no pretende reemplazarlas: es **una sola aplicación de escritorio, sin dependencias**, para quien quiere ver su propia conexión y su propio equipo sin montar un servidor.

| Herramienta | Qué es y en qué destaca | Diferencia con NetScope / cuándo es mejor la otra |
|---|---|---|
| **Uptime Kuma** | Panel web autoalojado de disponibilidad de servicios, páginas de estado, muchos canales de notificación. | Mejor para vigilar **servicios** y avisar por correo/chat. Requiere un servidor (Node.js/Docker). NetScope: de escritorio, alertas solo locales. |
| **SmokePing** | Latencia/pérdida a largo plazo con gráficos de distribución (RRDtool). | Mucho mejor para historial de latencia de **meses**. NetScope: sin servidor web, y la latencia va con el diagnóstico LAN-vs-internet. |
| **ntopng** | Análisis de tráfico, flujos y hosts con inspección profunda. | **Mejor para tráfico en profundidad:** NetScope no captura paquetes ni mide por proceso o flujo. |
| **Netdata** | Métricas de sistema en tiempo real, muchísimos colectores. | Mejor para métricas de servidor. NetScope se centra en red y en un diagnóstico para no expertos. |
| **LibreNMS / Zabbix** | Monitorización de flotas con SNMP, autodescubrimiento, alertas empresariales. | **Mejor para flotas SNMP.** NetScope es para un equipo y una LAN doméstica o pequeña. |
| **Pi-hole / AdGuard Home** | Sumidero DNS para toda la red: bloquea anuncios/rastreadores, registro de consultas. | Hacen otra cosa (ser su resolutor). NetScope solo **comprueba** resolutores y no filtra DNS. |
| **NetAlertX / WatchYourLAN** | Detección de dispositivos nuevos en la LAN con avisos (normalmente en Docker). | Mejores integraciones de aviso. NetScope incluye esa alerta dentro del mismo programa, solo local. |
| **Nmap / Angry IP Scanner** | Escáneres de red; Nmap es mucho más potente. | El barrido de NetScope es mínimo, opcional y limitado a su subred privada. Para auditar, use Nmap. |
| **Gufw / UFW / OpenSnitch** | Gufw es un frontal gráfico de UFW (reglas persistentes); OpenSnitch es un firewall interactivo **por aplicación y saliente**. | OpenSnitch es mejor para controlar lo que **sale**; UFW/Gufw para reglas permanentes. NetScope: bloqueos **entrantes temporales**, con caducidad impuesta por el kernel. |
| **vnStat** | Contadores de tráfico por interfaz a largo plazo, muy ligero. | Mejor para historial de consumo. NetScope mide lo mismo (por interfaz) como una vista más. |

**Lo diferencial:** una aplicación de escritorio sin dependencias que reúne las seis vistas, con diagnóstico claro «internet frente a LAN», alertas estrictamente locales y un guardián de firewall con **caducidad impuesta por el kernel**, **protección contra bloquearse a uno mismo** y **historial completo y visible**. Fuentes y matices: [docs/prior-art.md](docs/prior-art.md).

<a id="es-limits"></a>
### Limitaciones
- **Solo probado en sandbox:** no en redes reales, **no con un nftables real** (los conjuntos de reglas solo se validaron con `nft -c` cuando estaba disponible), no en un escritorio real, y **la interfaz gráfica nunca se ha dibujado** (sin tkinter ni pantalla en el sandbox). Tampoco se probó recuperarse de un bloqueo accidental real.
- **No es un sniffer de paquetes:** no captura ni inspecciona tráfico.
- **Sin ancho de banda por proceso:** el consumo es por interfaz.
- **Bloqueo solo entrante y solo en este equipo** (no router/LAN). Los puertos publicados por Docker/Kubernetes suelen pasar por la cadena *forward* y no se bloquean.
- Algunos datos necesitan **root** (proceso de puertos de otros usuarios; cambios de firewall). Sin root se muestra `?`.
- Dispositivos: vista pasiva (tabla ARP local); la lista de fabricantes (OUI) es un subconjunto pequeño y sin verificar.
- La interfaz exige **tkinter** y X11 (o XWayland).
- Con sondas TCP, una conexión rechazada cuenta como «arriba»; para nombres el tiempo incluye el DNS.
- Con `sudo` el entorno puede perder `SSH_CONNECTION`; la protección SSH también usa `/proc`.

<a id="es-privacy"></a>
### Privacidad
Sin telemetría, sin cuentas, sin servicios propios. Una prueba automática impide importar módulos de cliente de red. Las sondas contactan solo los destinos configurados (por defecto 1.1.1.1, 8.8.8.8 y su puerta de enlace). Los datos viven en `~/.local/share/netscope` y `~/.local/state/netscope`; `netscope purge` los borra (con confirmación).

<a id="es-responsible"></a>
### Uso responsable
Use NetScope, y sobre todo el barrido de dispositivos, **solo en redes y equipos propios o con permiso expreso**. El guardián puede cortar servicios de **su** máquina: lea el plan antes de aplicar. Software «tal cual», sin garantía (ver [LICENSE](LICENSE)).

<a id="es-support"></a>
### Apoya el proyecto
El autor quiere ofrecer **PayPal, Ko-fi y GitHub Sponsors**, pero **todavía no hay enlaces verificados**, así que no se publica ninguno: se añadirán aquí cuando estén confirmados. Estado en [docs/SUPPORT_LINKS.md](docs/SUPPORT_LINKS.md). Mientras tanto ayudan mucho una ⭐, un reporte de error o una prueba en su red real.

<a id="es-contribute"></a>
### Contribuir y más
[CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [ROADMAP.md](ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md) · Licencia MIT, Copyright (c) 2026 Anthony Atencio / Elementx Corporation.

---

<a id="en"></a>

# English

**NetScope** is a Linux network monitor delivered as one zero-dependency desktop app (Python 3.9+ standard library only): latency and outages, data usage, DNS, LAN devices, listening ports and alerts, with a plain-language **"is it my internet or my local network?"** diagnosis, strictly local alerts, and a reversible **firewall guard**. No telemetry. MIT.

Contents: [Download](#en-download) · [Features](#en-features) · [Usage](#en-usage) · [GUI](#en-gui) · [Firewall guard](#en-firewall) · [Why NetScope](#en-why) · [Limitations](#en-limits) · [Privacy](#en-privacy) · [Responsible use](#en-responsible) · [Support the project](#en-support) · [Contributing](#en-contribute)

### Illustrations (NOT screenshots)
The images below are **mockups drawn by a script** ([`scripts/make_assets.py`](scripts/make_assets.py)). **They are not screenshots:** the GUI has not been rendered yet (the development sandbox had no tkinter and no display). Each image says so in its footer. What you actually see may differ.

| Dashboard | Firewall guard |
|---|---|
| ![Dashboard mockup (illustration)](docs/images/mockup-dashboard-en.svg) | ![Firewall guard mockup (illustration)](docs/images/mockup-firewall-en.svg) |

Also: [devices](docs/images/mockup-devices-en.svg) · [ports](docs/images/mockup-ports-en.svg).

<a id="en-download"></a>
### Download

**Option 1: clone and install (per-user, no sudo)**
```
git clone https://github.com/lordciber12/linux-netscope
cd linux-netscope
./install.sh                 # installs into ~/.local (lib + bin); prints every step
netscope report
./install.sh --uninstall     # removes what it installed; your data is kept
```
`install.sh` never uses sudo, touches nothing outside your home directory, and does not install the `.desktop` file or the systemd unit. If `~/.local/bin` is not in your `PATH` it tells you.

**Option 2: a single `netscope.pyz` file**
```
git clone https://github.com/lordciber12/linux-netscope
cd linux-netscope
python3 scripts/build_zipapp.py        # creates dist/netscope.pyz (dist/ is in .gitignore)
python3 dist/netscope.pyz report
python3 dist/netscope.pyz gui          # needs tkinter and a graphical session
```

**Option 3: no install**
```
PYTHONPATH=src python3 -m netscope report
# or: pip install --user .   (provides the `netscope` command)
```

**Published releases:** <https://github.com/lordciber12/linux-netscope/releases/latest>. *Honest note: no release has been published yet, so that page may be empty. Today the way to get NetScope is to clone the repository.*

Optional extras that are **not** installed automatically: [`packaging/netscope.desktop`](packaging/netscope.desktop) (desktop launcher; instructions inside the file) and [`docs/netscope-monitor.service`](docs/netscope-monitor.service) (example systemd **user** unit for `netscope monitor`). A CI template lives in [`ci/github-workflows/tests.yml`](ci/github-workflows/tests.yml): copy it by hand to `.github/workflows/` (that directory is protected from the automation that produced it).

<a id="en-features"></a>
### Features

| View | Command | What it does |
|---|---|---|
| Latency & availability | `netscope probe` | Timed TCP connect (no root) or `ping`; loss %, min/avg/max/jitter; up/down after N consecutive failures. Targets: default gateway (from `/proc/net/route`), 1.1.1.1, 8.8.8.8 and any you add. **Diagnosis:** gateway down = LAN/router; gateway up + external down = ISP; all up = healthy. |
| Usage | `netscope usage` | `/proc/net/dev` deltas in SQLite; hour/day/month totals and current rate; handles counter wrap/reset. |
| DNS | `netscope dns` | Own UDP query to every resolver in `/etc/resolv.conf` plus the system resolver; flags slow, failing or inconsistent ones. |
| Devices | `netscope devices` | Passive (`/proc/net/arp`, `ip neigh`); names, "known" flag, first/last seen, new-device alert. **Optional** active sweep with `--scan` (RFC1918 only, max /22, rate-limited; off by default). |
| Ports | `netscope ports` | Listening TCP/UDP ports (IPv4/IPv6), exposed vs local-only, owning process when permitted, new-port alert. |
| Alerts | (automatic) | Terminal, `~/.local/state/netscope/alerts.log` and `notify-send` if present. Nothing leaves the machine. |
| Firewall guard | `netscope block` | Temporary, reversible **inbound** port blocks on **this** computer with nftables. [Below](#en-firewall). |
| GUI | `netscope gui` | The views above in tabs (tkinter). [Below](#en-gui). |
| Other | `report [--json]`, `monitor`, `export --csv`, `purge`, `config --init`, `--lang es\|en` | Summary, foreground loop, export, data deletion, configuration. |

<a id="en-usage"></a>
### Quick usage
```
netscope report
netscope probe --count 5
netscope devices --scan --network 192.168.1.0/24    # explicit active sweep
netscope monitor                                     # Ctrl+C to stop
netscope config --init       # writes ~/.local/share/netscope/config.json (hosts, thresholds, quotas)
```
Data lives only in `~/.local/share/netscope` and `~/.local/state/netscope` (honours `XDG_DATA_HOME` / `XDG_STATE_HOME`).
Tests: `PYTHONPATH=src python3 -m unittest discover -s tests -t . -v`

<a id="en-gui"></a>
### GUI (`netscope gui`)
Needs `tkinter` (Debian/Ubuntu: `sudo apt install python3-tk`) and a graphical session (X11, or XWayland under Wayland); otherwise it prints a clear message and exits with code 1. Tabs: Dashboard (LAN-vs-internet diagnosis, latency chart with loss markers, current rate), Data usage, DNS, Devices, Ports, Alerts and Firewall guard (plan -> impact -> confirmation -> apply -> 60 s keep/revert countdown, history). ES/EN switch. A persistent **red banner** shows while any block is active and **Restore all** is always visible. It **never escalates silently:** it shows the exact command and uses `pkexec` only after your explicit confirmation; otherwise it gives you the `sudo` command to run yourself. **This GUI has never been seen rendered** (it was only tested against a fake tkinter).

<a id="en-firewall"></a>
### Firewall guard (`netscope block`)
A **visible, reversible, user-initiated** control of the local nftables.

> **Scope:** inbound traffic to **THIS computer** only. It is **not** a router/LAN firewall, **not** outbound filtering and it does **not** block other devices.
> **Manual undo:** `sudo nft delete table inet netscope`

```
netscope block plan 8080                 # changes nothing: port owner, impact, nft commands, rollback
sudo netscope block apply 8080           # asks you to type the port number; 60 s trial
sudo netscope block apply 8080 9090 --expiry 1h --proto tcp
sudo netscope block keep                 # confirm before the 60 s are over
sudo netscope block list                 # active blocks with remaining time
sudo netscope block restore 8080         # or: restore --all (deletes the whole table)
netscope block history                   # ~/.local/state/netscope/firewall-changes.log
```
- **ONE dedicated table `inet netscope`.** Never `flush ruleset`, never other tables or chains; active ufw/firewalld are detected and warned about, never modified.
- **The kernel enforces expiry:** blocked ports are set elements with a per-element `timeout`, so they vanish even if NetScope is closed or crashes. Expiries: 5 min / **15 min (default)** / 1 h / 24 h / "until I restore" (extra typed sentence; `--yes` does not skip it).
- **60-second window:** the block is created with a 60 s lifetime; only `block keep` extends it to the chosen expiry.
- **Admin-lockout protection (hard refusal, no override flag):** sshd with an established session, the port in `SSH_CONNECTION`/`SSH_CLIENT`, your `protected_ports`, DNS 53 when it is the only resolver, DHCP UDP 68, RDP/VNC with an inbound session. Port 0, ranges, "all", more than 20 ports and invalid ports are refused too.
- **Full, visible history:** every action (failures and refusals included) is logged; if the log cannot be written, nothing is changed.
- Needs `sudo`; never escalates silently, never stores a password. Without `nft` the feature is disabled with a message; monitoring keeps working.
- Details: [docs/firewall-guard.md](docs/firewall-guard.md).

<a id="en-why"></a>
### Why NetScope / how it differs
There are excellent tools that do **one** part of this better. NetScope does not try to replace them: it is **one zero-dependency desktop app** for people who want to see their own connection and their own machine without running a server.

| Tool | What it is / its strength | How NetScope differs / when the other is better |
|---|---|---|
| **Uptime Kuma** | Self-hosted web dashboard for service uptime, status pages, many notification channels. | Better for watching **services** and notifying by email/chat; needs a server (Node.js/Docker). NetScope: desktop, local-only alerts. |
| **SmokePing** | Long-term latency/loss with distribution graphs (RRDtool). | Much better for **months** of latency history. NetScope: no web server; latency sits next to the LAN-vs-internet diagnosis. |
| **ntopng** | Traffic, flow and host analysis with deep inspection. | **Better for deep traffic analysis:** NetScope captures no packets and has no per-process or per-flow bandwidth. |
| **Netdata** | Real-time system metrics, huge collector catalogue. | Better for server metrics. NetScope focuses on the network and a non-expert diagnosis. |
| **LibreNMS / Zabbix** | Fleet monitoring with SNMP, auto-discovery, enterprise alerting. | **Better for SNMP fleets.** NetScope is for one machine and a home/small LAN. |
| **Pi-hole / AdGuard Home** | Network-wide DNS sinkhole: blocks ads/trackers, query log. | Different job (being your resolver). NetScope only **checks** resolvers and does not filter DNS. |
| **NetAlertX / WatchYourLAN** | New-device detection on the LAN with notifications (usually Docker). | Better notification integrations. NetScope has the alert inside the same program, local only. |
| **Nmap / Angry IP Scanner** | Network scanners; Nmap is far more capable. | NetScope's sweep is minimal, optional and limited to your private subnet. To audit, use Nmap. |
| **Gufw / UFW / OpenSnitch** | Gufw is a GUI for UFW (persistent rules); OpenSnitch is an interactive **per-application, outbound** firewall. | OpenSnitch is better for controlling what goes **out**; UFW/Gufw for permanent rules. NetScope: **temporary inbound** blocks with kernel-enforced expiry. |
| **vnStat** | Lightweight long-term per-interface traffic counters. | Better for usage history. NetScope measures the same (per interface) as one more view. |

**The differentiator:** one zero-dependency desktop app that combines the six views, with a plain-language internet-vs-LAN diagnosis, strictly local alerts, and a firewall guard with **kernel-enforced expiry**, **admin-lockout protection** and a **full, visible history**. Sources and caveats: [docs/prior-art.md](docs/prior-art.md).

<a id="en-limits"></a>
### Limitations
- **Sandbox-tested only:** not on real networks, **not against a real nftables** (rulesets were only syntax-checked with `nft -c` where available), not on a real desktop, and **the GUI has never been rendered** (no tkinter or display in the sandbox). Recovery from a real accidental lockout was not tested either.
- **Not a packet sniffer:** it does not capture or inspect traffic.
- **No per-process bandwidth:** usage is per interface.
- **Inbound blocking on this host only** (not router/LAN). Ports published by Docker/Kubernetes usually go through the *forward* hook and are not blocked.
- Some data needs **root** (process names of other users' ports; firewall changes). Without root they show as `?`.
- Devices: passive view (local ARP table); the vendor (OUI) list is a small, unverified subset.
- The GUI needs **tkinter** and X11 (or XWayland).
- With TCP probes a refused connection counts as "up"; for hostnames the time includes DNS.
- Under `sudo` the environment may lose `SSH_CONNECTION`; SSH protection also uses `/proc`.

<a id="en-privacy"></a>
### Privacy
No telemetry, no accounts, no services of our own. An automated test prevents importing network-client modules. Probes contact only the targets you configure (by default 1.1.1.1, 8.8.8.8 and your gateway). Data lives in `~/.local/share/netscope` and `~/.local/state/netscope`; `netscope purge` deletes it (after confirmation).

<a id="en-responsible"></a>
### Responsible use
Use NetScope, and especially the device sweep, **only on networks and machines you own or have explicit permission to test**. The guard can cut services on **your own** machine: read the plan before applying. Software is provided "as is", without warranty (see [LICENSE](LICENSE)).

<a id="en-support"></a>
### Support the project
The author wants to offer **PayPal, Ko-fi and GitHub Sponsors**, but **no link is verified yet**, so none is published: they will be added here once confirmed. Status in [docs/SUPPORT_LINKS.md](docs/SUPPORT_LINKS.md). Meanwhile a ⭐, a bug report or a test on your real network helps a lot.

<a id="en-contribute"></a>
### Contributing and more
[CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [ROADMAP.md](ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md) · MIT License, Copyright (c) 2026 Anthony Atencio / Elementx Corporation.
