#!/usr/bin/env python3
"""Generate NetScope's branding assets and UI mockups (standard library only).

Outputs (committed to the repository):
  assets/logo.svg  assets/banner.svg  assets/social-preview.svg  assets/icon.png
  docs/images/mockup-{dashboard,devices,ports,firewall}-{en,es}.svg

The mockups are ILLUSTRATIONS drawn by this script. They are NOT screenshots: the GUI has
never been rendered (no tkinter / display in the development sandbox). Every mockup says so
inside the image. Pillow is not needed; the PNG is written with zlib + struct.

Usage:  python3 scripts/make_assets.py [--check]
  --check  regenerate in memory and exit 1 if a committed file differs.
"""
import math
import os
import struct
import sys
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

BG = "#0d1117"
PANEL = "#161b22"
BORDER = "#30363d"
CYAN = "#22d3ee"
GREEN = "#3fb950"
RED = "#f85149"
PURPLE = "#a371f7"
AMBER = "#d29922"
TEXT = "#e6edf3"
MUTED = "#8b949e"
FONT = "DejaVu Sans, Verdana, Arial, sans-serif"
MONO = "DejaVu Sans Mono, Consolas, monospace"


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# ----------------------------------------------------------------------------- logo
def logo_group(cx, cy, r, uid="a"):
    """Radar/scope ring with a sweep and signal arcs."""
    parts = []
    sw = max(r * 0.045, 1.5)
    parts.append('<circle cx="%g" cy="%g" r="%g" fill="none" stroke="%s" stroke-width="%g"/>'
                 % (cx, cy, r, CYAN, sw * 1.6))
    for k in (0.68, 0.36):
        parts.append('<circle cx="%g" cy="%g" r="%g" fill="none" stroke="%s" stroke-width="%g" '
                     'opacity="0.45"/>' % (cx, cy, r * k, CYAN, sw))
    parts.append('<path d="M %g %g H %g M %g %g V %g" stroke="%s" stroke-width="%g" opacity="0.3"/>'
                 % (cx - r, cy, cx + r, cx, cy - r, cy + r, CYAN, sw * 0.7))
    a1, a0 = math.radians(-40), math.radians(-90)
    parts.append('<path d="M %g %g L %.2f %.2f A %g %g 0 0 1 %.2f %.2f Z" fill="url(#sweep%s)"/>'
                 % (cx, cy, cx + r * math.cos(a0), cy + r * math.sin(a0), r, r,
                    cx + r * math.cos(a1), cy + r * math.sin(a1), uid))
    parts.append('<line x1="%g" y1="%g" x2="%.2f" y2="%.2f" stroke="%s" stroke-width="%g" '
                 'stroke-linecap="round"/>' % (cx, cy, cx + r * math.cos(a1), cy + r * math.sin(a1),
                                               CYAN, sw * 1.3))
    for k in (0.16, 0.26, 0.36):
        rr = r * k
        s, e = math.radians(-80), math.radians(-10)
        parts.append('<path d="M %.2f %.2f A %.2f %.2f 0 0 1 %.2f %.2f" fill="none" stroke="%s" '
                     'stroke-width="%g" stroke-linecap="round"/>'
                     % (cx + rr * math.cos(s), cy + rr * math.sin(s), rr, rr,
                        cx + rr * math.cos(e), cy + rr * math.sin(e), GREEN, sw * 1.1))
    parts.append('<circle cx="%g" cy="%g" r="%g" fill="%s"/>' % (cx, cy, r * 0.07, GREEN))
    parts.append('<circle cx="%.2f" cy="%.2f" r="%g" fill="%s"/>'
                 % (cx + r * 0.52, cy - r * 0.30, r * 0.05, TEXT))
    defs = ('<defs><linearGradient id="sweep%s" x1="0" y1="0" x2="1" y2="1">'
            '<stop offset="0" stop-color="%s" stop-opacity="0"/>'
            '<stop offset="1" stop-color="%s" stop-opacity="0.45"/></linearGradient></defs>'
            % (uid, CYAN, CYAN))
    return defs, "\n".join(parts)


def svg(w, h, body, title, desc=""):
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" '
            'role="img" aria-label="%s">\n<title>%s</title>\n<desc>%s</desc>\n%s\n</svg>\n'
            % (w, h, w, h, esc(title), esc(title), esc(desc), body))


def make_logo():
    d, g = logo_group(128, 128, 100)
    return svg(256, 256, '<rect width="256" height="256" rx="48" fill="%s"/>\n%s\n%s' % (BG, d, g),
               "NetScope logo")


def make_banner():
    d, g = logo_group(170, 160, 105, "b")
    body = ('<rect width="1280" height="320" fill="%s"/>\n%s\n%s\n'
            '<text x="320" y="165" font-family="%s" font-size="88" font-weight="700" fill="%s">'
            'Net<tspan fill="%s">Scope</tspan></text>\n'
            '<text x="324" y="215" font-family="%s" font-size="28" fill="%s">'
            'Monitor de red LAN e internet para Linux / Linux LAN &amp; internet monitor</text>\n'
            '<text x="324" y="258" font-family="%s" font-size="20" fill="%s">'
            'Python stdlib &#183; MIT &#183; sin telemetr&#237;a / no telemetry</text>'
            % (BG, d, g, FONT, TEXT, CYAN, FONT, MUTED, FONT, GREEN))
    return svg(1280, 320, body, "NetScope banner")


def make_social():
    d, g = logo_group(250, 315, 170, "s")
    body = ('<rect width="1280" height="640" fill="%s"/>\n%s\n%s\n'
            '<text x="500" y="285" font-family="%s" font-size="120" font-weight="700" fill="%s">'
            'Net<tspan fill="%s">Scope</tspan></text>\n'
            '<text x="504" y="350" font-family="%s" font-size="38" fill="%s">'
            'LAN &amp; internet monitor for Linux</text>\n'
            '<text x="504" y="400" font-family="%s" font-size="38" fill="%s">'
            'Monitor de red para Linux</text>\n'
            '<text x="504" y="480" font-family="%s" font-size="28" fill="%s">'
            'latency &#183; usage &#183; DNS &#183; devices &#183; ports &#183; firewall guard</text>\n'
            '<text x="504" y="530" font-family="%s" font-size="26" fill="%s">'
            'zero dependencies &#183; local only &#183; MIT</text>'
            % (BG, d, g, FONT, TEXT, CYAN, FONT, TEXT, FONT, MUTED, FONT, GREEN, FONT, MUTED))
    return svg(1280, 640, body, "NetScope social preview")


# ----------------------------------------------------------------------------- icon.png
def make_icon_png(size=256, ss=3):
    """Rasterise the logo with a tiny supersampling anti-aliaser; write with zlib."""
    cx = cy = size / 2.0
    r = size * 0.39
    bgc = (13, 17, 23)
    cyan = (34, 211, 238)
    green = (63, 185, 80)
    white = (230, 237, 243)

    def blend(dst, src, a):
        return tuple(dst[i] * (1 - a) + src[i] * a for i in range(3))

    def sample(x, y):
        rad = size * 0.19
        dx = max(abs(x - cx) - (size / 2 - rad), 0)
        dy = max(abs(y - cy) - (size / 2 - rad), 0)
        if dx * dx + dy * dy > rad * rad:
            return None
        c = bgc
        dxc, dyc = x - cx, y - cy
        d = math.hypot(dxc, dyc)
        ang = math.degrees(math.atan2(dyc, dxc))
        if abs(d - r) < size * 0.016:
            c = cyan
        elif abs(d - r * 0.68) < size * 0.009 or abs(d - r * 0.36) < size * 0.009:
            c = blend(c, cyan, 0.45)
        elif (abs(dxc) < size * 0.004 or abs(dyc) < size * 0.004) and d < r:
            c = blend(c, cyan, 0.3)
        if d < r and -90 <= ang <= -40:
            c = blend(c, cyan, 0.35 * (1 - (ang + 90) / 50.0) + 0.05)
        if d < r and abs(ang + 40) < 1.2:
            c = cyan
        for k in (0.16, 0.26, 0.36):
            if abs(d - r * k) < size * 0.012 and -80 <= ang <= -10:
                c = green
        if d < r * 0.07:
            c = green
        if math.hypot(x - (cx + r * 0.52), y - (cy - r * 0.30)) < r * 0.05:
            c = white
        return c

    rows = []
    for py in range(size):
        row = bytearray([0])
        for px in range(size):
            acc = [0.0, 0.0, 0.0]
            cov = 0
            for sy in range(ss):
                for sx in range(ss):
                    c = sample(px + (sx + 0.5) / ss, py + (sy + 0.5) / ss)
                    if c is not None:
                        cov += 1
                        for i in range(3):
                            acc[i] += c[i]
            if cov:
                row += bytes([int(acc[0] / cov), int(acc[1] / cov), int(acc[2] / cov),
                              int(255 * cov / (ss * ss))])
            else:
                row += bytes([0, 0, 0, 0])
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


# ----------------------------------------------------------------------------- mockups
T = {
    "en": {
        "illus": "ILLUSTRATION - NOT A SCREENSHOT (the GUI has not been rendered yet)",
        "tabs": ["Dashboard", "Data usage", "DNS", "Devices", "Ports", "Alerts", "Firewall guard"],
        "diag": "Your internet is fine. Your router answers in 2 ms.",
        "diag2": "Plain-language diagnosis: LAN vs internet", "lat": "Latency (ms)",
        "loss": "loss", "rate": "Current rate", "down": "down", "up": "up",
        "dev_h": "Devices on the network",
        "cols_dev": ["Name", "IP", "MAC", "Vendor", "Known", "Last seen"],
        "unknown": "NEW unknown device", "known_y": "yes", "known_n": "no",
        "port_h": "Listening ports", "cols_port": ["Port", "Proto", "Scope", "Process", ""],
        "exposed": "exposed", "local": "local only", "plan": "Plan a block",
        "fw_h": "Firewall guard - inbound to THIS computer only",
        "banner": "ACTIVE BLOCK: port 8080/tcp is blocked - the kernel will undo it automatically",
        "restore": "Restore all", "warn_h": "Warning",
        "warn": "Blocks INBOUND traffic to this computer. It is not a router/LAN firewall.",
        "impact": "Impact: nothing listens on 8080 except python3 (pid 4242).",
        "count": "Keep or revert: 42 s left", "keep": "Keep block", "revert": "Revert now",
        "hist": "History (firewall-changes.log)",
        "h1": "apply  8080/tcp  ok  (trial 60 s)", "h2": "plan   8080/tcp  nothing changed",
    },
    "es": {
        "illus": "ILUSTRACION - NO ES UNA CAPTURA (la interfaz aun no se ha dibujado)",
        "tabs": ["Panel", "Consumo", "DNS", "Dispositivos", "Puertos", "Alertas", "Guardian firewall"],
        "diag": "Tu internet va bien. Tu router responde en 2 ms.",
        "diag2": "Diagnostico en lenguaje claro: LAN frente a internet", "lat": "Latencia (ms)",
        "loss": "perdida", "rate": "Velocidad actual", "down": "bajada", "up": "subida",
        "dev_h": "Dispositivos en la red",
        "cols_dev": ["Nombre", "IP", "MAC", "Fabricante", "Conocido", "Visto"],
        "unknown": "Dispositivo NUEVO desconocido", "known_y": "si", "known_n": "no",
        "port_h": "Puertos en escucha", "cols_port": ["Puerto", "Proto", "Alcance", "Proceso", ""],
        "exposed": "expuesto", "local": "solo local", "plan": "Planificar bloqueo",
        "fw_h": "Guardian de firewall - solo entrante a ESTE equipo",
        "banner": "BLOQUEO ACTIVO: el puerto 8080/tcp esta bloqueado - el kernel lo revertira solo",
        "restore": "Restaurar todo", "warn_h": "Aviso",
        "warn": "Bloquea trafico ENTRANTE a este equipo. No es un firewall de router/LAN.",
        "impact": "Impacto: nada escucha en 8080 salvo python3 (pid 4242).",
        "count": "Conservar o revertir: quedan 42 s", "keep": "Conservar bloqueo",
        "revert": "Revertir ya",
        "hist": "Historial (firewall-changes.log)",
        "h1": "apply  8080/tcp  ok  (prueba 60 s)", "h2": "plan   8080/tcp  sin cambios",
    },
}
W, H = 1000, 620


def txt(x, y, s, size=14, fill=TEXT, weight="normal", family=FONT, anchor="start"):
    return ('<text x="%g" y="%g" font-family="%s" font-size="%g" font-weight="%s" fill="%s" '
            'text-anchor="%s">%s</text>' % (x, y, family, size, weight, fill, anchor, esc(s)))


def rect(x, y, w, h, fill=PANEL, stroke=BORDER, rx=6):
    return ('<rect x="%g" y="%g" width="%g" height="%g" rx="%g" fill="%s" stroke="%s"/>'
            % (x, y, w, h, rx, fill, stroke))


def frame(lang, active, banner=False):
    t = T[lang]
    o = [rect(0, 0, W, H, BG, BORDER, 0), rect(0, 0, W, 34, "#010409", BORDER, 0),
         txt(14, 22, "NetScope", 14, CYAN, "bold"), txt(W - 14, 22, "ES | EN", 12, MUTED, anchor="end")]
    x = 14
    for i, name in enumerate(t["tabs"]):
        w = 14 + 8 * len(name)
        o.append(rect(x, 44, w, 28, PANEL if i == active else BG, CYAN if i == active else BORDER, 4))
        o.append(txt(x + w / 2, 63, name, 12, CYAN if i == active else MUTED, anchor="middle"))
        x += w + 6
    y0 = 82
    if banner:
        o.append('<rect x="0" y="%d" width="%d" height="34" fill="#8e1519"/>' % (y0, W))
        o.append(txt(14, y0 + 22, t["banner"], 14, "#ffffff", "bold"))
        o.append(rect(W - 130, y0 + 5, 118, 24, RED, "#ffffff", 4))
        o.append(txt(W - 71, y0 + 22, t["restore"], 12, "#ffffff", "bold", anchor="middle"))
        y0 += 34
    o.append('<rect x="0" y="%d" width="%d" height="26" fill="%s"/>' % (H - 26, W, AMBER))
    o.append(txt(W / 2, H - 8, t["illus"], 13, "#000000", "bold", anchor="middle"))
    return o, y0 + 8


def page(lang, body, title):
    return svg(W, H, "\n".join(body), title, T[lang]["illus"])


def mock_dashboard(lang):
    t = T[lang]
    o, y = frame(lang, 0)
    o.append(rect(14, y, W - 28, 74, "#0f2d1b", GREEN))
    o.append(txt(32, y + 34, t["diag"], 22, GREEN, "bold"))
    o.append(txt(32, y + 58, t["diag2"], 13, MUTED))
    cy = y + 90
    o.append(rect(14, cy, 640, 300))
    o.append(txt(30, cy + 26, t["lat"], 14, TEXT, "bold"))
    pts = [(50 + i * 20, cy + 230 - 40 * (0.5 + 0.5 * math.sin(i / 3.0)) - (i % 5) * 4)
           for i in range(30)]
    o.append('<polyline fill="none" stroke="%s" stroke-width="2" points="%s"/>'
             % (CYAN, " ".join("%g,%g" % p for p in pts)))
    for i in (9, 21):
        o.append('<circle cx="%g" cy="%g" r="6" fill="%s"/>' % (50 + i * 20, cy + 262, RED))
        o.append(txt(50 + i * 20, cy + 284, t["loss"], 11, RED, anchor="middle"))
    for g in range(4):
        o.append('<line x1="40" y1="%d" x2="640" y2="%d" stroke="%s" stroke-dasharray="3 5"/>'
                 % (cy + 60 + g * 50, cy + 60 + g * 50, BORDER))
    o.append(rect(670, cy, 316, 140))
    o.append(txt(686, cy + 26, t["rate"], 14, TEXT, "bold"))
    o.append(txt(686, cy + 70, "%s 1.2 MB/s" % t["down"], 20, CYAN))
    o.append(txt(686, cy + 104, "%s 0.3 MB/s" % t["up"], 20, PURPLE))
    o.append(rect(670, cy + 160, 316, 140))
    for i, (n, ms) in enumerate((("gateway 192.168.1.1", "2 ms"), ("1.1.1.1", "11 ms"),
                                 ("8.8.8.8", "13 ms"))):
        o.append('<circle cx="690" cy="%d" r="6" fill="%s"/>' % (cy + 195 + i * 36, GREEN))
        o.append(txt(706, cy + 200 + i * 36, n, 14, TEXT))
        o.append(txt(970, cy + 200 + i * 36, ms, 14, MUTED, anchor="end"))
    return page(lang, o, "NetScope dashboard mockup (illustration)")


def table(o, x, y, w, cols, rows, widths, hl=None):
    o.append(rect(x, y, w, 34 + 34 * len(rows) + 6))
    cx = x + 14
    for c, cw in zip(cols, widths):
        o.append(txt(cx, y + 24, c, 12, MUTED, "bold"))
        cx += cw
    for i, row in enumerate(rows):
        ry = y + 34 + i * 34
        if hl == i:
            o.append('<rect x="%g" y="%g" width="%g" height="32" fill="#3b1d1f"/>' % (x + 1, ry, w - 2))
        o.append('<line x1="%g" y1="%g" x2="%g" y2="%g" stroke="%s"/>' % (x, ry, x + w, ry, BORDER))
        cx = x + 14
        for cell, cw in zip(row, widths):
            col = TEXT
            if isinstance(cell, tuple):
                cell, col = cell
            o.append(txt(cx, ry + 22, cell, 13, col, family=MONO if cell[:1].isdigit() else FONT))
            cx += cw


def mock_devices(lang):
    t = T[lang]
    o, y = frame(lang, 3)
    o.append(txt(18, y + 22, t["dev_h"], 18, TEXT, "bold"))
    rows = [("router", "192.168.1.1", "aa:bb:cc:00:00:01", "-", (t["known_y"], GREEN), "now"),
            ("laptop", "192.168.1.20", "aa:bb:cc:00:00:02", "-", (t["known_y"], GREEN), "now"),
            ("tv-salon", "192.168.1.31", "aa:bb:cc:00:00:03", "-", (t["known_y"], GREEN), "2 min"),
            ("?", "192.168.1.77", "aa:bb:cc:00:00:99", "-", (t["known_n"], RED), "now")]
    table(o, 14, y + 36, W - 28, t["cols_dev"], rows, [160, 140, 190, 140, 110, 100], hl=3)
    o.append(txt(30, y + 36 + 34 + 4 * 34 + 40, t["unknown"] + " - 192.168.1.77", 15, RED, "bold"))
    return page(lang, o, "NetScope devices mockup (illustration)")


def mock_ports(lang):
    t = T[lang]
    o, y = frame(lang, 4)
    o.append(txt(18, y + 22, t["port_h"], 18, TEXT, "bold"))
    rows = [("22", "tcp", (t["exposed"], AMBER), "sshd", ""),
            ("631", "tcp", (t["local"], GREEN), "cupsd", ""),
            ("8080", "tcp", (t["exposed"], AMBER), "python3 (4242)", ""),
            ("5353", "udp", (t["exposed"], AMBER), "avahi-daemon", "")]
    table(o, 14, y + 36, W - 28, t["cols_port"], rows, [110, 100, 180, 260, 100])
    for i in range(4):
        by = y + 36 + 34 + i * 34 + 5
        o.append(rect(W - 190, by, 150, 22, PANEL, CYAN, 4))
        o.append(txt(W - 115, by + 16, t["plan"], 12, CYAN, anchor="middle"))
    return page(lang, o, "NetScope ports mockup (illustration)")


def mock_firewall(lang):
    t = T[lang]
    o, y = frame(lang, 6, banner=True)
    o.append(txt(18, y + 22, t["fw_h"], 18, TEXT, "bold"))
    o.append(rect(14, y + 36, W - 28, 64, "#3a2a05", AMBER))
    o.append(txt(30, y + 62, "(!) " + t["warn_h"], 14, AMBER, "bold"))
    o.append(txt(30, y + 86, t["warn"], 14, TEXT))
    o.append(rect(14, y + 112, W - 28, 44))
    o.append(txt(30, y + 140, t["impact"], 14, TEXT))
    o.append(rect(14, y + 168, W - 28, 96, "#1a0b0d", RED))
    o.append(txt(30, y + 204, t["count"], 24, RED, "bold"))
    o.append('<rect x="30" y="%d" width="%d" height="12" rx="6" fill="%s"/>' % (y + 220, W - 60, BORDER))
    o.append('<rect x="30" y="%d" width="%d" height="12" rx="6" fill="%s"/>'
             % (y + 220, int((W - 60) * 0.7), RED))
    o.append(rect(W - 330, y + 238, 140, 20, GREEN, GREEN, 4))
    o.append(txt(W - 260, y + 253, t["keep"], 12, "#000000", "bold", anchor="middle"))
    o.append(rect(W - 170, y + 238, 140, 20, PANEL, RED, 4))
    o.append(txt(W - 100, y + 253, t["revert"], 12, RED, "bold", anchor="middle"))
    o.append(rect(14, y + 278, W - 28, 100))
    o.append(txt(30, y + 302, t["hist"], 13, MUTED, "bold"))
    o.append(txt(30, y + 330, "[2026-01-01T12:00:00+0000] " + t["h1"], 12, TEXT, family=MONO))
    o.append(txt(30, y + 354, "[2026-01-01T11:59:10+0000] " + t["h2"], 12, TEXT, family=MONO))
    return page(lang, o, "NetScope firewall guard mockup (illustration)")


def outputs():
    out = {
        "assets/logo.svg": make_logo().encode(),
        "assets/banner.svg": make_banner().encode(),
        "assets/social-preview.svg": make_social().encode(),
        "assets/icon.png": make_icon_png(),
    }
    for lang in ("en", "es"):
        for name, fn in (("dashboard", mock_dashboard), ("devices", mock_devices),
                         ("ports", mock_ports), ("firewall", mock_firewall)):
            out["docs/images/mockup-%s-%s.svg" % (name, lang)] = fn(lang).encode()
    return out


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    outs = outputs()
    if "--check" in argv:
        bad = []
        for rel, data in outs.items():
            p = os.path.join(ROOT, rel)
            if not os.path.exists(p) or open(p, "rb").read() != data:
                bad.append(rel)
        print("out of date: " + ", ".join(bad) if bad else "assets up to date")
        return 1 if bad else 0
    for rel, data in outs.items():
        p = os.path.join(ROOT, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        print("wrote", rel)
    return 0


if __name__ == "__main__":
    sys.exit(main())
