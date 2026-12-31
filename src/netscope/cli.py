"""Command line interface. `netscope --help`."""
import argparse
import csv
import json
import os
import select
import shutil
import signal
import sys
import threading
import time

from . import (__version__, alerts, block_model, blocker, config, db, devices, dnscheck, i18n, paths,
               ports, probes, usage)
from .system import System
from .usage import human_bytes


class Ctx:
    """Everything a command needs; every external dependency is replaceable (tests)."""

    def __init__(self, system, out, inp, lang, deps=None):
        self.system = system
        self.out = out
        self.inp = inp
        self.lang = lang
        self.deps = deps or {}
        self.env = system.env
        self.cfg = config.load(paths.config_path(self.env))
        self._conn = None

    def t(self, key, **kw):
        return i18n.t(key, self.lang, **kw)

    def p(self, text=""):
        self.out.write(text + "\n")

    @property
    def conn(self):
        if self._conn is None:
            self._conn = db.connect(paths.db_path(self.env))
        return self._conn

    def prober(self, method=None):
        kw = {}
        if "connect" in self.deps:
            kw["connect"] = self.deps["connect"]
        if "clock" in self.deps:
            kw["clock"] = self.deps["clock"]
        return probes.Prober(self.system, method or self.cfg["probe_method"],
                             self.cfg["probe_timeout"], pause=self.deps.get("pause", 0.2), **kw)

    def dns_kw(self):
        return {k: self.deps[k] for k in ("transport", "clock", "getaddrinfo") if k in self.deps}


# ------------------------------------------------------------ collectors
def collect_probes(ctx, count=None, method=None):
    count = count or ctx.cfg["probe_count"]
    prober = ctx.prober(method)
    results = [prober.probe(t, count, probes.HostTracker(min(ctx.cfg["down_after_failures"], count)))
               for t in probes.build_targets(ctx.system, ctx.cfg)]
    probes.record(ctx.conn, results, ctx.system.now())
    return results


def fmt_ms(v):
    return "-" if v is None else "%.1f" % v


def print_probes(ctx, results):
    ctx.p("%-22s %-6s %6s %8s %8s %8s %8s  %s" % (
        ctx.t("col_target"), ctx.t("col_state"), ctx.t("col_loss"), "min", "avg", "max",
        ctx.t("col_jitter"), ctx.t("col_method")))
    for r in results:
        s = r.stats
        ctx.p("%-22s %-6s %5.0f%% %8s %8s %8s %8s  %s" % (
            (r.target.name if r.target.role != "gateway" else "%s (%s)" % (
                ctx.t("gateway"), r.target.host))[:22],
            ctx.t("up") if r.up else ctx.t("down"), s.loss_pct, fmt_ms(s.min_ms), fmt_ms(s.avg_ms),
            fmt_ms(s.max_ms), fmt_ms(s.jitter_ms), r.method))
    ctx.p(ctx.t("diagnosis") + ": " + ctx.t("diag_" + probes.diagnose(results)))


def print_dns(ctx, rep):
    for item in rep["results"]:
        ctx.p("%s: %s" % (ctx.t("dns_name"), item["name"]))
        for r in item["resolvers"]:
            ctx.p("  %-40s %-8s %8s ms  %s" % (r["resolver"], ctx.t("dns_" + r["status"]),
                                               fmt_ms(r["ms"]), r["error"] or ",".join(r["addresses"][:3])))
    if rep["inconsistent"]:
        ctx.p(ctx.t("dns_inconsistent"))
    elif not rep["issues"]:
        ctx.p(ctx.t("dns_all_ok"))


def collect_devices(ctx, scan=False, network=None):
    if scan:
        n = devices.active_sweep(ctx.system, True, network, ctx.cfg["scan_rate_per_sec"],
                                 ctx.deps.get("poke", devices.udp_poke))
        ctx.p(ctx.t("scan_done", n=n))
    store = devices.DeviceStore(ctx.conn)
    obs = store.observe(devices.read_neighbors(ctx.system), ctx.system.now())
    return store, obs


def print_devices(ctx, store, obs):
    ctx.p("%-18s %-16s %-8s %-24s %-8s %s" % ("MAC", "IP", "iface", ctx.t("col_name_vendor"),
                                              ctx.t("col_known"), ctx.t("col_last_seen")))
    for d in store.all():
        label = d.name or d.vendor or (ctx.t("randomized_mac") if d.randomized else "?")
        ctx.p("%-18s %-16s %-8s %-24s %-8s %s" % (
            d.mac, d.ip, d.iface, label[:24], ctx.t("yes") if d.known else ctx.t("no"),
            time.strftime("%Y-%m-%d %H:%M", time.localtime(d.last_seen))))
    if obs.baseline and store.all():
        ctx.p(ctx.t("devices_baseline"))
    for d in obs.new:
        ctx.p(ctx.t("alert_new_device", mac=d.mac, ip=d.ip, vendor=d.vendor or "?"))
    ctx.p(ctx.t("devices_note"))


# -------------------------------------------------------------- commands
def cmd_probe(ctx, a):
    results = collect_probes(ctx, a.count, a.method)
    if a.json:
        ctx.p(json.dumps({"diagnosis": probes.diagnose(results),
                          "results": [r.as_dict() for r in results]}, indent=2))
    else:
        print_probes(ctx, results)
    return 0


def cmd_usage(ctx, a):
    tr = usage.UsageTracker(ctx.conn, ctx.system)
    tr.sample()
    ctx.system.sleep(a.interval)
    cur = tr.sample()
    data = {"current": cur, "hour": tr.totals("hour", 24), "day": tr.totals("day", 31),
            "month": tr.totals("month", 12)}
    if a.json:
        ctx.p(json.dumps(data, indent=2))
        return 0
    ctx.p(ctx.t("usage_rate_title"))
    for iface, v in sorted(cur.items()):
        ctx.p("  %-12s rx %12s/s   tx %12s/s" % (iface, human_bytes(v["rx_rate"]),
                                                  human_bytes(v["tx_rate"])))
    for period, title in (("hour", "usage_hour"), ("day", "usage_day"), ("month", "usage_month")):
        ctx.p(ctx.t(title))
        rows = data[period]
        for b, rx, tx in rows[:8]:
            ctx.p("  %-14s rx %12s   tx %12s" % (b, human_bytes(rx), human_bytes(tx)))
        if not rows:
            ctx.p("  " + ctx.t("usage_none"))
    ctx.p(ctx.t("usage_note"))
    return 0


def cmd_dns(ctx, a):
    rep = dnscheck.check_all(ctx.system, ctx.cfg, **ctx.dns_kw())
    if a.json:
        ctx.p(json.dumps(rep, indent=2))
    else:
        print_dns(ctx, rep)
    return 0


def cmd_devices(ctx, a):
    store = devices.DeviceStore(ctx.conn)
    if a.name:
        mac, _, name = a.name.partition("=")
        ok = store.set_name(mac, name) if name else False
        ctx.p(ctx.t("device_updated" if ok else "device_not_found"))
        return 0 if ok else 1
    if a.known:
        ok = store.set_known(a.known)
        ctx.p(ctx.t("device_updated" if ok else "device_not_found"))
        return 0 if ok else 1
    try:
        store, obs = collect_devices(ctx, a.scan or False, a.network)
    except devices.ScanRefused as e:
        ctx.p(ctx.t(str(e)))
        return 2
    if a.json:
        ctx.p(json.dumps({"baseline": obs.baseline, "new": [d.as_dict() for d in obs.new],
                          "devices": [d.as_dict() for d in store.all()]}, indent=2))
    else:
        print_devices(ctx, store, obs)
    return 0


def print_ports(ctx, listeners, denied, new, baseline):
    ctx.p("%-6s %-40s %-6s %-10s %s" % (ctx.t("col_proto"), ctx.t("col_address"), "port",
                                        ctx.t("col_exposure"), ctx.t("col_process")))
    for l in listeners:
        ctx.p("%-6s %-40s %-6d %-10s %s" % (l.proto, l.addr, l.port, ctx.t("exp_" + l.exposure),
                                            ("%s (%s)" % (l.process, l.pid)) if l.pid else "?"))
    if denied:
        ctx.p(ctx.t("ports_need_root", n=denied))
    if baseline:
        ctx.p(ctx.t("ports_baseline"))
    for l in new:
        ctx.p(ctx.t("alert_new_port", proto=l.proto, addr=l.addr, port=l.port,
                    process=l.process or "?", exposure=ctx.t("exp_" + l.exposure)))


def cmd_ports(ctx, a):
    listeners, denied = ports.scan(ctx.system)
    new, closed, baseline = ports.PortStore(ctx.conn).update(listeners)
    if a.json:
        ctx.p(json.dumps({"listeners": [l.as_dict() for l in listeners], "unreadable_processes": denied,
                          "baseline": baseline, "new": [l.as_dict() for l in new],
                          "closed": ["%s %s:%d" % k for k in closed]}, indent=2))
    else:
        print_ports(ctx, listeners, denied, new, baseline)
    return 0


def cmd_report(ctx, a):
    results = collect_probes(ctx, 3)
    tr = usage.UsageTracker(ctx.conn, ctx.system)
    tr.sample()
    cur = usage.parse_net_dev(ctx.system.read_proc("net/dev"))
    dns = dnscheck.check_all(ctx.system, ctx.cfg, **ctx.dns_kw())
    store, obs = collect_devices(ctx)
    listeners, denied = ports.scan(ctx.system)
    new_ports, _closed, pbase = ports.PortStore(ctx.conn).update(listeners)
    diag = probes.diagnose(results)
    if a.json:
        ctx.p(json.dumps({
            "version": __version__, "diagnosis": diag,
            "probes": [r.as_dict() for r in results],
            "interfaces": {k: {"rx_bytes": v[0], "tx_bytes": v[1]} for k, v in cur.items()},
            "usage_day": tr.totals("day", 7), "dns": dns,
            "devices": [d.as_dict() for d in store.all()],
            "listeners": [l.as_dict() for l in listeners], "unreadable_processes": denied,
        }, indent=2))
        return 0
    ctx.p("== NetScope %s ==" % __version__)
    ctx.p("-- " + ctx.t("sec_probes"))
    print_probes(ctx, results)
    ctx.p("-- " + ctx.t("sec_usage"))
    for iface, (rx, tx) in sorted(cur.items()):
        ctx.p("  %-12s rx %12s   tx %12s  (%s)" % (iface, human_bytes(rx), human_bytes(tx),
                                                   ctx.t("since_boot")))
    ctx.p("-- " + ctx.t("sec_dns"))
    print_dns(ctx, dns)
    ctx.p("-- " + ctx.t("sec_devices"))
    print_devices(ctx, store, obs)
    ctx.p("-- " + ctx.t("sec_ports"))
    print_ports(ctx, listeners, denied, new_ports, pbase)
    return 0


def cmd_export(ctx, a):
    queries = {
        "usage": ("hour,iface,rx_bytes,tx_bytes", "SELECT hour, iface, rx, tx FROM usage_hourly ORDER BY hour"),
        "probes": ("ts,name,host,up,sent,received,loss_pct,min_ms,avg_ms,max_ms,jitter_ms",
                   "SELECT * FROM probe_log ORDER BY ts"),
        "devices": ("mac,ip,iface,vendor,name,known,first_seen,last_seen",
                    "SELECT * FROM devices ORDER BY mac"),
    }
    header, sql = queries[a.table]
    close = False
    if a.out:
        fh, close = open(a.out, "w", newline=""), True
    else:
        fh = ctx.out
    try:
        w = csv.writer(fh)
        w.writerow(header.split(","))
        for row in ctx.conn.execute(sql):
            w.writerow(row)
    finally:
        if close:
            fh.close()
    return 0


def cmd_purge(ctx, a):
    targets = [d for d in (paths.data_dir(ctx.env), paths.state_dir(ctx.env))
               if os.path.basename(d) == paths.APP and os.path.isdir(d)]
    if not targets:
        ctx.p(ctx.t("purge_nothing"))
        return 0
    ctx.p(ctx.t("purge_will_delete"))
    for d in targets:
        ctx.p("  " + d)
    if not a.yes:
        ctx.out.write(ctx.t("purge_confirm") + " ")
        ctx.out.flush()
        ans = (ctx.inp.readline() or "").strip().lower()
        if ans not in i18n.YES_WORDS:
            ctx.p(ctx.t("purge_cancelled"))
            return 1
    if ctx._conn is not None:
        ctx._conn.close()
        ctx._conn = None
    for d in targets:
        shutil.rmtree(d, ignore_errors=True)
    ctx.p(ctx.t("purge_done"))
    return 0


# ------------------------------------------------------- firewall guard
def _guard(ctx):
    return blocker.Guard(ctx.system, ctx.cfg, ctx.deps.get("nft_backend"),
                         ctx.deps.get("geteuid"), ctx.deps.get("pw"), ctx.deps.get("chown"))


def _say(ctx, msgs):
    for m in msgs:
        ctx.p(m.render(ctx.lang))


def _ask(ctx, prompt, timeout=None):
    """Prompt on the terminal; with a timeout (real terminals/pipes) silence returns ''."""
    ctx.out.write(prompt)
    ctx.out.flush()
    if timeout is not None and "ask_timeout" not in ctx.deps:
        try:
            ready, _, _ = select.select([ctx.inp], [], [], timeout)
            if not ready:
                ctx.p("")
                return ""
        except (AttributeError, ValueError, OSError, TypeError):
            pass                       # not a real file (tests): fall through to readline
    return (ctx.inp.readline() or "").strip()


def print_block_plan(ctx, plan):
    ctx.p(ctx.t("block_h_plan"))
    if plan.ports:
        ctx.p(ctx.t("block_h_owners"))
        for o in plan.owners:
            if o["proto"] is None:
                ctx.p(ctx.t("block_owner_none", port=o["port"]))
            else:
                ctx.p(ctx.t("block_owner", port=o["port"], proto=o["proto"], addr=o["addr"],
                            process=("%s (%s)" % (o["process"], o["pid"])) if o["pid"] else "?",
                            exposure=ctx.t("exp_" + o["exposure"])))
    if plan.refusals:
        ctx.p(ctx.t("block_h_refused"))
        for m in plan.refusals:
            ctx.p("  " + m.render(ctx.lang))
    if plan.ports and plan.impact:
        ctx.p(ctx.t("block_h_impact"))
        for m in plan.impact:
            ctx.p("  " + m.render(ctx.lang))
    if plan.warnings:
        ctx.p(ctx.t("block_h_warnings"))
        for m in plan.warnings:
            ctx.p("  " + m.render(ctx.lang))
    if plan.notes:
        ctx.p(ctx.t("block_h_notes"))
        for m in plan.notes:
            ctx.p("  " + m.render(ctx.lang))
    if plan.commands:
        ctx.p(ctx.t("block_h_commands"))
        for key, cmd in zip(("block_c_dryrun", "block_c_apply", "block_c_keep"), plan.commands):
            ctx.p(ctx.t(key))
            ctx.p(cmd)                  # not indented: the heredoc must stay paste-able
    ctx.p(ctx.t("block_h_rollback"))
    ctx.p("    " + plan.rollback)
    ctx.p(ctx.t("block_scope"))


def cmd_block_plan(ctx, a):
    plan = _guard(ctx).plan(a.ports, a.proto, a.expiry)
    if a.json:
        ctx.p(json.dumps(plan.as_dict(), indent=2))
    else:
        print_block_plan(ctx, plan)
    return 0 if plan.ok else 2


def cmd_block_apply(ctx, a):
    g = _guard(ctx)
    typed = forever = None
    if g.ready() is None:
        plan = g.plan(a.ports, a.proto, a.expiry)
        if plan.ok:                     # refusals are printed (and logged) by apply() below
            print_block_plan(ctx, plan)
            if not a.yes:
                typed = _ask(ctx, ctx.t("block_prompt_ports",
                                        ports=" ".join(str(p) for p in plan.ports)))
            if blocker.EXPIRIES[plan.expiry] is None:      # --yes never covers this one
                ctx.p(ctx.t("block_prompt_forever", sentence=i18n.t(blocker.FOREVER_KEY, ctx.lang)))
                forever = _ask(ctx, "> ")
    res = g.apply(a.ports, a.proto, a.expiry, typed, forever, a.yes, ctx.lang)
    _say(ctx, res.msgs)
    if not res.ok:
        return res.code or 1
    if a.no_wait:
        ctx.p(ctx.t("block_keep_hint", sec=blocker.WINDOW_SECONDS))
        return 0
    left = max(1.0, res.deadline - ctx.system.now() - 3)
    if _ask(ctx, ctx.t("block_prompt_keep", sec=blocker.WINDOW_SECONDS), left).lower() == "keep":
        k = g.keep(res.ports)
        _say(ctx, k.msgs)
        return k.code
    ctx.p(ctx.t("block_reverting", sec=blocker.WINDOW_SECONDS))
    return 0


def cmd_block_keep(ctx, a):
    res = _guard(ctx).keep(a.ports or None, a.expiry)
    _say(ctx, res.msgs)
    return res.code


def cmd_block_list(ctx, a):
    g = _guard(ctx)
    st = g.state()
    if a.json:
        ctx.p(json.dumps({k: ([b.as_dict() for b in v] if k == "blocks" else
                              (v.as_dict() if k == "banner" and v else v))
                          for k, v in st.items()}, indent=2))
        return 0 if st["available"] and st["status"] in ("ok", "absent") else 1
    if not st["available"]:
        ctx.p(ctx.t("block_unavailable"))
        return 3
    if st["status"] == "denied":
        ctx.p(ctx.t("block_list_denied"))
        return 4
    if st["status"] in ("error", "foreign"):
        ctx.p(ctx.t("block_table_foreign" if st["status"] == "foreign" else "block_state_unknown",
                    error=st["error"]))
        return 1
    if not st["blocks"]:
        ctx.p(ctx.t("block_list_none"))
        return 0
    ctx.p(ctx.t("block_list_title"))
    for b in st["blocks"]:
        if b.remaining is None:
            rem = ctx.t("block_list_forever")
        elif b.pending:
            rem = ctx.t("block_list_pending", t=blocker.fmt_remaining(b.remaining))
        else:
            rem = ctx.t("block_list_remaining", t=blocker.fmt_remaining(b.remaining))
        ctx.p(ctx.t("block_list_row", proto=b.proto.upper(), port=b.port, remaining=rem))
    ctx.p(ctx.t("block_scope"))
    return 0


def cmd_block_restore(ctx, a):
    if a.all == bool(a.port):
        ctx.p(ctx.t("block_restore_usage"))
        return 2
    res = _guard(ctx).restore(a.port, a.all)
    _say(ctx, res.msgs)
    return res.code


def cmd_block_history(ctx, a):
    g = _guard(ctx)
    text = g.history()
    if text:
        ctx.out.write(text)
    else:
        ctx.p(ctx.t("block_history_none", path=g.log.path))
    return 0


def cmd_gui(ctx, a):
    """Open the desktop window (needs tkinter and a graphical session)."""
    from . import gui
    return gui.run(ctx.system, ctx.lang, ctx.deps, ctx.deps.get("err"))


def cmd_config(ctx, a):
    p = paths.config_path(ctx.env)
    if a.init:
        ctx.p(ctx.t("config_created" if config.write_default(p) else "config_exists"))
    ctx.p(p)
    return 0


def run_cycle(ctx, engine, state, n):
    """One monitor cycle. state holds trackers and the cfg-driven counters."""
    cfg = ctx.cfg
    prober = ctx.prober()
    results = []
    for t in probes.build_targets(ctx.system, cfg):
        tr = state["trackers"].setdefault(t.host, probes.HostTracker(cfg["down_after_failures"]))
        results.append(prober.probe(t, min(cfg["probe_count"], 3), tr))
    probes.record(ctx.conn, results, ctx.system.now())
    engine.emit(alerts.probe_alerts(results, cfg))

    ut = usage.UsageTracker(ctx.conn, ctx.system)
    ut.sample()
    engine.emit(alerts.quota_alerts(ut.today_total(), ut.month_total(), cfg))

    if n % max(1, cfg["monitor_devices_every"]) == 0:
        if cfg["active_scan"]:
            try:
                devices.active_sweep(ctx.system, True, None, cfg["scan_rate_per_sec"],
                                     ctx.deps.get("poke", devices.udp_poke))
            except devices.ScanRefused as e:
                if not state.get("scan_warned"):
                    ctx.p(ctx.t(str(e)))
                    state["scan_warned"] = True
        obs = devices.DeviceStore(ctx.conn).observe(devices.read_neighbors(ctx.system),
                                                    ctx.system.now())
        engine.emit(alerts.device_alerts(obs))
    if n % max(1, cfg["monitor_ports_every"]) == 0:
        listeners, _ = ports.scan(ctx.system)
        new, _c, _b = ports.PortStore(ctx.conn).update(listeners)
        engine.emit(alerts.port_alerts(new))
    if n % max(1, cfg["monitor_dns_every"]) == 0:
        engine.emit(alerts.dns_alerts(dnscheck.check_all(ctx.system, cfg, **ctx.dns_kw())))
    return results


def cmd_monitor(ctx, a):
    sinks = [alerts.TerminalSink(ctx.out), alerts.FileSink(paths.alerts_log_path(ctx.env))]
    if ctx.cfg["notify"]:
        sinks.append(alerts.NotifySink(ctx.system))
    engine = alerts.AlertEngine(sinks, ctx.lang, ctx.cfg["alert_cooldown_sec"], ctx.system.now)
    interval = a.interval or ctx.cfg["monitor_interval_sec"]
    state, n = {"trackers": {}}, 0
    if ctx.deps.get("install_signals", True) and threading.current_thread() is threading.main_thread():
        def _term(signum, frame):
            raise KeyboardInterrupt()
        signal.signal(signal.SIGTERM, _term)
    ctx.p(ctx.t("monitor_start", interval=interval))
    try:
        while True:
            run_cycle(ctx, engine, state, n)
            n += 1
            if a.cycles and n >= a.cycles:
                break
            ctx.system.sleep(interval)
    except KeyboardInterrupt:
        pass
    ctx.p(ctx.t("monitor_stop"))
    return 0


# ---------------------------------------------------------------- parser
def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--lang", choices=["en", "es"], default=argparse.SUPPRESS)
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    ap = argparse.ArgumentParser(prog="netscope", parents=[common],
                                 description="NetScope - local LAN & internet monitor (no telemetry).")
    ap.add_argument("--version", action="version", version="netscope " + __version__)
    sub = ap.add_subparsers(dest="cmd")

    def add(name, fn, **kw):
        sp = sub.add_parser(name, parents=[common], **kw)
        sp.set_defaults(fn=fn)
        return sp

    add("report", cmd_report, help="full snapshot")
    sp = add("probe", cmd_probe, help="latency / availability")
    sp.add_argument("--count", type=int, default=None)
    sp.add_argument("--method", choices=["tcp", "ping", "auto"], default=None)
    sp = add("usage", cmd_usage, help="interface traffic totals and rate")
    sp.add_argument("--interval", type=float, default=1.0, help="seconds between the two samples")
    add("dns", cmd_dns, help="resolver timing and consistency")
    sp = add("devices", cmd_devices, help="devices on the LAN")
    sp.add_argument("--scan", action="store_true",
                    help="ACTIVE sweep of the local private subnet (max /22, rate limited)")
    sp.add_argument("--network", help="CIDR to sweep with --scan (must be RFC1918, max /22)")
    sp.add_argument("--name", metavar="MAC=NAME", help="give a device a name")
    sp.add_argument("--known", metavar="MAC", help="mark a device as known")
    add("ports", cmd_ports, help="listening ports")
    sp = add("monitor", cmd_monitor, help="foreground monitoring loop (Ctrl+C to stop)")
    sp.add_argument("--interval", type=float, default=None)
    sp.add_argument("--cycles", type=int, default=0, help=argparse.SUPPRESS)
    sp = add("export", cmd_export, help="export history as CSV")
    sp.add_argument("--csv", action="store_true", help="CSV format (the only one)")
    sp.add_argument("--table", choices=["usage", "probes", "devices"], default="usage")
    sp.add_argument("--out", help="output file (default: stdout)")
    sp = add("purge", cmd_purge, help="delete NetScope's own data directories")
    sp.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    sp = add("config", cmd_config, help="show config path")
    sp.add_argument("--init", action="store_true", help="write a default config file if missing")
    add("gui", cmd_gui, help="desktop window (tkinter): dashboard, usage, DNS, devices, ports, alerts, firewall")
    sp = add("block", None, help="Firewall guard: visible, reversible inbound port blocks (nftables)")
    ap.block_parser = sp
    bsub = sp.add_subparsers(dest="block_cmd")

    def badd(name, fn, **kw):
        b = bsub.add_parser(name, parents=[common], **kw)
        b.set_defaults(fn=fn)
        return b

    def block_opts(b):
        b.add_argument("ports", nargs="+", metavar="PORT",
                       help="explicit port numbers (no ranges, no 'all', max %d)" % blocker.MAX_PORTS)
        b.add_argument("--proto", choices=["tcp", "udp", "both"], default="both")
        b.add_argument("--expiry", default=blocker.DEFAULT_EXPIRY, choices=list(blocker.EXPIRIES),
                       help="5m | 15m (default) | 1h | 24h | forever (= until I restore)")
    b = badd("plan", cmd_block_plan, help="show owners, impact, exact nft commands and rollback; changes nothing")
    block_opts(b)
    b = badd("apply", cmd_block_apply, help="block ports (needs root, typed confirmation, 60 s trial)")
    block_opts(b)
    b.add_argument("--yes", action="store_true",
                   help="skip the typed port confirmation (explicit ports only; never for 'forever')")
    b.add_argument("--no-wait", action="store_true", help="do not wait for the keep prompt; use `block keep`")
    b = badd("keep", cmd_block_keep, help="confirm blocks still in their 60 s trial window")
    b.add_argument("ports", nargs="*", metavar="PORT")
    b.add_argument("--expiry", default=None, choices=list(blocker.EXPIRIES))
    badd("list", cmd_block_list, help="active blocks with remaining time")
    b = badd("restore", cmd_block_restore, help="unblock a port, or --all (deletes table inet netscope)")
    b.add_argument("port", nargs="?")
    b.add_argument("--all", action="store_true")
    badd("history", cmd_block_history, help="print the firewall change log")
    return ap


def detect_lang(env):
    v = env.get("NETSCOPE_LANG") or env.get("LC_ALL") or env.get("LANG") or ""
    return "es" if v.lower().startswith("es") else "en"


def main(argv=None, system=None, out=None, inp=None, deps=None):
    system = system or System()
    out = out or sys.stdout
    inp = inp or sys.stdin
    ap = build_parser()
    a = ap.parse_args(argv)
    if not getattr(a, "fn", None):
        (ap.block_parser if getattr(a, "cmd", None) == "block" else ap).print_help(out)
        return 0
    a.json = getattr(a, "json", False)
    ctx = Ctx(system, out, inp, getattr(a, "lang", None) or detect_lang(system.env), deps)
    try:
        return a.fn(ctx, a)
    finally:
        if ctx._conn is not None:
            ctx._conn.close()


if __name__ == "__main__":
    sys.exit(main())
