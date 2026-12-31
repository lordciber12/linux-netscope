"""``netscope gui``: tkinter front-end (dark theme). All logic lives in gui_model / charts / blocker.

This module only builds widgets and draws what the pure modules compute. It never runs anything
privileged by itself: the firewall flow shows the exact command and only after an explicit
confirmation (ticked box + button, or a dialog) hands it to ``pkexec`` through
``gui_model.run_privileged``. Otherwise the user is told to run the printed ``sudo`` command.
"""
import os
import queue
import sys
import time

from . import blocker, charts, i18n, paths
from . import gui_model as gm
from .gui_model import THEME

try:                                    # tkinter is optional: a missing module is a clean message
    import tkinter as tk
    from tkinter import messagebox, simpledialog, ttk
    TK_ERROR = None
except ImportError as _e:               # pragma: no cover - depends on the machine
    tk = ttk = messagebox = simpledialog = None
    TK_ERROR = _e

usage_human = gm.human_bytes
POLL_MS = 200
TICK_MS = 500


def split_ports(text):
    """'8080, 9090 7000' -> ['8080', '9090', '7000'] (the guard rejects ranges / 'all' itself)."""
    return [t for t in text.replace(",", " ").split() if t]


class App:
    def __init__(self, root, system, lang="en", deps=None, worker_cls=None):
        self.root = root
        self.system = system
        self.lang = lang if lang in i18n.TABLES else "en"
        self.deps = deps or {}
        self.is_root = (self.deps.get("geteuid") or os.geteuid)() == 0
        self.q = queue.Queue()
        self.worker = (worker_cls or gm.Worker)(system, self.q, deps=self.deps)
        self.tracker = gm.BlockTracker()
        self.snap = None
        self.block_state = None          # last kernel state that was readable (or admin check)
        self.countdown = None
        self.job = None                  # "apply" | "keep" | "revert" | "restore_all" | "check" | None
        self.chain = []
        self.pv = None                   # PlanView of the current plan
        self.plan_obj = None
        self.applying = None
        self.revert_ports = []
        self.last_sudo = ""
        self.plan_ctx = None
        self.chart_name = None
        self.usage_period = "day"
        self._tr = []
        self._build()
        self.status.config(text=self.t("gui_no_data_yet"))
        self.worker.start()
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(POLL_MS, self._poll)
        root.after(TICK_MS, self._tick)

    # ------------------------------------------------------------ i18n plumbing
    def t(self, key, **kw):
        return i18n.t(key, self.lang, **kw)

    def tr(self, setter, key):
        """Register a translatable text: setter(text) is called now and on every language switch."""
        self._tr.append((setter, key))
        setter(self.t(key))

    def label(self, parent, key, **kw):
        w = ttk.Label(parent, **kw)
        self.tr(lambda s, w=w: w.config(text=s), key)
        return w

    def button(self, parent, key, cmd, **kw):
        w = ttk.Button(parent, command=cmd, **kw)
        self.tr(lambda s, w=w: w.config(text=s), key)
        return w

    def retranslate(self):
        for setter, key in self._tr:
            setter(self.t(key))
        self.render_all()

    def set_lang(self, lang):
        self.lang = lang
        self.retranslate()

    # ------------------------------------------------------------------ layout
    def _style(self):
        st = ttk.Style(self.root)
        try:
            st.theme_use("clam")
        except Exception:
            pass
        T = THEME
        self.root.configure(bg=T["bg"])
        st.configure(".", background=T["bg"], foreground=T["text"], fieldbackground=T["panel"],
                     bordercolor=T["border"], lightcolor=T["panel"], darkcolor=T["panel"])
        st.configure("TFrame", background=T["bg"])
        st.configure("Panel.TFrame", background=T["panel"])
        st.configure("TLabel", background=T["bg"], foreground=T["text"])
        st.configure("Panel.TLabel", background=T["panel"], foreground=T["text"])
        st.configure("Muted.TLabel", background=T["bg"], foreground=T["muted"])
        st.configure("Big.TLabel", background=T["panel"], foreground=T["accent"], font=("TkDefaultFont", 16, "bold"))
        st.configure("TButton", background=T["panel"], foreground=T["text"], padding=6)
        st.map("TButton", background=[("active", T["border"]), ("disabled", T["bg"])],
               foreground=[("disabled", T["muted"])])
        st.configure("Accent.TButton", background=T["accent"], foreground=T["bg"])
        st.map("Accent.TButton", background=[("active", T["purple"]), ("disabled", T["bg"])],
               foreground=[("disabled", T["muted"])])
        st.configure("Danger.TButton", background=T["red"], foreground="#ffffff", font=("TkDefaultFont", 10, "bold"))
        st.map("Danger.TButton", background=[("active", "#c93c37"), ("disabled", T["bg"])])
        st.configure("TNotebook", background=T["bg"], bordercolor=T["border"])
        st.configure("TNotebook.Tab", background=T["panel"], foreground=T["muted"], padding=(12, 6))
        st.map("TNotebook.Tab", background=[("selected", T["bg"])], foreground=[("selected", T["accent"])])
        st.configure("Treeview", background=T["panel"], foreground=T["text"], fieldbackground=T["panel"],
                     rowheight=24, bordercolor=T["border"])
        st.configure("Treeview.Heading", background=T["border"], foreground=T["accent"])
        st.map("Treeview", background=[("selected", T["purple"])])
        st.configure("TCheckbutton", background=T["bg"], foreground=T["text"])
        st.configure("TRadiobutton", background=T["bg"], foreground=T["text"])
        st.configure("TCombobox", fieldbackground=T["panel"], background=T["panel"], foreground=T["text"])
        st.configure("TEntry", fieldbackground=T["panel"], foreground=T["text"], insertcolor=T["text"])

    def _build(self):
        self.root.title("NetScope")
        self.root.geometry("1000x680")
        self.root.minsize(760, 520)
        self._style()
        top = ttk.Frame(self.root)
        top.pack(fill="x", padx=10, pady=(8, 0))
        ttk.Label(top, text="NetScope", style="Big.TLabel").pack(side="left")
        self.status = ttk.Label(top, style="Muted.TLabel")
        self.status.pack(side="left", padx=12)
        # always visible, whatever the active tab or state
        self.restore_all_btn = self.button(top, "gui_restore_all", self.on_restore_all, style="Danger.TButton")
        self.restore_all_btn.pack(side="right")
        self.lang_btn = ttk.Button(top, command=lambda: self.set_lang("en" if self.lang == "es" else "es"))
        self.tr(lambda s: self.lang_btn.config(text=s), "gui_lang_switch")
        self.lang_btn.pack(side="right", padx=8)
        self.banner_wrap = ttk.Frame(self.root)
        self.banner_wrap.pack(fill="x", padx=10, pady=6)
        self.banner = tk.Label(self.banner_wrap, bg=THEME["red"], fg="#ffffff", font=("TkDefaultFont", 11, "bold"),
                               anchor="w", padx=12, pady=6)
        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self.tabs = {}
        for key in ("dashboard", "usage", "dns", "devices", "ports", "alerts", "firewall"):
            f = ttk.Frame(self.nb)
            self.nb.add(f, text="")
            self.tabs[key] = f
            idx = len(self.tabs) - 1
            self.tr(lambda s, i=idx: self.nb.tab(i, text=s), "gui_tab_" + key)
        self._tab_dashboard(self.tabs["dashboard"])
        self._tab_usage(self.tabs["usage"])
        self._tab_dns(self.tabs["dns"])
        self._tab_devices(self.tabs["devices"])
        self._tab_ports(self.tabs["ports"])
        self._tab_alerts(self.tabs["alerts"])
        self._tab_firewall(self.tabs["firewall"])

    def tree(self, parent, cols, widths=None):
        """Treeview whose headings are translated: cols = [(id, i18n key), ...]."""
        fr = ttk.Frame(parent)
        tv = ttk.Treeview(fr, columns=[c for c, _k in cols], show="headings", selectmode="browse")
        for i, (c, k) in enumerate(cols):
            self.tr(lambda s, c=c: tv.heading(c, text=s), k)
            tv.column(c, width=(widths or {}).get(c, 120), anchor="w")
        sb = ttk.Scrollbar(fr, orient="vertical", command=tv.yview)
        tv.configure(yscrollcommand=sb.set)
        tv.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        tv.tag_configure("bad", foreground=THEME["red"])
        tv.tag_configure("warn", foreground=THEME["amber"])
        tv.tag_configure("good", foreground=THEME["green"])
        return fr, tv

    def fill(self, tv, rows, tags=None, iids=None):
        sel = tv.selection()
        tv.delete(*tv.get_children())
        for i, r in enumerate(rows):
            tv.insert("", "end", iid=iids[i] if iids else None, values=r,
                      tags=(tags[i],) if tags and tags[i] else ())
        for s in sel:
            if tv.exists(s):
                tv.selection_set(s)

    # --------------------------------------------------------------- Dashboard
    def _tab_dashboard(self, f):
        card = ttk.Frame(f, style="Panel.TFrame")
        card.pack(fill="x", padx=6, pady=6)
        self.diag_title = ttk.Label(card, style="Panel.TLabel")
        self.tr(lambda s: self.diag_title.config(text=s), "diagnosis")
        self.diag_title.pack(anchor="w", padx=10, pady=(8, 0))
        self.diag_line = tk.Label(card, bg=THEME["panel"], fg=THEME["muted"], anchor="w", justify="left",
                                  wraplength=900, font=("TkDefaultFont", 13, "bold"))
        self.diag_line.pack(fill="x", padx=10, pady=2)
        self.diag_scope = ttk.Label(card, style="Panel.TLabel")
        self.diag_scope.pack(anchor="w", padx=10, pady=(0, 4))
        self.rate_label = ttk.Label(card, style="Big.TLabel")
        self.rate_label.pack(anchor="w", padx=10, pady=(0, 8))
        bar = ttk.Frame(f)
        bar.pack(fill="x", padx=6)
        self.label(bar, "gui_latency_of").pack(side="left")
        self.target_var = tk.StringVar()
        self.target_cb = ttk.Combobox(bar, textvariable=self.target_var, state="readonly", width=28)
        self.target_cb.bind("<<ComboboxSelected>>", lambda _e: self.draw_latency())
        self.target_cb.pack(side="left", padx=6)
        self.button(bar, "gui_refresh", lambda: self.ask("refresh")).pack(side="right")
        self.lat_canvas = tk.Canvas(f, bg=THEME["panel"], highlightthickness=0, height=240)
        self.lat_canvas.pack(fill="both", expand=True, padx=6, pady=6)
        self.lat_canvas.bind("<Configure>", lambda _e: self.draw_latency())
        fr, self.probe_tv = self.tree(f, [("t", "col_target"), ("s", "col_state"), ("l", "col_loss"),
                                           ("a", "gui_col_avg_ms")], {"t": 260})
        fr.pack(fill="x", padx=6, pady=(0, 6))
        self.label(f, "gui_legend_latency", style="Muted.TLabel").pack(anchor="w", padx=8)

    def _axes(self, c, chart, fmt):
        x0, y0, x1, y1 = chart.box
        for y, v in chart.ticks:
            c.create_line(x0, y, x1, y, fill=THEME["border"])
            c.create_text(x0 - 6, y, text=fmt(v), fill=THEME["muted"], anchor="e", font=("TkDefaultFont", 8))
        c.create_line(x0, y1, x1, y1, fill=THEME["muted"])

    def draw_latency(self):
        c = self.lat_canvas
        c.delete("all")
        name = self.target_var.get() or self.chart_name
        samples = self.worker.history.get(name) if name else []
        w, h = max(c.winfo_width(), 200), max(c.winfo_height(), 120)
        if not samples:
            c.create_text(w / 2, h / 2, text=self.t("gui_no_data_yet"), fill=THEME["muted"])
            return
        ch = charts.line_chart(samples, w, h)
        self._axes(c, ch, lambda v: ("%g ms" % v))
        for seg in ch.segments:
            c.create_line(*[v for p in seg for v in p], fill=THEME["accent"], width=2)
        for x, y in ch.dots:
            c.create_oval(x - 3, y - 3, x + 3, y + 3, fill=THEME["accent"], outline="")
        for x, y in ch.loss_markers:         # a red cross on the axis: that probe was LOST
            c.create_line(x - 4, y - 8, x + 4, y, fill=THEME["red"], width=2)
            c.create_line(x - 4, y, x + 4, y - 8, fill=THEME["red"], width=2)
        c.create_text(ch.box[2], ch.box[1] - 2, text=self.t("gui_chart_loss_legend"), fill=THEME["red"],
                      anchor="ne", font=("TkDefaultFont", 8))

    # ------------------------------------------------------------- Data usage
    def _tab_usage(self, f):
        bar = ttk.Frame(f)
        bar.pack(fill="x", padx=6, pady=6)
        self.period_var = tk.StringVar(value="day")
        for p, k in (("hour", "gui_per_hour"), ("day", "gui_per_day"), ("month", "gui_per_month")):
            rb = ttk.Radiobutton(bar, variable=self.period_var, value=p, command=self.draw_usage)
            self.tr(lambda s, rb=rb: rb.config(text=s), k)
            rb.pack(side="left", padx=6)
        self.usage_canvas = tk.Canvas(f, bg=THEME["panel"], highlightthickness=0)
        self.usage_canvas.pack(fill="both", expand=True, padx=6, pady=6)
        self.usage_canvas.bind("<Configure>", lambda _e: self.draw_usage())
        self.label(f, "usage_note", style="Muted.TLabel").pack(anchor="w", padx=8, pady=(0, 6))

    def draw_usage(self):
        c = self.usage_canvas
        c.delete("all")
        w, h = max(c.winfo_width(), 200), max(c.winfo_height(), 120)
        rows = gm.usage_chart_rows(self.snap.usage.get(self.period_var.get(), [])) if self.snap else []
        if not rows:
            c.create_text(w / 2, h / 2, text=self.t("usage_none"), fill=THEME["muted"])
            return
        ch = charts.bar_chart(rows, w, h)
        self._axes(c, ch, lambda v: usage_human(v))
        keep = set(charts.thin_labels(len(ch.bars), max(2, int((w - 80) / 48))))
        for i, b in enumerate(ch.bars):
            c.create_rectangle(*b.rx, fill=THEME["accent"], outline="")
            c.create_rectangle(*b.tx, fill=THEME["purple"], outline="")
            if i in keep:
                c.create_text((b.rx[0] + b.rx[2]) / 2, ch.box[3] + 12, text=charts.short_label(b.label),
                              fill=THEME["muted"], font=("TkDefaultFont", 8))
        c.create_text(ch.box[2], ch.box[1] - 2, text=self.t("gui_chart_bar_legend"), fill=THEME["muted"],
                      anchor="ne", font=("TkDefaultFont", 8))

    # --------------------------------------------------------- DNS / Ports / Alerts
    def _tab_dns(self, f):
        bar = ttk.Frame(f)
        bar.pack(fill="x", padx=6, pady=6)
        self.dns_summary = ttk.Label(bar, style="Muted.TLabel")
        self.dns_summary.pack(side="left")
        self.button(bar, "gui_refresh", lambda: self.ask("refresh")).pack(side="right")
        fr, self.dns_tv = self.tree(f, [("n", "dns_name"), ("r", "gui_col_resolver"), ("s", "col_state"),
                                         ("m", "gui_col_ms"), ("a", "gui_col_answer")],
                                    {"n": 150, "r": 260, "s": 90, "m": 80, "a": 300})
        fr.pack(fill="both", expand=True, padx=6, pady=6)

    def _tab_ports(self, f):
        bar = ttk.Frame(f)
        bar.pack(fill="x", padx=6, pady=6)
        self.ports_note = ttk.Label(bar, style="Muted.TLabel")
        self.ports_note.pack(side="left")
        self.button(bar, "gui_plan_selected", self.on_plan_selected_port).pack(side="right")
        fr, self.ports_tv = self.tree(f, [("p", "col_proto"), ("a", "col_address"), ("n", "gui_col_port"),
                                           ("e", "col_exposure"), ("o", "col_process")],
                                      {"p": 70, "a": 260, "n": 80, "e": 120, "o": 260})
        fr.pack(fill="both", expand=True, padx=6, pady=6)

    def _tab_alerts(self, f):
        self.label(f, "gui_alerts_note", style="Muted.TLabel").pack(anchor="w", padx=8, pady=6)
        fr, self.alerts_tv = self.tree(f, [("t", "gui_col_time"), ("s", "gui_col_severity"),
                                            ("k", "gui_col_kind"), ("x", "gui_col_message")],
                                       {"t": 150, "s": 90, "k": 100, "x": 560})
        fr.pack(fill="both", expand=True, padx=6, pady=6)

    # ----------------------------------------------------------------- Devices
    def _tab_devices(self, f):
        bar = ttk.Frame(f)
        bar.pack(fill="x", padx=6, pady=6)
        self.button(bar, "gui_rename", self.on_rename).pack(side="left")
        self.button(bar, "gui_mark_known", self.on_mark_known).pack(side="left", padx=6)
        self.button(bar, "gui_scan", self.on_scan).pack(side="right")
        fr, self.dev_tv = self.tree(f, [("m", "gui_col_mac"), ("i", "gui_col_ip"), ("n", "col_name_vendor"),
                                         ("k", "col_known"), ("l", "col_last_seen")],
                                    {"m": 150, "i": 130, "n": 260, "k": 80, "l": 150})
        fr.pack(fill="both", expand=True, padx=6, pady=6)
        self.label(f, "devices_note", style="Muted.TLabel", wraplength=900).pack(anchor="w", padx=8, pady=(0, 4))
        self.dev_msg = ttk.Label(f, style="Muted.TLabel")
        self.dev_msg.pack(anchor="w", padx=8, pady=(0, 6))

    # ---------------------------------------------------------------- Firewall
    def _tab_firewall(self, f):
        inner = ttk.Notebook(f)
        inner.pack(fill="both", expand=True, padx=4, pady=4)
        guard, hist = ttk.Frame(inner), ttk.Frame(inner)
        inner.add(guard, text="")
        inner.add(hist, text="")
        self.tr(lambda s: inner.tab(0, text=s), "gui_fw_guard")
        self.tr(lambda s: inner.tab(1, text=s), "gui_fw_history")
        self.label(guard, "block_scope", style="Muted.TLabel", wraplength=900).pack(anchor="w", padx=8, pady=(6, 2))
        self.fw_status = tk.Label(guard, bg=THEME["bg"], fg=THEME["amber"], anchor="w", justify="left", wraplength=900)
        self.fw_status.pack(fill="x", padx=8)
        row = ttk.Frame(guard)
        row.pack(fill="x", padx=8, pady=4)
        self.label(row, "gui_fw_active").pack(side="left")
        self.button(row, "gui_fw_check_admin", self.on_check_state).pack(side="right")
        fr, self.blocks_tv = self.tree(guard, [("p", "col_proto"), ("n", "gui_col_port"), ("r", "gui_col_remaining")],
                                       {"p": 80, "n": 80, "r": 300})
        self.blocks_tv.configure(height=3)
        fr.pack(fill="x", padx=8)
        form = ttk.Frame(guard)
        form.pack(fill="x", padx=8, pady=6)
        self.ports_var, self.proto_var, self.expiry_var = tk.StringVar(), tk.StringVar(value="both"), tk.StringVar(value="15m")
        self.label(form, "gui_fw_ports").pack(side="left")
        e = ttk.Entry(form, textvariable=self.ports_var, width=18)
        e.pack(side="left", padx=6)
        self.label(form, "gui_fw_proto").pack(side="left")
        ttk.Combobox(form, textvariable=self.proto_var, values=list(gm.GUI_PROTOS), state="readonly",
                     width=6).pack(side="left", padx=6)
        self.label(form, "gui_fw_expiry").pack(side="left")
        ttk.Combobox(form, textvariable=self.expiry_var, values=list(gm.GUI_EXPIRIES), state="readonly",
                     width=6).pack(side="left", padx=6)
        self.button(form, "gui_fw_make_plan", self.on_plan).pack(side="left", padx=6)
        for v in (self.ports_var, self.proto_var, self.expiry_var):
            v.trace_add("write", lambda *_a: self.invalidate_plan())
        self.label(guard, "gui_fw_forever_note", style="Muted.TLabel").pack(anchor="w", padx=8)
        self.plan_text = tk.Text(guard, height=10, bg=THEME["panel"], fg=THEME["text"], wrap="word",
                                 relief="flat", state="disabled", insertbackground=THEME["text"])
        self.plan_text.pack(fill="both", expand=True, padx=8, pady=4)
        self.cmd_var = tk.StringVar()
        cmdrow = ttk.Frame(guard)
        cmdrow.pack(fill="x", padx=8)
        self.label(cmdrow, "gui_fw_will_run", style="Muted.TLabel").pack(side="left")
        ttk.Entry(cmdrow, textvariable=self.cmd_var, state="readonly").pack(side="left", fill="x", expand=True, padx=6)
        self.confirm_var = tk.BooleanVar(value=False)
        crow = ttk.Frame(guard)
        crow.pack(fill="x", padx=8, pady=6)
        self.confirm_cb = ttk.Checkbutton(crow, variable=self.confirm_var, command=self.update_buttons)
        self.tr(lambda s: self.confirm_cb.config(text=s), "gui_fw_confirm")
        self.confirm_cb.pack(side="left")
        self.apply_btn = self.button(crow, "gui_fw_apply", self.on_apply, style="Accent.TButton")
        self.apply_btn.pack(side="left", padx=10)
        self.cd_row = ttk.Frame(guard)
        self.cd_label = tk.Label(self.cd_row, bg=THEME["bg"], fg=THEME["amber"], font=("TkDefaultFont", 12, "bold"))
        self.cd_label.pack(side="left")
        self.button(self.cd_row, "gui_fw_keep", self.on_keep, style="Accent.TButton").pack(side="left", padx=8)
        self.button(self.cd_row, "gui_fw_revert", self.on_revert).pack(side="left")
        self.fw_msg = tk.Label(guard, bg=THEME["bg"], fg=THEME["text"], anchor="w", justify="left", wraplength=900)
        self.fw_msg.pack(fill="x", padx=8, pady=(0, 6))
        hb = ttk.Frame(hist)
        hb.pack(fill="x", padx=6, pady=6)
        self.hist_path = ttk.Label(hb, style="Muted.TLabel")
        self.hist_path.pack(side="left")
        self.button(hb, "gui_refresh", lambda: self.ask("history")).pack(side="right")
        self.hist_text = tk.Text(hist, bg=THEME["panel"], fg=THEME["text"], wrap="none", relief="flat", state="disabled")
        self.hist_text.pack(fill="both", expand=True, padx=6, pady=6)
        self.update_buttons()

    @staticmethod
    def set_text(widget, text):
        widget.config(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.config(state="disabled")

    # ----------------------------------------------------------------- actions
    def ask(self, op, **kw):
        self.worker.submit(op, **kw)

    def say(self, text, color="text"):
        self.fw_msg.config(text=text, fg=THEME[color])

    def invalidate_plan(self):
        self.pv, self.plan_obj = None, None
        self.confirm_var.set(False)
        self.cmd_var.set("")
        self.set_text(self.plan_text, "")
        self.update_buttons()

    def update_buttons(self):
        ok = gm.can_apply(self.pv, self.confirm_var.get(), self.job is not None)
        self.apply_btn.config(state="normal" if ok else "disabled")

    def on_plan(self):
        ports = split_ports(self.ports_var.get())
        if not ports:
            self.say(self.t("block_err_no_ports"), "red")
            return
        self.plan_ctx = (self.proto_var.get(), self.expiry_var.get())
        self.ask("plan", ports=ports, proto=self.plan_ctx[0], expiry=self.plan_ctx[1])

    def show_plan(self):
        if not self.plan_obj:
            return
        proto, expiry = self.plan_ctx
        self.pv = gm.plan_view(self.plan_obj, self.lang, expiry, proto, self.is_root,
                               gm.src_path_if_source_run())
        text = self.pv.text
        if self.pv.ok:
            text += "\n\n" + self.t("block_h_commands") + "\n" + "\n".join(self.pv.commands)
            text += "\n\n" + self.t("block_h_rollback") + "\n    " + self.plan_obj.rollback
            text += "\n\n" + self.t("gui_fw_sudo_alt") + "\n    " + self.pv.sudo_text
            self.cmd_var.set(self.pv.run_text or self.t("gui_fw_running_as_root"))
        else:
            self.cmd_var.set("")
        self.set_text(self.plan_text, text)
        self.update_buttons()

    def on_apply(self):
        if not gm.can_apply(self.pv, self.confirm_var.get(), self.job is not None):
            return
        proto, expiry = self.plan_ctx
        self.job = "apply"
        self.applying = (list(self.pv.ports), proto, expiry)
        self.last_sudo = self.pv.sudo_text
        self.say(self.t("gui_fw_working"), "amber")
        if self.is_root:
            self.ask("apply_root", ports=[str(p) for p in self.pv.ports], proto=proto, expiry=expiry, confirmed=True)
        else:
            self.ask("priv", argv=self.pv.apply_argv, confirmed=True)
        self.update_buttons()

    def pending_ports(self):
        return sorted({t.port for t in self.tracker.items if t.pending})

    def _priv_or_root(self, action, ports_, root_op, root_kw, label_job):
        self.job = label_job
        self.say(self.t("gui_fw_working"), "amber")
        if self.is_root:
            self.ask(root_op, **root_kw)
        else:
            argv = gm.privileged_argv(action, ports_, src_path=gm.src_path_if_source_run())
            self.last_sudo = gm.command_text(gm.sudo_argv(argv))
            self.ask("priv", argv=argv, confirmed=True)
        self.update_buttons()

    def on_keep(self):
        ports_ = self.pending_ports()
        if ports_:
            self._priv_or_root("keep", ports_, "keep_root", {"ports": [str(p) for p in ports_]}, "keep")

    def on_revert(self):
        ports_ = self.pending_ports()
        if not ports_:
            return
        self.job = "revert"
        self.chain = []
        for p in ports_:
            if self.is_root:
                self.chain.append(("restore_root", {"port": str(p)}))
            else:
                argv = gm.privileged_argv("restore", [p], src_path=gm.src_path_if_source_run())
                self.chain.append(("priv", {"argv": argv, "confirmed": True}))
        self.revert_ports = ports_
        self.say(self.t("gui_fw_working"), "amber")
        self.next_chain()

    def next_chain(self):
        op, kw = self.chain.pop(0)
        if op == "priv":
            self.last_sudo = gm.command_text(gm.sudo_argv(kw["argv"]))
        self.ask(op, **kw)

    def on_restore_all(self):
        """Always available. Explicit dialog with the exact command, then (maybe) pkexec."""
        argv = gm.privileged_argv("restore", all_=True, src_path=gm.src_path_if_source_run())
        shown = "netscope block restore --all" if self.is_root else gm.command_text(argv)
        if not messagebox.askyesno(self.t("gui_restore_all"), self.t("gui_confirm_restore_all", cmd=shown,
                                                                    rollback=blocker.ROLLBACK_COMMAND),
                                   parent=self.root):
            return
        self.chain = []
        self.job = "restore_all"
        self.say(self.t("gui_fw_working"), "amber")
        if self.is_root:
            self.ask("restore_root", all_=True)
        else:
            self.last_sudo = gm.command_text(gm.sudo_argv(argv))
            self.ask("priv", argv=argv, confirmed=True)
        self.update_buttons()

    def on_check_state(self):
        if self.is_root:
            self.ask("refresh")
            return
        argv = gm.privileged_argv("list", src_path=gm.src_path_if_source_run())
        if not messagebox.askyesno(self.t("gui_fw_check_admin"), self.t("gui_confirm_check", cmd=gm.command_text(argv)),
                                   parent=self.root):
            return
        self.job = "check"
        self.last_sudo = gm.command_text(gm.sudo_argv(argv))
        self.ask("priv", argv=argv, confirmed=True)

    def on_plan_selected_port(self):
        sel = self.ports_tv.selection()
        if not sel:
            return
        self.ports_var.set(str(self.ports_tv.item(sel[0], "values")[2]))
        self.nb.select(self.tabs["firewall"])
        self.on_plan()

    def on_rename(self):
        sel = self.dev_tv.selection()
        if sel:
            name = simpledialog.askstring(self.t("gui_rename"), self.t("gui_rename_prompt", mac=sel[0]), parent=self.root)
            if name:
                self.ask("rename", mac=sel[0], name=name)

    def on_mark_known(self):
        sel = self.dev_tv.selection()
        if sel:
            self.ask("known", mac=sel[0], known=True)

    def on_scan(self):
        net, err = gm.scan_target(self.system)
        if err:
            self.dev_msg.config(text=self.t(err))
            return
        if messagebox.askyesno(self.t("gui_scan"), self.t("gui_scan_confirm", net=net,
                                                         rate=self.worker.cfg["scan_rate_per_sec"]), parent=self.root):
            self.dev_msg.config(text=self.t("gui_scan_running", net=net))
            self.ask("scan")

    # ------------------------------------------------------- worker -> UI queue
    def _poll(self):
        try:
            while True:
                msg = self.q.get_nowait()
                if msg[0] == "snapshot":
                    self.on_snapshot(msg[1])
                elif msg[0] == "result":
                    self.on_result(msg[1], msg[2])
                elif msg[0] == "error":
                    self.on_error(msg[1])
        except queue.Empty:
            pass
        self.root.after(POLL_MS, self._poll)

    def on_error(self, text):
        self.status.config(text=text, foreground=THEME["red"])
        if self.job:
            self.job, self.chain = None, []
            self.say(text, "red")
            self.update_buttons()

    def on_snapshot(self, s):
        self.snap = s
        if s.block and s.block.get("active") is not None:
            self.block_state = s.block
        if self.chart_name is None:
            self.chart_name = self.worker.history.default_name(s.results)
            self.target_var.set(self.chart_name or "")
        txt = time.strftime("%H:%M:%S", time.localtime(s.ts))
        if s.fresh_alerts:
            txt += "   |   " + gm.alert_text(s.fresh_alerts[-1], self.lang)
        self.status.config(text=self.t("gui_updated", ts=txt), foreground=THEME["muted"])
        self.render_all()

    def on_result(self, op, payload):
        if op == "plan":
            self.plan_obj = payload
            self.show_plan()
        elif op == "history":
            self.set_text(self.hist_text, payload or self.t("block_history_none", path=paths.firewall_log_path(self.system.env)))
            self.hist_path.config(text=paths.firewall_log_path(self.system.env))
        elif op == "scan":
            self.dev_msg.config(text=self.t(payload["key"], n=payload["n"]))
        elif op in ("apply_root", "keep_root", "restore_root", "priv"):
            self.on_job_result(op, payload)
        elif op in ("rename", "known") and not payload:
            self.dev_msg.config(text=self.t("device_not_found"))

    def on_job_result(self, op, r):
        """r is a blocker.Result (root path) or gm.PrivResult (pkexec path)."""
        now = self.system.now()
        priv = isinstance(r, gm.PrivResult)
        ok = r.ok
        if priv:
            msg = self.t(r.key, cmd=self.last_sudo)
            tail = (r.err or r.out or "").strip()
            if not ok and tail and r.key == "gui_priv_failed":
                msg += "\n" + tail[-400:]
        else:
            msg = "\n".join(m.render(self.lang) for m in r.msgs)
            if not ok and r.code == 4:          # not root after all: show what to run by hand
                msg += "\n" + self.t("gui_priv_denied", cmd=self.last_sudo)
        job = self.job
        if ok and self.chain and job == "revert":
            self.next_chain()
            return
        self.job = None
        if ok:
            if job == "apply":
                ports_, proto, expiry = self.applying
                protos = blocker.protos_for(proto)
                self.tracker.add(ports_, protos, now, expiry)
                deadline = getattr(r, "deadline", None) or (now + blocker.WINDOW_SECONDS - 3)
                self.countdown = gm.Countdown(deadline)
            elif job == "keep":
                self.tracker.keep(now)
                self.countdown = None
            elif job == "revert":
                self.tracker.remove(self.revert_ports)
                self.countdown = None
            elif job == "restore_all":
                self.tracker.remove()
                self.countdown = None
            elif job == "check" and priv and r.state is not None:
                self.block_state = r.state
            if job in ("apply", "keep", "revert", "restore_all"):
                self.block_state = None      # stale: the tracker drives the banner until fresh state
                self.ask("history")
                if self.is_root:
                    self.ask("refresh")
            self.say(msg, "green")
        else:
            self.say(msg, "red")
        self.render_firewall()
        self.update_banner()
        self.update_buttons()

    def _tick(self):
        now = self.system.now()
        if self.countdown:
            if self.countdown.expired(now):
                self.countdown = None
                if self.job is None:
                    self.say(self.t("gui_window_ended"), "amber")
            else:
                self.cd_label.config(text=self.countdown.label(now, self.lang))
        self.show_countdown(bool(self.countdown))
        self.update_banner()
        self.root.after(TICK_MS, self._tick)

    def show_countdown(self, on):
        mapped = bool(self.cd_row.winfo_ismapped())
        if on and not mapped:
            self.cd_row.pack(fill="x", padx=8, pady=4, before=self.fw_msg)
        elif not on and mapped:
            self.cd_row.pack_forget()

    # ------------------------------------------------------------------ render
    def update_banner(self):
        b = gm.banner_state(self.block_state, self.tracker, self.system.now(), self.lang)
        if b.visible:
            self.banner.config(text="\u26a0  " + b.text, bg=THEME[b.color])
            if not self.banner.winfo_ismapped():
                self.banner.pack(fill="x")
        elif self.banner.winfo_ismapped():
            self.banner.pack_forget()

    def render_all(self):
        s = self.snap
        if s:
            self.render_dashboard(s)
            self.draw_usage()
            self.render_dns(s)
            self.render_devices(s)
            self.render_ports(s)
        self.render_alerts()
        self.render_firewall()
        self.show_plan()
        self.update_banner()

    def render_dashboard(self, s):
        text, color, scope = gm.diagnosis_view(s.diagnosis, self.lang)
        self.diag_line.config(text=text, fg=THEME[color])
        self.diag_scope.config(text=self.t("gui_scope_prefix") + " " + self.t(scope))
        self.rate_label.config(text=self.t("usage_rate_title") + " " + gm.rate_line(s.rx_rate, s.tx_rate, self.lang))
        names = self.worker.history.names()
        self.target_cb.config(values=names)
        rows = gm.probe_rows(s.results, self.lang)
        self.fill(self.probe_tv, rows, ["good" if r.up else "bad" for r in s.results])
        self.draw_latency()

    def render_dns(self, s):
        if s.dns is not None:
            self.dns_report = s.dns
        rep = getattr(self, "dns_report", None)
        if rep is None:
            return
        self.dns_summary.config(text=gm.dns_summary(rep, self.lang))
        rows = gm.dns_rows(rep, self.lang)
        tags = [("bad" if r["status"] == "failing" else "warn" if r["status"] == "slow" else None)
                for it in rep["results"] for r in it["resolvers"]]
        self.fill(self.dns_tv, rows, tags)

    def render_devices(self, s):
        if s.devices is not None:
            self.devs = s.devices
        devs = getattr(self, "devs", None)
        if devs is None:
            return
        ordered = sorted(devs, key=lambda d: (d.known, d.ip))
        self.fill(self.dev_tv, gm.device_rows(devs, self.lang), ["bad" if not d.known else None for d in ordered],
                  [d.mac for d in ordered])

    def render_ports(self, s):
        if s.listeners is not None:
            self.listeners, self.denied = s.listeners, s.ports_denied
        ls = getattr(self, "listeners", None)
        if ls is None:
            return
        rows = gm.port_rows(ls, self.lang)
        self.fill(self.ports_tv, [r[:5] for r in rows], ["bad" if r[5] else None for r in rows])
        self.ports_note.config(text=self.t("ports_need_root", n=self.denied) if self.denied else "")

    def render_alerts(self):
        items = gm.read_alert_log(paths.alerts_log_path(self.system.env))
        self.fill(self.alerts_tv, [(i["ts"], i["severity"], i["kind"], i["text"]) for i in items],
                  ["bad" if i["severity"] == "critical" else "warn" if i["severity"] == "warning" else None
                   for i in items])

    def render_firewall(self):
        blk = self.snap.block if self.snap else None
        key = gm.firewall_status_key(blk)
        if self.block_state is not None and self.block_state.get("active") is not None:
            key = None
        self.fw_status.config(text=self.t(key, error=(blk or {}).get("error", "")) if key else "")
        rows = gm.block_rows(self.block_state, self.lang)
        if self.block_state is None or self.block_state.get("active") is None:
            now = self.system.now()
            rows = [(t.proto.upper(), t.port, self.t("gui_tracked")) for t in self.tracker.active(now)]
        self.fill(self.blocks_tv, rows)

    # ------------------------------------------------------------------- close
    def close(self):
        self.worker.stop()
        self.root.destroy()


def run(system=None, lang="en", deps=None, err=None):
    """Entry point for ``netscope gui``. Returns a process exit code."""
    err = err or sys.stderr
    if TK_ERROR is not None:
        err.write(i18n.t("gui_no_tkinter", lang) + "\n")
        return 1
    from .system import System
    system = system or System()
    try:
        root = tk.Tk()
    except tk.TclError as e:
        err.write(i18n.t("gui_no_display", lang, error=e) + "\n")
        return 1
    App(root, system, lang, deps)
    root.mainloop()
    return 0
