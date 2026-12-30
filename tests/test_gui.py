"""GUI wiring tests against a FAKE tkinter (recording widgets). They prove the code paths run and
the confirmation rules hold; they do NOT prove how the window looks (see docs / PR for rendering)."""
import importlib.util
import io
import os
import queue
import sys
import unittest
from unittest import mock

from netscope import blocker, cli, gui_model as gm, i18n, probes
from .test_gui_model import result

GUI_PATH = os.path.join(os.path.dirname(__file__), "..", "src", "netscope", "gui.py")


class Fake:
    """Any widget: records calls, remembers options, tracks whether it is packed."""
    registry = []

    def __init__(self, *a, **k):
        self.opts, self.calls, self.mapped, self.parent = dict(k), [], False, (a[0] if a else None)
        self.items = []
        self.sel = ()
        Fake.registry.append(self)

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)

        def f(*a, **k):
            self.calls.append((name, a, k))
        return f

    def pack(self, **k):
        self.mapped = True

    def pack_forget(self):
        self.mapped = False

    def winfo_ismapped(self):
        return self.mapped

    def winfo_width(self):
        return 500

    def winfo_height(self):
        return 260

    def config(self, *a, **k):
        self.opts.update(k)

    configure = config

    def get_children(self):
        return tuple(range(len(self.items)))

    def delete(self, *a):
        self.calls.append(("delete", a, {}))
        self.items = []

    def insert(self, *a, **k):
        self.items.append(k.get("values"))

    def selection(self):
        return self.sel

    def exists(self, i):
        return False

    def item(self, i, what):
        return self.items[0]

    def made(self, name):
        return [c for c in self.calls if c[0] == name]


class Var:
    def __init__(self, master=None, value=None):
        self.v = value

    def get(self):
        return self.v

    def set(self, v):
        self.v = v

    def trace_add(self, *a):
        pass


class FakeWorker:
    def __init__(self, system, out, interval=None, deps=None, cfg=None):
        self.out, self.sent = out, []
        self.history = gm.LatencyHistory()
        self.cfg = {"scan_rate_per_sec": 20}
        self.started = self.stopped = False

    def start(self):
        self.started = True

    def stop(self):
        self.stopped = True

    def submit(self, op, **kw):
        self.sent.append((op, kw))


def load_gui(dialog_answer=True):
    tkmod = mock.MagicMock()
    tkmod.Tk = Fake
    tkmod.Canvas = tkmod.Label = tkmod.Text = Fake
    tkmod.StringVar = tkmod.BooleanVar = Var
    tkmod.TclError = type("TclError", (Exception,), {})
    ttk = mock.MagicMock()
    for n in ("Frame", "Label", "Button", "Notebook", "Treeview", "Scrollbar", "Combobox", "Entry",
              "Checkbutton", "Radiobutton", "Style"):
        setattr(ttk, n, Fake)
    mb = mock.MagicMock()
    mb.askyesno = mock.MagicMock(return_value=dialog_answer)
    sd = mock.MagicMock()
    sd.askstring = mock.MagicMock(return_value="Printer")
    tkmod.ttk, tkmod.messagebox, tkmod.simpledialog = ttk, mb, sd
    mods = {"tkinter": tkmod, "tkinter.ttk": ttk, "tkinter.messagebox": mb, "tkinter.simpledialog": sd}
    with mock.patch.dict(sys.modules, mods):
        spec = importlib.util.spec_from_file_location("netscope._gui_under_test", GUI_PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    return mod, mb, sd


def make_app(root_user=False, dialog_answer=True):
    from .helpers import make_system
    mod, mb, sd = load_gui(dialog_answer)
    sysm = make_system()
    app = mod.App(Fake(), sysm, "en", {"geteuid": (lambda: 0) if root_user else (lambda: 1000)},
                  worker_cls=FakeWorker)
    return mod, app, mb, sd, sysm


def snapshot(app, diag="healthy"):
    res = [result("gateway", "gateway", [1.0, None, 3.0]), result("1.1.1.1", "external", [5.0, 6.0, 7.0])]
    app.worker.history.feed(res)
    s = gm.Snapshot(app.system.now(), res, diag, 2048.0, 1024.0,
                    {"hour": [], "day": [("2026-05-02", 100, 50), ("2026-05-01", 10, 5)], "month": []},
                    block={"available": True, "status": "denied", "active": None, "count": 0, "blocks": [],
                           "error": ""})
    app.on_snapshot(s)
    return s


def plan_ok(app, ports="8080"):
    app.ports_var.set(ports)
    app.on_plan()
    op, kw = app.worker.sent[-1]
    assert op == "plan"
    plan = blocker.Guard  # noqa: F841 (only for readability)
    return kw


class NoTkinter(unittest.TestCase):
    def test_missing_tkinter_gives_clear_message_and_nonzero_exit(self):
        mod, _mb, _sd = load_gui()
        with mock.patch.object(mod, "TK_ERROR", ImportError("no tkinter")):
            err = io.StringIO()
            self.assertEqual(mod.run(lang="en", err=err), 1)
            self.assertIn("python3-tk", err.getvalue())
            err = io.StringIO()
            self.assertEqual(mod.run(lang="es", err=err), 1)
            self.assertIn("tkinter", err.getvalue())

    def test_real_module_import_does_not_require_tkinter(self):
        from netscope import gui
        self.assertTrue(hasattr(gui, "run"))
        if gui.TK_ERROR is not None:
            err = io.StringIO()
            self.assertEqual(gui.run(err=err), 1)

    def test_cli_gui_subcommand_is_wired(self):
        self.assertIn("gui", cli.build_parser().parse_args(["gui"]).cmd)
        from netscope import gui
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(gui, "run", return_value=7) as run:
            from .test_cli import build
            sysm, deps, _s, _p = build()
            rc = cli.main(["--lang", "es", "gui"], system=sysm, out=out, inp=io.StringIO(), deps=dict(deps, err=err))
        self.assertEqual(rc, 7)
        self.assertEqual(run.call_args[0][1], "es")

    def test_no_display_message(self):
        mod, _mb, _sd = load_gui()

        class Boom:
            def __new__(cls, *a, **k):
                raise mod.tk.TclError("no display name")
        with mock.patch.object(mod.tk, "Tk", Boom):
            err = io.StringIO()
            self.assertEqual(mod.run(system=object(), err=err), 1)
            self.assertIn("no display name", err.getvalue())


class Build(unittest.TestCase):
    def test_builds_all_tabs_and_renders_snapshot(self):
        mod, app, mb, sd, sysm = make_app()
        self.assertTrue(app.worker.started)
        self.assertEqual(sorted(app.tabs), ["alerts", "dashboard", "devices", "dns", "firewall", "ports", "usage"])
        snapshot(app)
        app.target_var.set("gateway")                      # the series that contains a lost probe
        app.lat_canvas.calls.clear()
        app.draw_latency()
        self.assertEqual(app.diag_line.opts["text"], i18n.t("diag_healthy", "en"))
        self.assertEqual(app.diag_line.opts["fg"], gm.THEME["green"])
        self.assertIn("2.00 KiB/s", app.rate_label.opts["text"])
        lines = app.lat_canvas.made("create_line")
        self.assertTrue(lines)
        reds = [c for c in lines if c[2].get("fill") == gm.THEME["red"]]
        self.assertEqual(len(reds), 2)                     # one lost probe = one red cross (2 strokes)
        app.period_var.set("day")
        app.usage_canvas.calls.clear()
        app.draw_usage()
        self.assertEqual(len(app.usage_canvas.made("create_rectangle")), 4)     # 2 bars x (rx + tx)

    def test_language_switch_retranslates_everything(self):
        mod, app, mb, sd, sysm = make_app()
        snapshot(app)
        self.assertEqual(app.restore_all_btn.opts["text"], "Restore all")
        app.set_lang("es")
        self.assertEqual(app.restore_all_btn.opts["text"], "Restaurar todo")
        self.assertEqual(app.diag_line.opts["text"], i18n.t("diag_healthy", "es"))
        self.assertEqual(app.lang_btn.opts["text"], "English")
        tabs = [c for c in app.nb.made("tab")]
        self.assertIn(("tab", (0,), {"text": "Panel"}), tabs)
        app.set_lang("en")
        self.assertEqual(app.restore_all_btn.opts["text"], "Restore all")

    def test_restore_all_is_always_visible(self):
        mod, app, mb, sd, sysm = make_app()
        self.assertTrue(app.restore_all_btn.mapped)
        snapshot(app)
        app.tracker.add([80], ["tcp"], sysm.now())
        app.update_banner()
        self.assertTrue(app.restore_all_btn.mapped)
        self.assertNotEqual(app.restore_all_btn.opts.get("state"), "disabled")


class FirewallFlow(unittest.TestCase):
    def plan(self, app, ports="8080", proto="tcp", expiry="15m"):
        from .block_helpers import WEB, make_host
        from netscope import block_model, config
        from netscope.blocker import FakeBackend
        sysm, clock = make_host(**WEB)
        model = block_model.BlockModel(sysm, config.load("/nonexistent"), FakeBackend(clock.now),
                                       geteuid=lambda: 1000, pw=lambda k, v: None)
        app.ports_var.set(ports)
        app.proto_var.set(proto)
        app.expiry_var.set(expiry)
        app.on_plan()
        op, kw = app.worker.sent[-1]
        self.assertEqual(op, "plan")
        app.on_result("plan", model.plan(kw["ports"], kw["proto"], kw["expiry"]))

    def test_apply_needs_plan_then_checkbox(self):
        mod, app, mb, sd, sysm = make_app()
        app.on_apply()
        self.assertEqual(app.worker.sent, [])                          # no plan: nothing happens
        self.plan(app)
        self.assertEqual(app.apply_btn.opts["state"], "disabled")
        app.on_apply()
        self.assertEqual([op for op, _ in app.worker.sent], ["plan"])  # box not ticked: nothing sent
        self.assertTrue(app.cmd_var.get().startswith("pkexec"))
        self.assertIn("8080", app.cmd_var.get())
        app.confirm_var.set(True)
        app.update_buttons()
        self.assertEqual(app.apply_btn.opts["state"], "normal")

    def test_changing_inputs_invalidates_plan(self):
        mod, app, mb, sd, sysm = make_app()
        self.plan(app)
        self.assertIsNotNone(app.pv)
        app.invalidate_plan()
        self.assertIsNone(app.pv)
        self.assertFalse(app.confirm_var.get())
        self.assertEqual(app.apply_btn.opts["state"], "disabled")

    def test_refused_plan_cannot_be_applied(self):
        mod, app, mb, sd, sysm = make_app()
        self.plan(app, ports="all")
        self.assertFalse(app.pv.ok)
        app.confirm_var.set(True)
        app.update_buttons()
        self.assertEqual(app.apply_btn.opts["state"], "disabled")
        app.on_apply()
        self.assertEqual([op for op, _ in app.worker.sent], ["plan"])

    def test_nonroot_apply_sends_confirmed_pkexec_then_banner_and_countdown(self):
        mod, app, mb, sd, sysm = make_app()
        snapshot(app)
        self.plan(app)
        app.confirm_var.set(True)
        app.update_buttons()
        app.on_apply()
        op, kw = app.worker.sent[-1]
        self.assertEqual(op, "priv")
        self.assertIs(kw["confirmed"], True)
        self.assertEqual(kw["argv"][0], "pkexec")
        self.assertEqual(kw["argv"], app.pv.apply_argv)
        self.assertFalse(app.banner.mapped)
        app.on_result("priv", gm.PrivResult(True, 0, "ok", "", "gui_priv_ok"))
        self.assertTrue(app.banner.mapped)                       # RED banner while a block is active
        self.assertEqual(app.banner.opts["bg"], gm.THEME["red"])
        self.assertIn("1 port block(s)", app.banner.opts["text"])
        self.assertIsNotNone(app.countdown)
        self.assertLessEqual(app.countdown.remaining(sysm.now()), blocker.WINDOW_SECONDS)
        app._tick()
        self.assertTrue(app.cd_row.mapped)
        self.assertIn("s left", app.cd_label.opts["text"])
        # keep -> another confirmed pkexec call (exact command), countdown ends, banner stays
        app.on_keep()
        op, kw = app.worker.sent[-1]
        self.assertEqual((op, kw["confirmed"], kw["argv"][-2:]), ("priv", True, ["keep", "8080"]))
        app.on_result("priv", gm.PrivResult(True, 0, "", "", "gui_priv_ok"))
        self.assertIsNone(app.countdown)
        self.assertTrue(app.banner.mapped)

    def test_revert_removes_banner(self):
        mod, app, mb, sd, sysm = make_app()
        snapshot(app)
        self.plan(app)
        app.confirm_var.set(True)
        app.on_apply()
        app.on_result("priv", gm.PrivResult(True, 0, "", "", "gui_priv_ok"))
        app.on_revert()
        op, kw = app.worker.sent[-1]
        self.assertEqual((op, kw["argv"][-2:]), ("priv", ["restore", "8080"]))
        app.on_result("priv", gm.PrivResult(True, 0, "", "", "gui_priv_ok"))
        self.assertFalse(app.banner.mapped)
        self.assertIsNone(app.countdown)

    def test_failed_or_dismissed_auth_changes_nothing(self):
        mod, app, mb, sd, sysm = make_app()
        snapshot(app)
        self.plan(app)
        app.confirm_var.set(True)
        app.on_apply()
        app.on_result("priv", gm.PrivResult(False, 126, "", "", "gui_priv_dismissed"))
        self.assertFalse(app.banner.mapped)
        self.assertIsNone(app.countdown)
        self.assertIn("cancelled", app.fw_msg.opts["text"])
        self.assertEqual(app.job, None)

    def test_pkexec_missing_shows_sudo_command(self):
        mod, app, mb, sd, sysm = make_app()
        snapshot(app)
        self.plan(app)
        app.confirm_var.set(True)
        app.on_apply()
        app.on_result("priv", gm.PrivResult(False, 127, key="gui_no_pkexec"))
        self.assertIn("sudo ", app.fw_msg.opts["text"])
        self.assertIn("-m netscope block apply", app.fw_msg.opts["text"])
        self.assertFalse(app.banner.mapped)

    def test_root_apply_uses_direct_path_no_pkexec(self):
        mod, app, mb, sd, sysm = make_app(root_user=True)
        snapshot(app)
        self.plan(app)
        self.assertEqual(app.pv.run_text, "")
        app.confirm_var.set(True)
        app.on_apply()
        op, kw = app.worker.sent[-1]
        self.assertEqual(op, "apply_root")
        self.assertIs(kw["confirmed"], True)
        self.assertEqual(kw["ports"], ["8080"])

    def test_restore_all_asks_with_exact_command(self):
        mod, app, mb, sd, sysm = make_app(dialog_answer=False)
        app.on_restore_all()
        shown = mb.askyesno.call_args[0][1]
        self.assertIn("pkexec", shown)
        self.assertIn("restore --all", shown)
        self.assertIn("nft delete table inet netscope", shown)
        self.assertEqual(app.worker.sent, [])                            # declined: nothing runs
        mb.askyesno.return_value = True
        app.on_restore_all()
        op, kw = app.worker.sent[-1]
        self.assertEqual((op, kw["confirmed"], kw["argv"][-2:]), ("priv", True, ["restore", "--all"]))
        app.tracker.add([80], ["tcp"], sysm.now())
        app.on_result("priv", gm.PrivResult(True, 0, "", "", "gui_priv_ok"))
        self.assertFalse(app.banner.mapped)

    def test_kernel_state_drives_banner_when_readable(self):
        mod, app, mb, sd, sysm = make_app(root_user=True)
        s = snapshot(app)
        s.block = {"available": True, "status": "ok", "active": True, "count": 3, "blocks": [
            blocker.Block(80, "tcp", 60, False)], "error": ""}
        app.on_snapshot(s)
        self.assertTrue(app.banner.mapped)
        self.assertIn("3 port block(s) active", app.banner.opts["text"])
        s.block = dict(s.block, active=False, count=0, blocks=[])
        app.on_snapshot(s)
        self.assertFalse(app.banner.mapped)

    def test_check_state_asks_then_uses_admin_result(self):
        mod, app, mb, sd, sysm = make_app()
        snapshot(app)
        app.on_check_state()
        self.assertEqual(app.worker.sent[-1][1]["argv"][-3:], ["block", "list", "--json"])
        st = gm.parse_list_json('{"active": true, "count": 1, "blocks": [{"port": 22222, "proto": "tcp", '
                                '"remaining": 100, "pending": false}]}')
        app.on_result("priv", gm.PrivResult(True, 0, "", "", "gui_priv_ok", st))
        self.assertTrue(app.banner.mapped)

    def test_devices_and_ports_tabs_actions(self):
        mod, app, mb, sd, sysm = make_app()
        app.dev_tv.sel = ("aa:bb",)
        app.on_rename()
        self.assertEqual(app.worker.sent[-1], ("rename", {"mac": "aa:bb", "name": "Printer"}))
        app.on_mark_known()
        self.assertEqual(app.worker.sent[-1], ("known", {"mac": "aa:bb", "known": True}))
        n = len(app.worker.sent)
        with mock.patch.object(mod.gm, "scan_target", return_value=(None, "scan_no_network")):
            app.on_scan()
        self.assertEqual(len(app.worker.sent), n)
        self.assertEqual(app.dev_msg.opts["text"], i18n.t("scan_no_network", "en"))
        with mock.patch.object(mod.gm, "scan_target", return_value=("192.168.1.0/24", None)):
            mb.askyesno.return_value = False
            app.on_scan()
            self.assertEqual(len(app.worker.sent), n)                    # declined
            mb.askyesno.return_value = True
            app.on_scan()
        self.assertEqual(app.worker.sent[-1][0], "scan")
        self.assertIn("192.168.1.0/24", mb.askyesno.call_args[0][1])

    def test_close_stops_worker(self):
        mod, app, mb, sd, sysm = make_app()
        app.close()
        self.assertTrue(app.worker.stopped)


class RealTkSmoke(unittest.TestCase):
    """Runs only where tkinter AND a display exist (e.g. under xvfb-run); otherwise skipped."""

    def test_real_tkinter_builds_and_draws(self):
        try:
            import tkinter
        except ImportError:
            self.skipTest("tkinter is not installed")
        try:
            root = tkinter.Tk()
        except tkinter.TclError:
            self.skipTest("no display (try: xvfb-run -a python3 -m unittest tests.test_gui)")
        try:
            from netscope import gui
            from .helpers import make_system
            app = gui.App(root, make_system(), "en", {"geteuid": lambda: 1000}, worker_cls=FakeWorker)
            snapshot(app)
            root.update()
            app.set_lang("es")
            root.update()
            shot = os.environ.get("NETSCOPE_SCREENSHOT")
            if shot:                                   # optional: save a PostScript dump of the canvas
                app.lat_canvas.postscript(file=shot)
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
