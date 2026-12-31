import string
import unittest

from netscope import i18n


def fields(s):
    return {f[1] for f in string.Formatter().parse(s) if f[1]}


class Parity(unittest.TestCase):
    def test_same_keys(self):
        self.assertEqual(set(i18n.EN), set(i18n.ES))

    def test_same_placeholders_and_non_empty(self):
        for k in i18n.EN:
            self.assertTrue(i18n.EN[k] and i18n.ES[k], k)
            self.assertEqual(fields(i18n.EN[k]), fields(i18n.ES[k]), k)

    def test_t_fallback(self):
        self.assertEqual(i18n.t("nope", "es"), "nope")
        self.assertEqual(i18n.t("alert_loss", "es", host="a", loss=5), "Pérdida de paquetes hacia a: 5%")
        self.assertEqual(i18n.t("alert_loss", "xx", host="a", loss=5), "Packet loss to a: 5%")

    def test_all_used_keys_exist(self):
        import os
        import re
        src = os.path.join(os.path.dirname(__file__), "..", "src", "netscope")
        used = set()
        for fn in ("cli.py", "alerts.py", "probes.py", "devices.py"):
            with open(os.path.join(src, fn)) as f:
                text = f.read()
            used |= set(re.findall(r'\.t\("([a-z_]+)"', text))
            used |= set(re.findall(r'"(alert_[a-z_]+|scan_[a-z_]+)"', text)) - {"alert_cooldown_sec", "scan_rate_per_sec", "scan_warned"}
        used -= {"diag_", "dns_", "exp_"}
        used |= {"diag_" + k for k in ("healthy", "lan_problem", "isp_problem", "partial",
                                       "gateway_quiet", "no_gateway", "no_data")}
        used |= {"dns_ok", "dns_slow", "dns_failing", "exp_exposed", "exp_local", "exp_interface",
                 "usage_hour", "usage_day", "usage_month"}
        self.assertEqual(sorted(k for k in used if k not in i18n.EN), [])


SAME_IN_BOTH = {"gui_col_ip", "gui_col_mac", "gui_col_ms", "gui_tab_dns"}


class GuiKeys(unittest.TestCase):
    """The GUI is bilingual: every key it uses exists in EN and ES, and no gui_ key is orphaned."""

    @staticmethod
    def used():
        import os
        import re
        src = os.path.join(os.path.dirname(__file__), "..", "src", "netscope")
        used = set()
        for fn in ("gui.py", "gui_model.py"):
            with open(os.path.join(src, fn), encoding="utf-8") as f:
                text = f.read()
            used |= set(re.findall(r'"(gui_[a-z_0-9]+)"', text))
            used |= set(re.findall(r'\.t\("([a-z_0-9]+)"', text))
            used |= set(re.findall(r'(?:label|button)\([^"\n]*"([a-z_0-9]+)"', text))
        used |= {"gui_tab_" + k for k in ("dashboard", "usage", "dns", "devices", "ports", "alerts", "firewall")}
        used |= {"gui_scope_" + k for k in ("ok", "lan", "internet", "none")}
        used |= {"diag_" + k for k in ("healthy", "lan_problem", "isp_problem", "partial", "gateway_quiet",
                                       "no_gateway", "no_data")}
        used |= {"dns_ok", "dns_slow", "dns_failing", "exp_exposed", "exp_local", "exp_interface"}
        return used - {"gui_tab_", "gui_scope_", "diag_", "dns_", "exp_", "en"}

    def test_used_keys_exist_in_both_languages(self):
        used = self.used()
        self.assertTrue(any(k.startswith("gui_") for k in used))
        self.assertEqual(sorted(k for k in used if k not in i18n.EN), [])
        self.assertEqual(sorted(k for k in used if k not in i18n.ES), [])

    def test_gui_keys_have_parity_and_are_used(self):
        en = {k for k in i18n.EN if k.startswith("gui_")}
        es = {k for k in i18n.ES if k.startswith("gui_")}
        self.assertEqual(en, es)
        self.assertGreater(len(en), 50)
        self.assertEqual(sorted(en - self.used()), [], "orphan GUI strings")
        for k in en:
            self.assertEqual(fields(i18n.EN[k]), fields(i18n.ES[k]), k)
            if k not in SAME_IN_BOTH:
                self.assertNotEqual(i18n.EN[k], i18n.ES[k], "untranslated: " + k)


if __name__ == "__main__":
    unittest.main()
