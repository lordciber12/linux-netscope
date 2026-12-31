"""Interface traffic accounting from /proc/net/dev deltas, stored in SQLite.

LIMITATION: /proc/net/dev only has per-interface counters. NetScope does NOT
know which process produced the traffic (no per-process bandwidth).

Counter handling
* first ever sample: baseline only (history before NetScope started is unknown)
* counter decreased: if the previous value was within 256 MiB of 2**32 it is
  treated as a 32-bit wrap, otherwise as a counter reset (interface re-created,
  reboot) and the new value counts as traffic since the reset
* interface disappears: its baseline is dropped; when it appears again its
  counters (which start at 0) are counted in full
"""
import time

WRAP32 = 2 ** 32
WRAP_MARGIN = 256 * 1024 * 1024


def parse_net_dev(text):
    """-> {iface: (rx_bytes, tx_bytes)}"""
    out = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        name, _, rest = line.partition(":")
        f = rest.split()
        if len(f) < 9:
            continue
        try:
            out[name.strip()] = (int(f[0]), int(f[8]))
        except ValueError:
            continue
    return out


def counter_delta(last, cur):
    if cur >= last:
        return cur - last
    if WRAP32 - WRAP_MARGIN <= last < WRAP32:
        return WRAP32 - last + cur
    return cur


def bucket(ts, utc=False):
    tm = time.gmtime(ts) if utc else time.localtime(ts)
    return time.strftime("%Y-%m-%d %H", tm)


class UsageTracker:
    def __init__(self, conn, system, include_lo=False, utc=False):
        self.conn = conn
        self.system = system
        self.include_lo = include_lo
        self.utc = utc

    def _read(self):
        cur = parse_net_dev(self.system.read_proc("net/dev"))
        if not self.include_lo:
            cur.pop("lo", None)
        return cur

    def sample(self, now=None):
        """Take a sample. Returns {iface: {"rx": delta, "tx": delta, "rx_rate": B/s, "tx_rate": B/s}}."""
        now = self.system.now() if now is None else now
        cur = self._read()
        c = self.conn
        last = {r[0]: r[1:] for r in c.execute("SELECT iface, rx, tx, ts FROM usage_last")}
        first_run = not last
        result = {}
        hour = bucket(now, self.utc)
        for iface, (rx, tx) in cur.items():
            if iface in last:
                lrx, ltx, lts = last[iface]
                drx, dtx = counter_delta(lrx, rx), counter_delta(ltx, tx)
                dt = now - lts
            elif first_run:
                drx = dtx = 0
                dt = 0
            else:                                   # interface appeared
                drx, dtx, dt = rx, tx, 0
            if drx or dtx:
                c.execute("INSERT INTO usage_hourly VALUES (?,?,?,?) ON CONFLICT(hour, iface) "
                          "DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx",
                          (hour, iface, drx, dtx))
            c.execute("INSERT OR REPLACE INTO usage_last VALUES (?,?,?,?)", (iface, rx, tx, now))
            result[iface] = {"rx": drx, "tx": dtx,
                             "rx_rate": drx / dt if dt > 0 else 0.0,
                             "tx_rate": dtx / dt if dt > 0 else 0.0}
        for iface in set(last) - set(cur):          # interface disappeared
            c.execute("DELETE FROM usage_last WHERE iface = ?", (iface,))
        c.commit()
        return result

    def totals(self, period="day", limit=7):
        """Totals per period ('hour' | 'day' | 'month'), newest first.

        -> list of (bucket_label, rx_bytes, tx_bytes)
        """
        n = {"hour": 13, "day": 10, "month": 7}[period]
        rows = self.conn.execute(
            "SELECT substr(hour, 1, ?) AS b, SUM(rx), SUM(tx) FROM usage_hourly "
            "GROUP BY b ORDER BY b DESC LIMIT ?", (n, int(limit))).fetchall()
        return [(b, rx or 0, tx or 0) for b, rx, tx in rows]

    def total_for(self, prefix):
        r = self.conn.execute("SELECT SUM(rx), SUM(tx) FROM usage_hourly WHERE hour LIKE ?",
                              (prefix + "%",)).fetchone()
        return (r[0] or 0, r[1] or 0)

    def today_total(self, now=None):
        now = self.system.now() if now is None else now
        rx, tx = self.total_for(bucket(now, self.utc)[:10])
        return rx + tx

    def month_total(self, now=None):
        now = self.system.now() if now is None else now
        rx, tx = self.total_for(bucket(now, self.utc)[:7])
        return rx + tx


def human_bytes(n):
    n = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return "%d B" % n if unit == "B" else "%.2f %s" % (n, unit)
        n /= 1024.0
