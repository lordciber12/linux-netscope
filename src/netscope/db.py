"""SQLite history store (local file, standard library)."""
import os
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS probe_log(
  ts REAL, name TEXT, host TEXT, up INTEGER, sent INTEGER, received INTEGER,
  loss_pct REAL, min_ms REAL, avg_ms REAL, max_ms REAL, jitter_ms REAL);
CREATE TABLE IF NOT EXISTS usage_last(
  iface TEXT PRIMARY KEY, rx INTEGER, tx INTEGER, ts REAL);
CREATE TABLE IF NOT EXISTS usage_hourly(
  hour TEXT, iface TEXT, rx INTEGER, tx INTEGER, PRIMARY KEY(hour, iface));
CREATE TABLE IF NOT EXISTS devices(
  mac TEXT PRIMARY KEY, ip TEXT, iface TEXT, vendor TEXT, name TEXT,
  known INTEGER DEFAULT 0, first_seen REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS port_snapshot(
  proto TEXT, addr TEXT, port INTEGER, pid INTEGER, process TEXT,
  PRIMARY KEY(proto, addr, port));
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
"""


def connect(path):
    if path != ":memory:":
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, mode=0o700, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    conn.commit()
    return conn
