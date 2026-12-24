import os
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS files(
  name TEXT PRIMARY KEY, offset INTEGER NOT NULL DEFAULT 0, lines INTEGER NOT NULL DEFAULT 0,
  done INTEGER NOT NULL DEFAULT 0, error TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS devices(
  id INTEGER PRIMARY KEY, key TEXT UNIQUE NOT NULL, mac TEXT, ip TEXT, name TEXT, os TEXT,
  vendor TEXT, intf TEXT, first_seen INTEGER, last_seen INTEGER,
  status TEXT NOT NULL DEFAULT 'new', label TEXT);
CREATE TABLE IF NOT EXISTS flows(
  id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL, scope TEXT NOT NULL, dst TEXT NOT NULL,
  proto INTEGER NOT NULL, port INTEGER NOT NULL, app TEXT NOT NULL, service TEXT,
  first_seen INTEGER, last_seen INTEGER, days INTEGER NOT NULL DEFAULT 0,
  sessions INTEGER NOT NULL DEFAULT 0, denies INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'new',
  allowed INTEGER NOT NULL DEFAULT 0,   -- internal only: a session has got through
  UNIQUE(device_id, scope, dst, proto, port, app));
CREATE TABLE IF NOT EXISTS hourly(
  hour INTEGER, device_id INTEGER, sessions INTEGER, denies INTEGER, sent INTEGER, rcvd INTEGER,
  PRIMARY KEY(hour, device_id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS hourly_dev ON hourly(device_id, hour);
CREATE TABLE IF NOT EXISTS flow_daily(
  flow_id INTEGER, day INTEGER, sessions INTEGER, denies INTEGER, sent INTEGER, rcvd INTEGER,
  PRIMARY KEY(flow_id, day)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, dedupe TEXT UNIQUE NOT NULL, ts INTEGER NOT NULL, last_ts INTEGER,
  kind TEXT NOT NULL, severity INTEGER NOT NULL, device_id INTEGER, flow_id INTEGER,
  title TEXT NOT NULL, detail TEXT, hits INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'open', live INTEGER NOT NULL DEFAULT 0,
  notified INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS events_open ON events(status, ts);
CREATE TABLE IF NOT EXISTS mutes(
  kind TEXT, device_id INTEGER, created INTEGER, PRIMARY KEY(kind, device_id)) WITHOUT ROWID;
"""


def connect(path):
    folder = os.path.dirname(path) or "."
    if not os.access(folder, os.W_OK):
        raise SystemExit(
            f"Cannot write to {folder}. Fix ownership on the host:\n"
            f"  sudo install -d -o 10001 -g 10001 ./data")
    db = sqlite3.connect(path, timeout=20, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("PRAGMA cache_size=-16000")
    return db


def init(db):
    db.executescript(SCHEMA)
    db.execute("BEGIN IMMEDIATE")       # the collector and web may both start here
    if "allowed" not in {r[1] for r in db.execute("PRAGMA table_info(flows)")}:
        db.execute("ALTER TABLE flows ADD COLUMN allowed INTEGER NOT NULL DEFAULT 0")
        db.execute("UPDATE flows SET allowed=1 WHERE scope='internal' AND sessions>0")
    db.execute("COMMIT")


def get_meta(db, k, default=None):
    row = db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    return row[0] if row else default


def set_meta(db, k, v):
    db.execute("INSERT INTO meta VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))
