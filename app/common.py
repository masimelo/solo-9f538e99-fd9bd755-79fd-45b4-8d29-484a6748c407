"""Shared configuration and the SQLite state plane.

Three processes (web console / resolver / authoritative endpoint) share one
SQLite database in WAL mode:

  control   -- desired behaviour of the authoritative endpoint, written by the
               web console, read by the authoritative endpoint per query.
  cache     -- the resolver's cache.  Absolute epoch deadlines are stored, so a
               resolver restart can never extend the validity of an old A
               record; the stale window simply keeps counting down.
  query_log -- every client query the resolver answered, with its source.
  auth_log  -- every query the authoritative endpoint saw, with the action it
               took (answered / nxdomain / dropped / delayed).
  devices   -- the two drill devices' certificates and their authorisation
               state (active / revoked).  The resolver looks a client up by the
               SHA-256 fingerprint of the certificate it presented, so a
               revoked device stays revoked across restarts.
  revoke_events -- hand-off between the console and the resolver: the console
               commits a revocation together with an event row, the resolver
               closes the device's live DoT connections and only then writes
               acked_at.  The console reports success only after that ack, so
               "revocation succeeded" always means "the resolver has already
               dropped the old connections and refuses new ones".
  dot_log   -- every mTLS DoT connection event (accepted / rejected / reply /
               discarded / revoked), shown on the console.
"""
from __future__ import annotations

import os
import sqlite3
import time

# --------------------------------------------------------------------------
# Configuration (environment overridable; defaults are the spec values).
# --------------------------------------------------------------------------
FIXED_DOMAIN = os.environ.get("FIXED_DOMAIN", "service.example").strip().rstrip(".")
FQDN = FIXED_DOMAIN + "."

DB_PATH = os.environ.get("DB_PATH", "/data/app.db")

FRESH_TTL = float(os.environ.get("FRESH_TTL", "5"))        # successful answers are fresh for 5s
STALE_WINDOW = float(os.environ.get("STALE_WINDOW", "20"))  # stale A usable <=20s after expiry
UPSTREAM_TIMEOUT = float(os.environ.get("UPSTREAM_TIMEOUT", "2.0"))

AUTH_HOST = os.environ.get("AUTH_HOST", "127.0.0.1")
AUTH_PORT = int(os.environ.get("AUTH_PORT", "5354"))
RESOLVER_HOST = os.environ.get("RESOLVER_HOST", "127.0.0.1")
RESOLVER_PORT = int(os.environ.get("RESOLVER_PORT", "5353"))
WEB_PORT = int(os.environ.get("WEB_PORT", "8000"))

DEFAULT_IP = os.environ.get("DEFAULT_IP", "192.0.2.10")
DEFAULT_DELAY = float(os.environ.get("DEFAULT_DELAY", "3.0"))

# ---------------------------------------------------------------------------
# DoT (DNS over TLS, mutual TLS) and the device PKI.
# ---------------------------------------------------------------------------
PKI_DIR = os.environ.get("PKI_DIR", "/data/pki")
DOT_PORT = int(os.environ.get("DOT_PORT", "8853"))
DOT_HOST = os.environ.get("DOT_HOST", "0.0.0.0")
# Address the console dials for DoT (default: loopback when DOT_HOST is a
# wildcard, otherwise the configured host).
DOT_CLIENT_HOST = os.environ.get(
    "DOT_CLIENT_HOST",
    "127.0.0.1" if DOT_HOST in ("0.0.0.0", "::") else DOT_HOST,
)
# How long the console waits for the resolver to acknowledge a revocation (it
# must have closed the device's live connections by then).
REVOKE_ACK_TIMEOUT = float(os.environ.get("REVOKE_ACK_TIMEOUT", "3.0"))
# DoT idle timeout: a connection with no query for this long is closed.
DOT_IDLE_TIMEOUT = float(os.environ.get("DOT_IDLE_TIMEOUT", "30"))
# SQLite busy timeout; tests shorten this to exercise write failures quickly.
DB_BUSY_TIMEOUT_MS = int(os.environ.get("DB_BUSY_TIMEOUT_MS", "15000"))

# The two drill devices.  Stable logical names; their certificates are issued
# by the local CA (see app/pki.py) and live on the shared data volume.
DEVICES = ("drill-1", "drill-2")

SCHEMA = """
CREATE TABLE IF NOT EXISTS control (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  mode TEXT NOT NULL,              -- a | nxdomain | delay | timeout
  ip TEXT NOT NULL,
  delay_seconds REAL NOT NULL,
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS cache (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  qname TEXT NOT NULL,
  rcode TEXT NOT NULL,             -- NOERROR | NXDOMAIN
  a_record TEXT,                   -- NULL once NXDOMAIN is confirmed (old A purged)
  fetched_at REAL NOT NULL,        -- last successful upstream answer (epoch)
  fresh_until REAL NOT NULL,       -- serve-fresh deadline (epoch)
  stale_until REAL,                -- A only: last moment a stale A may be served
  nx_confirmed_at REAL
);
CREATE TABLE IF NOT EXISTS query_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  qname TEXT, qtype TEXT, source TEXT, rcode TEXT, answers TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS auth_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  qname TEXT, qtype TEXT, mode TEXT, action TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS devices (
  name TEXT PRIMARY KEY,           -- drill-1 | drill-2
  serial TEXT NOT NULL,
  fingerprint TEXT NOT NULL UNIQUE, -- SHA-256 of the DER certificate (hex)
  status TEXT NOT NULL DEFAULT 'active',  -- active | revoked
  issued_at REAL NOT NULL,
  revoked_at REAL,                 -- set once revoke has been acked by resolver
  revoke_requested_at REAL,
  revoke_error TEXT
);
CREATE TABLE IF NOT EXISTS revoke_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  requested_at REAL NOT NULL,
  acked_at REAL
);
CREATE TABLE IF NOT EXISTS dot_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  device TEXT, peer TEXT, action TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
"""

_LOG_TABLES = ("query_log", "auth_log", "dot_log")


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=%d" % DB_BUSY_TIMEOUT_MS)
    return conn


def init_db() -> None:
    directory = os.path.dirname(DB_PATH)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with _connect() as c:
        c.executescript(SCHEMA)
        c.execute(
            "INSERT OR IGNORE INTO control(id, mode, ip, delay_seconds, updated_at)"
            " VALUES (1, 'a', ?, ?, ?)",
            (DEFAULT_IP, DEFAULT_DELAY, time.time()),
        )


# --------------------------------------------------------------------------
# control table (web writes, authoritative endpoint reads)
# --------------------------------------------------------------------------
def get_control() -> dict | None:
    with _connect() as c:
        row = c.execute("SELECT * FROM control WHERE id = 1").fetchone()
        return dict(row) if row else None


def set_control(mode: str, ip: str, delay_seconds: float) -> None:
    with _connect() as c:
        c.execute(
            "UPDATE control SET mode = ?, ip = ?, delay_seconds = ?, updated_at = ?"
            " WHERE id = 1",
            (mode, ip, float(delay_seconds), time.time()),
        )


# --------------------------------------------------------------------------
# cache table (resolver only)
# --------------------------------------------------------------------------
def get_cache() -> dict | None:
    with _connect() as c:
        row = c.execute("SELECT * FROM cache WHERE id = 1").fetchone()
        return dict(row) if row else None


def put_cache_a(ip: str, now: float) -> None:
    """Store a freshly fetched A record: fresh for FRESH_TTL, then stale-usable
    for STALE_WINDOW more seconds.  Absolute epochs are persisted, so a restart
    does not extend either deadline."""
    with _connect() as c:
        c.execute(
            "INSERT INTO cache(id, qname, rcode, a_record, fetched_at, fresh_until,"
            "                 stale_until, nx_confirmed_at)"
            " VALUES (1, ?, 'NOERROR', ?, ?, ?, ?, NULL)"
            " ON CONFLICT(id) DO UPDATE SET"
            "   qname = excluded.qname, rcode = 'NOERROR',"
            "   a_record = excluded.a_record, fetched_at = excluded.fetched_at,"
            "   fresh_until = excluded.fresh_until, stale_until = excluded.stale_until,"
            "   nx_confirmed_at = NULL",
            (FQDN, ip, now, now + FRESH_TTL, now + FRESH_TTL + STALE_WINDOW),
        )


def put_cache_nxdomain(now: float) -> None:
    """Confirm NXDOMAIN.  Any old A record is purged immediately and durably:
    from this moment no answer may contain the old A again, and NXDOMAIN itself
    is only cached fresh (never used as stale backup)."""
    with _connect() as c:
        c.execute(
            "INSERT INTO cache(id, qname, rcode, a_record, fetched_at, fresh_until,"
            "                 stale_until, nx_confirmed_at)"
            " VALUES (1, ?, 'NXDOMAIN', NULL, ?, ?, NULL, ?)"
            " ON CONFLICT(id) DO UPDATE SET"
            "   qname = excluded.qname, rcode = 'NXDOMAIN', a_record = NULL,"
            "   fetched_at = excluded.fetched_at, fresh_until = excluded.fresh_until,"
            "   stale_until = NULL, nx_confirmed_at = excluded.nx_confirmed_at",
            (FQDN, now, now + FRESH_TTL, now),
        )


# --------------------------------------------------------------------------
# logs
# --------------------------------------------------------------------------
def _log(table: str, columns: tuple[str, ...], values: tuple) -> None:
    assert table in _LOG_TABLES
    cols = ", ".join(columns)
    marks = ", ".join("?" for _ in columns)
    with _connect() as c:
        c.execute(f"INSERT INTO {table}({cols}) VALUES ({marks})", values)
        c.execute(
            f"DELETE FROM {table} WHERE id NOT IN"
            f" (SELECT id FROM {table} ORDER BY id DESC LIMIT 300)"
        )


def log_query(qname, qtype, source, rcode, answers, detail) -> None:
    _log(
        "query_log",
        ("ts", "qname", "qtype", "source", "rcode", "answers", "detail"),
        (time.time(), qname, qtype, source, rcode, answers, detail),
    )


def log_auth(qname, qtype, mode, action, detail) -> None:
    _log(
        "auth_log",
        ("ts", "qname", "qtype", "mode", "action", "detail"),
        (time.time(), qname, qtype, mode, action, detail),
    )


def recent(table: str, limit: int = 15) -> list[dict]:
    assert table in _LOG_TABLES
    with _connect() as c:
        rows = c.execute(
            f"SELECT * FROM {table} ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


def log_dot(device, peer, action, detail="") -> None:
    _log("dot_log", ("ts", "device", "peer", "action", "detail"),
         (time.time(), device, peer, action, detail))


# --------------------------------------------------------------------------
# devices table (web console writes, resolver reads)
# --------------------------------------------------------------------------
def get_devices() -> list[dict]:
    with _connect() as c:
        rows = c.execute("SELECT * FROM devices ORDER BY name").fetchall()
        return [dict(r) for r in rows]


def get_device(name: str) -> dict | None:
    with _connect() as c:
        row = c.execute("SELECT * FROM devices WHERE name = ?", (name,)).fetchone()
        return dict(row) if row else None


def get_device_by_fingerprint(fingerprint: str) -> dict | None:
    with _connect() as c:
        row = c.execute(
            "SELECT * FROM devices WHERE fingerprint = ?", (fingerprint.lower(),)
        ).fetchone()
        return dict(row) if row else None


def upsert_device(name: str, serial: str, fingerprint: str) -> None:
    """Register a freshly issued certificate (explicit re-issue: reactivates)."""
    with _connect() as c:
        c.execute(
            "INSERT INTO devices(name, serial, fingerprint, status, issued_at)"
            " VALUES (?, ?, ?, 'active', ?)"
            " ON CONFLICT(name) DO UPDATE SET"
            "   serial = excluded.serial, fingerprint = excluded.fingerprint,"
            "   status = 'active', issued_at = excluded.issued_at,"
            "   revoked_at = NULL, revoke_requested_at = NULL, revoke_error = NULL",
            (name, serial, fingerprint.lower(), time.time()),
        )


def register_device(name: str, serial: str, fingerprint: str) -> None:
    """Record a certificate found on disk without changing its authorisation.

    Used at startup: a certificate that is already revoked must never be
    silently reactivated just because its file is present."""
    with _connect() as c:
        c.execute(
            "INSERT INTO devices(name, serial, fingerprint, status, issued_at)"
            " VALUES (?, ?, ?, 'active', ?)"
            " ON CONFLICT(name) DO UPDATE SET"
            "   serial = excluded.serial, fingerprint = excluded.fingerprint",
            (name, serial, fingerprint.lower(), time.time()),
        )


def revoke_device(name: str, now: float) -> int:
    """Durably mark a device revoked and queue a revoke event for the resolver."""
    with _connect() as c:
        cur = c.execute("UPDATE devices SET status = 'revoked' WHERE name = ?", (name,))
        if cur.rowcount != 1:
            raise KeyError(name)
        ev = c.execute(
            "INSERT INTO revoke_events(name, requested_at) VALUES (?, ?)",
            (name, now),
        ).lastrowid
        return ev


def restore_device(name: str, status: str) -> None:
    """Undo a revocation whose resolver acknowledgement never arrived."""
    with _connect() as c:
        c.execute("UPDATE devices SET status = ?, revoke_error = NULL WHERE name = ?",
                  (status, name))
        c.execute(
            "UPDATE revoke_events SET acked_at = ? WHERE name = ? AND acked_at IS NULL",
            (time.time(), name),
        )


def set_revoke_ack(name: str, ev: int, ok: bool, err: str | None = None) -> None:
    with _connect() as c:
        if ok:
            c.execute("UPDATE devices SET revoked_at = ?, revoke_error = NULL"
                      " WHERE name = ? AND status = 'revoked'", (time.time(), name))
            c.execute("UPDATE revoke_events SET acked_at = ? WHERE id = ?",
                      (time.time(), ev))
        else:
            c.execute("UPDATE devices SET revoke_error = ? WHERE name = ?", (err, name))


def pending_revoke_events() -> list[dict]:
    with _connect() as c:
        rows = c.execute(
            "SELECT e.id, e.name, d.fingerprint FROM revoke_events e"
            " JOIN devices d ON d.name = e.name"
            " WHERE e.acked_at IS NULL ORDER BY e.id"
        ).fetchall()
        return [dict(r) for r in rows]


def ack_revoke_event(ev: int) -> None:
    with _connect() as c:
        c.execute("UPDATE revoke_events SET acked_at = ? WHERE id = ?",
                  (time.time(), ev))


# --------------------------------------------------------------------------
# meta table (small shared key/value state, e.g. the DoT session token)
# --------------------------------------------------------------------------
def meta_get(key: str) -> str | None:
    with _connect() as c:
        row = c.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None


def meta_set(key: str, value: str) -> None:
    with _connect() as c:
        c.execute(
            "INSERT INTO meta(key, value) VALUES (?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )
