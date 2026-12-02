"""Tiny SQLite layer. One connection per call, WAL mode, dict rows."""
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

from .config import DB_PATH

_lock = threading.RLock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS network_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT NOT NULL,
    actor TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL,
    detail TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('linux','mikrotik')),
    window_enabled INTEGER DEFAULT 0,
    window_days TEXT DEFAULT 'sun',
    window_time TEXT DEFAULT '03:00',
    reboot_mode TEXT DEFAULT 'always',        -- always | required | never
    upgrade_mode TEXT DEFAULT 'upgrade',      -- upgrade | dist-upgrade
    update_containers INTEGER DEFAULT 1,
    halt_on_failure INTEGER DEFAULT 1,
    mt_channel TEXT DEFAULT 'stable',         -- stable | long-term | testing
    mt_firmware INTEGER DEFAULT 1,
    mt_backup INTEGER DEFAULT 1,
    mt_compliance_override TEXT
);

CREATE TABLE IF NOT EXISTS linux_hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    address TEXT NOT NULL,
    port INTEGER DEFAULT 22,
    group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL,
    docker_enabled INTEGER DEFAULT 1,
    enrolled_at TEXT,
    os TEXT, kernel TEXT, uptime_s INTEGER,
    pending_count INTEGER, security_count INTEGER, pending_json TEXT,
    reboot_required INTEGER DEFAULT 0,
    docker_present INTEGER DEFAULT 0,
    paths_json TEXT,
    last_check TEXT, last_update TEXT,
    status TEXT DEFAULT 'new',                -- new | ok | pending | unreachable | error | updating
    error TEXT
);

CREATE TABLE IF NOT EXISTS containers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES linux_hosts(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    container_id TEXT,
    image TEXT,
    image_id TEXT,
    state TEXT,
    compose_project TEXT, compose_service TEXT, compose_workdir TEXT, compose_files TEXT,
    local_digests TEXT,
    remote_digest TEXT,
    update_status TEXT DEFAULT 'unknown',     -- current | outdated | unknown | pinned | local
    update_enabled INTEGER DEFAULT 0,
    last_seen TEXT,
    UNIQUE(host_id, name)
);

CREATE TABLE IF NOT EXISTS mikrotik_devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    address TEXT NOT NULL,
    transport TEXT DEFAULT 'auto',            -- auto | rest | ssh
    rest_scheme TEXT DEFAULT 'https',
    rest_port INTEGER DEFAULT 443,
    verify_tls INTEGER DEFAULT 1,
    ssh_port INTEGER DEFAULT 22,
    username TEXT, password_enc TEXT,
    group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL,
    board TEXT, model TEXT, arch TEXT, serial TEXT,
    installed TEXT, latest TEXT, channel TEXT,
    fw_current TEXT, fw_upgrade TEXT, routerboard INTEGER DEFAULT 1,
    uptime TEXT,
    enrolled_at TEXT, last_check TEXT, last_update TEXT,
    status TEXT DEFAULT 'new',                -- new | compliant | noncompliant | unreachable | error | updating
    error TEXT,
    upgrade_order INTEGER DEFAULT 0,          -- lower goes first
    canary INTEGER DEFAULT 0,                 -- "test router": upgraded first in staged rollouts
    compliance_override TEXT,
    last_upgraded_at REAL
);

CREATE TABLE IF NOT EXISTS mt_rollouts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT,
    pins TEXT,                                -- {"stable": "7.16.2"} - exact versions tested on canaries
    canary_ids TEXT, rest_ids TEXT,           -- JSON lists, already in upgrade order
    group_id INTEGER,
    stage TEXT,                               -- canary | soaking | checking | awaiting_approval | approved | rolling | done | halted | superseded | cancelled
    soak_hours REAL, canary_done_at REAL, promote_after REAL,
    message TEXT, created TEXT
);

CREATE TABLE IF NOT EXISTS vpn_tunnels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    private_key_enc TEXT NOT NULL,
    address TEXT NOT NULL,                    -- tunnel IP(s), e.g. 10.8.0.5/32
    listen_port INTEGER,
    mtu INTEGER DEFAULT 1420,
    peer_public_key TEXT NOT NULL,
    preshared_key_enc TEXT,
    endpoint TEXT NOT NULL,                   -- host:port
    allowed_ips TEXT NOT NULL,                -- split-tunnel subnets, comma separated
    keepalive INTEGER DEFAULT 25,
    autostart INTEGER DEFAULT 1,
    last_error TEXT,
    created TEXT
);

CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER, title TEXT, body TEXT,
    payload TEXT,                             -- JSON: what to run once approved
    group_key TEXT,                           -- newer request with same key supersedes older
    status TEXT DEFAULT 'pending',            -- pending | now | noreboot | later | deny | expired | superseded
    decided_by TEXT, decided_at TEXT, message_id INTEGER,
    run_at REAL, fired_job_id INTEGER,
    created TEXT
);

CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT, title TEXT,
    status TEXT DEFAULT 'queued',             -- queued | running | success | failed | cancelled
    created TEXT, started TEXT, finished TEXT,
    log TEXT DEFAULT ''
);
"""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _connect():
    conn = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


@contextmanager
def conn():
    with _lock:
        c = _connect()
        try:
            yield c
        finally:
            c.close()


def init():
    with conn() as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(SCHEMA)
        if not any(r["name"] == "mt_compliance_override" for r in c.execute("PRAGMA table_info(groups)")):
            c.execute("ALTER TABLE groups ADD COLUMN mt_compliance_override TEXT")
        if not any(r["name"] == "compliance_override" for r in c.execute("PRAGMA table_info(mikrotik_devices)")):
            c.execute("ALTER TABLE mikrotik_devices ADD COLUMN compliance_override TEXT")
        for table, column, spec in (
            ('groups','mt_health_enabled','INTEGER DEFAULT 0'),
            ('groups','mt_health_protocols',"TEXT DEFAULT 'bgp,ospf,interfaces'"),
            ('groups','mt_health_timeout','INTEGER DEFAULT 300'),
            ('mikrotik_devices','health_summary','TEXT'),
            ('mikrotik_devices','rest_status','TEXT'),
            ('mikrotik_devices','rest_trust_pem','TEXT'),
            ('mikrotik_devices','rest_ssh_hostkey','TEXT'),
            ('mikrotik_devices','rest_pending_cert','TEXT'),
            ('mikrotik_devices','rest_attempt','REAL'),
            ('mikrotik_devices','rest_certificate_expiry','TEXT'),
            ('mikrotik_devices','active_transport','TEXT'),
            ('mt_rollouts','health_baselines','TEXT'),
        ):
            if not any(r['name'] == column for r in c.execute(f'PRAGMA table_info({table})')):
                c.execute(f'ALTER TABLE {table} ADD COLUMN {column} {spec}')
        if not c.execute("SELECT 1 FROM groups WHERE kind='linux'").fetchone():
            c.execute("INSERT INTO groups(name, kind) VALUES ('Default servers','linux')")
        if not c.execute("SELECT 1 FROM groups WHERE kind='mikrotik'").fetchone():
            c.execute("INSERT INTO groups(name, kind) VALUES ('Default routers','mikrotik')")
        # Any job left 'running' after a restart was interrupted.
        c.execute("UPDATE jobs SET status='failed', finished=COALESCE(finished, ?), log=log||'\n[interrupted by restart]' "
                  "WHERE status IN ('running','queued','waiting')", (now(),))
        c.execute("UPDATE linux_hosts SET status='error', error='Update interrupted by restart' WHERE status='updating'")
        c.execute("UPDATE mikrotik_devices SET status='error', error='Update interrupted by restart' WHERE status='updating'")


def q(sql, args=()):
    with conn() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def one(sql, args=()):
    rows = q(sql, args)
    return rows[0] if rows else None


def ex(sql, args=()):
    with conn() as c:
        cur = c.execute(sql, args)
        return cur.lastrowid


def update(table, row_id, **fields):
    if not fields:
        return
    cols = ", ".join(f"{k}=?" for k in fields)
    ex(f"UPDATE {table} SET {cols} WHERE id=?", (*fields.values(), row_id))


def get_setting(key, default=None):
    r = one("SELECT value FROM settings WHERE key=?", (key,))
    return json.loads(r["value"]) if r else default


def set_setting(key, value):
    ex("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
       (key, json.dumps(value)))
