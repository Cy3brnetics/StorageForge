"""SF Files' own SQLite database (the design's *Data*), its settings, inventory of hosts, rules, verify disagreements and audit log.

Not the main controller's database: SF Files reads the index only through the controller's read API (index.py). Migrations are
steps in MIGRATIONS, applied once, in order, counted in PRAGMA user_version. The audit table has the columns and triggers storageforge_common.audit expects, so
storageforge_common.audit chains and verifies it (table='files_audit').
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from pathlib import Path

from storageforge_common import audit as common_audit
from storageforge_common import keyfiles

from . import rules as rules_mod

AUDIT_TABLE = 'files_audit'
MIGRATIONS: list[str] = [
    # 1: phase 1, the read-only explorer
    """
    CREATE TABLE files_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    CREATE TABLE files_hosts (
        name TEXT PRIMARY KEY,
        address TEXT NOT NULL,
        port INTEGER NOT NULL DEFAULT 22,
        user TEXT NOT NULL DEFAULT 'sf-files',
        host_keys_json TEXT NOT NULL,           -- the pinned host keys, OpenSSH public key lines
        kex_mode TEXT NOT NULL DEFAULT 'strict',
        via TEXT,                               -- the address on the StorageForge network, when it has one
        added_at INTEGER NOT NULL,
        added_by TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        updated_by TEXT NOT NULL
    );
    CREATE TABLE files_rules (
        position INTEGER PRIMARY KEY,
        rule_json TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        updated_by TEXT NOT NULL
    );
    CREATE TABLE files_disagreements (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        host TEXT NOT NULL,
        path_b64 TEXT NOT NULL,
        at INTEGER NOT NULL,
        actor TEXT NOT NULL,
        new INTEGER NOT NULL,
        gone INTEGER NOT NULL,
        changed INTEGER NOT NULL,
        scanned_at INTEGER,
        examples_json TEXT NOT NULL
    );
    CREATE INDEX files_disagreements_where ON files_disagreements (host, path_b64, at);
    CREATE TABLE files_audit (
        audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts_us INTEGER NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        subject TEXT,
        outcome TEXT NOT NULL,
        detail_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
    );
    CREATE TRIGGER files_audit_no_update BEFORE UPDATE ON files_audit
    BEGIN SELECT RAISE(ABORT, 'files_audit is append-only'); END;
    CREATE TRIGGER files_audit_no_delete BEFORE DELETE ON files_audit
    BEGIN SELECT RAISE(ABORT, 'files_audit is append-only'); END;
    """,
]
TABLES = ('files_settings', 'files_hosts', 'files_rules', 'files_disagreements', 'files_audit')
HOST_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,252}')
ADDRESS = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,252}')
SSH_USER = re.compile(r'[a-z_][a-z0-9_-]{0,31}')
KEY_LINE = re.compile(r'(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/=]{40,1200}')
KEX_MODES = ('strict', 'prefer')
KEEP_DISAGREEMENTS = 10_000


class StoreError(ValueError):
    pass


def connect(path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), timeout=10, isolation_level=None, check_same_thread=False)
    conn.execute('PRAGMA foreign_keys = ON')
    conn.execute('PRAGMA journal_mode = WAL')
    migrate(conn)
    return conn


def migrate(conn: sqlite3.Connection) -> int:
    have = conn.execute('PRAGMA user_version').fetchone()[0]
    for n, sql in enumerate(MIGRATIONS[have:], start=have + 1):
        conn.execute('BEGIN IMMEDIATE')
        try:
            for statement in _statements(sql):
                conn.execute(statement)
            conn.execute(f'PRAGMA user_version = {n}')
        except BaseException:
            conn.execute('ROLLBACK')
            raise
        conn.execute('COMMIT')
    return len(MIGRATIONS)


def _statements(sql: str) -> list[str]:
    """The statements of a migration, a trigger's body kept whole."""
    out, buf = [], ''
    for line in sql.strip().splitlines():
        buf += line + '\n'
        if sqlite3.complete_statement(buf):
            out.append(buf.strip())
            buf = ''
    if buf.strip():
        out.append(buf.strip())
    return out


# ── settings ────────────────────────────────────────────────────────
def get_setting(conn, key: str) -> str | None:
    row = conn.execute('SELECT value FROM files_settings WHERE key = ?', (key,)).fetchone()
    return row[0] if row else None


def set_setting(conn, key: str, value: str) -> None:
    conn.execute('INSERT INTO files_settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value', (key, value))


# ── the data folder ─────────────────────────────────────────────────
class Data:
    """Where SF Files keeps what it holds: the database, the audit key, the SSH CA key, the index token, TLS."""

    def __init__(self, folder=None):
        self.folder = Path(folder or os.environ.get('STORAGEFORGE_FILES_DATA') or '/var/lib/storageforge-files')

    @property
    def db_path(self) -> Path:
        return self.folder / 'files.db'

    @property
    def audit_key_path(self) -> Path:
        return self.folder / 'audit.key'

    @property
    def ca_key_path(self) -> Path:
        return self.folder / 'ssh-ca.key'

    @property
    def index_token_path(self) -> Path:
        return self.folder / 'index.token'

    def init(self) -> list[str]:
        made = []
        self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not self.audit_key_path.exists():
            keyfiles.write_private(self.audit_key_path, os.urandom(32))
            made.append('audit.key')
        conn = connect(self.db_path)
        conn.close()
        return made

    def audit_key(self) -> bytes:
        return keyfiles.read_private(self.audit_key_path, 64)

    def connect(self) -> sqlite3.Connection:
        return connect(self.db_path)


def audit(conn, key: bytes, actor: str, action: str, outcome: str, subject: str | None = None, detail: dict | None = None) -> str:
    return common_audit.append(conn, key, actor, action, outcome, subject, detail, table=AUDIT_TABLE)


def verify_audit(conn, key: bytes):
    return common_audit.verify(conn, key, table=AUDIT_TABLE)


def audit_tail(conn, limit: int = 100) -> list[dict]:
    return common_audit.tail(conn, limit, table=AUDIT_TABLE)


# ── hosts ───────────────────────────────────────────────────────────
def check_host(name, address, port=22, user='sf-files', host_keys=(), kex_mode='strict', via=None) -> dict:
    if not isinstance(name, str) or not HOST_NAME.fullmatch(name):
        raise StoreError('a host name is letters, digits, dots, dashes and underscores')
    if not isinstance(address, str) or not ADDRESS.fullmatch(address) or address.startswith('-'):
        raise StoreError('an address is a host name or an IP address')
    if via is not None and (not isinstance(via, str) or not ADDRESS.fullmatch(via)):
        raise StoreError('via is an address')
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise StoreError('a port is 1 to 65535')
    if not isinstance(user, str) or not SSH_USER.fullmatch(user):
        raise StoreError('an account name is lowercase letters, digits, - and _')
    keys_ = [' '.join(k.split()[:2]) for k in host_keys if isinstance(k, str) and k.strip()]
    if not keys_ or not all(KEY_LINE.fullmatch(k) for k in keys_):
        raise StoreError('pin at least one host key, as an OpenSSH public key line (ssh-ed25519 AAAA...)')
    if kex_mode not in KEX_MODES:
        raise StoreError(f'the key exchange mode is one of {", ".join(KEX_MODES)}')
    return {'name': name, 'address': address, 'port': port, 'user': user, 'host_keys': keys_, 'kex_mode': kex_mode, 'via': via}


def put_host(conn, host: dict, actor: str) -> dict:
    h = check_host(**host)
    now = int(time.time())
    conn.execute("""INSERT INTO files_hosts (name, address, port, user, host_keys_json, kex_mode, via, added_at, added_by, updated_at, updated_by)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (name) DO UPDATE SET address = excluded.address, port = excluded.port, user = excluded.user,
                        host_keys_json = excluded.host_keys_json, kex_mode = excluded.kex_mode, via = excluded.via,
                        updated_at = excluded.updated_at, updated_by = excluded.updated_by""",
                 (h['name'], h['address'], h['port'], h['user'], json.dumps(h['host_keys']), h['kex_mode'], h['via'], now, actor, now, actor))
    return h


def remove_host(conn, name: str) -> bool:
    return conn.execute('DELETE FROM files_hosts WHERE name = ?', (name,)).rowcount > 0


def hosts(conn) -> list[dict]:
    rows = conn.execute('SELECT name, address, port, user, host_keys_json, kex_mode, via FROM files_hosts ORDER BY lower(name)').fetchall()
    return [{'name': r[0], 'address': r[1], 'port': r[2], 'user': r[3], 'host_keys': json.loads(r[4]), 'kex_mode': r[5], 'via': r[6]}
            for r in rows]


def host(conn, name: str) -> dict | None:
    return next((h for h in hosts(conn) if h['name'].lower() == (name or '').lower()), None)


def import_inventory(conn, doc, actor: str) -> list[str]:
    """{"hosts": [{name, address, port?, user?, host_keys, kex_mode?, via?}, ...]}: every host checked before any is kept."""
    if not isinstance(doc, dict) or not isinstance(doc.get('hosts'), list):
        raise StoreError('an inventory is {"hosts": [...]}')
    checked = []
    for h in doc['hosts']:
        if not isinstance(h, dict):
            raise StoreError('each host is an object')
        try:
            checked.append(check_host(**{k: h[k] for k in ('name', 'address', 'port', 'user', 'host_keys', 'kex_mode', 'via') if k in h}))
        except TypeError:
            raise StoreError('a host needs name, address and host_keys') from None
    for h in checked:
        put_host(conn, h, actor)
    return [h['name'] for h in checked]


# ── rules ───────────────────────────────────────────────────────────
def rules(conn) -> list[dict]:
    return [json.loads(r[0]) for r in conn.execute('SELECT rule_json FROM files_rules ORDER BY position')]


def set_rules(conn, new_rules: list, actor: str) -> list[dict]:
    if not isinstance(new_rules, list) or len(new_rules) > rules_mod.MAX_RULES:
        raise StoreError(f'rules are a list of at most {rules_mod.MAX_RULES}')
    checked = [rules_mod.validate(r) for r in new_rules]
    now = int(time.time())
    own = not conn.in_transaction
    if own:
        conn.execute('BEGIN IMMEDIATE')
    try:
        conn.execute('DELETE FROM files_rules')
        for i, r in enumerate(checked):
            conn.execute('INSERT INTO files_rules (position, rule_json, updated_at, updated_by) VALUES (?, ?, ?, ?)',
                         (i, json.dumps(r, sort_keys=True), now, actor))
    except BaseException:
        if own:
            conn.execute('ROLLBACK')
        raise
    if own:
        conn.execute('COMMIT')
    return checked


# ── what a verify found ─────────────────────────────────────────────
def record_disagreement(conn, host: str, path_b64: str, actor: str, counts: dict, examples: list[str], scanned_at: int | None) -> None:
    conn.execute("""INSERT INTO files_disagreements (host, path_b64, at, actor, new, gone, changed, scanned_at, examples_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                 (host, path_b64, int(time.time()), actor, counts.get('new', 0), counts.get('gone', 0), counts.get('changed', 0),
                  scanned_at, json.dumps(examples[:50])))
    conn.execute('DELETE FROM files_disagreements WHERE id <= (SELECT max(id) FROM files_disagreements) - ?', (KEEP_DISAGREEMENTS,))


def disagreements(conn, host: str | None = None, limit: int = 100) -> list[dict]:
    q = 'SELECT id, host, path_b64, at, actor, new, gone, changed, scanned_at, examples_json FROM files_disagreements'
    args: tuple = ()
    if host:
        q += ' WHERE host = ?'
        args = (host,)
    rows = conn.execute(q + ' ORDER BY id DESC LIMIT ?', args + (limit,)).fetchall()
    return [{'id': r[0], 'host': r[1], 'p': r[2], 'at': r[3], 'actor': r[4], 'new': r[5], 'gone': r[6], 'changed': r[7],
             'scanned_at': r[8], 'examples': json.loads(r[9])} for r in rows]
