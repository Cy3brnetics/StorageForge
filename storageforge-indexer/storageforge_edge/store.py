"""The edge controller's own SQLite database, and its schema.

Not the main controller's database, migrations or dbfactory: the edge controller has to run with the main controller gone (owner's
answer 9). Each migration is a step in MIGRATIONS, applied once, in order, and counted in PRAGMA user_version.

edge_resources, edge_targets and edge_sites are made now, empty, as the spec's Data section has them, so later phases fill them
without moving anything (phases 2 and 3 add the network's settings, sites and targets). edge_tokens, edge_bundles and edge_nonces are phase 1's: an enrolment token is kept only as its
SHA-256, a bundle as the signed manifest a node fetches, a nonce for as long as a request carrying it could still be taken.
"""
from __future__ import annotations

import sqlite3

MIGRATIONS: list[str] = [
    # 1: the first slice: nodes, tokens, bundles, settings, the audit log, and the empty tables of later phases
    """
    CREATE TABLE edge_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    CREATE TABLE edge_nodes (
        name TEXT PRIMARY KEY,
        kind TEXT NOT NULL CHECK (kind IN ('exit', 'site')),
        host TEXT,
        wg_public TEXT NOT NULL,
        sign_public TEXT NOT NULL,              -- the node's hybrid public key, as JSON
        enrolled_at INTEGER NOT NULL,
        last_pull INTEGER,
        bundle_serial INTEGER NOT NULL DEFAULT 0,   -- the newest bundle made for it
        applied_serial INTEGER NOT NULL DEFAULT 0,  -- the newest it said it applied
        state TEXT NOT NULL DEFAULT 'enrolled',
        last_report TEXT                         -- its last report, as JSON
    );
    CREATE TABLE edge_tokens (
        token_hash TEXT PRIMARY KEY,             -- SHA-256 of the secret, in hex; the secret itself is never kept
        name TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('exit', 'site')),
        replace_node INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at INTEGER
    );
    CREATE TABLE edge_bundles (
        node TEXT NOT NULL,
        serial INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        manifest TEXT NOT NULL,                  -- the canonical JSON that was signed
        signature TEXT NOT NULL,                 -- both halves, as JSON
        PRIMARY KEY (node, serial)
    );
    CREATE TABLE edge_nonces (
        node TEXT NOT NULL,
        nonce TEXT NOT NULL,
        seen_at INTEGER NOT NULL,
        PRIMARY KEY (node, nonce)
    );
    CREATE TABLE edge_audit (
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
    CREATE TRIGGER edge_audit_no_update BEFORE UPDATE ON edge_audit
    BEGIN SELECT RAISE(ABORT, 'edge_audit is append-only'); END;
    CREATE TRIGGER edge_audit_no_delete BEFORE DELETE ON edge_audit
    BEGIN SELECT RAISE(ABORT, 'edge_audit is append-only'); END;
    CREATE TABLE edge_resources (
        name TEXT PRIMARY KEY,
        domain TEXT UNIQUE NOT NULL,
        exit_host TEXT,
        standby_host TEXT,
        protocol TEXT NOT NULL,
        balance TEXT,
        waf_mode TEXT NOT NULL DEFAULT 'block',
        detect_until INTEGER,
        paranoia INTEGER NOT NULL DEFAULT 1,
        login TEXT NOT NULL DEFAULT 'none',
        rate_limit TEXT,
        exclusions_json TEXT NOT NULL DEFAULT '[]',
        state TEXT NOT NULL DEFAULT 'new',
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        updated_at INTEGER,
        updated_by TEXT
    );
    CREATE TABLE edge_targets (
        resource TEXT NOT NULL,
        site TEXT NOT NULL,
        address TEXT NOT NULL,
        port INTEGER NOT NULL,
        weight INTEGER NOT NULL DEFAULT 1,
        backup INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (resource, site, address, port)
    );
    CREATE TABLE edge_sites (
        name TEXT PRIMARY KEY,
        host TEXT UNIQUE,
        state TEXT NOT NULL DEFAULT 'new',
        image TEXT,
        allowed_targets_json TEXT NOT NULL DEFAULT '[]',
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        updated_at INTEGER,
        updated_by TEXT
    );
    """,
    # 2: phase 1b: plans, the changes a person reviews and confirms again before they are applied. People are Authelia's, not ours.
    """
    CREATE TABLE edge_plans (
        plan_id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL,
        params_json TEXT NOT NULL,               -- what was asked for: names, roles, modes; never a secret or a token
        changes_json TEXT NOT NULL,              -- [{object, before, after}]: the diff a person reviews
        summary TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'planned' CHECK (state IN ('planned', 'applied', 'discarded', 'stale', 'failed')),
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        decided_at INTEGER,
        decided_by TEXT,
        result_json TEXT
    );
    """,
    # 3: phases 2 and 3: the edge network and sites. A node's public seal key (seal.py), which its preshared keys are sealed to;
    # the port a site listens on for each target, on its edge network address; when a site was retired.
    """
    ALTER TABLE edge_nodes ADD COLUMN seal_public TEXT;
    ALTER TABLE edge_targets ADD COLUMN listen_port INTEGER;
    ALTER TABLE edge_sites ADD COLUMN retired_at INTEGER;
    CREATE UNIQUE INDEX edge_targets_listen ON edge_targets (site, listen_port);
    """,
    # 4: phase 4, the exit: each resource's access rules in order (accessrules.py's model, validated before it is stored) and the
    # named rule lists they share; the public port of a TCP or UDP resource. The edge controller's own tables, not main's
    # access_rules and access_lists: it runs without the main controller (owner's answer 9).
    """
    CREATE TABLE edge_lists (
        name TEXT PRIMARY KEY,
        entries_json TEXT NOT NULL DEFAULT '[]',
        comment TEXT NOT NULL DEFAULT '',
        updated_at INTEGER,
        updated_by TEXT
    );
    CREATE TABLE edge_rules (
        resource TEXT NOT NULL,
        position INTEGER NOT NULL,
        rule_json TEXT NOT NULL,                 -- {action, match, [groups], [close], [comment]}: no row matching is deny
        PRIMARY KEY (resource, position)
    );
    ALTER TABLE edge_resources ADD COLUMN public_port INTEGER;
    """,
]


def connect(path) -> sqlite3.Connection:
    """A connection with foreign keys on, WAL, and autocommit: a transaction is opened by `with tx(conn):`."""
    conn = sqlite3.connect(str(path), timeout=10, isolation_level=None, check_same_thread=False)
    conn.execute('PRAGMA foreign_keys = ON')
    conn.execute('PRAGMA journal_mode = WAL')
    conn.execute('PRAGMA busy_timeout = 10000')
    return conn


class tx:
    """BEGIN IMMEDIATE … COMMIT, or ROLLBACK when the block raises. Immediate, so two writers never both read the same head."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def __enter__(self):
        self.conn.execute('BEGIN IMMEDIATE')
        return self.conn

    def __exit__(self, kind, value, tb):
        self.conn.execute('COMMIT' if kind is None else 'ROLLBACK')
        return False


def version(conn: sqlite3.Connection) -> int:
    return conn.execute('PRAGMA user_version').fetchone()[0]


def migrate(conn: sqlite3.Connection) -> int:
    """Applies the migrations this database has not had, each in its own transaction. Returns the version it is at."""
    at = version(conn)
    if at > len(MIGRATIONS):
        raise RuntimeError(f'the edge database is at version {at}, newer than this storageforge-edge ({len(MIGRATIONS)})')
    for number, sql in enumerate(MIGRATIONS[at:], start=at + 1):
        try:
            conn.executescript(f'BEGIN IMMEDIATE;\n{sql}\nPRAGMA user_version = {number};\nCOMMIT;')
        except sqlite3.Error:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
    return version(conn)


def get_setting(conn: sqlite3.Connection, key: str, default: str | None = None) -> str | None:
    row = conn.execute('SELECT value FROM edge_settings WHERE key = ?', (key,)).fetchone()
    return row[0] if row else default


def set_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute('INSERT INTO edge_settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value',
                 (key, value))
