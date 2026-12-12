"""An audit log of a service of its own: append-only and hash-chained, as the main controller's is (vault.AuditLog).

The table is the caller's (SF Files' files_audit; the edge's edge_audit), with these columns and triggers that refuse UPDATE and
DELETE:

    audit_id INTEGER PRIMARY KEY AUTOINCREMENT, ts_us, actor, action, subject, outcome, detail_json, prev_hash, entry_hash

Each entry's hash is an HMAC-SHA256, keyed with the audit key in the data folder (0600), over the previous entry's hash and the
entry itself, so an edited, deleted or reordered row breaks verify(), and someone who can write the database but not read the key
cannot write a chain that still verifies.

What goes in: who, what, on what, the outcome, and a detail of names, kinds, serials and key fingerprints. Never a token, a
private key or a file's content: append() refuses a detail with a key named like a secret.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import time


GENESIS = '0' * 64
_SECRET_WORDS = ('token', 'secret', 'password', 'private', 'seed', 'content')


class AuditError(ValueError):
    pass


_TABLE = re.compile(r'[a-z][a-z0-9_]{0,40}_audit')


def _table(name: str) -> str:
    """The audit table's name, checked, since it is put into SQL."""
    if not _TABLE.fullmatch(name):
        raise AuditError(f'{name!r} is not an audit table')
    return name


def _payload(ts: int, actor: str, action: str, subject: str | None, outcome: str, detail_json: str) -> str:
    return json.dumps([ts, actor, action, subject, outcome, detail_json], separators=(',', ':'))


def _digest(key: bytes, prev: str, payload: str) -> str:
    return hmac.new(key, prev.encode() + payload.encode(), hashlib.sha256).hexdigest()


def _check_detail(detail: dict) -> None:
    for name, value in detail.items():
        if any(word in name.lower() for word in _SECRET_WORDS):
            raise AuditError(f'{name!r} looks like a secret, and a secret never goes into the audit log')
        if isinstance(value, dict):
            _check_detail(value)


def append(conn: sqlite3.Connection, key: bytes, actor: str, action: str, outcome: str, subject: str | None = None,
           detail: dict | None = None, *, table: str) -> str:
    """Writes one entry, chained to the last, and returns its hash."""
    table = _table(table)
    detail = detail or {}
    _check_detail(detail)
    detail_json = json.dumps(detail, sort_keys=True, separators=(',', ':'), default=str)
    ts = time.time_ns() // 1000
    own = not conn.in_transaction
    if own:
        conn.execute('BEGIN IMMEDIATE')
    try:
        row = conn.execute(f'SELECT entry_hash FROM {table} ORDER BY audit_id DESC LIMIT 1').fetchone()
        prev = row[0] if row else GENESIS
        h = _digest(key, prev, _payload(ts, actor, action, subject, outcome, detail_json))
        conn.execute(f'INSERT INTO {table} (ts_us, actor, action, subject, outcome, detail_json, prev_hash, entry_hash) '
                     'VALUES (?, ?, ?, ?, ?, ?, ?, ?)', (ts, actor, action, subject, outcome, detail_json, prev, h))
    except BaseException:
        if own:
            conn.execute('ROLLBACK')
        raise
    if own:
        conn.execute('COMMIT')
    return h


def verify(conn: sqlite3.Connection, key: bytes, *, table: str) -> tuple[bool, int, int | None]:
    """(ok, entries checked, the id of the first bad entry or None)."""
    table = _table(table)
    prev, n = GENESIS, 0
    for aid, ts, actor, action, subject, outcome, detail_json, p, e in conn.execute(
            f'SELECT audit_id, ts_us, actor, action, subject, outcome, detail_json, prev_hash, entry_hash FROM {table} ORDER BY audit_id'):
        if p != prev or not hmac.compare_digest(_digest(key, prev, _payload(ts, actor, action, subject, outcome, detail_json)), e):
            return False, n, aid
        prev, n = e, n + 1
    return True, n, None


def tail(conn: sqlite3.Connection, limit: int = 50, *, table: str) -> list[dict]:
    rows = conn.execute(f'SELECT audit_id, ts_us, actor, action, subject, outcome, detail_json FROM {_table(table)} '
                        'ORDER BY audit_id DESC LIMIT ?', (limit,)).fetchall()
    return [{'id': r[0], 'ts': r[1] / 1e6, 'actor': r[2], 'action': r[3], 'subject': r[4], 'outcome': r[5],
             'detail': json.loads(r[6])} for r in rows]

