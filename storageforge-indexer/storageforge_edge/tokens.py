"""Enrolment tokens: 32 random bytes, shown once, kept only as their SHA-256, good for 24 hours and for one enrolment.

The text a person copies is   sfe1.<the secret, base64url>.<the controller's key fingerprint, hex>
The secret is what proves the node may join. The fingerprint is not secret: it lets the node check, at join, that the controller
that answers is the one that made the token, before it pins that controller's key. Only the SHA-256 of the secret is stored.

A token is made for one node name and kind. Redeeming it is one UPDATE that takes it only while it is unused and not expired, in
the same transaction as the node's row, so two joins with one token cannot both win.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import secrets
import sqlite3

TOKEN_BYTES = 32
HOURS = 24
PREFIX = 'sfe1'
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
KINDS = ('exit', 'site')
_TEXT = re.compile(r'sfe1\.([A-Za-z0-9_-]{43})\.([0-9a-f]{64})')


class TokenError(ValueError):
    pass


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode('ascii')).hexdigest()


def check_name(name: str, kind: str) -> None:
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise TokenError('a node name is lower-case letters, digits and -, starting with a letter or digit, at most 63')
    if kind not in KINDS:
        raise TokenError('a node is an exit or a site')


def make(conn: sqlite3.Connection, name: str, kind: str, controller_fp: str, actor: str, now: int, *,
         replace: bool = False, hours: int = HOURS) -> str:
    """A new token for name, as the text to show once. Nothing of it but its hash is written."""
    check_name(name, kind)
    if not 1 <= hours <= HOURS:
        raise TokenError(f'a token is good for 1 to {HOURS} hours')
    existing = conn.execute('SELECT kind FROM edge_nodes WHERE name = ?', (name,)).fetchone()
    if existing and not replace:
        raise TokenError(f'{name} is enrolled already: a token for it re-enrols it only with --replace')
    if existing and existing[0] != kind:
        raise TokenError(f'{name} is enrolled as {existing[0]}, not {kind}')
    raw = secrets.token_bytes(TOKEN_BYTES)
    secret = base64.urlsafe_b64encode(raw).decode('ascii').rstrip('=')
    conn.execute('INSERT INTO edge_tokens (token_hash, name, kind, replace_node, created_at, created_by, expires_at) '
                 'VALUES (?, ?, ?, ?, ?, ?, ?)', (hash_secret(secret), name, kind, int(replace), now, actor, now + hours * 3600))
    return f'{PREFIX}.{secret}.{controller_fp}'


def parse(text: str) -> tuple[str, str]:
    """(secret, the controller's fingerprint) of a token's text, or TokenError."""
    m = _TEXT.fullmatch((text or '').strip())
    if not m:
        raise TokenError('that is not an SF Edge enrolment token (sfe1.<secret>.<fingerprint>)')
    try:
        if len(base64.urlsafe_b64decode(m[1] + '=')) != TOKEN_BYTES:
            raise ValueError
    except (binascii.Error, ValueError):
        raise TokenError('that is not an SF Edge enrolment token') from None
    return m[1], m[2]


def redeem(conn: sqlite3.Connection, secret: str, now: int) -> tuple[str, str, bool] | None:
    """Takes the token, inside the caller's transaction: (name, kind, replace) when it was unused and in date, else None.
    Afterwards it is used, whatever the caller does next, unless the transaction is rolled back."""
    if not isinstance(secret, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', secret):
        return None
    h = hash_secret(secret)
    row = conn.execute('SELECT name, kind, replace_node FROM edge_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?',
                       (h, now)).fetchone()
    if not row:
        return None
    took = conn.execute('UPDATE edge_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?', (now, h, now))
    return (row[0], row[1], bool(row[2])) if took.rowcount == 1 else None


def why_not(conn: sqlite3.Connection, secret: str, now: int) -> str | None:
    """For the audit log, when a token was refused: 'used' or 'expired' for a token that exists, None for one that never did
    (an unknown token is not audited, so a stranger's guesses cannot fill the log)."""
    if not isinstance(secret, str):
        return None
    row = conn.execute('SELECT name, used_at, expires_at FROM edge_tokens WHERE token_hash = ?', (hash_secret(secret),)).fetchone()
    if not row:
        return None
    return 'used' if row[1] is not None else 'expired' if row[2] <= now else None


def name_of(conn: sqlite3.Connection, secret: str) -> str | None:
    row = conn.execute('SELECT name FROM edge_tokens WHERE token_hash = ?', (hash_secret(secret),)).fetchone() if isinstance(secret, str) else None
    return row[0] if row else None
