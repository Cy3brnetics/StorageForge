"""Enrolment tokens: 32 random bytes, shown once, kept only as their SHA-256, good for 24 hours and for one enrolment.

The text a person copies is   sfe1.<the secret, base64url>.<the controller's key fingerprint, hex>
The secret is what proves the node may join. The fingerprint is not secret: it lets the node check, at join, that the controller
that answers is the one that made the token, before it pins that controller's key. Only the SHA-256 of the secret is stored.

A token is made for one node name and kind. Redeeming it is one UPDATE that takes it only while it is unused and not expired, in
the same transaction as the node's row, so two joins with one token cannot both win.

**Enrolment over the edge network** (sfe2). When the controller is itself on the edge network (its link, a node of kind controller,
has joined), a node's token also carries what the node needs to reach the controller over WireGuard before it has enrolled, so it
never needs the controller's URL:

    sfe2.<the secret>.<the controller's key fingerprint>.<base64url of the join information, JSON>

    join information   n, k     the node's name and kind
                       a, i, l  its edge network address/prefix, the interface and the WireGuard port it listens on
                       c        the controller on the edge network: k its WireGuard public key, a its address, p its API port
                       x        a site only: the exit it reaches the controller through: n, k, e (address:port), a

None of it is secret: it is a public key, addresses and ports. Two secrets are derived from the token's secret (HKDF-SHA512, one
label each) and from nothing else: the node's bootstrap WireGuard key and the preshared key of its one bootstrap pair (with the
controller for an exit, with its exit for a site). The controller works out both when it makes the token, keeps the public key and
seals the preshared key to the other end of the pair (seal.py), and forgets them with the secret: what it keeps of the token is still
its SHA-256 alone. Whoever holds the token can bring that one bootstrap tunnel up, which is no more than the token already allows
(it enrols the node); the node replaces the bootstrap key with the one it makes itself as soon as it has enrolled.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import re
import secrets
import sqlite3

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

TOKEN_BYTES = 32
HOURS = 24
PREFIX = 'sfe1'
PREFIX2 = 'sfe2'
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
KINDS = ('exit', 'site', 'controller')
NODE_KINDS = ('exit', 'site')       # what a person makes a token for
CONTROLLER = 'controller'          # the one node of kind controller: the controller's own link to the edge network
_TEXT = re.compile(r'sfe1\.([A-Za-z0-9_-]{43})\.([0-9a-f]{64})')
_TEXT2 = re.compile(r'sfe2\.([A-Za-z0-9_-]{43})\.([0-9a-f]{64})\.([A-Za-z0-9_-]{16,2800})')
_WGKEY = re.compile(r'[A-Za-z0-9+/]{43}=')
MAX_JOIN = 2000


class TokenError(ValueError):
    pass


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode('ascii')).hexdigest()


def check_name(name: str, kind: str) -> None:
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise TokenError('a node name is lower-case letters, digits and -, starting with a letter or digit, at most 63')
    if kind not in KINDS:
        raise TokenError('a node is an exit or a site')
    if (name == CONTROLLER) != (kind == 'controller'):
        raise TokenError(f'{CONTROLLER} is the name of the controller\'s own link, and of nothing else')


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


def with_join(text: str, info: dict) -> str:
    """The sfe2 form of a token made by make(): its secret and fingerprint, and the join information (check_join's shape)."""
    secret, fp = parse(text)
    check_join(info)
    raw = base64.urlsafe_b64encode(json.dumps(info, sort_keys=True, separators=(',', ':')).encode()).decode('ascii').rstrip('=')
    return f'{PREFIX2}.{secret}.{fp}.{raw}'


def _match(text: str):
    t = (text or '').strip()
    return _TEXT.fullmatch(t) or _TEXT2.fullmatch(t)


def parse(text: str) -> tuple[str, str]:
    """(secret, the controller's fingerprint) of a token's text, sfe1 or sfe2, or TokenError."""
    m = _match(text)
    if not m:
        raise TokenError('that is not an SF Edge enrolment token (sfe1.<secret>.<fingerprint>, or sfe2 with the way in after it)')
    try:
        if len(base64.urlsafe_b64decode(m[1] + '=')) != TOKEN_BYTES:
            raise ValueError
    except (binascii.Error, ValueError):
        raise TokenError('that is not an SF Edge enrolment token') from None
    return m[1], m[2]


def join_info(text: str) -> dict | None:
    """The join information of an sfe2 token, checked; None for an sfe1 token (which joins at the controller's URL)."""
    parse(text)
    m = _TEXT2.fullmatch((text or '').strip())
    if not m:
        return None
    try:
        raw = base64.urlsafe_b64decode(m[3] + '=' * (-len(m[3]) % 4))
        if len(raw) > MAX_JOIN:
            raise ValueError
        info = json.loads(raw)
    except (binascii.Error, ValueError):
        raise TokenError('the token\'s join information is not readable') from None
    check_join(info)
    return info


def _addr(value, what: str) -> str:
    try:
        ip = ipaddress.ip_address(str(value))
    except ValueError:
        raise TokenError(f'the token\'s {what} is not an address') from None
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
        raise TokenError(f'the token\'s {what} cannot be {ip}')
    return str(ip)


def _port(value, what: str) -> int:
    if type(value) is not int or not 1 <= value <= 65535:
        raise TokenError(f'the token\'s {what} is a port')
    return value


def check_join(info) -> dict:
    """Join information as a node may use it, or TokenError: every value that reaches ip, wg or a URL is checked here."""
    if not isinstance(info, dict) or not {'n', 'k', 'a', 'i', 'l', 'c'} <= set(info) <= {'n', 'k', 'a', 'i', 'l', 'c', 'x'}:
        raise TokenError('the token\'s join information has n, k, a, i, l and c (and x for a site)')
    check_name(info['n'], info['k'])
    if info['k'] == 'controller':
        raise TokenError('the controller\'s own link joins at its URL, not over the edge network')
    try:
        iface = ipaddress.ip_interface(str(info['a']))
    except ValueError:
        raise TokenError('the token\'s address is address/prefix') from None
    if iface.version != 4 or not 8 <= iface.network.prefixlen <= 30:
        raise TokenError('the token\'s address is an IPv4 address/prefix')
    if not isinstance(info['i'], str) or not re.fullmatch(r'sfe-[0-9a-f]{8}', info['i']):
        raise TokenError('the token\'s interface is sfe-<8 hex>')
    _port(info['l'], 'WireGuard port')
    c = info['c']
    if not isinstance(c, dict) or set(c) != {'k', 'a', 'p'} or not isinstance(c['k'], str) or not _WGKEY.fullmatch(c['k']):
        raise TokenError('the token\'s controller is k (its WireGuard key), a and p')
    if ipaddress.ip_address(_addr(c['a'], 'controller address')) not in iface.network:
        raise TokenError('the token\'s controller address is not on the edge network')
    _port(c['p'], 'controller port')
    x = info.get('x')
    if (x is not None) != (info['k'] == 'site'):
        raise TokenError('a site\'s token names the exit it joins through (x); an exit\'s does not')
    if x is not None:
        if not isinstance(x, dict) or set(x) != {'n', 'k', 'e', 'a'} or not isinstance(x['k'], str) or not _WGKEY.fullmatch(x['k']):
            raise TokenError('the token\'s exit is n, k (its WireGuard key), e (address:port) and a')
        check_name(x['n'], 'exit')
        if ipaddress.ip_address(_addr(x['a'], 'exit address')) not in iface.network:
            raise TokenError('the token\'s exit address is not on the edge network')
        m = re.fullmatch(r'(?:\[([0-9a-fA-F:.]+)\]|([0-9.]+)):([0-9]{1,5})', str(x['e']))
        if not m:
            raise TokenError('the token\'s exit endpoint is address:port')
        _addr(m[1] or m[2], 'exit endpoint')
        _port(int(m[3]), 'exit endpoint port')
    return info


def _derive(secret: str, label: bytes) -> bytes:
    raw = base64.urlsafe_b64decode(secret + '=')
    if len(raw) != TOKEN_BYTES:
        raise TokenError('not a token\'s secret')
    return HKDF(algorithm=hashes.SHA512(), length=32, salt=None, info=b'storageforge-edge bootstrap\n' + label).derive(raw)


def boot_keys(secret: str) -> tuple[str, str, str]:
    """(WireGuard private key, its public key, preshared key) of a token's bootstrap tunnel, base64 as wg writes them. Derived from
    the secret alone, so the node and the controller (when it makes the token) work out the same ones."""
    key = x25519.X25519PrivateKey.from_private_bytes(_derive(secret, b'wireguard key'))
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    b64 = lambda b: base64.b64encode(b).decode('ascii')         # noqa: E731
    return b64(raw), b64(key.public_key().public_bytes_raw()), b64(_derive(secret, b'preshared key'))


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
