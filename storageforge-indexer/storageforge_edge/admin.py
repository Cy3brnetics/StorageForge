"""Admin clients: a main controller that manages this edge controller (SF Edge phase 7, the design's "With the main controller").

The main controller is not a person and has no Authelia account. It is a client this controller trusts by its hybrid public key
(keys.py: both halves, always), the same proof a node gives on every request, so no bearer token crosses the network and nothing a
person types is stored. It is trusted in one of two ways:

    deployed     the plan that installed this controller handed it the main controller's public key (`admin trust NAME
                 --key-file F`, run by the deploy step on this controller's own host): no secret at all
    adopted      a person made a one-time admin token here (`admin token NAME`, shown once, good for 24 hours, kept as its SHA-256)
                 and gave it to the main controller, which redeems it at POST /api/v1/admin/adopt with the public key it asks to be
                 pinned, signed with that key (so it is shown to hold it)

Every later request is signed:

    {"request": {"purpose": "status" | "backup" | "plan", "client": "<name>", "ts": <unix seconds>, "nonce": "<32 hex>",
                 "controller": "<this controller's fingerprint>", "args": {...}},
     "signature": <both halves over keys.canonical(request), namespace storageforge-edge-admin>}

refused unless both halves verify against the pinned key, it names this controller, its time is within controller.WINDOW of ours and
its nonce is new (the nonces table, as 'admin:<name>').

What a client may ask, and nothing else:

    status   what the main controller shows and feeds into its own views: nodes and their health, open alerts, resources with what
             exposure needs (public to everyone, sign-in, allow-no-login paths, the WAF's mode), findings, sites, the crypto inventory
    backup   an encrypted backup (backup.py, age's passphrase format) made now and handed back, for the main controller to keep
             beside its own; the passphrase comes in the signed request, is used once, and is never stored or audited here
    plan     a plan of one of PLAN_KINDS, made and applied at once as admin:<name>: what a deploy needs here (a token for a node,
             a site with its allow list, an exit's public address, the optional first resource and its rule) and what removing
             a node needs. The re-confirm a person gives on this controller's page is the main controller's own here: its plan
             was confirmed with a fresh password before it ran, and this client acts only inside that run. A token it makes is in
             that one answer only

Each request is in the audit chain as admin:<name>, with its purpose; a plan's own entries follow as for a person.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path

from . import keys, store, tls

NS_ADMIN = 'storageforge-edge-admin'
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
NONCE = re.compile(r'[0-9a-f]{32}')
PREFIX = 'sfa1'
TOKEN_HOURS = 24
_TEXT = re.compile(r'sfa1\.([A-Za-z0-9_-]{43})\.([0-9a-f]{64})')
PURPOSES = ('status', 'backup', 'plan')
PLAN_KINDS = ('token-new', 'site-add', 'site-allow', 'exit-endpoint', 'resource-add', 'resource-exit', 'target-add', 'rules-set',
              'node-remove', 'site-retire', 'domain-add')
PERMISSIONS = ('view', 'change')
# a deploy's domains (the wizard's domains step): on the exits, kept by hand, or internal. Never a provider's or a LAN server's, whose
# secrets are typed on this page and sealed here: they never pass through the main controller's plans
DOMAIN_PARAMS = {'name', 'kind', 'hosting', 'exits', 'wildcard'}
MIN_PASSPHRASE = 32
MAX_BACKUP = 256 * 1024 * 1024


class AdminError(ValueError):
    """Refused, with an HTTP status and a message for a person. Never holds a token, a passphrase or a key."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def actor_of(name: str) -> str:
    return f'admin:{name}'


# ── who is trusted ──────────────────────────────────────────────────
def listing(conn) -> list[dict]:
    return [{'name': r[0], 'fingerprint': r[1], 'created_at': r[2], 'created_by': r[3], 'last_seen': r[4], 'how': r[5]}
            for r in conn.execute('SELECT name, fingerprint, created_at, created_by, last_seen, how FROM edge_admins ORDER BY name').fetchall()]


def _check_name(name) -> str:
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise AdminError(400, 'an admin client\'s name is lower-case letters, digits and -, starting with a letter or digit, at most 63')
    return name


def trust(ctl, conn, name: str, public, actor: str, how: str = 'deployed', now: int | None = None) -> dict:
    """Pins public as the admin client name. The same key again changes nothing; another key for a name in use is refused (remove it
    first), so a second deploy cannot quietly take over a client."""
    now = int(now if now is not None else time.time())
    _check_name(name)
    try:
        fp = keys.fingerprint(public)
    except keys.EdgeSignError as exc:
        raise AdminError(400, f'the client\'s key: {exc}') from None
    with store.tx(conn):
        row = conn.execute('SELECT fingerprint FROM edge_admins WHERE name = ?', (name,)).fetchone()
        if row and row[0] == fp:
            return {'name': name, 'fingerprint': fp, 'changed': False}
        if row:
            raise AdminError(409, f'{name} is trusted with another key: remove it first (admin remove {name})')
        conn.execute('INSERT INTO edge_admins (name, sign_public, fingerprint, created_at, created_by, how) VALUES (?, ?, ?, ?, ?, ?)',
                     (name, json.dumps(public, sort_keys=True), fp, now, actor, how))
        ctl.audit(conn, actor, 'admin-trust', 'ok', name, {'client_key': fp, 'how': how})
    return {'name': name, 'fingerprint': fp, 'changed': True}


def remove(ctl, conn, name: str, actor: str) -> bool:
    with store.tx(conn):
        gone = conn.execute('DELETE FROM edge_admins WHERE name = ?', (name,)).rowcount
        conn.execute('DELETE FROM edge_admin_tokens WHERE name = ? AND used_at IS NULL', (name,))
        conn.execute('DELETE FROM edge_nonces WHERE node = ?', (actor_of(name),))
        if gone:
            ctl.audit(conn, actor, 'admin-remove', 'ok', name, {})
    return bool(gone)


# ── adoption: a one-time admin token ────────────────────────────────
def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode('ascii')).hexdigest()


def new_token(ctl, conn, name: str, actor: str, now: int | None = None) -> str:
    """A one-time admin token for name, as the text to show once: sfa1.<secret>.<this controller's fingerprint>. Only its hash is kept."""
    now = int(now if now is not None else time.time())
    _check_name(name)
    with store.tx(conn):
        if conn.execute('SELECT 1 FROM edge_admins WHERE name = ?', (name,)).fetchone():
            raise AdminError(409, f'{name} is trusted already: remove it first to give it another key')
        secret = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode('ascii').rstrip('=')
        conn.execute('INSERT INTO edge_admin_tokens (token_hash, name, created_at, created_by, expires_at) VALUES (?, ?, ?, ?, ?)',
                     (_hash(secret), name, now, actor, now + TOKEN_HOURS * 3600))
        ctl.audit(conn, actor, 'admin-token', 'ok', name, {'expires_at': now + TOKEN_HOURS * 3600})
    return f'{PREFIX}.{secret}.{ctl.fingerprint}'


def parse_token(text: str) -> tuple[str, str]:
    """(secret, the controller's fingerprint) of an admin token's text."""
    m = _TEXT.fullmatch((text or '').strip())
    if not m:
        raise AdminError(400, 'that is not an admin token (sfa1.<secret>.<fingerprint>)')
    return m[1], m[2]


def adopt_proof(public, controller_fp: str) -> bytes:
    return keys.canonical({'purpose': 'admin-adopt', 'sign_public': public, 'controller': controller_fp})


def adopt(ctl, conn, body, now: int | None = None) -> dict:
    """A main controller redeems its admin token and has its key pinned. Unknown tokens are not audited (a stranger's guesses cannot
    fill the log); a used or expired one is."""
    now = int(now if now is not None else time.time())
    if not isinstance(body, dict) or set(body) != {'token', 'sign_public', 'proof'}:
        raise AdminError(400, 'an adoption has exactly token, sign_public and proof')
    secret = body['token']
    if not isinstance(secret, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', secret):
        raise AdminError(403, 'that token is unknown, used or out of date')
    try:
        fp = keys.fingerprint(body['sign_public'])
        keys.verify(body['sign_public'], NS_ADMIN, adopt_proof(body['sign_public'], ctl.fingerprint), body['proof'])
    except keys.EdgeSignError as exc:
        raise AdminError(400, f'the client\'s key: {exc}') from None
    h = _hash(secret)
    why, name = None, None
    with store.tx(conn):
        row = conn.execute('SELECT name, used_at, expires_at FROM edge_admin_tokens WHERE token_hash = ?', (h,)).fetchone()
        if row and row[1] is None and row[2] > now:
            name = row[0]
            if conn.execute('SELECT 1 FROM edge_admins WHERE name = ?', (name,)).fetchone():
                why = 'trusted already'
            else:
                conn.execute('UPDATE edge_admin_tokens SET used_at = ? WHERE token_hash = ?', (now, h))
                conn.execute('INSERT INTO edge_admins (name, sign_public, fingerprint, created_at, created_by, how) VALUES (?, ?, ?, ?, ?, ?)',
                             (name, json.dumps(body['sign_public'], sort_keys=True), fp, now, actor_of(name), 'adopted'))
                ctl.audit(conn, actor_of(name), 'admin-adopt', 'ok', name, {'client_key': fp})
        elif row:
            name, why = row[0], 'used' if row[1] is not None else 'expired'
    if why:
        with store.tx(conn):
            ctl.audit(conn, 'anonymous', 'admin-adopt', 'refused', name, {'why': why})
    if not name or why:
        raise AdminError(403, 'that token is unknown, used or out of date')
    return {'client': name, 'controller': ctl.fingerprint, 'controller_public': ctl.key.public, 'tls_sha256': _tls_sha(ctl)}


def _tls_sha(ctl) -> str | None:
    try:
        return ctl.tls_fingerprint
    except (OSError, tls.TlsError):
        return None


# ── signed requests ─────────────────────────────────────────────────
def sign_request(key: keys.HybridKey, client: str, controller_fp: str, purpose: str, args: dict | None = None, now: int | None = None) -> dict:
    """What a client sends (the main controller's edgeconnection.py calls this): a fresh nonce, the time, and both halves."""
    req = {'purpose': purpose, 'client': client, 'ts': int(now if now is not None else time.time()), 'nonce': secrets.token_hex(16),
           'controller': controller_fp, 'args': args or {}}
    return {'request': req, 'signature': key.sign(NS_ADMIN, keys.canonical(req))}


def check(ctl, conn, envelope, now: int | None = None) -> dict:
    """The request of a signed admin envelope, or AdminError."""
    from .controller import WINDOW
    now = int(now if now is not None else time.time())
    if not isinstance(envelope, dict) or set(envelope) != {'request', 'signature'} or not isinstance(envelope['request'], dict):
        raise AdminError(400, 'a signed request has exactly request and signature')
    req = envelope['request']
    if set(req) != {'purpose', 'client', 'ts', 'nonce', 'controller', 'args'} or req['purpose'] not in PURPOSES:
        raise AdminError(400, f'an admin request has exactly purpose ({", ".join(PURPOSES)}), client, ts, nonce, controller and args')
    if not isinstance(req['client'], str) or type(req['ts']) is not int or not isinstance(req['nonce'], str) \
            or not NONCE.fullmatch(req['nonce']) or not isinstance(req['args'], dict):
        raise AdminError(400, 'client is a name, ts whole seconds, nonce 32 hex digits and args an object')
    row = conn.execute('SELECT sign_public FROM edge_admins WHERE name = ?', (req['client'],)).fetchone()
    if not row:
        raise AdminError(403, 'no such admin client is trusted here')
    try:
        keys.verify(json.loads(row[0]), NS_ADMIN, keys.canonical(req), envelope['signature'])
    except (keys.EdgeSignError, ValueError) as exc:
        raise AdminError(403, f'the request\'s signature: {exc}') from None
    if req['controller'] != ctl.fingerprint:
        raise AdminError(403, 'the request is for another edge controller')
    if abs(now - req['ts']) > WINDOW:
        raise AdminError(403, f'the request\'s time is more than {WINDOW} seconds from ours: check the clocks')
    with store.tx(conn):
        conn.execute('DELETE FROM edge_nonces WHERE seen_at < ?', (now - 2 * WINDOW,))
        try:
            conn.execute('INSERT INTO edge_nonces (node, nonce, seen_at) VALUES (?, ?, ?)', (actor_of(req['client']), req['nonce'], now))
        except sqlite3.IntegrityError:
            raise AdminError(403, 'that request was seen before: a replay') from None
        conn.execute('UPDATE edge_admins SET last_seen = ? WHERE name = ?', (now, req['client']))
    return req


def handle(ctl, conn, envelope, now: int | None = None) -> dict:
    req = check(ctl, conn, envelope, now)
    who, args = actor_of(req['client']), req['args']
    if req['purpose'] == 'status':
        with store.tx(conn):
            ctl.audit(conn, who, 'admin-status', 'ok', None, {})
        return status(ctl, conn, now)
    if req['purpose'] == 'backup':
        return make_backup(ctl, who, args)
    return plan(ctl, conn, who, args, now)


# ── what a client may ask ───────────────────────────────────────────
def exposure_of(conn, name: str) -> dict:
    """What the main controller's exposure view needs of a resource: who reaches it, through which exit, behind what."""
    from . import compile_nginx, edgeexits
    from storageforge_index import accessrules
    res = edgeexits.resource_row(conn, name)
    rules = edgeexits.rules_of(conn, name)
    allows = [r for r in rules if r['action'] in accessrules.ALLOWS]
    public = any('any' in ((r.get('match') or {}).get('source') or []) and not ((r.get('match') or {}).get('device') or (r.get('match') or {}).get('user'))
                 for r in allows)
    no_login = []
    for i, r in enumerate(rules, 1):
        if r['action'] == 'allow-no-login':
            m = r.get('match') or {}
            paths = [f'{m[k]}{suffix}' for k, suffix in (('path_exact', ''), ('path', '*'), ('path_regex', ' (pattern)')) if m.get(k)]
            no_login.append({'rule': i, 'paths': paths or ['(every path)']})
    http = res['protocol'] in ('http', 'https')
    sign_in = res['login'] in ('authelia', 'pin') or any(compile_nginx.verdict_of(r, res['login']) in ('login', 'pin') for r in rules)
    return {'name': name, 'domain': res['domain'], 'protocol': res['protocol'], 'audience': res['audience'], 'exit': res['exit'],
            'standby': res['standby'], 'exits': [{'exit': e['exit'], 'role': e['role']} for e in res['exits']], 'port': res['port'], 'waf': (res['waf_mode'] if http else 'none'), 'detect_until': res['detect_until'],
            'login': res['login'], 'sign_in': sign_in, 'public': public, 'serves': bool(allows), 'allow_no_login': no_login,
            'access': compile_nginx.access_summary(rules, res['login']), 'findings': edgeexits.findings(conn, name)}


def status(ctl, conn, now: int | None = None) -> dict:
    from storageforge_index import __version__

    from . import edgesites, inventory, monitor
    now = int(now if now is not None else time.time())
    nodes = monitor.health(conn, now)
    keep = ('name', 'kind', 'state', 'last_pull', 'applied', 'made', 'last_ship', 'status_at', 'handshakes', 'certs', 'bans_total', 'last_report')
    resources = [exposure_of(conn, n) for (n,) in conn.execute('SELECT name FROM edge_resources ORDER BY name').fetchall()]
    alerts = [a for a in monitor.listing(conn) if not a['cleared_at']]
    devices = conn.execute('SELECT count(*), coalesce(min(last_handshake), 0) FROM edge_devices').fetchone()
    try:
        last_backup = json.loads(store.get_setting(conn, 'last_backup') or '{}') or None
    except ValueError:
        last_backup = None
    from . import edgedns, edgenet
    network = edgenet.load(conn)
    return {'version': __version__, 'fingerprint': ctl.fingerprint, 'network': {'range': network['range'], 'port': network['port']} if network else None, 'tls_sha256': _tls_sha(ctl), 'url': ctl.public_url(conn),
            'now': now, 'nodes': [{k: n.get(k) for k in keep} for n in nodes], 'alerts': alerts, 'resources': resources,
            'sites': [{k: s.get(k) for k in ('name', 'host', 'state', 'allowed', 'exits')} for s in edgesites.listing(conn, now)],
            'devices': devices[0], 'crypto': inventory.inventory(ctl, conn), 'last_backup': last_backup,
            'dns_by_hand': edgedns.by_hand(conn, network)}


def make_backup(ctl, who: str, args: dict) -> dict:
    """An encrypted backup made now, returned whole. The passphrase is the client's: used for this file and forgotten."""
    from . import backup
    pw = args.get('passphrase')
    if set(args) != {'passphrase'} or not isinstance(pw, str) or len(pw) < MIN_PASSPHRASE:
        raise AdminError(400, f'a backup asks for exactly a passphrase of at least {MIN_PASSPHRASE} characters')
    out = ctl.path / f'.admin-backup-{os.urandom(6).hex()}.age'
    try:
        made = backup.backup(ctl, out, who, passphrase=pw.encode())
        if made['size'] > MAX_BACKUP:
            raise AdminError(413, f'the backup is {made["size"]} bytes, over the {MAX_BACKUP} a client is sent')
        data = Path(out).read_bytes()
    except backup.BackupError as exc:
        raise AdminError(409, f'the backup could not be made: {exc}') from None
    finally:
        pw = None
        Path(out).unlink(missing_ok=True)
    return {'file': base64.b64encode(data).decode('ascii'), 'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data),
            'manifest': {k: made['manifest'].get(k) for k in ('format', 'version', 'controller', 'created_at', 'storageforge')},
            'encryption': made['encryption']}


def plan(ctl, conn, who: str, args: dict, now: int | None = None) -> dict:
    """A plan of one of PLAN_KINDS, made and applied at once as who. Its answer holds what the plan shows once (a token)."""
    from . import plans
    kind, params = args.get('kind'), args.get('params')
    if set(args) != {'kind', 'params'} or kind not in PLAN_KINDS or not isinstance(params, dict):
        raise AdminError(400, f'a plan asks for exactly kind (one of {", ".join(PLAN_KINDS)}) and params')
    perms = PERMISSIONS
    if kind == 'domain-add':
        if not set(params) <= DOMAIN_PARAMS or params.get('hosting') not in (None, 'exits', 'manual', 'internal'):
            raise AdminError(400, 'a deploy adds a domain on the exits, kept by hand or internal: one at a provider is added on this page')
        perms = (*PERMISSIONS, 'settings')
    try:
        made = plans.make(ctl, conn, kind, params, who, perms, now)
        done = plans.apply(ctl, conn, made['id'], who, perms, now, reconfirm='admin-client')
    except plans.PlanError as exc:
        raise AdminError(exc.status, str(exc)) from None
    return {'plan': {k: done['plan'].get(k) for k in ('id', 'kind', 'state', 'summary', 'result')},
            'shown_once': done.get('shown_once') or {}}
