"""The edge controller's data folder and what it does with it: enrol nodes, make bundles, hand them out, take reports.

    <data>/            0700, $STORAGEFORGE_EDGE_DATA, /var/lib/storageforge-edge by default
        edge.db        the database (store.py)
        signing.key    the hybrid signing key (keys.py), 0600
        audit.key      32 random bytes, 0600: the audit log's HMAC key
        tls.crt, tls.key, internal.crt, internal.key
                       the certificates (tls.py), here unless $STORAGEFORGE_EDGE_TLS_DIR puts them elsewhere
        authelia/      the sign-in service's configuration, users and secrets (authelia.py), unless $STORAGEFORGE_EDGE_AUTHELIA_DIR
                       puts it elsewhere

Settings made at init and kept in the database: domain and public_port (the address browsers use, which Authelia's
cookie is for), role_groups (access.py) and the display name and images (brand.py).

Nothing here reads the main controller's database, vault or settings, so the edge controller keeps working with it gone.

A node proves who it is on every request by signing it with the key it was pinned with at enrolment:

    {"request": {"purpose": "bundle" | "report", "node": "<name>", "ts": <unix seconds>, "nonce": "<32 hex>",
                 "controller": "<this controller's fingerprint>", ["report": {...}]},
     "signature": <both halves over keys.canonical(request), namespace storageforge-edge-request>}

A request is refused unless both halves verify against the pinned key, it names this controller, its time is within WINDOW of
ours, and its nonce has not been seen from that node in that time.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
from pathlib import Path

from . import access, audit, authelia, brand, bundles, edgedevices, edgenet, edgevisitors, keys, seal, store, tls, tokens

DEFAULT_DATA = '/var/lib/storageforge-edge'
WINDOW = 300                       # seconds a signed request is good for, either side of now
NONCE = re.compile(r'[0-9a-f]{32}')
MAX_REASON = 2000
MAX_STATUS = 64 * 1024            # bytes of a node's status, as JSON
SHIP_GAP = 2                      # seconds at least between two batches of a node's logs


class Refused(Exception):
    """A request the API answers with status and a message for a person. Never holds a token or a key."""

    def __init__(self, status: int, message: str, **extra):
        super().__init__(message)
        self.status, self.message, self.extra = status, message, extra


def data_dir(path=None) -> Path:
    return Path(path or os.environ.get('STORAGEFORGE_EDGE_DATA') or DEFAULT_DATA)


class Controller:
    """An initialised data folder. Controller.init makes one, Controller(path) opens one."""

    def __init__(self, path=None):
        self.path = data_dir(path)
        self.db_path = self.path / 'edge.db'
        if not self.db_path.exists() or not (self.path / 'signing.key').exists():
            raise FileNotFoundError(f'{self.path} is not an edge controller\'s data folder: run storageforge-edge init')
        self.key = keys.load(self.path / 'signing.key')
        self.audit_key = keys.read_private(self.path / 'audit.key', 64)
        if len(self.audit_key) != 32:
            raise ValueError(f'{self.path / "audit.key"} is not 32 bytes')
        self.fingerprint = self.key.fingerprint
        with self.connect() as conn:
            if store.version(conn) != len(store.MIGRATIONS):
                store.migrate(conn)

    @property
    def tls_dir(self) -> Path:
        return tls.tls_dir(self.path)

    @property
    def authelia_dir(self) -> Path:
        return authelia.folder(self.path)

    @property
    def tls_fingerprint(self) -> str:
        return tls.fingerprint_of(tls.load_cert(self.tls_dir / tls.CERT))

    def public_url(self, conn) -> str:
        domain, port = store.get_setting(conn, 'domain'), int(store.get_setting(conn, 'public_port') or 443)
        return f'https://{domain}' + ('' if port == 443 else f':{port}') if domain else ''

    def write_authelia(self, conn) -> dict | None:
        """The sign-in service's configuration and portal images, from the settings. None when no domain is set (a controller used
        from its CLI only has no sign-in service)."""
        domain = store.get_setting(conn, 'domain')
        if not domain:
            return None
        out = authelia.write(self.authelia_dir, domain, int(store.get_setting(conn, 'public_port') or 443), access.mapping(conn),
                             brand.get(conn)['display_name'])
        brand.write_portal_assets(conn, self.authelia_dir / 'assets')
        return out

    def after_brand(self, conn) -> None:
        """After the display name or images change: the portal's images and its one-time codes' issuer follow (the portal shows
        them once the authelia container restarts)."""
        try:
            self.write_authelia(conn)
        except (OSError, authelia.AutheliaError):
            pass                         # the page's own brand is changed; the portal keeps the old one until the next init

    @classmethod
    def init(cls, path=None, actor: str = 'cli', tls_names=(), *, domain: str | None = None, port: int | None = None,
             role_groups: dict | None = None, display_name: str | None = None, logo: bytes | None = None,
             favicon: bytes | None = None) -> tuple[Controller, bool]:
        """Makes what is missing of a data folder: the folder, the keys, the certificates, the database, and with a domain the
        sign-in service's configuration. (controller, made) where made says whether this was the first init. A key or a certificate
        that is there is kept, never replaced; the settings given are set, the others kept."""
        where = data_dir(path)
        where.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(where, 0o700)
        made = not (where / 'signing.key').exists()
        if made:
            keys.generate(where / 'signing.key')
        if not (where / 'audit.key').exists():
            keys.write_private(where / 'audit.key', os.urandom(32))
        if not (where / 'dns.seal').exists():
            seal.generate(where / 'dns.seal')            # what DNS hosts' tokens are sealed to (edgedns.py)
        from . import dnsprimary
        dnsprimary.write_config(where)                    # the hidden primary's configuration, when there is a dns folder
        tdir = tls.tls_dir(where)
        new_cert = None
        if domain:
            tls_names = (*tls_names, domain)
        if not (tdir / tls.CERT).exists() or not (tdir / tls.KEY).exists():
            new_cert = tls.make_self_signed(tdir, tls.names_here(tls_names))
        if not (tdir / tls.INTERNAL_CERT).exists() or not (tdir / tls.INTERNAL_KEY).exists():
            tls.make_self_signed(tdir, list(tls.INTERNAL_NAMES), cert_name=tls.INTERNAL_CERT, key_name=tls.INTERNAL_KEY)
        conn = store.connect(where / 'edge.db')
        try:
            os.chmod(where / 'edge.db', 0o600)
            store.migrate(conn)
        finally:
            conn.close()
        ctl = cls(where)
        with ctl.connect() as conn:
            store.set_setting(conn, 'controller_fingerprint', ctl.fingerprint)
            if not made and new_cert:
                ctl.audit(conn, actor, 'tls-cert', 'ok', detail={'sha256': new_cert, 'self_signed': True})
            changed = {}
            with store.tx(conn):
                if domain is not None:
                    domain = domain.lower().rstrip('.')
                    authelia.config(domain, port or 443, {})          # checks the name before it is kept
                    if store.get_setting(conn, 'domain') != domain:
                        store.set_setting(conn, 'domain', domain)
                        changed['domain'] = domain
                if port is not None:
                    if not 1 <= int(port) <= 65535:
                        raise ValueError('a port is 1 to 65535')
                    if store.get_setting(conn, 'public_port') != str(int(port)):
                        store.set_setting(conn, 'public_port', str(int(port)))
                        changed['port'] = int(port)
                if role_groups is not None and access.mapping(conn) != role_groups:
                    store.set_setting(conn, 'role_groups', json.dumps(role_groups, sort_keys=True))
                    changed['role_groups'] = role_groups
                if display_name is not None or logo is not None or favicon is not None:
                    brand.set_(conn, display_name, logo, favicon)
                    changed['brand'] = sorted(k for k, v in (('display_name', display_name), ('logo', logo), ('favicon', favicon))
                                              if v is not None)
                if made:          # one entry for the first init, with the settings it was given
                    store.set_setting(conn, 'created_at', str(int(time.time())))
                    ctl.audit(conn, actor, 'init', 'ok', detail={'fingerprint': ctl.fingerprint, 'tls_sha256': new_cert, **changed})
                elif changed:
                    ctl.audit(conn, actor, 'settings', 'ok', detail=changed)
            ctl.write_authelia(conn)
        return ctl, made

    def connect(self) -> _Conn:
        return _Conn(store.connect(self.db_path))

    def audit(self, conn, actor: str, action: str, outcome: str, subject: str | None = None, detail: dict | None = None) -> str:
        return audit.append(conn, self.audit_key, actor, action, outcome, subject, detail)

    def verify_audit(self, conn) -> tuple[bool, int, int | None]:
        return audit.verify(conn, self.audit_key)

    # ── tokens and enrolment ─────────────────────────────────────────
    def new_token(self, conn, name: str, kind: str, actor: str, *, replace: bool = False, now: int | None = None,
                  endpoint: str | None = None, ctl_endpoint: str | None = None, via: str | None = None) -> str:
        """A one-time token for a node (bootstrap.make_token): it enrols over the edge network when the controller is on it."""
        from . import bootstrap
        now = int(now if now is not None else time.time())
        with store.tx(conn):
            text = bootstrap.make_token(self, conn, name, kind, actor, now, replace=replace, endpoint=endpoint, ctl_endpoint=ctl_endpoint,
                                        via=via)
            self.audit(conn, actor, 'token-new', 'ok', name, {'kind': kind, 'replace': replace, 'expires_at': now + tokens.HOURS * 3600,
                                                              'over': 'the edge network' if text.startswith(tokens.PREFIX2) else 'the URL'})
        if text.startswith(tokens.PREFIX2):
            self.publish(conn, actor, quiet=True)
        return text

    def enrol(self, conn, body, now: int | None = None) -> dict:
        """A node joins: its token is taken and its WireGuard, signing and seal public keys are pinned. The node signs what it sends
        with the key it asks to be pinned, so it is shown to hold it. It becomes a member of the edge network (edgenet.py) with the
        WireGuard key it made, and the nodes whose peers change get a new bundle."""
        now = int(now if now is not None else time.time())
        fields = {'token', 'wg_public', 'sign_public', 'proof'}
        if not isinstance(body, dict) or set(body) not in (fields, fields | {'seal_public'}):
            raise Refused(400, 'an enrolment has exactly token, wg_public, sign_public, proof and seal_public')
        if not keys.wireguard_public_ok(body['wg_public']):
            raise Refused(400, 'wg_public is not a WireGuard public key')
        seal_public = body.get('seal_public')
        if seal_public is not None:
            try:
                seal.public_raw(seal_public)
            except seal.SealError as exc:
                raise Refused(400, f'seal_public: {exc}') from None
        try:
            node_fp = keys.fingerprint(body['sign_public'])
            proof = {'purpose': 'enrol', 'wg_public': body['wg_public'], 'sign_public': body['sign_public'], 'controller': self.fingerprint}
            if seal_public is not None:
                proof['seal_public'] = seal_public
            keys.verify(body['sign_public'], keys.NS_ENROL, keys.canonical(proof), body['proof'])
        except keys.EdgeSignError as exc:
            raise Refused(400, f'the node\'s key: {exc}') from None
        joined, why = None, None
        with store.tx(conn):
            took = tokens.redeem(conn, body['token'], now)
            if took is None:
                why = tokens.why_not(conn, body['token'], now)
                name = tokens.name_of(conn, body['token'])
            else:
                name, kind, replace = took
                exists = conn.execute('SELECT 1 FROM edge_nodes WHERE name = ?', (name,)).fetchone()
                if exists and not replace:
                    why = 'enrolled already'
                else:
                    conn.execute('DELETE FROM edge_nodes WHERE name = ?', (name,))
                    # a node enrolled again goes on from the newest bundle made for its name: serials only go up
                    conn.execute('INSERT INTO edge_nodes (name, kind, wg_public, sign_public, enrolled_at, state, seal_public, bundle_serial) '
                                 'VALUES (?, ?, ?, ?, ?, ?, ?, (SELECT coalesce(max(serial), 0) FROM edge_bundles WHERE node = ?))',
                                 (name, kind, body['wg_public'], json.dumps(body['sign_public'], sort_keys=True), now, 'enrolled',
                                  json.dumps(seal_public, sort_keys=True) if seal_public is not None else None, name))
                    self.audit(conn, 'node:' + name, 'enrol', 'ok', name,
                               {'kind': kind, 'replaced': bool(exists), 'node_key': node_fp, 'wg_public': body['wg_public'],
                                'seal_key': seal.fingerprint(seal_public) if seal_public is not None else None})
                    net = edgenet.load(conn)
                    m = edgenet.member(net, name) if net else None
                    booted = bool(m and m.get('boot'))
                    self._join_network(conn, name, kind, body['wg_public'])
                    joined = {'node': name, 'kind': kind, 'controller_public': self.key.public}
        if joined:
            self.publish(conn, 'node:' + name, quiet=True)
            if not booted:
                return joined
            # a node that enrolled over its bootstrap tunnel gets its first bundle with the answer: it takes its own keys at once, as
            # the controller's side does at its next pull, so neither waits on the other
            row = conn.execute('SELECT manifest, signature FROM edge_bundles WHERE node = ? ORDER BY serial DESC LIMIT 1', (name,)).fetchone()
            joined['bundle'] = {'manifest': json.loads(row[0]), 'signature': json.loads(row[1])} if row else None
            return joined
        if why:      # a token that exists but was used or is out of date; an unknown one is not written down
            with store.tx(conn):
                self.audit(conn, 'anonymous', 'enrol', 'refused', name, {'why': why})
        raise Refused(403, 'that token is unknown, used or out of date')

    def _join_network(self, conn, name: str, kind: str, wg_public: str) -> None:
        """Inside the enrolment's transaction: the node on the edge network, made first when there is none yet."""
        try:
            network = edgenet.load(conn)
            if network is None:
                network = edgenet.create(conn)
                self.audit(conn, 'node:' + name, 'net-create', 'ok', None,
                           {'range': network['range'], 'port': network['port'], 'iface': network['iface']})
            m = edgenet.enrol(conn, network, name, kind, wg_public)
            edgenet.save(conn, network)
            self.audit(conn, 'node:' + name, 'net-join', 'ok', name, {'kind': kind, 'address': m['address']})
        except edgenet.NetError as exc:
            self.audit(conn, 'node:' + name, 'net-join', 'refused', name, {'why': str(exc)[:300]})

    def publish(self, conn, actor: str, quiet: bool = False, now: int | None = None) -> dict:
        """A new bundle for every node whose network or site files changed (publish.py). quiet: a failure is audited, not raised,
        for callers whose own change is done already (an enrolment, an applied plan)."""
        from . import publish
        try:
            return publish.publish(self, conn, actor, now)
        except (edgenet.NetError, bundles.BundleError, seal.SealError, ValueError) as exc:
            if not quiet:
                raise
            with store.tx(conn):
                self.audit(conn, actor, 'net-publish', 'failed', None, {'why': str(exc)[:300]})
            return {'made': {}, 'failed': str(exc)}

    # ── signed requests from nodes ───────────────────────────────────
    def check_request(self, conn, envelope, purpose: str, now: int | None = None, via: str | None = None) -> tuple[dict, dict]:
        """(the request, the node's row) of a signed request from an enrolled node, or Refused. via 'url': it came to the controller's
        own address, which a node that has reached the controller over the edge network once may not use any more."""
        now = int(now if now is not None else time.time())
        if not isinstance(envelope, dict) or set(envelope) != {'request', 'signature'} or not isinstance(envelope['request'], dict):
            raise Refused(400, 'a signed request has exactly request and signature')
        req = envelope['request']
        allowed = {'purpose', 'node', 'ts', 'nonce', 'controller'} | ({purpose} if purpose in ('report', 'logs', 'acme-dns', 'worker-state',
                                                                                          'worker-restore') else set())
        if purpose == 'release' and 'lease' in req:          # an exit's updater asks for its update turn too (updatelease.py)
            allowed = allowed | {'lease'}
        if set(req) != allowed or req['purpose'] != purpose:
            raise Refused(400, f'a {purpose} request has exactly {", ".join(sorted(allowed))}')
        if not isinstance(req['node'], str) or type(req['ts']) is not int or not isinstance(req['nonce'], str) \
                or not NONCE.fullmatch(req['nonce']):
            raise Refused(400, 'node is a name, ts whole seconds and nonce 32 hex digits')
        row = conn.execute('SELECT name, kind, sign_public, bundle_serial, applied_serial, tunnel_pull_at FROM edge_nodes WHERE name = ?',
                           (req['node'],)).fetchone()
        if not row:
            raise Refused(403, 'no such node is enrolled')
        try:
            keys.verify(json.loads(row[2]), keys.NS_REQUEST, keys.canonical(req), envelope['signature'])
        except (keys.EdgeSignError, ValueError) as exc:
            raise Refused(403, f'the request\'s signature: {exc}') from None
        if req['controller'] != self.fingerprint:
            raise Refused(403, 'the request is for another edge controller')
        if abs(now - req['ts']) > WINDOW:
            raise Refused(403, f'the request\'s time is more than {WINDOW} seconds from ours: check the node\'s clock')
        if via == 'url' and row[5] and edgenet.controller_of(edgenet.load(conn)):
            raise Refused(403, 'this node reaches the controller over the edge network only, as it has before: not at its URL')
        with store.tx(conn):
            conn.execute('DELETE FROM edge_nonces WHERE seen_at < ?', (now - 2 * WINDOW,))
            try:
                conn.execute('INSERT INTO edge_nonces (node, nonce, seen_at) VALUES (?, ?, ?)', (req['node'], req['nonce'], now))
            except sqlite3.IntegrityError:
                raise Refused(403, 'that request was seen before: a replay') from None
        return req, {'name': row[0], 'kind': row[1], 'bundle_serial': row[3], 'applied_serial': row[4]}

    def fetch_bundle(self, conn, envelope, now: int | None = None, via: str | None = None) -> dict | None:
        """The newest bundle for the node that signed envelope, or None when none was made yet. via: 'tunnel' when it came over the
        edge network (the nodes' own listener), 'url' when it came to the controller's own address: the time of the last pull that
        way is kept, for the node-public-url alert; once a node has pulled over the edge network, its URL is closed to it."""
        now = int(now if now is not None else time.time())
        req, node = self.check_request(conn, envelope, 'bundle', now, via)
        with store.tx(conn):
            conn.execute('UPDATE edge_nodes SET last_pull = ? WHERE name = ?', (now, node['name']))
            if via in ('url', 'tunnel'):
                conn.execute(f'UPDATE edge_nodes SET {via}_pull_at = ? WHERE name = ?', (now, node['name']))
        row = conn.execute('SELECT manifest, signature FROM edge_bundles WHERE node = ? ORDER BY serial DESC LIMIT 1',
                           (node['name'],)).fetchone()
        return {'manifest': json.loads(row[0]), 'signature': json.loads(row[1])} if row else None

    def release_statement(self, conn, envelope, now: int | None = None, via: str | None = None) -> dict:
        """The release this controller runs, for the node that signed envelope (a 'release' request), signed with the controller's
        hybrid key over the node's name and the request's nonce and time: the node's updater installs no release newer than it, and
        takes it only fresh and only from this key (node.Node.controller_release; docker/update/storageforge-update). Nothing is
        kept on either side: a controller that went back to an older release says the older one at the next question.

        A request with a lease (an exit's updater asking for, or handing on, its turn to install a release: updatelease.py) gets
        the answer in the same signed statement, as its lease field; a request without one gets the statement as before, so a node
        that does not know turns reads it as it always did."""
        from storageforge_index import __version__

        from . import updatelease
        now = int(now if now is not None else time.time())
        req, node = self.check_request(conn, envelope, 'release', now, via)
        lease = None
        if 'lease' in req:
            try:
                lease = updatelease.answer(self, conn, node, updatelease.check_request(req['lease']), __version__, now)
            except updatelease.LeaseError as exc:
                raise Refused(400, str(exc)) from None
        statement = {'purpose': 'release', 'release': __version__, 'node': node['name'], 'nonce': req['nonce'], 'ts': now,
                     'controller': self.fingerprint}
        if lease is not None:
            statement['lease'] = lease
        return {'statement': statement, 'signature': self.key.sign(keys.NS_RELEASE, keys.canonical(statement))}

    def take_report(self, conn, envelope, now: int | None = None, via: str | None = None) -> None:
        now = int(now if now is not None else time.time())
        req, node = self.check_request(conn, envelope, 'report', now, via)
        rep = req['report']
        if not isinstance(rep, dict) or set(rep) != {'serial', 'ok', 'reason'} or type(rep['serial']) is not int \
                or type(rep['ok']) is not bool or not isinstance(rep['reason'], str):
            raise Refused(400, 'a report has exactly serial (a whole number), ok (true or false) and reason (text)')
        reason = ''.join(ch if ch.isprintable() or ch == '\n' else '?' for ch in rep['reason'])[:MAX_REASON]
        state = 'ok' if rep['ok'] else 'failed'
        with store.tx(conn):
            if rep['ok']:
                conn.execute('UPDATE edge_nodes SET applied_serial = max(applied_serial, ?) WHERE name = ?', (rep['serial'], node['name']))
            conn.execute('UPDATE edge_nodes SET state = ?, last_report = ? WHERE name = ?',
                         (state, json.dumps({'serial': rep['serial'], 'ok': rep['ok'], 'reason': reason, 'at': now}), node['name']))
            self.audit(conn, 'node:' + node['name'], 'bundle-applied' if rep['ok'] else 'bundle-failed', state, node['name'],
                       {'serial': rep['serial'], 'reason': reason[:300]})

    def take_logs(self, conn, envelope, now: int | None = None, via: str | None = None) -> dict:
        """A batch of a node's log lines and its status (logship.py): counted once, by its number. The batch the node last sent, sent
        again, is answered as taken; an older number gets 409 and the number expected; a batch sooner than SHIP_GAP seconds after the
        last one gets 429."""
        now = int(now if now is not None else time.time())
        req, node = self.check_request(conn, envelope, 'logs', now, via)
        try:
            batch = edgevisitors.check_batch(req['logs'])
        except edgevisitors.BatchError as exc:
            raise Refused(400, str(exc)) from None
        status = json.dumps(batch.get('status') or {}, sort_keys=True)
        if len(status) > MAX_STATUS:
            status = json.dumps({'error': f'the status was over {MAX_STATUS} bytes'})
        republish = False
        with store.tx(conn):
            seq, last = conn.execute('SELECT ship_seq, last_ship FROM edge_nodes WHERE name = ?', (node['name'],)).fetchone()
            if batch['seq'] == seq:
                return {'ok': True, 'duplicate': True}
            if batch['seq'] < seq:
                raise Refused(409, f'the next batch is number {seq + 1}', expected=seq + 1)
            if last and now - last < SHIP_GAP:
                raise Refused(429, f'at most one batch every {SHIP_GAP} seconds')
            counted = edgevisitors.ingest(conn, node['name'], batch, now)
            if node.get('kind') == 'site':
                # the site's DNS (sitedns.py): its counts, and a new certificate request goes to the exit that has it signed (at
                # most once a day: sitedns.take_csr)
                from . import devicedns, sitedns
                counted = {**counted, 'dns': devicedns.take_logs(conn, node['name'], (batch.get('lines') or {}).get('dns'), now, 'site',
                                                                  sitedns.of(conn, node['name']))}
                conn.execute('UPDATE edge_nodes SET status_json = ? WHERE name = ?', (status, node['name']))
                republish = sitedns.take_csr(conn, node['name'], now)
            if node.get('kind') == 'exit':
                edgedevices.take_status(conn, node['name'], batch.get('status') or {})
                from . import edgeworkers
                counted = {**counted, 'worker': edgeworkers.take_logs(conn, node['name'], (batch.get('lines') or {}).get('worker'), now)}
                from . import devicedns
                counted = {**counted, 'dns': devicedns.take_logs(conn, node['name'], (batch.get('lines') or {}).get('dns'), now)}
                from . import exithealth
                exithealth.take_probes(conn, node['name'], batch.get('status') or {}, now)
                from . import sitedns
                republish = bool(sitedns.take_certs(conn, node['name'], batch.get('status') or {}, now))
            conn.execute('UPDATE edge_nodes SET ship_seq = ?, last_ship = ?, status_json = ? WHERE name = ?',
                         (batch['seq'], now, status, node['name']))
        if republish:
            self.publish(conn, 'system', quiet=True)
        return {'ok': True, **counted}

    # ── bundles ──────────────────────────────────────────────────────
    def make_bundle(self, conn, node: str, files, check=None, reload=None, actor: str = 'cli', now: int | None = None) -> dict:
        """The next bundle for node, from [(path, mode, content)], signed and stored. The audit has its serial, how many files and
        the SHA-256 of the manifest, never the content."""
        now = int(now if now is not None else time.time())
        with store.tx(conn):
            row = conn.execute('SELECT bundle_serial FROM edge_nodes WHERE name = ?', (node,)).fetchone()
            if not row:
                raise bundles.BundleError(f'{node} is not enrolled')
            serial = row[0] + 1
            m = bundles.manifest(node, serial, now, files, check, reload)
            signed = bundles.sign(self.key, m)
            body = keys.canonical(m)
            conn.execute('INSERT INTO edge_bundles (node, serial, created_at, created_by, manifest, signature) VALUES (?, ?, ?, ?, ?, ?)',
                         (node, serial, now, actor, body.decode('utf-8'), json.dumps(signed['signature'])))
            conn.execute('UPDATE edge_nodes SET bundle_serial = ? WHERE name = ?', (serial, node))
            self.audit(conn, actor, 'bundle-new', 'ok', node,
                       {'serial': serial, 'files': len(m['files']), 'manifest_sha256': hashlib.sha256(body).hexdigest()})
        return signed

    def nodes(self, conn) -> list[dict]:
        cols = ('name', 'kind', 'wg_public', 'enrolled_at', 'last_pull', 'bundle_serial', 'applied_serial', 'state', 'last_report')
        rows = conn.execute(f'SELECT {", ".join(cols)} FROM edge_nodes ORDER BY name').fetchall()
        return [dict(zip(cols, r)) | {'last_report': json.loads(r[-1]) if r[-1] else None} for r in rows]


class _Conn:
    """A connection that closes at the end of a with block; anything else is the sqlite3 connection's."""

    def __init__(self, conn: sqlite3.Connection):
        self._conn = conn

    def __enter__(self) -> sqlite3.Connection:
        return self._conn

    def __exit__(self, *exc):
        self._conn.close()
        return False
