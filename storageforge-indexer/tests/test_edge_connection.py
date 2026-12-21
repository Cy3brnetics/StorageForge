"""The main controller's connection to the edge controller (the SF Edge design, phase 7): this controller as a signed admin client of
a real edge controller in this process (edgefake.Edge, its API through Flask's test client), adopted with a one-time token or pinned
by a deploy; the nightly encrypted backup kept beside the main backups; the status cached for the views; the findings, alerts,
exposure rows and crypto inventory rows made from it; and the certificate pin, against a real TLS server on 127.0.0.1.

What must hold above all: no token or passphrase is kept anywhere but the vault's ciphertext, nothing is sent to a certificate that
is not the pinned one, and nothing a person reads names a product."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
from edgefake import Edge
from storageforge_edge import admin, backup as edgebackup, plans as edgeplans
try:
    from signin import sign_in
except ImportError:      # run as tests.test_x from the project folder
    from tests.signin import sign_in
from storageforge_index import alerts, cryptoinventory, edgeconnection as ec, server, users, vault

SECRET = 's' * 48
URL = 'https://edge.example.net:8470'
PRODUCT = re.compile(r'storage\s*-?\s*forge|sf\s*-?\s*edge|sf\s*-?\s*proxy|sfedge', re.I)
PW = 'a long enough password'
TLS = {'protocol': 'TLSv1.3', 'group': 'X25519MLKEM768'}


def through(edge, seen=None):
    """A SEND that goes to the edge controller's app in this process, as https_send would after the pin was checked."""
    calls = []

    def send(row, path, payload, timeout=None):
        calls.append(path)
        r = edge.client.post(path, json=payload)
        return r.status_code, r.get_json(silent=True) or {}, dict(seen or TLS)
    send.calls = calls
    return send


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, self.tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': SECRET, 'STORAGEFORGE_BACKUP_DIR': str(self.tmp / 'backups')})
        env.start()
        self.addCleanup(env.stop)
        for name in ('STORAGEFORGE_ENCLAVE', 'STORAGEFORGE_VAULT_SECRET_FILE'):
            os.environ.pop(name, None)
        vault.Vault(self.db, self.conn, SECRET.encode()).init()
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.sha = self.e.ctl.tls_fingerprint
        self.send = through(self.e)
        patch = mock.patch.object(ec, 'SEND', self.send)
        patch.start()
        self.addCleanup(patch.stop)

    def adopt(self):
        with self.e.ctl.connect() as c:
            token = admin.new_token(self.e.ctl, c, 'main', 'cli')
        return ec.adopt(self.db, self.conn, URL, token, self.sha, 'gabe', seen=self.sha), token

    def deployed(self):
        public = ec.ensure_key(self.db, self.conn)
        with self.e.ctl.connect() as c:
            admin.trust(self.e.ctl, c, 'main', public, 'cli')
        return ec.pin_deployed(self.conn, URL, self.e.ctl.fingerprint, self.sha, 'system', host='exit1')

    def everywhere(self, value: str) -> list[str]:
        tables = [r[0] for r in self.conn.all("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")] \
            if self.db.dialect == 'sqlite' else [r[0] for r in self.conn.all("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")]
        found = []
        for t in tables:
            for row in self.conn.all(f'SELECT * FROM {t}'):
                for cell in row:
                    text = bytes(cell).decode('latin-1') if isinstance(cell, (bytes, bytearray, memoryview)) else str(cell)
                    if value in text:
                        found.append(t)
        return found

    def edge_plan(self, kind, **params):
        with self.e.ctl.connect() as c:
            made = edgeplans.make(self.e.ctl, c, kind, params, 'authelia:alice', ('change', 'view', 'settings'))
            return edgeplans.apply(self.e.ctl, c, made['id'], 'authelia:alice', ('change', 'view', 'settings'))


class Adopt(Base):
    def test_a_token_pins_the_edge_controller_and_is_kept_nowhere(self):
        row, token = self.adopt()
        self.assertEqual(row['how'], 'adopted')
        self.assertEqual(row['controller'], self.e.ctl.fingerprint)
        self.assertEqual(row['tls_sha256'], self.sha)
        self.assertTrue(ec.cached(self.conn)['ok'])
        secret = admin.parse_token(token)[0]
        self.assertEqual(self.everywhere(secret), [])
        with self.e.ctl.connect() as c:
            self.assertEqual([r['how'] for r in admin.listing(c)], ['adopted'])
        self.assertEqual(self.send.calls[0], '/api/v1/admin/adopt')

    def test_a_certificate_other_than_the_one_compared_sends_nothing(self):
        with self.e.ctl.connect() as c:
            token = admin.new_token(self.e.ctl, c, 'main', 'cli')
        with self.assertRaises(ec.EdgeConnError):
            ec.adopt(self.db, self.conn, URL, token, 'ab' * 32, 'gabe', seen=self.sha)
        self.assertEqual(self.send.calls, [])
        self.assertIsNone(ec.get(self.conn))

    def test_a_used_token_and_a_token_of_another_controller_are_refused(self):
        _, token = self.adopt()
        ec.forget(self.conn, 'gabe')
        with self.assertRaises(ec.EdgeConnError):
            ec.adopt(self.db, self.conn, URL, token, self.sha, 'gabe', seen=self.sha)
        with self.e.ctl.connect() as c:
            admin.remove(self.e.ctl, c, 'main', 'cli')
            other = admin.new_token(self.e.ctl, c, 'main', 'cli')
        forged = other.rsplit('.', 1)[0] + '.' + '0' * 64
        with self.assertRaises(ec.EdgeConnError):
            ec.adopt(self.db, self.conn, URL, forged, self.sha, 'gabe', seen=self.sha)
        self.assertIsNone(ec.get(self.conn))

    def test_nodes_are_matched_to_the_hosts_of_the_index_by_name(self):
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, inventory_json) VALUES ('exit1', 'exit1', '{}')")
        self.e.join('exit1')
        self.e.join('home', 'site')
        self.adopt()
        self.assertEqual(ec.get(self.conn)['nodes_hosts'], {'exit1': 'exit1', 'home': None})


class Deployed(Base):
    def test_status_through_signed_requests(self):
        self.deployed()
        self.e.join('exit1')
        data = ec.refresh(self.db, self.conn)
        self.assertEqual([n['name'] for n in data['nodes']], ['exit1'])
        self.assertIn(('admin:main', 'admin-status', 'ok'), self.e.audit())

    def test_another_controller_at_that_address_is_refused(self):
        row = self.deployed()
        row['controller'] = '0' * 64
        ec._save(self.conn, row, 'test')
        with self.assertRaises(ec.EdgeConnError):
            ec.refresh(self.db, self.conn)
        self.assertFalse(ec.cached(self.conn)['ok'])
        self.assertIn('edge-unreachable:controller', ec.problems(self.conn))

    def test_the_key_is_made_once_and_lives_in_the_vault(self):
        a = ec.ensure_key(self.db, self.conn)
        self.assertEqual(ec.ensure_key(self.db, self.conn), a)
        self.assertEqual(ec.admin_public(self.conn), a)
        self.assertEqual(json.loads(base64.b64decode(ec.admin_public_text(a))), a)
        with vault.Vault(self.db, self.conn).unlock() as v:
            self.assertEqual(v.list_credentials()[0]['policy']['platforms'], [ec.PLATFORM])
            with self.assertRaises(vault.VaultError):
                v.credential(ec.KEY_SECRET, host='exit1', step='edge-exit')


class Backup(Base):
    def test_the_nightly_backup_is_kept_beside_the_main_ones_and_opens_with_the_vaults_passphrase(self):
        self.deployed()
        got = ec.nightly(self.db, self.conn)
        self.assertEqual(got['status'], 'ok')
        path = Path(got['backup']['path'])
        self.assertEqual(path.parent, self.tmp / 'backups' / 'edge')
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with vault.Vault(self.db, self.conn).unlock() as v:
            pw = v.credential(ec.PASS_SECRET, platform=ec.PLATFORM)['password']
        out = io.BytesIO()
        edgebackup.age_decrypt_passphrase(io.BytesIO(path.read_bytes()), out, pw.encode())
        self.assertGreater(len(out.getvalue()), 0)
        self.assertEqual(self.everywhere(pw), [])
        self.assertNotIn(pw, json.dumps(self.e.audit()))
        self.assertEqual(ec.view(self.conn)['backups'][0]['name'], path.name)

    def test_only_the_newest_are_kept(self):
        self.deployed()
        folder = ec.backup_folder()
        for i in range(5):
            (folder / f'edge-2026010{i}-000000.age').write_bytes(b'x')
        ec.pull_backup(self.db, self.conn, keep=3)
        self.assertEqual(len(list(folder.glob('edge-*.age'))), 3)

    def test_a_failed_backup_is_an_alert_and_does_not_raise(self):
        self.deployed()

        def down(*a, **k):
            raise ec.EdgeConnError('the edge controller at https://edge.example.net:8470 did not answer: ConnectionRefusedError')
        with mock.patch.object(ec, 'SEND', down):
            got = ec.nightly(self.db, self.conn)
        self.assertIn('backup_error', got)
        probs = ec.problems(self.conn)
        self.assertEqual(probs['edge-backup:controller'][4], 'warn')
        self.assertIn('edge-unreachable:controller', probs)


class Findings(Base):
    def setUp(self):
        super().setUp()
        self.deployed()
        self.e.join('exit1')
        self.edge_plan('resource-add', name='files', domain='files.example.org')
        self.edge_plan('resource-exit', name='files', exit='exit1')
        self.edge_plan('rules-set', resource='files', rules=[
            {'action': 'allow-no-login', 'match': {'source': ['any'], 'path': '/share/'}},
            {'action': 'allow-no-login', 'match': {'source': ['any'], 'path_exact': '/health'}},
            {'action': 'allow', 'match': {'source': ['any']}}])
        ec.refresh(self.db, self.conn)

    def test_public_resources_and_paths_without_sign_in_are_findings(self):
        codes = {f['code']: f for f in ec.findings(self.conn)}
        self.assertEqual(codes['edge-public']['level'], 'warn')
        self.assertIn('2 paths', codes['edge-no-login-paths']['title'])
        probs = ec.problems(self.conn)
        self.assertIn('edge-public:files', probs)
        for key, (kind, ref, title, text, level) in probs.items():
            self.assertIn(level, ('crit', 'warn', 'info'))
            self.assertEqual(PRODUCT.findall(title + text), [], key)

    def test_a_node_that_does_not_pull_is_critical(self):
        node = next(f for f in ec.findings(self.conn) if f['code'] == 'edge-node-silent')
        self.assertEqual((node['ref'], node['level']), ('exit1', 'crit'))

    def test_edge_alerts_keep_this_controllers_levels(self):
        st = ec.cached(self.conn)
        st['data']['alerts'] = [{'kind': 'cert-expiring', 'subject': 'files', 'level': 'crit', 'text': 'files.example.org expires in 3 days'},
                                {'kind': 'rule-unmatched', 'subject': 'files', 'level': 'note', 'text': 'rule 2 matched nothing for 30 days'},
                                {'kind': 'device-unseen', 'subject': 'phone', 'level': 'note', 'text': 'phone was not seen for 90 days'}]
        alerts.set_setting(self.conn, ec.STATUS_KEY, st, 'test')
        got = {f['code']: f['level'] for f in ec.findings(self.conn)}
        self.assertEqual((got['edge-cert'], got['edge-rule-unmatched'], got['edge-device-unseen']), ('crit', 'info', 'info'))

    def test_exposure_rows(self):
        rows = ec.exposure_items(self.conn)
        self.assertEqual(rows[0]['name'], 'files')
        self.assertEqual(rows[0]['level'], 'any')
        self.assertEqual(rows[0]['allow_no_login'], ['/share/*', '/health'])
        self.assertEqual(rows[0]['waf'], 'block')

    def test_a_changed_certificate_is_a_security_alert(self):
        row = ec.get(self.conn)
        row['cert_offered'] = 'cd' * 32
        ec._save(self.conn, row, 'test')
        self.assertEqual(ec.problems(self.conn)['security-edge-cert:controller'][4], 'crit')


class Inventory(Base):
    def test_no_rows_without_an_edge(self):
        self.assertEqual(ec.inventory_rows(self.conn), [])

    def test_the_link_and_the_edges_own_rows(self):
        self.deployed()
        ec.refresh(self.db, self.conn)
        rows = ec.inventory_rows(self.conn)
        self.assertEqual(rows[0]['id'], 'edge-admin-link')
        self.assertEqual(rows[0]['status'], 'hybrid')
        self.assertTrue(all(r['id'].startswith('edge:') for r in rows[1:]))
        self.assertGreater(len(rows), 3)
        inv = cryptoinventory.inventory(self.conn)
        ids = [r['id'] for r in cryptoinventory.rows(inv)]
        self.assertIn('edge-admin-link', ids)
        self.assertEqual([s['key'] for s in inv['sections']], [k for k, _ in cryptoinventory.SECTIONS])

    def test_a_classical_group_is_said(self):
        self.deployed()
        with mock.patch.object(ec, 'SEND', through(self.e, {'protocol': 'TLSv1.3', 'group': 'X25519'})):
            ec.refresh(self.db, self.conn)
        self.assertEqual(ec.inventory_rows(self.conn)[0]['status'], 'classical-no-pq')


class Pinning(unittest.TestCase):
    """https_send against a real TLS server: nothing is sent to a certificate that is not the pinned one."""

    def setUp(self):
        from apifake import Platform
        self.fake = Platform({})
        self.addCleanup(self.fake.close)

    def test_a_wrong_pin_sends_nothing_and_says_what_it_saw(self):
        row = {'url': self.fake.url, 'tls_sha256': '0' * 64}
        with self.assertRaises(ec.CertificateChanged) as cm:
            ec.https_send(row, '/api/v1/admin', {'x': 1}, timeout=5)
        self.assertEqual(cm.exception.offered, re.sub(':', '', self.fake.fingerprint).lower())
        self.assertEqual([r for r in self.fake.requests if r[1].startswith('/api/v1/admin')], [])

    def test_the_pinned_certificate_is_sent_to(self):
        row = {'url': self.fake.url, 'tls_sha256': re.sub(':', '', self.fake.fingerprint).lower()}
        status, _, seen = ec.https_send(row, '/api/v1/admin', {'x': 1}, timeout=5)
        self.assertNotEqual(status, 0)
        self.assertIn('protocol', seen)


class Routes(Base):
    def setUp(self):
        super().setUp()
        users.create(self.conn, 'root', PW, 'admin')
        users.create(self.conn, 'vic', PW, 'viewer')
        self.web = server.create_app(server.App(self.db), 's' * 48)

    def as_user(self, name):
        c = self.web.test_client()
        self.assertEqual(sign_in(c, name).status_code, 200)
        return c

    def test_the_view_names_no_product_and_a_viewer_reads_it(self):
        self.deployed()
        self.e.join('exit1')
        root = self.as_user('root')
        r = root.post('/api/edge/refresh', json={})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        for path in ('/api/edge', '/api/edge/candidates', '/api/exposure'):
            text = self.as_user('vic').get(path).get_data(as_text=True) if path != '/api/exposure' else root.get(path).get_data(as_text=True)
            self.assertEqual(PRODUCT.findall(text), [], path)
        js = root.get('/edgewizard.js')
        self.assertEqual(js.status_code, 200)
        js.close()
        self.assertEqual(self.as_user('vic').post('/api/edge/plan', json={'remove': True}).status_code, 403)

    def test_adopting_takes_security_manage(self):
        self.assertEqual(self.as_user('vic').post('/api/edge/adopt', json={}).status_code, 403)
