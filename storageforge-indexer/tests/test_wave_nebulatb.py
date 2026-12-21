"""Wave-2 package `nebulatb` behavioral tests:
- 4.2-nebula-ca-constraints: groups and unsafe_networks on CA creation (nebulaca, overlaykeys, routes, CLI)
- 4.2-nebula-routes: `behind` on issue, `issue-to-host` via deploy.run + deploy.apply + view filter, `host` omitted without hosts.view
- 4.2-nebula-rotate-delete: overlap rotation (stage/promote/cancel), ca_bundle in steps_overlay, ca_delete refusals, rotation.managed, alerts, crypto inventory
- 4.4-catalog-sign: no-strip binding decision (trailing newline passes, leading NBSP / trailing VT refused), Add signature UI
- 4.4-catalog-update: dual-signed catalog update (Ed25519 + ML-DSA-87) via route and CLI, Ed25519-only refused, UI disabled without release key
- 4.4-dash-tiles: /api/toolbox/dash/tiles + Security dashboard tile addition
- 4.4-toolbox-cli: toolbox CLI group (catalog, show, custom-add, sign, catalog-update, override, updates, stage)
- 2.8-cli-agent-consumers: sfnet directory CLI (sign, show, script), shared mirror check, sfnet-roam step with stubbed systemctl
"""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import base64
import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from storageforge_index import (
    alerts,
    changes,
    cli,
    cryptoinventory,
    deploy,
    nebulaca,
    overlaykeys,
    pqsign,
    rotation,
    security,
    server,
    sfnet,
    sfnetwork,
    steps_infra,
    steps_overlay,
    toolbox,
    users,
    vault,
)
from signin import sign_in

try:
    from test_sfnet import key as wg_key
    from test_toolbox import CUSTOM, Base as ToolboxBase, keypair, sign
except ImportError:
    from tests.test_sfnet import key as wg_key
    from tests.test_toolbox import CUSTOM, Base as ToolboxBase, keypair, sign

PW = 'correct horse battery staple 42'
VAULT_SECRET = 'v' * 40


def _nebula_x25519_pub_pem() -> str:
    raw = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    b64 = base64.b64encode(raw).decode()
    return f'-----BEGIN NEBULA X25519 PUBLIC KEY-----\n{b64}\n-----END NEBULA X25519 PUBLIC KEY-----\n'


def _run_cli(argv: list[str], env_extra: dict[str, str] | None = None) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, env_extra or {}, clear=False):
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(argv)
            except SystemExit as exc:
                rc = exc.code if isinstance(exc.code, int) else 1
    return rc, out.getvalue(), err.getvalue()


class NebulaWaveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, self.tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        self._env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': VAULT_SECRET}, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)
        vault.Vault(self.db, self.conn, VAULT_SECRET.encode()).init()
        self.conn.execute("INSERT INTO hosts (hostname, ip_address, ssh_host) VALUES ('nas', '10.0.0.10', '10.0.0.10')")
        users.create(self.conn, 'admin', PW, 'admin')
        # Custom role with keys.view + keys.manage + deploy.apply, but WITHOUT hosts.view
        users.save_role(self.conn, 'keys-only', 'Keys only without hosts.view', ['keys.view', 'keys.manage', 'deploy.apply'], 'test', new=True)
        users.create(self.conn, 'keyonly', PW, 'keys-only')
        # Custom role with keys.manage + hosts.view, but WITHOUT deploy.apply
        users.save_role(self.conn, 'keys-no-deploy', 'Keys + hosts without deploy.apply', ['keys.view', 'keys.manage', 'hosts.view'], 'test', new=True)
        users.create(self.conn, 'nodeploy', PW, 'keys-no-deploy')
        self.web = server.create_app(server.App(self.db), 's' * 48)

    def _client(self, who='admin'):
        c = self.web.test_client()
        self.assertEqual(sign_in(c, who).status_code, 200)
        return c

    def test_ca_constraints_enforced_and_roundtripped(self):
        with vault.Vault(self.db, self.conn).unlock() as v:
            rec = overlaykeys.ca_create(
                self.conn, v, 'corp', 'admin', days=365,
                networks=['10.9.0.0/24'], groups=['servers', 'storage'], unsafe_networks=['192.168.50.0/24'],
            )
            parsed = nebulaca.read(rec['certificate'])
            self.assertEqual(parsed['networks'], ['10.9.0.0/24'])
            self.assertEqual(parsed['groups'], ['servers', 'storage'])
            self.assertEqual(parsed['unsafe_networks'], ['192.168.50.0/24'])

            pub = _nebula_x25519_pub_pem()
            # Inside constraints: succeeds
            cert = overlaykeys.issue(
                self.conn, v, 'corp', 'admin', name='nas', address='10.9.0.5/24', public_pem=pub,
                host='nas', groups=['servers'], behind=['192.168.50.0/25'],
            )
            host_parsed = nebulaca.read(cert)
            self.assertEqual(host_parsed['groups'], ['servers'])
            self.assertEqual(host_parsed['unsafe_networks'], ['192.168.50.0/25'])

            # Outside CA groups: refused
            with self.assertRaises(nebulaca.CertificateError):
                overlaykeys.issue(self.conn, v, 'corp', 'admin', name='bad1', address='10.9.0.6/24', public_pem=pub, groups=['db'])
            # Outside CA unsafe_networks: refused
            with self.assertRaises(nebulaca.CertificateError):
                overlaykeys.issue(self.conn, v, 'corp', 'admin', name='bad2', address='10.9.0.7/24', public_pem=pub, behind=['172.16.0.0/16'])

    def test_nebula_routes_behind_view_filter_and_issue_to_host(self):
        c = self._client('admin')
        r = c.post('/api/keys/nebula', json={
            'name': 'mesh', 'networks': '10.9.0.0/24', 'groups': 'servers,edge', 'unsafe_networks': '192.168.10.0/24',
        })
        self.assertEqual(r.status_code, 201, r.get_json())
        self.assertEqual(r.get_json()['groups'], ['servers', 'edge'])
        self.assertEqual(r.get_json()['unsafe_networks'], ['192.168.10.0/24'])

        # Issue with behind
        pub = _nebula_x25519_pub_pem()
        r = c.post('/api/keys/nebula/mesh/issue', json={
            'name': 'gw', 'address': '10.9.0.2/24', 'groups': 'edge', 'behind': '192.168.10.0/25',
            'host': 'nas', 'public_key': pub,
        })
        self.assertEqual(r.status_code, 201, r.get_json())
        self.assertEqual(r.get_json()['behind'], ['192.168.10.0/25'])
        self.assertEqual(nebulaca.read(r.get_json()['certificate'])['unsafe_networks'], ['192.168.10.0/25'])

        # GET /api/keys/nebula includes host for admin (has hosts.view), omits host for keyonly (no hosts.view)
        admin_cas = c.get('/api/keys/nebula').get_json()['cas']
        self.assertEqual(admin_cas[0]['issued'][0]['host'], 'nas')
        ko = self._client('keyonly')
        ko_cas = ko.get('/api/keys/nebula').get_json()['cas']
        self.assertNotIn('host', ko_cas[0]['issued'][0])

        # issue-to-host: refused 403 without deploy.apply
        nd = self._client('nodeploy')
        self.assertEqual(nd.post('/api/keys/nebula/mesh/issue-to-host', json={'host': 'nas', 'address': '10.9.0.5/24'}).status_code, 403)

        # issue-to-host: refused 404 without hosts.view (view filter before lookup)
        self.assertEqual(ko.post('/api/keys/nebula/mesh/issue-to-host', json={'host': 'nas', 'address': '10.9.0.5/24'}).status_code, 404)

        # issue-to-host: refused 400 with vault nebula-issue fallback when host is not deploy.ready
        r = c.post('/api/keys/nebula/mesh/issue-to-host', json={'host': 'nas', 'address': '10.9.0.5/24'})
        self.assertEqual(r.status_code, 400)
        self.assertIn('vault nebula-issue', r.get_json()['error'])

        # issue-to-host: succeeds with fake deploy.run when deploy.ready is True
        calls = []

        def fake_run(db_arg, host, script, args=(), **kw):
            calls.append((host, script, kw))
            if 'nebula-cert keygen' in script:
                return {'status': 'ok', 'output': pub, 'run_id': 101}
            return {'status': 'ok', 'output': '', 'run_id': 101 + len(calls)}

        with mock.patch.object(deploy, 'ready', return_value=True), mock.patch.object(deploy, 'run', side_effect=fake_run):
            r = c.post('/api/keys/nebula/mesh/issue-to-host', json={
                'host': 'nas', 'address': '10.9.0.5/24', 'groups': ['servers'], 'behind': ['192.168.10.128/25'],
            })
        self.assertEqual(r.status_code, 201, r.get_json())
        body = r.get_json()
        self.assertEqual(body['host'], 'nas')
        self.assertEqual(body['behind'], ['192.168.10.128/25'])
        self.assertEqual(len(calls), 3)
        self.assertIn(b'BEGIN NEBULA CERTIFICATE', calls[1][2]['data'])
        self.assertIn(b'BEGIN NEBULA CERTIFICATE', calls[2][2]['data'])

    def test_ca_rotate_overlap_delete_refusals_and_inventory(self):
        with vault.Vault(self.db, self.conn).unlock() as v:
            rec = overlaykeys.ca_create(self.conn, v, 'home', 'admin', days=365, networks=['10.9.0.0/24'])
            pub = _nebula_x25519_pub_pem()
            overlaykeys.issue(self.conn, v, 'home', 'admin', name='nas', address='10.9.0.5/24', public_pem=pub, host='nas')

            # Stage rotation
            staged = overlaykeys.ca_rotate(self.conn, v, 'home', 'admin', days=730, action='stage')
            self.assertEqual(staged['key'], 'nebula-ca-home.next')
            self.assertEqual(rotation.managed(self.conn, 'nebula-ca-home'), 'Nebula CA keys')
            self.assertEqual(rotation.managed(self.conn, 'nebula-ca-home.next'), 'Nebula CA keys')

            # Crypto inventory counts 1 CA (1 rotating), not 2 CAs
            inv = cryptoinventory.inventory(self.conn)
            neb_row = next(r for s in inv['sections'] for r in s['rows'] if r['id'] == 'nebula')
            self.assertIn('1 Nebula CA(s), 1 rotating', neb_row['detail'])

            # steps_overlay ships both CAs in ca.crt during overlap
            task = {'host': 'nas', 'type': 'nebula', 'params': {'ca': 'home', 'lighthouse': False, 'lighthouses': '10.9.0.1=1.2.3.4:4242',
                                                                'port': '', 'inbound': 'icmp', 'state': 'present'}}
            cab64, _ = steps_overlay._nebula_args(self.conn, task)
            bundle = base64.b64decode(cab64).decode()
            self.assertEqual(bundle.count('-----BEGIN NEBULA CERTIFICATE-----'), 2)

            # Promote refused while nas cert is still signed by old CA
            with self.assertRaises(overlaykeys.KeyError_):
                overlaykeys.ca_rotate(self.conn, v, 'home', 'admin', action='promote')

            # Re-issue nas during overlap -> signed by staged CA
            overlaykeys.issue(self.conn, v, 'home', 'admin', name='nas', address='10.9.0.5/24', public_pem=pub, host='nas')
            # Cancel refused now that nas was signed by staged CA
            with self.assertRaises(overlaykeys.KeyError_):
                overlaykeys.ca_rotate(self.conn, v, 'home', 'admin', action='cancel')

            # Promote succeeds and drops old CA key
            prom = overlaykeys.ca_rotate(self.conn, v, 'home', 'admin', action='promote')
            self.assertEqual(prom['fingerprint'], staged['fingerprint'])
            self.assertEqual(prom['retired_key'], rec['key'])
            self.assertIsNone(self.conn.scalar('SELECT 1 FROM ssh_keys WHERE name = :n', {'n': rec['key']}))
            self.assertIsNone(overlaykeys.cas(self.conn)['home'].get('next'))

            # Delete refused while active cert exists
            with self.assertRaises(overlaykeys.KeyError_):
                overlaykeys.ca_delete(self.conn, v, 'home', 'admin')

            # Revoke cert, add plan referencing CA -> still refused
            overlaykeys.revoke(self.conn, 'home', 'nas', 'admin')
            pid = changes.save_plan(self.conn, {'name': 'neb-plan', 'tasks': [task]}, 'admin')
            with self.assertRaises(overlaykeys.KeyError_):
                overlaykeys.ca_delete(self.conn, v, 'home', 'admin')

            # Remove plan -> delete succeeds and removes vault key
            changes.delete_plan(self.conn, pid)
            deleted = overlaykeys.ca_delete(self.conn, v, 'home', 'admin')
            self.assertEqual(deleted['removed_keys'], ['nebula-ca-home.next'])
            self.assertNotIn('home', overlaykeys.cas(self.conn))

    def test_nebula_cli_and_alert_action(self):
        rc, out, err = _run_cli(['--db', self.db.url, 'vault', 'nebula-ca', 'lab', '--days', '5', '--groups', 'g1', '--unsafe', '10.20.0.0/24'])
        self.assertEqual(rc, 0, err)
        self.assertIn('BEGIN NEBULA CERTIFICATE', out)
        # Expiring in 5 days -> alert points at rotate action
        probs = alerts.nebula_cert_problems(self.conn)
        self.assertIn('nebula-ca-ending:lab', probs)
        self.assertIn('nebula-ca-rotate', probs['nebula-ca-ending:lab'][3])

        rc, out, err = _run_cli(['--db', self.db.url, 'vault', 'nebula-ca-rotate', 'lab'])
        self.assertEqual(rc, 0, err)
        rc, out, err = _run_cli(['--db', self.db.url, 'vault', 'nebula-ca-rotate', 'lab', '--promote'])
        self.assertEqual(rc, 0, err)
        rc, out, err = _run_cli(['--db', self.db.url, 'vault', 'nebula-ca-delete', 'lab'])
        self.assertEqual(rc, 0, err)
        self.assertNotIn('lab', overlaykeys.cas(self.conn))


class ToolboxWaveTests(ToolboxBase):
    def setUp(self):
        super().setUp()
        self.host('box', 'apt', ['podman', 'wg'])
        security._save_measurement(self.conn, 'box', 'infra', int(time.time()), 'measure', {
            'tools': ['podman', 'wg'],
            'listeners': [],
            'access': {'wireguard': [{'name': 'wg0', 'public_key': 'A' * 43 + '=', 'listen_port': 51820, 'peers': []}]},
        })
        users.create(self.conn, 'admin', PW, 'admin')
        self.web = server.create_app(server.App(self.db), 's' * 48)

    def _client(self):
        c = self.web.test_client()
        self.assertEqual(sign_in(c, 'admin').status_code, 200)
        return c

    def test_operator_signature_no_strip_binding_decision(self):
        key, pub = keypair(self.tmp, 'alice')
        toolbox.add_signer(self.conn, 'alice', pub, 'admin')
        text = toolbox.normal_text(CUSTOM)
        good_sig = sign(key, text, self.tmp)
        self.assertTrue(good_sig.endswith('\n'))

        # Trailing newline verifies
        saved = toolbox.save_custom(self.conn, text, good_sig, 'admin')
        self.assertEqual(saved['state'], 'operator-signed')

        # Leading NBSP is refused (not stripped)
        with self.assertRaises(toolbox.CatalogError):
            toolbox.save_custom(self.conn, text, '\u00a0' + good_sig, 'admin')
        # Trailing VT is refused (not stripped)
        with self.assertRaises(toolbox.CatalogError):
            toolbox.save_custom(self.conn, text, good_sig + '\v', 'admin')

        # Save unsigned, then test sign_custom via HTTP route
        toolbox.save_custom(self.conn, text, None, 'admin')
        c = self._client()
        self.assertEqual(c.post('/api/toolbox/catalog/sign', json={'id': 'whoami', 'signature': '\u00a0' + good_sig}).status_code, 400)
        self.assertEqual(c.post('/api/toolbox/catalog/sign', json={'id': 'whoami', 'signature': good_sig + '\v'}).status_code, 400)
        r = c.post('/api/toolbox/catalog/sign', json={'id': 'whoami', 'signature': good_sig})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(r.get_json()['state'], 'operator-signed')

    def test_catalog_update_dual_signature_route_and_cli(self):
        c = self._client()
        cat = c.get('/api/toolbox/catalog').get_json()
        self.assertFalse(cat['official']['has_release_key'])

        # Build a dual release key (Ed25519 + ML-DSA-87)
        ed_key, ed_pub = keypair(self.tmp, 'release')
        pq_key = mldsa.MLDSA87PrivateKey.generate()
        mldsa_pub = pq_key.public_key().public_bytes_raw()
        release_signers_text = (
            f'storageforge namespaces="{toolbox.NAMESPACE}" {ed_pub}\n'
            + pqsign.signer_line('storageforge', toolbox.NAMESPACE, mldsa_pub) + '\n'
        )
        entry_text = toolbox.normal_text(CUSTOM.replace('id: whoami', 'id: chrony-alt'))
        manifest = json.dumps({'format': 1, 'serial': 99, 'entries': {'chrony-alt': toolbox.sha256(entry_text)}}, sort_keys=True) + '\n'
        ed_only_sig = sign(ed_key, manifest, self.tmp)
        dual_sig = ed_only_sig + pqsign.sign(pq_key, toolbox.NAMESPACE, manifest.encode())

        with mock.patch.object(toolbox, 'release_signers', return_value=release_signers_text):
            self.assertTrue(c.get('/api/toolbox/catalog').get_json()['official']['has_release_key'])
            # Ed25519-only is refused when mldsa87 is in release_signers
            r_bad = c.post('/api/toolbox/catalog/update', json={'manifest': manifest, 'signature': ed_only_sig, 'entries': {'chrony-alt': entry_text}})
            self.assertEqual(r_bad.status_code, 400)
            # Dual-signed update succeeds
            r_ok = c.post('/api/toolbox/catalog/update', json={'manifest': manifest, 'signature': dual_sig, 'entries': {'chrony-alt': entry_text}})
            self.assertEqual(r_ok.status_code, 200, r_ok.get_json())
            self.assertEqual(r_ok.get_json()['serial'], 99)

            # CLI catalog-update with serial 100
            upd_dir = self.tmp / 'upd'
            upd_dir.mkdir()
            manifest2 = json.dumps({'format': 1, 'serial': 100, 'entries': {'chrony-alt': toolbox.sha256(entry_text)}}, sort_keys=True) + '\n'
            dual_sig2 = sign(ed_key, manifest2, self.tmp) + pqsign.sign(pq_key, toolbox.NAMESPACE, manifest2.encode())
            (upd_dir / 'catalog.json').write_text(manifest2, encoding='utf-8')
            (upd_dir / 'catalog.json.sig').write_bytes(dual_sig2.encode('latin-1'))
            (upd_dir / 'chrony-alt.yaml').write_text(entry_text, encoding='utf-8')
            rc, out, err = _run_cli(['--db', self.db.url, 'toolbox', 'catalog-update', str(upd_dir)])
            self.assertEqual(rc, 0, err)
            self.assertIn('serial 100', out)

    def test_toolbox_cli_and_dash_tiles(self):
        # catalog & show
        rc, out, err = _run_cli(['--db', self.db.url, 'toolbox', 'catalog', '--json'])
        self.assertEqual(rc, 0, err)
        self.assertIn('uptime-kuma', {e['id'] for e in json.loads(out)})
        rc, out, err = _run_cli(['--db', self.db.url, 'toolbox', 'show', 'uptime-kuma', '--json'])
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)['id'], 'uptime-kuma')

        # custom-add + sign via CLI
        key, pub = keypair(self.tmp, 'bob')
        toolbox.add_signer(self.conn, 'bob', pub, 'admin')
        yaml_file = self.tmp / 'whoami.yaml'
        yaml_file.write_text(CUSTOM, encoding='utf-8')
        sig_file = self.tmp / 'whoami.yaml.sig'
        sig_file.write_bytes(sign(key, toolbox.normal_text(CUSTOM), self.tmp).encode('latin-1'))
        rc, out, err = _run_cli(['--db', self.db.url, 'toolbox', 'custom-add', str(yaml_file), '--signature', str(sig_file)])
        self.assertEqual(rc, 0, err)
        self.assertIn('operator-signed', out)

        # override set & get
        ov_file = self.tmp / 'ov.yaml'
        ov_file.write_text('ports:\n  3001: 3911\n', encoding='utf-8')
        rc, out, err = _run_cli(['--db', self.db.url, 'toolbox', 'override', 'set', 'box', 'uptime-kuma', str(ov_file)])
        self.assertEqual(rc, 0, err)
        rc, out, err = _run_cli(['--db', self.db.url, 'toolbox', 'override', 'get', 'box', 'uptime-kuma'])
        self.assertEqual(rc, 0, err)
        self.assertIn('3911', out)

        # stage & updates
        rc, out, err = _run_cli(['--db', self.db.url, 'toolbox', 'stage', 'box', 'uptime-kuma', 'install'])
        self.assertEqual(rc, 0, err)
        self.assertIn('change plan #', out)
        rc, out, err = _run_cli(['--db', self.db.url, 'toolbox', 'updates', '--json'])
        self.assertEqual(rc, 0, err)
        self.assertIsInstance(json.loads(out), list)

        # Dash tiles route + security dashboard save
        c = self._client()
        tiles = c.get('/api/toolbox/dash/tiles').get_json()['tiles']
        self.assertIn('toolbox', tiles)
        self.assertIn('tool:wireguard', tiles)
        r = c.post('/api/security/dash', json={'name': 'My dashboard', 'layout': [{'kind': 'tool:wireguard', 'w': 1, 'h': 1}]})
        self.assertEqual(r.status_code, 200, r.get_json())


class SfnetConsumersWaveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, self.tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        self._env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': VAULT_SECRET}, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)
        vault.Vault(self.db, self.conn, VAULT_SECRET.encode()).init()
        with vault.Vault(self.db, self.conn).unlock() as v:
            v.generate_key(deploy.SIGNING_KEY, 'ed25519', comment='test-deploy-signing')
        for name, addr in (('hub', '10.42.0.10'), ('laptop', '10.42.0.20')):
            self.conn.execute('INSERT INTO hosts (hostname, ip_address, ssh_host) VALUES (:h, :a, :a)', {'h': name, 'a': addr})
        sfnetwork.create(self.conn, 'admin', topology='hub')
        sfnetwork.join(self.conn, 'hub', 'admin', endpoint='10.42.0.10', hub=True)
        sfnetwork.join(self.conn, 'laptop', 'admin', reachable=False)
        for i, h in enumerate(('hub', 'laptop'), 1):
            self.conn.execute(
                "INSERT INTO security_measurements (host, kind, measured_at, via, data_json) VALUES (:h, 'infra', :t, 'controller', :d)",
                {'h': h, 't': int(time.time()), 'd': json.dumps({'access': {'wireguard': [{'name': 'sf0', 'public_key': wg_key(i), 'listen_port': 51903, 'peers': []}]}})},
            )
        sfnetwork.observe(self.conn)

    def test_sfnet_directory_cli_and_roam_step(self):
        # Script refused before directory is signed
        rc, _, err = _run_cli(['--db', self.db.url, 'sfnet', 'directory', 'script', '--url', 'https://ctrl.example/sfnet/directory.json'])
        self.assertEqual(rc, 1)
        self.assertIn('sign the directory first', err)

        # Sign via CLI -> dual Ed25519 + ML-DSA-87
        rc, out, err = _run_cli(['--db', self.db.url, 'sfnet', 'directory', 'sign', '--hours', '12', '--public'])
        self.assertEqual(rc, 0, err)
        self.assertIn('signed SFNet directory seq 1', out)

        # Show via CLI
        rc, out, err = _run_cli(['--db', self.db.url, 'sfnet', 'directory', 'show', '--json'])
        self.assertEqual(rc, 0, err)
        cached = json.loads(out)
        self.assertTrue(cached['public'])
        self.assertIn(pqsign.BEGIN, cached['signature'])
        self.assertTrue(cached.get('signer_mldsa87'))

        # Script via CLI passes bash -n and pins both keys
        rc, script, err = _run_cli(['--db', self.db.url, 'sfnet', 'directory', 'script', '--url', 'https://ctrl.example/sfnet/directory.json'])
        self.assertEqual(rc, 0, err)
        self.assertIn('ssh-keygen', script)
        self.assertIn(pqsign.public_b64(cached['signer_mldsa87']), script)
        chk = subprocess.run(['bash', '-n'], input=script.encode(), capture_output=True)
        self.assertEqual(chk.returncode, 0, chk.stderr.decode())

        # Shared mirror URL check rejects invalid schemes
        with self.assertRaises(ValueError):
            sfnet.directory_pull_script(cached, url='file:///etc/passwd')

        # sfnet-roam step: require_pq follows pqsign.pinned(conn, 'deploy', host)
        task = {'host': 'laptop', 'type': 'sfnet-roam', 'params': {'state': 'present', 'interval': '5min', 'url': 'https://ctrl.example/sfnet/directory.json'}}
        with mock.patch.object(pqsign, 'pinned', return_value={'mldsa_capable': True}):
            args_pq = steps_infra._sfnet_roam_args(self.conn, task)
        decoded = base64.b64decode(args_pq[0]).decode()
        self.assertIn('mldsa_ok(pq_b64, payload,', decoded)
        self.assertIn(', True)', decoded)

        # Run SFNET_ROAM_BASH with a stubbed systemctl in a temp dir
        bin_dir = self.tmp / 'stubbin'
        bin_dir.mkdir()
        sc_log = self.tmp / 'systemctl.log'
        sc_path = bin_dir / 'systemctl'
        sc_path.write_text(f'#!/bin/bash\necho "$*" >> "{sc_log}"\nexit 0\n', encoding='utf-8')
        sc_path.chmod(0o755)

        pull_bin = self.tmp / 'usr/local/sbin/storageforge-sfnet-pull'
        unit_dir = self.tmp / 'etc/systemd/system'
        state_dir = self.tmp / 'var/lib/storageforge-sfnet'
        state_dir.mkdir(parents=True)
        pq_marker = state_dir / 'pq_required'
        pq_marker.write_text('sticky\n', encoding='utf-8')

        env = os.environ | {
            'PATH': f'{bin_dir}:{os.environ.get("PATH", "")}',
            'SFNET_PULL_BIN': str(pull_bin),
            'SF_UNIT_DIR': str(unit_dir),
        }
        harness = (
            'APPLY=1; ok() { echo "ok: $*"; }; conflict() { echo "conflict: $*" >&2; exit 1; }; '
            'info() { echo "info: $*"; }; act() { echo "changed: $*"; };\n'
            + steps_infra.SFNET_ROAM_BASH
        )
        p_check = subprocess.run(['bash', '-n'], input=harness.encode(), capture_output=True)
        self.assertEqual(p_check.returncode, 0, p_check.stderr.decode())

        run_present = harness + f'\nt_sfnet_roam present 5min {args_pq[0]}\n'
        p = subprocess.run(['bash', '-c', run_present], env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertTrue(pull_bin.is_file())
        self.assertEqual(stat.S_IMODE(pull_bin.stat().st_mode), 0o755)
        self.assertTrue((unit_dir / 'storageforge-sfnet-pull.service').is_file())
        self.assertTrue((unit_dir / 'storageforge-sfnet-pull.timer').is_file())
        self.assertIn('enable --now storageforge-sfnet-pull.timer', sc_log.read_text())

        # state=absent removes bin & units, preserves sticky pq_required marker
        run_absent = harness + '\nt_sfnet_roam absent\n'
        p2 = subprocess.run(['bash', '-c', run_absent], env=env, capture_output=True, text=True)
        self.assertEqual(p2.returncode, 0, p2.stderr + p2.stdout)
        self.assertFalse(pull_bin.exists())
        self.assertFalse((unit_dir / 'storageforge-sfnet-pull.timer').exists())
        self.assertTrue(pq_marker.exists())


if __name__ == '__main__':
    unittest.main()
