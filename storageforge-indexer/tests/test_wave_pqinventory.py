"""The crypto inventory (the pqinventory package of the post-quantum wave, 2026-12-03): every use of public-key crypto, each with one of
five statuses, read from what the post-quantum packages record.

What must hold: inventory(conn) gives every section on a fresh database and never raises for missing state; what the other packages
record shows up with the right status (an agent on the old tunnel, a verifier without ML-DSA, a key exchange exception, a host probed
classical, a host report over X25519, an SFNet pair without a preshared key); the route, the CLI and the Admin card show it to those
who may see the SSH key exchange policy; and the guard fails on a classical primitive in the source that no row accounts for."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import contextlib
import fnmatch
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
from storageforge_index import (agentwatch, cli, cryptoinventory, deploy, enclave, pqpolicy, pqsign, pqtls, sfnetwork, tbadapters, users)
from test_security import PW, Base

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / 'storageforge_index' / 'static'
SECTIONS = ['channels', 'signatures', 'ssh', 'tls', 'wireguard', 'other', 'symmetric']


def by_id(inv) -> dict:
    return {r['id']: r for r in cryptoinventory.rows(inv)}


def wg_key(n: int) -> str:
    return base64.b64encode(bytes([n]) * 32).decode()


def store_infra(conn, host, wireguard):
    conn.execute("DELETE FROM security_measurements WHERE host = :h AND kind = 'infra'", {'h': host})
    conn.execute("INSERT INTO security_measurements (host, kind, measured_at, via, data_json) VALUES (:h, 'infra', :t, 'controller', :d)",
                 {'h': host, 't': int(time.time()), 'd': json.dumps({'access': {'wireguard': wireguard}})})


class FreshDb(unittest.TestCase):
    """A database with every migration and nothing in it, as on a fresh install, with no key enclave."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='pqinv-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = mock.patch.dict(os.environ, {})
        env.start()
        self.addCleanup(env.stop)
        for name in ('STORAGEFORGE_ENCLAVE', 'STORAGEFORGE_ENCLAVE_SIGNERS'):
            os.environ.pop(name, None)
        self.db = dbfactory.make(self, self.tmp / 'idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)


class Fresh(FreshDb):
    def test_every_section_and_a_true_summary(self):
        inv = cryptoinventory.inventory(self.conn)
        self.assertEqual([s['key'] for s in inv['sections']], SECTIONS)
        self.assertTrue(all(s['title'] and s['rows'] for s in inv['sections']), 'every section has its rows on a fresh install')
        rows = cryptoinventory.rows(inv)
        self.assertEqual(set(inv['summary']), {'pq', 'hybrid', 'classical_exception', 'classical_no_pq', 'needs_action'})
        self.assertEqual(sum(inv['summary'].values()), len(rows))
        for r in rows:
            self.assertIn(r['status'], cryptoinventory.STATUSES, r['id'])
            self.assertTrue(r['area'] and r['item'] and r['mechanism'], r['id'])
            if r['status'] == 'needs-action':
                self.assertTrue(r['action'], f'{r["id"]} needs action and says no fix')
            if r['status'] == 'classical-no-pq':
                self.assertTrue(r['detail'], f'{r["id"]} is classical with no reason')
        self.assertEqual(len({r['id'] for r in rows}), len(rows), 'ids are unique')
        self.assertLessEqual(abs(inv['generated_at'] - time.time()), 5)
        json.dumps(inv)

    def test_what_a_fresh_install_has_to_do(self):
        """The release signers hold no ML-DSA key yet: nothing else needs action (agent batches are hybrid, and no agent is enrolled).
        That is a fresh Docker install, whose compose has the app believe the proxy's TLS headers; without them (an install behind
        a proxy of its own that does not set them) the proxy's groups are not known either, and say so (tlstruth)."""
        os.environ.update(STORAGEFORGE_PROXY_TLS_HEADERS='1', STORAGEFORGE_PROXY_HOST='proxy', STORAGEFORGE_PROXY_HOPS='1')
        need = sorted(r['id'] for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn)) if r['status'] == 'needs-action')
        self.assertEqual(need, ['release-signers-agent', 'release-signers-catalog', 'release-signers-enclave'])
        os.environ.pop('STORAGEFORGE_PROXY_TLS_HEADERS')
        need = sorted(r['id'] for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn)) if r['status'] == 'needs-action')
        self.assertEqual(need, ['release-signers-agent', 'release-signers-catalog', 'release-signers-enclave', 'tls-proxy'])
        got = by_id(cryptoinventory.inventory(self.conn))
        self.assertIn('pqsign keygen', got['release-signers-catalog']['action'])
        self.assertEqual((got['agent-tunnel']['mechanism'], got['enclave-channel']['mechanism']),
                         ('Noise_IKhfs_25519+MLKEM1024_AESGCM_SHA256', 'Noise_NXhfs_25519+MLKEM1024_AESGCM_SHA256'))
        self.assertIn('No key enclave runs here', got['enclave-channel']['detail'])
        self.assertEqual(got['ssh-kex-policy']['status'], 'hybrid')
        self.assertNotIn('tls-session', got, 'the command line has no session')

    def test_missing_tables_and_a_failing_part_never_raise(self):
        for table in ('host_kex', 'pq_verifiers', 'host_tls', 'security_webauthn', 'scan_signers', 'toolbox_signers', 'ssh_certificates'):
            self.conn.execute(f'DROP TABLE {table}')
        inv = cryptoinventory.inventory(self.conn)
        self.assertEqual([s['key'] for s in inv['sections']], SECTIONS)
        got = by_id(inv)
        self.assertEqual([i for i in got if i.endswith('-unreadable')], [], 'each part reads around a missing table')
        self.assertEqual(got['webauthn']['status'], 'classical-no-pq')
        with mock.patch.object(cryptoinventory, '_wireguard', side_effect=RuntimeError('the readings table is gone')), \
                contextlib.redirect_stderr(io.StringIO()):
            inv = cryptoinventory.inventory(self.conn)
        wg, = [s for s in inv['sections'] if s['key'] == 'wireguard']
        self.assertEqual([(r['id'], r['status']) for r in wg['rows']], [('wireguard-unreadable', 'needs-action')])
        self.assertIn('the readings table is gone', wg['rows'][0]['detail'])

    def test_a_running_enclave_is_asked_once_within_its_short_timeout(self):
        made = []

        class Answering:
            def __init__(self, address, timeout=30.0):
                made.append((address, timeout))

            def status(self):
                return {'protocol': enclave.PROTOCOL, 'channel': {'noise': enclave.NOISE_NAME.decode()}}

            def close(self):
                pass

        class Silent(Answering):
            def status(self):
                raise enclave.EnclaveError('down', 'connection refused')

        with mock.patch.dict(os.environ, {'STORAGEFORGE_ENCLAVE': 'unix:/run/none.sock'}):
            with mock.patch.object(enclave, 'Enclave', Answering):
                row = by_id(cryptoinventory.inventory(self.conn))['enclave-channel']
            self.assertEqual((row['status'], made), ('hybrid', [('unix:/run/none.sock', 3)]))
            self.assertIn('The running enclave says: Noise_NXhfs_25519+MLKEM1024_AESGCM_SHA256', row['detail'])
            with mock.patch.object(enclave, 'Enclave', Silent):
                row = by_id(cryptoinventory.inventory(self.conn))['enclave-channel']
            self.assertEqual(row['status'], 'hybrid')
            self.assertIn('did not answer now', row['detail'])
        with mock.patch.dict(os.environ, {'STORAGEFORGE_ENCLAVE': 'vm'}), mock.patch.object(enclave, 'Enclave', side_effect=AssertionError('never started')):
            self.assertIn('No key enclave runs here', by_id(cryptoinventory.inventory(self.conn))['enclave-channel']['detail'])

    def test_release_tags_are_a_recorded_classical_exception(self):
        """The signed release tags storageforge-update installs (all four branches) are SSH-signed only: an exception, with who, when, why
        and until, never a silent classical use. A fresh install's one classical-exception row."""
        got = by_id(cryptoinventory.inventory(self.conn))['release-tags']
        self.assertEqual((got['area'], got['status']), ('Signatures', 'classical-exception'))
        for part in ('2026-12-12', 'owner', 'until', 'ML-DSA-87', 'Why'):
            self.assertIn(part, got['detail'])

    def test_release_signers_with_both_keys_are_hybrid(self):
        seed = bytes(range(32))
        line = pqsign.signer_line('storageforge', 'storageforge-enclave', pqsign.LocalSigner.from_seed(seed).public)
        signers = self.tmp / 'allowed_signers'
        signers.write_text('storageforge namespaces="storageforge-enclave" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n'
                           + line + '\n')
        with mock.patch.dict(os.environ, {'STORAGEFORGE_ENCLAVE_SIGNERS': str(signers)}):
            row = by_id(cryptoinventory.inventory(self.conn))['release-signers-enclave']
        self.assertEqual(row['status'], 'hybrid', row)
        signers.write_text('storageforge namespaces="storageforge-enclave" mldsa87 !!!\n')
        with mock.patch.dict(os.environ, {'STORAGEFORGE_ENCLAVE_SIGNERS': str(signers)}):
            row = by_id(cryptoinventory.inventory(self.conn))['release-signers-enclave']
        self.assertEqual(row['status'], 'needs-action')
        self.assertIn('cannot be read', row['detail'])


class Seeded(FreshDb):
    """Three hosts, nas, old and pc, a router, and what each post-quantum package records about them."""

    def setUp(self):
        super().setUp()
        for name, addr in (('nas', '10.0.0.5'), ('old', '10.0.0.6'), ('pc', '10.0.0.7')):
            self.conn.execute("INSERT INTO hosts (hostname, ip_address, ssh_host, ssh_port, ssh_user, inventory_json) VALUES (:n, :a, :a, 22, 'scan', '{}')",
                              {'n': name, 'a': addr})
        self.conn.execute("""INSERT INTO network_devices (name, platform, address, port, transport, username, legacy, created_by, created_at)
                             VALUES ('sw', 'routeros', '10.0.0.9', 22, 'default', 'admin', 0, 'test', 1)""")
        pqpolicy.forget_local()
        self.addCleanup(pqpolicy.forget_local)

    def agent(self, host, fp, claims):
        t = int(time.time())
        self.conn.execute("""INSERT INTO agents (host, enabled, state, fingerprint, endpoint, updated_at, updated_by)
                             VALUES (:h, 1, 'running', :f, 'tcp://10.0.0.1:7443', :t, 'test')""", {'h': host, 'f': fp, 't': t})
        self.conn.execute("""INSERT INTO agent_peers (fingerprint, host, last_seen, last_address, claims_json) VALUES (:f, :h, :t, :a, :c)""",
                          {'f': fp, 'h': host, 't': t, 'a': '10.0.0.5', 'c': json.dumps(claims)})

    def test_an_agent_on_the_old_tunnel_needs_its_new_image(self):
        self.agent('nas', 'SHA256:old', {})
        self.agent('pc', 'SHA256:new', {'tunnel': agentwatch.PQ_TUNNEL})
        got = by_id(cryptoinventory.inventory(self.conn))
        row = got['agent-tunnel:nas']
        self.assertEqual((row['status'], row['host']), ('needs-action', 'nas'))
        self.assertIn('install the new agent image', row['detail'])
        self.assertIn('Install', row['action'])
        self.assertNotIn('agent-tunnel:pc', got)
        self.assertIn('2 enrolled agent(s), 1 still on the classical tunnel', got['agent-tunnel']['detail'])
        # both agents were enrolled before post-quantum signatures: their agentctl pinned Ed25519 alone
        self.assertEqual((got['verifier:agent:nas']['status'], got['verifier:agent:pc']['status']), ('needs-action', 'needs-action'))
        self.assertIn('agent up again', got['verifier:agent:nas']['action'])

    def test_verifiers_with_and_without_ml_dsa(self):
        deploy.set_access(self.conn, 'nas', 'ready', '', 'test')
        deploy.set_access(self.conn, 'pc', 'ready', '', 'test')
        pqsign.record(self.conn, 'deploy', 'pc', mode='required', public='ab' * 32)
        got = by_id(cryptoinventory.inventory(self.conn))
        nas, pc = got['verifier:deploy:nas'], got['verifier:deploy:pc']
        self.assertEqual((nas['status'], nas['mechanism'], nas['host']), ('needs-action', 'Ed25519 alone', 'nas'))
        self.assertEqual(nas['action'], 'Set up deploy access again to get post-quantum signatures.')
        self.assertEqual((pc['status'], pc['mechanism']), ('hybrid', 'Ed25519 + ML-DSA-87'))
        self.assertIn('abababab', pc['detail'])

    def test_a_signing_key_without_its_twin_needs_action(self):
        from storageforge_index import vault
        secret = 'v' * 48
        with mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': secret}):
            vault.Vault(self.db, self.conn, secret.encode()).init()
            with vault.Vault(self.db, self.conn).unlock() as v:
                deploy.ensure_keys(v)
                self.assertEqual(by_id(cryptoinventory.inventory(self.conn))['deploy-signing']['status'], 'needs-action')
                deploy.ensure_pq_key(v)
        row = by_id(cryptoinventory.inventory(self.conn))['deploy-signing']
        self.assertEqual(row['status'], 'hybrid')
        self.assertIn(pqsign.fingerprint(pqsign.twin_public(self.conn, deploy.SIGNING_KEY)), row['detail'])
        self.assertIn('2 ssh-ed25519', by_id(cryptoinventory.inventory(self.conn))['ssh-user-keys']['detail'], 'the twin is not an SSH key')

    def test_ssh_exception_classical_and_post_quantum_hosts(self):
        ex = pqpolicy.grant(self.conn, 'host', 'old', 'QNAP firmware 5.1', 'web:gabe', 30)
        pqpolicy.record(self.conn, 'host', 'old', 22, '10.0.0.6', ['curve25519-sha256'])
        pqpolicy.record(self.conn, 'host', 'pc', 22, '10.0.0.7', ['curve25519-sha256', 'ecdh-sha2-nistp256'])
        pqpolicy.record(self.conn, 'host', 'nas', 22, '10.0.0.5', ['mlkem768x25519-sha256', 'curve25519-sha256'])
        got = by_id(cryptoinventory.inventory(self.conn))
        grant = got['ssh-kex-exception:host:old']
        self.assertEqual((grant['status'], grant['host']), ('classical-exception', 'old'))
        for part in ('web:gabe', 'QNAP firmware 5.1', time.strftime('%Y-%m-%d', time.gmtime(ex['expires_at'])), time.strftime('%Y-%m-%d', time.gmtime(ex['granted_at']))):
            self.assertIn(part, grant['detail'])
        self.assertEqual(got['ssh-kex:host:old']['status'], 'classical-exception')
        pc = got['ssh-kex:host:pc']
        self.assertEqual((pc['status'], pc['mechanism']), ('needs-action', 'curve25519-sha256, ecdh-sha2-nistp256'))
        self.assertIn('refuses it with no exception', pc['detail'])
        self.assertIn('Upgrade OpenSSH', pc['action'])
        self.assertEqual((got['ssh-kex:host:nas']['status'], got['ssh-kex:host:nas']['mechanism']), ('hybrid', 'mlkem768x25519-sha256'))
        self.assertEqual(got['ssh-kex:device:sw']['status'], 'needs-action', 'never probed')
        self.assertIn('crypto probe sw --device', got['ssh-kex:device:sw']['action'])
        # the sshd of nas still offers classical key exchange too under the strict policy: the ssh-pq-kex step takes it off
        self.assertEqual((got['sshd:nas']['status'], got['sshd:pc']['status']), ('needs-action', 'needs-action'))
        self.assertIn('ssh-pq-kex', got['sshd:nas']['action'])
        pqpolicy.set_policy_mode(self.conn, 'prefer', 'test')
        got = by_id(cryptoinventory.inventory(self.conn))
        self.assertEqual(got['ssh-kex-policy']['status'], 'needs-action')
        self.assertIn('flagged', got['ssh-kex:host:pc']['detail'])
        self.assertNotIn('sshd:nas', got, 'under prefer, offering classical beside post-quantum is allowed')

    def test_an_expired_exception_is_not_listed(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'for a week', 'web:gabe', 7)
        self.conn.execute('UPDATE pq_exceptions SET expires_at = :t', {'t': int(time.time()) - 10})
        self.assertNotIn('ssh-kex-exception:host:old', by_id(cryptoinventory.inventory(self.conn)))

    def test_host_reports_over_x25519_need_a_newer_openssl(self):
        pqtls.record_host(self.conn, 'nas', pqtls.describe('X25519', 'TLSv1.3'), 'jobs')
        pqtls.record_host(self.conn, 'pc', pqtls.describe('0x11ec', 'TLSv1.3'), 'security')
        got = by_id(cryptoinventory.inventory(self.conn))
        nas = got['tls:nas']
        self.assertEqual((nas['status'], nas['mechanism'], nas['host']), ('needs-action', 'X25519', 'nas'))
        self.assertIn('older than 3.5', nas['detail'])
        self.assertEqual((got['tls:pc']['status'], got['tls:pc']['mechanism']), ('hybrid', 'X25519MLKEM768'))
        self.assertEqual(got['tls-proxy']['status'], 'needs-action')
        self.assertIn('nginx-pq-only.conf', got['tls-proxy']['action'])
        session = by_id(cryptoinventory.inventory(self.conn, request_tls=pqtls.describe('MLKEM1024', 'TLSv1.3')))['tls-session']
        self.assertEqual(session['status'], 'pq')

    def test_sfnet_pairs_with_and_without_a_preshared_key(self):
        self.conn.execute("UPDATE hosts SET hostname = 'ctl' WHERE hostname = 'old'")
        sfnetwork.create(self.conn, 'gabe')
        for i, host in enumerate(('ctl', 'nas', 'pc'), 1):
            sfnetwork.join(self.conn, host, 'gabe')
            store_infra(self.conn, host, [{'name': 'sf0', 'public_key': wg_key(i), 'listen_port': 51903, 'peers': []}])
        sfnetwork.observe(self.conn)
        pairs = sfnetwork.psk_pairs(self.conn)
        self.assertEqual(len(pairs), 3)
        got = by_id(cryptoinventory.inventory(self.conn))
        row = got['sfnet-pair:ctl|nas']
        self.assertEqual((row['status'], row['mechanism'], row['peer']), ('needs-action', 'X25519 alone', 'ctl ↔ nas'))
        self.assertIn('No key made for this pair yet', row['detail'])
        self.assertIn('3 pair(s) of peers: 0 with their key, 3 without', got['wireguard-sfnet']['detail'])
        with mock.patch.object(sfnetwork, 'psk_pairs', return_value=[{**p, 'ok': True, 'secret': 'sfnet-psk-x-1'} for p in pairs]):
            got = by_id(cryptoinventory.inventory(self.conn))
        self.assertEqual((got['sfnet-pair:ctl|nas']['status'], got['sfnet-pair:ctl|nas']['mechanism']), ('hybrid', 'X25519 + a preshared key (WireGuard PSK, 256 bits)'))

    def test_device_peers_where_recorded(self):
        store_infra(self.conn, 'nas', [{'name': 'wg0', 'public_key': wg_key(9), 'peers': [
            {'public_key': wg_key(10), 'psk': True}, {'public_key': wg_key(11), 'psk': False}, {'public_key': wg_key(12)}]},
            {'name': 'sf0', 'public_key': wg_key(1), 'peers': [{'public_key': wg_key(2), 'psk': False}]}])
        self.assertEqual([(p['iface'], p['psk']) for p in tbadapters.wg_peers(self.conn)], [('wg0', True), ('wg0', False), ('wg0', None)])
        got = by_id(cryptoinventory.inventory(self.conn))
        self.assertEqual(got[f'wg-peer:nas:wg0:{wg_key(10)}']['status'], 'hybrid')
        bad = got[f'wg-peer:nas:wg0:{wg_key(11)}']
        self.assertEqual((bad['status'], bad['host'], bad['peer']), ('needs-action', 'nas', wg_key(11)))
        self.assertNotIn(f'wg-peer:nas:wg0:{wg_key(12)}', got, 'not recorded: counted, not guessed')
        self.assertNotIn(f'wg-peer:nas:sf0:{wg_key(2)}', got, 'SFNet peers are the pairs above')
        self.assertIn('3 peer(s) in the hosts\' readings: 1 with a preshared key, 1 without, 1 not recorded', got['wireguard-peers']['detail'])

    def test_counts_of_classical_keys_and_tokens(self):
        self.conn.execute("""INSERT INTO ssh_certificates (serial, kind, purpose, host, key_id, principals, subject_fp, issued_at, expires_at, issued_by)
                             VALUES (1, 'host', 'host', 'nas', 'k', 'nas', 'SHA256:x', 1, :e, 'test'), (2, 'user', 'scan', 'nas', 'k', 'scan', 'SHA256:y', 1, 2, 'test')""",
                          {'e': int(time.time()) + 3600})
        self.conn.execute("INSERT INTO security_webauthn (username, credential_id, public_key, created_at) VALUES ('admin1', 'c1', 'p', 1)")
        self.conn.execute("INSERT INTO host_key_confirmations (address, port, fingerprint, confirmed_by, confirmed_at) VALUES ('10.0.0.5', 22, 'SHA256:z', 'admin1', 1)")
        got = by_id(cryptoinventory.inventory(self.conn))
        self.assertIn('valid certificates: 1 host certificate(s)', got['ssh-ca']['detail'])
        self.assertIn('1 key(s) enrolled', got['webauthn']['detail'])
        self.assertIn('1 host key(s) confirmed', got['ssh-host-keys']['detail'])


# ── the route, the command line ─────────────────────────────────────
class Route(Base):
    """GET /api/crypto/inventory through the Flask test client: security.view, as the SSH key exchange policy card."""

    def test_allowed_with_security_view_and_refused_without(self):
        r = self.client.get('/api/crypto/inventory')
        self.assertEqual(r.status_code, 200, r.get_json())
        got = r.get_json()
        self.assertEqual([s['key'] for s in got['sections']], SECTIONS)
        rows = by_id(got)
        # Base set up deploy access to nas before post-quantum signatures: it is listed to be set up again
        self.assertEqual(rows['verifier:deploy:nas']['status'], 'needs-action')
        session = rows['tls-session']
        self.assertEqual((session['status'], session['mechanism']), ('needs-action', 'not known'), 'the test client did not come through the proxy')
        users.create(self.conn, 'viewer1', PW, 'viewer')
        users.create(self.conn, 'search1', PW, 'search')
        self.login('viewer1')
        self.assertEqual(self.client.get('/api/crypto/inventory').status_code, 200)
        self.login('search1')
        self.assertEqual(self.client.get('/api/crypto/inventory').status_code, 403)
        self.client = self.web.test_client()
        self.assertIn(self.client.get('/api/crypto/inventory').status_code, (401, 302))


class Cli(Base):
    def inventory(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(['--db', self.db.url, 'crypto', 'inventory', *argv])
        return rc, out.getvalue(), err.getvalue()

    def test_text_and_json(self):
        pqpolicy.record(self.conn, 'host', 'nas', 22, 'nas', ['curve25519-sha256'])
        rc, out, err = self.inventory()
        self.assertEqual(rc, 0, err)
        first = out.splitlines()[0]
        self.assertRegex(first, r'^Crypto inventory: \d+ pq · \d+ hybrid · 3 classical-exception · \d+ classical-no-pq · \d+ needs-action$')
        for title in ('Our channels', 'Signatures', 'SSH', 'TLS', 'WireGuard', 'Other public-key crypto', 'Symmetric crypto'):
            self.assertIn(f'\n{title}\n', out)
        self.assertRegex(out, r'needs-action\s+host nas: SSH key exchange: curve25519-sha256\n.*refuses it.*\n\s+to do: Upgrade OpenSSH')
        rc, out, _ = self.inventory('--json')
        got = json.loads(out)
        self.assertEqual(rc, 0)
        self.assertEqual(by_id(got)['ssh-kex:host:nas']['status'], 'needs-action')
        self.assertEqual(sum(got['summary'].values()), len(cryptoinventory.rows(got)))
        self.assertIn(f'{got["summary"]["needs_action"]} needs-action', self.inventory()[1].splitlines()[0])


# ── the Admin card, under node ──────────────────────────────────────
PAGE_HARNESS = r"""
const fs = require('fs'), vm = require('vm');
const [kernelPath, uiPath, pagePath, configPath] = process.argv.slice(2);
const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
class Node_ {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.attrs = {}; this.className = ''; this._text = ''; this.innerHTMLSet = false; }
  set innerHTML(v) { this.innerHTMLSet = true; }
  append(...kids) { for (const k of kids) { const n = typeof k === 'string' ? Object.assign(new Node_('#text'), { _text: k }) : k; this.children.push(n); } }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  addEventListener() {}
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(''); }
  set textContent(v) { this.children = []; this._text = String(v); }
  all() { return [this, ...this.children.flatMap((c) => c.all())]; }
}
const sent = [];
const held = new Set(config.held);
const ctx = {
  console, document: { createElement: (t) => new Node_(t) }, JSON, Promise, Object, String,
  api: async (path) => { sent.push(path); const a = config.answers[path]; if (a && a.__error) throw new Error(a.__error); return { json: async () => a }; },
  can: (p) => held.has(p),
};
vm.createContext(ctx);
const slice = (src, name) => { const s = src.indexOf(`function ${name}(`); return src.slice(s, src.indexOf('\n}\n', s) + 3); };
const kernel = fs.readFileSync(kernelPath, 'utf8'), ui = fs.readFileSync(uiPath, 'utf8');
vm.runInContext(slice(kernel, 'sfNode') + slice(ui, 'el') + slice(ui, 'text'), ctx);
vm.runInContext(fs.readFileSync(pagePath, 'utf8'), ctx, { filename: 'cryptoinventoryview.js' });
(async () => {
  const card = await ctx.cryptoInventoryCard();
  const out = { sent, card: null };
  if (card) {
    const nodes = card.all();
    out.card = {
      id: card.attrs.id || card.id, text: card.textContent, innerHTML: nodes.some((n) => n.innerHTMLSet),
      headings: nodes.filter((n) => n.tagName === 'H4').map((n) => n.textContent),
      rows: nodes.filter((n) => n.tagName === 'TR' && n.attrs['data-row']).map((n) => ({ id: n.attrs['data-row'], status: n.attrs['data-status'],
        cells: n.children.map((c) => c.textContent), cls: n.children[0].children[0].className, subject: n.children[1].attrs['data-subject'] || null })),
      summary: (nodes.filter((n) => n.tagName === 'P')[1] || {}).textContent, summaryClass: (nodes.filter((n) => n.tagName === 'P')[1] || {}).className,
    };
  }
  process.stdout.write(JSON.stringify(out));
})().catch((e) => { console.error(e.stack); process.exit(1); });
"""


def run_card(held, answers):
    node = shutil.which('node')
    if not node:
        raise unittest.SkipTest('node is not installed')
    with tempfile.TemporaryDirectory() as tmp:
        js, cfg = Path(tmp) / 'harness.js', Path(tmp) / 'config.json'
        js.write_text(PAGE_HARNESS)
        cfg.write_text(json.dumps({'held': held, 'answers': answers}))
        got = subprocess.run([node, str(js), str(STATIC / 'kernel.js'), str(STATIC / 'ui.js'), str(STATIC / 'cryptoinventoryview.js'), str(cfg)],
                             capture_output=True, text=True, timeout=30)
    if got.returncode:
        raise AssertionError(got.stderr)
    return json.loads(got.stdout)


class Page(unittest.TestCase):
    """cryptoinventoryview.js as the Admin page runs it, with api() answered here."""
    INV = {'generated_at': 1764720000, 'summary': {'pq': 1, 'hybrid': 1, 'classical_exception': 1, 'classical_no_pq': 0, 'needs_action': 1},
           'sections': [{'key': 'ssh', 'title': 'SSH', 'rows': [
               {'id': 'ssh-kex-policy', 'area': 'SSH', 'item': 'SSH key exchange policy', 'mechanism': 'strict: mlkem768x25519-sha256', 'status': 'hybrid', 'detail': 'PQ only', 'action': ''},
               {'id': 'ssh-kex:host:pc', 'area': 'SSH', 'item': 'host pc: SSH key exchange', 'mechanism': 'curve25519-sha256', 'status': 'needs-action',
                'detail': 'Classical only <img src=x onerror=alert(1)>', 'action': 'Upgrade OpenSSH on it.', 'host': 'pc'},
               {'id': 'ssh-kex-exception:host:old', 'area': 'SSH', 'item': 'host old: key exchange exception', 'mechanism': 'classical after post-quantum',
                'status': 'classical-exception', 'detail': 'Granted by web:gabe on 2026-12-03, until no expiry: QNAP', 'action': '', 'host': 'old'}]},
               {'key': 'symmetric', 'title': 'Symmetric crypto', 'rows': [
                   {'id': 'vault-sealing', 'area': 'Vault', 'item': 'Vault sealing', 'mechanism': 'AES-256-GCM', 'status': 'pq', 'detail': '', 'action': ''}]}]}

    def test_the_counts_then_a_table_per_section_with_each_fix(self):
        got = run_card(['security.view'], {'/api/crypto/inventory': self.INV})
        self.assertEqual(got['sent'], ['/api/crypto/inventory'])
        card = got['card']
        self.assertEqual(card['id'], 'crypto-inventory-card')
        self.assertFalse(card['innerHTML'])
        self.assertEqual(card['summary'], '1 post-quantum · 1 hybrid · 1 classical, with an exception · 0 classical, no post-quantum option · 1 needs action')
        self.assertIn('st-failed', card['summaryClass'], 'something needs action')
        self.assertEqual(card['headings'], ['SSH', 'Symmetric crypto'])
        rows = {r['id']: r for r in card['rows']}
        self.assertEqual(list(rows), ['ssh-kex-policy', 'ssh-kex:host:pc', 'ssh-kex-exception:host:old', 'vault-sealing'])
        pc = rows['ssh-kex:host:pc']
        self.assertEqual(pc['cells'], ['needs action', 'host pc: SSH key exchange', 'curve25519-sha256',
                                       'Classical only <img src=x onerror=alert(1)>To do: Upgrade OpenSSH on it.'])
        self.assertEqual((pc['status'], pc['subject']), ('needs-action', 'pc'))
        self.assertIn('st-failed', pc['cls'])
        self.assertIn('st-warn', rows['ssh-kex-exception:host:old']['cls'])
        self.assertNotIn('To do', rows['ssh-kex-policy']['cells'][3])
        self.assertEqual(rows['vault-sealing']['cells'][0], 'post-quantum')

    def test_nothing_without_security_view_and_the_error_when_it_fails(self):
        self.assertEqual(run_card(['hosts.view'], {}), {'sent': [], 'card': None})
        got = run_card(['security.view'], {'/api/crypto/inventory': {'__error': 'the server said no'}})
        self.assertIn('the server said no', got['card']['text'])

    def test_a_real_inventory_renders(self):
        tmp = Path(tempfile.mkdtemp(prefix='pqinv-page-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        db = dbfactory.make(self, tmp / 'idx.db')
        conn = db.connect()
        self.addCleanup(conn.close)
        db.migrate(conn)
        inv = cryptoinventory.inventory(conn)
        got = run_card(['security.view'], {'/api/crypto/inventory': inv})['card']
        self.assertEqual(len(got['headings']), len(SECTIONS))
        self.assertEqual(len(got['rows']), len(cryptoinventory.rows(inv)))
        for r in got['rows']:
            self.assertEqual('To do:' in r['cells'][3], r['status'] == 'needs-action', r['id'])


# ── the guard: no classical use without a row ───────────────────────
def scan_hits(root: Path) -> dict:
    """{path from storageforge-indexer/: {primitive, ...}} for every file the guard looks at that names a classical primitive. The
    patterns are lower case and read the text lowered, which is the same as ignoring case and twice as fast; build output and test
    folders are never walked into."""
    patterns = {k: re.compile(v) for k, v in cryptoinventory.PRIMITIVES.items()}
    out = {}
    for sub, exts in cryptoinventory.SCAN:
        for folder, dirs, names in os.walk(root / sub):
            dirs[:] = sorted(d for d in dirs if d not in ('target', 'tests', 'node_modules', '__pycache__'))
            for name in sorted(names):
                p = Path(folder, name)
                rel = p.relative_to(root).as_posix()
                if p.suffix not in exts or rel in cryptoinventory.SCAN_SKIP:
                    continue
                body = p.read_text(errors='replace').lower()
                found = {k for k, rx in patterns.items() if rx.search(body)}
                if found:
                    out[rel] = found
    return out


def unaccounted(hits: dict) -> list[str]:
    missing = []
    for rel, found in sorted(hits.items()):
        covered = {}
        for pattern, rows in cryptoinventory.ACCOUNTED.items():
            if fnmatch.fnmatchcase(rel, pattern):
                covered.update(rows)
        missing += [f'{rel}: {k}' for k in sorted(found - set(covered))]
    return missing


class Guard(unittest.TestCase):
    """A lint over the source text: every classical public-key primitive a file names is accounted for by a row of the inventory."""
    HITS = {}

    def tree(self) -> dict:
        """The source tree's hits, scanned once for the class."""
        if not Guard.HITS:
            Guard.HITS.update(scan_hits(ROOT))
        return Guard.HITS

    def test_every_classical_use_has_a_row(self):
        hits = self.tree()
        self.assertGreater(len(hits), 50, 'the scan finds what it checks')
        self.assertEqual(unaccounted(hits), [], 'add a row to cryptoinventory.py (or the file to ACCOUNTED with the row that covers it)')

    def test_every_entry_names_a_row_and_a_use_that_is_there(self):
        hits = self.tree()
        tmp = Path(tempfile.mkdtemp(prefix='pqinv-guard-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        db = dbfactory.make(self, tmp / 'idx.db')
        conn = db.connect()
        self.addCleanup(conn.close)
        db.migrate(conn)
        ids = set(by_id(cryptoinventory.inventory(conn)))
        for pattern, rows in cryptoinventory.ACCOUNTED.items():
            files = [rel for rel in hits if fnmatch.fnmatchcase(rel, pattern)]
            self.assertTrue(files, f'{pattern} names no classical primitive any more: take it out of ACCOUNTED')
            for primitive, row_ids in rows.items():
                self.assertIn(primitive, cryptoinventory.PRIMITIVES, pattern)
                self.assertTrue(any(primitive in hits[f] for f in files), f'{pattern} no longer names {primitive}')
                for rid in (row_ids,) if isinstance(row_ids, str) else row_ids:
                    self.assertIn(rid, ids, f'{pattern}: {primitive} points at {rid}, which a fresh inventory does not have')

    def test_a_new_classical_use_fails_until_its_row_is_added(self):
        tmp = Path(tempfile.mkdtemp(prefix='pqinv-guard-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / 'storageforge_index').mkdir()
        (tmp / 'storageforge_index' / 'newthing.py').write_text('from cryptography.hazmat.primitives.asymmetric import x25519\n')
        (tmp / 'storageforge_index' / 'vault.py').write_text('# ed25519 keys, and now an ECDH exchange\n')
        (tmp / 'storageforge_index' / 'clean.py').write_text('PGPASSWORD = "postgres"  # the database password\n')
        self.assertEqual(unaccounted(scan_hits(tmp)), ['storageforge_index/newthing.py: x25519', 'storageforge_index/vault.py: ecdh'])
        with mock.patch.dict(cryptoinventory.ACCOUNTED, {'storageforge_index/newthing.py': {'x25519': 'agent-tunnel'},
                                                         'storageforge_index/vault.py': {'ed25519': 'ssh-user-keys', 'ecdh': 'ssh-kex-policy'}}):
            self.assertEqual(unaccounted(scan_hits(tmp)), [])


if __name__ == '__main__':
    unittest.main()
