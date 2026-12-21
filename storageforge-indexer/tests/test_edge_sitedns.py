"""Encrypted DNS beside a site connector (sitedns.py on the controller, site.SiteDns in the connector): the refusals of dns-site-set
(a node that is not a site, ranges that meet the edge network, the client network or a Docker network, an open resolver), the split
horizon (a local resource answers with its LAN target, another site's private one is NXDOMAIN), who is answered (the LAN, and an
outside source only with a token, compared in constant time), the firewall (in on the LAN side only, out to the DoT upstreams only),
the listeners answering plain DNS, DoT and DoH themselves with the hybrid groups first, the connector's own authority limited to its
name, the certificate an exit has signed for the connector's request, stale without the controller and answering still, the logs,
the compose files (nothing published without the override), the host's step, and white-label. The image's own listeners, a real
kdig and curl --doh-url, and nftables dropping an outside source are test_edge_site_dns_image.py's (the heavy block)."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import datetime as dt
import hmac
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from test_edge_devicedns import PRODUCT, a_of, free_port, query
from test_edge_devices import DeviceCase, nft_namespace

from storageforge_edge import composefiles, devicedns, edgedns, edgenet, edgesites, exitdoh, inventory, logship, plans, site, sitedns

ROOT = Path(__file__).resolve().parents[2]
UPSTREAM = '9.9.9.9#dns.quad9.net'
NAME = 'home.dns.edge.internal'


def rcode(reply: bytes) -> int:
    return reply[3] & 0xF


class SiteDnsCase(DeviceCase):
    """Two sites (home on 192.168.1.0/24, office on 10.1.0.0/24), a private resource on each, and a remote device (so there is a
    client network)."""

    def setUp(self):
        super().setUp()
        self.add()
        self.home = self.add_site('home')[1]
        self.add_site('office', allowed=('10.1.0.5:443',))
        self.plan('resource-add', name='nas', audience='private')
        self.plan('resource-add', name='wiki', audience='private')
        self.plan('target-add', resource='nas', site='home', address='192.168.1.10', port=443)
        self.plan('target-add', resource='wiki', site='office', address='10.1.0.5', port=443)

    def turn_on(self, site_='home', **more):
        p = {'site': site_, 'on': True, 'listen': '192.168.1.2', 'lan_ranges': ['192.168.1.0/24'], 'upstream': [UPSTREAM], **more}
        return self.plan('dns-site-set', **p)

    def site_files(self, node='home'):
        m = self.files_of(node)
        return {f['path']: f for f in m['files']} if m else {}


# ── the controller ──────────────────────────────────────────────────
class Settings(SiteDnsCase):
    def test_check_set_refuses_a_node_that_is_not_a_site_and_ranges_that_meet_another_network(self):
        with self.e.ctl.connect() as conn:
            edge, clients = edgenet.load(conn), devicedns.edgedevices.load(conn)
        self.refused('dns-site-set', 'enrolled site connector', site='exit1', on=True)
        self.refused('dns-site-set', 'enrolled site connector', site='nowhere', on=True)
        base = {'site': 'home', 'on': True, 'listen': '192.168.1.2', 'upstream': [UPSTREAM]}
        self.refused('dns-site-set', 'meets a Docker network', **base, lan_ranges=['172.17.0.0/24'])
        self.refused('dns-site-set', 'meets the remote devices\' client network', **base, lan_ranges=[clients['range']])
        if edge:
            self.refused('dns-site-set', 'meets the edge network', **base, lan_ranges=[edge['range']])
        self.refused('dns-site-set', 'not a private range', **base, lan_ranges=['198.51.100.0/24'])
        self.refused('dns-site-set', 'not a private address', **{**base, 'listen': '203.0.113.5'}, lan_ranges=['192.168.1.0/24'])
        self.refused('dns-site-set', 'somewhere to go', **{**base, 'upstream': []}, lan_ranges=['192.168.1.0/24'])
        self.refused('dns-site-set', 'never every address', **base, lan_ranges=['192.168.1.0/24'], any_with_token=True)
        self.refused('dns-site-set', 'too wide', **base, lan_ranges=['192.168.1.0/24'], any_with_token=True, token_sources=['0.0.0.0/0'])
        self.refused('dns-site-set', 'go with any_with_token', **base, lan_ranges=['192.168.1.0/24'], token_sources=['100.64.0.0/24'])
        self.refused('dns-site-set', 'doh_port', **base, lan_ranges=['192.168.1.0/24'], doh_port=853)
        self.refused('dns-site-set', 'doh_port', **base, lan_ranges=['192.168.1.0/24'], doh_port=80)
        with self.e.ctl.connect() as conn:          # a Docker network the connector reported
            conn.execute('UPDATE edge_nodes SET status_json = ? WHERE name = ?', (json.dumps({'site_dns': {'docker_nets': ['192.168.1.128/25']}}), 'home'))
            conn.commit()
        self.refused('dns-site-set', 'meets a Docker network', **base, lan_ranges=['192.168.1.0/24'])

    def test_on_publishes_dns_json_only_its_site_and_a_token_shown_once_is_kept_as_its_hash(self):
        self.assertNotIn(sitedns.FILE, self.site_files())
        done = self.turn_on()
        self.assertTrue(done['published'])
        self.assertEqual(plans.PERMISSION['dns-site-set'], 'settings')
        self.assertEqual(plans.PERMISSION['dns-site-client'], 'change')
        files = self.site_files()
        self.assertEqual(files[sitedns.FILE]['mode'], 0o600, 'the tokens\' hashes')
        cfg = sitedns.parse(files[sitedns.FILE]['content'], 'home')
        self.assertEqual((cfg['name'], cfg['listen'], cfg['ranges'], cfg['cert']), (NAME, '192.168.1.2', ['192.168.1.0/24'], 'private'))
        self.assertNotIn(sitedns.FILE, self.site_files('office'))
        self.assertNotIn('site/dns.json', json.dumps(self.exit_files()), 'an exit gets nothing of it')
        self.refused('dns-site-set', 'changes nothing', site='home', on=True)
        shown = self.plan('dns-site-client', site='home', label='guest-laptop')['shown_once']['site_dns']
        token = shown['doh_url'].rsplit('/', 1)[1]
        self.assertRegex(token, r'^[a-z2-7]{32}$')
        self.assertEqual(shown['dot_host'], f'{token}.{NAME}')
        self.assertTrue(shown['doh_url'].startswith(f'https://{NAME}:8853/dns-query/'))
        self.assertNotIn(token, self.dump(), 'only its hash is kept')
        cfg = sitedns.parse(self.site_files()[sitedns.FILE]['content'], 'home')
        self.assertEqual(cfg['tokens'], {devicedns.token_hash(token): 'guest-laptop'})
        self.assertIn(('authelia:alice', 'dns-site-client', 'ok'), self.e.audit())
        self.plan('dns-site-client', site='home', label='guest-laptop', revoke=True)
        self.assertEqual(sitedns.parse(self.site_files()[sitedns.FILE]['content'], 'home')['tokens'], {})
        self.plan('dns-site-set', site='home', on=False)
        self.assertNotIn(sitedns.FILE, self.site_files())

    def test_site_files_answers_a_local_resource_with_its_lan_target_and_not_another_sites(self):
        self.turn_on()
        with self.e.ctl.connect() as conn:
            split = edgedns.site_files(conn, edgenet.load(conn), ['home'])
        self.assertEqual(split['names'], {'nas.edge.internal': '192.168.1.10'})
        cfg = sitedns.parse(self.site_files()[sitedns.FILE]['content'], 'home')
        self.assertEqual(cfg['names'], {'nas.edge.internal': '192.168.1.10'}, 'wiki is office\'s: NXDOMAIN here (served below)')
        r = site.clientdns.Resolver(plain=False)
        r.names, r.service, r.service_address = cfg['names'], cfg['name'], cfg['listen']
        self.assertEqual(a_of(r.reply(query('nas.edge.internal'))), '192.168.1.10')
        self.assertEqual(rcode(r.reply(query('wiki.edge.internal'))), 3, 'another site\'s private resource: NXDOMAIN')
        self.assertEqual(a_of(r.reply(query(NAME))), '192.168.1.2', 'the site\'s own name: the address it is published on')
        self.assertEqual(rcode(r.reply(query('example.com'))), 2, 'no upstream set on this resolver and never in the clear')

    def test_ipv6_is_refused_until_the_connector_answers_it(self):
        for more in ({'listen': 'fd00::5'}, {'lan_ranges': ['192.168.1.0/24', 'fd00:1::/64']}):
            with self.subTest(more), self.assertRaisesRegex(plans.PlanError, 'IPv4 only'):
                self.turn_on(**more)
        with self.assertRaisesRegex(sitedns.SiteDnsError, 'IPv4 only'):
            sitedns.parse(json.dumps(node_cfg(listen='192.168.1.2', ranges=['192.168.1.0/24', 'fd00:1::/64'])), 'home')
        with self.assertRaisesRegex(ValueError, 'IPv4'):
            composefiles.site_dns_ports('fd00::5')

    def test_a_pair_shares_plain_dns_and_each_device_is_set_up_for_one_connector(self):
        self.turn_on('office', listen='192.168.1.3', lan_ranges=['192.168.1.0/24'], pair='home')
        self.turn_on(pair='office')
        with self.e.ctl.connect() as conn, conn:
            x = sitedns.setup(conn, 'home')
            text = sitedns.text(conn, 'home')
        self.assertIn('192.168.1.2, 192.168.1.3', x['dhcp'], 'plain DNS: both, so it fails over')
        self.assertIn('192.168.1.2', x['mobileconfig'])
        self.assertNotIn('192.168.1.3', x['mobileconfig'], 'the encrypted settings name this connector only: the pair has another name')
        self.assertIn('encrypted DNS does not', x['pair_note'])
        self.assertIn('Encrypted DNS does not fail over', text['pair'])

    def test_a_sites_lan_is_never_mixed_into_the_remote_devices_views(self):
        self.turn_on(log_names=True)
        now = int(time.time())
        lan = [{'kind': 'counts', 'at': now, 'device': 'lan', 'queries': 4, 'nxdomain': 0, 'refused': 0, 'servfail': 0},
               {'kind': 'name', 'at': now, 'device': 'lan', 'name': 'printer.lan', 'type': '1', 'rcode': '0'}]
        with self.e.ctl.connect() as conn:
            devicedns.take_logs(conn, 'home', lan, now, 'site', sitedns.of(conn, 'home'))
            conn.commit()
            self.assertEqual(devicedns.names(conn, 'lan', kind='exit'), [])
            self.assertEqual([r['name'] for r in devicedns.names(conn, 'lan', kind='site')], ['printer.lan'])
        admin = self.e.browser('alice', 'admin')
        self.assertEqual(admin.get('/api/monitor').get_json()['device_dns'], [], 'the remote devices\' table has no site in it')
        self.assertEqual(admin.get('/api/dns-names?device=lan').get_json()['names'], [])
        self.assertEqual([r['name'] for r in admin.get('/api/dns-names?device=lan&kind=site').get_json()['names']], ['printer.lan'])

    def test_the_site_and_its_logs_are_forgotten_with_it_and_logs_are_kept_as_a_sites(self):
        self.turn_on()
        now = int(time.time())
        lines = [{'kind': 'counts', 'at': now, 'device': 'lan', 'queries': 4, 'nxdomain': 1, 'refused': 0, 'servfail': 0},
                 {'kind': 'name', 'at': now, 'device': 'lan', 'name': 'nas.edge.internal', 'type': '1', 'rcode': '0'}]
        with self.e.ctl.connect() as conn:
            self.assertEqual(devicedns.take_logs(conn, 'home', lines, now, 'site', sitedns.of(conn, 'home')), 1, 'names off: not kept')
            conn.commit()
            got = devicedns.counts(conn, kind='site')
            self.assertEqual([(c['node'], c['kind'], c['queries']) for c in got], [('home', 'site', 4)])
            self.assertEqual(devicedns.counts(conn, kind='exit'), [])
            with conn:
                sitedns.forget(conn, 'home')
            self.assertEqual(devicedns.counts(conn, kind='site'), [])
            self.assertFalse(sitedns.of(conn, 'home')['on'])

    def test_the_controller_takes_a_sites_dns_lines_as_kind_site_and_its_request_with_its_status(self):
        self.turn_on()
        now = int(time.time())
        line = logship.clean('dns', {'kind': 'counts', 'at': now, 'device': 'lan', 'queries': 2, 'nxdomain': 0, 'refused': 0, 'servfail': 0})
        batch = {'seq': 1, 'at': now, 'lines': {'dns': [line]}, 'skipped': {}, 'status': {'site_dns': {'state': 'ok', 'name': NAME}}}
        code, ans = self.e.transport('/api/v1/logs', self.home.signed('logs', now, logs=batch))
        self.assertEqual(code, 200, ans)
        with self.e.ctl.connect() as conn:
            got = devicedns.counts(conn, kind='site')
            self.assertEqual(sitedns.listing(conn)['sites'][0]['state'], 'ok')
        self.assertEqual([(c['node'], c['kind'], c['queries']) for c in got], [('home', 'site', 2)])

    def test_the_crypto_inventory_lists_it(self):
        self.turn_on()
        with self.e.ctl.connect() as conn:
            rows = {r['id']: r for r in inventory.inventory(self.e.ctl, conn)['rows']}
        self.assertEqual(rows['site-dns-tls']['status'], 'classical-exception')
        self.assertIn('home', rows['site-dns-tls']['detail'])
        self.assertIn('SecP384r1MLKEM1024 first', rows['site-dns-tls']['mechanism'])
        self.assertEqual(rows['site-dns-ca']['status'], 'classical-exception')

    def test_nothing_a_lan_device_sees_names_a_product(self):
        self.turn_on()
        with self.e.ctl.connect() as conn, conn:
            x = sitedns.setup(conn, 'home', devicedns.make_token())
            listing = sitedns.listing(conn)
        for k in ('dhcp', 'mobileconfig', 'android', 'windows', 'linux', 'doh_url', 'dot_host'):
            self.assertNotRegex(x[k], PRODUCT, k)
        self.assertNotRegex(json.dumps(listing['sites'][0]['text']), PRODUCT)
        page = (ROOT / 'storageforge-indexer' / 'storageforge_edge' / 'static' / 'edge.html')
        if page.exists():
            self.assertIn('id="sitedns"', page.read_text())


def test_ca_and_leaf(certs: Path, name: str, key=None):
    """A test authority and a leaf for name signed by it, for key (the connector's) or a new one: (chain pem, ca pem)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP384R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'test acme')])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=90))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(ca_key, hashes.SHA384()))
    pub = key or ec.generate_private_key(ec.SECP384R1()).public_key()
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])).issuer_name(ca_name)
            .public_key(pub).serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=60))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name), x509.DNSName(f'*.{name}')]), critical=False)
            .sign(ca_key, hashes.SHA384()))
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM).decode()  # noqa: E731
    return pem(leaf) + pem(ca), pem(ca)


test_ca_and_leaf.__test__ = False


class Certificate(SiteDnsCase):
    """zone a domain the exits prove over DNS-01: the connector's request goes to its exit, and the chain comes back for its key."""

    def setUp(self):
        super().setUp()
        self.turn_on()
        p = mock.patch.object(sitedns, 'cert_kind', lambda conn, s: {'kind': 'acme', 'txt_zone': 'edge.internal'})
        p.start()
        self.addCleanup(p.stop)
        q = mock.patch.object(sitedns, 'issuer', lambda conn, s, network=None: 'exit1' if s == 'home' else None)
        q.start()
        self.addCleanup(q.stop)
        self.certs = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.certs, True)
        self.csr = site.ensure_csr(self.certs, NAME)

    def report(self, csr, now=None):
        """The connector's status with csr, taken as the controller's take_logs takes it. Returns whether the one to sign changed."""
        with self.e.ctl.connect() as conn, conn:
            conn.execute('UPDATE edge_nodes SET status_json = ? WHERE name = ?', (json.dumps({'site_dns': {'csr': csr}}), 'home'))
            return sitedns.take_csr(conn, 'home', int(now if now is not None else time.time()))

    def test_a_connector_changing_its_key_is_signed_for_at_most_once_a_day(self):
        now = int(time.time())
        self.assertTrue(self.report(self.csr, now))
        other = site.ensure_csr(Path(tempfile.mkdtemp()), NAME)
        for later in (2, 600, 86000):
            self.assertFalse(self.report(other, now + later), 'a new key within the day: the one taken stays')
        with self.e.ctl.connect() as conn:
            self.assertEqual(sitedns.csr_of(conn, 'home'), self.csr)
        self.assertTrue(self.report(other, now + 86400 + 1), 'a day later: taken')
        with self.e.ctl.connect() as conn:
            self.assertEqual(sitedns.csr_of(conn, 'home'), other)
        # through the controller: a status with a request republishes once, the same again does not
        line = {'seq': 1, 'at': now, 'lines': {}, 'skipped': {}, 'status': {'site_dns': {'state': 'ok', 'csr': self.csr}}}
        with mock.patch.object(type(self.e.ctl), 'publish', autospec=True) as pub:
            code, ans = self.e.transport('/api/v1/logs', self.home.signed('logs', now, logs=line))
        self.assertEqual(code, 200, ans)
        self.assertEqual(pub.call_count, 0, 'another key within the day: nothing published')

    def test_an_exit_from_before_never_sees_a_sites_request_and_a_held_chain_is_not_sent_again(self):
        from cryptography import x509
        from storageforge_edge import exit as ex
        self.report(self.csr)
        self.plan('exit-endpoint', name='exit1', endpoint='203.0.113.8')        # a publish, with the request in it
        certs = json.loads(next(f['content'] for f in self.files_of('exit1')['files'] if f['path'].endswith('certs.json')))
        self.assertFalse(any(d.get('csr') or d['domain'] == NAME for d in certs['domains']), 'an old exit reads domains only')
        self.assertEqual([(d['domain'], d['site'], d['held']) for d in certs['site_csrs']], [(NAME, 'home', None)])
        state = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, state, True)
        chain, _ = test_ca_and_leaf(self.certs, NAME, x509.load_pem_x509_csr(self.csr.encode()).public_key())
        (state / 'certs' / NAME).mkdir(parents=True)
        (state / 'certs' / NAME / 'fullchain.pem').write_text(chain)
        with mock.patch.object(ex, 'certs_dir', return_value=state / 'certs'):
            self.assertEqual(ex.site_certs(state, {'certs.json': json.dumps(certs)}), {'home': chain})
            with self.e.ctl.connect() as conn, conn:
                self.assertEqual(sitedns.take_certs(conn, 'exit1', {'site_certs': {'home': chain}}, int(time.time())), ['home'])
                held = sitedns.acme_certs(conn, 'exit1')[0]['held']
            self.assertTrue(held)
            certs['site_csrs'][0]['held'] = held
            self.assertEqual(ex.site_certs(state, {'certs.json': json.dumps(certs)}), {}, 'the controller holds it: not sent again')
            many = {'site_csrs': [{**certs['site_csrs'][0], 'site': f's{i}', 'held': None} for i in range(40)]}
            got = ex.site_certs(state, {'certs.json': json.dumps(many)})
        self.assertLessEqual(sum(map(len, got.values())), ex.MAX_SITE_CERTS, 'a status never carries more than this of them')
        self.assertTrue(got)

    def test_the_exit_signs_a_sites_request_at_most_once_a_day(self):
        from storageforge_edge import exit as ex
        self.report(self.csr)
        with self.e.ctl.connect() as conn:
            d = {**sitedns.acme_certs(conn, 'exit1')[0], 'dns': True, 'role': 'exit'}
        state = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, state, True)
        files = {'certs.json': json.dumps({'domains': [], 'site_csrs': [d]}), 'exit.json': '{}'}
        signed = []
        with mock.patch.object(ex, 'current_set', return_value=files), mock.patch.object(ex, 'csr_key_matches', return_value=False), \
                mock.patch.object(ex, 'issue_csr', side_effect=lambda *a, **k: (signed.append(1), (True, 'signed'))[1]):
            now = time.time()
            ex.certs_once(state, now)
            ex.certs_once(state, now + 600)            # the key changed again (csr_key_matches False): not within the day
            self.assertEqual(len(signed), 1)
            ex.certs_once(state, now + 86400 + 1)
            self.assertEqual(len(signed), 2)

    def test_the_request_goes_to_the_issuer_and_only_a_chain_for_its_key_comes_back(self):
        from cryptography import x509
        with self.e.ctl.connect() as conn:
            self.assertEqual(sitedns.acme_certs(conn, 'exit1'), [], 'no request reported yet')
        bad = site.ensure_csr(Path(tempfile.mkdtemp()), 'other.dns.edge.internal')
        self.report(bad)
        with self.e.ctl.connect() as conn:
            self.assertEqual(sitedns.acme_certs(conn, 'exit1'), [], 'a request for another name is not signed')
        self.report(self.csr)
        with self.e.ctl.connect() as conn:
            got = sitedns.acme_certs(conn, 'exit1')
            self.assertEqual([(c['domain'], c['names'], c['site']) for c in got], [(NAME, [NAME, f'*.{NAME}'], 'home')])
            self.assertEqual(sitedns.acme_certs(conn, 'exit2'), [], 'one exit signs for the site')
            key = x509.load_pem_x509_csr(self.csr.encode()).public_key()
            wrong, _ = test_ca_and_leaf(self.certs, NAME)
            right, _ = test_ca_and_leaf(self.certs, NAME, key)
            now = int(time.time())
            with conn:
                self.assertEqual(sitedns.take_certs(conn, 'exit1', {'site_certs': {'home': wrong}}, now), [], 'not the request\'s key')
                self.assertEqual(sitedns.take_certs(conn, 'exit2', {'site_certs': {'home': right}}, now), [], 'not the issuer')
                self.assertEqual(sitedns.take_certs(conn, 'exit1', {'site_certs': {'home': right}}, now), ['home'])
                self.assertEqual(sitedns.take_certs(conn, 'exit1', {'site_certs': {'home': right}}, now), [], 'the same again changes nothing')
            part = sitedns.site_part(conn, edgenet.load(conn), 'home', now)
        self.assertEqual(part[sitedns.CERT][1], right)
        self.assertFalse(site.install_cert(self.certs, NAME, wrong), 'the connector checks it too')
        self.assertTrue(site.install_cert(self.certs, NAME, right))
        self.assertFalse(site.install_cert(self.certs, NAME, right), 'in place already')
        self.assertTrue((self.certs / NAME / 'acme').exists())
        self.assertEqual((self.certs / NAME / 'key.pem').read_bytes(), (self.certs / '_csr' / 'key.pem').read_bytes())

    def test_the_exit_has_the_request_signed_over_dns01_and_ships_back_only_a_chain_for_its_key(self):
        from cryptography import x509
        from storageforge_edge import exit as ex
        self.report(self.csr)
        with self.e.ctl.connect() as conn:
            d = sitedns.acme_certs(conn, 'exit1')[0]
        state = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, state, True)
        chain, _ = test_ca_and_leaf(self.certs, NAME, x509.load_pem_x509_csr(self.csr.encode()).public_key())
        seen = []

        def acme(argv, timeout=None):
            seen.append(argv)
            got = state / 'acme' / 'certs' / f'{NAME}_ecc'
            got.mkdir(parents=True, exist_ok=True)
            (got / 'fullchain.cer').write_text(chain)
            return 0, 'signed'
        with mock.patch.object(ex, '_tool', return_value='/usr/bin/acme.sh'), mock.patch.object(ex, '_call', side_effect=acme), \
                mock.patch.object(ex, 'dns_hook'), mock.patch.object(ex, 'acme_args', return_value=[]):
            ok, said = ex.issue_csr(state, d, {})
        self.assertTrue(ok, said)
        argv = seen[0]
        self.assertEqual(argv[1:3], ['--sign-csr', '--csr'])
        self.assertEqual(argv[argv.index('--dns') + 1], ex.DNS_HOOK, 'proved over DNS-01, through the controller')
        self.assertFalse(any('key' in a for a in argv), 'no key here: the request only')
        files = {'certs.json': json.dumps({'domains': [], 'site_csrs': [d]})}
        self.assertEqual(ex.site_certs(state, files), {'home': chain})
        other = site.ensure_csr(Path(tempfile.mkdtemp()), NAME)
        self.assertEqual(ex.site_certs(state, {'certs.json': json.dumps({'domains': [], 'site_csrs': [{**d, 'csr': other}]})}), {},
                         'the connector made a new key: the chain held is for the old one')


# ── the connector ───────────────────────────────────────────────────
LOOP = [*sitedns.PRIVATE, ipaddress.ip_network('127.0.0.0/8')]      # the loopback addresses stand in for a LAN here


def node_cfg(**more) -> dict:
    cfg = {'version': 1, 'site': 'home', 'name': NAME, 'listen': '127.0.0.1', 'ranges': ['127.0.0.2/32'], 'dot': True, 'doh': True,
           'upstream': [], 'fallback_plain': False, 'any_with_token': False, 'token_sources': [], 'tokens': {},
           'names': {'nas.edge.internal': '192.168.1.10'}, 'cert': 'private', 'log': {'names': False, 'keep_days': 7}, 'valid_days': 7}
    cfg.update(more)
    return cfg


class NodeConfig(unittest.TestCase):
    def test_parse_is_strict_and_refuses_a_range_that_meets_the_containers_own_network(self):
        good = json.dumps(node_cfg(listen='192.168.1.2', ranges=['192.168.1.0/24']))
        self.assertEqual(sitedns.parse(good, 'home')['listen'], '192.168.1.2')
        with self.assertRaisesRegex(sitedns.SiteDnsError, 'container\'s own network'):
            sitedns.parse(good, 'home', ['192.168.1.200/28'])
        for bad, why in (({'site': 'office'}, 'not home'), ({'ranges': ['8.8.8.0/24']}, 'not a private range'), ({'extra': 1}, 'exactly'),
                         ({'token_sources': ['10.0.0.0/8']}, 'any_with_token'), ({'any_with_token': True, 'token_sources': ['0.0.0.0/0']}, 'never every'),
                         ({'names': {'nas.example.org': '1.2.3.4'}}, 'a name is'), ({'cert': 'self'}, 'cert is'),
                         ({'listen': '203.0.113.5'}, 'private address')):
            with self.subTest(why), self.assertRaisesRegex(sitedns.SiteDnsError, why):
                sitedns.parse(json.dumps({**node_cfg(listen='192.168.1.2', ranges=['192.168.1.0/24']), **bad}), 'home')

    def test_allowed_refuses_an_outside_source_and_maps_v4_in_v6(self):
        r = site.clientdns.Resolver(plain=False)
        r.ranges = [ipaddress.ip_network('192.168.1.0/24')]
        self.assertTrue(r.allowed('192.168.1.7'))
        self.assertTrue(r.allowed('::ffff:192.168.1.7'))
        self.assertFalse(r.allowed('192.168.2.7'))
        self.assertFalse(r.allowed('203.0.113.9'))

    def test_who_takes_the_lan_and_an_outside_source_only_with_a_token_compared_in_constant_time(self):
        token = devicedns.make_token()
        svc = exitdoh.Service(None, Path('/nonexistent'), None, front='direct')
        cfg = node_cfg(ranges=['192.168.1.0/24'], tokens={devicedns.token_hash(token): 'guest'}, any_with_token=True,
                       token_sources=['100.64.0.0/24'])
        svc.cfg, svc.ranges = cfg, [ipaddress.ip_network('192.168.1.0/24')]
        svc.outside = [ipaddress.ip_network('100.64.0.0/24')]
        self.assertEqual(svc.who('client', '192.168.1.7', None), exitdoh.LAN)
        self.assertIsNone(svc.who('client', '100.64.0.9', None), 'outside, no token')
        self.assertIsNone(svc.who('client', '203.0.113.9', token), 'outside the listed sources, even with the token')
        self.assertIsNone(svc.who('client', '100.64.0.9', devicedns.make_token()), 'a wrong token')
        self.assertEqual(svc.who('client', '100.64.0.9', token), 'guest')
        self.assertEqual(svc.who('client', '192.168.1.7', token), 'guest', 'the LAN with a token: counted as its label')
        svc.cfg = {**cfg, 'any_with_token': False}
        self.assertIsNone(svc.who('client', '100.64.0.9', token), 'any_with_token off: the LAN only')
        hashes = {devicedns.token_hash(devicedns.make_token()): f'd{i}' for i in range(20)}
        with mock.patch.object(exitdoh.hmac, 'compare_digest', wraps=hmac.compare_digest) as cmp:
            exitdoh.match(devicedns.make_token(), hashes)
        self.assertEqual(cmp.call_count, 20, 'every hash compared, with compare_digest')

    def test_the_authoritys_name_constraint_is_exactly_the_sites_name(self):
        from cryptography import x509
        with tempfile.TemporaryDirectory() as d:
            exitdoh.ensure_cert(Path(d), NAME)
            ca = x509.load_pem_x509_certificate(exitdoh.ca_pem(Path(d), NAME).encode())
            leaf = x509.load_pem_x509_certificates((Path(d) / NAME / 'fullchain.pem').read_bytes())[0]
        nc = ca.extensions.get_extension_for_class(x509.NameConstraints)
        self.assertTrue(nc.critical)
        self.assertEqual(nc.value.permitted_subtrees, [x509.DNSName(NAME)])
        self.assertEqual({str(x.value) for x in nc.value.excluded_subtrees}, {'0.0.0.0/0', '::/0'}, 'no IP address may be signed')
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.assertEqual(names.get_values_for_type(x509.IPAddress), [], 'the leaf names no address')
        self.assertIn(NAME, names.get_values_for_type(x509.DNSName))


class Firewall(unittest.TestCase):
    T = {'site': 'home', 'iface': 'sfe-0a1b2c3d', 'address': '172.22.208.3', 'listen': 51830, 'off': False,
         'exits': {'exit1': {'address': '172.22.208.2', 'endpoint': ('203.0.113.7', 51830)}}, 'forwards': []}
    CTL = ('172.22.208.1', 8470)

    def ruleset(self, **more):
        cfg = node_cfg(ranges=['192.168.1.0/24', 'fd00:1::/64'], upstream=[{'address': '9.9.9.9', 'port': 853, 'name': 'dns.quad9.net'}], **more)
        return edgesites.nft_ruleset(self.T, [], ['192.0.2.53'], self.CTL, dns=edgesites.dns_part(cfg, sitedns.PORTS))

    def test_dns_comes_in_on_the_lan_side_only_and_dot_goes_out_to_the_upstreams_only(self):
        off = edgesites.nft_ruleset(self.T, [], ['192.0.2.53'], self.CTL)
        self.assertNotIn('10053', off, 'off: nothing in')
        text = self.ruleset()
        rules = [x.strip() for x in text.splitlines() if '10053' in x or '10853' in x or '10443' in x]
        self.assertTrue(rules)
        for r in rules:
            self.assertIn('iifname != "sfe-0a1b2c3d"', r, 'never from the edge interface')
        self.assertIn('ip saddr { 192.168.1.0/24 } udp dport { 10053 }', text)
        self.assertIn('ip6 saddr { fd00:1::/64 } tcp dport { 10053, 10853, 10443 }', text)
        self.assertIn('update @dns_rate_v4 { ip saddr limit rate over 50/second burst 100 packets } counter name "dns_limited" drop', text)
        self.assertRegex(text, r'ip daddr 9\.9\.9\.9 tcp dport 853 .*accept')
        self.assertEqual(len(re.findall(r'dport 853\b', text)), 1, 'DoT out to the upstream only')
        self.assertEqual(re.findall(r'ip daddr (\S+) udp dport 53 ', text), ['192.0.2.53'], 'plain DNS out to the connector\'s own resolver only')
        tok = self.ruleset(any_with_token=True, token_sources=['100.64.0.0/24'])
        self.assertIn('ip saddr { 100.64.0.0/24 } tcp dport { 10853, 10443 }', tok, 'a listed source reaches DoT and DoH only')
        self.assertNotIn('ip saddr { 100.64.0.0/24 } udp', tok)

    def test_udp_is_metered_before_the_established_accept(self):
        lines = [x.strip() for x in self.ruleset().splitlines()]
        est = lines.index('ct state established,related accept')
        for bits in (4, 6):
            meter = next(i for i, x in enumerate(lines) if f'@dns_rate_v{bits}' in x and 'udp dport' in x)
            self.assertLess(meter, est, 'a client asking from one port is an established flow after its first answer: metered before')
        tcp = next(i for i, x in enumerate(lines) if '@dns_rate_v4' in x and 'tcp dport' in x)
        self.assertGreater(tcp, est, 'TCP is metered on new connections')
        self.assertEqual(sum('udp dport { 10053 } counter accept' in x for x in lines), 2, 'the accept stays where it was')

    @unittest.skipUnless(shutil.which('unshare') and shutil.which('nft') and nft_namespace(), 'needs nft in a user namespace')
    def test_nft_takes_it(self):
        text = self.ruleset(any_with_token=True, token_sources=['100.64.0.0/24'])
        got = subprocess.run(['unshare', '-rn', 'nft', '-c', '-f', '-'], input=text, capture_output=True, text=True, timeout=30)
        self.assertEqual(got.returncode, 0, got.stderr)


class Listeners(unittest.TestCase):
    """site.SiteDns on loopback: 127.0.0.2 stands in for a LAN device and 127.0.0.3 for an outside one."""

    def setUp(self):
        p = mock.patch.object(sitedns, 'PRIVATE', LOOP)
        p.start()
        self.addCleanup(p.stop)
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.set = self.d / 'set'
        (self.set / 'site').mkdir(parents=True)
        self.ports = {'dns': free_port(), 'dot': free_port(), 'doh': free_port()}
        self.out = open(self.d / 'out', 'w+')
        self.addCleanup(self.out.close)
        self.dns = site.SiteDns(self.d / 'state', self.out, bind='127.0.0.1', ports=self.ports)
        self.addCleanup(self.dns.stop)
        self.token = devicedns.make_token()

    def write(self, **more):
        cfg = node_cfg(tokens={devicedns.token_hash(self.token): 'guest'}, **more)
        (self.set / sitedns.FILE).write_text(json.dumps(cfg))
        (self.set / sitedns.INTERNAL).write_text(json.dumps({'version': 1, 'zones': {}}))
        return cfg

    def udp(self, name, src='127.0.0.2'):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind((src, 0))
            s.settimeout(1.5)
            s.sendto(query(name), ('127.0.0.1', self.ports['dns']))
            try:
                return s.recv(4096)
            except socket.timeout:
                return None

    def tls(self):
        ctx = ssl.create_default_context(cafile=None)
        ctx.load_verify_locations(cadata=exitdoh.ca_pem(self.dns.certs, NAME))
        return ctx

    def doh(self, src='127.0.0.2', path='/dns-query'):
        import http.client
        conn = http.client.HTTPSConnection('127.0.0.1', self.ports['doh'], context=self.tls(), timeout=5, source_address=(src, 0))
        conn.sock = None
        # the name is checked against the certificate: connect to the address, verify NAME
        raw = socket.create_connection(('127.0.0.1', self.ports['doh']), timeout=5, source_address=(src, 0))
        conn.sock = self.tls().wrap_socket(raw, server_hostname=NAME)
        try:
            conn.request('POST', path, body=query('nas.edge.internal'), headers={'Content-Type': 'application/dns-message', 'Host': NAME})
            r = conn.getresponse()
            return r.status, r.read()
        finally:
            conn.close()

    def dot(self, sni=NAME, src='127.0.0.2'):
        raw = socket.create_connection(('127.0.0.1', self.ports['dot']), timeout=5, source_address=(src, 0))
        with self.tls().wrap_socket(raw, server_hostname=sni) as s:
            q = query('nas.edge.internal')
            s.sendall(len(q).to_bytes(2, 'big') + q)
            try:
                n = int.from_bytes(s.recv(2), 'big')
                return s.recv(n) if n else None
            except (OSError, ssl.SSLError):
                return None

    def test_the_lan_gets_plain_dot_and_doh_and_an_outside_source_only_with_its_token(self):
        self.write()
        self.dns.sync(self.set, 'home', time.time())
        self.assertIsNotNone(self.dns.cfg, self.out.getvalue() if hasattr(self.out, 'getvalue') else '')
        self.assertEqual(a_of(self.udp('nas.edge.internal')), '192.168.1.10')
        self.assertEqual(rcode(self.udp('wiki.edge.internal')), 3)
        self.assertEqual(a_of(self.udp(NAME)), '127.0.0.1')
        self.assertIsNone(self.udp('nas.edge.internal', src='127.0.0.3'), 'outside the LAN: no answer at all')
        status, body = self.doh()
        self.assertEqual((status, a_of(body)), (200, '192.168.1.10'))
        self.assertEqual(a_of(self.dot()), '192.168.1.10')
        self.assertNotEqual(self.doh(src='127.0.0.3')[0], 200, 'outside, no token')
        self.write(any_with_token=True, token_sources=['127.0.0.3/32'])
        self.dns.sync(self.set, 'home', time.time())
        status, body = self.doh(src='127.0.0.3', path=f'/dns-query/{self.token}')
        self.assertEqual((status, a_of(body)), (200, '192.168.1.10'), 'a listed source with the token')
        self.assertEqual(a_of(self.dot(f'{self.token}.{NAME}', src='127.0.0.3')), '192.168.1.10')
        self.assertNotEqual(self.doh(src='127.0.0.3', path=f'/dns-query/{devicedns.make_token()}')[0], 200, 'a wrong token')
        self.assertIsNone(self.udp('nas.edge.internal', src='127.0.0.3'), 'plain DNS is the LAN\'s only')

    def test_the_hybrid_group_is_offered_first(self):
        self.assertEqual(exitdoh.DIRECT_GROUPS.split('/')[0], 'SecP384r1MLKEM1024', 'ML-KEM-1024 alone in the first tuple')
        cnf = (ROOT / 'storageforge-indexer' / 'docker' / 'edge-site' / 'openssl.cnf').read_text()
        self.assertEqual(re.findall(r'(?m)^Groups = (\S+)$', cnf), [exitdoh.DIRECT_GROUPS], 'the image sets the same list')
        dockerfile = (ROOT / 'storageforge-indexer' / 'Dockerfile').read_text()
        stage = dockerfile[dockerfile.index('AS edgesite'):]
        stage = stage[:stage.index('\nFROM ')]
        self.assertIn('docker/edge-site/openssl.cnf /usr/local/etc/storageforge-edge-site/openssl.cnf', stage)
        self.assertIn('OPENSSL_CONF=/usr/local/etc/storageforge-edge-site/openssl.cnf', stage)
        self.assertIn('install -d -m 0755 /usr/local/etc/storageforge-edge-site', stage, 'a folder COPY makes is 0644: no capability can enter it')
        self.write()
        seen = []
        with mock.patch.object(ssl.SSLContext, 'set_groups', create=True, new=lambda ctx, g: seen.append(g)):
            self.dns.sync(self.set, 'home', time.time())
            self.dns.service.context()
        self.assertEqual(seen, [exitdoh.DIRECT_GROUPS], 'where Python can set them (3.15): this list')

    @unittest.skipUnless(shutil.which('openssl') and ssl.OPENSSL_VERSION_INFO >= (3, 5), 'needs openssl and an OpenSSL 3.5 here')
    def test_a_client_offering_both_hybrids_gets_ml_kem_1024(self):
        """The connector's own context() under the image's openssl.cnf, in a process of its own: a client that offers X25519MLKEM768
        first (its key share) and SecP384r1MLKEM1024 after it is moved to ML-KEM-1024."""
        exitdoh.ensure_cert(self.d / 'certs', NAME)
        port = free_port()
        serve = (f'import socket, sys\nfrom pathlib import Path\nfrom storageforge_edge import exitdoh\n'
                 f'svc = exitdoh.Service(None, Path({str(self.d / "certs")!r}), None, front="direct")\nsvc.cfg = {{"name": {NAME!r}}}\n'
                 f'ctx = svc.context()\ns = socket.socket()\ns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n'
                 f's.bind(("127.0.0.1", {port}))\ns.listen(4)\nprint("ready", flush=True)\n'
                 f'for _ in range(2):\n    c, _ = s.accept()\n    try:\n        ctx.wrap_socket(c, server_side=True).close()\n'
                 f'    except OSError:\n        pass\n')
        env = {**os.environ, 'OPENSSL_CONF': str(ROOT / 'storageforge-indexer' / 'docker' / 'edge-site' / 'openssl.cnf'),
               'PYTHONPATH': str(ROOT / 'storageforge-indexer')}
        proc = subprocess.Popen([sys.executable, '-c', serve], env=env, stdout=subprocess.PIPE, text=True)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.wait, 10)
        self.addCleanup(proc.kill)
        self.assertEqual(proc.stdout.readline().strip(), 'ready')
        for offer in ('X25519MLKEM768:SecP384r1MLKEM1024', 'SecP384r1MLKEM1024:X25519MLKEM768'):
            got = subprocess.run([shutil.which('openssl'), 's_client', '-connect', f'127.0.0.1:{port}', '-servername', NAME, '-groups', offer,
                                  '-tls1_3', '-brief'], input='', capture_output=True, text=True, timeout=20)
            self.assertIn('group: SecP384r1MLKEM1024', got.stdout + got.stderr, offer)

    def test_it_keeps_answering_without_the_controller_and_says_stale(self):
        self.write(valid_days=1)
        now = time.time()
        self.dns.heard(now)
        self.dns.sync(self.set, 'home', now)
        self.assertEqual(self.dns.status()['state'], 'ok')
        self.dns.sync(self.set, 'home', now + 2 * 86400)
        self.assertEqual(self.dns.status()['state'], 'stale')
        self.assertEqual(a_of(self.udp('nas.edge.internal')), '192.168.1.10', 'stale: still answering')
        self.out.seek(0)
        self.assertIn('stale', self.out.read())
        self.dns.heard(now + 2 * 86400)
        self.dns.sync(self.set, 'home', now + 2 * 86400 + 1)
        self.assertEqual(self.dns.status()['state'], 'ok')

    def test_a_restart_keeps_when_the_controller_last_answered(self):
        self.write(valid_days=1)
        now = time.time()
        os.utime(self.set / sitedns.FILE, (now - 10 * 86400, now - 10 * 86400))      # the set came long ago, unchanged since
        reach = mock.Mock(side_effect=[(200, {}), (503, {})])
        transport = site.heard_transport(reach, self.dns)
        transport('/api/v1/pull')
        self.dns.sync(self.set, 'home', now)
        self.assertEqual(self.dns.status()['state'], 'ok')
        self.dns.stop()
        again = site.SiteDns(self.d / 'state', self.out, bind='127.0.0.1', ports=self.ports)        # the container restarted
        self.addCleanup(again.stop)
        site.heard_transport(reach, again)('/api/v1/pull')        # the controller away (503): not heard
        again.sync(self.set, 'home', now + 60)
        self.assertEqual(again.status()['state'], 'ok', 'the controller answered a minute before the restart: not stale')
        again.sync(self.set, 'home', now + 2 * 86400)
        self.assertEqual(again.status()['state'], 'stale')

    def test_plain_dns_alone_is_counted(self):
        self.write()
        self.dns.sync(self.set, 'home', time.time())
        self.assertEqual(a_of(self.udp('nas.edge.internal')), '192.168.1.10')
        self.assertEqual(rcode(self.udp('wiki.edge.internal')), 3)
        self.dns.service.flush(force=True)
        lines = [json.loads(x) for x in (site.logs_dir(self.d / 'state') / 'dns.json').read_text().splitlines()]
        self.assertEqual([(x['device'], x['queries'], x['nxdomain']) for x in lines if x['kind'] == 'counts'], [(exitdoh.LAN, 2, 1)])

    def test_off_closes_every_listener(self):
        self.write()
        self.dns.sync(self.set, 'home', time.time())
        (self.set / sitedns.FILE).unlink()
        self.dns.sync(self.set, 'home', time.time())
        self.assertIsNone(self.dns.cfg)
        self.assertEqual(self.dns.status()['state'], 'off')
        for port in (self.ports['dot'], self.ports['doh']):
            with self.assertRaises(OSError):
                socket.create_connection(('127.0.0.1', port), timeout=1).close()

    def test_the_counts_ship_as_kind_dns(self):
        self.write()
        self.dns.sync(self.set, 'home', time.time())
        self.udp('nas.edge.internal')
        self.doh()
        self.assertGreater(self.dns.service.flush(force=True), 0)
        sh = logship.Shipper(self.d / 'ship', site.logs_dir(self.d / 'state'), lambda: {}, every=0)
        batch, _ = sh.collect({})
        self.assertEqual(batch['lines']['dns'][0]['device'], exitdoh.LAN)
        self.assertGreaterEqual(batch['lines']['dns'][0]['queries'], 1)
        self.assertNotIn(self.token, json.dumps(batch))


class ResolverBounds(unittest.TestCase):
    """The plain resolver a site opens to its LAN: its TCP connections and passed-on questions capped, its loops kept when no thread
    can be had, a connection's time bounded, and fallback_plain."""

    def setUp(self):
        self.port = free_port()
        self.r = site.clientdns.Resolver(servers=['127.0.0.1'], plain=True, max_tcp=2, max_forwards=2)
        self.r.sync({'names': {'nas.edge.internal': '192.168.1.10'}, 'ranges': ['127.0.0.2/32'], 'address': '127.0.0.1'}, self.port)
        self.addCleanup(self.r.stop)

    def conn(self):
        return socket.create_connection(('127.0.0.1', self.port), timeout=3, source_address=('127.0.0.2', 0))

    def ask_tcp(self, c, name='nas.edge.internal'):
        q = query(name)
        try:
            c.sendall(len(q).to_bytes(2, 'big') + q)
            head = c.recv(2)
            return c.recv(int.from_bytes(head, 'big')) if len(head) == 2 else None
        except ConnectionResetError:
            return None

    def ask_udp(self, name):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(('127.0.0.2', 0))
            s.settimeout(3)
            s.sendto(query(name), ('127.0.0.1', self.port))
            try:
                return s.recv(4096)
            except socket.timeout:
                return None

    def test_tcp_connections_past_the_cap_are_closed_and_the_loops_outlive_a_thread_refused(self):
        held = [self.conn(), self.conn()]
        for c in held:
            self.assertEqual(a_of(self.ask_tcp(c)), '192.168.1.10')
        with self.conn() as third:
            self.assertIsNone(self.ask_tcp(third), 'a third at once: closed before any thread')
        for c in held:
            c.close()
        time.sleep(0.3)
        with mock.patch.object(threading.Thread, 'start', side_effect=RuntimeError("can't start new thread")):
            self.assertEqual(rcode(self.ask_udp('example.com')), 2, 'no thread for it: SERVFAIL, at once')
            with self.conn() as c:
                self.assertIsNone(self.ask_tcp(c), 'no thread for it: closed')
        self.assertEqual(a_of(self.ask_udp('nas.edge.internal')), '192.168.1.10', 'the UDP loop goes on')
        with self.conn() as c:
            self.assertEqual(a_of(self.ask_tcp(c)), '192.168.1.10', 'the TCP loop goes on, its slots given back')
        with self.conn() as c:
            self.assertEqual(a_of(self.ask_tcp(c)), '192.168.1.10')

    def test_a_connection_trickling_bytes_is_closed_when_its_time_is_up(self):
        with mock.patch.object(site.clientdns, 'CONNECTION_SECONDS', 1), self.conn() as c:
            q = query('nas.edge.internal')
            c.sendall(len(q).to_bytes(2, 'big') + q[:1])
            start = time.monotonic()
            for b in q[1:4]:
                time.sleep(0.4)
                try:
                    c.sendall(bytes([b]))
                except OSError:
                    break
            self.assertEqual(c.recv(2), b'', 'closed, however slowly bytes still came')
            self.assertLess(time.monotonic() - start, 3)

    def test_fallback_plain_takes_over_when_the_upstreams_over_tls_do_not_answer(self):
        r = site.clientdns.Resolver(servers=['127.0.0.1'], plain=False)
        r.tls_upstreams = [{'address': '192.0.2.1', 'port': 853, 'name': 'dns.example.net'}]
        clear = mock.Mock(return_value=b'\x00\x00\x81\x80' + b'\x00' * 8)
        with mock.patch.object(site.clientdns, 'forward_tls', return_value=None), mock.patch.object(site.clientdns, 'forward', clear):
            self.assertEqual(rcode(r.reply(query('example.com'))), 2, 'without fallback_plain: never in the clear')
            clear.assert_not_called()
            r.plain = r.fallback_plain = True
            self.assertEqual(r.reply(query('example.com')), clear.return_value)
            exit_ = site.clientdns.Resolver(servers=['127.0.0.1'])       # an exit's: plain, but its upstreams over TLS only
            exit_.tls_upstreams = r.tls_upstreams
            clear.reset_mock()
            self.assertEqual(rcode(exit_.reply(query('example.com'))), 2)
            clear.assert_not_called()


class ConnectorCerts(unittest.TestCase):
    def test_the_request_is_p384_for_the_name_and_its_wildcard_and_the_key_stays(self):
        from cryptography import x509
        with tempfile.TemporaryDirectory() as d:
            pem = site.ensure_csr(Path(d), NAME)
            self.assertEqual(site.ensure_csr(Path(d), NAME), pem, 'made once')
            self.assertIsNotNone(sitedns.check_csr(pem, NAME))
            self.assertIsNone(sitedns.check_csr(pem, 'office.dns.edge.internal'))
            self.assertEqual(os.stat(Path(d) / '_csr' / 'key.pem').st_mode & 0o777, 0o600)
            self.assertNotIn('PRIVATE KEY', pem)
            self.assertNotEqual(site.ensure_csr(Path(d), 'office.dns.edge.internal'), pem, 'another name: a new request')
            x509.load_pem_x509_csr(pem.encode())


# ── the compose files and the host's step ───────────────────────────
class Compose(unittest.TestCase):
    def test_compose_yml_publishes_nothing_and_the_override_only_on_the_bind_address(self):
        base = (ROOT / 'storageforge-indexer' / 'docker' / 'edge-site' / 'compose.yml').read_text()
        self.assertNotRegex(base, r'(?m)^\s*ports:', 'without the override the connector publishes nothing')
        over = (ROOT / 'storageforge-indexer' / 'docker' / 'edge-site' / 'compose.dns.yml').read_text()
        for line in re.findall(r'(?m)^\s*- "?(\$\{[^"]+)"?$', over):
            self.assertTrue(line.startswith('${STORAGEFORGE_EDGE_SITE_DNS_BIND'), 'on the bind address only, never every address')
        self.assertIn(':53:10053/udp', over)
        self.assertIn('${STORAGEFORGE_EDGE_SITE_DNS_BIND:?', over, 'required: no default of every address')
        self.assertIn(':853:10853', over)
        docker = shutil.which('docker')
        if docker and subprocess.run([docker, 'compose', 'version'], capture_output=True).returncode == 0:
            env = {**os.environ, 'STORAGEFORGE_EDGE_SITE_IMAGE': 'img:1', 'STORAGEFORGE_EDGE_SITE_DNS_BIND': '192.168.1.2'}
            folder = ROOT / 'storageforge-indexer' / 'docker' / 'edge-site'
            got = subprocess.run([docker, 'compose', '-f', 'compose.yml', 'config', '--format', 'json'], cwd=folder, env=env,
                                 capture_output=True, text=True, timeout=60)
            if got.returncode == 0:
                svc = json.loads(got.stdout)['services']
                self.assertFalse(any(s.get('ports') for s in svc.values()), 'compose.yml alone publishes nothing')
                got = subprocess.run([docker, 'compose', '-f', 'compose.yml', '-f', 'compose.dns.yml', 'config', '--format', 'json'], cwd=folder,
                                     env=env, capture_output=True, text=True, timeout=60)
                self.assertEqual(got.returncode, 0, got.stderr)
                ports = [p for s in json.loads(got.stdout)['services'].values() for p in s.get('ports') or []]
                self.assertEqual({p['host_ip'] for p in ports}, {'192.168.1.2'})
                self.assertEqual(sorted((p['published'], p['protocol']) for p in ports),
                                 [('53', 'tcp'), ('53', 'udp'), ('853', 'tcp'), ('8853', 'tcp')])

    def test_the_python_compose_refuses_every_address_and_the_internet(self):
        text = composefiles.site_compose('', 'r/site:1', dns_bind='192.168.1.2')
        self.assertIn('"192.168.1.2:53:10053/udp"', text)
        self.assertIn('it publishes its LAN DNS on 192.168.1.2 only', text)
        self.assertNotIn('ports:', composefiles.site_compose('', 'r/site:1'))
        for bad in ('0.0.0.0', '127.0.0.1', '203.0.113.5', '100.64.0.1', 'nas.lan'):
            with self.subTest(bad), self.assertRaises(ValueError):
                composefiles.site_dns_ports(bad)
        with self.assertRaises(ValueError):
            composefiles.site_dns_ports('192.168.1.2', 853)


@unittest.skipUnless(shutil.which('bash'), 'needs bash')
class Step(unittest.TestCase):
    def test_the_hosts_script_writes_the_same_compose_file(self):
        from storageforge_index import steps_edge
        for bind, port in (('', 8853), ('192.168.1.2', 8853), ('10.0.0.5', 443)):
            script = 'set -u\n' + steps_edge.BASH + f"\nedge_site_compose '' 'r/site:1' '/etc/storageforge-edge-site/token' '{bind}' '{port}'\n"
            got = subprocess.run([shutil.which('bash'), '-c', script], capture_output=True, text=True, timeout=30)
            self.assertEqual(got.returncode, 0, got.stderr)
            self.assertEqual(got.stdout, composefiles.site_compose('', 'r/site:1', dns_bind=bind, doh_port=port), bind)

    def test_dns_check_says_a_listener_in_the_way(self):
        from storageforge_index import steps_edge
        said = []
        say = lambda level, text: said.append((level, text))  # noqa: E731
        steps_edge.dns_check(None, {'name': 'nas'}, {'dns_bind': '8.8.8.8'}, say)
        self.assertEqual(said[0][0], 'crit')
        said.clear()
        reading = {'listeners': [{'proto': 'udp', 'port': 53, 'addr': '0.0.0.0'}]}
        with mock.patch('storageforge_index.netfacts.reading', return_value=reading, create=True):
            steps_edge.dns_check(object(), {'name': 'nas'}, {'dns_bind': '192.168.1.2'}, say)
        self.assertIn('crit', [lvl for lvl, _ in said], 'a resolver on every address holds 53')
        said.clear()
        with mock.patch('storageforge_index.netfacts.reading', return_value={'listeners': [{'proto': 'udp', 'port': 53, 'addr': '127.0.0.53'}]},
                        create=True):
            steps_edge.dns_check(object(), {'name': 'nas'}, {'dns_bind': '192.168.1.2'}, say)
        self.assertNotIn('crit', [lvl for lvl, _ in said], 'systemd-resolved\'s stub is not on the address')

    def test_dns_check_takes_its_own_listeners_when_the_doh_port_changes(self):
        from storageforge_index import steps_edge
        own = [{'proto': pr, 'port': po, 'addr': '192.168.1.5'} for pr, po in (('udp', 53), ('tcp', 53), ('tcp', 853), ('tcp', 8853))]
        for listeners, why in ((own, 'a new DoH port'), (own[1:], 'a reading that missed one')):
            said = []
            with mock.patch('storageforge_index.netfacts.reading', return_value={'listeners': listeners}, create=True):
                steps_edge.dns_check(object(), {'name': 'nas'}, {'dns_bind': '192.168.1.5', 'doh_port': 9443}, lambda lvl, t: said.append((lvl, t)))
            with self.subTest(why):
                self.assertNotIn('crit', [lvl for lvl, _ in said], said)
                self.assertIn('this connector\'s own', ' '.join(t for _, t in said))
        said = []
        other = [{'proto': 'udp', 'port': 53, 'addr': '192.168.1.5'}, {'proto': 'tcp', 'port': 53, 'addr': '192.168.1.5'}]
        with mock.patch('storageforge_index.netfacts.reading', return_value={'listeners': other}, create=True):
            steps_edge.dns_check(object(), {'name': 'nas'}, {'dns_bind': '192.168.1.5'}, lambda lvl, t: said.append((lvl, t)))
        self.assertIn('crit', [lvl for lvl, _ in said], 'a resolver of the host on the address, with no 853: not this connector')


if __name__ == '__main__':
    unittest.main()
