"""Remote devices (phase 6a, edgedevices.py): the .conf and its QR code, the client network's addresses, the plans that add and revoke
a device and what they keep and audit, the exit's bundle and its side (the client interface, the DNS), device and user rules, the
firewall that lets a device reach the proxy only, monitoring, the crypto inventory, and that nothing a device sees names a product."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import ipaddress
import json
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

from test_edge_sites import ALL, SiteCase

from storageforge_edge import clientdns, compile_nginx as cn, edgedevices as ed, edgeexits, edgenet, edgevisitors, exit as ex, inventory, \
    monitor, plans
from storageforge_index import accessrules

KEY = re.compile(r'[A-Za-z0-9+/]{43}=')


def device_key() -> str:
    return ed.make_keypair()[1]


class Conf(unittest.TestCase):
    ARGS = dict(address='172.29.160.2', dns='172.29.160.1', exit_public='E' * 43 + '=', psk='P' * 43 + '=', endpoint='203.0.113.7:51821')

    def test_a_split_tunnel_with_the_exits_dns_and_a_preshared_key(self):
        text = ed.conf_text(**self.ARGS, private_key='K' * 43 + '=')
        self.assertIn('PrivateKey = ' + 'K' * 43 + '=', text)
        self.assertIn('Address = 172.29.160.2/32', text)
        self.assertIn('DNS = 172.29.160.1, edge.internal', text)
        self.assertIn('PresharedKey = ' + 'P' * 43 + '=', text)
        self.assertIn('Endpoint = 203.0.113.7:51821', text)
        self.assertIn('PersistentKeepalive = 25', text)
        allowed = re.findall(r'^AllowedIPs = (.*)$', text, re.M)
        self.assertEqual(allowed, ['172.29.160.1/32'], 'the exit\'s one client address: never 0.0.0.0/0, never a LAN')

    def test_a_pasted_key_leaves_the_private_key_to_the_device(self):
        pub = device_key()
        text = ed.conf_text(**self.ARGS, public_key=pub)
        self.assertNotRegex(text, r'^PrivateKey', 'the line is a comment: the device has its own')
        self.assertIn(pub, text)

    def test_the_qr_code_holds_a_made_conf_and_names_no_product(self):
        text = ed.conf_text(**self.ARGS, private_key=ed.make_keypair()[0])
        svg = ed.qr_svg(text)
        self.assertTrue(svg.startswith('<svg'))
        for what in (text, svg, ed.filename('alex-phone')):
            self.assertNotRegex(what.lower(), r'storage ?forge|sf ?edge|sfproxy', 'white-label: nothing a device sees names a product')

    def test_the_file_name_is_a_valid_tunnel_name(self):
        self.assertEqual(ed.filename('alex-phone'), 'alex-phone.conf')
        self.assertLessEqual(len(ed.filename('a-very-long-device-name-indeed')) - len('.conf'), 15)
        self.assertFalse(ed.filename('abcdefghijklmn-x').removesuffix('.conf').endswith('-'))

    def test_a_made_key_pair_is_a_wireguard_one(self):
        private, public = ed.make_keypair()
        self.assertRegex(private, KEY)
        self.assertRegex(public, KEY)
        self.assertNotEqual(private, public)


class Network(unittest.TestCase):
    def setUp(self):
        self.net = {'range': '172.29.160.0/20', 'port': 51821, 'exits': {}, 'retired': {}}

    def test_each_exit_has_its_own_slot_and_interface(self):
        a = ed.slot_of(self.net, 'exit1', create=True)
        b = ed.slot_of(self.net, 'exit2', create=True)
        self.assertNotEqual(a['slot'], b['slot'])
        self.assertRegex(a['iface'], ed.IFACE)
        self.assertEqual(ed.exit_address(self.net, 'exit1'), '172.29.160.1')
        self.assertEqual(ed.exit_address(self.net, 'exit2'), '172.29.161.1')
        self.assertIs(ed.slot_of(self.net, 'exit1', create=True), a, 'kept once made')

    def test_the_client_range_never_meets_the_edge_networks(self):
        with tempfile.TemporaryDirectory():
            pass
        from storageforge_index import sfnet
        edge = edgenet.pick_range([])
        mine = edgenet.pick_range([edge])
        self.assertFalse(ipaddress.ip_network(edge).overlaps(ipaddress.ip_network(mine)))
        self.assertIn(mine, sfnet.CANDIDATES)


class Allocate(SiteCase):
    def test_lowest_free_never_the_exit_nor_a_recently_revoked_one(self):
        with self.e.ctl.connect() as conn:
            net = ed.ensure(conn)
            ed.slot_of(net, 'exit1', create=True)
            first = ed.allocate(conn, net, 'exit1', 1000)
            self.assertTrue(first.endswith('.2'), 'never .0 or the exit\'s .1')
            conn.execute("INSERT INTO edge_devices (name, owner, exit, address, wg_public, psk_json, psk_seal, created_at, created_by) "
                         "VALUES ('a', 'alex', 'exit1', ?, 'k1', '{}', '', 0, 't')", (first,))
            second = ed.allocate(conn, net, 'exit1', 1000)
            self.assertTrue(second.endswith('.3'))
            ed.retire_address(net, 'exit1', second, 1000)
            self.assertTrue(ed.allocate(conn, net, 'exit1', 1000 + 86400).endswith('.4'), 'not again within 14 days')
            self.assertTrue(ed.allocate(conn, net, 'exit1', 1000 + ed.REUSE_AFTER).endswith('.3'), 'after them, it is free')

    def test_the_client_range_is_not_the_edge_networks(self):
        with self.e.ctl.connect() as conn:
            net = ed.ensure(conn)
            edge = edgenet.load(conn)
        self.assertFalse(ipaddress.ip_network(net['range']).overlaps(ipaddress.ip_network(edge['range'])))
        self.assertNotEqual(net['port'], edge['port'])


class DeviceCase(SiteCase):
    def add(self, name='alex-phone', owner='alex', exit_='exit1', **more):
        if 'make' not in more and 'public_key' not in more:
            more['public_key'] = device_key()
        return self.plan('device-add', name=name, owner=owner, exit=exit_, **more)

    def exit_files(self, node='exit1'):
        m = self.files_of(node)
        return {f['path']: f for f in m['files']} if m else {}

    def clients(self, node='exit1'):
        f = self.exit_files(node).get(f'exit/{ed.FILE}')
        return json.loads(f['content']) if f else None

    def dump(self):
        with self.e.ctl.connect() as conn:
            return '\n'.join(conn.iterdump())


class Plans(DeviceCase):
    def test_a_pasted_key_is_added_shown_once_and_reaches_its_exit_at_once(self):
        pub = device_key()
        done = self.add(public_key=pub, groups=['family'])
        shown = done['shown_once']['device']
        self.assertEqual(shown['filename'], 'alex-phone.conf')
        self.assertFalse(shown['private_key_included'])
        self.assertEqual(shown['qr_svg'], '', 'no QR code for a file the device completes itself')
        psk = re.search(r'^PresharedKey = (\S+)$', shown['conf'], re.M)[1]
        self.assertNotIn(psk, self.dump(), 'the preshared key is kept only sealed to the exit')
        self.assertNotIn(psk, json.dumps(done['plan']))
        cfg = self.clients()
        self.assertEqual([p['name'] for p in cfg['peers']], ['alex-phone'], 'the plan published: the exit has it in the same answer')
        self.assertEqual(cfg['peers'][0]['public_key'], pub)
        self.assertEqual(self.exit_files()[f'exit/{ed.FILE}']['mode'], 0o600)
        self.assertIn(('authelia:alice', 'device-add', 'ok'), self.e.audit())
        endpoint = re.search(r'^Endpoint = (\S+)$', shown['conf'], re.M)[1]
        self.assertEqual(endpoint, f'203.0.113.7:{cfg["port"]}', 'the exit\'s public address, on the devices\' own port')

    def test_make_it_for_me_shows_the_private_key_once_and_keeps_only_the_public(self):
        done = self.add(make=True)
        shown = done['shown_once']['device']
        private = re.search(r'^PrivateKey = (\S+)$', shown['conf'], re.M)[1]
        self.assertTrue(shown['private_key_included'])
        self.assertTrue(shown['qr_svg'].startswith('<svg'))
        dump = self.dump()
        self.assertNotIn(private, dump)
        self.assertNotIn(private, json.dumps(done['plan']))
        with self.e.ctl.connect() as conn:
            d = ed.get(conn, 'alex-phone')
            audit = json.dumps([r for r in conn.execute("SELECT detail_json FROM edge_audit WHERE action = 'device-add'")])
        self.assertTrue(d['key_made_here'])
        self.assertIn(d['wg_public'], audit, 'the audit names the public key')
        self.assertNotIn(private, audit)
        self.assertRegex(audit, r'key_made_here\\*":\s*true')

    def test_refused_with_the_reason(self):
        pub = device_key()
        self.add(public_key=pub)
        self.refused('device-add', 'already', name='alex-phone', owner='alex', exit='exit1', public_key=device_key())
        self.refused('device-add', 'in use already', name='alex-laptop', owner='alex', exit='exit1', public_key=pub)
        self.refused('device-add', '44 characters', name='alex-tab', owner='alex', exit='exit1', public_key='nope')
        self.refused('device-add', 'not both', name='alex-tab', owner='alex', exit='exit1', public_key=device_key(), make=True)
        self.refused('device-add', 'not an enrolled exit', name='alex-tab', owner='alex', exit='nowhere', public_key=device_key())
        self.refused('device-add', 'node\'s name', name='exit2', owner='alex', exit='exit1', public_key=device_key())
        self.refused('device-add', 'sign-in name', name='alex-tab', owner='Alex Smith', exit='exit1', public_key=device_key())

    def test_revoke_takes_it_off_the_exit_at_the_next_bundle_and_keeps_its_address_aside(self):
        self.add()
        self.add(name='alex-laptop')
        addr = next(p['address'] for p in self.clients()['peers'] if p['name'] == 'alex-phone')
        done = self.plan('device-revoke', name='alex-phone')
        self.assertTrue(done['published'])
        self.assertEqual([p['name'] for p in self.clients()['peers']], ['alex-laptop'])
        self.assertIn(('authelia:alice', 'device-revoke', 'ok'), self.e.audit())
        with self.e.ctl.connect() as conn:
            self.assertIsNone(ed.get(conn, 'alex-phone'))
            self.assertIn(addr, ed.load(conn)['retired']['exit1'])
        self.refused('device-revoke', 'no device', name='alex-phone')

    def test_a_plan_shows_the_device_and_never_a_secret(self):
        with self.e.ctl.connect() as conn:
            p = plans.make(self.e.ctl, conn, 'device-add', {'name': 'alex-phone', 'owner': 'alex', 'exit': 'exit1', 'make': True},
                           'authelia:alice', ALL)
        after = p['changes'][0]['after']
        self.assertEqual(p['changes'][0]['object'], 'device:alex-phone')
        self.assertIn('never kept', after['key'])
        self.assertIn('deny by default', after['reaches'])
        self.assertEqual(plans.PERMISSION['device-add'], 'change')

    def test_viewers_see_devices_and_may_not_plan_them(self):
        self.add()
        data = self.e.browser('vera', 'viewer').get('/api/devices').get_json()
        self.assertEqual(data['people'][0]['owner'], 'alex')
        self.assertEqual(data['people'][0]['devices'][0]['name'], 'alex-phone')
        self.assertNotIn('psk', json.dumps(data))
        with self.e.ctl.connect() as conn, self.assertRaisesRegex(plans.PlanError, 'may not'):
            plans.make(self.e.ctl, conn, 'device-revoke', {'name': 'alex-phone'}, 'authelia:vera', ('view',))


class Private(DeviceCase):
    def test_a_private_resource_is_named_under_edge_internal_and_served_on_the_client_address_only(self):
        self.add()
        self.plan('resource-add', name='nas', audience='private', protocol='http')
        self.plan('resource-exit', name='nas', exit='exit1')
        self.plan('rules-set', resource='nas', rules=[{'action': 'allow', 'match': {'user': ['alex']}}])
        files = self.exit_files()
        conf = files['exit/http/nas.conf']['content']
        addr = self.clients()['address']
        self.assertIn(f'listen {addr}:443 ssl;', conf)
        self.assertIn(f'listen {addr}:80;', conf)
        self.assertIn('server_name nas.edge.internal;', conf)
        self.assertNotRegex(conf, r'listen 443 ssl;|listen 80;', 'never on the public listeners')
        self.assertIn('nas.edge.internal', self.clients()['names'])
        certs = json.loads(files['exit/certs.json']['content'])['domains']
        self.assertIn({'domain': 'nas.edge.internal', 'role': 'private', 'private': True}, certs)
        self.assertNotIn('nas.edge.internal', [d['domain'] for d in certs if not d.get('private')], 'no authority is asked for it')
        fw = json.loads(files['exit/firewall.json']['content'])
        self.assertEqual(fw['clients']['address'], addr)

    def test_a_public_domain_is_never_under_edge_internal_and_53_is_the_dns(self):
        self.refused('resource-add', 'name space', name='x', domain='x.edge.internal')
        self.refused('resource-add', 'no public domain', name='y', domain='y.example.org', audience='private')
        self.refused('resource-add', 'DNS', name='dns', audience='private', protocol='udp', port=53)
        self.refused('resource-add', 'audience', name='z', domain='z.example.org', audience='friends')

    def test_a_private_tcp_resource_is_guarded_to_the_client_network_and_not_opened_publicly(self):
        self.add()
        self.plan('resource-add', name='git', audience='private', protocol='tcp', port=2222)
        self.plan('resource-exit', name='git', exit='exit1')
        self.plan('rules-set', resource='git', rules=[{'action': 'allow', 'match': {'device': ['alex-phone']}}])
        files = self.exit_files()
        conf = files['exit/stream/git.conf']['content']
        self.assertIn('$sfe_git_client', conf)
        fw = json.loads(files['exit/firewall.json']['content'])
        self.assertNotIn(['tcp', 2222], fw['stream'], 'a private port is not opened to the internet')
        self.assertEqual(fw['clients']['tcp'], [2222])

    def test_public_and_both(self):
        self.plan('resource-change', name='files', audience='both')
        with self.e.ctl.connect() as conn:
            self.assertEqual(edgeexits.resource_row(conn, 'files')['audience'], 'both')
        self.refused('resource-change', 'remove the resource', name='files', audience='private')


class Rules(unittest.TestCase):
    def test_device_and_user_are_for_the_edge_and_refused_on_the_storage_network(self):
        r = accessrules.validate({'action': 'allow', 'match': {'device': ['alex-phone', 'group:family']}}, 'http')
        self.assertEqual(r['match']['device'], ['alex-phone', 'group:family'])
        accessrules.validate({'action': 'allow', 'match': {'user': ['alex']}}, 'http')
        for m in ({'device': ['alex-phone']}, {'user': ['alex']}):
            with self.assertRaisesRegex(accessrules.AccessError, 'storage network'):
                accessrules.validate({'action': 'allow', 'match': {'source': ['10.0.0.0/8'], **m}}, 'sfnet')
        with self.assertRaises(accessrules.AccessError):
            accessrules.validate({'action': 'allow', 'match': {'device': ['Not A Name']}}, 'http')

    def test_matching_by_device_group_and_owner(self):
        phone = {'device': 'alex-phone', 'device_groups': ['family'], 'device_owner': 'alex'}
        stranger = {'source': '203.0.113.9'}
        for match, want in ((['alex-phone'], True), (['group:family'], True), (['bob-laptop'], False)):
            rule = accessrules.validate({'action': 'allow', 'match': {'device': match}}, 'http')
            self.assertEqual(accessrules.matches(rule, phone), want, match)
            self.assertFalse(accessrules.matches(rule, stranger), 'from the internet, a device rule never matches')
        rule = accessrules.validate({'action': 'allow', 'match': {'user': ['alex']}}, 'http')
        self.assertTrue(accessrules.matches(rule, phone))
        self.assertFalse(accessrules.matches(rule, {'device': 'bob-laptop', 'device_owner': 'bob'}))
        self.assertFalse(accessrules.matches(rule, {'user': 'alex'}), 'a signed-in alex on the internet is not alex\'s device')

    def test_they_compile_to_the_devices_addresses(self):
        clients = {'alex-phone': {'address': '172.29.160.2', 'owner': 'alex', 'groups': ['family']},
                   'bob-laptop': {'address': '172.29.160.3', 'owner': 'bob', 'groups': []}}
        text = cn.rule_blocks('nas', [{'action': 'allow', 'match': {'device': ['group:family']}},
                                      {'action': 'allow', 'match': {'user': ['bob']}}], {}, clients=clients)
        self.assertIn('172.29.160.2', text)
        self.assertIn('172.29.160.3', text)
        none = cn.rule_blocks('nas', [{'action': 'allow', 'match': {'device': ['nobody']}}], {}, clients=clients)
        self.assertNotIn('172.29.160.', none, 'a device that is not there matches no address')


class ExitSide(DeviceCase):
    """The exit's half, with the node's own keys and a recorded stand-in for ip and wg."""

    def setUp(self):
        super().setUp()
        self.calls, self.links = [], set()
        self.add()
        self.state = self.e.root / 'node-exit1'
        self.text = self.exit_files()[f'exit/{ed.FILE}']['content']

    def fake(self, argv, cwd, env):
        self.calls.append(argv)
        if argv[:3] == ['ip', 'link', 'show']:
            return (0, '') if argv[-1] in self.links else (1, 'does not exist')
        if argv[:3] == ['ip', 'link', 'add']:
            self.links.add(argv[4])
        if argv[:3] == ['ip', 'link', 'del']:
            self.links.discard(argv[4])
        if argv[:2] == ['wg', 'syncconf']:
            self.synced = Path(argv[3]).read_text()
        return 0, ''

    def test_the_check_opens_every_preshared_key(self):
        said = ex.check_clients({ed.FILE: self.text}, self.state)
        self.assertIn('each preshared key opens', said)
        bad = json.loads(self.text)
        bad['peers'][0]['psk'] = json.loads(self.text)['peers'][0]['psk'] | {'ct': 'AAAA'}
        with self.assertRaises(ex.ExitError):
            ex.check_clients({ed.FILE: json.dumps(bad)}, self.state)
        worse = json.loads(self.text)
        worse['peers'][0]['address'] = '10.0.0.5'
        with self.assertRaisesRegex(ex.ExitError, 'client range'):
            ex.check_clients({ed.FILE: json.dumps(worse)}, self.state)

    def test_apply_brings_the_interface_up_with_each_preshared_key_and_revoke_takes_the_peer_off(self):
        ok, said = ed.apply(self.text, None, self.state, 'exit1', self.fake)
        self.assertTrue(ok, said)
        cfg = json.loads(self.text)
        self.assertIn(cfg['iface'], self.links)
        self.assertIn(['ip', 'address', 'replace', f'{cfg["address"]}/24', 'dev', cfg['iface']], self.calls)
        self.assertEqual(self.synced.count('[Peer]'), 1)
        self.assertRegex(self.synced, r'PresharedKey = [A-Za-z0-9+/]{43}=')
        self.assertIn(f'AllowedIPs = {cfg["peers"][0]["address"]}/32', self.synced)
        self.assertEqual(list((self.state / 'run').glob('*.conf')), [], 'the file with the keys is gone once read')
        self.plan('device-revoke', name='alex-phone')
        after = self.exit_files()[f'exit/{ed.FILE}']['content']
        ok, said = ed.apply(after, self.text, self.state, 'exit1', self.fake)
        self.assertTrue(ok, said)
        self.assertNotIn('[Peer]', self.synced, 'the revoked device has no peer: its handshakes fail')

    def test_a_failure_puts_the_old_one_back(self):
        ed.apply(self.text, None, self.state, 'exit1', self.fake)
        self.add(name='alex-laptop')
        new = self.exit_files()[f'exit/{ed.FILE}']['content']
        real = self.fake

        def failing(argv, cwd, env):
            if argv[:3] == ['ip', 'address', 'replace'] and not getattr(self, 'failed', False):
                self.failed = True
                return 2, 'no'
            return real(argv, cwd, env)
        ok, said = ed.apply(new, self.text, self.state, 'exit1', failing)
        self.assertFalse(ok)
        self.assertIn('previous one is back', said)
        self.assertEqual(self.synced.count('[Peer]'), 1)

    def test_the_status_names_each_device_and_the_controller_keeps_it(self):
        pub = json.loads(self.text)['peers'][0]['public_key']
        with self.e.ctl.connect() as conn:
            n = ed.take_status(conn, 'exit1', {'devices': [{'peer': pub, 'at': 1_700_000_000, 'rx': 10, 'tx': 20}]})
            self.assertEqual(n, 1)
            ed.take_status(conn, 'exit2', {'devices': [{'peer': pub, 'at': 1_800_000_000}]})
            d = ed.get(conn, 'alex-phone')
        self.assertEqual(d['last_handshake'], 1_700_000_000, 'another exit cannot speak for it')
        self.assertEqual((d['rx_bytes'], d['tx_bytes']), (10, 20))


class Dns(unittest.TestCase):
    def setUp(self):
        self.r = clientdns.Resolver(servers=['127.0.0.1'])
        self.port = self.free_port()
        said = self.r.sync({'address': '127.0.0.1', 'range': '127.0.0.0/8', 'names': {'nas.edge.internal': '172.29.160.1'}}, self.port)
        self.assertIn('answers', said)
        self.addCleanup(self.r.stop)

    @staticmethod
    def free_port():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(('127.0.0.1', 0))
            return s.getsockname()[1]

    @staticmethod
    def query(name, qtype=1, ident=0x1234):
        q = b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\0'
        return struct.pack('!6H', ident, 0x0100, 1, 0, 0, 0) + q + struct.pack('!HH', qtype, 1)

    def ask(self, packet, tcp=False):
        if tcp:
            with socket.create_connection(('127.0.0.1', self.port), timeout=5) as s:
                s.sendall(struct.pack('!H', len(packet)) + packet)
                n = struct.unpack('!H', s.recv(2))[0]
                return s.recv(n)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.sendto(packet, ('127.0.0.1', self.port))
            return s.recv(4096)

    def test_its_own_names_over_udp_and_tcp(self):
        for tcp in (False, True):
            got = self.ask(self.query('nas.edge.internal'), tcp)
            ident, flags, qd, an = struct.unpack('!4H', got[:8])
            self.assertEqual((ident, flags & 0xF, an), (0x1234, 0, 1))
            self.assertTrue(flags & 0x0400, 'authoritative')
            self.assertEqual(socket.inet_ntoa(got[-4:]), '172.29.160.1')

    def test_a_name_it_does_not_serve_is_nxdomain_and_another_type_is_empty(self):
        got = self.ask(self.query('other.edge.internal'))
        self.assertEqual(struct.unpack('!H', got[2:4])[0] & 0xF, clientdns.NXDOMAIN)
        got = self.ask(self.query('nas.edge.internal', qtype=28))
        self.assertEqual(struct.unpack('!4H', got[:8])[3], 0)
        self.assertEqual(struct.unpack('!H', got[2:4])[0] & 0xF, clientdns.NOERROR)

    def test_other_names_go_to_the_exits_resolver_and_come_back_as_they_were(self):
        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up.bind(('127.0.0.1', 0))
        self.addCleanup(up.close)
        old = clientdns.UPSTREAM_PORT
        clientdns.UPSTREAM_PORT = up.getsockname()[1]
        self.addCleanup(setattr, clientdns, 'UPSTREAM_PORT', old)

        def upstream():
            data, src = up.recvfrom(4096)
            up.sendto(data[:2] + struct.pack('!H', 0x8180) + data[4:6] + struct.pack('!3H', 1, 0, 0) + data[12:]
                      + b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + socket.inet_aton('192.0.2.80'), src)
        threading.Thread(target=upstream, daemon=True).start()
        got = self.ask(self.query('example.org', ident=0x4321))
        self.assertEqual(struct.unpack('!H', got[:2])[0], 0x4321, 'the device\'s own id comes back')
        self.assertEqual(socket.inet_ntoa(got[-4:]), '192.0.2.80')

    def test_garbage_gets_nothing(self):
        self.assertIsNone(clientdns.parse(b'\x00' * 5))
        self.assertIsNone(clientdns.parse(struct.pack('!6H', 1, 0x8000, 1, 0, 0, 0) + b'\0\0\1\0\1'), 'a response is not a question')

    def test_only_the_client_network_is_answered(self):
        self.r.range = ipaddress.ip_network('10.0.0.0/8')
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.5)
            s.sendto(self.query('nas.edge.internal'), ('127.0.0.1', self.port))
            with self.assertRaises(socket.timeout):
                s.recv(4096)


def nft_namespace() -> bool:
    try:
        return subprocess.run(['unshare', '-rn', 'nft', 'list', 'tables'], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class Firewall(unittest.TestCase):
    CLIENTS = {'iface': 'sfc-0123abcd', 'address': '172.29.160.1', 'range': '172.29.160.0/20', 'port': 51821, 'tcp': [2222], 'udp': [5353]}

    def ruleset(self):
        return cn.nft_ruleset({'iface': 'sfe-0123abcd', 'wg_port': 51820, 'gate': None, 'stream': [], 'targets': [['172.22.208.2', 20000]],
                               'controller': [], 'clients': self.CLIENTS})

    def test_a_device_reaches_the_proxy_and_its_dns_and_nothing_through_the_exit(self):
        text = self.ruleset()
        self.assertIn('iifname "sfc-0123abcd" ip daddr != 172.29.160.1', text, 'anything not for the exit\'s client address is dropped')
        self.assertIn('device_egress', text)
        self.assertIn('edge-exit device egress: ', text, 'and logged')
        self.assertIn('oifname "sfc-0123abcd"', text, 'the exit opens nothing towards a device')
        self.assertRegex(text, r'udp dport 51821 .*accept|udp dport \{[^}]*51821')
        for port in ('53', '80', '443', '2222'):
            self.assertRegex(text, rf'tcp dport \{{[^}}]*\b{port}\b|tcp dport {port}\b')

    @unittest.skipUnless(nft_namespace(), 'needs nft and unprivileged network namespaces')
    def test_nft_takes_it_and_loads_it_in_a_namespace_of_our_own(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, 'fw.nft').write_text(self.ruleset())
            p = subprocess.run(['unshare', '-rn', 'bash', '-ec', f'nft -c -f {d}/fw.nft; nft -f {d}/fw.nft; nft list table inet {cn.TABLE}'],
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('device_egress', p.stdout)

    @unittest.skipUnless(nft_namespace(), 'needs nft and unprivileged network namespaces')
    def test_a_device_packet_to_the_internet_is_dropped_and_counted_and_the_proxy_is_reached(self):
        """The exit's namespace and a "device" namespace inside it, joined by a veth named as the client interface: a ping to the
        exit's client address is answered; one to an internet address through the exit is dropped and counted (device_egress); a
        port the exit does not serve devices is dropped and counted (dropped_devices)."""
        count = (f'nft -j list counter inet {cn.TABLE} device_egress | grep -o \'"packets": [0-9]*\'; '
                 f'nft -j list counter inet {cn.TABLE} dropped_devices | grep -o \'"packets": [0-9]*\'')
        with tempfile.TemporaryDirectory() as d:
            Path(d, 'fw.nft').write_text(self.ruleset())
            script = f"""
set -e
nft -f {d}/fw.nft
ip link add sfc-0123abcd type veth peer name dev0
ip address add 172.29.160.1/24 dev sfc-0123abcd
ip link set sfc-0123abcd up
ip link set lo up
unshare -n sleep 30 & pid=$!
sleep 0.5
ip link set dev0 netns $pid
inside() {{ nsenter -t $pid -n --preserve-credentials "$@"; }}
inside bash -c 'ip link set lo up; ip address add 172.29.160.2/24 dev dev0; ip link set dev0 up; ip route add default via 172.29.160.1'
echo BEFORE; {count}
inside ping -c1 -W2 172.29.160.1 >/dev/null && echo EXIT-ANSWERS
inside ping -c1 -W1 198.51.100.1 >/dev/null || echo INTERNET-NOT-REACHED
inside bash -c 'echo x > /dev/udp/172.29.160.1/9999' || true
sleep 0.2
echo AFTER; {count}
kill $pid
"""
            p = subprocess.run(['unshare', '-rn', 'bash', '-c', script], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertIn('EXIT-ANSWERS', p.stdout)
        self.assertIn('INTERNET-NOT-REACHED', p.stdout)
        before, after = p.stdout.split('AFTER')
        nums = lambda text: [int(x) for x in re.findall(r'"packets": ([0-9]+)', text)]       # noqa: E731
        (eg0, dd0), (eg1, dd1) = nums(before), nums(after)
        self.assertGreater(eg1, eg0, 'the ping to the internet was dropped by the egress rule')
        self.assertGreater(dd1, dd0, 'a port the exit does not serve devices is dropped')


class Monitoring(DeviceCase):
    def test_a_device_not_seen_for_days_is_a_finding_and_its_hits_are_counted(self):
        self.add()
        now = int(time.time())
        with self.e.ctl.connect() as conn:
            conn.execute('UPDATE edge_devices SET created_at = ?', (now - 100 * 86400,))
            alerts = {a['key']: a for a in monitor.evaluate(conn, now)}
            self.assertIn('device-unseen:alex-phone', alerts)
            self.assertIn('since it was added', alerts['device-unseen:alex-phone']['text'])
            conn.execute('UPDATE edge_devices SET last_handshake = ?', (now - 3600,))
            self.assertNotIn('device-unseen:alex-phone', {a['key'] for a in monitor.evaluate(conn, now)})
            addr = ed.get(conn, 'alex-phone')['address']
            edgevisitors.ingest(conn, 'exit1', {'lines': {'access': [
                {'resource': 'files', 'client': addr, 'time': now, 'status': 200, 'verdict': 'allow', 'bytes_in': 10, 'bytes_out': 99},
                {'resource': 'files', 'client': addr, 'time': now, 'status': 403, 'verdict': 'deny'},
                {'resource': 'files', 'client': '203.0.113.9', 'time': now, 'status': 200, 'verdict': 'allow'}]}}, now)
            hits = ed.hits(conn, 'alex-phone')
            self.assertEqual(len(hits), 1)
            self.assertEqual((hits[0]['resource'], hits[0]['requests'], hits[0]['denied'], hits[0]['bytes_out']), ('files', 2, 1, 99))
            edgevisitors.prune(conn, now + 15 * 86400)
            self.assertEqual(ed.hits(conn, 'alex-phone'), [], 'kept 14 days, as the visitors')

    def test_the_threshold_is_a_setting_with_limits(self):
        self.assertEqual(monitor.THRESHOLDS['device_unseen_days'], 90)
        with self.assertRaises(monitor.MonitorError):
            monitor.check_settings({'thresholds': {'device_unseen_days': 0}})

    def test_health_names_each_devices_handshake(self):
        self.add()
        now = int(time.time())
        with self.e.ctl.connect() as conn:
            pub = ed.get(conn, 'alex-phone')['wg_public']
            conn.execute("UPDATE edge_nodes SET status_json = ? WHERE name = 'exit1'",
                         (json.dumps({'at': now, 'devices': [{'peer': pub, 'at': now - 30}]}),))
            h = {n['name']: n for n in monitor.health(conn, now)}
        self.assertEqual(h['exit1']['devices'], [{'device': 'alex-phone', 'at': now - 30, 'age': 30}])


class Inventory(DeviceCase):
    def rows(self):
        with self.e.ctl.connect() as conn:
            return {r['id']: r for r in inventory.inventory(self.e.ctl, conn)['rows']}

    def test_device_keys_are_a_recorded_exception_with_a_preshared_key_and_made_keys_are_recorded(self):
        r = self.rows()
        self.assertEqual(r['wireguard-device-keys']['status'], 'classical-exception')
        self.assertEqual(r['device-psk']['status'], 'pq')
        self.assertEqual(r['device-key-made-here']['status'], 'pq', 'none made here yet')
        self.add(make=True)
        r = self.rows()
        self.assertEqual(r['device-key-made-here']['status'], 'classical-exception')
        self.assertIn('never stored', r['device-key-made-here']['detail'])


class Selftest(unittest.TestCase):
    def test_the_sample_set_has_a_private_resource_and_devices(self):
        files = ex.sample_set()
        cfg = ed.parse_clients(files[ed.FILE])
        self.assertIn('nas.edge.internal', cfg['names'])
        self.assertIn('listen 172.29.160.1:443 ssl;', files['http/nas.conf'])
        self.assertIn('$sfe_git_client', files['stream/git.conf'])


if __name__ == '__main__':
    unittest.main()
