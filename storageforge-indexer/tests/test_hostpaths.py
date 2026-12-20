"""Host paths (hostpaths.py): every address one machine answers SSH at, tried in order, and the one way a connection to a host is made.

What must hold: a path is used only after a login there proved the host key pinned for the host's own address; the storage network
comes first, then the operator's order or LAN, Tailscale, other; a path that just failed waits at the end; the next path is tried only
when the connection itself failed, never after a host key or login refusal and never once a command ran; a host that requires the
storage network takes nothing else; and every SSH caller of a scanned host goes through open_transport.

RealSsh makes real connections: two addresses in 127.0.0.0/8, the host's own with nothing listening, and a second where a real sshd
holds the pinned key (or, in the last test, another key).
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import getpass
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import dbfactory
from storageforge_index import hostpaths, remote, users, vault
from storageforge_index.db import HostIdentityError
from storageforge_index.remote import RemoteError

SRC = Path(__file__).resolve().parent.parent / 'storageforge_index'
SSHD = shutil.which('sshd') or '/usr/sbin/sshd'
SECRET = b'host-paths-test-vault-secret-at-least-32-bytes'
REFUSED = 'ssh scan@10.0.0.5: ssh: connect to host 10.0.0.5 port 22: Connection refused'
TIMEOUT = 'ssh scan@10.0.0.5: ssh: connect to host 10.0.0.5 port 22: Connection timed out'
HOSTKEY = ('ssh scan@10.0.0.5: Host key for [10.0.0.5]:22 has changed and you have requested strict checking. '
           'Offending ED25519 key in /data/ssh/known_hosts:3 Host key verification failed.')
AUTH = 'ssh scan@10.0.0.5: scan@10.0.0.5: Permission denied (publickey).'


def P(kind, address, **kw):
    return hostpaths.Path(kind, kind, address, 22, **kw)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        self.addCleanup(setattr, remote, 'PATH_OF', remote.PATH_OF)
        remote.PATH_OF = None

    def host(self, name='nas', address='10.0.0.5', port=22, keys=('SHA256:one',)):
        return self.conn.scalar('INSERT INTO hosts (hostname, ssh_host, ssh_port, host_keys) VALUES (:n, :a, :p, :k) RETURNING host_id',
                                {'n': name, 'a': address, 'p': port, 'k': json.dumps(list(keys)) if keys else None})

    def path(self, hid, address, kind='tailscale', verified=1, port=22, position=None):
        self.conn.execute("""INSERT INTO host_paths (host_id, address, port, kind, label, source, verified, position)
                             VALUES (:h, :a, :p, :k, :l, 'learned', :v, :o)""",
                          {'h': hid, 'a': address, 'p': port, 'k': kind, 'l': hostpaths.classify(address)[1], 'v': verified, 'o': position})


class Order(unittest.TestCase):
    def test_the_storage_network_then_lan_then_tailscale_then_others(self):
        got = hostpaths.ordered([P('other', 'x'), P('tailscale', '100.64.0.2'), P('lan', '10.0.0.5', canonical=True), P('sfnet', '10.203.0.1')])
        self.assertEqual([p.kind for p in got], ['sfnet', 'lan', 'tailscale', 'other'])

    def test_the_operator_order_comes_before_the_default(self):
        got = hostpaths.ordered([P('lan', '10.0.0.5', canonical=True), P('tailscale', '100.64.0.2', position=1), P('other', 'x', position=2), P('sfnet', 's')])
        self.assertEqual([p.address for p in got], ['s', '100.64.0.2', 'x', '10.0.0.5'], 'the storage network stays first')

    def test_within_a_kind_the_one_that_worked_last_comes_first(self):
        got = hostpaths.ordered([P('lan', 'a', last_ok_at=10), P('lan', 'b', last_ok_at=20)])
        self.assertEqual([p.address for p in got], ['b', 'a'])

    def test_a_path_that_worked_last_comes_before_the_own_address_that_did_not(self):
        got = hostpaths.ordered([P('lan', '10.0.0.10', canonical=True, last_ok_at=1000, cool_until=5600), P('lan', '10.0.0.20', last_ok_at=5000)], now=6000)
        self.assertEqual([p.address for p in got], ['10.0.0.20', '10.0.0.10'])
        tie = hostpaths.ordered([P('lan', '10.0.0.20'), P('lan', '10.0.0.10', canonical=True)])
        self.assertEqual([p.address for p in tie], ['10.0.0.10', '10.0.0.20'], 'the own address breaks a tie')

    def test_a_path_that_just_failed_waits_at_the_end_for_its_cooling_time(self):
        now = 1000
        paths = [P('sfnet', 's', cool_until=now + hostpaths.COOL), P('lan', 'a'), P('tailscale', 't')]
        self.assertEqual([p.address for p in hostpaths.ordered(paths, now)], ['a', 't', 's'])
        self.assertEqual([p.address for p in hostpaths.ordered(paths, now + hostpaths.COOL + 1)], ['s', 'a', 't'], 'and comes back after it')

    def test_addresses_are_named_by_their_network(self):
        self.assertEqual(hostpaths.classify('100.101.2.3'), ('tailscale', 'Tailscale'))
        self.assertEqual(hostpaths.classify('fd7a:115c:a1e0::12'), ('tailscale', 'Tailscale'))
        self.assertEqual(hostpaths.classify('192.168.1.5'), ('lan', 'LAN'))
        self.assertEqual(hostpaths.classify('1.1.1.1')[0], 'other')
        self.assertEqual(hostpaths.classify('100.80.0.4', 'wt0'), ('other', 'NetBird'), 'the interface says whose it is')
        self.assertEqual(hostpaths.classify('nas.example.org')[0], 'other')

    def test_what_ssh_said_decides_whether_the_next_path_is_tried(self):
        from storageforge_index.pqpolicy import NoPQKex
        self.assertEqual([hostpaths.failure_kind(RemoteError(x)) for x in (REFUSED, TIMEOUT, HOSTKEY, AUTH)], ['connect', 'connect', 'hostkey', 'auth'])
        self.assertEqual(hostpaths.failure_kind(RemoteError('ssh x: No ED25519 host key is known for [10.0.0.5]:22 and you have requested strict checking.')), 'hostkey')
        self.assertEqual(hostpaths.failure_kind(NoPQKex('no post-quantum')), 'kex')
        self.assertEqual(hostpaths.failure_kind(RemoteError('ssh x: Connection closed by 10.0.0.5 port 22')), 'other', 'it could be sshd dropping a login: not tried again')
        self.assertEqual(hostpaths.failure_kind(subprocess.TimeoutExpired('ssh', 5)), 'other', 'a whole command that ran out of time')


class Learn(Base):
    def scan(self, address, keys, port=22):
        inv = SimpleNamespace(hostname='nas', ip=address, os_info='Linux', machine_id='m1', to_json=lambda: '{}')
        t = SimpleNamespace(host=address, user='scan', port=port, local=False)
        return self.db.upsert_host(self.conn, inv, t, keys)

    def test_the_same_pinned_keys_at_another_address_add_a_path_and_keep_the_address_it_is_known_by(self):
        hid = self.host()
        self.assertEqual(self.scan('100.70.1.2', ['SHA256:one']), hid)
        self.assertEqual(self.conn.scalar('SELECT ssh_host FROM hosts WHERE host_id = :h', {'h': hid}), '10.0.0.5')
        rows = self.conn.dicts('SELECT address, port, kind, source, verified FROM host_paths WHERE host_id = :h', {'h': hid})
        self.assertEqual(rows, [{'address': '100.70.1.2', 'port': 22, 'kind': 'tailscale', 'source': 'learned', 'verified': 1}])

    def test_other_keys_at_another_address_are_refused_and_learn_nothing(self):
        hid = self.host()
        with self.assertRaises(HostIdentityError):
            self.scan('100.70.1.2', ['SHA256:two'])
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM host_paths'), 0)
        self.assertEqual(self.conn.scalar('SELECT ssh_host FROM hosts WHERE host_id = :h', {'h': hid}), '10.0.0.5')

    def test_a_scan_at_its_own_address_changes_no_path(self):
        self.host()
        self.scan('10.0.0.5', ['SHA256:one'])
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM host_paths'), 0)

    def test_rekey_forgets_the_paths_with_the_keys(self):
        hid = self.host()
        self.scan('100.70.1.2', ['SHA256:one'])
        self.db.rekey_host(self.conn, 'nas')
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM host_paths WHERE host_id = :h', {'h': hid}), 0)

    def test_interface_addresses_are_offered_and_not_used(self):
        hid = self.host()
        net = {'interfaces': [{'name': 'eth0', 'addresses': [{'ip': '10.0.0.5'}, {'ip': 'fe80::1'}]}, {'name': 'eth1', 'addresses': [{'ip': '192.168.50.5'}]},
                              {'name': 'tailscale0', 'addresses': [{'ip': '100.70.1.2'}]}, {'name': 'docker0', 'addresses': [{'ip': '172.17.0.1'}]},
                              {'name': 'lo', 'addresses': [{'ip': '127.0.0.1'}]}]}
        self.conn.execute('INSERT INTO host_network (host_id, data_json, updated_at) VALUES (:h, :d, 1)', {'h': hid, 'd': json.dumps(net)})
        got = hostpaths.listing(self.conn, 'nas')
        self.assertEqual([(c['address'], c['kind']) for c in got['candidates']], [('192.168.50.5', 'lan'), ('100.70.1.2', 'tailscale')])
        with mock.patch.object(hostpaths, 'known_host_keys', return_value=['SHA256:one']):
            self.assertEqual([p.address for p in hostpaths.plan(self.conn, '10.0.0.5', 22)[1]], ['10.0.0.5'], 'a candidate is never tried')


class Fake:
    """A Transport whose open() answers by the address dialled."""
    answers: dict = {}
    made: list = []

    def __init__(self, host, port=22, via=None, via_port=None, direct=False, **kw):
        self.host, self.port, self.via, self.via_port, self.direct, self.kw = host, port, via, via_port, direct, kw
        self.calls = []
        Fake.made.append(self)

    @property
    def dialled(self):
        return self.via or self.host

    def open(self):
        self.calls.append('open')
        if why := Fake.answers.get(self.dialled):
            raise RemoteError(why)

    def run(self, *a, **k):
        raise AssertionError('the walk runs no command')

    def close(self):
        self.calls.append('close')


class Walk(Base):
    def setUp(self):
        super().setUp()
        Fake.answers, Fake.made = {}, []
        self.hid = self.host()
        self.path(self.hid, '100.70.1.2', 'tailscale')
        self.path(self.hid, '192.168.50.5', 'lan')
        self.path(self.hid, '203.0.113.9', 'other', verified=0)
        pinned = mock.patch.object(hostpaths, 'known_host_keys', return_value=['SHA256:one'])
        pinned.start()
        self.addCleanup(pinned.stop)
        self.audit = mock.Mock()
        self.said = []

    def walk(self, **kw):
        return hostpaths.open_transport(self.conn, Fake, host='10.0.0.5', port=22, what='scan', log=self.said.append, audit=self.audit, actor='tester',
                                        user='scan', **kw)

    def test_the_order_tried_is_own_lan_address_more_lan_then_tailscale_and_never_an_untested_path(self):
        self.assertEqual([p.address for p in hostpaths.plan(self.conn, '10.0.0.5', 22)[1]], ['10.0.0.5', '192.168.50.5', '100.70.1.2'])

    def test_a_refused_connection_moves_on_and_the_next_path_carries_it_with_the_pinned_name(self):
        Fake.answers = {'10.0.0.5': REFUSED, '192.168.50.5': TIMEOUT}
        t = self.walk()
        self.assertEqual((t.host, t.via, t.direct, t.kw['user']), ('10.0.0.5', '100.70.1.2', True, 'scan'), 'checked as 10.0.0.5, dialled at the Tailscale address')
        self.assertEqual([x.dialled for x in Fake.made], ['10.0.0.5', '192.168.50.5', '100.70.1.2'])
        self.assertTrue(all(x.calls == ['open', 'close'] for x in Fake.made[:2]))
        self.assertEqual(len(self.said), 3)
        self.assertIn('trying LAN 192.168.50.5', self.said[0])
        (actor, action, outcome, host, _fp, detail), _ = self.audit.append.call_args
        self.assertEqual((actor, action, outcome, host, detail['used']), ('tester', 'ssh.path.fallback', 'ok', 'nas', 'Tailscale 100.70.1.2'))
        self.assertEqual([x['failure'] for x in detail['tried']], ['connect', 'connect'])
        st = {r['address']: r for r in self.conn.dicts('SELECT address, last_ok_at, last_fail, cool_until, last_used_for FROM host_paths')}
        self.assertTrue(st['10.0.0.5']['cool_until'] > time.time() and st['10.0.0.5']['last_fail'].startswith('connect: '))
        self.assertEqual((bool(st['100.70.1.2']['last_ok_at']), st['100.70.1.2']['last_used_for']), (True, 'scan'))
        self.assertEqual([p.address for p in hostpaths.plan(self.conn, '10.0.0.5', 22)[1]], ['100.70.1.2', '10.0.0.5', '192.168.50.5'],
                         'the two that failed wait at the end')

    def test_a_host_key_that_does_not_match_stops_there(self):
        Fake.answers = {'10.0.0.5': REFUSED, '192.168.50.5': HOSTKEY}
        t = self.walk()
        self.assertEqual([x.dialled for x in Fake.made], ['10.0.0.5', '192.168.50.5', '192.168.50.5'], 'Tailscale is never tried')
        self.assertEqual((t.via, t.calls), ('192.168.50.5', []), 'the caller\'s own command fails there and says why')
        (_a, action, outcome, *_), _ = self.audit.append.call_args
        self.assertEqual((action, outcome), ('ssh.path.fallback', 'failed'))
        self.assertIsNone(self.conn.scalar("SELECT cool_until FROM host_paths WHERE address = '192.168.50.5'"), 'not a network problem: no cooling')

    def test_a_refused_login_stops_there(self):
        Fake.answers = {'10.0.0.5': AUTH}
        t = self.walk()
        self.assertEqual(([x.dialled for x in Fake.made], t.via), (['10.0.0.5', '10.0.0.5'], None))

    def test_every_path_down_gives_the_first_back(self):
        Fake.answers = {a: REFUSED for a in ('10.0.0.5', '192.168.50.5', '100.70.1.2')}
        t = self.walk()
        self.assertEqual((t.via, len(Fake.made)), (None, 4))

    def test_a_command_that_ran_is_never_tried_again(self):
        t = self.walk()
        self.assertEqual(([x.dialled for x in Fake.made], t.calls), (['10.0.0.5'], ['open']), 'one open, no command')

    def test_a_command_that_failed_to_connect_after_it_started_is_not_run_over_another_path(self):
        opened, ran = [], []

        def argv(t, script):
            ran.append((t.via, script))     # ssh failing once the command started, as a dropped link does
            return ['sh', '-c', f'echo "{REFUSED}" >&2; exit 255']
        with mock.patch.object(remote.Transport, 'open', lambda t, timeout=None: opened.append(t.via)), \
                mock.patch.object(remote.Transport, 'argv', argv), mock.patch.object(remote.Transport, 'close', lambda t: None):
            t = hostpaths.open_transport(self.conn, remote.Transport, host='10.0.0.5', port=22, what='scan', user='scan', known_hosts='/dev/null')
            self.assertIs(type(t), remote.Transport, 'what the caller gets runs each command once')
            with self.assertRaises(RemoteError) as e:
                t.run('scan')
        self.assertEqual(hostpaths.failure_kind(e.exception), 'connect')
        self.assertEqual((opened, ran), ([None], [(None, 'scan')]), 'one open, one run, nothing over 192.168.50.5 or Tailscale')

    def test_one_path_is_made_as_before_with_nothing_tried(self):
        self.conn.execute('DELETE FROM host_paths')
        t = self.walk()
        self.assertEqual((t.via, t.calls, t.direct), (None, [], False))

    def test_an_address_no_host_is_known_by_is_itself_alone(self):
        t = hostpaths.open_transport(self.conn, Fake, host='10.9.9.9', port=22, user='x')
        self.assertEqual((t.host, t.via, t.calls), ('10.9.9.9', None, []))

    def test_hosts_behind_one_address_are_told_apart_by_port(self):
        self.conn.execute("UPDATE hosts SET ssh_host = '203.0.113.5', ssh_port = 2201 WHERE host_id = :h", {'h': self.hid})
        self.host('b', '203.0.113.5', port=2202)
        hostpaths.set_require_sfnet(self.conn, 'nas', True)
        with self.assertRaises(hostpaths.NoPath):
            hostpaths.plan(self.conn, '203.0.113.5', 2201)
        remote.PATH_OF = lambda host, port: '10.203.0.2' if port == 2201 else None
        h, paths = hostpaths.plan(self.conn, '203.0.113.5', 2201)
        self.assertEqual((h['hostname'], [(p.kind, p.address) for p in paths]), ('nas', [('sfnet', '10.203.0.2')]))
        t = hostpaths.open_transport(self.conn, Fake, host='203.0.113.5', port=2201, user='x')
        self.assertEqual(t.via, '10.203.0.2')
        self.assertEqual(hostpaths.plan(self.conn, '203.0.113.5', 2202)[0]['hostname'], 'b')

    def test_an_address_two_hosts_share_is_refused_when_either_requires_the_storage_network(self):
        self.host('twin', '10.0.0.5')
        h, paths = hostpaths.plan(self.conn, '10.0.0.5', 22)
        self.assertEqual((h, len(paths)), (None, 1))
        asked = []
        remote.PATH_OF = lambda host, port: asked.append((host, port)) or None
        t = hostpaths.open_transport(self.conn, Fake, host='10.0.0.5', port=22, user='x')
        self.assertFalse(t.direct, 'PATH_OF decides, as before')
        hostpaths.set_require_sfnet(self.conn, 'twin', True)
        with self.assertRaises(hostpaths.NoPath):
            hostpaths.open_transport(self.conn, Fake, host='10.0.0.5', port=22, user='x')

    def test_a_stored_path_of_a_host_that_requires_the_storage_network_is_refused(self):
        h, paths = hostpaths.plan(self.conn, '192.168.50.5', 22)
        self.assertEqual((h, [p.address for p in paths]), (None, ['192.168.50.5']))
        hostpaths.set_require_sfnet(self.conn, 'nas', True)
        with self.assertRaises(hostpaths.NoPath):
            hostpaths.open_transport(self.conn, Fake, host='192.168.50.5', port=22, user='x')

    def test_without_a_pinned_key_only_its_own_address(self):
        with mock.patch.object(hostpaths, 'known_host_keys', return_value=[]):
            self.assertEqual([p.address for p in hostpaths.plan(self.conn, '10.0.0.5', 22)[1]], ['10.0.0.5'])

    def test_the_storage_network_comes_first_when_it_answers(self):
        remote.PATH_OF = lambda host, port: '10.203.0.1' if host == '10.0.0.5' else None
        self.assertEqual([(p.kind, p.address) for p in hostpaths.plan(self.conn, '10.0.0.5', 22)[1]][:2], [('sfnet', '10.203.0.1'), ('lan', '10.0.0.5')])
        Fake.answers = {'10.203.0.1': REFUSED}
        t = self.walk()
        self.assertEqual((t.via, t.direct), (None, True), 'its own address, and PATH_OF is not asked again behind the walk')

    def test_a_host_that_requires_the_storage_network_takes_nothing_else(self):
        hostpaths.set_require_sfnet(self.conn, 'nas', True)
        with self.assertRaises(hostpaths.NoPath):
            self.walk()
        remote.PATH_OF = lambda host, port: '10.203.0.1'
        Fake.answers = {'10.203.0.1': REFUSED}
        t = self.walk()
        self.assertEqual([x.dialled for x in Fake.made], ['10.203.0.1'], 'one path: made as it is, its command fails there')
        self.assertEqual(t.via, '10.203.0.1')

    def test_a_path_on_another_port_dials_that_port_and_checks_the_host_s_own(self):
        self.conn.execute('DELETE FROM host_paths')
        self.path(self.hid, '100.70.1.2', 'tailscale', port=2222)
        Fake.answers = {'10.0.0.5': REFUSED}
        t = self.walk()
        self.assertEqual((t.port, t.via, t.via_port), (22, '100.70.1.2', 2222))
        real = remote.Transport(host='10.0.0.5', user='scan', port=22, via='100.70.1.2', via_port=2222, direct=True, kex=[])
        self.addCleanup(real.close)
        argv = real.argv('true')
        self.assertEqual(argv[argv.index('-p') + 1], '2222')
        self.assertIn('HostKeyAlias=10.0.0.5', argv)
        self.assertEqual([a for a in argv if a.startswith('StrictHostKeyChecking=')][0], 'StrictHostKeyChecking=yes', 'the first one ssh reads')


class OperatorChanges(Base):
    def test_add_order_remove_and_the_listing(self):
        hid = self.host()
        self.path(hid, '192.168.50.5', 'lan')
        a = hostpaths.add(self.conn, 'nas', '100.70.1.2', None, 'admin')
        self.assertEqual((a['kind'], a['port']), ('tailscale', 22))
        with self.assertRaises(ValueError):
            hostpaths.add(self.conn, 'nas', '10.0.0.5', 22, 'admin')
        with self.assertRaises(ValueError):
            hostpaths.add(self.conn, 'nas', '-oProxyCommand=x', 22, 'admin')
        got = hostpaths.listing(self.conn, 'nas')
        self.assertEqual([(p['address'], p['usable']) for p in got['paths']], [('10.0.0.5', True), ('192.168.50.5', True), ('100.70.1.2', False)])
        hostpaths.reorder(self.conn, 'nas', [a['path_id'], '192.168.50.5'])
        self.assertEqual([p['address'] for p in hostpaths.listing(self.conn, 'nas')['paths']], ['100.70.1.2', '192.168.50.5', '10.0.0.5'])
        with self.assertRaises((LookupError, ValueError)):
            hostpaths.remove(self.conn, 'nas', '10.0.0.5')        # its own address: changed with hosts rekey
        hostpaths.remove(self.conn, 'nas', a['path_id'])
        self.assertNotIn('100.70.1.2', json.dumps(hostpaths.listing(self.conn, 'nas')))

    def test_the_own_address_takes_a_place_in_the_order(self):
        hid = self.host()
        self.path(hid, '192.168.1.20', 'lan')
        self.path(hid, '100.100.1.2', 'tailscale')
        hostpaths.reorder(self.conn, 'nas', ['10.0.0.5:22', '192.168.1.20', '100.100.1.2'])
        self.assertEqual([p['address'] for p in hostpaths.listing(self.conn, 'nas')['paths']], ['10.0.0.5', '192.168.1.20', '100.100.1.2'])
        own = hostpaths.listing(self.conn, 'nas')['paths'][0]
        self.assertEqual((own['own'], own['position']), (True, 1))
        hostpaths.reorder(self.conn, 'nas', ['192.168.1.20', own['path_id'], '100.100.1.2'])
        with mock.patch.object(hostpaths, 'known_host_keys', return_value=['SHA256:one']):
            self.assertEqual([p.address for p in hostpaths.plan(self.conn, '10.0.0.5', 22)[1]], ['192.168.1.20', '10.0.0.5', '100.100.1.2'])
        with self.assertRaises(ValueError):
            hostpaths.remove(self.conn, 'nas', own['path_id'])
        hostpaths.reorder(self.conn, 'nas', [])
        self.assertEqual([p['address'] for p in hostpaths.listing(self.conn, 'nas')['paths']], ['10.0.0.5', '192.168.1.20', '100.100.1.2'])

    def test_no_other_path_is_added_or_tested_for_a_host_that_requires_the_storage_network(self):
        hid = self.host()
        self.path(hid, '192.168.50.5', 'lan')
        hostpaths.set_require_sfnet(self.conn, 'nas', True)
        with self.assertRaisesRegex(ValueError, 'storage network only'):
            hostpaths.add(self.conn, 'nas', '100.70.1.2', None, 'admin')
        with mock.patch('storageforge_index.vault.Vault') as v, self.assertRaisesRegex(ValueError, 'storage network only'):
            hostpaths.test(self.db, self.conn, 'nas', '192.168.50.5', 'admin')
        v.assert_not_called()

    def test_rekey_drops_the_known_hosts_lines_of_its_paths(self):
        import contextlib
        import io
        from storageforge_index import cli
        hid = self.host()
        self.path(hid, '100.100.1.2', 'tailscale')
        self.path(hid, '192.168.50.5', 'lan', port=2222)
        kh = self.tmp / 'known_hosts'
        key = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEc3yDFXKQX4Hm2VJ1VK3oPkWw7kVQ1w4mdQQ8n+oYdX'
        keep = f'10.9.9.9 {key}\n'
        kh.write_text(f'10.0.0.5 {key}\n100.100.1.2 {key}\n[192.168.50.5]:2222 {key}\n' + keep)
        with mock.patch('storageforge_index.runner.known_hosts_path', return_value=kh), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()), mock.patch.dict(os.environ, {'STORAGEFORGE_DATA_DIR': str(self.tmp)}):
            self.assertEqual(cli.main(['--db', self.db.url, 'hosts', 'rekey', 'nas']), 0)
        self.assertEqual(kh.read_text(), keep)

    def test_the_api_reads_and_changes_them_and_audits_each_change(self):
        from signin import sign_in
        from storageforge_index import server
        self.host()
        users.create(self.conn, 'root', 'a long enough password', 'admin')
        users.create(self.conn, 'viewer', 'a long enough password', 'viewer')
        web = server.create_app(server.App(self.db), 's' * 48)
        c = web.test_client()
        self.assertEqual(sign_in(c, 'root').status_code, 200)
        r = c.post('/api/hosts/nas/paths', json={'address': '100.70.1.2'})
        self.assertEqual(r.status_code, 200, r.get_json())
        pid = r.get_json()['path_id']
        self.assertEqual(c.put('/api/hosts/nas/paths/order', json={'order': [pid]}).status_code, 200)
        got = c.get('/api/hosts/nas/paths').get_json()
        self.assertEqual([p['address'] for p in got['paths']], ['100.70.1.2', '10.0.0.5'])
        self.assertNotIn('key', ' '.join(k for p in got['paths'] for k in p), 'no secret in it')
        self.assertEqual(c.delete(f'/api/hosts/nas/paths/{pid}').status_code, 200)
        self.assertEqual(c.post('/api/hosts/nas/paths', json={'address': ''}).status_code, 400)
        self.assertEqual(c.get('/api/hosts/nope/paths').status_code, 404)
        acts = [r[0] for r in self.conn.all("SELECT action FROM audit_log WHERE action LIKE 'host.path.%' ORDER BY audit_id")]
        self.assertEqual(acts, ['host.path.add', 'host.path.order', 'host.path.remove'])
        v = web.test_client()
        self.assertEqual(sign_in(v, 'viewer').status_code, 200)
        self.assertEqual(v.get('/api/hosts/nas/paths').status_code, 200)
        self.assertEqual(v.post('/api/hosts/nas/paths', json={'address': '100.70.1.3'}).status_code, 403)

    def test_the_cli(self):
        import contextlib
        import io
        from storageforge_index import cli
        self.host()
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_DATA_DIR': str(self.tmp)})
        env.start()
        self.addCleanup(env.stop)

        def run(*words):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main(['--db', self.db.url, 'hosts', 'paths', 'nas', *words])
            return rc, out.getvalue()
        rc, said = run('add', '100.70.1.2:2222')
        self.assertEqual(rc, 0, said)
        self.assertIn('test it before it is used', said)
        rc, said = run()
        self.assertEqual(rc, 0)
        self.assertIn('100.70.1.2:2222', said)
        self.assertIn('untested', said)
        self.assertEqual(run('order', '100.70.1.2:2222')[0], 0)
        self.assertEqual(json.loads(run('--json')[1])['paths'][0]['address'], '100.70.1.2')
        self.assertEqual(run('remove', '100.70.1.2:2222')[0], 0)
        self.assertEqual(run('remove', '100.70.1.2:2222')[0], 2)


class EveryCaller(unittest.TestCase):
    """A Transport to a scanned host made anywhere but hostpaths.open_transport would skip its paths, its order and require_sfnet."""
    # each with why it may make one itself
    ALLOWED = {
        'hostpaths.py': 'the helper itself',
        'cli.py': 'scan --key / --local: the address, user and key file typed on the command line, outside the vault',
        'netdevice.py': 'network devices, which are not scanned hosts and have one address',
    }
    MADE = re.compile(r'(?<!\w)(\w*Transport)\(')

    def test_no_transport_to_a_host_is_made_around_the_helper(self):
        found = []
        for path in sorted(SRC.glob('*.py')):
            if path.name in self.ALLOWED:
                continue
            for n, line in enumerate(path.read_text().splitlines(), 1):
                code = line.split('#')[0]
                if code.lstrip().startswith('class '):
                    continue
                if m := self.MADE.search(code):
                    found.append(f'{path.name}:{n}: {m.group(1)}(')
        self.assertEqual(found, [], 'make it with hostpaths.open_transport, or add the file to ALLOWED with the reason')

    def test_the_check_sees_one(self):
        self.assertTrue(self.MADE.search("        t = Transport(host=addr, user=b.user)"))
        self.assertTrue(self.MADE.search("t = DirectTransport(host=h)"))
        self.assertTrue(self.MADE.search("t = remote.Transport(host=h)"), 'qualified too')
        self.assertTrue(self.MADE.search("t = hostpaths.open_transport(conn, remote.Transport(host=h))"), 'and on a line that names the helper')
        self.assertFalse(self.MADE.search("t = hostpaths.open_transport(conn, Transport, host=addr)"))

    def test_each_caller_says_where_a_move_is_logged(self):
        for path in sorted(SRC.glob('*.py')):
            text = path.read_text()
            for m in re.finditer(r'hostpaths\.open_transport\(', text):
                depth, i = 1, m.end()
                while depth:
                    depth += {'(': 1, ')': -1}.get(text[i], 0)
                    i += 1
                self.assertRegex(text[m.end():i], r'\blog=', f'{path.name}:{text[:m.start()].count(chr(10)) + 1}')

    def test_each_caller_names_the_helper(self):
        for name in ('runner.py', 'jobs.py', 'gitrepos.py', 'deploy.py', 'sfagent.py', 'steps_truenas.py', 'keyinstall.py'):
            self.assertIn('hostpaths.open_transport(', (SRC / name).read_text(), name)

    def test_the_console_offers_the_verified_paths_and_honours_require_sfnet(self):
        from storageforge_index import console
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        db = dbfactory.make(self, f'{tmp}/t.db')
        conn = db.connect()
        self.addCleanup(conn.close)
        db.migrate(conn)
        hid = conn.scalar("INSERT INTO hosts (hostname, ssh_host, ssh_port) VALUES ('nas', '10.0.0.5', 22) RETURNING host_id")
        for address, v in (('100.70.1.2', 1), ('100.70.1.3', 0)):
            conn.execute("INSERT INTO host_paths (host_id, address, port, kind, label, verified) VALUES (:h, :a, 2222, 'tailscale', 'Tailscale', :v)",
                         {'h': hid, 'a': address, 'v': v})
        got = console.routes(conn, 'nas')
        self.assertEqual([(r['route'] == 'lan' or r['route'].startswith('path-'), r['address'], r.get('dial_port')) for r in got],
                         [(True, '10.0.0.5', None), (True, '100.70.1.2', 2222)])
        hostpaths.set_require_sfnet(conn, 'nas', True)
        self.assertEqual(console.routes(conn, 'nas'), [])


@unittest.skipUnless(shutil.which('ssh'), 'needs ssh')
class Close(unittest.TestCase):
    def test_close_reaches_the_master_a_path_opened(self):
        t = remote.Transport(host='10.0.0.5', user='scan', port=22, via='100.70.1.2', via_port=2222, direct=True, kex=[], isolated=True)
        self.addCleanup(shutil.rmtree, t._ctl_dir, True)

        def controlpath(argv):
            got = subprocess.run(['ssh', '-G'] + argv[1:], capture_output=True, text=True, check=True).stdout
            return [x for x in got.splitlines() if x.startswith('controlpath ')]
        opened = t.argv('true')
        opened = opened[:opened.index('--')] + [t.target]
        with mock.patch.object(remote.subprocess, 'run') as run:
            t.close()
        closed = run.call_args[0][0]
        self.assertEqual(closed[-3:-1], ['-O', 'exit'])
        self.assertEqual(controlpath(closed[:-3] + closed[-1:]), controlpath(opened))


@unittest.skipUnless(os.path.exists(SSHD) and shutil.which('ssh-keygen'), 'needs sshd and ssh-keygen')
class RealSsh(Base):
    OWN, OTHER = '127.78.0.1', '127.78.0.2'

    def setUp(self):
        super().setUp()
        base = '/tmp' if os.access('/tmp', os.W_OK) else None
        self.run_dir = Path(tempfile.mkdtemp(prefix='sfhp-', dir=base))
        self.addCleanup(shutil.rmtree, self.run_dir, True)
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_DATA_DIR': str(self.tmp), 'STORAGEFORGE_RUNTIME_DIR': str(self.run_dir),
                                           'STORAGEFORGE_VAULT_SECRET': SECRET.decode()})
        env.start()
        self.addCleanup(env.stop)
        with socket.socket() as s:
            s.bind((self.OTHER, 0))
            self.port = s.getsockname()[1]
        self.hostkey = self.keygen('nas-host')
        self.user_key = self.keygen('user')
        (self.tmp / 'authorized_keys').write_text((self.tmp / 'user.pub').read_text())
        from storageforge_index.runner import known_hosts_path
        self.kh = known_hosts_path()
        # the line the first scan at its own address left: the host's key under 127.78.0.1, where nothing listens now
        self.kh.write_text(f'[{self.OWN}]:{self.port} ' + ' '.join(Path(f'{self.hostkey}.pub').read_text().split()[:2]) + '\n')
        self.hid = self.host(address=self.OWN, port=self.port)
        vault.Vault(self.db, self.conn, SECRET).init()
        with vault.Vault(self.db, self.conn, SECRET).unlock() as v:
            v.add_key('scan-key', self.user_key.read_bytes())
            v.bind('scan-key', self.OWN, getpass.getuser(), port=self.port, actions='scan')

    def keygen(self, name) -> Path:
        p = self.tmp / name
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(p)], check=True)
        return p

    def serve(self, hostkey):
        conf = self.tmp / 'sshd.conf'
        conf.write_text(f'Port {self.port}\nListenAddress {self.OTHER}\nHostKey {hostkey}\nAuthorizedKeysFile {self.tmp}/authorized_keys\nPidFile none\n'
                        'UsePAM no\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nLogLevel ERROR\n')
        sshd = subprocess.Popen([SSHD, '-D', '-e', '-f', str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(sshd.wait)
        self.addCleanup(sshd.kill)
        for _ in range(100):
            with socket.socket() as s:
                if s.connect_ex((self.OTHER, self.port)) == 0:
                    return
            time.sleep(0.05)
        self.skipTest('sshd would not start here')

    def connect(self):
        from storageforge_index.runner import ephemeral_agent
        with vault.Vault(self.db, self.conn, SECRET).unlock() as v:
            b = v.resolve(self.OWN, 'scan')
            audit = vault.AuditLog(self.db, self.conn, v.audit_key)
            with ephemeral_agent(v.decrypt_key(b.key_id)) as sock:
                t = hostpaths.open_transport(self.conn, remote.Transport, host=self.OWN, port=b.port, what='scan', audit=audit, actor='tester',
                                             user=b.user, agent_sock=sock, known_hosts=str(self.kh), isolated=True, connect_timeout=3, kex=[])
                try:
                    return t, t.run('echo carried', timeout=30)
                except RemoteError as exc:
                    return t, exc
                finally:
                    t.close()

    def test_the_first_path_is_down_and_the_scan_connects_over_the_second_with_the_pinned_key(self):
        self.serve(self.hostkey)
        pid = hostpaths.add(self.conn, 'nas', self.OTHER, self.port, 'admin')['path_id']
        with mock.patch('storageforge_index.pqpolicy.kex_args', return_value=[]):
            self.assertTrue(hostpaths.test(self.db, self.conn, 'nas', pid, 'admin')['ok'], 'a test proved the key there')
            # its own address worked after the test did, so it is tried first
            hostpaths._note(self.conn, self.hid, hostpaths.Path('lan', 'LAN', self.OWN, self.port, canonical=True), last_ok_at=int(time.time()) + 60)
            t, said = self.connect()
        self.assertEqual((t.via, said.strip() if isinstance(said, str) else said), (self.OTHER, 'carried'))
        self.assertEqual(len(self.kh.read_text().splitlines()), 1, 'nothing was added to known_hosts')
        acts = [r[0] for r in self.conn.all("SELECT action FROM audit_log WHERE action IN ('ssh.path.fallback', 'host.path.test') ORDER BY audit_id")]
        self.assertEqual(acts, ['host.path.test', 'ssh.path.fallback'])

    def test_a_second_path_that_shows_another_key_is_refused(self):
        self.serve(self.keygen('not-the-host'))
        pid = hostpaths.add(self.conn, 'nas', self.OTHER, self.port, 'admin')['path_id']
        before = self.kh.read_text()
        with mock.patch('storageforge_index.pqpolicy.kex_args', return_value=[]):
            res = hostpaths.test(self.db, self.conn, 'nas', pid, 'admin')
            self.assertEqual((res['ok'], res['failure']), (False, 'hostkey'))
            self.assertEqual(self.conn.scalar('SELECT verified FROM host_paths WHERE path_id = :i', {'i': pid}), 0, 'so it is never tried')
            self.conn.execute('UPDATE host_paths SET verified = 1 WHERE path_id = :i', {'i': pid})      # as if it held the key once
            t, said = self.connect()
        self.assertIsInstance(said, RemoteError)
        self.assertEqual(hostpaths.failure_kind(said), 'hostkey', str(said))
        self.assertEqual(t.via, self.OTHER)
        self.assertEqual(self.kh.read_text(), before, 'and its key is not taken')


if __name__ == '__main__':
    unittest.main()
