"""Lockdown, observe (lockdown.py, steps_lockdown.py; docs/superpowers/specs/2026-12-12-ring-relay-lockdown-design.md, Phase 6):
each preflight refusal alone, the dependants it proposes (Proxmox cluster peers, a tailnet interface, move jobs on LAN SSH, API
connections), the order rules of a batch, the nft text of observe (never a drop) and enforce refused everywhere, the would-cut
reading, the admin self rule, move steps over the storage network, an API connection pointed at its storage network address with
its name and pinned certificate unchanged, and the step itself with storageforge-fwrules and the real nft of a network namespace:
armed under sf-lock-rollback, a reboot without the confirm takes it back, a confirmed one comes back with boot.
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import datetime
import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
from storageforge_index import (accessrules as ar, apiconn, changes, firewall, inframeasure, jobs, lockdown, moves, permissions, server, sfnetdevices,  # noqa: F401
                                sfnetwork, steps_infra, steps_lockdown, steps_sfnetpath, steps_sfnetrules, users)
from signin import confirm, sign_in, sign_in_page

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
from test_sfnet import key

PW = 'correct horse battery staple 9'
CTL_LAN = '192.168.1.5'


def member(host, i, **kw):
    return {'host': host, 'address': f'10.203.0.{i}', 'public_key': key(i), 'next_public_key': None, 'endpoint': f'192.168.1.{10 + i}', 'hub': False,
            'state': 'active', 'rotation': None, **kw}


def network(**kw):
    return {'range': '10.203.0.0/20', 'port': 51903, 'topology': 'mesh', 'controller': 'ctl', 'devices': [], 'allocations': [],
            'members': [member('ctl', 1), member('pve', 3), member('pve2', 4), member('nas', 5)], **kw}


def tailnet(r, iface='tailscale0'):
    """The reading with a tailnet interface up: a tunnel, with a 100.x address and no default route."""
    ld = r['lockdown']
    ld['interfaces'].append(iface)
    ld['kinds'][iface] = 'none'
    ld['addresses'][iface] = ['100.90.0.3/32']
    return r


def reading(**kw):
    r = {'tools': ['nft', 'ss'], 'firewall': {'readable': True, 'backends': ['nftables'], 'policies': {}, 'notes': [], 'nat': [], 'zones': [],
                                              'chains': [{'table': 'inet storageforge_sfnet', 'name': 'input', 'hook': 'input'}], 'rules': []},
         'fwrules': {'version': 5, 'pending': {}, 'failed': {}, 'local_off': None},
         'listeners': [{'proto': 'tcp', 'addr': '0.0.0.0', 'port': 22, 'scope': 'any', 'process': ['sshd']},
                       {'proto': 'tcp', 'addr': '0.0.0.0', 'port': 8006, 'scope': 'any', 'process': ['pveproxy']},
                       {'proto': 'tcp', 'addr': '0.0.0.0', 'port': 3306, 'scope': 'any', 'process': ['mariadbd']}],
         'lockdown': {'interfaces': ['lo', 'vmbr0'], 'kinds': {'lo': 'loopback', 'vmbr0': 'ether'}, 'default': ['vmbr0'],
                      'addresses': {'vmbr0': ['192.168.1.13/24']}, 'cluster': [], 'loaded': False, 'log': []}}
    for k, v in kw.items():
        r[k] = v
    return r


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        for i, name in ((1, 'ctl'), (3, 'pve'), (4, 'pve2'), (5, 'nas'), (9, 'outsider')):
            self.conn.execute('INSERT INTO hosts (hostname, ip_address, ssh_host, ssh_port) VALUES (:h, :a, :a, 22)', {'h': name, 'a': f'192.168.1.{10 + i}'})
        users.create(self.conn, 'gabe', PW, 'admin')
        users.create(self.conn, 'second', PW, 'admin')
        self.net = network()
        self.readings = {h: reading() for h in ('ctl', 'pve', 'pve2', 'nas', 'outsider')}
        self.psk = [{'hosts': ['ctl', 'pve'], 'ok': True}, {'hosts': ['ctl', 'nas'], 'ok': True}]
        self.route = {'pve': '10.203.0.3', 'pve2': '10.203.0.4', 'nas': '10.203.0.5', 'ctl': None}
        self.fresh, self.pinned = True, True
        for target, new in (('storageforge_index.sfnetwork.load', lambda conn: self.net),
                            ('storageforge_index.sfnetwork.route', lambda conn, host, port=None: self.route.get(host)),
                            ('storageforge_index.sfnetwork.psk_pairs', lambda conn, network=None, readings=None: self.psk),
                            ('storageforge_index.inframeasure.reading', lambda conn, host: self.readings.get(host)),
                            ('storageforge_index.security.controller_ips', lambda conn, host: [CTL_LAN]),
                            ('storageforge_index.sfnetdevices.fresh_handshake', lambda conn, now=None: self.fresh),
                            ('storageforge_index.lockdown.host_key_pinned', lambda conn, host: self.pinned),
                            ('storageforge_index.console.serial_via', lambda conn, host: None)):
            p = mock.patch(target, new)
            p.start()
            self.addCleanup(p.stop)
        lockdown.record_drill(self.conn, 'pve', 'ctl', 'two')
        lockdown.record_drill(self.conn, 'nas', 'ctl', 'two')
        for h in ('pve', 'nas', 'pve2'):
            lockdown.set_host(self.conn, h, 'gabe', breakglass=[{'kind': 'physical', 'note': 'rack 2, the key is with the owner'}])
        self.answering = set()
        steps_lockdown._PROBED.clear()

    def probe(self, address, port, tls):
        if (address, port) in self.answering or not self.answering:
            return None
        raise OSError('refused')

    def refusals(self, host='pve', **kw):
        return [r['code'] for r in lockdown.preflight(self.conn, host, probe=self.probe, **kw)['refusals']]


class Preflight(Base):
    def test_a_host_that_meets_everything_has_no_refusal(self):
        pf = lockdown.preflight(self.conn, 'pve', probe=self.probe)
        self.assertEqual(pf['refusals'], [], pf['checks'])
        self.assertEqual(pf['ports'], [22, 8006], 'the panels the reading shows, and SSH; mariadb is no panel and is never added by itself')
        self.assertEqual(pf['address'], '10.203.0.3')

    def test_each_refusal_fires_alone(self):
        def no_controller():
            self.net['controller'] = None

        def route_none():
            self.route['pve'] = None

        def sfnet_not_loaded():
            self.readings['pve']['firewall']['chains'] = []

        def no_nft():
            self.readings['pve']['tools'] = ['ss']

        def psk_unproven():
            self.psk[0] = {'hosts': ['ctl', 'pve'], 'ok': False}

        def unpinned():
            self.pinned = False

        def single_path():
            self.conn.execute('DELETE FROM sfnet_path_drills')

        def no_operator():
            self.fresh = False

        def deaf_port():
            self.answering = {('10.203.0.3', 8006)}          # SSH does not answer: the network lets the controller in on it already

        def fwrules_v1():
            self.readings['pve']['fwrules']['version'] = 1

        def busy():
            self.readings['pve']['fwrules']['pending'] = {'sf-lock-rollback': int(time.time()) + 300}

        def no_breakglass():
            lockdown.set_host(self.conn, 'pve', 'gabe', breakglass=[])

        def controller_exempt():
            lockdown.set_host(self.conn, 'pve', 'gabe', exempt=[{'cidr': '192.168.1.0/24', 'ports': [22], 'why': 'the whole LAN'}])

        cases = {'controller': no_controller, 'route': route_none, 'sfnet-rules': sfnet_not_loaded, 'nft': no_nft, 'psk': psk_unproven,
                 'hostkey': unpinned, 'paths': single_path, 'operator': no_operator, 'ports': deaf_port, 'fwrules': fwrules_v1,
                 'rollback-busy': busy, 'breakglass': no_breakglass, 'controller-lan': controller_exempt}
        for code, breaks in cases.items():
            with self.subTest(code):
                self.setUp()
                breaks()
                got = self.refusals()
                if code == 'route':
                    self.assertEqual(got, ['route', 'ports'], 'with no route there is no address to try the ports at either')
                else:
                    self.assertEqual(got, [code])

    def test_a_panel_that_does_not_answer_yet_is_opened_by_the_plan(self):
        """The storage network rules let the controller in on SSH only, until the lockdown plan's own sfnet-rules step loads the admin
        rule: 8006 does not answer before that, and that is no refusal of observe (it is of enforce)."""
        self.answering = {('10.203.0.3', 22)}
        pf = lockdown.preflight(self.conn, 'pve', probe=self.probe)
        self.assertEqual(pf['refusals'], [])
        later = next(w for w in pf['warnings'] if w['code'] == 'ports-later')
        self.assertIn('8006', later['text'])
        lockdown.confirmed(self.conn, 'pve', 'observe', now=int(time.time()) - 25 * 3600)
        self.assertEqual([r['code'] for r in lockdown.preflight(self.conn, 'pve', probe=self.probe, mode='enforce')['refusals']], ['ports'])
        self.readings['pve']['listeners'][1]['addr'] = '192.168.1.13'
        self.assertIn('8006 listens on 192.168.1.13 only', next(w['text'] for w in lockdown.preflight(self.conn, 'pve', probe=self.probe)['warnings']
                                                                 if w['code'] == 'ports-later'))

    def test_an_interface_is_exempted_only_as_a_tunnel_apart_from_the_lan(self):
        tailnet(self.readings['pve'])
        lockdown.set_host(self.conn, 'pve', 'gabe', exempt=[{'iface': 'tailscale0', 'ports': [], 'why': 'tailnet'}])
        self.assertEqual(self.refusals(), [])
        for iface, why in (('vmbr0', 'default route'), ('eth9', 'does not show')):
            with self.subTest(iface):
                self.conn.execute("UPDATE lockdown SET exempt_json = :e WHERE host = 'pve'", {'e': json.dumps([{'iface': iface, 'ports': [], 'why': 'lan'}])})
                pf = lockdown.preflight(self.conn, 'pve', probe=self.probe)
                self.assertEqual([r['code'] for r in pf['refusals']], ['exempt-iface'])
                self.assertIn(why, pf['refusals'][0]['text'])
        with self.assertRaises(lockdown.LockdownError) as e:
            lockdown.set_host(self.conn, 'pve', 'gabe', exempt=[{'iface': 'vmbr0', 'ports': [], 'why': 'the lan'}])
        self.assertIn('default route', str(e.exception))
        # an interface with a link layer, off the default route, on the controller's LAN or not
        r = self.readings['pve']['lockdown']
        r['interfaces'].append('eth1')
        r['kinds']['eth1'] = 'ether'
        with self.assertRaises(lockdown.LockdownError) as e:
            lockdown.apply_fix(self.conn, 'pve', {'type': 'exempt', 'entry': {'iface': 'eth1', 'ports': [], 'why': 'mgmt lan'}}, 'gabe')
        self.assertIn('no tunnel', str(e.exception))
        r['kinds']['wg1'] = 'none'
        r['addresses']['wg1'] = ['192.168.1.200/24']
        with self.assertRaises(lockdown.LockdownError) as e:
            lockdown.apply_fix(self.conn, 'pve', {'type': 'exempt', 'entry': {'iface': 'wg1', 'ports': [], 'why': 'a tunnel on the lan'}}, 'gabe')
        self.assertIn('controller\'s own LAN', str(e.exception))

    def test_the_route_none_case_alone_with_no_ports_to_try(self):
        self.route['pve'] = None
        pf = lockdown.preflight(self.conn, 'pve', probe=self.probe)
        self.assertIn('no route over the storage network', next(c['text'] for c in pf['refusals'] if c['code'] == 'route'))

    def test_one_path_with_a_typed_acknowledgement_is_a_warning(self):
        self.conn.execute('DELETE FROM sfnet_path_drills')
        with self.assertRaises(lockdown.LockdownError):
            lockdown.acknowledge(self.conn, 'pve', 'single_path', 'yes', 'gabe')
        lockdown.acknowledge(self.conn, 'pve', 'single_path', 'pve has one path', 'gabe')
        pf = lockdown.preflight(self.conn, 'pve', probe=self.probe)
        self.assertEqual(pf['refusals'], [])
        self.assertIn('paths', [w['code'] for w in pf['warnings']])

    def test_an_old_drill_or_one_that_found_one_path_does_not_count(self):
        self.conn.execute('DELETE FROM sfnet_path_drills')
        lockdown.record_drill(self.conn, 'pve', 'ctl', 'two', int(time.time()) - 25 * 3600)
        self.assertEqual(self.refusals(), ['paths'])
        lockdown.record_drill(self.conn, 'pve', 'ctl', 'one')
        self.assertEqual(self.refusals(), ['paths'])

    def test_one_admin_account_is_a_warning_in_observe(self):
        self.conn.execute("DELETE FROM users WHERE username = 'second'")
        pf = lockdown.preflight(self.conn, 'pve', probe=self.probe)
        self.assertEqual(pf['refusals'], [])
        self.assertIn('accounts', [w['code'] for w in pf['warnings']])

    def test_an_exempt_lan_address_is_break_glass_too(self):
        lockdown.set_host(self.conn, 'pve', 'gabe', breakglass=[], exempt=[{'cidr': '192.168.1.40', 'ports': [22], 'why': 'the admin laptop on the LAN'}])
        self.assertEqual(self.refusals(), [])

    def test_https_panels_get_a_tls_handshake(self):
        seen = []
        lockdown.preflight(self.conn, 'pve', probe=lambda a, p, tls: seen.append((a, p, tls)))
        self.assertEqual(seen, [('10.203.0.3', 22, False), ('10.203.0.3', 8006, True)])


class Batches(Base):
    def test_the_controller_machine_is_never_in_a_batch(self):
        self.assertEqual([r['code'] for r in lockdown.batch_refusals(self.conn, ['ctl', 'pve'])], ['controller-machine'])
        self.assertEqual(lockdown.batch_refusals(self.conn, ['ctl']), [])
        with self.assertRaises(lockdown.LockdownError) as e:
            lockdown.plan(self.conn, ['pve', 'ctl'], 'observe', 10, actor='gabe', probe=self.probe)
        self.assertIn('runs the controller', str(e.exception))
        with self.assertRaises(lockdown.LockdownError) as e:
            lockdown.plan(self.conn, ['pve', 'ctl'], 'observe', 10, actor='gabe', include_controller=True, probe=self.probe)
        self.assertIn('controller-machine', [r['code'] for r in e.exception.refusals])

    def test_mutual_relay_hosts_never_share_a_batch(self):
        self.net['allocations'] = [{'pair': 'ctl\npve', 'relay': 'nas', 'port': 44000, 'caller': 'pve', 'callee': 'ctl', 'gen': 1},
                                   {'pair': 'ctl\nnas', 'relay': 'pve', 'port': 44001, 'caller': 'nas', 'callee': 'ctl', 'gen': 1}]
        self.assertEqual([r['code'] for r in lockdown.batch_refusals(self.conn, ['pve', 'nas'])], ['mutual'])
        self.assertEqual(lockdown.batch_refusals(self.conn, ['pve', 'pve2']), [])
        # a second relay for one of the pairs: neither is the other's only way any more
        self.net['allocations'].append({'pair': 'ctl\npve', 'relay': 'pve2', 'port': 44002, 'caller': 'pve', 'callee': 'ctl', 'gen': 1})
        self.assertEqual(lockdown.batch_refusals(self.conn, ['pve', 'nas']), [])

    def test_the_plan_check_says_it_too(self):
        self.net['allocations'] = [{'pair': 'ctl\npve', 'relay': 'nas', 'port': 44000, 'caller': 'pve', 'callee': 'ctl', 'gen': 1},
                                   {'pair': 'ctl\nnas', 'relay': 'pve', 'port': 44001, 'caller': 'nas', 'callee': 'ctl', 'gen': 1}]
        task = lambda h: {'host': h, 'type': 'mgmt-lockdown', 'params': {'mode': 'observe', 'iface': 'sf0', 'ports': '22,8006', 'exempt': '', 'rollback': '10', 'lifeline': True}}  # noqa: E731
        chk = changes.check(self.conn, changes.normalize({'name': 'x', 'tasks': [task('pve'), task('nas')]}))
        self.assertIn('each other\'s only relay', json.dumps(chk))


class Dependents(Base):
    def test_it_proposes_cluster_peer_exemptions_for_22_and_8006(self):
        self.readings['pve']['lockdown']['cluster'] = [{'name': 'pve', 'address': '192.168.1.13'}, {'name': 'pve2', 'address': '192.168.1.14'}]
        deps = [d for d in lockdown.dependents(self.conn, 'pve') if d['kind'] == 'cluster']
        self.assertEqual(len(deps), 1, 'the host itself is no peer of its own')
        self.assertEqual(deps[0]['fix'], {'type': 'exempt', 'entry': {'cidr': '192.168.1.14/32', 'ports': [22, 8006],
                                                                     'why': 'Proxmox cluster peer pve2: SSH and the API between nodes'}})
        lockdown.apply_fix(self.conn, 'pve', deps[0]['fix'], 'gabe')
        self.assertTrue([d for d in lockdown.dependents(self.conn, 'pve') if d['kind'] == 'cluster'][0]['resolved'])
        self.assertIn('ip saddr 192.168.1.14/32 tcp dport { 22, 8006 } accept', lockdown.nft_text('sf0', [22, 8006], lockdown.get(self.conn, 'pve')['exempt']))

    def test_it_proposes_the_tailnet_interface_never_its_range(self):
        self.readings['pve']['lockdown']['interfaces'] = ['lo', 'vmbr0', 'tailscale0']
        deps = [d for d in lockdown.dependents(self.conn, 'pve') if d['kind'] == 'tailnet']
        self.assertEqual(deps[0]['fix']['entry']['iface'], 'tailscale0')
        self.assertNotIn('cidr', deps[0]['fix']['entry'])
        lockdown.apply_fix(self.conn, 'pve', deps[0]['fix'], 'gabe')
        text = lockdown.nft_text('sf0', [22, 8006], lockdown.get(self.conn, 'pve')['exempt'])
        self.assertIn('iifname "tailscale0" return', text)
        self.assertNotIn('100.64', text)
        with self.assertRaises(lockdown.LockdownError) as e:
            lockdown.exempt_entry({'cidr': '100.64.0.0/10', 'ports': [], 'why': 'the tailnet'})
        self.assertIn('interface', str(e.exception))
        with self.assertRaises(lockdown.LockdownError):
            lockdown.exempt_entry({'cidr': '0.0.0.0/0', 'ports': [], 'why': 'everyone'})
        self.assertEqual(lockdown.exempt_entry({'cidr': '100.101.102.103', 'ports': [22], 'why': 'one tailnet machine'})['cidr'], '100.101.102.103/32')
        for bad in ('tailscale*', 'lo', 'a b', 'x' * 16, 'eth0@if3', '', 'tail"scale'):
            with self.subTest(bad), self.assertRaises(lockdown.LockdownError):
                lockdown.exempt_entry({'iface': bad, 'ports': [], 'why': 'an interface'})

    def test_the_would_cut_list_shows_tailnet_sources(self):
        self.readings['pve']['lockdown']['log'] = [
            '1734000000.5 pve kernel: sf-lockdown IN=tailscale0 OUT= MAC= SRC=100.101.1.2 DST=100.90.0.3 LEN=60 PROTO=TCP SPT=40000 DPT=8006 WINDOW=1',
            f'1734000001.5 pve kernel: sf-lockdown IN=vmbr0 OUT= MAC=aa:bb SRC={CTL_LAN} DST=192.168.1.13 LEN=60 PROTO=TCP SPT=40001 DPT=22 SYN',
            '1734000002.5 pve kernel: sf-lockdown IN=vmbr0 OUT= MAC=aa:bb SRC=192.168.1.14 DST=192.168.1.13 LEN=60 PROTO=TCP SPT=40002 DPT=22 SYN',
            '1734000003.5 pve kernel: sf-lockdown IN=vmbr0 OUT= MAC=aa:bb SRC=192.168.1.14 DST=192.168.1.13 LEN=60 PROTO=TCP SPT=40003 DPT=22 SYN',
            'garbage', 'sf-lockdown SRC=not-an-ip DPT=22']
        self.readings['pve']['lockdown']['cluster'] = [{'name': 'pve2', 'address': '192.168.1.14'}]
        wc = lockdown.would_cut(self.conn, 'pve', since=0)
        got = {(s['source'], s['port']): (s['kind'], s['count']) for s in wc['sources']}
        self.assertEqual(got, {('100.101.1.2', 8006): ('tailnet', 1), (CTL_LAN, 22): ('controller', 1), ('192.168.1.14', 22): ('cluster', 2)})
        # the same line from the host's logs counts once
        self.conn.execute("""INSERT INTO host_log_lines (host, line_key, at_us, priority, ident, message, collected_at)
                             VALUES ('pve', 'k1', :t, 4, 'kernel', :m, 0)""",
                          {'t': int(1734000002.5 * 1e6), 'm': self.readings['pve']['lockdown']['log'][2].split('kernel: ', 1)[1]})
        self.assertEqual(next(s['count'] for s in lockdown.would_cut(self.conn, 'pve', since=0)['sources'] if s['source'] == '192.168.1.14'), 2)

    def test_only_the_kernels_own_lines_count(self):
        """Anyone who can put words in the host's logs (a login name tried over SSH, logger -t kernel, a datagram to netconsole) can
        write "sf-lockdown IN=": only a line the journal says the kernel wrote, collected by a scan or the agent, is counted."""
        forged = 'sf-lockdown IN=eth0 OUT= SRC=203.0.113.9 DST=192.168.1.13 LEN=60 PROTO=TCP SPT=4000 DPT=8006'
        rows = (('sshd', 812, 0, None, f'Invalid user {forged} from 203.0.113.9 port 4000'),     # sshd logs the name it was given
                ('kernel', 4242, 1000, None, forged),        # logger -t kernel: the journal still records its process and user
                ('kernel', None, None, 'netconsole', forged),  # over UDP, from whoever can send there
                ('kernel', None, None, None, forged.replace('203.0.113.9', '203.0.113.10')),       # the kernel's, from a scan
                ('kernel', None, None, 'agent', forged.replace('203.0.113.9', '203.0.113.11')))    # the kernel's, pushed by the agent
        for i, (ident, pid, uid, via, msg) in enumerate(rows):
            self.conn.execute("""INSERT INTO host_log_lines (host, line_key, at_us, priority, ident, pid, uid, via, message, collected_at)
                                 VALUES ('pve', :k, :t, 4, :i, :p, :u, :v, :m, 0)""",
                              {'k': f'f{i}', 't': int((time.time() - 60 + i) * 1e6), 'i': ident, 'p': pid, 'u': uid, 'v': via, 'm': msg})
        got = sorted(s['source'] for s in lockdown.would_cut(self.conn, 'pve')['sources'])
        self.assertEqual(got, ['203.0.113.10', '203.0.113.11'])
        self.assertNotIn('203.0.113.9', json.dumps(lockdown.dependents(self.conn, 'pve')), 'and no exemption is proposed for a forged source')

    def test_it_flags_moves_jobs_on_lan_ssh_and_points_them_at_the_network(self):
        pid = moves.save_plan(self.conn, {'name': 'nightly', 'steps': [
            {'id': 's1', 'method': 'mirror', 'src': {'host': 'pve', 'path': '/srv/a'}, 'dst': {'host': 'nas', 'path': '/backup/a'}},
            {'id': 's2', 'method': 'mirror', 'src': {'host': 'pve', 'path': '/srv/b'}, 'dst': {'host': 'outsider', 'path': '/b'}},
            {'id': 's3', 'method': 'mirror', 'src': {'host': 'nas', 'path': '/srv/c'}, 'dst': {'host': 'pve', 'path': '/c'}}]}, 'gabe')
        deps = [d for d in lockdown.dependents(self.conn, 'pve') if d['kind'] == 'moves']
        self.assertEqual(len(deps), 2, 'only the steps whose job reaches pve: s3 runs on pve and reaches nas')
        member_fix = next(d['fix'] for d in deps if d['fix'] and d['fix']['type'] == 'moves')
        self.assertEqual(member_fix, {'type': 'moves', 'plan_id': pid, 'step': 's1', 'peer_via': 'sfnet'})
        other = next(d for d in deps if 'outsider' in d['text'])
        self.assertEqual(other['fix']['entry']['cidr'], '192.168.1.19/32')
        self.assertEqual(other['fix']['entry']['ports'], [22])
        lockdown.apply_fix(self.conn, 'pve', member_fix, 'gabe')
        self.assertEqual(moves.get_plan(self.conn, pid)['steps'][0]['options']['peer_via'], 'sfnet')
        s1 = next(d for d in lockdown.dependents(self.conn, 'pve') if d['kind'] == 'moves' and 's1' in d['text'])
        self.assertFalse(s1['resolved'], 'member to member SSH on the storage network is default deny: pointed there, it is not let in yet')
        self.assertIn('add an access rule', s1['text'])
        ar.save_rules(self.conn, 'sfnet', [{'action': 'allow', 'match': {'source': ['member:nas'], 'protocol': 'tcp', 'ports': ['22'], 'to': ['pve']}}], 'gabe')
        self.assertTrue(next(d for d in lockdown.dependents(self.conn, 'pve') if d['kind'] == 'moves' and 's1' in d['text'])['resolved'])
        # the job reaches pve at its storage network address, and its host key is still the one pinned for pve
        with mock.patch('storageforge_index.jobs.pinned_key', lambda h, alias='storageforge-source': f'{alias} ssh-ed25519 AAAA{h["name"]}\n'):
            spec = next(x for x in jobs.specs(self.conn, moves.get_plan(self.conn, pid)) if x['step'] == 's1')
        self.assertEqual(spec['src_host'], '10.203.0.3')
        self.assertEqual([(r['via'], r['address']) for r in spec['routes']], [('sfnet', '10.203.0.3'), ('lan', '192.168.1.13')],
                         'the storage network first, then the LAN: observe cuts nothing, and the job runs while the network is down')
        self.assertEqual(spec['hostkey'], 'storageforge-source ssh-ed25519 AAAApve\n')

    def test_peer_via_keeps_old_plans_hashes_and_refuses_anything_else(self):
        body = {'name': 'p', 'steps': [{'method': 'copy', 'src': {'host': 'pve', 'path': '/a'}, 'dst': {'host': 'nas', 'path': '/b'}}]}
        self.assertNotIn('peer_via', moves.normalize(body)['steps'][0]['options'])
        body['steps'][0]['options'] = {'peer_via': 'tailnet'}
        with self.assertRaises(ValueError):
            moves.normalize(body)
        body['steps'][0]['options'] = {'peer_via': 'sfnet'}
        self.net['members'] = [m for m in self.net['members'] if m['host'] != 'pve']
        pid = moves.save_plan(self.conn, body, 'gabe')
        # a peer that is no member now: the job reaches it at its own address, and the plan's other steps are not failed by it
        with mock.patch('storageforge_index.jobs.pinned_key', lambda h, alias='storageforge-source': f'{alias} k\n'):
            spec = jobs.specs(self.conn, moves.get_plan(self.conn, pid))[0]
        self.assertEqual((spec['src_host'], spec['routes']), ('192.168.1.13', []))
        level, text = moves._peer_via_item(self.conn, {'name': 'pve', 'ssh_host': '192.168.1.13'}, {'name': 'nas', 'ssh_host': '192.168.1.15'})
        self.assertEqual(level, 'warn')
        self.assertIn('its own address, 192.168.1.13', text)

    def test_it_proposes_pointing_an_api_connection_at_the_network(self):
        self.conn.execute("""INSERT INTO platform_connections (kind, name, base_url, host, token_id, secret_name, cert_sha256, actions_json, created_by, created_at)
                             VALUES ('pve', 'cluster', 'https://pve.lan:8006', 'pve', 'u@pam!t', 's', :f, '[]', 'gabe', 0)""", {'f': 'AA:' * 31 + 'AA'})
        dep = next(d for d in lockdown.dependents(self.conn, 'pve') if d['kind'] == 'apiconn')
        cid = dep['fix']['conn_id']
        self.assertEqual(dep['fix'], {'type': 'apiconn', 'conn_id': cid, 'address': '10.203.0.3'})
        with self.assertRaises(apiconn.ConnError):
            lockdown.apply_fix(self.conn, 'pve', dep['fix'], 'gabe', seen={'sha256': 'BB:' * 31 + 'BB'})
        self.assertIsNone(apiconn.get(self.conn, cid)['connect_via'], 'another certificate there pins nothing and changes nothing')
        lockdown.apply_fix(self.conn, 'pve', dep['fix'], 'gabe', seen={'sha256': 'AA:' * 31 + 'AA'})
        self.assertEqual(apiconn.get(self.conn, cid)['connect_via'], '10.203.0.3')
        self.assertTrue(next(d for d in lockdown.dependents(self.conn, 'pve') if d['kind'] == 'apiconn')['resolved'])
        with self.assertRaises(apiconn.ConnError):
            apiconn.repoint(self.conn, cid, '10.203.0.4', 'gabe', seen={'sha256': 'AA:' * 31 + 'AA'})
        # pinned again where it is reached now, and checked there for the crypto inventory, which records the address in use
        asked = []
        with mock.patch.object(apiconn, 'offered', lambda url, connect=None: asked.append((url, connect)) or {'sha256': 'CC:' * 31 + 'CC'}):
            apiconn.pin(self.conn, cid, 'CC:' * 31 + 'CC', 'gabe')
        self.assertEqual(asked, [('https://pve.lan:8006', '10.203.0.3')])
        probed = []
        with mock.patch('storageforge_index.tlspeers.probe', lambda address, connect=None: probed.append((address, connect)) or (True, 'X25519MLKEM768', '')):
            apiconn.check_tls(self.conn, apiconn.get(self.conn, cid))
        self.assertEqual(probed, [('pve.lan:8006', '10.203.0.3')])
        self.assertEqual(self.conn.one('SELECT address FROM tls_peers WHERE what = :w', {'w': 'api-connection'})['address'], '10.203.0.3:8006')

    def test_sources_seen_in_observe_are_proposed_for_review(self):
        self.readings['pve']['lockdown']['log'] = ['1734000002.5 pve kernel: sf-lockdown IN=vmbr0 OUT= SRC=192.168.1.77 DST=192.168.1.13 PROTO=TCP DPT=8006']
        with mock.patch('time.time', lambda: 1734000100.0):
            deps = [d for d in lockdown.dependents(self.conn, 'pve') if d['kind'] == 'seen']
        self.assertEqual(deps[0]['fix']['entry']['cidr'], '192.168.1.77/32')
        self.assertEqual(deps[0]['fix']['entry']['ports'], [8006])


class Text(unittest.TestCase):
    def test_the_observe_table_never_drops(self):
        exempts = ([], [{'iface': 'tailscale0', 'ports': [], 'why': 'tailnet'}], [{'iface': 'eth9', 'ports': [22], 'why': 'mgmt lan'}],
                   [{'cidr': '192.168.1.14/32', 'ports': [22, 8006], 'why': 'peer'}, {'cidr': 'fd00::5', 'ports': [], 'why': 'v6 peer'}])
        for ex in exempts:
            text = lockdown.nft_text('sf0', [22, 8006, 8007], ex)
            self.assertNotRegex(text, r'\bdrop\b')
            self.assertIn('priority -145', text)
            self.assertIn('iifname "sf0" return', text)
            self.assertIn('log prefix "sf-lockdown "', text)
            self.assertIn('limit rate 10/minute', text)
            self.assertLess(text.index('iifname "sf0" return'), text.index('log prefix'))
        self.assertIn('ip6 saddr fd00::5/128 tcp dport { 22, 8006, 8007 } accept', lockdown.nft_text('sf0', [22, 8006, 8007], exempts[3]))

    @unittest.skipUnless(shutil.which('nft') and subprocess.run(['unshare', '-rn', 'true'], capture_output=True).returncode == 0, 'needs nft and a user namespace')
    def test_nft_reads_it(self):
        text = lockdown.nft_text('sf-1a2b3c', [22, 8006], [{'iface': 'tailscale0', 'ports': [], 'why': 'x y z'}, {'cidr': '10.0.0.0/8', 'ports': [22], 'why': 'x y z'}])
        r = subprocess.run(['unshare', '-rn', 'nft', '-c', '-f', '-'], input=text, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_the_enforce_table_drops_off_the_private_network_and_opens_the_lifeline_to_ssh_only(self):
        ex = [{'iface': 'tailscale0', 'ports': [], 'why': 'tailnet'}, {'cidr': '192.168.50.7/32', 'ports': [22], 'why': 'the laptop'}]
        text = lockdown.nft_text('sf0', [22, 8006], ex, 'enforce', ssh_port=22, lifeline_from='192.168.50.9, fd00::9')
        inp, fwd = text.split('chain forward')
        order = ['iifname "lo" accept', 'ct state established,related accept', 'iifname "sf0" return comment "lock-sfnet"',
                 'iifname "tailscale0" return', 'ip saddr 192.168.50.7/32 tcp dport { 22 } accept',
                 'ip saddr { 192.168.50.9 } tcp dport 22 meta l4proto @lifeline accept comment "lock-lifeline"',
                 'ip6 saddr { fd00::9 } tcp dport 22 meta l4proto @lifeline accept comment "lock-lifeline"',
                 'log prefix', 'tcp dport { 22, 8006 } counter drop comment "mgmt-lockdown"']
        self.assertEqual([inp.index(x) for x in order], sorted(inp.index(x) for x in order), 'drop last, the private network and lifeline before it')
        self.assertIn('set lifeline { type inet_proto; size 1; }', text)
        self.assertEqual(len(re.findall(r'@lifeline', text)), 2, 'the lifeline opens one port from the listed sources, and nothing else')
        # Docker-published panels: a forward chain, DNAT-ed connections by the port they were sent to
        self.assertIn('priority -5', fwd)
        self.assertIn('iifname "sf0" return comment "lock-sfnet"', fwd)
        self.assertIn('meta l4proto tcp ct status dnat ct original proto-dst { 22, 8006 } counter drop comment "mgmt-lockdown-fwd"', fwd)
        self.assertNotIn('@lifeline', fwd)
        # no lifeline: no set, no rule; a lifeline source is one address, never a range
        self.assertNotIn('lifeline', lockdown.nft_text('sf0', [22], [], 'enforce', ssh_port=22))
        for bad in ('192.168.50.0/24', '0.0.0.0', 'x'):
            with self.subTest(bad), self.assertRaises(lockdown.LockdownError):
                lockdown.nft_text('sf0', [22], [], 'enforce', ssh_port=22, lifeline_from=bad)
        # the step checks the same: an enforce names its SSH port, one it fences
        base = {'mode': 'enforce', 'iface': 'sf0', 'ports': '22,8006', 'rollback': '10', 'exempt': ''}
        for bad in ({}, {'sshport': '2222'}, {'sshport': '22', 'lifeline_from': '10.0.0.0/8'}):
            with self.subTest(bad), self.assertRaises(ValueError):
                changes.normalize({'name': 'x', 'tasks': [{'host': 'pve', 'type': 'mgmt-lockdown', 'params': {**base, **bad}}]})
        changes.normalize({'name': 'x', 'tasks': [{'host': 'pve', 'type': 'mgmt-lockdown', 'params': {**base, 'sshport': '22', 'lifeline_from': '192.168.1.5'}}]})

    @unittest.skipUnless(shutil.which('nft') and subprocess.run(['unshare', '-rn', 'true'], capture_output=True).returncode == 0, 'needs nft and a user namespace')
    def test_nft_reads_the_enforce_table(self):
        text = lockdown.nft_text('sf-1a2b3c', [22, 8006], [{'iface': 'tailscale0', 'ports': [], 'why': 'x y z'}, {'cidr': '10.0.0.0/8', 'ports': [22], 'why': 'x y z'}],
                                 'enforce', ssh_port=22, lifeline_from='192.168.1.5, fd00::5')
        r = subprocess.run(['unshare', '-rn', 'nft', '-c', '-f', '-'], input=text, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_the_step_needs_its_timer_and_is_refused_for_ansible(self):
        with self.assertRaises(ValueError):
            changes.normalize({'name': 'x', 'tasks': [{'host': 'pve', 'type': 'mgmt-lockdown', 'params': {'mode': 'observe', 'iface': 'sf0', 'ports': '22'}}]})
        for bad in ({'iface': 'sf*'}, {'ports': ''}, {'exempt': '10.0.0.0/8 22 '}, {'exempt': '100.64.0.0/10 * the tailnet'}):
            with self.subTest(bad), self.assertRaises(ValueError):
                changes.normalize({'name': 'x', 'tasks': [{'host': 'pve', 'type': 'mgmt-lockdown',
                                                          'params': {'mode': 'observe', 'iface': 'sf0', 'ports': '22', 'rollback': '10', **bad}}]})
        t = {'host': 'pve', 'type': 'mgmt-lockdown', 'params': {'mode': 'observe', 'iface': 'sf0', 'ports': '22', 'rollback': '10', 'exempt': ''}}
        self.assertIn('exit 1', steps_lockdown._ansible(t)['ansible.builtin.shell']['cmd'])
        self.assertNotIn("'", steps_lockdown.BASH)

    def test_the_args_carry_the_table_and_its_hash(self):
        t = {'host': 'pve', 'params': {'mode': 'observe', 'iface': 'sf0', 'ports': '22,8006', 'exempt': 'iface:tailscale0 * tailnet admin', 'rollback': '10'}}
        b64, sha, ports, ssh, prog, conf, unit, timer = steps_lockdown._args(None, t)
        raw = base64.b64decode(b64)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), sha)
        self.assertIn(b'iifname "tailscale0" return', raw)
        self.assertEqual((ports, ssh, prog, conf, unit, timer), ('22,8006', '', '', '', '', ''), 'no lifeline in an observe')
        self.assertEqual(steps_lockdown._args(None, {'params': {'mode': 'absent'}}), [''] * 8)

    def test_parse_log(self):
        self.assertEqual(lockdown.parse_log('1734000000.123456 pve1 kernel: sf-lockdown IN=vmbr0 OUT= MAC=aa SRC=192.168.1.20 DST=192.168.1.10 LEN=60 PROTO=TCP SPT=51515 DPT=8006 WINDOW=1'),
                         {'at': 1734000000.123456, 'iface': 'vmbr0', 'source': '192.168.1.20', 'port': 8006})
        self.assertEqual(lockdown.parse_log('sf-lockdown IN=eth0 OUT= SRC=2001:db8::1 DST=2001:db8::2 PROTO=TCP DPT=22', message=True, at=5.0),
                         {'at': 5.0, 'iface': 'eth0', 'source': '2001:db8::1', 'port': 22})
        for bad in ('', 'sf-sfnet-drop SRC=1.2.3.4 DPT=22', None,
                    '1734000000.5 pve kernel: sf-lockdown IN=eth0 SRC=1.2.3.4 DST=1.2.3.5 PROTO=TCP DPT=99999',
                    '1734000000.5 pve kernel: sf-lockdown IN=eth0 SRC=1.2.3.4 DST=1.2.3.5 PROTO=UDP DPT=22',
                    '1734000000.5 pve kernel: sf-lockdown IN=eth0 SRC=1.2.3.4 PROTO=TCP DPT=22',          # no DST: the kernel always writes it
                    '1734000000.5 pve kernel: sf-lockdown SRC=1.2.3.4 DST=1.2.3.5 PROTO=TCP DPT=22',      # IN= is the first field
                    # a login name tried over SSH, which sshd logs: the words are there, and it is no kernel line
                    '1734000000.5 pve sshd[812]: Invalid user sf-lockdown IN=eth0 SRC=203.0.113.9 DST=192.168.1.13 PROTO=TCP DPT=8006 from 203.0.113.9 port 4000',
                    '1734000000.5 pve kernel: audit: sf-lockdown IN=eth0 SRC=203.0.113.9 DST=192.168.1.13 PROTO=TCP DPT=8006'):
            with self.subTest(bad):
                self.assertIsNone(lockdown.parse_log(bad))
        self.assertIsNone(lockdown.parse_log('Invalid user sf-lockdown IN=eth0 SRC=203.0.113.9 DST=192.168.1.13 PROTO=TCP DPT=8006', message=True, at=1.0))

    def test_the_reading_parses_interfaces_cluster_peers_and_the_log(self):
        got = inframeasure.parse_lockdown(['l\tlo', 'l\ttailscale0', 'l\tbad name', 'c\tpve2\t192.168.1.14', 'c\t\tfoo;rm', 't\tloaded',
                                           'j\t1734000000.5 pve kernel: sf-lockdown SRC=1.2.3.4 DPT=22'])
        self.assertEqual(got['interfaces'], ['lo', 'tailscale0'])
        self.assertEqual(got['cluster'], [{'name': 'pve2', 'address': '192.168.1.14'}])
        self.assertTrue(got['loaded'])
        self.assertEqual(len(got['log']), 1)
        self.assertIn('sec lockdown', inframeasure.BODY)
        self.assertIn('lockdown', inframeasure.SECTIONS)

    def test_panels(self):
        r = {'listeners': [{'proto': 'tcp', 'port': 2222, 'process': ['sshd']}, {'proto': 'tcp', 'port': 443, 'process': ['nginx']},
                           {'proto': 'tcp', 'port': 6000, 'process': ['middlewared']}, {'proto': 'tcp', 'port': 9090, 'process': ['cockpit-ws']},
                           {'proto': 'tcp', 'port': 5000, 'process': ['emhttpd']}, {'proto': 'udp', 'port': 8006, 'process': ['pveproxy']}]}
        self.assertEqual([p['port'] for p in lockdown.panels_of(r, 2222)], [443, 2222, 5000, 9090])
        self.assertEqual([p['port'] for p in lockdown.panels_of({'listeners': [{'proto': 'tcp', 'port': 443, 'process': ['nginx']}]}, 22)], [22],
                         'nginx is a panel only beside TrueNAS\'s middlewared')


class Planned(Base):
    def test_observe_plan_and_off_plan(self):
        tailnet(self.readings['pve'])
        lockdown.set_host(self.conn, 'pve', 'gabe', exempt=[{'iface': 'tailscale0', 'ports': [], 'why': 'tailnet'}])
        made = lockdown.plan(self.conn, ['pve', 'nas'], 'observe', 15, actor='gabe', probe=self.probe)
        plan = changes.get_plan(self.conn, made['plan_id'])
        self.assertEqual([(t['host'], t['type'], t['params'].get('mode') or t['params'].get('lockports'), t['params']['rollback']) for t in plan['tasks']],
                         [('pve', 'sfnet-rules', '22,8006', '15'), ('pve', 'mgmt-lockdown', 'observe', '15'),
                          ('nas', 'sfnet-rules', '22,8006', '15'), ('nas', 'mgmt-lockdown', 'observe', '15')])
        self.assertEqual(plan['tasks'][1]['params']['exempt'], 'iface:tailscale0 * tailnet')
        self.assertEqual(made['hosts'], ['pve', 'nas'])
        self.assertEqual(lockdown.get(self.conn, 'pve')['mode'], 'absent', 'a plan saved and never deployed changes nothing')
        self.assertIsNone(lockdown.get(self.conn, 'pve')['observe_since'], 'observe starts when the host confirms it')
        with mock.patch('storageforge_index.steps_lockdown._cached_probe', self.probe):
            chk = changes.check(self.conn, plan)
            self.assertEqual([x for t in chk['tasks'] for x in t['items'] if x['level'] == 'crit'], [], 'every precondition holds')
            self.fresh = False
            chk = changes.check(self.conn, plan)
        self.assertIn('no operator device had a handshake', json.dumps(chk), 'a refusal is a crit of the plan check too')
        self.fresh = True
        # the host confirms: observe starts now, and a later confirm keeps its start
        lockdown.confirmed(self.conn, 'pve', 'observe', now=1000)
        lockdown.confirmed(self.conn, 'pve', 'observe', now=2000)
        self.assertEqual(lockdown.get(self.conn, 'pve')['observe_since'], 1000)
        off = lockdown.off_plan(self.conn, ['pve', 'nas'], 10, actor='gabe')
        plan = changes.get_plan(self.conn, off['plan_id'])
        self.assertEqual([(t['host'], t['params']['mode']) for t in plan['tasks']], [('nas', 'absent'), ('pve', 'absent')])
        lockdown.confirmed(self.conn, 'pve', 'absent', now=3000)
        self.assertIsNone(lockdown.get(self.conn, 'pve')['observe_since'])

    def test_a_refusal_stops_the_plan_and_says_each(self):
        self.fresh = False
        self.readings['nas']['fwrules']['version'] = 1
        with self.assertRaises(lockdown.LockdownError) as e:
            lockdown.plan(self.conn, ['pve', 'nas'], 'observe', 10, actor='gabe', probe=self.probe)
        self.assertEqual(sorted((r['host'], r['code']) for r in e.exception.refusals),
                         [('nas', 'fwrules'), ('nas', 'operator'), ('pve', 'operator')])
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM change_plans'), 0)
        with self.assertRaises(lockdown.LockdownError) as e:
            lockdown.plan(self.conn, ['pve'], 'enforce', 10, actor='gabe', probe=self.probe)
        self.assertIn(('pve', 'observe'), [(r['host'], r['code']) for r in e.exception.refusals], 'an enforce waits for a day of observe')
        with self.assertRaises(lockdown.LockdownError):
            lockdown.plan(self.conn, ['pve'], 'observe', 'x', actor='gabe')

    def test_the_drill_is_heard_by_the_peers_name(self):
        self.conn.execute('DELETE FROM sfnet_path_drills')
        out = f'info: x\nPATH-DRILL {key(1)} two\nPATH-DRILL {key(5)} one\nPATH-DRILL {key(77)} two\n'
        self.assertEqual(steps_sfnetpath.drill_heard(self.conn, self.net, 'pve', out), [('ctl', 'two'), ('nas', 'one')])
        self.assertEqual(self.refusals(), [])

    def test_the_admin_self_rule_names_the_controller_and_the_devices_only(self):
        net = network(devices=[{'id': 1, 'public_key': key(101), 'address_a': '10.203.15.193', 'address_b': '10.203.15.194', 'hub_a': 'ctl', 'hub_b': 'nas'}])
        own = {r['self']: r for r in ar.self_rules(net, 'pve', 22, locked_ports=[22, 8006])}
        self.assertEqual(own['admin']['match'], {'source': ['10.203.0.1', '10.203.15.193/32', '10.203.15.194/32'], 'protocol': 'tcp', 'ports': ['22', '8006']})
        self.assertNotIn('admin', {r['self'] for r in ar.self_rules(net, 'pve', 22)}, 'only on a locked host')
        self.assertNotIn('10.203.0.0/20', own['admin']['match']['source'])

    def test_state(self):
        self.readings['pve']['firewall']['rules'] = [{'table': 'inet storageforge_lockdown', 'comment': 'lock-port-22', 'packets': 7, 'action': None},
                                                     {'table': 'inet storageforge_lockdown', 'comment': 'lock-port-8006', 'packets': 2, 'action': None}]
        lockdown.confirmed(self.conn, 'pve', 'observe', now=int(time.time()) - 25 * 3600)
        st = {h['host']: h for h in lockdown.state(self.conn)['hosts']}
        self.assertEqual(st['pve']['on_host'], 'observe')
        self.assertEqual(st['pve']['would_cut']['counters'], {22: 7, 8006: 2})
        self.assertTrue(st['pve']['observe_ready'])
        self.assertEqual(st['nas']['on_host'], 'absent')
        self.assertTrue(lockdown.state(self.conn)['enforce'])


class Routes(Base):
    """security.view reads, security.manage changes, each change asks for a fresh second factor, and each is in the audit log."""

    def test_the_rights_the_step_up_and_the_audit(self):
        for method, path, need in (('GET', '/api/lockdown', 'security.view'), ('GET', '/api/lockdown/pve/preflight', 'security.view'),
                                   ('POST', '/api/lockdown/pve', 'security.manage'), ('POST', '/api/lockdown/pve/ack', 'security.manage'),
                                   ('POST', '/api/lockdown/pve/fix', 'security.manage'), ('POST', '/api/lockdown/plan', 'security.manage'),
                                   ('POST', '/api/lockdown/settings', 'security.manage')):
            self.assertEqual(permissions.required(method, path), need, path)
        users.create(self.conn, 'viewer', PW, 'viewer')
        tailnet(self.readings['pve'])
        p = mock.patch('storageforge_index.lockdown._answers', self.probe)
        p.start()
        self.addCleanup(p.stop)
        app = server.create_app(server.App(self.db), 's' * 48)
        admin, viewer = app.test_client(), app.test_client()
        self.assertEqual(sign_in(viewer, 'viewer').status_code, 200)
        self.assertEqual(sign_in(admin, 'gabe', fresh=False).status_code, 200)
        hosts = {h['host'] for h in viewer.get('/api/lockdown').get_json()['hosts']}
        self.assertTrue({'pve', 'nas'} <= hosts, hosts)
        self.assertTrue(viewer.get('/api/lockdown/pve/preflight').get_json()['ok'])
        self.assertEqual(viewer.post('/api/lockdown/plan', json={'hosts': ['pve'], 'mode': 'observe', 'rollback': 10}).status_code, 403)
        stale = admin.post('/api/lockdown/plan', json={'hosts': ['pve'], 'mode': 'observe', 'rollback': 10})
        self.assertEqual((stale.status_code, stale.get_json().get('reauth')), (403, True), 'a fresh second factor first')
        self.assertEqual(confirm(admin).status_code, 200)
        bad = admin.post('/api/lockdown/pve', json={'exempt': [{'cidr': '100.64.0.0/10', 'ports': [], 'why': 'tailnet'}]})
        self.assertEqual(bad.status_code, 400, 'never the tailnet range')
        ok = admin.post('/api/lockdown/pve', json={'exempt': [{'iface': 'tailscale0', 'ports': [], 'why': 'the tailnet'}]})
        self.assertEqual((ok.status_code, ok.get_json()['exempt'][0]['iface']), (200, 'tailscale0'), ok.get_json())
        enforce = admin.post('/api/lockdown/plan', json={'hosts': ['pve'], 'mode': 'enforce', 'rollback': 10})
        self.assertEqual(enforce.status_code, 400)
        self.assertIn('observed', enforce.get_json()['error'])
        made = admin.post('/api/lockdown/plan', json={'hosts': ['pve'], 'mode': 'observe', 'rollback': 10})
        self.assertEqual(made.status_code, 200, made.get_json())
        wrong = admin.post('/api/lockdown/pve/ack', json={'what': 'single_path', 'typed': 'yes'})
        self.assertEqual(wrong.status_code, 400)
        self.assertEqual(admin.post('/api/lockdown/pve/ack', json={'what': 'single_path', 'typed': 'pve has one path'}).status_code, 200)
        self.assertEqual(admin.post('/api/lockdown/pve/fix', json={'fix': {'type': 'reboot'}}).status_code, 400)
        fixed = admin.post('/api/lockdown/pve/fix', json={'fix': {'type': 'exempt', 'entry': {'cidr': '192.168.1.14', 'ports': [22, 8006], 'why': 'cluster peer pve2'}}})
        self.assertEqual(fixed.status_code, 200, fixed.get_json())
        self.assertEqual([e.get('cidr') or e.get('iface') for e in lockdown.get(self.conn, 'pve')['exempt']], ['tailscale0', '192.168.1.14/32'])
        self.assertEqual(admin.post('/api/lockdown/settings', json={'controller_machine': None}).status_code, 200)
        # a body out of shape is a 400, a host never scanned a 404: never a 500
        for path, body in (('/api/lockdown/pve/fix', {'fix': 'x'}), ('/api/lockdown/pve', {'exempt': 5}), ('/api/lockdown/pve', {'breakglass': 'x'}),
                           ('/api/lockdown/plan', {'hosts': 'pve'}), ('/api/lockdown/settings', {'controller_machine': 5}),
                           ('/api/lockdown/settings', {'controller_machine': 'nowhere'}), ('/api/lockdown/pve/fix', {'fix': {'type': 'moves', 'plan_id': 'x'}})):
            with self.subTest(path, body=body):
                self.assertEqual(admin.post(path, json=body).status_code, 400)
        self.assertEqual(admin.post('/api/lockdown/nowhere/ack', json={'what': 'single_path', 'typed': 'x'}).status_code, 404)
        self.assertEqual(admin.get('/api/lockdown/nowhere/preflight').status_code, 404)
        actions = [tuple(r) for r in self.conn.all("SELECT action, outcome FROM audit_log WHERE action LIKE 'lockdown.%' ORDER BY audit_id")]
        self.assertEqual(actions[:8], [('lockdown.host', 'ok'), ('lockdown.plan', 'denied'), ('lockdown.plan', 'ok'), ('lockdown.ack', 'denied'),
                                       ('lockdown.ack', 'ok'), ('lockdown.fix', 'denied'), ('lockdown.fix', 'ok'), ('lockdown.settings', 'ok')])

    def test_what_another_page_guards_keeps_its_permission(self):
        """A move step takes plans.edit and an API connection keys.manage, as on their own pages; a plan takes plans.edit; and a move
        step is pointed at the storage network from here only when it is one of this host's."""
        pid = moves.save_plan(self.conn, {'name': 'nightly', 'steps': [
            {'id': 's1', 'method': 'mirror', 'src': {'host': 'pve', 'path': '/srv/a'}, 'dst': {'host': 'nas', 'path': '/backup/a'}},
            {'id': 's2', 'method': 'mirror', 'src': {'host': 'nas', 'path': '/srv/b'}, 'dst': {'host': 'pve2', 'path': '/b'}}]}, 'gabe')
        users.save_role(self.conn, 'fencer', 'security only', ['security.view', 'security.manage', 'hosts.view'], 'test', True)
        users.create(self.conn, 'fence', PW, 'fencer')
        users.create(self.conn, 'op', PW, 'operator')
        p = mock.patch('storageforge_index.lockdown._answers', self.probe)
        p.start()
        self.addCleanup(p.stop)
        app = server.create_app(server.App(self.db), 's' * 48)
        fence, op, admin = app.test_client(), app.test_client(), app.test_client()
        for c, who in ((fence, 'fence'), (op, 'op'), (admin, 'gabe')):
            self.assertEqual(sign_in(c, who).status_code, 200)
        moved = {'fix': {'type': 'moves', 'plan_id': pid, 'step': 's1', 'peer_via': 'sfnet'}}
        api = {'fix': {'type': 'apiconn', 'conn_id': 1, 'address': '10.203.0.3'}}
        self.assertEqual(fence.post('/api/lockdown/pve/fix', json=moved).status_code, 403)
        self.assertEqual(fence.post('/api/lockdown/plan', json={'hosts': ['pve'], 'mode': 'observe', 'rollback': 10}).status_code, 403)
        self.assertEqual(op.post('/api/lockdown/pve/fix', json=api).status_code, 403, 'the operator role does not hold keys.manage')
        wrong = op.post('/api/lockdown/pve/fix', json={'fix': {'type': 'moves', 'plan_id': pid, 'step': 's2'}})
        self.assertEqual(wrong.status_code, 400, 'nas to pve2 is no step of pve')
        self.assertNotIn('peer_via', moves.get_plan(self.conn, pid)['steps'][1]['options'])
        self.assertEqual(op.post('/api/lockdown/pve/fix', json=moved).status_code, 200)
        self.assertEqual(moves.get_plan(self.conn, pid)['steps'][0]['options']['peer_via'], 'sfnet')
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action = 'lockdown.fix' AND outcome = 'denied'"), 3)

    def test_the_preflight_probes_each_port_once_a_minute_whoever_asks(self):
        seen = []
        p = mock.patch('storageforge_index.lockdown._answers', lambda a, port, tls: seen.append((a, port)))
        p.start()
        self.addCleanup(p.stop)
        users.create(self.conn, 'viewer', PW, 'viewer')
        app = server.create_app(server.App(self.db), 's' * 48)
        v = app.test_client()
        sign_in(v, 'viewer')
        for _ in range(3):
            self.assertEqual(v.get('/api/lockdown/pve/preflight').status_code, 200)
        self.assertEqual(seen, [('10.203.0.3', 22), ('10.203.0.3', 8006)])


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class InTheBrowser(Base):
    """The tab and a host's details, drawn from the routes in a real browser: every string from the locale, nothing left untranslated."""

    def test_the_tab_and_a_hosts_details(self):
        from werkzeug.serving import make_server
        self.readings['pve']['lockdown'].update(loaded=True, log=[f'{int(time.time())}.5 pve kernel: sf-lockdown IN=tailscale0 OUT= SRC=100.100.1.2 DST=10.0.0.3 LEN=60 PROTO=TCP SPT=40000 DPT=22 SYN'])
        self.readings['pve']['lockdown']['interfaces'].append('tailscale0')
        p = mock.patch('storageforge_index.lockdown._answers', self.probe)
        p.start()
        self.addCleanup(p.stop)
        http = make_server('127.0.0.1', 0, server.create_app(server.App(self.db), 's' * 48), threaded=True)
        threading.Thread(target=http.serve_forever, daemon=True).start()
        self.addCleanup(http.shutdown)
        base = f'http://127.0.0.1:{http.server_port}'
        pw = sync_playwright().start()
        self.addCleanup(pw.stop)
        browser = pw.chromium.launch()
        self.addCleanup(browser.close)
        page = browser.new_page()
        page.set_default_timeout(30000)
        errors = []
        page.on('pageerror', lambda e: errors.append(e.stack or str(e)))
        sign_in_page(page, base, 'gabe')
        page.wait_for_url(base + '/**')
        page.wait_for_selector('html[data-route-ready]', state='attached')
        page.wait_for_load_state('load')                     # lockdownview.js is one of the last scripts
        text = page.evaluate("""async () => {
            const box = document.createElement('div'); document.body.append(box);
            await lockdownTab(box);
            const list = box.innerText;
            LKD.host = 'pve'; LKD.pf.pve = await getJSON('/api/lockdown/pve/preflight');
            await lockdownTab(box);
            return [list, box.innerText, box.querySelectorAll('#lkd-details section').length];
        }""")
        self.assertEqual(errors, [])
        listed, details, sections = text
        self.assertIn('pve', listed)
        self.assertIn('the canary', listed)
        self.assertEqual(sections, 7)
        self.assertIn('100.100.1.2 (tailscale0)', details)
        self.assertIn('tailnet (tailscale0)', details, 'the would-cut list names a tailnet source as one')
        self.assertIn('rack 2', details)
        self.assertNotRegex(details, r'\block\.[a-z_]+', 'no key left untranslated')
        # a host under lockdown whose lifeline opened: its findings, the lifeline, its exposure check and its runbook
        lockdown.confirmed(self.conn, 'nas', 'enforce', now=int(time.time()) - 3600)
        self.readings['nas']['lockdown']['lifeline'] = {'open': {'opened_at': int(time.time()) - 60, 'reason': 'no-handshake', 'fresh_since': None, 'closed_at': None},
                                                        'last': None}
        listed, details = page.evaluate("""async () => {
            const box = document.createElement('div'); document.body.append(box);
            LKD.host = 'nas';
            await lockdownTab(box);
            return [box.querySelector('table').innerText, box.querySelector('#lkd-details').innerText];
        }""")
        self.assertEqual(errors, [])
        self.assertIn('1 finding(s)', listed)
        self.assertIn('(the canary)', listed)
        for want in ('over the private network only', 'opened its lifeline', 'Lifeline open', 'Exposure check due', 'storageforge-fwrules lock-off',
                     'When the private network is down', 'Unlock all'):
            self.assertIn(want, details + page.evaluate("document.body.innerText"), want)
        self.assertNotRegex(details, r'\block\.[a-z_]+', 'no key left untranslated')


class Repointed(unittest.TestCase):
    """An API connection reached at another address keeps the URL's name in the TLS handshake and its pinned certificate."""

    def test_the_name_in_the_handshake_is_the_urls(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        k = ec.generate_private_key(ec.SECP384R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'pve.lan')])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(1).not_valid_before(
            now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1)).sign(k, hashes.SHA384())
        (d / 'c.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (d / 'k.pem').write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(d / 'c.pem', d / 'k.pem')
        names = []
        ctx.sni_callback = lambda s, n, c: names.append(n)
        srv = socket.socket()
        srv.bind(('127.0.0.1', 0))
        srv.listen(4)
        self.addCleanup(srv.close)
        port = srv.getsockname()[1]

        def serve():
            for _ in range(2):
                try:
                    c, _ = srv.accept()
                    with ctx.wrap_socket(c, server_side=True) as s:
                        s.recv(1)
                except OSError:
                    pass
        threading.Thread(target=serve, daemon=True).start()
        # pve.lan does not resolve: only the address it is pointed at can reach it
        got = apiconn.offered(f'https://pve.lan:{port}', connect='127.0.0.1')
        self.assertEqual(got['sha256'], apiconn.fingerprint(cert.public_bytes(serialization.Encoding.DER)))
        row = {'kind': 'pve', 'token_id': 'u@pam!t', 'base_url': f'https://pve.lan:{port}', 'cert_sha256': got['sha256'], 'connect_via': '127.0.0.1', 'name': 'x', 'conn_id': 1}
        c = apiconn.Client(row, 'secret')
        h = c._pinned()
        h.close()
        self.assertEqual(names, ['pve.lan', 'pve.lan'])


NS_OK = bool(shutil.which('nft') and shutil.which('unshare') and shutil.which('nsenter')) \
    and subprocess.run(['unshare', '-rn', 'true'], capture_output=True).returncode == 0
# a TCP SYN written straight onto the far end of a veth, so it arrives on the near end from an address that is not this host's
SYN = r"""
import socket, struct, sys
def csum(b):
    if len(b) % 2: b += b'\0'
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff
out, dmac, smac, src, dst, port, n = sys.argv[1:8]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((out, 0))
for i in range(int(n)):
    tcp = struct.pack('!HHIIBBHHH', 40000 + i, int(port), 1, 0, 5 << 4, 2, 64240, 0, 0)
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack('!BBH', 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack('!H', csum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), i + 1, 0, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]
    s.send(bytes.fromhex(dmac.replace(':', '')) + bytes.fromhex(smac.replace(':', '')) + b'\x08\x00' + ip + tcp)
"""
WIRE = """set -e
ip link add sf0 type veth peer name peer-sf
ip link add lan0 type veth peer name peer-lan
ip addr add 10.203.0.2/20 dev sf0
ip addr add 192.168.50.2/24 dev lan0
for i in sf0 peer-sf lan0 peer-lan; do ip link set "$i" up; done
mac() { ip -o link show "$1" | grep -o 'link/ether [0-9a-f:]*' | cut -d' ' -f2; }
"""


@unittest.skipUnless(NS_OK and shutil.which('python3'), 'needs nft, unshare, nsenter and python3, and a user namespace')
class StepOnAHost(unittest.TestCase):
    """The mgmt-lockdown step in bash, with storageforge-fwrules and the real nft of a network namespace and stand-ins for systemd."""

    EXEMPT = 'iface:tailscale0 * tailnet\n192.168.50.7/32 22 the admin laptop'

    def setUp(self):
        try:
            from test_fwrules_v2 import STUBS, fwrules_text
            from test_wave_net import Namespace
        except ImportError:
            from tests.test_fwrules_v2 import STUBS, fwrules_text
            from tests.test_wave_net import Namespace
        self.Namespace = Namespace
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.bin = self.d / 'bin'
        self.bin.mkdir()
        for name, body in STUBS.items():
            (self.bin / name).write_text(f'#!/bin/bash\n{body}\n')
            (self.bin / name).chmod(0o755)
        prog = self.d / 'storageforge-fwrules'
        prog.write_text(fwrules_text(self.bin))
        prog.chmod(0o755)
        self.dir = self.d / 'fw'
        self.env = {**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}', 'LOG': str(self.d / 'log'), 'SF_FW_DIR': str(self.dir),
                    'SF_FW_UNDO': str(self.d / 'undo'), 'PROG': str(prog), 'FW': str(prog), 'SYN': SYN}
        self.ns = Namespace()
        self.addCleanup(lambda: self.ns.close())
        self.body = changes.bash_fn(steps_infra.BASH, 'fw_need_nft') + steps_lockdown.BASH
        self.sfnet_text(admin=True)

    def sfnet_text(self, admin=True):
        rule = '    tcp dport { 22, 8006 } counter accept comment "sfnet-self-admin"\n' if admin else ''
        (self.d / 'sfnet.nft').write_text('table inet storageforge_sfnet {\n  chain input {\n    type filter hook input priority -140; policy accept;\n'
                                          + rule + '  }\n}\n')

    def sh(self, script, ok=True):
        r = self.ns.run(script, self.env)
        if ok:
            self.assertEqual(r.returncode, 0, f'{r.stdout}{r.stderr}')
        return r.stdout

    def sfnet(self):
        self.sh('ip tuntap add dev tailscale0 mode tun 2>/dev/null || true')         # the exempted tailnet interface: a tunnel
        self.sh('"$FW" sfnet-set "$1" s0 2>&1'.replace('"$1"', str(self.d / 'sfnet.nft')))

    def step(self, mode='observe', roll='10', exempt=EXEMPT, ports='22,8006', life='', lifeline=None):
        p = {'mode': mode, 'iface': 'sf0', 'ports': ports, 'exempt': exempt, 'rollback': roll, 'sshport': '22', 'lifeline_from': life}
        words = steps_lockdown._args(None, {'host': 'pve', 'params': p})
        if lifeline:                                   # the lifeline program, its configuration and its units
            words[4:8] = lifeline
        harness = ('set -u\nok() { echo "ok: $*"; }; conflict() { echo "conflict: $*"; PROBLEMS=$((PROBLEMS + 1)); }; info() { echo "info: $*"; }\n'
                   'act() { echo "doing: $*"; }\nmissing() { echo "missing: $*"; }\npkg_add() { return 1; }\nPROBLEMS=0 APPLY=1\nfw_tool() { FW=$PROG; }\n')
        words = [mode, roll, 'sf0'] + words
        return self.sh(harness + self.body + '\nt_mgmt_lockdown ' + ' '.join(f"'{w}'" for w in words) + '\nexit $((PROBLEMS > 0))\n', ok=False)

    def table(self):
        return self.sh('nft list table inet storageforge_lockdown 2>/dev/null || true')

    def reboot(self):
        (self.d / 'log.timers').unlink(missing_ok=True)
        self.ns.close()
        self.ns = self.Namespace()
        self.sh('ip tuntap add dev tailscale0 mode tun')
        return self.sh('"$FW" boot')

    def test_armed_set_and_a_reboot_without_the_confirm_takes_it_back(self):
        self.assertIn('conflict: the storage network rules are not loaded here', self.step())
        self.assertEqual(self.table(), '')
        self.sfnet()
        out = self.step()
        self.assertNotIn('conflict', out)
        self.assertIn('LOCK-ROLLBACK armed 10', out)
        self.assertNotIn('FW-ROLLBACK armed', out, 'the generic confirm would confirm the other unit: the lockdown says its own')
        self.assertIn('LOCKDOWN-MODE observe', out)
        t = self.table()
        self.assertIn('iifname "tailscale0" return', t)
        self.assertNotRegex(t, r'\bdrop\b')
        self.assertTrue((self.dir / 'pending.sf-lock-rollback').exists())
        self.assertFalse((self.dir / 'pending.sf-fw-rollback').exists())
        self.assertIn('systemd-run --quiet --unit=sf-lock-rollback', (self.d / 'log').read_text())
        # armed: a second plan waits for this one's confirm or revert
        self.assertIn('sf-lock-rollback is armed', self.step())
        # the machine restarts before the confirm: boot takes the table back, and the storage network rules stay
        out = self.reboot()
        self.assertIn('FW-ROLLBACK reverted', out)
        self.assertEqual(self.table(), '')
        self.assertIn('storageforge_sfnet', self.sh('nft list tables'))
        self.assertFalse((self.dir / 'lockdown.nft').exists())

    def test_confirmed_it_comes_back_with_boot_counts_and_absent_takes_it_away(self):
        self.sfnet()
        self.step()
        self.assertIn('FW-ROLLBACK confirmed', self.sh(steps_lockdown.LOCK_CONFIRM_SCRIPT.replace('/usr/local/sbin/storageforge-fwrules', '"$FW"')))
        self.reboot()
        self.assertIn('lock-port-8006', self.table())
        out = self.step()
        self.assertNotIn('doing:', out)
        self.assertIn('ok: the lockdown observes ports 22,8006', out)
        # new connections to 22 from the LAN are counted and let through; over sf0 and from the exempt laptop they are not counted
        self.sh(WIRE + 'python3 -c "$SYN" peer-lan "$(mac lan0)" "$(mac peer-lan)" 192.168.50.9 192.168.50.2 22 3\n'
                'python3 -c "$SYN" peer-lan "$(mac lan0)" "$(mac peer-lan)" 192.168.50.7 192.168.50.2 22 2\n'
                'python3 -c "$SYN" peer-sf "$(mac sf0)" "$(mac peer-sf)" 10.203.0.9 10.203.0.2 22 4\nsleep 0.3\n')
        fw = firewall.model({'tools': ['nft'], 'nft': self.sh('nft -j list tables; echo; nft -j list table inet storageforge_lockdown; echo; nft -j list table inet storageforge_sfnet')})
        reading = {'firewall': fw}
        self.assertEqual(lockdown.counters(reading), {22: 3, 8006: 0})
        self.assertEqual(lockdown.table_on_host(reading), 'observe')
        # absent, under the timer too; the timer brings it back
        out = self.step('absent')
        self.assertIn('LOCK-ROLLBACK armed', out)
        self.assertEqual(self.table(), '')
        self.sh('"$FW" revert sf-lock-rollback')
        self.assertIn('lock-port-22', self.table())

    def test_refused_on_the_host(self):
        self.sfnet()
        self.assertIn('conflict: a lockdown needs a rollback timer', self.step(roll=''))
        p = {'mode': 'observe', 'iface': 'sf0', 'ports': '22', 'exempt': '', 'rollback': '10'}
        b64, sha = steps_lockdown._args(None, {'params': p})[:2]
        bad = base64.b64encode(base64.b64decode(b64).replace(b'return comment "lock-sfnet"', b'drop')).decode()
        harness = ('set -u\nok() { echo "ok: $*"; }; conflict() { echo "conflict: $*"; }; act() { echo "doing: $*"; }\nAPPLY=1\nfw_tool() { FW=$PROG; }\n')
        out = self.sh(harness + changes.bash_fn(steps_infra.BASH, 'fw_need_nft') + steps_lockdown.BASH + f"\nt_mgmt_lockdown observe 10 sf0 '{bad}' {sha} 22\n")
        self.assertIn('did not decode to what the controller wrote', out)
        bad_sha = hashlib.sha256(base64.b64decode(bad)).hexdigest()
        out = self.sh(harness + changes.bash_fn(steps_infra.BASH, 'fw_need_nft') + steps_lockdown.BASH + f"\nt_mgmt_lockdown observe 10 sf0 '{bad}' {bad_sha} 22\n")
        self.assertIn('an observe table holds a drop', out)
        self.assertEqual(self.table(), '')

    def test_refused_without_the_admin_rule_on_the_storage_network(self):
        self.sfnet_text(admin=False)
        self.sfnet()
        self.assertIn('do not let the controller and the operator devices in on the locked ports (sfnet-self-admin)', self.step())
        self.assertEqual(self.table(), '')

    def test_an_exempted_interface_must_be_a_tunnel_off_the_default_route(self):
        self.sfnet()
        self.sh(WIRE)
        out = self.step(exempt='iface:lan0 * the lan')
        self.assertIn('the exempted interface lan0 is no tunnel interface here (link/ether)', out)
        self.assertIn('the exempted interface eth7 is no tunnel interface here (not there)', self.step(exempt='iface:eth7 22 a name not here'))
        self.sh('ip link set tailscale0 up && ip route add default dev tailscale0')
        self.assertIn('the exempted interface tailscale0 carries the default route here', self.step())
        self.assertEqual(self.table(), '')
        self.sh('ip route del default dev tailscale0')
        self.assertNotIn('conflict', self.step())

    def test_the_log_takes_a_few_lines_from_one_source_and_more_from_many(self):
        """A flood from one source gets 3 lines (its burst), and other sources still get theirs, up to the share of all of them."""
        self.sfnet()
        self.assertNotIn('conflict', self.step())
        self.sh(WIRE + 'python3 -c "$SYN" peer-lan "$(mac lan0)" "$(mac peer-lan)" 192.168.50.9 192.168.50.2 22 12\n'
                + ''.join(f'python3 -c "$SYN" peer-lan "$(mac lan0)" "$(mac peer-lan)" 192.168.50.{20 + i} 192.168.50.2 8006 1\n' for i in range(5))
                + 'sleep 0.3\n')
        fw = firewall.model({'tools': ['nft'], 'nft': self.sh('nft -j list tables; echo; nft -j list table inet storageforge_lockdown')})
        logged = {r['comment']: r['packets'] for r in fw['rules'] if str(r.get('comment') or '').startswith('lock-log')}
        self.assertEqual(logged, {'lock-log4': 3 + 5, 'lock-log6': 0})
        self.assertEqual(lockdown.counters({'firewall': fw}), {22: 12, 8006: 5}, 'the counters count every new connection still')
        self.assertIn('192.168.50.9', self.sh('nft list set inet storageforge_lockdown lock_src4'))


if __name__ == '__main__':
    unittest.main()


@unittest.skipUnless(NS_OK and shutil.which('python3'), 'needs nft, unshare, nsenter and python3, and a user namespace')
class AdminRuleOnAHost(Base):
    """The plan's own path, with nothing stood in for between the plan and nft: the sfnet-rules step the lockdown plan saves writes
    the member's real table (accessrules.member_ruleset), which lets the controller in on 8006 over sf0 while the default deny still
    drops another member there; the host's lockdown step then loads, and refuses without that table. Before, the admin rule came
    only once the row's mode was observe, which plan() set after the preflight had already needed 8006 to answer: no host with a
    panel besides SSH could be planned."""

    def setUp(self):
        super().setUp()
        st = StepOnAHost('test_refused_on_the_host')
        st.setUp()
        for fn, a, kw in st._cleanups:           # its namespace and folder go with this test, in the order it would take them
            self.addCleanup(fn, *a, **kw)
        st._cleanups = []
        self.st = st
        self.net['members'][1]['address'] = '10.203.0.2'          # pve is the namespace: sf0 has 10.203.0.2
        self.route['pve'] = '10.203.0.2'

    def task(self, plan, kind):
        return next(t for t in plan['tasks'] if t['host'] == 'pve' and t['type'] == kind)

    def load(self, task):
        b64 = steps_sfnetrules._args(self.conn, task)[0]
        self.assertTrue(b64, 'the member\'s table builds')
        (self.st.d / 'sfnet.nft').write_bytes(base64.b64decode(b64))
        self.st.sfnet()

    def admitted(self):
        fw = firewall.model({'tools': ['nft'], 'nft': self.st.sh('nft -j list tables; echo; nft -j list table inet storageforge_sfnet')})
        return sum(r['packets'] or 0 for r in fw['rules'] if r.get('comment') == 'sfnet-self-admin')

    def test_the_plan_opens_the_panel_to_the_controller_and_the_step_then_loads(self):
        self.answering = {('10.203.0.2', 22)}                      # 8006 cannot answer yet: nothing lets the controller in on it
        made = lockdown.plan(self.conn, ['pve'], 'observe', 10, actor='gabe', probe=self.probe)
        plan = changes.get_plan(self.conn, made['plan_id'])
        self.assertEqual(lockdown.get(self.conn, 'pve')['mode'], 'absent')
        # without the plan's lockports, the table this member gets has no admin rule: what the plan saved before this fix
        bare = dict(self.task(plan, 'sfnet-rules'), params={'state': 'present', 'rollback': '10'})
        self.assertNotIn(b'sfnet-self-admin', base64.b64decode(steps_sfnetrules._args(self.conn, bare)[0]))
        self.load(self.task(plan, 'sfnet-rules'))
        self.st.sh(WIRE + 'python3 -c "$SYN" peer-sf "$(mac sf0)" "$(mac peer-sf)" 10.203.0.1 10.203.0.2 8006 3\n'
                   'python3 -c "$SYN" peer-sf "$(mac sf0)" "$(mac peer-sf)" 10.203.0.5 10.203.0.2 8006 4\nsleep 0.3\n')
        self.assertEqual(self.admitted(), 3, 'the controller over sf0 to 8006: let in by the admin rule; another member: not')
        mine = self.task(plan, 'mgmt-lockdown')['params']
        out = self.st.step(exempt=mine['exempt'], ports=mine['ports'])
        self.assertNotIn('conflict', out)
        self.assertIn('LOCKDOWN-MODE observe', out)

    def test_the_step_refuses_on_the_table_without_the_admin_rule(self):
        made = lockdown.plan(self.conn, ['pve'], 'observe', 10, actor='gabe', probe=self.probe)
        plan = changes.get_plan(self.conn, made['plan_id'])
        self.load(dict(self.task(plan, 'sfnet-rules'), params={'state': 'present', 'rollback': '10'}))
        self.assertIn('(sfnet-self-admin)', self.st.step(exempt='', ports=self.task(plan, 'mgmt-lockdown')['params']['ports']))
        self.assertEqual(self.st.table(), '')


class OnlyFromTheLockdownTab(Base):
    """A lockdown step, and the ports a lockdown opens on the storage network, are saved by lockdown.plan only: the Changes page
    (plans.edit) cannot save one past security.manage, the second factor, the preconditions and the audit log."""

    def test_save_plan_refuses_them_from_anywhere_else(self):
        step = {'host': 'pve', 'type': 'mgmt-lockdown', 'params': {'mode': 'observe', 'iface': 'sf0', 'ports': '22,8006', 'exempt': '', 'rollback': '10'}}
        for tasks in ([step], [{'host': 'pve', 'type': 'sfnet-rules', 'params': {'state': 'present', 'rollback': '10', 'lockports': '8006'}}]):
            with self.subTest(tasks[0]['type']), self.assertRaises(ValueError) as e:
                changes.save_plan(self.conn, {'name': 'mine', 'tasks': tasks}, 'gabe', typed=True)
            self.assertIn('Lockdown tab', str(e.exception))
            with self.assertRaises(ValueError):
                changes.stage(self.conn, 'mine', tasks, 'gabe')
        changes.save_plan(self.conn, {'name': 'rules', 'tasks': [{'host': 'pve', 'type': 'sfnet-rules', 'params': {'state': 'present', 'rollback': '10'}}]}, 'gabe')
        pid = lockdown.plan(self.conn, ['pve'], 'observe', 10, actor='gabe', probe=self.probe)['plan_id']
        with self.assertRaises(ValueError):          # nor edited there afterwards
            changes.save_plan(self.conn, {'name': 'edited', 'tasks': changes.get_plan(self.conn, pid)['tasks']}, 'gabe', pid, typed=True)

    def test_the_changes_route_refuses_it(self):
        users.create(self.conn, 'op', PW, 'operator')
        app = server.create_app(server.App(self.db), 's' * 48)
        c = app.test_client()
        sign_in(c, 'op')
        r = c.post('/api/changes', json={'name': 'mine', 'tasks': [{'host': 'pve', 'type': 'mgmt-lockdown', 'params': {
            'mode': 'observe', 'iface': 'sf0', 'ports': '22', 'exempt': '', 'rollback': '10'}}]})
        self.assertEqual(r.status_code, 400)
        self.assertIn('Lockdown tab', r.get_json()['error'])
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM change_plans'), 0)

    def test_lockports_must_be_ports_the_lockdown_fences(self):
        with self.assertRaises(ar.AccessError):
            ar.member_ruleset(self.conn, 'pve', '', '3306')       # mariadb: no panel, never opened this way
        self.assertIn('sfnet-self-admin', ar.member_ruleset(self.conn, 'pve', '', '22,8006')[0])
