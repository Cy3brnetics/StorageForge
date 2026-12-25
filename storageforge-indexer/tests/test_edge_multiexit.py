"""Several exits per resource, all active (resourceexits.py, exithealth.py): the exit and standby of before migrated, roles and drain,
health with its hysteresis, the DNS records that follow the healthy exits and are never empty, the TTL within each host's limits,
pinning, the audit and the alerts of a change made without a plan, the exits' mesh (peers, certificate tokens, probes), and a
remote device on any exit reaching every private resource it is allowed, its rules applied at the exit it is on."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import json
import socket
import ssl
import sqlite3
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

from storageforge_edge import compile_nginx as cn
from storageforge_edge import dnsproviders, dnsrecords as dr, edgeexits, edgenet, exithealth, monitor, plans, resourceexits, seal, store
from storageforge_edge import exit as ex
from storageforge_index import sfnet

from test_edge_devices import DeviceCase
from test_edge_dns import DnsCase
from test_edge_sites import ALL, SiteCase

T0 = 1_900_000_000


class Migration(unittest.TestCase):
    def test_the_exit_and_standby_of_before_become_an_active_exit_and_a_standby(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = store.connect(Path(tmp) / 'edge.db')
            self.addCleanup(conn.close)
            before = 10                          # migration 11 is the one this tests
            for number, sql in enumerate(store.MIGRATIONS[:before], start=1):
                conn.executescript(f'BEGIN IMMEDIATE;\n{sql}\nPRAGMA user_version = {number};\nCOMMIT;')
            for n in ('exit1', 'exit2'):
                conn.execute("INSERT INTO edge_nodes (name, kind, wg_public, sign_public, enrolled_at) VALUES (?, 'exit', 'k', '{}', 0)", (n,))
            for name, exit_, standby in (('files', 'exit1', 'exit2'), ('wiki', 'exit2', None), ('cold', None, None)):
                conn.execute("INSERT INTO edge_resources (name, domain, exit_host, standby_host, protocol, created_at, created_by) "
                             "VALUES (?, ?, ?, ?, 'https', 0, 'test')", (name, f'{name}.example.org', exit_, standby))
            self.assertEqual(store.migrate(conn), len(store.MIGRATIONS))
            self.assertEqual([(e['exit'], e['role']) for e in resourceexits.exits_of(conn, 'files')], [('exit1', 'active'), ('exit2', 'standby')])
            self.assertEqual([(e['exit'], e['role']) for e in resourceexits.exits_of(conn, 'wiki')], [('exit2', 'active')])
            self.assertEqual(resourceexits.exits_of(conn, 'cold'), [])
            ports = [r[0] for r in conn.execute('SELECT relay_port FROM edge_resources ORDER BY name').fetchall()]
            self.assertEqual(len(set(ports)), 3)
            self.assertTrue(all(cn.RELAY_PORTS[0] <= p <= cn.RELAY_PORTS[1] for p in ports))
            with self.assertRaises(sqlite3.IntegrityError, msg='a role is active, standby or drain'):
                conn.execute("INSERT INTO edge_resource_exits (resource, exit, position, role) VALUES ('cold', 'exit1', 1, 'spare')")


class Roles(SiteCase):
    def setUp(self):
        super().setUp()
        self.add_site()
        self.plan('target-add', resource='files', site='home', address='192.168.1.10', port=443)

    def certs(self, node):
        m = self.files_of(node)
        return json.loads(next(f['content'] for f in m['files'] if f['path'] == 'exit/certs.json'))['domains']

    def test_several_active_exits_each_get_the_whole_resource(self):
        done = self.plan('resource-exit', name='files', exits=[{'exit': 'exit1', 'role': 'active'}, {'exit': 'exit2', 'role': 'active'}])
        self.assertEqual(done['plan']['result']['records_follow'], [{'resource': 'files', 'exits': ['exit1', 'exit2']}])
        for node in ('exit1', 'exit2'):
            paths = {f['path'] for f in self.files_of(node)['files']}
            self.assertTrue({'exit/http/files.conf', 'exit/modsec/files.conf'} <= paths, node)
            self.assertIn({'domain': 'files.example.org', 'role': 'exit'}, self.certs(node), node)
        with self.e.ctl.connect() as conn:
            self.assertEqual(plans.current(conn, 'route:files')['exits'], ['exit1: active', 'exit2: active'])
            legacy = conn.execute("SELECT exit_host, standby_host FROM edge_resources WHERE name = 'files'").fetchone()
        self.assertEqual(legacy, ('exit1', None), 'the columns of before kept in step: the first active exit')
        home = self.targets_conf('home')
        self.assertIn('exit1', home)
        self.assertIn('exit2', home)

    def test_a_standby_and_a_drained_exit_are_configured_too(self):
        self.plan('resource-exit', name='files', exits=['exit1', {'exit': 'exit2', 'role': 'standby'}])
        self.assertIn({'domain': 'files.example.org', 'role': 'standby'}, self.certs('exit2'))
        self.plan('resource-exit', name='files', exits=['exit1', {'exit': 'exit2', 'role': 'drain'}])
        self.assertIn({'domain': 'files.example.org', 'role': 'drain'}, self.certs('exit2'))
        self.assertTrue(any(f['path'] == 'exit/http/files.conf' for f in self.files_of('exit2')['files']), 'kept configured')

    def test_what_a_list_of_exits_may_be(self):
        self.refused('resource-exit', 'listed twice', name='files', exits=['exit1', 'exit1'])
        self.refused('resource-exit', 'not an enrolled exit', name='files', exits=['exit9'])
        self.refused('resource-exit', 'role is one of', name='files', exits=[{'exit': 'exit1', 'role': 'spare'}])
        self.refused('resource-exit', 'weight', name='files', exits=[{'exit': 'exit1', 'weight': 0}])
        self.refused('resource-exit', 'not both', name='files', exits=['exit1'], exit='exit2')
        self.refused('resource-exit', 'at most', name='files', exits=['exit1'] * (resourceexits.MAX_EXITS + 1))
        self.plan('resource-exit', name='files', exits=['exit1', 'exit2'])
        self.refused('resource-exit', 'changes nothing', name='files', exits=['exit1', 'exit2'])
        self.plan('resource-exit', name='files', exit='exit2', standby='exit1')
        with self.e.ctl.connect() as conn:
            self.assertEqual([(e['exit'], e['role']) for e in resourceexits.exits_of(conn, 'files')], [('exit2', 'active'), ('exit1', 'standby')],
                             'a plan as before: the exit active, the standby second')

    def test_draining_an_exit_takes_it_out_of_every_resource_and_back(self):
        self.plan('resource-add', name='wiki', domain='wiki.example.org')
        self.plan('resource-exit', name='files', exits=['exit1', {'exit': 'exit2', 'role': 'standby'}])
        self.plan('resource-exit', name='wiki', exits=['exit2'])
        done = self.plan('exit-drain', exit='exit2', drain=True)
        self.assertEqual(sorted(done['plan']['result']['resources']), ['files', 'wiki'])
        with self.e.ctl.connect() as conn:
            self.assertTrue(resourceexits.drained(conn, 'exit2'))
            self.assertEqual(resourceexits.role_on(conn, 'files', 'exit2'), 'drain')
            self.assertEqual(exithealth.dns_set(conn, 'wiki')['mode'], 'last', 'its only exit drained: the records keep what they had')
        self.refused('exit-drain', 'changes nothing', exit='exit2', drain=True)
        self.plan('exit-drain', exit='exit2', drain=False)
        with self.e.ctl.connect() as conn:
            self.assertEqual(resourceexits.role_on(conn, 'files', 'exit2'), 'standby', 'its role of before')
            self.assertEqual(resourceexits.role_on(conn, 'wiki', 'exit2'), 'active')
        self.assertIn(('authelia:alice', 'exit-drain', 'ok'), self.e.audit())
        self.assertEqual(plans.PERMISSION['exit-drain'], 'change')

    def test_a_removed_exit_comes_off_its_resources(self):
        self.plan('resource-exit', name='files', exits=['exit1', 'exit2'])
        self.plan('node-remove', name='exit2')
        with self.e.ctl.connect() as conn:
            self.assertEqual(resourceexits.names_of(conn, 'files'), ['exit1'])


class Health(SiteCase):
    """exithealth on the controller's own database: heard, probes, the hysteresis and the set the records hold."""

    def setUp(self):
        super().setUp()
        self.plan('resource-exit', name='files', exits=['exit1', 'exit2'])
        self.heard(exit1=T0, exit2=T0)

    def heard(self, **at):
        with self.e.ctl.connect() as conn, store.tx(conn):
            for n, t in at.items():
                conn.execute('UPDATE edge_nodes SET last_pull = ?, last_ship = NULL WHERE name = ?', (t, n))

    def step(self, now):
        with self.e.ctl.connect() as conn, store.tx(conn):
            exithealth.step(conn, now)
            exithealth.follow(self.e.ctl, conn, now)
            return exithealth.dns_set(conn, 'files'), exithealth.states(conn)

    def test_a_silent_exit_is_down_only_after_the_hysteresis_and_up_again_after_its_own(self):
        s, h = self.step(T0)
        self.assertEqual(s['exits'], ['exit1', 'exit2'])
        self.assertEqual(h[('exit1', 'files')]['state'], 'up')
        self.heard(exit2=T0 + 200)
        t = T0 + 151                                     # exit1 not heard from for more than heard_seconds (150)
        s, h = self.step(t)
        self.assertEqual((h[('exit1', 'files')]['state'], h[('exit1', 'files')]['pending']), ('up', 'down'), 'pending, not yet down')
        s, h = self.step(t + 59)
        self.assertEqual(h[('exit1', 'files')]['state'], 'up')
        s, h = self.step(t + 60)                         # down_after (60) held
        self.assertEqual(h[('exit1', 'files')]['state'], 'down')
        self.assertEqual(s['exits'], ['exit2'])
        self.heard(exit1=t + 100, exit2=t + 100)
        s, h = self.step(t + 100)
        self.assertEqual((h[('exit1', 'files')]['state'], h[('exit1', 'files')]['pending']), ('down', 'up'))
        self.heard(exit1=t + 279, exit2=t + 279)
        s, h = self.step(t + 279)
        self.assertEqual(h[('exit1', 'files')]['state'], 'down', 'up_after (180) not yet held')
        self.heard(exit1=t + 280, exit2=t + 280)
        s, h = self.step(t + 280)
        self.assertEqual(h[('exit1', 'files')]['state'], 'up')
        self.assertEqual(s['exits'], ['exit1', 'exit2'])

    def test_a_blip_shorter_than_the_hysteresis_moves_nothing(self):
        self.step(T0)
        self.heard(exit2=T0 + 151)
        self.step(T0 + 151)                              # exit1 looks down
        self.heard(exit1=T0 + 160, exit2=T0 + 160)
        s, h = self.step(T0 + 160)                       # and up again before down_after
        self.assertEqual((h[('exit1', 'files')]['state'], h[('exit1', 'files')]['pending']), ('up', None))
        self.assertEqual(s['exits'], ['exit1', 'exit2'])

    def test_standbys_only_when_no_active_exit_is_healthy_and_never_empty(self):
        self.plan('resource-exit', name='files', exits=['exit1', {'exit': 'exit2', 'role': 'standby'}])
        s, _ = self.step(T0)
        self.assertEqual((s['exits'], s['mode']), (['exit1'], 'active'))
        self.heard(exit2=T0 + 300)
        self.step(T0 + 200)
        s, _ = self.step(T0 + 300)
        self.assertEqual((s['exits'], s['mode']), (['exit2'], 'standby'))
        self.step(T0 + 600)
        s, _ = self.step(T0 + 700)                       # now neither is heard from
        self.assertEqual((s['exits'], s['mode']), (['exit2'], 'last'), 'the last set, never empty')
        with self.e.ctl.connect() as conn:
            kinds = {(a[0], a[1], a[2]) for a in exithealth.alerts(conn, T0 + 700)}
        self.assertIn(('exits-all-down', 'files', 'crit'), kinds)
        self.assertIn(('exit-unhealthy', 'exit1', 'warn'), kinds)

    def test_a_new_exit_with_no_health_yet_counts_as_up_and_a_drained_one_never_counts(self):
        with self.e.ctl.connect() as conn:
            self.assertEqual(exithealth.dns_set(conn, 'files')['exits'], ['exit1', 'exit2'])
        self.plan('resource-exit', name='files', exits=['exit1', {'exit': 'exit2', 'role': 'drain'}])
        with self.e.ctl.connect() as conn:
            self.assertEqual(exithealth.dns_set(conn, 'files')['exits'], ['exit1'])

    def test_probes_from_the_other_exits_decide_and_a_public_path_that_never_worked_is_not_believed(self):
        self.step(T0)
        with self.e.ctl.connect() as conn, store.tx(conn):
            n = exithealth.take_probes(conn, 'exit2', {'probes': [
                {'exit': 'exit1', 'resource': 'files', 'path': 'mesh', 'ok': True, 'detail': 'HTTP 200', 'at': T0 + 10},
                {'exit': 'exit1', 'resource': 'files', 'path': 'public', 'ok': False, 'detail': 'no connection', 'at': T0 + 10},
                {'exit': 'exit2', 'resource': 'files', 'path': 'mesh', 'ok': False, 'at': T0 + 10},       # itself: not taken
                {'exit': 'exit1', 'resource': 'wiki', 'path': 'mesh', 'ok': False, 'at': T0 + 10},        # not its resource
                {'exit': 'exit1', 'resource': 'files', 'path': 'side', 'ok': False, 'at': T0 + 10}]}, T0 + 10)
            self.assertEqual(n, 2)
            o = exithealth.observe(conn, T0 + 10)[('exit1', 'files')]
        self.assertTrue(o['ok'], 'the public path never answered from exit2: its mesh probe stands in')
        self.assertEqual(o['probes'][0]['path'], 'mesh')
        with self.e.ctl.connect() as conn, store.tx(conn):
            exithealth.take_probes(conn, 'exit2', {'probes': [
                {'exit': 'exit1', 'resource': 'files', 'path': 'public', 'ok': True, 'detail': 'HTTP 403', 'at': T0 + 40}]}, T0 + 40)
            exithealth.take_probes(conn, 'exit2', {'probes': [
                {'exit': 'exit1', 'resource': 'files', 'path': 'public', 'ok': False, 'detail': 'HTTP 502: its targets do not answer', 'at': T0 + 70},
                {'exit': 'exit1', 'resource': 'files', 'path': 'mesh', 'ok': True, 'at': T0 + 70}]}, T0 + 70)
            o = exithealth.observe(conn, T0 + 70)[('exit1', 'files')]
        self.assertEqual((o['probes'][0]['path'], o['probes'][0]['ok']), ('public', False), 'the public path has worked: its 502 is believed')
        self.assertIn('502', o['why'])

    def probes(self, prober, ok, at, exit_='exit1', path='public'):
        with self.e.ctl.connect() as conn, store.tx(conn):
            exithealth.take_probes(conn, prober, {'probes': [{'exit': exit_, 'resource': 'files', 'path': path, 'ok': ok, 'detail': 'said', 'at': at}]}, at)

    def alerts(self, now):
        with self.e.ctl.connect() as conn:
            return {(a[0], a[1]) for a in exithealth.alerts(conn, now)}

    def run_to(self, t, end, **said):
        """Every 30 seconds from t to end: both exits heard from, and each prober saying what it says of exit1."""
        while t <= end:
            self.heard(exit1=t, exit2=t)
            for prober, ok in said.items():
                self.probes(prober, ok, t)
            got = self.step(t)
            t += 30
        return got

    def test_one_exits_word_does_not_take_the_other_out_of_the_records(self):
        self.run_to(T0, T0, exit2=True)
        s, h = self.run_to(T0 + 15, T0 + 600, exit2=False)
        self.assertEqual((h[('exit1', 'files')]['state'], s['exits']), ('up', ['exit1', 'exit2']), 'exit2 alone says so, and exit1 is heard from')
        self.assertIn('no second prober confirms it', h[('exit1', 'files')]['why'])
        self.assertIn(('exit-disputed', 'exit1/files'), self.alerts(T0 + 600))
        self.assertNotIn(('exit-disputed', 'exit1/files'), self.alerts(T0 + 30), 'not for a blip')
        # the controller reaches it: exit2 is outvoted, and nothing is disputed
        s, h = self.run_to(T0 + 615, T0 + 900, exit2=False, controller=True)
        self.assertEqual((h[('exit1', 'files')]['state'], s['exits']), ('up', ['exit1', 'exit2']))
        self.assertNotIn(('exit-disputed', 'exit1/files'), self.alerts(T0 + 900))

    def test_the_controllers_own_probe_confirms_a_dead_public_address_and_keeps_it_out(self):
        self.run_to(T0, T0, exit2=True, controller=True)
        s, h = self.run_to(T0 + 15, T0 + 90, exit2=False, controller=False)
        self.assertEqual((h[('exit1', 'files')]['state'], s['exits']), ('down', ['exit2']), 'still heard from, and two probers say down')
        # more than a day later neither public path has answered since: the exit does not come back for that
        late = T0 + 2 * 86400
        s, h = self.run_to(late, late + 300, exit2=False, controller=False)
        self.assertEqual((h[('exit1', 'files')]['state'], s['exits']), ('down', ['exit2']))
        # it answers the controller again: exit2 alone cannot hold it down
        s, h = self.run_to(late + 315, late + 600, exit2=False, controller=True)
        self.assertEqual((h[('exit1', 'files')]['state'], s['exits']), ('up', ['exit1', 'exit2']))

    def test_the_controller_alone_does_not_take_an_exit_out_and_a_silent_exit_needs_no_second_word(self):
        self.run_to(T0, T0, controller=True)
        s, h = self.run_to(T0 + 15, T0 + 300, controller=False)
        self.assertEqual(h[('exit1', 'files')]['state'], 'up', 'the controller lost its own way out')
        for t in range(T0 + 315, T0 + 700, 15):          # exit1 falls silent
            self.heard(exit2=t)
            self.probes('exit2', True, t - 10_000)
            self.probes('controller', False, t)
            s, h = self.step(t)
        self.assertEqual((h[('exit1', 'files')]['state'], s['exits']), ('down', ['exit2']))

    def test_what_the_controller_probes_itself(self):
        asked = []

        def run(address, port, protocol, domain):
            asked.append((address, port, protocol, domain))
            return True, 'HTTP 200'
        with self.e.ctl.connect() as conn:
            narrow = exithealth.witness_probes(conn)
        self.assertEqual(narrow, [], 'its rules let some addresses in only: the gate may drop the controller')
        self.assertEqual(exithealth.witness(self.e.ctl, T0, run), 0)
        self.plan('rules-set', resource='files', rules=[{'action': 'allow', 'match': {'source': ['any']}}])
        self.assertEqual(exithealth.witness(self.e.ctl, T0, run), 2)
        self.assertEqual(sorted(asked), [('198.51.100.9', 443, 'https', 'files.example.org'), ('203.0.113.7', 443, 'https', 'files.example.org')])
        with self.e.ctl.connect() as conn:
            self.assertEqual([p['prober'] for p in exithealth.observe(conn, T0)[('exit1', 'files')]['probes']], ['controller'])
        self.plan('resource-exit', name='files', exits=['exit1'])
        self.assertEqual(exithealth.witness(self.e.ctl, T0 + 30, run), 0, 'one exit only: heard decides, as before')
        with self.e.ctl.connect() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM edge_probes WHERE prober = 'controller'").fetchone()[0], 0)

    def test_the_settings_and_their_limits(self):
        self.refused('failover-set', 'from 60 to 3600', ttl=30)
        self.refused('failover-set', 'whole number', ttl='60')
        self.refused('failover-set', 'the settings are', weight=1)
        self.refused('failover-set', 'changes nothing', ttl=60)
        self.plan('failover-set', ttl=120, down_after=30)
        with self.e.ctl.connect() as conn:
            self.assertEqual(exithealth.settings(conn), {**exithealth.DEFAULTS, 'ttl': 120, 'down_after': 30})
        self.assertEqual(plans.PERMISSION['failover-set'], 'settings')
        self.assertIn(('authelia:alice', 'failover-set', 'ok'), self.e.audit())


class ProviderLimits(unittest.TestCase):
    def test_the_ttl_is_raised_to_a_hosts_least_and_never_above_the_most(self):
        self.assertEqual(exithealth.effective_ttl(60, None), 60)
        for kind, least in (('desec', 3600), ('gandi', 300), ('hetzner', 60), ('cloudflare', 60), ('ovh', 60), ('pdns', 60), ('rfc2136', 60)):
            self.assertEqual(exithealth.effective_ttl(60, dnsproviders.CLASSES[kind].caps), least, kind)
        self.assertEqual(exithealth.effective_ttl(10 ** 9, None), dr.MAX_TTL)


class Records(DnsCase):
    """The records that follow the exits, on the hidden primary and at a provider."""

    def setUp(self):
        super().setUp()
        self.plan('domain-add', name='example.org', hosting='exits', exits=['exit1', 'exit2'])
        self.plan('resource-add', name='web', domain='web.example.org')
        self.plan('resource-exit', name='web', exits=['exit1', 'exit2'])
        self.heard(exit1=T0, exit2=T0)
        exithealth.tick(self.e.ctl, T0)

    def heard(self, **at):
        with self.e.ctl.connect() as conn, store.tx(conn):
            for n, t in at.items():
                conn.execute('UPDATE edge_nodes SET last_pull = ?, last_ship = NULL WHERE name = ?', (t, n))

    def primary_a(self):
        return self.primary.sets('example.org').get(('web', 'A'))

    def test_the_records_hold_every_healthy_active_exit_and_follow_one_that_goes_down(self):
        r = self.recs('example.org')[('web', 'A')]
        self.assertEqual((r['values'], r['ttl'], r['managed']), (['198.51.100.9', '203.0.113.7'], 60, 'resource:web'))
        self.assertEqual(self.primary_a()['values'], ['198.51.100.9', '203.0.113.7'], 'pushed to the hidden primary')
        self.heard(exit2=T0 + 300)
        exithealth.tick(self.e.ctl, T0 + 160)            # exit1 silent past heard_seconds: pending
        self.assertEqual(self.primary_a()['values'], ['198.51.100.9', '203.0.113.7'])
        out = exithealth.tick(self.e.ctl, T0 + 220)      # held for down_after: out of the records, at once
        self.assertEqual([m['after'] for m in out['moved']], [['exit2']])
        self.assertEqual(self.primary_a()['values'], ['198.51.100.9'])
        audit = [a for a in self.e.audit() if a[1] == 'dns-failover']
        self.assertEqual(audit, [('system', 'dns-failover', 'ok')])
        with self.e.ctl.connect() as conn:
            detail = json.loads(conn.execute("SELECT detail_json FROM edge_audit WHERE action = 'dns-failover'").fetchone()[0])
            alerts = {(a['kind'], a['subject']) for a in monitor.listing(conn) if not a['cleared_at']}
        self.assertEqual((detail['before'], detail['after'], detail['down']), (['exit1', 'exit2'], ['exit2'], ['exit1']))
        self.assertIn('without a plan', detail)
        self.assertIn(('dns-failover', 'web'), alerts)
        self.assertIn(('exit-unhealthy', 'exit1'), alerts)

    def test_every_exit_down_keeps_the_last_set_and_is_critical(self):
        exithealth.tick(self.e.ctl, T0 + 160)
        exithealth.tick(self.e.ctl, T0 + 220)
        self.assertEqual(self.primary_a()['values'], ['198.51.100.9', '203.0.113.7'], 'never empty')
        with self.e.ctl.connect() as conn:
            alerts = {(a['kind'], a['subject'], a['level']) for a in monitor.listing(conn) if not a['cleared_at']}
        self.assertIn(('exits-all-down', 'web', 'crit'), alerts)

    def test_pinned_records_stay_as_they_are(self):
        self.plan('resource-exit', name='web', exits=['exit1', 'exit2'], dns_pinned=True)
        self.heard(exit2=T0 + 300)
        exithealth.tick(self.e.ctl, T0 + 160)
        exithealth.tick(self.e.ctl, T0 + 220)
        self.assertEqual(self.recs('example.org')[('web', 'A')]['values'], ['198.51.100.9', '203.0.113.7'])
        self.plan('resource-exit', name='web', exits=['exit2'])
        self.assertEqual(self.recs('example.org')[('web', 'A')]['values'], ['198.51.100.9', '203.0.113.7'], 'a plan does not move them either')
        with self.e.ctl.connect() as conn:
            alerts = {(a['kind'], a['subject']) for a in monitor.listing(conn) if not a['cleared_at']}
        self.assertIn(('dns-pinned-down', 'web'), alerts)
        self.plan('resource-exit', name='web', exits=['exit2'], dns_pinned=False)
        self.assertEqual(self.recs('example.org')[('web', 'A')]['values'], ['198.51.100.9'])
        self.assertIn(('authelia:alice', 'resource-exit', 'ok'), self.e.audit())
        self.assertTrue(any(a[1] == 'dns-exits' for a in self.e.audit()), 'a plan that moves the records says so')

    def test_the_ttl_set_and_a_providers_least(self):
        self.plan('failover-set', ttl=120)
        self.assertEqual(self.recs('example.org')[('web', 'A')]['ttl'], 120)
        self.provider_domain()
        self.plan('resource-add', name='shop', domain='shop.example.net')
        self.plan('resource-exit', name='shop', exits=['exit1'])
        with self.e.ctl.connect() as conn:
            from storageforge_edge import edgedns
            listing = {d['name']: d for d in edgedns.listing(conn)['domains']}
        self.assertEqual(listing['example.net']['follow_ttl'], {'set': 120, 'effective': 3600, 'why': 'deSEC takes 3600 s at least'})
        self.assertEqual(listing['example.org']['follow_ttl']['effective'], 120)
        self.assertEqual(self.desec.sets('example.net')[('shop', 'A')]['ttl'], 3600, 'deSEC got its least')


class Mesh(SiteCase):
    """The exits peer with each other on the edge network: sealed preshared keys, their certificate tokens and their probes."""

    def setUp(self):
        super().setUp()
        self.add_site()
        self.plan('target-add', resource='files', site='home', address='192.168.1.10', port=443)
        self.plan('resource-exit', name='files', exits=['exit1', 'exit2'])

    def exit_file(self, node, path):
        return next(f['content'] for f in self.files_of(node)['files'] if f['path'] == f'exit/{path}')

    def net(self, node):
        return json.loads(next(f['content'] for f in self.files_of(node)['files'] if f['path'] == edgenet.NET_FILE))

    def test_two_exits_peer_with_a_sealed_key_each_end_opens(self):
        a, b = self.net('exit1'), self.net('exit2')
        pa = next(p for p in a['peers'] if p['name'] == 'exit2')
        pb = next(p for p in b['peers'] if p['name'] == 'exit1')
        self.assertEqual((pa['endpoint'], pa['keepalive']), ('198.51.100.9:51900', edgenet.KEEPALIVE))
        self.assertTrue(pb['endpoint'].startswith('203.0.113.7:'))
        opened = []
        for node, p, peer in (('exit1', pa, 'exit2'), ('exit2', pb, 'exit1')):
            key = seal.load(self.e.root / f'node-{node}' / 'seal.key')
            opened.append(key.open(p['psk'], edgenet.psk_context(sfnet.pair_key(node, peer), p['gen'], node)))
        self.assertEqual(opened[0], opened[1])
        self.assertEqual(len(pa['allowed']), 1, 'its one address: never a route into anything')

    def test_the_firewall_and_nginx_let_the_other_exit_in_for_tokens_and_probes_only(self):
        fw = json.loads(self.exit_file('exit1', 'firewall.json'))
        with self.e.ctl.connect() as conn:
            network = edgenet.load(conn)
        other = edgenet.member(network, 'exit2')['address']
        self.assertEqual(fw['peers']['addresses'], [other])
        self.assertEqual(fw['peers']['tcp'], [443, cn.PEER_ACME_PORT])
        self.assertIn([other, cn.PEER_ACME_PORT], fw['targets'])
        self.assertIn('198.51.100.9/32', fw['gate'][0], 'its public address probes the public path')
        peers = self.exit_file('exit1', 'http/_peers.conf')
        self.assertIn(f'server {other}:{cn.PEER_ACME_PORT}', peers)
        self.assertIn(f'listen {cn.PEER_ACME_PORT};', peers)
        self.assertIn('if ($sfe__peer = 0) { return 444; }', peers)
        self.assertIn('@sfe_acme_peers', self.exit_file('exit1', 'common/acme.conf'))
        ruleset = cn.nft_ruleset({**fw, 'peers': fw['peers']})
        self.assertIn(f'ip saddr {{ {other} }} tcp dport {{ 443, {cn.PEER_ACME_PORT} }}', ruleset)
        probes = json.loads(self.exit_file('exit1', 'probes.json'))
        self.assertEqual(probes['probes'], [{'exit': 'exit2', 'resource': 'files', 'protocol': 'https', 'port': 443, 'domain': 'files.example.org',
                                             'public': '198.51.100.9', 'mesh': other}])
        peers_meta = json.loads(self.exit_file('exit1', 'exit.json'))['peers']
        self.assertEqual(peers_meta, [{'name': 'exit2', 'address': other, 'endpoint': '198.51.100.9'}])

    def test_a_token_asked_of_another_exit_counts_as_pointing_here(self):
        with unittest.mock.patch.object(socket, 'getaddrinfo', lambda *a, **k: [(0, 0, 0, '', ('198.51.100.9', 80))]):
            self.assertTrue(ex.points_here('files.example.org', '203.0.113.7', ['198.51.100.9'])[0])
            self.assertFalse(ex.points_here('files.example.org', '203.0.113.7', ['192.0.2.1'])[0])

    def test_the_exit_runs_its_probes_and_reports_them(self):
        files = {'probes.json': self.exit_file('exit1', 'probes.json')}
        calls = []

        def run(address, port, protocol, domain):
            calls.append((address, port, protocol, domain))
            return (address != '198.51.100.9'), 'stand-in'
        with tempfile.TemporaryDirectory() as tmp, unittest.mock.patch.dict('os.environ', {'STORAGEFORGE_EDGE_EXIT_RUN': tmp}):
            got = ex.probe_once(files, T0, run=run)
            self.assertEqual(ex.probe_results(), got)
        self.assertEqual(sorted(c[0] for c in calls), sorted(['198.51.100.9', json.loads(files['probes.json'])['probes'][0]['mesh']]))
        self.assertEqual({(r['path'], r['ok']) for r in got}, {('public', False), ('mesh', True)})


class Probe(unittest.TestCase):
    """exit.probe against a real socket on this machine: TCP, TLS with the name, and the answers that are up or down."""

    def serve(self, answer: bytes | None, tls: bool = True):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        import datetime as dt
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'probe.test')])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
                .not_valid_before(dt.datetime(2020, 1, 1)).not_valid_after(dt.datetime(2040, 1, 1)).sign(key, hashes.SHA256()))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        (Path(tmp.name) / 'c.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (Path(tmp.name) / 'k.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                                 serialization.NoEncryption()))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(Path(tmp.name) / 'c.pem', Path(tmp.name) / 'k.pem')
        srv = socket.create_server(('127.0.0.1', 0))
        self.addCleanup(srv.close)

        def loop():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                try:
                    if tls:
                        c = ctx.wrap_socket(c, server_side=True)
                        c.recv(1024)
                        if answer:
                            c.sendall(answer)
                except (OSError, ssl.SSLError):
                    pass
                finally:
                    c.close()
        threading.Thread(target=loop, daemon=True).start()
        return srv.getsockname()[1]

    def test_the_answers(self):
        self.assertEqual(ex.probe('127.0.0.1', self.serve(b'HTTP/1.1 403 Forbidden\r\n\r\n'), 'https', 'probe.test')[0], True)
        self.assertEqual(ex.probe('127.0.0.1', self.serve(b'HTTP/1.1 200 OK\r\n\r\n'), 'https', 'probe.test'), (True, 'HTTP 200'))
        ok, why = ex.probe('127.0.0.1', self.serve(b'HTTP/1.1 502 Bad Gateway\r\n\r\n'), 'https', 'probe.test')
        self.assertEqual((ok, why[:8]), (False, 'HTTP 502'))
        self.assertTrue(ex.probe('127.0.0.1', self.serve(None), 'https', 'probe.test')[0], 'closed by its rules (444): its proxy answers')
        self.assertTrue(ex.probe('127.0.0.1', self.serve(None, tls=False), 'tcp', '')[0])
        free = socket.create_server(('127.0.0.1', 0))
        port = free.getsockname()[1]
        free.close()
        self.assertFalse(ex.probe('127.0.0.1', port, 'https', 'probe.test', timeout=2)[0])


class Devices(DeviceCase):
    """A device on exit1 reaches a private resource that only exit2 serves: through exit1's proxy (its rules), then exit2's relay
    port on the edge network, then the site."""

    def setUp(self):
        super().setUp()
        self.add_site(allowed=('192.168.1.10:443', '192.168.1.20:8080'))
        self.add()                                       # alex-phone on exit1
        self.add('bea-phone', 'bea', 'exit2')
        self.plan('resource-add', name='nas', audience='private', protocol='http')
        self.plan('target-add', resource='nas', site='home', address='192.168.1.20', port=8080)
        self.plan('resource-exit', name='nas', exits=['exit2'])
        self.plan('rules-set', resource='nas', rules=[{'action': 'allow', 'match': {'device': ['alex-phone']}}])
        with self.e.ctl.connect() as conn:
            self.network = edgenet.load(conn)
            self.port = edgeexits.resource_row(conn, 'nas')['relay_port']
        self.a1 = edgenet.member(self.network, 'exit1')['address']
        self.a2 = edgenet.member(self.network, 'exit2')['address']

    def test_the_device_exit_applies_the_rules_and_passes_bytes_to_the_serving_exit(self):
        f1, f2 = self.exit_files('exit1'), self.exit_files('exit2')
        conf = f1['exit/http/nas.conf']['content']
        self.assertIn('alex-phone', json.dumps(self.clients('exit1')), 'exit1 knows its own device')
        self.assertIn('$sfe_nas_client', conf, 'the rules, with its devices, applied here at exit1')
        self.assertIn(f'server {self.a2}:{self.port}', conf, 'its target is exit2\'s relay port on the edge network')
        self.assertNotIn('192.168.1.20', conf, 'never the site directly from exit1')
        meta = {r['name']: r for r in json.loads(f1['exit/exit.json']['content'])['resources']}
        self.assertEqual((meta['nas']['role'], meta['nas']['passed_on_to']), ('relay', ['exit2']))
        relay = f2['exit/stream/_relay.conf']['content']
        self.assertIn(f'listen {self.port};', relay)
        self.assertIn(f'{self.a1}/32 1;', relay)
        self.assertIn('set $sfe_verdict relay;', relay)
        self.assertNotIn('$sfe_nas_client', relay, 'no rules at the relay: bytes only')
        fw2 = json.loads(f2['exit/firewall.json']['content'])
        self.assertIn(self.port, fw2['peers']['tcp'])
        fw1 = json.loads(f1['exit/firewall.json']['content'])
        self.assertIn([self.a2, self.port], fw1['targets'])
        self.assertIn('nas.edge.internal', self.clients('exit1')['names'], 'its client DNS answers the name')
        self.assertIn('nas.edge.internal', self.clients('exit2')['names'])

    def test_rules_by_device_are_decided_where_the_device_is(self):
        conf2 = self.exit_files('exit2')['exit/http/nas.conf']['content']
        self.assertIn('$sfe_nas_client', conf2)
        self.assertNotIn('alex-phone', json.dumps(self.clients('exit2')), 'exit2 does not know alex-phone: it would refuse it')

    def test_an_internal_domains_name_is_each_exits_own_address(self):
        with self.e.ctl.connect() as conn:
            p = plans.make(self.e.ctl, conn, 'domain-add', {'name': 'home.example.org', 'kind': 'internal'}, 'authelia:alice', ALL)
            plans.apply(self.e.ctl, conn, p['id'], 'authelia:alice', ALL, reconfirm='authelia-totp')
        self.plan('resource-change', name='nas', zone='home.example.org')
        for node in ('exit1', 'exit2'):
            zones = json.loads(self.exit_files(node)['exit/internal.json']['content'])['zones']
            a = next(r for r in zones['home.example.org'] if r['name'] == 'nas' and r['type'] == 'A')
            self.assertEqual(a['values'], [self.clients(node)['address']], node)


if __name__ == '__main__':
    unittest.main()
