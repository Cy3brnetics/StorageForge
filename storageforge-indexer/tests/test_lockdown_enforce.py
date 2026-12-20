"""Lockdown, enforce (lockdown.py, steps_lockdown.py; docs/superpowers/specs/2026-12-12-ring-relay-lockdown-design.md, Phase 7 part A).

Every path that can lock someone out has a test here: the enforce plan's order rules (canary, batches, hypervisors after their guests,
never the controller's machine); the confirm sequence over the storage network alone (it cannot reach the host there: nothing is
confirmed and the timer reverts; the negative test connects: the plan fails and the lockdown is taken back; only then the confirm);
stage C (a locked host's Transport never builds a LAN argv, the refusal is a finding, the lifeline is the one exception); the exposure
check; the lifeline's findings and audit; a console unlock; the off plan; the dependency guard.

EnforceOnAHost runs the step in bash with storageforge-fwrules and the real nft of a network namespace, with real TCP connections
from a LAN peer, a storage network peer and a Docker-like container behind DNAT, each in a namespace of its own: the LAN is dropped,
sf0 and the exemptions are not, a session open before the enforce survives it, a reboot inside the window takes it back, lock-off
takes it away, and the lifeline opens SSH to its listed sources only and closes again.
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import hashlib
import json
import os
import shutil
import signal
import time
import unittest
from unittest import mock

from storageforge_index import (alerts, apiconn, changes, console, deploy, hostpaths, inframeasure, jobs, lockdown, remote, sfcontroller, sfnet,
                                sfnetdevices, sfnetwork, steps_lockdown, users)
from storageforge_index.remote import RemoteError

import dbfactory
import test_lockdown as tl
from test_sfnet import key

CHECK_OK = ('FWRULES-VERSION 5\nUNIT sf-lock-rollback pending 1765000000\nTABLE storageforge_lockdown loaded\n'
            'table inet storageforge_lockdown {\n    tcp dport { 22, 8006 } counter drop comment "mgmt-lockdown"\n}\n')
CHECK_ABSENT = 'FWRULES-VERSION 5\nUNIT sf-lock-rollback pending 1765000000\nTABLE storageforge_lockdown absent\n'


class Enforced(tl.Base):
    """The Base of test_lockdown, with pve observed for a day."""

    def setUp(self):
        super().setUp()
        for h in ('pve', 'nas', 'pve2'):
            lockdown.confirmed(self.conn, h, 'observe', now=int(time.time()) - 25 * 3600)

    def enforce(self, host, at):
        lockdown.confirmed(self.conn, host, 'enforce', now=at)

    def verified(self, host):
        lockdown.note_event(self.conn, host, 'verify', {'due': 1, 'ok': True, 'at': 2, 'bad': []})


class EnforcePlan(Enforced):
    def test_the_enforce_plan_carries_the_ssh_port_and_the_lifeline_sources(self):
        lockdown.set_host(self.conn, 'pve', 'gabe', exempt=[{'cidr': '192.168.1.40/32', 'ports': [22], 'why': 'the admin laptop'},
                                                            {'cidr': '192.168.1.32/28', 'ports': [22], 'why': 'never a lifeline source'}])
        made = lockdown.plan(self.conn, ['pve'], 'enforce', 10, actor='gabe', probe=self.probe)
        plan = changes.get_plan(self.conn, made['plan_id'])
        step = next(t for t in plan['tasks'] if t['type'] == 'mgmt-lockdown')['params']
        self.assertEqual((step['mode'], step['sshport'], step['lifeline_from'], step['rollback']), ('enforce', '22', '192.168.1.5,192.168.1.40', '10'))
        self.assertEqual([t['type'] for t in plan['tasks']], ['sfnet-rules', 'mgmt-lockdown'], 'the admin rule on the storage network first')
        text = steps_lockdown.table_of(step)
        self.assertIn('ip saddr { 192.168.1.5, 192.168.1.40 } tcp dport 22 meta l4proto @lifeline accept', text)
        self.assertIn('counter drop comment "mgmt-lockdown"', text)
        self.assertEqual(lockdown.get(self.conn, 'pve')['mode'], 'observe', 'saved, never deployed: nothing changes')
        # the lifeline turned off for this host: no set, no rule, and the step takes its timer away
        lockdown.set_host(self.conn, 'pve', 'gabe', lifeline=False)
        self.conn.execute('DELETE FROM change_plans')                   # a plan's name has the second it was made in
        step = next(t for t in changes.get_plan(self.conn, lockdown.plan(self.conn, ['pve'], 'enforce', 10, actor='gabe', probe=self.probe)['plan_id'])['tasks']
                    if t['type'] == 'mgmt-lockdown')['params']
        self.assertEqual(step['lifeline_from'], '')
        self.assertNotIn('lifeline', steps_lockdown.table_of(step))
        self.assertEqual(steps_lockdown._args(self.conn, {'host': 'pve', 'params': step})[4:], ['', '', '', ''])

    def test_the_args_carry_the_lifeline_program_its_configuration_and_its_units(self):
        step = next(t for t in changes.get_plan(self.conn, lockdown.plan(self.conn, ['pve'], 'enforce', 10, actor='gabe', probe=self.probe)['plan_id'])['tasks']
                    if t['type'] == 'mgmt-lockdown')
        b64, sha, ports, ssh, prog, conf, unit, timer = steps_lockdown._args(self.conn, step)
        self.assertEqual((ports, ssh), ('22,8006', '22'))
        self.assertEqual(base64.b64decode(prog).decode(), steps_lockdown.LIFELINE_PROGRAM)
        conf = base64.b64decode(conf).decode()
        self.assertIn(f'controller {key(1)} 10.203.0.1', conf)
        self.assertIn('minutes 30', conf)
        self.assertNotIn('192.168.1.5', conf, 'the addresses it opens to are in the reviewed table only')
        self.assertIn('OnUnitActiveSec=60', base64.b64decode(timer).decode())
        self.assertIn('storageforge-lifeline run', base64.b64decode(unit).decode())
        self.assertNotIn("'", steps_lockdown.LIFELINE_PROGRAM, 'it travels in the change script')
        # a relay's own key never decides: through a relay the controller still handshakes under its own key
        self.net['relay'] = {'measure': True}
        self.net['members'][3]['relay'] = True
        self.assertNotIn('relay', lockdown.lifeline_conf(self.conn, 'pve', self.net).split('# after')[-1].replace('# it closes', ''))
        self.assertNotIn(key(5), lockdown.lifeline_conf(self.conn, 'pve', self.net))
        # through a rotation of the controller's key, both keys
        self.net['members'][0]['next_public_key'] = key(2)
        self.assertIn(f'next {key(2)}', lockdown.lifeline_conf(self.conn, 'pve', self.net))

    def test_never_the_controller_s_machine_and_still_refused_for_ansible(self):
        with self.assertRaises(lockdown.LockdownError) as e:          # ctl: the member the controller runs on
            lockdown.plan(self.conn, ['ctl'], 'enforce', 10, actor='gabe', probe=self.probe)
        self.assertEqual([r['code'] for r in e.exception.refusals], ['controller-machine'])
        t = {'host': 'pve', 'type': 'mgmt-lockdown', 'params': {'mode': 'enforce', 'iface': 'sf0', 'ports': '22', 'rollback': '10', 'exempt': '', 'sshport': '22'}}
        self.assertIn('exit 1', steps_lockdown._ansible(t)['ansible.builtin.shell']['cmd'])

    def test_observe_first_or_the_typed_acknowledgement(self):
        lockdown.confirmed(self.conn, 'pve', 'absent', now=1)
        with self.assertRaises(lockdown.LockdownError) as e:
            lockdown.plan(self.conn, ['pve'], 'enforce', 10, actor='gabe', probe=self.probe)
        self.assertIn('observe', [r['code'] for r in e.exception.refusals])
        with self.assertRaises(lockdown.LockdownError):
            lockdown.acknowledge(self.conn, 'pve', 'skip_observe', 'yes', 'gabe')
        lockdown.acknowledge(self.conn, 'pve', 'skip_observe', lockdown.ACKS['skip_observe'].format(host='pve'), 'gabe')
        pf = lockdown.preflight(self.conn, 'pve', probe=self.probe, mode='enforce')
        self.assertEqual(pf['refusals'], [])
        self.assertIn('observe', [w['code'] for w in pf['warnings']], 'the skip stays in view')
        lockdown.plan(self.conn, ['pve'], 'enforce', 10, actor='gabe', probe=self.probe)

    def test_two_accounts_and_a_systemd_host_for_its_lifeline(self):
        self.conn.execute("DELETE FROM users WHERE username = 'second'")
        self.assertIn('accounts', self.refusals(mode='enforce'))
        self.assertNotIn('accounts', self.refusals(), 'observe only warns')
        users.create(self.conn, 'second', tl.PW, 'admin')
        self.readings['pve']['init'] = 'other'
        self.assertEqual(self.refusals(mode='enforce'), ['lifeline'])
        lockdown.set_host(self.conn, 'pve', 'gabe', lifeline=False)
        self.assertEqual(self.refusals(mode='enforce'), [])


class Canary(Enforced):
    def test_the_first_enforce_is_one_host_alone(self):
        self.assertEqual([r['code'] for r in lockdown.canary_refusals(self.conn, ['pve', 'nas'])], ['canary'])
        self.assertEqual(lockdown.canary_refusals(self.conn, ['pve']), [])

    def test_a_batch_waits_for_a_day_of_the_canary_without_a_finding_and_its_exposure_check(self):
        now = time.time()
        self.enforce('pve', int(now) - 3600)
        self.assertEqual(sorted(r['code'] for r in lockdown.canary_refusals(self.conn, ['nas', 'pve2'], now)), ['canary-verify', 'canary-young'])
        self.conn.execute('UPDATE lockdown SET enforced_at = :t WHERE host = :h', {'t': int(now) - 25 * 3600, 'h': 'pve'})
        self.verified('pve')
        self.assertEqual(lockdown.canary_refusals(self.conn, ['nas', 'pve2'], now), [])
        lockdown.note_event(self.conn, 'pve', 'no_path', {'at': int(now) - 60, 'count': 2, 'first': int(now) - 120, 'what': 'connect'})
        self.assertEqual([r['code'] for r in lockdown.canary_refusals(self.conn, ['nas'], now)], ['canary-findings'])
        lockdown.note_event(self.conn, 'pve', 'no_path', None)
        for i in range(4):
            self.conn.execute('INSERT INTO hosts (hostname, ssh_host, ssh_port) VALUES (:h, :a, 22)', {'h': f'g{i}', 'a': f'192.168.1.{60 + i}'})
        self.assertEqual([r['code'] for r in lockdown.canary_refusals(self.conn, ['g0', 'g1', 'g2', 'g3'], now)], ['batch'], 'at most three')
        alerts.set_setting(self.conn, lockdown.SETTINGS_KEY, {**lockdown.settings(self.conn), 'batch_size': 9}, 'gabe')
        self.assertEqual([r['code'] for r in lockdown.canary_refusals(self.conn, ['g0', 'g1', 'g2', 'g3'], now)], ['batch'], 'never more than three')

    def test_a_hypervisor_after_its_guests(self):
        with mock.patch('storageforge_index.console.serial_via', lambda conn, host: {'host': 'pve'} if host == 'nas' else None):
            self.assertEqual([r['code'] for r in lockdown.canary_refusals(self.conn, ['pve'])], ['guests-first'])
            self.assertEqual(lockdown.canary_refusals(self.conn, ['nas']), [])


class ConfirmSequence(Enforced):
    def run_seq(self, mode='enforce', check=CHECK_OK, confirm='UNIT sf-lock-rollback\nFW-ROLLBACK confirmed\n', probe=None, lan='timeout', fw_too=False,
                back='FW-ROLLBACK reverted\n'):
        self.ran, self.lan_asked, self.recorded = [], [], []

        def run(script, ref):
            self.ran.append(script)
            if script == lockdown.CHECK_SCRIPT:
                return check if isinstance(check, dict) else {'status': 'ok', 'output': check}
            if script == lockdown.BACK_SCRIPT:
                return {'status': 'ok', 'output': back}
            return {'status': 'ok', 'output': confirm}

        def lan_connect(address, port, source, timeout):
            self.lan_asked.append((address, port, source, timeout))
            return lan
        return lockdown.confirm_sequence(self.db, 'pve', mode, '22,8006', name='Lockdown enforce', actor='gabe', fw_too=fw_too, run=run,
                                         probe=probe or (lambda a, p, tls: None), lan_connect=lan_connect,
                                         record=lambda lines, ok: self.recorded.append((list(lines), ok)))

    def test_every_check_passes_then_the_confirm_over_the_private_network(self):
        probed = []
        got = self.run_seq(probe=lambda a, p, tls: probed.append((a, p, tls)), fw_too=True,
                           confirm='UNIT sf-lock-rollback\nFW-ROLLBACK confirmed\nUNIT sf-fw-rollback\nFW-ROLLBACK confirmed\n')
        self.assertEqual((got['confirmed'], got['failed']), (True, False), got['lines'])
        self.assertEqual(probed, [('10.203.0.3', 22, False), ('10.203.0.3', 8006, True)], 'a new connection to every locked port, TLS for the panel')
        self.assertEqual(self.lan_asked, [('192.168.1.13', 22, tl.CTL_LAN, lockdown.LAN_TIMEOUT)], 'SSH at its LAN address, from the controller\'s LAN address')
        self.assertEqual(self.ran, [lockdown.CHECK_SCRIPT, lockdown.confirm_script(True)])
        self.assertIn('confirm sf-fw-rollback', self.ran[-1])
        self.assertEqual(self.recorded[0][1], True)
        self.assertEqual(lockdown.get(self.conn, 'pve')['events']['confirm']['ok'], True)

    def test_each_unit_s_confirm_is_read_apart_and_a_confirmed_lockdown_is_recorded_as_one(self):
        # the lockdown unit confirmed, the storage network rules' not (their timer had run out): the host IS locked
        got = self.run_seq(fw_too=True, confirm='UNIT sf-lock-rollback\nFW-ROLLBACK confirmed\nUNIT sf-fw-rollback\nFW-ROLLBACK nothing-pending\n')
        self.assertFalse(got['confirmed'], 'the plan did not finish')
        self.assertIn('the lockdown is confirmed', got['text'])
        self.assertNotIn('reverted', got['text'])
        self.assertEqual(lockdown.get(self.conn, 'pve')['mode'], 'enforce')
        self.assertEqual(self.conn.scalar("SELECT require_sfnet FROM hosts WHERE hostname = 'pve'"), 1)
        found = {f['key']: f for f in lockdown.host_findings(self.conn, 'pve', reading={})}
        self.assertIn('the lockdown is confirmed', found['lockdown-confirm:pve']['message'])
        # the lockdown unit had nothing pending (its timer took it back), the other confirmed: reverted, and not locked
        lockdown.confirmed(self.conn, 'pve', 'absent')
        lockdown.confirmed(self.conn, 'pve', 'observe')
        got = self.run_seq(fw_too=True, confirm='UNIT sf-lock-rollback\nFW-ROLLBACK nothing-pending\nUNIT sf-fw-rollback\nFW-ROLLBACK confirmed\n')
        self.assertEqual((got['confirmed'], got['text']), (False, lockdown.NOT_REACHED.format(host='pve')))
        self.assertEqual(self.conn.scalar("SELECT require_sfnet FROM hosts WHERE hostname = 'pve'"), 0)
        self.assertEqual(lockdown.unit_results('UNIT a\nFW-ROLLBACK confirmed\nUNIT b\n'), {'a': 'confirmed', 'b': None})

    def test_only_a_time_out_shows_the_table_drops(self):
        for result in ('inconclusive: No route to host', 'inconclusive: Network is unreachable', 'inconclusive: Connection refused'):
            with self.subTest(result):
                got = self.run_seq(lan=result)
                self.assertEqual((got['confirmed'], got['failed']), (False, False))
                self.assertIn('inconclusive', got['text'])
                self.assertEqual(self.ran, [lockdown.CHECK_SCRIPT], 'neither confirmed nor taken back: the timer reverts')
        # the real probe: a refused connection and an unreachable network are inconclusive, a listener is connected
        import socket
        srv = socket.socket()
        srv.bind(('127.0.0.1', 0))
        srv.listen(1)
        self.addCleanup(srv.close)
        self.assertEqual(lockdown._lan_connects('127.0.0.1', srv.getsockname()[1], None, 1.0), 'connected')
        free = socket.socket()
        free.bind(('127.0.0.1', 0))
        port = free.getsockname()[1]
        free.close()
        self.assertTrue(lockdown._lan_connects('127.0.0.1', port, None, 1.0).startswith('inconclusive'))

    def test_not_reached_over_the_private_network_nothing_is_confirmed(self):
        reverted = lockdown.NOT_REACHED.format(host='pve')
        for name, kw in (('the check did not run', {'check': {'status': 'failed', 'output': 'this host takes administration over the private network only'}}),
                         ('the unit is not pending', {'check': CHECK_OK.replace('pending 1765000000', 'idle')}),
                         ('the table has no drop', {'check': CHECK_OK.replace('drop comment "mgmt-lockdown"', 'comment "lock-port-22"')}),
                         ('a port does not answer', {'probe': lambda a, p, tls: (_ for _ in ()).throw(OSError('timed out')) if p == 8006 else None}),
                         ('the confirm does not get through', {'confirm': 'ssh: connect to host 10.203.0.3 port 22: Connection timed out\n'})):
            with self.subTest(name):
                got = self.run_seq(**kw)
                self.assertEqual((got['confirmed'], got['failed'], got['text']), (False, False, reverted))
                if name != 'the confirm does not get through':
                    self.assertNotIn(lockdown.confirm_script(False), self.ran, 'nothing confirmed: the timer reverts')
                self.assertEqual(self.recorded[0][1], False)
        found = {f['key']: f for f in lockdown.host_findings(self.conn, 'pve', reading={})}
        self.assertEqual(found['lockdown-confirm:pve']['message'], reverted)

    def test_the_lan_still_answers_the_plan_fails_and_it_is_taken_back(self):
        got = self.run_seq(lan='connected')
        self.assertEqual((got['confirmed'], got['failed']), (False, True))
        self.assertIn('still answers SSH at its LAN address 192.168.1.13', got['text'])
        self.assertIn('It was taken back over the private network', got['text'])
        self.assertEqual(self.ran, [lockdown.CHECK_SCRIPT, lockdown.BACK_SCRIPT], 'lock-back, never the confirm')
        got = self.run_seq(lan='connected', back='')
        self.assertIn('its timer takes it back', got['text'])

    def test_the_off_of_a_locked_host_is_confirmed_over_the_private_network_too(self):
        got = self.run_seq('absent', check=CHECK_ABSENT)
        self.assertEqual(self.ran[-1], lockdown.confirm_script(False))
        self.assertTrue(got['confirmed'])
        self.assertEqual(self.lan_asked, [], 'no negative test: the table is gone')
        self.assertFalse(self.run_seq('absent', check=CHECK_OK)['confirmed'], 'the table still there')

    def test_the_check_and_the_confirm_go_over_the_storage_network_alone(self):
        seen = []
        with mock.patch.object(deploy, 'run', lambda db, host, script, args, **kw: seen.append((script, kw)) or {'status': 'failed', 'output': ''}), \
                mock.patch.object(deploy, 'run_in_controller', lambda *a, **k: None):
            got = lockdown.confirm_sequence(self.db, 'pve', 'enforce', '22,8006', name='x', actor='gabe')
        self.assertFalse(got['confirmed'])
        self.assertEqual([(s, kw['require_sfnet']) for s, kw in seen], [(lockdown.CHECK_SCRIPT, True)])

    def test_which_confirm_a_run_takes(self):
        t = lambda mode: [{'type': 'sfnet-rules', 'params': {}}, {'type': 'mgmt-lockdown', 'params': {'mode': mode}}]   # noqa: E731
        self.assertEqual(lockdown.confirm_kind(self.conn, 'pve', t('enforce')), 'enforce')
        self.assertIsNone(lockdown.confirm_kind(self.conn, 'pve', t('observe')))
        self.assertIsNone(lockdown.confirm_kind(self.conn, 'pve', t('absent')), 'the off of a host not locked: the plain confirm')
        hostpaths.set_require_sfnet(self.conn, 'pve', True)
        self.assertEqual(lockdown.confirm_kind(self.conn, 'pve', t('absent')), 'absent')


class TheChangesHook(Enforced):
    """deploy_items' hook of the host's run: an enforce takes the sequence, never the generic confirm, and only a confirmed one
    sets the mode and require_sfnet."""

    def items(self):
        made = lockdown.plan(self.conn, ['pve'], 'enforce', 10, actor='gabe', probe=self.probe)
        plan = changes.get_plan(self.conn, made['plan_id'])
        with mock.patch('storageforge_index.steps_lockdown._cached_probe', self.probe):
            return next(i for i in changes.deploy_items(self.db, self.conn, plan, 'apply', 'gabe') if i['host'] == 'pve')

    def test_the_order_rules_and_the_preconditions_are_checked_again_at_deploy(self):
        a = changes.get_plan(self.conn, lockdown.plan(self.conn, ['pve'], 'enforce', 10, actor='gabe', probe=self.probe)['plan_id'])
        self.conn.execute('UPDATE change_plans SET name = :n WHERE plan_id = :i', {'n': 'first', 'i': a['id']})
        b = changes.get_plan(self.conn, lockdown.plan(self.conn, ['nas'], 'enforce', 10, actor='gabe', probe=self.probe)['plan_id'])
        with mock.patch('storageforge_index.steps_lockdown._cached_probe', self.probe):
            changes.deploy_items(self.db, self.conn, a, 'apply', 'gabe')
            self.enforce('pve', int(time.time()))               # pve confirmed: nas is no canary now, and pve is a day too young
            with self.assertRaises(ValueError) as e:
                changes.deploy_items(self.db, self.conn, b, 'apply', 'gabe')
            self.assertIn('the canary, pve, has been enforced for', str(e.exception))
            changes.deploy_items(self.db, self.conn, b, 'report', 'gabe')       # a report changes nothing: not checked
            self.fresh = False                                  # a precondition that failed since the plan was saved
            with self.assertRaises(ValueError) as e:
                changes.deploy_items(self.db, self.conn, a, 'apply', 'gabe')
            self.assertIn('no operator device had a handshake', str(e.exception))

    def hook(self, confirmed):
        item, asked, plain = self.items(), [], []

        def seq(db, host, kind, ports, **kw):
            asked.append((host, kind, ports, kw['fw_too']))
            return {'confirmed': confirmed, 'failed': False, 'text': 'x', 'lines': []}
        with mock.patch.object(lockdown, 'confirm_sequence', seq), \
                mock.patch.object(deploy, 'run', lambda *a, **k: plain.append(a[2]) or {'status': 'ok', 'output': 'FW-ROLLBACK confirmed\n'}), \
                mock.patch.object(deploy, 'mark_deployed', lambda *a, **k: None):
            item['on_ok']({'status': 'ok', 'output': 'FW-ROLLBACK armed 10\nLOCK-ROLLBACK armed 10\nLOCKDOWN-MODE enforce\n'})
        return asked, plain

    def test_confirmed_by_the_sequence_it_is_enforced_and_reached_over_the_private_network_only(self):
        asked, plain = self.hook(True)
        self.assertEqual(asked, [('pve', 'enforce', '22,8006', True)])
        self.assertEqual(plain, [], 'neither the generic confirm nor the observe one')
        self.assertEqual(lockdown.get(self.conn, 'pve')['mode'], 'enforce')
        self.assertEqual(self.conn.scalar("SELECT require_sfnet FROM hosts WHERE hostname = 'pve'"), 1)
        self.assertEqual(lockdown.get(self.conn, 'pve')['events']['verify']['ok'], None, 'the exposure check is due')

    def test_not_confirmed_nothing_changes(self):
        asked, plain = self.hook(False)
        self.assertEqual((len(asked), plain), (1, []))
        self.assertEqual(lockdown.get(self.conn, 'pve')['mode'], 'observe')
        self.assertEqual(self.conn.scalar("SELECT require_sfnet FROM hosts WHERE hostname = 'pve'"), 0)


class StageC(Enforced):
    """A host whose enforce was confirmed is reached over the storage network alone."""

    def test_a_locked_transport_never_builds_a_lan_argv(self):
        t = remote.Transport(host='192.168.1.13', user='scan', require_sfnet=True, kex=[])
        with self.assertRaises(remote.NoManagementPath) as e:
            t.argv('true')
        self.assertIn(remote.NO_LAN, str(e.exception))
        self.assertIsInstance(e.exception, RemoteError, 'every caller that handles a refused connection handles this one')
        t = remote.Transport(host='192.168.1.13', user='scan', require_sfnet=True, via='10.203.0.3', direct=True, kex=[])
        self.addCleanup(t.close)
        argv = t.argv('true')
        self.assertIn('HostName=10.203.0.3', argv, 'dialled over the storage network, the host key checked as its own')

    def test_the_paths_of_a_locked_host_and_the_finding_of_a_refusal(self):
        lockdown.confirmed(self.conn, 'pve', 'enforce')
        self.addCleanup(setattr, remote, 'PATH_OF', remote.PATH_OF)
        remote.PATH_OF = None
        with mock.patch.object(hostpaths, 'known_host_keys', return_value=['SHA256:one']), \
                mock.patch.object(hostpaths, '_sfnet', lambda conn, h, port, probe: None):
            with self.assertRaises(remote.NoManagementPath) as e:
                hostpaths.plan(self.conn, '192.168.1.13', 22)
            self.assertIn('storageforge-fwrules lock-off', str(e.exception))
            found = {f['key']: f for f in lockdown.host_findings(self.conn, 'pve', reading={})}
            self.assertEqual(found['lockdown-no-path:pve']['level'], 'warn')
            with self.assertRaises(remote.NoManagementPath):
                hostpaths.plan(self.conn, '192.168.1.13', 22)
            self.assertEqual(lockdown.get(self.conn, 'pve')['events']['no_path']['count'], 2)
            # the lifeline the host opened by itself: its LAN address, for it alone, audited
            with mock.patch.object(lockdown, 'lifeline_open', lambda conn, host: host == 'pve'):
                audit = mock.Mock()
                t = hostpaths.open_transport(self.conn, remote.Transport, host='192.168.1.13', port=22, user='scan', kex=[], audit=audit, actor='gabe')
                self.addCleanup(t.close)
                self.assertEqual((t.path.source, t.via, t.require_sfnet), ('lifeline', None, False))
                self.assertEqual(audit.append.call_args[0][1], 'lockdown.lifeline.lan')
                with self.assertRaises(remote.NoManagementPath):          # the confirm sequence never takes it
                    hostpaths.open_transport(self.conn, remote.Transport, host='192.168.1.13', port=22, user='scan', kex=[], require_sfnet=True)
        with mock.patch.object(hostpaths, 'known_host_keys', return_value=['SHA256:one']), \
                mock.patch.object(hostpaths, '_sfnet', lambda conn, h, port, probe: '10.203.0.3'):
            t = hostpaths.open_transport(self.conn, remote.Transport, host='192.168.1.13', port=22, user='scan', kex=[])
            self.addCleanup(t.close)
            self.assertEqual((t.via, t.require_sfnet), ('10.203.0.3', True))
        # require_sfnet asked for by the caller, on a host that is not locked: the storage network or nothing
        with mock.patch.object(hostpaths, 'known_host_keys', return_value=['SHA256:one']), \
                mock.patch.object(hostpaths, '_sfnet', lambda conn, h, port, probe: None):
            with self.assertRaises(remote.NoManagementPath):
                hostpaths.open_transport(self.conn, remote.Transport, host='192.168.1.11', port=22, user='scan', kex=[], require_sfnet=True)

    def test_with_the_network_down_ssh_answering_at_the_lan_address_is_the_lifeline_audited_and_alerted(self):
        """The real path: no reading says the lifeline is open (none can come without SSH), and SSH answers at the LAN address."""
        import socket
        srv = socket.socket()
        srv.bind(('127.0.0.1', 0))
        srv.listen(8)
        port = srv.getsockname()[1]
        self.conn.execute("UPDATE hosts SET ssh_host = '127.0.0.1', ssh_port = :p WHERE hostname = 'pve'", {'p': port})
        lockdown.confirmed(self.conn, 'pve', 'enforce')
        self.addCleanup(setattr, remote, 'PATH_OF', remote.PATH_OF)
        remote.PATH_OF = None
        self.assertIsNone(hostpaths.LAN_PROBE)
        self.assertFalse(lockdown.lifeline_open(self.conn, 'pve'))
        with mock.patch.object(hostpaths, 'known_host_keys', return_value=['SHA256:one']), \
                mock.patch.object(hostpaths, '_sfnet', lambda conn, h, port, probe: None):
            t = hostpaths.open_transport(self.conn, remote.Transport, host='127.0.0.1', port=port, user='scan', kex=[], actor='gabe', what='scan')
            self.addCleanup(t.close)
            self.assertEqual((t.path.source, t.via, t.require_sfnet), ('lifeline', None, False))
            # no audit handed in: written to the audit log all the same
            self.assertEqual([tuple(r) for r in self.conn.all("SELECT action, target_host FROM audit_log WHERE action = 'lockdown.lifeline.lan'")],
                             [('lockdown.lifeline.lan', 'pve')])
            found = {f['key']: f for f in lockdown.host_findings(self.conn, 'pve', reading={})}
            self.assertEqual(found['lockdown-lan:pve']['level'], 'crit')
            # SSH does not answer at the LAN address: no path, as before
            srv.close()
            with self.assertRaises(remote.NoManagementPath):
                hostpaths.plan(self.conn, '127.0.0.1', port)

    def test_a_key_is_installed_at_the_private_network_address_only(self):
        from storageforge_index import keyinstall
        keyinstall.refuse_locked(self.conn, '192.168.1.13', 22)
        hostpaths.set_require_sfnet(self.conn, 'pve', True)
        for addr in ('192.168.1.13', 'pve'):
            with self.assertRaises(ValueError) as e:
                keyinstall.refuse_locked(self.conn, addr, 22)
            self.assertIn(remote.NO_LAN, str(e.exception))
        keyinstall.refuse_locked(self.conn, '10.203.0.3', 22)

    def test_a_locked_host_is_tried_again_over_the_network_after_seconds(self):
        self.route['pve2'] = '10.203.0.4'
        sfnetwork._UNREACHED.clear()
        self.addCleanup(sfnetwork._UNREACHED.clear)
        down = lambda a, p: (_ for _ in ()).throw(OSError('timed out'))   # noqa: E731
        up = lambda a, p: None   # noqa: E731
        for h in ('pve', 'pve2'):
            self.assertIsNone(sfnetwork.via(self.conn, h, probe=down))
        hostpaths.set_require_sfnet(self.conn, 'pve', True)
        for at in list(sfnetwork._UNREACHED):
            sfnetwork._UNREACHED[at] = time.time() - sfnetwork.LOCKED_RETRY - 1
        self.assertEqual(sfnetwork.via(self.conn, 'pve', probe=up), '10.203.0.3', 'locked: after LOCKED_RETRY seconds')
        self.assertIsNone(sfnetwork.via(self.conn, 'pve2', probe=up), 'not locked: after a minute, as before')

    def test_console_routes_api_connections_and_move_jobs(self):
        hostpaths.set_require_sfnet(self.conn, 'pve', True)
        routes = console.routes(self.conn, 'pve')
        self.assertNotIn('lan', [r['route'] for r in routes])
        self.assertNotIn('breakglass', [r['route'] for r in routes])
        with mock.patch.object(lockdown, 'lifeline_open', lambda conn, host: True):
            got = [r for r in console.routes(self.conn, 'pve') if r['route'] == 'breakglass']
        self.assertEqual([(r['address'], r['breakglass']) for r in got], [('192.168.1.13', 'lifeline')])
        with self.assertRaises(apiconn.ApiError) as e:
            apiconn.open_client(self.db, self.conn, {'cert_sha256': 'ab' * 32, 'host': 'pve', 'name': 'pve-api', 'base_url': 'https://192.168.1.13:8006',
                                                    'connect_via': None, 'secret_name': 'x', 'kind': 'proxmox'})
        self.assertIn(remote.NO_LAN, str(e.exception))
        with mock.patch('storageforge_index.moves.peer_address', lambda conn, h, o: '10.203.0.3'):
            got = jobs._peer_routes(self.conn, {'hostname': 'pve', 'ssh_host': '192.168.1.13'}, {})
            self.assertEqual([r['via'] for r in got], ['sfnet'])
            got = jobs._peer_routes(self.conn, {'hostname': 'nas', 'ssh_host': '192.168.1.15'}, {})
            self.assertEqual([r['via'] for r in got], ['sfnet', 'lan'])


class AfterTheConfirm(Enforced):
    def reading(self, **ld):
        r = json.loads(json.dumps(self.readings['pve']))
        r['lockdown']['lifeline'] = {'open': None, 'last': None, **ld}
        return r

    def test_the_exposure_check(self):
        self.enforce('pve', int(time.time()))
        ok = {'read': True, 'items': [{'proto': 'tcp', 'port': 22, 'level': 'vpn'}, {'proto': 'tcp', 'port': 8006, 'level': 'loopback'},
                                      {'proto': 'tcp', 'port': 3306, 'level': 'any'}]}
        self.assertEqual(lockdown.verify(self.conn, 'pve', self.readings['pve'], ok)['ok'], True, 'a port the lockdown does not fence is not its business')
        lockdown.set_host(self.conn, 'pve', 'gabe', exempt=[{'cidr': '192.168.1.40/32', 'ports': [22], 'why': 'the admin laptop'}])
        exempt = {'read': True, 'items': [{'proto': 'tcp', 'port': 22, 'level': 'lan', 'rule': 'accept from 192.168.1.40'}]}
        self.assertTrue(lockdown.verify(self.conn, 'pve', self.readings['pve'], exempt)['ok'], 'what an exemption lets in is lan, and passes')
        bad = {'read': True, 'items': [{'proto': 'tcp', 'port': 22, 'level': 'vpn'}, {'proto': 'tcp', 'port': 8006, 'level': 'lan', 'rule': 'docker'}]}
        got = lockdown.verify(self.conn, 'pve', self.readings['pve'], bad)
        self.assertEqual((got['ok'], [b['port'] for b in got['bad']]), (False, [8006]))
        found = {f['key']: f for f in lockdown.host_findings(self.conn, 'pve', reading={})}
        self.assertEqual(found['lockdown-verify:pve']['level'], 'crit')
        self.assertIn('8006 (lan)', found['lockdown-verify:pve']['message'])
        self.assertIsNone(lockdown.verify(self.conn, 'pve', self.readings['pve'], {'read': False})['ok'], 'no reading: no verdict')

    def test_a_reading_runs_the_due_exposure_check_once_and_audits_it(self):
        self.enforce('pve', int(time.time()))
        report = {'read': True, 'items': [{'proto': 'tcp', 'port': 22, 'level': 'vpn'}, {'proto': 'tcp', 'port': 8006, 'level': 'vpn'}]}
        with mock.patch('storageforge_index.exposure.host_report', lambda *a, **k: report), \
                mock.patch('storageforge_index.netfacts.reading', lambda conn, host: {}), \
                mock.patch('storageforge_index.workloads.containers_of', lambda conn, host: []):
            self.assertEqual(lockdown.heard(self.db, self.conn, 'pve', self.reading()), ['verified'])
            self.assertEqual(lockdown.heard(self.db, self.conn, 'pve', self.reading()), [], 'once')
        self.assertEqual(self.conn.scalar("SELECT outcome FROM audit_log WHERE action = 'lockdown.verify'"), 'ok')

    def test_the_lifeline_opened_is_a_crit_finding_audited_once_and_its_close_too(self):
        self.enforce('pve', int(time.time()))
        lockdown.note_event(self.conn, 'pve', 'verify', None)
        opened = {'opened_at': 1765000000, 'reason': 'no-handshake', 'fresh_since': None, 'closed_at': None}
        self.assertEqual(lockdown.heard(self.db, self.conn, 'pve', self.reading(open=opened)), ['lifeline-opened'])
        self.assertEqual(lockdown.heard(self.db, self.conn, 'pve', self.reading(open=opened)), [])
        self.conn.execute("INSERT INTO security_measurements (host, kind, measured_at, via, data_json) VALUES ('pve', 'infra', :t, 'controller', :d)",
                          {'t': int(time.time()), 'd': json.dumps(self.reading(open=opened))})
        self.assertTrue(lockdown.lifeline_open(self.conn, 'pve'))
        alerts_now = lockdown.problems(self.conn)
        self.assertEqual(alerts_now['lockdown-lifeline:pve'][4], 'crit')
        self.assertIn(lockdown.problems, [f for _n, f in alerts._sources({})], 'an alert source')
        closed = {**opened, 'closed_at': 1765003000}
        self.assertEqual(lockdown.heard(self.db, self.conn, 'pve', self.reading(last=closed)), ['lifeline-closed'])
        self.assertEqual(lockdown.heard(self.db, self.conn, 'pve', self.reading(last=closed)), [])
        self.assertEqual([tuple(r) for r in self.conn.all("SELECT action, outcome FROM audit_log WHERE action LIKE 'lockdown.lifeline.%' ORDER BY audit_id")],
                         [('lockdown.lifeline.open', 'info'), ('lockdown.lifeline.close', 'info')])
        # an open file the reading could not parse still says it is open
        self.assertEqual(inframeasure.parse_lockdown(['L\topen\tnot json'])['lifeline']['open']['reason'], 'unreadable')
        got = inframeasure.parse_lockdown(['L\tlast\t' + json.dumps({'format': 1, 'opened_at': 5, 'reason': 'no-interface', 'fresh_since': 9, 'closed_at': 12})])
        self.assertEqual(got['lifeline'], {'open': None, 'last': {'opened_at': 5, 'reason': 'no-interface', 'fresh_since': 9, 'closed_at': 12}})

    def test_a_console_unlock_is_a_finding_and_leaves_the_private_network_only(self):
        self.enforce('pve', int(time.time()))
        lockdown.note_event(self.conn, 'pve', 'verify', None)
        r = self.reading()
        r['fwrules']['local_off'] = 1765000000
        self.assertEqual(lockdown.heard(self.db, self.conn, 'pve', r), ['local-off'])
        self.assertEqual(lockdown.heard(self.db, self.conn, 'pve', r), [])
        found = {f['key']: f for f in lockdown.host_findings(self.conn, 'pve', reading=r)}
        self.assertEqual(found['lockdown-local-off:pve']['level'], 'crit')
        self.assertIn('locally unlocked', found['lockdown-local-off:pve']['title'])
        self.assertEqual(self.conn.scalar("SELECT require_sfnet FROM hosts WHERE hostname = 'pve'"), 1, 'only an off plan clears it')
        self.assertIn('pve', lockdown.locked_hosts(self.conn))

    def test_no_operator_device_with_hosts_locked_is_an_alert(self):
        self.enforce('pve', int(time.time()))
        self.assertIn('lockdown-no-device', lockdown.problems(self.conn))
        self.net['devices'] = [{'id': 1, 'name': 'phone', 'public_key': key(101), 'address_a': '10.203.15.193', 'address_b': '10.203.15.194'}]
        self.assertNotIn('lockdown-no-device', lockdown.problems(self.conn))

    def test_the_host_card_shows_the_runbook_and_its_break_glass(self):
        self.enforce('pve', int(time.time()))
        st = lockdown.state(self.conn, 'pve')
        h = st['hosts'][0]
        self.assertTrue(st['enforce'])
        self.assertTrue(h['require_sfnet'])
        self.assertIn(lockdown.CONSOLE_OFF, h['runbook'][0])
        self.assertIn('rack 2', ' '.join(h['runbook']))
        self.assertIn('lifeline', ' '.join(h['runbook']))


class OffPlan(Enforced):
    def test_unlock_all_in_reverse_canary_order_and_refused_where_the_network_does_not_reach(self):
        now = int(time.time())
        self.enforce('pve', now - 3 * 86400)
        self.enforce('nas', now - 86400)
        made = lockdown.off_plan(self.conn, ['*'], 10, actor='gabe', reach=lambda conn, h: '10.203.0.9')
        plan = changes.get_plan(self.conn, made['plan_id'])
        mine = [(t['host'], t['params']['mode']) for t in plan['tasks'] if t['type'] == 'mgmt-lockdown']
        self.assertEqual(mine[:2], [('nas', 'absent'), ('pve', 'absent')], 'the canary last')
        self.assertEqual(lockdown.confirm_kind(self.conn, 'pve', [t for t in plan['tasks'] if t['host'] == 'pve']), 'absent', 'its confirm over the network')
        with self.assertRaises(lockdown.LockdownError) as e:
            lockdown.off_plan(self.conn, ['pve', 'nas'], 10, actor='gabe', reach=lambda conn, h: None if h == 'nas' else '10.203.0.3')
        self.assertEqual([(r['host'], r['code']) for r in e.exception.refusals], [('nas', 'no-path')])
        self.assertIn(f'run "{lockdown.CONSOLE_OFF}"', str(e.exception))
        # confirmed over the network: require_sfnet is cleared, and only this clears it
        lockdown.confirmed(self.conn, 'pve', 'absent')
        self.assertEqual(self.conn.scalar("SELECT require_sfnet FROM hosts WHERE hostname = 'pve'"), 0)
        self.assertEqual(lockdown.locked_hosts(self.conn), ['nas'])

    def test_after_a_console_lock_off_with_the_network_down_the_off_goes_over_the_lan_once_ssh_answers_there(self):
        self.enforce('pve', int(time.time()) - 86400)
        down = lambda conn, h: None          # noqa: E731
        with self.assertRaises(lockdown.LockdownError):
            lockdown.off_plan(self.conn, ['pve'], 10, actor='gabe', reach=down)
        with self.assertRaises(lockdown.LockdownError) as e:
            lockdown.off_plan(self.conn, ['pve'], 10, actor='gabe', reach=down, lan=True, lan_probe=lambda a, p: False)
        self.assertEqual([r['code'] for r in e.exception.refusals], ['no-path'], 'SSH does not answer at the LAN address either')
        probed = []
        made = lockdown.off_plan(self.conn, ['pve'], 10, actor='gabe', reach=down, lan=True, lan_probe=lambda a, p: probed.append((a, p)) or True)
        self.assertEqual((probed, made['over_lan']), ([('192.168.1.13', 22)], ['pve']))
        tasks = [t for t in changes.get_plan(self.conn, made['plan_id'])['tasks'] if t['host'] == 'pve']
        self.assertEqual([t['params'].get('over') for t in tasks if t['type'] == 'mgmt-lockdown'], ['lan'])
        self.assertIsNone(lockdown.confirm_kind(self.conn, 'pve', tasks), 'the plain confirm, where the plan ran')
        lockdown.confirmed(self.conn, 'pve', 'absent')
        self.assertEqual(self.conn.scalar("SELECT require_sfnet FROM hosts WHERE hostname = 'pve'"), 0)

    def test_the_route_takes_the_off_over_the_lan_and_audits_it(self):
        from signin import confirm, sign_in
        from storageforge_index import server
        self.enforce('pve', int(time.time()) - 86400)
        app = server.create_app(server.App(self.db), 's' * 48)
        c = app.test_client()
        sign_in(c, 'gabe')
        confirm(c)
        with mock.patch('storageforge_index.sfnetwork.via', lambda conn, host, port=None, probe=None: None), \
                mock.patch.object(lockdown, 'lan_answers', lambda a, p, timeout=2.0: True):
            r = c.post('/api/lockdown/plan', json={'hosts': ['pve'], 'mode': 'off', 'rollback': 10})
            self.assertEqual(r.status_code, 400, 'not over the LAN unless asked')
            r = c.post('/api/lockdown/plan', json={'hosts': ['pve'], 'mode': 'off', 'rollback': 10, 'over': 'lan'})
        self.assertEqual(r.status_code, 200, r.get_json())
        detail = json.loads(self.conn.scalar("SELECT detail_json FROM audit_log WHERE action = 'lockdown.plan' AND outcome = 'ok'"))
        self.assertEqual((detail['over'], detail['over_lan']), ('lan', ['pve']))

    def test_the_route_takes_off_and_all(self):
        from signin import confirm, sign_in
        from storageforge_index import server
        now = int(time.time())
        self.enforce('pve', now - 86400)
        app = server.create_app(server.App(self.db), 's' * 48)
        c = app.test_client()
        sign_in(c, 'gabe')
        confirm(c)
        with mock.patch('storageforge_index.sfnetwork.via', lambda conn, host, port=None, probe=None: '10.203.0.3'):
            r = c.post('/api/lockdown/plan', json={'hosts': ['*'], 'mode': 'off', 'rollback': 10})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertIn('pve', r.get_json()['hosts'])
        self.assertTrue(c.get('/api/lockdown/pve/preflight?mode=enforce').get_json()['checks'])


class Guard(unittest.TestCase):
    """The dependency guard on the storage network page's own changes, against a stored network."""

    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        for name in ('nas', 'pi', 'relay1', 'relay2'):
            self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port) VALUES (:h, :h, 22)", {'h': name})

        def member(host, n, **extra):
            return {'host': host, 'address': f'10.203.0.{n}', 'public_key': key(n), 'next_public_key': None, 'endpoint': '192.0.2.10', 'hub': False,
                    'state': 'active', 'rotation': None, **extra}
        self.net = {'range': '10.203.0.0/20', 'port': 51903, 'topology': 'mesh', 'controller': sfcontroller.NAME, 'relay': {'measure': True},
                    'members': [member(sfcontroller.NAME, 1, endpoint=None), member('nas', 2), member('pi', 3),
                                member('relay1', 4, relay=True, domain='office'), member('relay2', 5, relay=True, domain='home')]}
        alerts.set_setting(self.conn, 'sfnet', self.net, 'test')
        hostpaths.set_require_sfnet(self.conn, 'nas', True)

    def test_relays_relaying_and_membership(self):
        self.assertEqual(lockdown.ways(sfnetwork.load(self.conn), 'nas'), 3)
        sfnetwork.set_relay(self.conn, 'relay1', 'gabe', relay=False)          # 3 ways to 2: still two
        with self.assertRaises(sfnet.NetworkError) as e:
            sfnetwork.set_relay(self.conn, 'relay2', 'gabe', relay=False)
        self.assertIn('nas would have 1 way in', str(e.exception))
        self.assertTrue(sfnet.member(sfnetwork.load(self.conn), 'relay2')['relay'], 'nothing saved')
        with self.assertRaises(sfnet.NetworkError):
            sfnetwork.set_measure(self.conn, False, 'gabe')
        with self.assertRaises(sfnet.NetworkError) as e:
            sfnetwork.leave(self.conn, 'nas', 'gabe')
        self.assertIn('cannot leave the private network until an off plan unlocks it', str(e.exception))
        sfnetwork.leave(self.conn, 'pi', 'gabe')                                 # a host the locked one does not lean on
        # a single path acknowledged: one way is enough, none never is
        lockdown.acknowledge(self.conn, 'nas', 'single_path', lockdown.ACKS['single_path'].format(host='nas'), 'gabe')
        sfnetwork.set_relay(self.conn, 'relay2', 'gabe', relay=False)
        hostpaths.set_require_sfnet(self.conn, 'nas', False)
        sfnetwork.set_measure(self.conn, False, 'gabe')

    def test_the_last_operator_device_and_the_last_hub(self):
        before = {**self.net, 'devices': [{'id': 1, 'name': 'phone', 'public_key': key(101)}]}
        with self.assertRaises(lockdown.LockdownError) as e:
            lockdown.guard(self.conn, before, {**self.net, 'devices': []}, 'revoking phone')
        self.assertIn('no operator device would be in use', str(e.exception))
        two = {**before, 'devices': before['devices'] + [{'id': 2, 'name': 'laptop', 'public_key': key(102)}]}
        lockdown.guard(self.conn, two, before, 'revoking laptop')
        hub = {**self.net, 'topology': 'hub', 'members': [dict(m, hub=m['host'] == 'relay1') for m in self.net['members']]}
        with self.assertRaises(lockdown.LockdownError):
            lockdown.guard(self.conn, hub, {**hub, 'members': [dict(m, hub=False) for m in hub['members']]}, 'removing the hub')
        with mock.patch.object(sfnetwork, 'load', lambda conn: before), \
                mock.patch.object(sfnetdevices, 'get', lambda conn, i: {'id': 1, 'name': 'phone', 'revoked': None, 'key_made_here': 0}):
            with self.assertRaises(sfnet.NetworkError):
                sfnetdevices.revoke(self.conn, 1, 'gabe')
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM sfnet_operators WHERE revoked IS NOT NULL'), 0)
        # an account that goes takes its devices with it regardless: the lockdown alerts instead
        with mock.patch.object(sfnetwork, 'load', lambda conn: before), \
                mock.patch.object(sfnetdevices, 'get', lambda conn, i: {'id': 1, 'name': 'phone', 'revoked': None, 'key_made_here': 0}), \
                mock.patch.object(lockdown, 'guard', mock.Mock(side_effect=AssertionError('not guarded'))):
            sfnetdevices.revoke(self.conn, 1, 'account gabe removed', guard=False)

    def test_the_controller_s_own_membership_its_key_and_its_place(self):
        with self.assertRaises(sfnet.NetworkError) as e:
            sfnetwork.leave(self.conn, sfcontroller.NAME, 'gabe')
        self.assertIn('nas would have 0 ways in', str(e.exception))
        net = sfnetwork.load(self.conn)
        net['members'][0]['state'] = 'pending'
        self.assertEqual(lockdown.ways(net, 'nas'), 0, 'the controller not on the network: no way in, whatever the relays')
        with self.assertRaises(sfnet.NetworkError) as e:
            sfnetwork.rotate(self.conn, sfcontroller.NAME, 'gabe')
        self.assertIn('under lockdown', str(e.exception))
        self.assertIsNone(sfnet.member(sfnetwork.load(self.conn), sfcontroller.NAME)['rotation'], 'nothing saved')
        sfnetwork.rotate(self.conn, 'pi', 'gabe')                               # another member's key rotates as before
        # a controller that is a host of its own: moving it is refused too
        alerts.set_setting(self.conn, 'sfnet', {**self.net, 'controller': 'relay2', 'members': self.net['members'][1:]}, 'test')
        for move in (lambda: sfnetwork.controller_on(self.conn, None, 'gabe'), lambda: sfnetwork.controller_on(self.conn, 'relay1', 'gabe')):
            with self.assertRaises(sfnet.NetworkError) as e:
                move()
            self.assertIn('moving the controller is refused while nas is under lockdown', str(e.exception))
        self.assertEqual(sfnetwork.load(self.conn)['controller'], 'relay2')
        with mock.patch.object(sfcontroller, 'configured', lambda: True), self.assertRaises(sfnet.NetworkError) as e:
            sfnetwork.join_controller(self.conn, 'gabe')
        self.assertIn('under lockdown', str(e.exception))
        hostpaths.set_require_sfnet(self.conn, 'nas', False)
        sfnetwork.rotate(self.conn, 'relay2', 'gabe')

    def test_a_new_interface_name_is_refused_while_a_host_is_locked(self):
        failed = {'status': 'failed', 'output': 'sf0 is not a WireGuard interface StorageForge made'}
        out = []
        with mock.patch.object(sfnetwork, 'ensure_members', lambda conn, names, actor: {'nas': '10.203.0.2'}), \
                mock.patch.object(sfnetwork.security, 'known_host', lambda conn, h: h), \
                mock.patch.object(sfnetwork, 'observe', lambda conn, actor: None), \
                mock.patch.object(sfnetwork, '_ensure_psk', lambda *a: None), \
                mock.patch.object(sfnetwork, 'tasks', lambda conn: [{'host': 'nas', 'type': 'sfnet-iface'}]), \
                mock.patch.object(changes, 'save_plan', lambda conn, plan, actor: 1), \
                mock.patch.object(changes, 'get_plan', lambda conn, i: {}), \
                mock.patch.object(changes, 'deploy_items', lambda *a: [{'host': 'nas'}]), \
                mock.patch.object(deploy, 'run', lambda db, actor, **kw: failed):
            self.assertEqual(sfnetwork.bootstrap_hosts(self.db, self.conn, ['nas'], 'gabe', out), 1)
        self.assertIn('switching to another is refused while nas is under lockdown', ''.join(out))
        self.assertEqual(sfnet.iface_of(sfnetwork.load(self.conn)), sfnet.iface_of(self.net), 'the name kept')

    def test_nothing_is_guarded_with_no_host_locked(self):
        hostpaths.set_require_sfnet(self.conn, 'nas', False)
        lockdown.guard(self.conn, {**self.net, 'devices': [{'id': 1, 'name': 'phone', 'public_key': key(101)}]}, self.net, 'x')
        sfnetwork.set_measure(self.conn, False, 'gabe')


# ── on a host: the real nft of a network namespace, real connections ──
SERVER = r"""
import socket, sys, threading
def echo(c):
    try:
        while True:
            d = c.recv(100)
            if not d:
                break
            c.sendall(d)
    except OSError:
        pass
def serve(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0', port)); s.listen(50)
    while True:
        c, _ = s.accept()
        threading.Thread(target=echo, args=(c,), daemon=True).start()
ports = [int(p) for p in sys.argv[1:]]
for p in ports[1:]:
    threading.Thread(target=serve, args=(p,), daemon=True).start()
serve(ports[0])
"""
CONNECT = r"""
import socket, sys
src, dst, port, t = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
s = socket.socket(); s.settimeout(t); s.bind((src, 0))
try:
    s.connect((dst, port)); s.sendall(b'x'); print('ok' if s.recv(1) == b'x' else 'no')
except OSError:
    print('no')
"""
HOLD = r"""
import os, socket, sys, time
src, dst, port, go, out = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
s = socket.socket(); s.settimeout(3); s.bind((src, 0)); s.connect((dst, port))
s.sendall(b'a'); first = s.recv(1) == b'a'
open(out, 'w').write('first ok\n' if first else 'first no\n')
for _ in range(600):
    if os.path.exists(go):
        break
    time.sleep(0.1)
try:
    s.sendall(b'b'); second = s.recv(1) == b'b'
except OSError:
    second = False
open(out, 'a').write('second ok\n' if second else 'second no\n')
"""


@unittest.skipUnless(tl.NS_OK and shutil.which('python3'), 'needs nft, unshare, nsenter and python3, and a user namespace')
class EnforceOnAHost(unittest.TestCase):
    def setUp(self):
        st = tl.StepOnAHost('test_refused_on_the_host')
        st.setUp()
        for fn, a, kw in st._cleanups:
            self.addCleanup(fn, *a, **kw)
        st._cleanups = []
        self.st = st
        self.pids = []
        self.addCleanup(self.stop)
        for name, text in (('server.py', SERVER), ('connect.py', CONNECT), ('hold.py', HOLD)):
            (st.d / name).write_text(text)
        st.env.update({'SF_SBIN': str(st.d / 'sbin'), 'SF_ETC': str(st.d / 'etc'), 'SF_UNIT_DIR': str(st.d / 'units'),
                       'SF_LIFELINE_CONF': str(st.d / 'etc' / 'lifeline.conf'), 'SF_LIFELINE_FILE': str(st.d / 'state' / 'lockdown-lifeline.json'),
                       'SF_WG': str(st.bin / 'wg'), 'WG_FILE': str(st.d / 'handshakes'), 'D': str(st.d)})
        (st.bin / 'wg').write_text('#!/bin/bash\ncat "$WG_FILE" 2>/dev/null\n')
        (st.bin / 'wg').chmod(0o755)

    def stop(self):
        for p in self.pids:
            try:
                os.kill(p, signal.SIGKILL)
            except OSError:
                pass

    def bg(self, line):
        """A process left running in the namespace (its pid kept, so the test ends it)."""
        pid = self.st.sh(f'{line} >/dev/null 2>&1 </dev/null & echo $!').strip()
        self.pids.append(int(pid))
        return pid

    def peer(self, name, iface, addrs, route=None):
        pid = self.bg('unshare -n sleep 600')
        time.sleep(0.2)
        self.st.sh(f'ip link set {iface} netns {pid}\nnsenter -t {pid} -n sh -c "ip link set lo up; '
                   + ''.join(f'ip addr add {a} dev {iface}; ' for a in addrs) + f'ip link set {iface} up' + (f'; ip route add default via {route}' if route else '') + '"')
        return pid

    def wire(self, docker=False):
        self.st.sfnet()
        self.st.sh('set -e\nip link set lo up\nip link add sf0 type veth peer name peer-sf\nip link add lan0 type veth peer name peer-lan\n'
                   'ip addr add 10.203.0.2/20 dev sf0\nip addr add 192.168.50.2/24 dev lan0\nip link set sf0 up\nip link set lan0 up\n')
        self.lan = self.peer('lan', 'peer-lan', ['192.168.50.9/24', '192.168.50.10/24', '192.168.50.7/24'])
        self.sf = self.peer('sf', 'peer-sf', ['10.203.0.1/20'])
        self.bg('python3 "$D/server.py" 22 8006' if not docker else 'python3 "$D/server.py" 22')
        if docker:
            # a container behind a published port: 8006 on the host is DNATed to 172.17.0.2:80, as Docker publishes a panel
            self.st.sh('set -e\nip link add dock0 type veth peer name ceth\nip addr add 172.17.0.1/24 dev dock0\nip link set dock0 up\n'
                       'echo 1 >/proc/sys/net/ipv4/ip_forward\n'
                       'nft -f - <<EOF\ntable ip ringp7nat {\n  chain pre {\n    type nat hook prerouting priority -100; policy accept;\n'
                       '    tcp dport 8006 dnat to 172.17.0.2:80\n  }\n}\nEOF\n')
            box = self.peer('box', 'ceth', ['172.17.0.2/24'], route='172.17.0.1')
            self.bg(f'nsenter -t {box} -n python3 "$D/server.py" 80')
        time.sleep(0.5)

    def reach(self, src, port, dst=None, t=1.5):
        pid = self.sf if src.startswith('10.203.') else self.lan
        dst = dst or ('10.203.0.2' if src.startswith('10.203.') else '192.168.50.2')
        return self.st.sh(f'nsenter -t {pid} -n python3 "$D/connect.py" {src} {dst} {port} {t}').strip()

    def counters(self):
        out = self.st.sh('nft list table inet storageforge_lockdown')
        got = {}
        for line in out.splitlines():
            if 'comment "mgmt-lockdown' in line:
                c = line.split('comment "')[1].split('"')[0]
                got[c] = int(line.split('packets ')[1].split()[0])
        return got

    def test_enforce_drops_the_lan_and_published_panels_keeps_sf0_the_exemptions_and_open_sessions(self):
        self.wire(docker=True)
        self.assertEqual([self.reach('192.168.50.10', 22), self.reach('192.168.50.10', 8006)], ['ok', 'ok'], 'before: the LAN reaches both')
        self.bg(f'nsenter -t {self.lan} -n python3 "$D/hold.py" 192.168.50.9 192.168.50.2 22 "$D/go" "$D/held"')
        for _ in range(50):
            if (self.st.d / 'held').exists():
                break
            time.sleep(0.1)
        self.assertEqual((self.st.d / 'held').read_text(), 'first ok\n')
        out = self.st.step('enforce', exempt='iface:tailscale0 * tailnet\n192.168.50.7/32 22 the admin laptop')
        self.assertNotIn('conflict', out)
        self.assertIn('LOCK-ROLLBACK armed 10', out)
        self.assertIn('LOCKDOWN-MODE enforce', out)
        # the session open before goes on
        (self.st.d / 'go').touch()
        for _ in range(50):
            if 'second' in (self.st.d / 'held').read_text():
                break
            time.sleep(0.1)
        self.assertEqual((self.st.d / 'held').read_text(), 'first ok\nsecond ok\n', 'an established session survives the enforce')
        got = {'lan ssh': self.reach('192.168.50.10', 22), 'lan panel (docker)': self.reach('192.168.50.10', 8006),
               'exempt ssh': self.reach('192.168.50.7', 22), 'exempt panel': self.reach('192.168.50.7', 8006),
               'sf0 ssh': self.reach('10.203.0.1', 22), 'sf0 panel (docker)': self.reach('10.203.0.1', 8006)}
        self.assertEqual(got, {'lan ssh': 'no', 'lan panel (docker)': 'no', 'exempt ssh': 'ok', 'exempt panel': 'no', 'sf0 ssh': 'ok', 'sf0 panel (docker)': 'ok'})
        c = self.counters()
        self.assertGreater(c['mgmt-lockdown'], 0)
        self.assertGreater(c['mgmt-lockdown-fwd'], 0, 'the published panel is dropped in forward, by the port it was sent to')
        # what the controller reads before it confirms
        check = self.st.sh('"$FW" confirm-check sf-lock-rollback')
        self.assertIn('UNIT sf-lock-rollback pending', check)
        self.assertIn('comment "mgmt-lockdown"', check)
        # at the console: lock-off takes it away, and says so to the next reading
        self.assertIn('LOCKDOWN off', self.st.sh('"$FW" lock-off'))
        self.assertEqual([self.reach('192.168.50.10', 22), self.reach('192.168.50.10', 8006)], ['ok', 'ok'])
        self.assertRegex(self.st.sh('"$FW" state'), r'(?m)^o\t\d+$')

    def test_a_reboot_inside_the_window_takes_the_enforce_back(self):
        self.st.sfnet()
        self.assertNotIn('conflict', self.st.step())                     # observe, confirmed
        self.st.sh(steps_lockdown.LOCK_CONFIRM_SCRIPT.replace('/usr/local/sbin/storageforge-fwrules', '"$FW"'))
        out = self.st.step('enforce')
        self.assertIn('LOCK-ROLLBACK armed', out)
        self.assertRegex(self.st.table(), r'\bdrop\b')
        out = self.st.reboot()
        self.assertIn('FW-ROLLBACK reverted', out)
        t = self.st.table()
        self.assertIn('lock-port-22', t, 'the observe it replaced is back')
        self.assertNotRegex(t, r'\bdrop\b')
        # confirmed, it comes back with boot
        self.st.sfnet()
        self.st.step('enforce')
        self.st.sh(lockdown.confirm_script(False).replace('/usr/local/sbin/storageforge-fwrules', '"$FW"'))
        self.st.reboot()
        self.assertRegex(self.st.table(), r'drop comment "mgmt-lockdown"')
        # the off, armed and not confirmed: the timer locks it again
        self.st.sfnet()
        self.assertIn('LOCK-ROLLBACK armed', self.st.step('absent'))
        self.assertEqual(self.st.table(), '')
        self.st.sh('"$FW" revert sf-lock-rollback')
        self.assertRegex(self.st.table(), r'drop comment "mgmt-lockdown"')

    def raw(self, mode, text, sshp='22', ports='22,8006'):
        b64 = base64.b64encode(text.encode()).decode()
        sha = hashlib.sha256(text.encode()).hexdigest()
        harness = ('set -u\nok() { echo "ok: $*"; }; conflict() { echo "conflict: $*"; }; act() { echo "doing: $*"; }\nAPPLY=1\nfw_tool() { FW=$PROG; }\n')
        return self.st.sh(harness + self.st.body + f"\nt_mgmt_lockdown {mode} 10 sf0 '{b64}' {sha} {ports} {sshp}\n")

    def test_the_host_refuses_an_enforce_without_its_drop_and_a_lifeline_wider_than_ssh_from_single_addresses(self):
        self.st.sfnet()
        good = lockdown.nft_text('sf0', [22, 8006], [], 'enforce', ssh_port=22, lifeline_from='192.168.50.9')
        self.assertIn('an enforce table without its drop', self.raw('enforce', good.replace('counter drop comment "mgmt-lockdown"', 'counter comment "mgmt-lockdown"')))
        for bad in (good.replace('tcp dport 22 meta l4proto @lifeline', 'tcp dport 8006 meta l4proto @lifeline'),
                    good.replace('{ 192.168.50.9 }', '{ 192.168.50.0/24 }'),
                    good.replace('ip saddr { 192.168.50.9 } tcp dport 22 meta l4proto @lifeline', 'tcp dport 22 meta l4proto @lifeline')):
            with self.subTest(bad=bad.split('@lifeline')[0][-60:]):
                self.assertIn('the lifeline rule of this table opens more than SSH from single addresses', self.raw('enforce', bad))
        observe = lockdown.nft_text('sf0', [22, 8006], [], 'observe')
        self.assertIn('the lifeline rule', self.raw('observe', observe.replace('  chain input {', '  set lifeline { type inet_proto; size 1; }\n  chain input {')
                                                     .replace('iifname "sf0" return', 'iifname "sf0" return\n    ip saddr { 192.168.50.9 } tcp dport 22 meta l4proto @lifeline accept comment "lock-lifeline"')))
        self.assertEqual(self.st.table(), '')

    def lifeline_args(self):
        conf = f'iface sf0\ncontroller {key(1)} 10.203.0.1\nnext {key(2)}\nminutes 30\nclose 10\nfresh 180\n'
        return [base64.b64encode(x.encode()).decode() for x in (steps_lockdown.LIFELINE_PROGRAM, conf, steps_lockdown.LIFELINE_UNIT, steps_lockdown.LIFELINE_TIMER)]

    def life(self, now, ctl=None, relay=None, nxt=None):
        hs = ''.join(f'{k}\t{v}\n' for k, v in ((key(1), ctl), (key(2), nxt), (key(4), relay), (key(9), now)) if v is not None)
        (self.st.d / 'handshakes').write_text(hs)
        return self.st.sh(f'SF_LIFELINE_NOW={now} "$SF_SBIN/storageforge-lifeline" run 2>&1')

    def test_the_lifeline_opens_ssh_to_its_sources_alone_and_closes_after_the_handshakes_return(self):
        self.wire()
        out = self.st.step('enforce', life='192.168.50.9', lifeline=self.lifeline_args())
        self.assertNotIn('conflict', out)
        self.assertIn('the lifeline checks every minute', out)
        self.assertIn('systemctl enable --now storageforge-lifeline.timer', (self.st.d / 'log').read_text())
        self.st.sh(lockdown.confirm_script(False).replace('/usr/local/sbin/storageforge-fwrules', '"$FW"'))
        mark, last = self.st.d / 'state' / 'lockdown-lifeline.json', self.st.d / 'state' / 'lockdown-lifeline.last.json'
        t0 = 1765000000
        self.assertEqual(self.life(t0, ctl=t0 - 10).strip(), '', 'the first check: nothing to do')
        self.assertEqual(self.life(t0 + 29 * 60, ctl=t0 - 10).strip(), '')
        self.assertFalse(mark.exists())
        self.assertEqual(self.reach('192.168.50.9', 22), 'no')
        # 30 minutes with no handshake under the controller's keys: open, though a relay member and another peer keep theirs fresh
        # (through a relay the controller still handshakes under its own key, so theirs prove nothing about it)
        self.assertIn('LIFELINE open no-handshake', self.life(t0 + 31 * 60, ctl=t0 - 10, relay=t0 + 31 * 60 - 20))
        opened = json.loads(mark.read_text())
        self.assertEqual((opened['opened_at'], opened['reason']), (t0 + 31 * 60, 'no-handshake'))
        self.assertEqual(inframeasure.parse_lockdown(['L\topen\t' + mark.read_text().strip()])['lifeline']['open']['reason'], 'no-handshake')
        got = {'listed ssh': self.reach('192.168.50.9', 22), 'listed panel': self.reach('192.168.50.9', 8006), 'other ssh': self.reach('192.168.50.10', 22)}
        self.assertEqual(got, {'listed ssh': 'ok', 'listed panel': 'no', 'other ssh': 'no'}, 'SSH, from the listed sources, and nothing else')
        # a reload of the table (a boot, a rollback) empties the set: the next check opens it again
        self.st.sh('nft flush set inet storageforge_lockdown lifeline')
        self.assertEqual(self.reach('192.168.50.9', 22), 'no')
        self.assertIn('LIFELINE still open', self.life(t0 + 63 * 60, ctl=t0 - 10))
        self.assertEqual(self.reach('192.168.50.9', 22), 'ok')
        # the handshakes return, under the controller's next key (a rotation went through): it closes 10 minutes later, and keeps
        # the last one beside it
        self.assertIn('still open', self.life(t0 + 64 * 60, ctl=t0 - 10, nxt=t0 + 64 * 60 - 5))
        self.assertEqual(json.loads(mark.read_text())['fresh_since'], t0 + 64 * 60)
        self.assertIn('still open', self.life(t0 + 70 * 60, nxt=t0 + 70 * 60 - 5))
        self.assertIn('LIFELINE closed', self.life(t0 + 75 * 60, nxt=t0 + 75 * 60 - 5))
        self.assertFalse(mark.exists())
        self.assertEqual(json.loads(last.read_text())['closed_at'], t0 + 75 * 60)
        self.assertEqual(self.reach('192.168.50.9', 22), 'no')
        # the interface gone: the same 30 minutes, counted from when it was first seen gone
        self.st.sh('ip link del sf0')
        self.assertEqual(self.life(t0 + 80 * 60, ctl=t0 + 80 * 60 - 5).strip(), '')
        self.assertEqual(self.life(t0 + 109 * 60).strip(), '')
        self.assertEqual(self.reach('192.168.50.9', 22), 'no')
        self.assertIn('LIFELINE open no-interface', self.life(t0 + 110 * 60))
        self.assertEqual(self.reach('192.168.50.9', 22), 'ok')
        # lock-off: no lifeline set any more, and an open one is over
        self.st.sh('"$FW" lock-off')
        self.assertIn('LIFELINE closed', self.life(t0 + 111 * 60))
        self.assertFalse(mark.exists())

    def test_an_enforce_without_the_lifeline_takes_its_timer_away(self):
        self.wire()
        self.st.step('enforce', life='192.168.50.9', lifeline=self.lifeline_args())
        self.st.sh(lockdown.confirm_script(False).replace('/usr/local/sbin/storageforge-fwrules', '"$FW"'))
        self.assertTrue((self.st.d / 'units' / 'storageforge-lifeline.timer').exists())
        out = self.st.step('enforce')
        self.assertIn('the lifeline is off on this host', out)
        self.assertFalse((self.st.d / 'units' / 'storageforge-lifeline.timer').exists())
        self.assertNotIn('lifeline', self.st.table())

    def confirm(self):
        self.st.sh(lockdown.confirm_script(False).replace('/usr/local/sbin/storageforge-fwrules', '"$FW"'))

    def log(self):
        return (self.st.d / 'log').read_text()

    def test_an_absent_run_stops_the_lifeline_timer_and_its_revert_starts_it_again(self):
        self.wire()
        etc, units = self.st.d / 'etc', self.st.d / 'units'
        self.st.step('enforce', life='192.168.50.9', lifeline=self.lifeline_args())
        self.confirm()
        # a report changes nothing, the lifeline included
        body = self.st.body
        self.st.body = body + '\nact() { echo "would: $*"; return 1; }\n'
        self.st.step('absent')
        self.st.step('enforce')
        self.st.body = body
        self.assertFalse((etc / 'lifeline.paused').exists())
        self.assertTrue((units / 'storageforge-lifeline.timer').exists())
        self.assertIn('lifeline', self.st.table())
        # the off: the table goes and the timer stops, its files kept for the revert
        out = self.st.step('absent')
        self.assertIn('the lifeline timer is stopped', out)
        self.assertTrue((etc / 'lifeline.paused').exists())
        self.assertIn('systemctl disable --now storageforge-lifeline.timer', self.log())
        self.assertNotIn('storageforge_lockdown', self.st.table())
        seen = len(self.log())
        self.st.sh('"$FW" revert sf-lock-rollback')
        self.assertIn('lifeline', self.st.table(), 'the table back')
        self.assertFalse((etc / 'lifeline.paused').exists())
        self.assertIn('systemctl enable --now storageforge-lifeline.timer', self.log()[seen:], 'and its lifeline with it')
        # an off confirmed, then the next absent run takes the timer away for good
        self.st.step('absent')
        self.confirm()
        out = self.st.step('absent')
        self.assertIn('take the lifeline timer away', out)
        self.assertFalse((units / 'storageforge-lifeline.timer').exists())
        self.assertFalse((etc / 'lifeline.paused').exists())

    def test_a_table_with_a_lifeline_rule_and_no_lifeline_program_is_refused(self):
        self.wire()
        out = self.st.step('enforce', life='192.168.50.9', lifeline=['', '', '', ''])
        self.assertIn('the table has a lifeline rule and the plan brought no lifeline program', out)
        self.assertEqual(self.st.table(), '')

    def test_the_lifeline_goes_in_after_the_act_of_the_change(self):
        self.wire()
        body = self.st.body
        self.st.body = body + '\nact() { echo "would: $*"; return 1; }\n'
        self.st.step('enforce', life='192.168.50.9', lifeline=self.lifeline_args())
        self.st.body = body
        self.assertFalse((self.st.d / 'units' / 'storageforge-lifeline.timer').exists(), 'a report puts no lifeline in place')
        self.assertNotIn('storageforge-lifeline', self.log() if (self.st.d / 'log').exists() else '')


if __name__ == '__main__':
    unittest.main()
