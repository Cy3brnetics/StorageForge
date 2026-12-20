"""What the scripts StorageForge installs on hosts still allow of classical SSH key exchange, recorded truthfully (the hostrun package of
the post-quantum fix round 2, 2026-12-03).

What must hold:
- writing a script records nothing; an install StorageForge performs and sees succeed replaces the record; a script built from a stored
  item and handed out (a download, a CLI print, a schedule's install script, a move plan's script) only adds to it, and says so; a script
  built from a request body records nothing (pm-sshseam-1);
- what is stale stays until it is resolved: installed again, taken off, or acknowledged by an admin, who drops only what is stale;
- what v0.6.11 installed (its ssh takes OpenSSH's default key exchange, classical included) is marked by migration 092, shown per host and
  alerted, and clears on a successful redeploy or on acknowledgment; the old-confs rows tell an old storageforge-job from the new one
  (pm-sshseam-4, pm-inventory-1, pm-upgrade-2);
- a move plan's --install replaces the units StorageForge wrote, v0.6.11's included, and leaves anyone else's;
- the plan check of a host with a shared address agrees with the conf the same plan writes (pm-sshseam-2).
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import hashlib
import io
import json
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
from storageforge_index import alerts, changes, cli, cryptoinventory, deploy, errlog, jobs, moves, pqallow, pqpolicy, scheduler, shares, steps_restoretest, tasks, users
from storageforge_index.db import MIGRATIONS
from test_security import PW, Base as WebBase
from test_wave_fixsshsites import SFTP_SHARE, Jobs, mirror_plan
from test_wave_pqssh import SHELLCHECK

NIGHTLY = {'name': 'Nightly', 'host': 'nas', 'schedule': 'daily', 'blocks': [
    {'type': 'rsync', 'params': {'src_host': 'root@old', 'src': '/srv/a', 'dst': '/mnt/b'}}]}


def run_items(items, status='ok'):
    for it in items:
        if it.get('on_ok'):
            it['on_ok']({'status': status, 'output': ''})


def inventory_ids(conn, prefix: str) -> dict:
    return {r['id']: r for r in cryptoinventory.rows(cryptoinventory.inventory(conn)) if r['id'].startswith(prefix)}


def run_cli(db, *argv) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(['--db', db.url, *argv])
    return rc, out.getvalue(), err.getvalue()


# ── pm-sshseam-1: when a record is written ──────────────────────────
class Recording(Jobs):

    def task(self) -> dict:
        tid = tasks.save_task(self.conn, NIGHTLY, 'test')
        return tasks.get_task(self.conn, tid)

    def test_a_report_and_a_download_after_a_revoke_leave_the_stale_row_and_the_alert(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        task = self.task()
        run_items(tasks.deploy_items(self.db, self.conn, task, 'apply', 'test'))
        r, = pqallow.recorded(self.conn)
        self.assertEqual((r['kind'], r['host'], r['destinations'], r['handed_out_at']), ('task', 'nas', [['host', 'old', None]], None))
        pqpolicy.revoke(self.conn, 'host', 'old')
        self.assertIn('ssh-kex-installed:nas:old', inventory_ids(self.conn, 'ssh-kex-installed:'))
        report = tasks.deploy_items(self.db, self.conn, task, 'report', 'test')
        self.assertFalse([it for it in report if it.get('on_ok')], 'a report has nothing to run after it')
        run_items(report)
        rc, out, err = run_cli(self.db, 'tasks', 'script', str(task['id']))
        self.assertEqual(rc, 0, err)
        self.assertIn('#!/usr/bin/env bash', out)
        self.assertEqual([x['destinations'] for x in pqallow.recorded(self.conn)], [[['host', 'old', None]]], 'nothing took it away')
        row = inventory_ids(self.conn, 'ssh-kex-installed:')['ssh-kex-installed:nas:old']
        self.assertEqual((row['status'], row['host']), ('needs-action', 'nas'))
        self.assertEqual(alerts.problems(self.conn)['pq-allowance:nas:old'][0], 'pq-allowance')

    def test_a_report_under_an_exception_records_nothing(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        run_items(tasks.deploy_items(self.db, self.conn, self.task(), 'report', 'test'))
        pid = changes.save_plan(self.conn, {'name': 'rt', 'tasks': [self.restore_test()]}, 'test')
        run_items(changes.deploy_items(self.db, self.conn, changes.get_plan(self.conn, pid), 'report', 'test'))
        shares.save_export(self.db, self.conn, 'old', dict(SFTP_SHARE), None, 'test')
        run_items(shares.deploy_items(self.db, self.conn, 'old', 'report', 'test'))
        sid = scheduler.create_schedule(self.conn, {'name': 'n', 'host': 'nas', 'cron_expr': '0 3 * * *', 'task_type': 'task',
                                                    'task_ref': str(self.task_id_of('Nightly'))}, 'test')[0]
        run_items(scheduler.deploy_items(self.db, self.conn, sid, 'report', None, 'test'))
        moves.script(self.conn, mirror_plan(4))
        self.assertEqual(pqallow.recorded(self.conn), [])

    def task_id_of(self, name):
        return next(t['id'] for t in tasks.list_tasks(self.conn) if t['name'] == name)

    def restore_test(self, schedule='weekly'):
        return {'type': 'restore-test', 'host': 'pc', 'params': {'name': 'rt1', 'tool': 'restic', 'repo': 'sftp:backup@old:/restic', 'secret': 's',
                                                                 'source': '/srv/a', 'scratch': '/srv/restore-test', 'sample': 5, 'schedule': schedule}}

    def test_a_change_plans_restore_test_is_recorded_by_its_hosts_apply(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=7)
        until = pqpolicy.exception_of(self.conn, 'host', 'old')['expires_at']
        pid = changes.save_plan(self.conn, {'name': 'rt', 'tasks': [self.restore_test()]}, 'test')
        plan = changes.get_plan(self.conn, pid)
        allows = {}
        changes.script(self.conn, plan, allows=allows)
        self.assertEqual(allows, {('restore-test', 'rt1', 'pc'): [('address', 'old', until)]})
        self.assertEqual(pqallow.recorded(self.conn), [])
        run_items(changes.deploy_items(self.db, self.conn, plan, 'apply', 'test'))
        r, = pqallow.recorded(self.conn)
        self.assertEqual((r['kind'], r['item'], r['host'], r['destinations']), ('restore-test', 'rt1', 'pc', [['address', 'old', until]]))
        self.assertEqual(changes.allows_of(self.conn, plan), allows, 'the playbook allows what the script does')

    def test_a_controller_step_on_the_restore_tests_host_does_not_stand_for_its_script(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        steps = [{'type': 'api-pve-snapshot', 'host': 'pc', 'params': {'vmid': '100', 'op': 'create', 'snapshot': 'pre'}}, self.restore_test()]
        pid = changes.save_plan(self.conn, {'name': 'rt', 'tasks': steps}, 'test')
        run_items(changes.deploy_items(self.db, self.conn, changes.get_plan(self.conn, pid), 'apply', 'test'))
        self.assertEqual([(r['host'], r['destinations']) for r in pqallow.recorded(self.conn)], [('pc', [['address', 'old', None]])])
        pqpolicy.revoke(self.conn, 'host', 'old')
        items = changes.deploy_items(self.db, self.conn, changes.get_plan(self.conn, pid), 'apply', 'test')
        ctrl, = [i for i in items if 'work' in i]
        scr, = [i for i in items if 'script' in i]
        ctrl['on_ok']({'status': 'ok', 'output': ''})               # the snapshot on pc was taken
        if scr.get('on_fail'):                                      # pc's script failed (no on_ok): the timer there is the old one
            scr['on_fail']({'status': 'failed', 'output': ''})
        self.assertEqual([(r['host'], r['lost']) for r in pqallow.stale(self.conn)], [('pc', ['old'])])
        self.assertIn('ssh-kex-installed:pc:old', inventory_ids(self.conn, 'ssh-kex-installed:'))
        scr['on_ok']({'status': 'ok', 'output': ''})
        self.assertEqual(pqallow.recorded(self.conn), [], 'its script ran: what it installed allows nothing now')

    def test_a_handed_out_script_merges_and_says_so(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe', days=7)
        week = pqpolicy.exception_of(self.conn, 'host', 'old')['expires_at']
        pid = moves.save_plan(self.conn, mirror_plan(0), 'test')
        rc, _, err = run_cli(self.db, 'moves', 'script', str(pid), '-o', str(self.tmp / 'm.sh'))
        self.assertEqual(rc, 0, err)
        r, = pqallow.recorded(self.conn)
        self.assertEqual((r['kind'], r['host'], r['destinations']), ('moves', 'nas', [['host', 'old', week]]))
        self.assertTrue(r['handed_out_at'])
        pqpolicy.revoke(self.conn, 'host', 'old')
        run_cli(self.db, 'moves', 'script', str(pid), '-o', str(self.tmp / 'm.sh'))
        self.assertEqual(pqallow.recorded(self.conn)[0]['destinations'], [['host', 'old', week]], 'handed out under strict: kept')
        g, = pqallow.by_destination(self.conn)
        self.assertIn(f'handed out on {time.strftime("%Y-%m-%d", time.gmtime())}', pqallow.say(g)[1])
        self.assertIn('if it was installed by hand', pqallow.say(g)[1])
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        plan = moves.get_plan(self.conn, pid)
        plan['steps'][0]['dst']['host'] = 'pc'
        moves.save_plan(self.conn, plan, 'test', pid)
        run_cli(self.db, 'moves', 'script', str(pid), '-o', str(self.tmp / 'm.sh'))
        got = {(x['host'], json.dumps(x['destinations'])) for x in pqallow.recorded(self.conn)}
        self.assertEqual(got, {('nas', json.dumps([['host', 'old', week]])), ('pc', json.dumps([['host', 'old', None]]))},
                         'a host it no longer names keeps its record: a timer installed by hand may still be there')
        pqallow.merge(self.conn, 'moves', pid, 'nas', [('host', 'old', None)])
        self.assertIn(['host', 'old', None], [d for x in pqallow.recorded(self.conn) if x['host'] == 'nas' for d in x['destinations']],
                      'the later end (none) is kept')

    def test_the_handed_out_sentence_never_says_it_allows_a_destination_it_does_not(self):
        for h in ('old', 'pc'):
            pqpolicy.grant(self.conn, 'host', h, 'appliance with OpenSSH 8.4', 'gabe')
        tid = tasks.save_task(self.conn, {**NIGHTLY, 'name': 'Two', 'blocks': NIGHTLY['blocks'] + [
            {'type': 'rsync', 'params': {'src_host': 'root@pc', 'src': '/srv/c', 'dst': '/mnt/d'}}]}, 'test')
        run_items(tasks.deploy_items(self.db, self.conn, tasks.get_task(self.conn, tid), 'apply', 'test'))
        pqpolicy.revoke(self.conn, 'host', 'old')
        self.assertEqual(run_cli(self.db, 'tasks', 'script', str(tid))[0], 0)       # it allows pc alone, and merges that
        r, = pqallow.recorded(self.conn)
        self.assertTrue(r['handed_out_at'])
        g, = pqallow.by_destination(self.conn)
        self.assertEqual(g['destination'], 'old')
        text = pqallow.say(g)[1]
        self.assertNotIn('allows it', text)
        self.assertIn(f'was handed out on {time.strftime("%Y-%m-%d", time.gmtime())}: if it was installed by hand there', text)

    def test_an_install_that_left_steps_only_adds(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        task = self.task()
        run_items(tasks.deploy_items(self.db, self.conn, task, 'apply', 'test'))
        pqpolicy.revoke(self.conn, 'host', 'old')
        run_items(tasks.deploy_items(self.db, self.conn, task, 'apply', 'test'), status='incomplete')
        self.assertEqual(len(pqallow.recorded(self.conn)), 1, 'it may not have reached the install: nothing is taken away')
        run_items(tasks.deploy_items(self.db, self.conn, task, 'apply', 'test'))
        self.assertEqual(pqallow.recorded(self.conn), [])

    def test_a_schedules_install_script_handed_out_merges(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        tid = tasks.save_task(self.conn, {**NIGHTLY, 'schedule': ''}, 'test')
        s, _ = scheduler.create_schedule(self.conn, {'name': 'n', 'host': 'nas', 'cron_expr': '0 3 * * *', 'task_type': 'task', 'task_ref': str(tid)}, 'test')
        scheduler.handed_out_install_script(self.conn, s, '', '')
        r, = pqallow.recorded(self.conn)
        self.assertEqual((r['kind'], r['item'], r['host']), ('schedule', str(s['schedule_id']), 'nas'))
        self.assertIn(['host', 'old', None], r['destinations'])
        self.assertTrue(r['handed_out_at'])


# ── pm-sshseam-1: the routes ─────────────────────────────────────────
class Routes(WebBase):

    def setUp(self):
        super().setUp()
        pqpolicy.forget_local()
        self.addCleanup(pqpolicy.forget_local)
        self.addCleanup(pqpolicy.bind, None)
        for h in ('old', 'pc'):
            self.add_host(h, ready=False)

    def audits(self, action):
        return [json.loads(r[0]) for r in self.conn.all('SELECT detail_json FROM audit_log WHERE action = :a ORDER BY audit_id', {'a': action})]

    def test_post_tasks_script_records_nothing(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        tid = tasks.save_task(self.conn, NIGHTLY, 'test')
        r = self.client.post('/api/tasks/script', json={**NIGHTLY, 'id': tid})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(pqallow.recorded(self.conn), [], 'the body names a stored task, but the task is the body: nothing is recorded')
        pqallow.record(self.conn, 'task', tid, 'nas', [('host', 'old', None)])
        self.assertEqual(self.client.post('/api/tasks/script', json={**NIGHTLY, 'id': tid, 'schedule': ''}).status_code, 200)
        self.assertEqual(len(pqallow.recorded(self.conn)), 1, 'nor taken away')

    def test_a_download_of_a_stored_move_plan_merges_and_never_deletes(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        pid = moves.save_plan(self.conn, mirror_plan(0), 'test')
        self.assertEqual(self.client.get(f'/api/moves/{pid}/script').status_code, 200)
        self.assertEqual([(x['kind'], x['host']) for x in pqallow.recorded(self.conn)], [('moves', 'nas')])
        pqpolicy.revoke(self.conn, 'host', 'old')
        self.assertEqual(self.client.get(f'/api/moves/{pid}/script').status_code, 200)
        self.assertEqual(len(pqallow.recorded(self.conn)), 1)
        self.assertEqual([g['destination'] for g in pqallow.by_destination(self.conn)], ['old'])

    def stale_task(self):
        """A task on nas recorded with old (its exception revoked: stale) and pc (its exception stands)."""
        for h in ('old', 'pc'):
            pqpolicy.grant(self.conn, 'host', h, 'appliance with OpenSSH 8.4', 'gabe')
        pqallow.record(self.conn, 'task', 4, 'nas', [('host', 'old', None), ('host', 'pc', None)])
        pqpolicy.revoke(self.conn, 'host', 'old')

    def test_acknowledge_drops_only_what_is_stale_and_is_audited(self):
        self.stale_task()
        self.assertEqual(self.client.post('/api/crypto/ssh/acknowledge', json={'host': 'nas'}).status_code, 400)
        self.assertEqual(self.client.post('/api/crypto/ssh/acknowledge', json={'host': 'nas', 'destination': 'pc'}).status_code, 404,
                         'pc is still allowed: nothing to acknowledge')
        r = self.client.post('/api/crypto/ssh/acknowledge', json={'host': 'nas', 'destination': 'old'})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(r.get_json()['acknowledged'], [{'kind': 'task', 'item': '4', 'host': 'nas', 'dropped': ['old']}])
        rec, = pqallow.recorded(self.conn)
        self.assertEqual(rec['destinations'], [['host', 'pc', None]], 'the destination still allowed is untouched')
        self.assertEqual(self.audits('crypto.ssh_kex.acknowledge'),
                         [{'host': 'nas', 'destination': 'old', 'dropped': [{'kind': 'task', 'item': '4', 'host': 'nas', 'dropped': ['old']}]}])
        self.assertEqual(pqallow.stale(self.conn), [])

    def test_acknowledge_needs_settings_manage_and_a_fresh_password(self):
        self.stale_task()
        with self.client.session_transaction() as s:
            s['auth_at'] = 0
        r = self.client.post('/api/crypto/ssh/acknowledge', json={'host': 'nas', 'destination': 'old'})
        self.assertEqual((r.status_code, r.get_json().get('reauth')), (403, True))
        users.create(self.conn, 'op1', PW, 'operator')
        self.login('op1')
        self.assertEqual(self.client.post('/api/crypto/ssh/acknowledge', json={'host': 'nas', 'destination': 'old'}).status_code, 403)
        self.assertEqual(len(pqallow.stale(self.conn)), 1, 'nothing was dropped')
        self.assertEqual(self.audits('crypto.ssh_kex.acknowledge'), [])

    def test_acknowledge_takes_the_view_of_what_its_row_is_about(self):
        """The row of what is installed on a host shows only with hosts.view, and also with devices.view when its destination is a
        device's (by name or address): acknowledging takes the same, and a device's is answered as nothing there, naming no device."""
        self.stale_task()
        self.conn.execute("""INSERT INTO network_devices (name, platform, address, port, transport, username, legacy, created_by, created_at)
                             VALUES ('sw1', 'routeros', '10.0.0.9', 22, 'default', 'admin', 0, 'test', 1)""")
        pqpolicy.grant(self.conn, 'device', 'sw1', 'RouterOS 7 has none', 'gabe')
        pqallow.record(self.conn, 'task', 5, 'nas', [('device', 'sw1', None)])
        pqallow.record(self.conn, 'task', 6, 'nas', [('address', '10.0.0.9', None)])
        pqpolicy.revoke(self.conn, 'device', 'sw1')
        stale = lambda: sorted(n for r in pqallow.stale(self.conn) for n in r['lost'])      # noqa: E731
        self.assertEqual(stale(), ['10.0.0.9', 'old', 'sw1'])

        def as_role(*perms):
            new = not self.conn.scalar("SELECT count(*) FROM roles WHERE name = 'acker'")
            users.save_role(self.conn, 'acker', 'custom', ['security.view', 'settings.manage', *perms], 'test', new)
            if new:
                users.create(self.conn, 'ack1', PW, 'acker')
            self.login('ack1')

        def ack(dest):
            return self.client.post('/api/crypto/ssh/acknowledge', json={'host': 'nas', 'destination': dest})
        as_role()
        self.assertEqual(ack('old').status_code, 403, 'a host is acknowledged only by an account that may see hosts')
        self.assertEqual(self.client.post('/api/crypto/ssh/acknowledge', json={'host': 'nas', 'legacy': True}).status_code, 403)
        as_role('hosts.view')
        for dest in ('sw1', '10.0.0.9'):
            r = ack(dest)
            self.assertEqual(r.status_code, 404, (dest, r.get_json()))
            self.assertNotIn('device', r.get_json()['error'])
        self.assertEqual(stale(), ['10.0.0.9', 'old', 'sw1'], 'nothing about the device was dropped')
        self.assertEqual(ack('old').status_code, 200)
        as_role('hosts.view', 'devices.view')
        self.assertEqual([ack(d).status_code for d in ('sw1', '10.0.0.9')], [200, 200])
        self.assertEqual(stale(), [])
        self.assertEqual([a['destination'] for a in self.audits('crypto.ssh_kex.acknowledge')], ['old', 'sw1', '10.0.0.9'])

    def test_acknowledging_scripts_from_an_earlier_version(self):
        self.conn.execute("""INSERT INTO pq_legacy (kind, item, host, detail, installed_at) VALUES ('tasks', 'nightly', 'nas', '{"name": "Nightly"}', 1)""")
        self.assertEqual(self.client.post('/api/crypto/ssh/acknowledge', json={'host': 'nas', 'legacy': True, 'destination': 'old'}).status_code, 400)
        r = self.client.post('/api/crypto/ssh/acknowledge', json={'host': 'nas', 'legacy': True})
        self.assertEqual((r.status_code, r.get_json()['acknowledged']), (200, [{'kind': 'tasks', 'item': 'nightly', 'label': 'Nightly'}]))
        self.assertEqual(pqallow.legacy(self.conn), [])
        self.assertEqual(self.audits('crypto.ssh_kex.acknowledge'), [{'host': 'nas', 'legacy': [{'kind': 'tasks', 'item': 'nightly', 'label': 'Nightly'}]}])
        self.assertEqual(self.client.post('/api/crypto/ssh/acknowledge', json={'host': 'nas', 'legacy': True}).status_code, 404)

    def test_the_cli_acknowledges_too(self):
        self.stale_task()
        rc, out, err = run_cli(self.db, 'crypto', 'acknowledge', 'nas')
        self.assertEqual(rc, 2, err)
        rc, out, err = run_cli(self.db, 'crypto', 'acknowledge', 'nas', '--destination', 'old')
        self.assertEqual(rc, 0, err)
        self.assertIn('no longer allows old', out)
        self.assertEqual(pqallow.stale(self.conn), [])
        self.assertEqual(run_cli(self.db, 'crypto', 'acknowledge', 'nas', '--destination', 'old')[0], 1, 'nothing left')
        self.assertEqual(len(self.audits('crypto.ssh_kex.acknowledge')), 1)


class Races(Jobs):
    """An install's record() that commits while acknowledge() or merge() is between its read and its write: it is never written over."""

    def install_meanwhile(self, dests):
        """Starts an install's record of task 4 on nas from another connection, and gives it time to commit unless a lock holds it."""
        def go():
            c = self.db.connect()
            try:
                pqallow.record(c, 'task', 4, 'nas', dests)
            finally:
                c.close()
        t = threading.Thread(target=go)
        t.start()
        self.addCleanup(t.join, 30)
        t.join(0.5)
        return t

    def test_acknowledge(self):
        for h in ('old', 'pc'):
            pqpolicy.grant(self.conn, 'host', h, 'appliance with OpenSSH 8.4', 'gabe')
        pqallow.record(self.conn, 'task', 4, 'nas', [('host', 'old', None)])
        pqpolicy.revoke(self.conn, 'host', 'old')
        real, started = pqallow.stale, []

        def stale(conn, now=None):
            got = real(conn, now)
            if not started:         # the records were just read
                started.append(self.install_meanwhile([('host', 'old', None), ('host', 'pc', None)]))
            return got
        with mock.patch.object(pqallow, 'stale', stale):
            pqallow.acknowledge(self.conn, 'nas', 'old')
        started[0].join(30)
        self.assertIn(['host', 'pc', None], [d for r in pqallow.recorded(self.conn) for d in r['destinations']],
                      'the install that came in meanwhile is not written over')

    def test_merge(self):
        pqpolicy.grant(self.conn, 'host', 'pc', 'appliance with OpenSSH 8.4', 'gabe')
        pqallow.record(self.conn, 'task', 4, 'nas', [('host', 'old', None)])
        real, calls_ = pqallow._clean, []

        def clean(dests):
            calls_.append(1)
            if len(calls_) == 2:        # the row was just read
                self.install_meanwhile([('host', 'pc', None)])
            return real(dests)
        with mock.patch.object(pqallow, '_clean', clean):
            pqallow.merge(self.conn, 'task', 4, 'nas', [('host', 'sw', None)])
        for t in threading.enumerate():
            if t is not threading.current_thread() and t.name.startswith('Thread'):
                t.join(30)
        names = sorted(d[1] for d in pqallow.recorded(self.conn)[0]['destinations'])
        self.assertIn('pc', names, 'the install that came in meanwhile is not written over')


class AckHint(Jobs):

    def test_the_cli_hint_quotes_what_the_shell_would_expand(self):
        pqpolicy.set_policy_mode(self.conn, 'prefer', 'gabe')
        pqallow.record(self.conn, 'task', 1, 'nas', [('name', '*', None)])
        pqpolicy.set_policy_mode(self.conn, 'strict', 'gabe')
        row = inventory_ids(self.conn, 'ssh-kex-installed:')['ssh-kex-installed:nas:*']
        self.assertIn("crypto acknowledge nas --destination '*'.", row['action'])
        self.assertEqual(row['ack'], {'host': 'nas', 'destination': '*'}, 'the button sends the name itself')


class Card(unittest.TestCase):
    """The crypto inventory card (cryptoinventoryview.js) under node: Acknowledge on a row that carries ack, for settings.manage only."""

    INV = {'generated_at': 1, 'summary': {'pq': 0, 'hybrid': 0, 'classical_exception': 0, 'classical_no_pq': 0, 'needs_action': 2},
           'sections': [{'key': 'ssh', 'title': 'SSH', 'rows': [
               {'id': 'ssh-kex-installed:nas:old', 'area': 'SSH', 'item': 'host nas: installed scripts to old', 'mechanism': 'classical after post-quantum',
                'status': 'needs-action', 'detail': 'd', 'action': 'a', 'host': 'nas', 'ack': {'host': 'nas', 'destination': 'old'}},
               {'id': 'ssh-kex:host:pc', 'area': 'SSH', 'item': 'host pc', 'mechanism': 'x', 'status': 'needs-action', 'detail': 'd', 'action': 'a', 'host': 'pc'}]}]}

    def test_acknowledge_is_offered_to_an_admin_on_a_row_that_carries_ack(self):
        from test_wave_pqinventory import run_card
        rows = {r['id']: r for r in run_card(['security.view', 'settings.manage'], {'/api/crypto/inventory': self.INV})['card']['rows']}
        self.assertIn('Acknowledge', rows['ssh-kex-installed:nas:old']['cells'][3])
        self.assertNotIn('Acknowledge', rows['ssh-kex:host:pc']['cells'][3])
        rows = {r['id']: r for r in run_card(['security.view'], {'/api/crypto/inventory': self.INV})['card']['rows']}
        self.assertNotIn('Acknowledge', rows['ssh-kex-installed:nas:old']['cells'][3], 'without settings.manage')


# ── pm-sshseam-4, pm-inventory-1, pm-upgrade-2: what v0.6.11 installed ──
class Legacy(unittest.TestCase):
    """A database as v0.6.11 left it (its migrations, 001 to 078, are the same files here), with what it had deployed, then migrated to
    now: 079 to 092 run in one go, as they do on the upgrade."""
    V0611_LAST = 78

    RT_PLAN = {'name': 'RT', 'tasks': [{'type': 'restore-test', 'host': 'pc', 'params': {
        'name': 'rt1', 'tool': 'restic', 'repo': 'sftp:backup@old:/restic', 'secret': 's', 'source': '/srv/a', 'scratch': '/srv/rt',
        'sample': 5, 'schedule': 'weekly'}}]}
    RT_LABEL = 'RT (restore test rt1: timer sf-restore-test-rt1.timer)'     # its marker names what clears it: v0.6.11's timer of rt1
    MOVE = {'name': 'pull', 'steps': [{'id': 1, 'method': 'mirror', 'src': {'host': 'old', 'path': '/srv/a'}, 'dst': {'host': 'nas', 'path': '/mnt/a'},
                                       'options': {'schedule': 'daily'}},
                                      {'id': 2, 'method': 'mirror', 'src': {'host': 'old', 'path': '/srv/b'}, 'dst': {'host': 'pc', 'path': '/mnt/b'},
                                       'options': {'schedule': 'daily'}}]}
    COPY = {'name': 'once', 'steps': [{'id': 1, 'method': 'copy', 'src': {'host': 'old', 'path': '/srv/c'}, 'dst': {'host': 'nas', 'path': '/mnt/c'},
                                       'options': {}}]}

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, self.tmp / 'idx.db', empty=True)
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)

    def migrate_to(self, last: int):
        """Every migration up to last, as the release that ended there had them."""
        part = self.tmp / f'm{last}'
        for d in ('sqlite', 'postgres'):
            (part / d).mkdir(parents=True, exist_ok=True)
            for f in (Path(MIGRATIONS) / d).glob('*.sql'):
                if int(f.name.split('_')[0]) <= last:
                    shutil.copy(f, part / d / f.name)
        with mock.patch('storageforge_index.db.MIGRATIONS', part):
            self.db.migrate(self.conn)

    def v0611(self, at: int):
        """What v0.6.11 had deployed: a job plan, a send, a task, a share, a schedule and a change plan with a scheduled restore test,
        a move plan with timers on two hosts, and two things that run no ssh (a change plan without a restore test, a copy plan)."""
        c = self.conn
        for name, addr in (('nas', '10.0.0.5'), ('old', '10.0.0.6'), ('pc', '10.0.0.7')):
            c.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json) VALUES (:n, :a, 22, 'scan', '{}')", {'n': name, 'a': addr})
        ids = self.ids = {}
        ids['Nightly'] = c.scalar("INSERT INTO storage_tasks (name, body_json, created_at, updated_at, updated_by) VALUES ('Nightly', :b, :t, :t, 'x') "
                                  'RETURNING task_id', {'b': json.dumps(tasks.normalize(NIGHTLY)), 't': at})
        for plan in (self.RT_PLAN, {'name': 'dirs', 'tasks': [{'type': 'dir', 'host': 'pc', 'params': {'path': '/srv/x'}}]}):
            ids[plan['name']] = c.scalar('INSERT INTO change_plans (name, body_json, created_at, updated_at, updated_by) VALUES (:n, :b, :t, :t, :x) '
                                         'RETURNING plan_id', {'n': plan['name'], 'b': json.dumps(plan), 't': at, 'x': 'x'})
        for plan in (self.MOVE, self.COPY):
            ids[plan['name']] = c.scalar('INSERT INTO move_plans (name, body_json, created_at, updated_at, updated_by) VALUES (:n, :b, :t, :t, :x) '
                                         'RETURNING plan_id', {'n': plan['name'], 'b': json.dumps(moves.normalize(plan)), 't': at, 'x': 'x'})
        for host, kind, ref, detail in (('nas', 'jobs', 'p3', {'jobs': ['p3-1'], 'hosts': ['nas']}), ('pc', 'sends', 'c5-', {'name': 'Send'}),
                                        ('nas', 'tasks', 'nightly', {'name': 'Nightly', 'schedule': 'daily'}), ('old', 'shares', 'old', {'clients': ['pc']}),
                                        ('nas', 'schedules', '7', {'name': 'nightly'}), ('pc', 'changes', str(ids['RT']), {'name': 'RT', 'hosts': ['pc']}),
                                        ('pc', 'changes', str(ids['dirs']), {'name': 'dirs', 'hosts': ['pc']}), ('nas', 'security', 'security', {})):
            c.execute("""INSERT INTO deployed (host, kind, ref, deploy_hash, detail_json, deployed_at, deployed_by)
                         VALUES (:h, :k, :r, 'x', :d, :t, 'x')""", {'h': host, 'k': kind, 'r': ref, 'd': json.dumps(detail), 't': at})

    def upgraded(self):
        self.migrate_to(self.V0611_LAST)
        self.assertEqual(self.conn.scalar('SELECT max(version) FROM schema_version'), 78)
        self.v0611(int(time.time()) - 86400)
        self.db.migrate(self.conn)

    def listed(self):
        return {g['host']: sorted((e['kind'], e['label']) for e in g['items']) for g in pqallow.legacy_by_host(self.conn)}

    def test_an_upgrade_from_v0611_lists_what_to_plan_again(self):
        self.upgraded()
        self.assertEqual(self.listed(), {
            'nas': [('jobs', 'p3'), ('moves', 'pull'), ('schedules', 'nightly'), ('tasks', 'Nightly')],
            'pc': [('changes', self.RT_LABEL), ('moves', 'pull'), ('sends', 'Send'), ('shares', 'old (its mounts here)')]},
            "the share's marker is on the client whose mounts run the ssh, not on the server v0.6.11 marked it on")
        rows = inventory_ids(self.conn, 'ssh-kex-legacy:')
        self.assertEqual(sorted(rows), ['ssh-kex-legacy:nas', 'ssh-kex-legacy:pc'])
        nas = rows['ssh-kex-legacy:nas']
        self.assertEqual((nas['status'], nas['host'], nas['ack']), ('needs-action', 'nas', {'host': 'nas', 'legacy': True}))
        self.assertIn("OpenSSH's default key exchange, classical included", nas['detail'])
        self.assertIn('crypto acknowledge nas --legacy', nas['action'])
        got = alerts.problems(self.conn)
        self.assertEqual(sorted(k for k in got if k.startswith('pq-legacy:')), ['pq-legacy:nas', 'pq-legacy:pc'])
        self.assertEqual(got['pq-legacy:pc'][4], 'warn')
        self.assertIn('if its script was run here with --install', rows['ssh-kex-legacy:pc']['action'])
        self.assertIn('one deployed as jobs installed no units of its own', got['pq-legacy:pc'][3])

    def test_they_clear_on_a_successful_redeploy(self):
        self.upgraded()
        task = tasks.get_task(self.conn, self.ids['Nightly'])
        run_items(tasks.deploy_items(self.db, self.conn, task, 'report', 'test'))
        self.assertIn(('tasks', 'Nightly'), self.listed()['nas'], 'a report installs nothing')
        run_items(tasks.deploy_items(self.db, self.conn, task, 'apply', 'test'))
        self.assertNotIn(('tasks', 'Nightly'), self.listed()['nas'], 'installed again under its new name: the old one is replaced')
        # any jobs plan that writes storageforge-job there, through its deploy's own hook
        nas, = [it for it in jobs.deploy_items(self.db, self.conn, mirror_plan(12), 'apply', None, 'test') if it['host'] == 'nas' and it.get('on_ok')]
        nas['on_ok']({'status': 'ok', 'output': ''})
        self.assertEqual(self.listed()['nas'], [('moves', 'pull'), ('schedules', 'nightly')])
        self.apply_rt()
        self.assertEqual(self.listed()['pc'], [('moves', 'pull'), ('sends', 'Send'), ('shares', 'old (its mounts here)')])

    def apply_rt(self, status='ok'):
        """An apply of the change plan RT as it is stored now, its script on pc ending with status."""
        run_items(changes.deploy_items(self.db, self.conn, changes.get_plan(self.conn, self.ids['RT']), 'apply', 'test'), status)

    def test_an_edit_that_installs_nothing_moves_no_marker(self):
        self.upgraded()
        plan = moves.get_plan(self.conn, self.ids['pull'])
        plan['steps'] = plan['steps'][:1]           # the step old -> pc taken out: the timer v0.6.11 installed on pc stays
        moves.save_plan(self.conn, plan, 'test', self.ids['pull'])
        plan = moves.get_plan(self.conn, self.ids['pull'])
        plan['steps'][0]['method'] = 'copy'         # nor does a copy take the mirror timer off nas
        moves.save_plan(self.conn, plan, 'test', self.ids['pull'])
        rt = changes.get_plan(self.conn, self.ids['RT'])
        rt['tasks'][0]['params'].update(schedule='none', repo='/srv/restic')       # a plan does not undo a step taken out of it
        changes.save_plan(self.conn, rt, 'test', self.ids['RT'])
        self.assertEqual(self.listed(), {
            'nas': [('jobs', 'p3'), ('moves', 'pull'), ('schedules', 'nightly'), ('tasks', 'Nightly')],
            'pc': [('changes', self.RT_LABEL), ('moves', 'pull'), ('sends', 'Send'), ('shares', 'old (its mounts here)')]})
        rt['tasks'] = [{'type': 'dir', 'host': 'pc', 'params': {'path': '/srv/y'}}]
        changes.save_plan(self.conn, rt, 'test', self.ids['RT'])
        self.assertIn(('changes', self.RT_LABEL), self.listed()['pc'])
        self.assertEqual(sorted(inventory_ids(self.conn, 'ssh-kex-legacy:')), ['ssh-kex-legacy:nas', 'ssh-kex-legacy:pc'])

    def test_a_change_plans_marker_goes_only_with_a_run_that_writes_its_restore_test_again(self):
        self.upgraded()
        rt = changes.get_plan(self.conn, self.ids['RT'])
        test = rt['tasks'][0]
        changes.save_plan(self.conn, {**rt, 'tasks': [{'type': 'dir', 'host': 'pc', 'params': {'path': '/srv/y'}}]}, 'test', self.ids['RT'])
        self.apply_rt()
        self.assertIn(('changes', self.RT_LABEL), self.listed()['pc'], 'applied without its restore test: the old timer is still there')
        changes.save_plan(self.conn, {**rt, 'tasks': [test]}, 'test', self.ids['RT'])
        self.apply_rt(status='incomplete')
        self.assertIn(('changes', self.RT_LABEL), self.listed()['pc'], 'steps were left: it may not have reached the timer')
        self.apply_rt()
        self.assertNotIn(('changes', self.RT_LABEL), self.listed()['pc'], 'its timer was written again')

    def test_a_change_plans_marker_names_its_timer_and_what_clears_it(self):
        self.upgraded()
        rt = changes.get_plan(self.conn, self.ids['RT'])
        changes.save_plan(self.conn, {**rt, 'tasks': [{'type': 'dir', 'host': 'pc', 'params': {'path': '/srv/y'}}]}, 'test', self.ids['RT'])
        self.apply_rt()             # applied as it reads now: rt1 is no longer in it, so v0.6.11's timer of rt1 is still on pc
        row = inventory_ids(self.conn, 'ssh-kex-legacy:')['ssh-kex-legacy:pc']
        alert = alerts.problems(self.conn)['pq-legacy:pc'][3]
        for said in (row['detail'], alert):
            self.assertIn('change plan RT (restore test rt1: timer sf-restore-test-rt1.timer)', said)
            self.assertIn('writes each restore test it names again, or runs it with Run it again set to none', said)
            self.assertIn('systemctl disable --now sf-restore-test-rt1.timer), then acknowledge', said)
        self.assertIn('Run it again set to none', row['action'])
        # another plan that runs rt1 on pc with no schedule takes v0.6.11's timer off: the marker goes, whichever plan did it
        once = {'name': 'RT once', 'tasks': [{**self.RT_PLAN['tasks'][0], 'params': {**self.RT_PLAN['tasks'][0]['params'], 'schedule': 'none'}}]}
        pid = changes.save_plan(self.conn, once, 'test')
        run_items(changes.deploy_items(self.db, self.conn, changes.get_plan(self.conn, pid), 'apply', 'test'))
        self.assertNotIn('changes', [k for k, _ in self.listed()['pc']])
        self.assertNotIn('Run it again', alerts.problems(self.conn)['pq-legacy:pc'][3])

    def test_a_change_plans_marker_with_two_restore_tests_says_timers(self):
        """RT held rt1 and rt2 when v0.6.11 deployed it: what the alert and the row say to remove by hand is plural, as the label is."""
        self.migrate_to(self.V0611_LAST)
        self.v0611(int(time.time()) - 86400)
        rt2 = {**self.RT_PLAN['tasks'][0], 'params': {**self.RT_PLAN['tasks'][0]['params'], 'name': 'rt2'}}
        self.conn.execute('UPDATE change_plans SET body_json = :b WHERE plan_id = :i',
                          {'b': json.dumps({**self.RT_PLAN, 'tasks': [*self.RT_PLAN['tasks'], rt2]}), 'i': self.ids['RT']})
        self.db.migrate(self.conn)
        row = inventory_ids(self.conn, 'ssh-kex-legacy:')['ssh-kex-legacy:pc']
        for said in (row['detail'], alerts.problems(self.conn)['pq-legacy:pc'][3]):
            self.assertIn('restore tests rt1, rt2: timers sf-restore-test-rt1.timer, sf-restore-test-rt2.timer', said)
            self.assertIn('Otherwise remove the timers by hand (systemctl disable --now sf-restore-test-rt1.timer sf-restore-test-rt2.timer), '
                          'then acknowledge.', said)
        # the same test named by two markers on one host is one timer
        one = {'host': 'pc', 'items': [{'kind': 'changes', 'label': f'{n} (restore test rt1: timer sf-restore-test-rt1.timer)', 'tests': ['rt1']}
                                       for n in ('A', 'B')]}
        self.assertIn('Otherwise remove the timer by hand (systemctl disable --now sf-restore-test-rt1.timer), then', pqallow.say_legacy(one)[1])

    def test_a_change_plan_deleted_before_the_pin_clears_only_by_acknowledgment(self):
        self.upgraded()
        # gone before anything read the markers (delete_plan pins first: here a pin that failed, then the plan went)
        self.conn.execute('DELETE FROM change_plans WHERE plan_id = :i', {'i': self.ids['RT']})
        unknown = ('changes', 'RT (its restore tests are not known: the plan was deleted before they were noted)')
        self.assertIn(unknown, self.listed()['pc'])
        text = alerts.problems(self.conn)['pq-legacy:pc'][3]
        self.assertIn('only an acknowledgment clears it, once you have removed its timers by hand', text)
        self.assertNotIn('Run it again', text)
        pid = changes.save_plan(self.conn, {**self.RT_PLAN, 'name': 'RT2'}, 'test')
        run_items(changes.deploy_items(self.db, self.conn, changes.get_plan(self.conn, pid), 'apply', 'test'))
        self.assertIn(unknown, self.listed()['pc'], 'which timers it installed is not known: a plan writing rt1 is not enough')
        self.assertIn(('changes', unknown[1]), [(d['kind'], d['label']) for d in pqallow.acknowledge_legacy(self.conn, 'pc')])
        self.assertNotIn('pc', self.listed())

    def test_only_a_pinned_change_plans_marker_carries_tests(self):
        """legacy()'s entries as its docstring gives them: say_legacy tells known tests from unknown ones by this key alone."""
        self.upgraded()
        got = {(e['host'], e['kind']): e.get('tests', 'absent') for e in pqallow.legacy(self.conn)}
        self.assertEqual(got.pop(('pc', 'changes')), ['rt1'])
        self.assertEqual(set(got.values()), {'absent'}, 'no other kind of marker has restore tests')

    def test_a_change_plans_marker_whose_tests_are_not_known_carries_none(self):
        self.upgraded()
        self.conn.execute('DELETE FROM change_plans WHERE plan_id = :i', {'i': self.ids['RT']})
        self.assertEqual([e['tests'] for e in pqallow.legacy(self.conn) if e['kind'] == 'changes'], [None])

    def pinned(self):
        return sorted((k, i, h) for k, i, h in self.conn.all("SELECT kind, item, host FROM pq_legacy WHERE kind IN ('moves', 'changes', 'shares')"))

    def test_concurrent_first_pins_trace_nothing_and_pin_once(self):
        """Every read pins: right after the upgrade, several reads have each found the markers unpinned before any of them writes."""
        self.upgraded()
        n, real, traced, errors = 6, pqallow._pin, [], []
        all_read = threading.Barrier(n)

        def pin(conn, todo):
            all_read.wait(20)
            real(conn, todo)

        def read():
            c = self.db.connect()
            try:
                pqallow.legacy(c)
            except Exception as e:
                errors.append(repr(e))
            finally:
                c.close()
        with mock.patch.object(pqallow, '_pin', pin), mock.patch.object(errlog, 'trace', lambda *a, **k: traced.append(1)):
            ts = [threading.Thread(target=read) for _ in range(n)]
            for t in ts:
                t.start()
            for t in ts:
                t.join(60)
        self.assertEqual((errors, traced), ([], []), 'a concurrent first pin finds them pinned and writes nothing')
        rt, pull = str(self.ids['RT']), str(self.ids['pull'])
        self.assertEqual(self.pinned(), [('changes', rt, 'pc'), ('moves', pull, 'nas'), ('moves', pull, 'pc'), ('shares', 'old', 'pc')])
        self.assertEqual(self.listed()['pc'], [('changes', self.RT_LABEL), ('moves', 'pull'), ('sends', 'Send'), ('shares', 'old (its mounts here)')])

    def test_a_pin_from_rows_read_before_another_pin_never_pins_again_from_an_edited_plan(self):
        self.upgraded()
        read_before = self.conn.dicts("SELECT kind, item, host, detail, installed_at FROM pq_legacy WHERE kind IN ('moves', 'changes', 'shares')")
        pqallow.legacy(self.conn)                   # the first pin
        rt = changes.get_plan(self.conn, self.ids['RT'])
        changes.save_plan(self.conn, {**rt, 'tasks': [{'type': 'dir', 'host': 'pc', 'params': {'path': '/srv/y'}}]}, 'test', self.ids['RT'])
        plan = moves.get_plan(self.conn, self.ids['pull'])
        moves.save_plan(self.conn, {**plan, 'steps': plan['steps'][:1]}, 'test', self.ids['pull'])
        before = self.pinned()
        pqallow._pin(self.conn, [r for r in read_before if pqallow._unpinned(r)])     # a second read's pin, its rows read before the first
        self.assertEqual(self.pinned(), before)
        self.assertIn(('changes', self.RT_LABEL), self.listed()['pc'], 'not pinned again from the plan as edited, which holds no restore test')
        self.assertIn(('moves', 'pull'), self.listed()['pc'])

    def test_they_clear_on_acknowledgment_and_a_move_plans_other_host_keeps_its_own(self):
        self.upgraded()
        dropped = pqallow.acknowledge_legacy(self.conn, 'nas')
        self.assertEqual(sorted(d['kind'] for d in dropped), ['jobs', 'moves', 'schedules', 'tasks'])
        self.assertNotIn('nas', self.listed())
        self.assertIn(('moves', 'pull'), self.listed()['pc'], "the plan's timers on pc are not acknowledged by nas")
        moves.delete_plan(self.conn, self.ids['pull'])
        self.assertEqual(self.listed()['pc'], [('changes', self.RT_LABEL), ('sends', 'Send'), ('shares', 'old (its mounts here)')],
                         'a deleted move plan takes its markers')
        self.assertEqual(pqallow.acknowledge_legacy(self.conn, 'nas'), [])

    def test_the_old_confs_rows_tell_the_old_storageforge_job_from_the_new(self):
        self.upgraded()
        spec = {k: v for k, v in jobs.specs(self.conn, mirror_plan(3))[0].items() if 'kex' not in k}
        self.conn.execute("""INSERT INTO jobs (job_id, plan_id, step_id, name, method, runner_host, source_host, schedule, spec_json, token_hash, paused, deployed_at)
                             VALUES (:id, 3, 1, :n, 'mirror', 'nas', 'old', 'daily', :s, 'x', 0, 1)""", {'id': spec['id'], 'n': spec['name'], 's': json.dumps(spec)})
        row, = inventory_ids(self.conn, 'ssh-kex-old-').values()
        self.assertEqual((row['id'], row['host'], row['mechanism']), ('ssh-kex-old-script:nas', 'nas', "OpenSSH's default key exchange, classical included"))
        self.assertNotIn('strict', row['detail'])
        pqallow.acknowledge_legacy(self.conn, 'nas')        # checked by an admin: no plan wrote anything there
        row, = inventory_ids(self.conn, 'ssh-kex-old-').values()
        self.assertEqual(row['id'], 'ssh-kex-old-confs:nas')
        self.assertNotIn('A later plan wrote', row['detail'])
        self.assertIn('No plan has written the new storageforge-job there since', row['detail'])
        self.assertIn('check which one is there', row['detail'])
        deploy.mark_deployed(self.conn, 'nas', 'jobs', 'p12', 'x', {}, 'test')      # the new storageforge-job, but this conf was not written again
        row, = inventory_ids(self.conn, 'ssh-kex-old-').values()
        self.assertEqual((row['id'], row['host'], row['mechanism']), ('ssh-kex-old-confs:nas', 'nas', 'post-quantum only (strict)'))
        self.assertIn('A later plan wrote the new storageforge-job there', row['detail'])

    def test_only_what_was_deployed_before_090_on_a_database_that_had_it(self):
        self.migrate_to(91)
        v90 = self.conn.scalar('SELECT applied_at FROM schema_version WHERE version = 90')
        self.v0611(v90 - 10)
        self.conn.execute("""INSERT INTO deployed (host, kind, ref, deploy_hash, detail_json, deployed_at, deployed_by)
                             VALUES ('pc', 'tasks', '2-later', 'x', '{"name": "Later"}', :t, 'x')""", {'t': v90 + 10})
        self.db.migrate(self.conn)
        self.assertNotIn(('tasks', 'Later'), self.listed()['pc'])
        self.assertIn(('tasks', 'Nightly'), self.listed()['nas'])

    def test_retiring_a_host_takes_its_markers(self):
        from storageforge_index import retire
        self.upgraded()
        self.conn.execute("DELETE FROM deployed WHERE host = 'old'")
        retire.retire(self.conn, 'old')
        self.assertNotIn('old', self.listed())

    def test_a_fresh_install_has_none(self):
        self.db.migrate(self.conn)
        self.assertEqual(pqallow.legacy(self.conn), [])


class Redeploys(Jobs):
    """A marker of what an earlier version installed goes through the install's own hook, as engine.py calls it once the run ended well:
    a share's (on its client), a schedule's and a send's."""

    def mark(self, kind, item, host, detail='{}'):
        self.conn.execute('INSERT INTO pq_legacy (kind, item, host, detail, installed_at) VALUES (:k, :i, :h, :d, 1)',
                          {'k': kind, 'i': item, 'h': host, 'd': detail})

    def markers(self):
        return sorted((e['kind'], e['item'], e['host']) for e in pqallow.legacy(self.conn))

    def test_a_share(self):
        shares.save_export(self.db, self.conn, 'old', dict(SFTP_SHARE), None, 'test')
        self.mark('shares', 'old', 'old', json.dumps({'clients': ['pc']}))        # as v0.6.11 marked it: on the server
        self.assertEqual(self.markers(), [('shares', 'old', 'pc')], "on the client, whose mounts run the ssh")
        items = [it for it in shares.deploy_items(self.db, self.conn, 'old', 'apply', 'test') if it.get('on_ok')]
        self.assertEqual(sorted(it['host'] for it in items), ['old', 'pc'])
        first, last = items
        # the first host's run, as deploy.run records it: the last one's hook asks for it
        self.conn.execute("""INSERT INTO deploy_runs (group_id, host, kind, ref, mode, status, script_sha, started_at)
                             VALUES ('g', :h, 'shares', 'old', 'apply', 'ok', :s, 1)""",
                          {'h': first['host'], 's': hashlib.sha256(first['script'].encode()).hexdigest()[:16]})
        last['on_ok']({'status': 'incomplete', 'output': ''})
        self.assertEqual(self.markers(), [('shares', 'old', 'pc')], 'not finished on every host')
        last['on_ok']({'status': 'ok', 'output': ''})
        self.assertEqual(self.markers(), [])

    def test_a_schedule(self):
        tid = tasks.save_task(self.conn, {**NIGHTLY, 'schedule': ''}, 'test')
        s, _ = scheduler.create_schedule(self.conn, {'name': 'n', 'host': 'nas', 'cron_expr': '0 3 * * *', 'task_type': 'task', 'task_ref': str(tid)}, 'test')
        self.mark('schedules', str(s['schedule_id']), 'nas')
        items = [it for it in scheduler.deploy_items(self.db, self.conn, s, 'apply', None, 'test') if it.get('on_ok')]
        run_items(items, 'incomplete')
        self.assertEqual(len(self.markers()), 1)
        run_items(items)
        self.assertEqual(self.markers(), [])

    def test_a_send(self):
        from storageforge_index import receiving
        for h in ('nas', 'pc'):
            deploy.set_access(self.conn, h, 'ready', '', 'test')
        pin = mock.patch.object(jobs, 'pinned_key', lambda host: 'storageforge-source ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPinned\n')
        pin.start()
        self.addCleanup(pin.stop)
        task = tasks.get_task(self.conn, tasks.save_task(self.conn, {'name': 'T', 'host': 'nas', 'schedule': 'daily', 'blocks': [
            {'type': 'btrfs_send', 'params': {'into': '/mnt/snap', 'prefix': 'd', 'dst_host': 'pc', 'dst': '/mnt/back', 'keep': 0}}]}, 'test'))
        items = [it for it in tasks.deploy_items(self.db, self.conn, task, 'apply', 'test') if it['kind'] == receiving.KIND and it.get('on_ok')]
        self.assertTrue(items)
        for it in items:
            self.mark('sends', it['ref'], it['host'])
        self.mark('sends', 'c9-', 'pc')
        run_items(items)
        self.assertEqual(self.markers(), [('sends', 'c9-', 'pc')], 'only the setup installed again')


class TakenOff(Jobs):
    """A marker of what an earlier version installed goes when StorageForge takes the artifact off its host, as it goes when it installs it
    again: a receive setup removed, a host that left a job plan, a host retired."""

    def mark(self, kind, item, host, detail='{}'):
        self.conn.execute('INSERT INTO pq_legacy (kind, item, host, detail, installed_at) VALUES (:k, :i, :h, :d, 1)',
                          {'k': kind, 'i': item, 'h': host, 'd': detail})
        self.conn.execute("""INSERT INTO deployed (host, kind, ref, deploy_hash, detail_json, deployed_at, deployed_by)
                             VALUES (:h, :k, :r, 'x', '{}', 1, 'x')""", {'h': host, 'k': kind, 'r': item})

    def markers(self):
        return sorted((e['kind'], e['item'], e['host']) for e in pqallow.legacy(self.conn))

    def test_a_receive_setup_removed(self):
        from storageforge_index import receiving
        self.mark('sends', 'c5-', 'pc')
        self.mark('sends', 'c6-', 'pc')
        with mock.patch.object(deploy, 'ready', return_value=True):
            item, = receiving._removals(self.db, self.conn, ['pc'], 'c5-', 'test', 'Send')
        item['on_ok']({'status': 'ok', 'output': ''})
        self.assertEqual(self.markers(), [('sends', 'c6-', 'pc')], 'only the setup taken off')

    def test_a_host_that_left_a_job_plan(self):
        self.mark('jobs', 'p3', 'pc')
        self.mark('jobs', 'p4', 'pc')
        items = jobs.deploy_items(self.db, self.conn, mirror_plan(3), 'apply', None, 'test')
        pc, = [it for it in items if it['host'] == 'pc' and it.get('on_ok')]
        pc['on_ok']({'status': 'ok', 'output': ''})
        self.assertEqual(self.markers(), [('jobs', 'p4', 'pc')], "p3's confs were taken off pc; p4's are still the earlier version's")

    def test_a_move_plans_marker_goes_with_its_host(self):
        from storageforge_index import retire
        pid = moves.save_plan(self.conn, Legacy.MOVE, 'test')
        self.conn.execute("INSERT INTO pq_legacy (kind, item, host, detail, installed_at) VALUES ('moves', :i, '', '{}', 1)", {'i': str(pid)})
        self.assertEqual(self.markers(), [('moves', str(pid), 'nas'), ('moves', str(pid), 'pc')])
        retire.retire(self.conn, 'pc')
        self.assertEqual(self.markers(), [('moves', str(pid), 'nas')])


# ── the extra item: a move plan's --install replaces the units StorageForge wrote ──
V0611_SERVICE = """[Unit]
Description=StorageForge mirror: mirror old:/srv/a -> nas:/mnt/a
After=network-online.target
Wants=network-online.target
RequiresMountsFor=/mnt

[Service]
Type=oneshot
Nice=10
IOSchedulingClass=idle

ExecStart="rsync" "-aHAXS" "-e" "ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -p 22" "--" "root@old:/srv/a/" "/mnt/a/"
"""
V0611_TIMER = """[Unit]
Description=StorageForge mirror timer: mirror old:/srv/a -> nas:/mnt/a

[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=10min

[Install]
WantedBy=timers.target
"""
V0611_RSNAPSHOT = ('config_version\t1.2\nsnapshot_root\t/mnt/s/\nno_create_root\t1\ncmd_rsync\t/usr/bin/rsync\ncmd_ssh\t/usr/bin/ssh\n'
                   'ssh_args\t-o BatchMode=yes -p 22\nrsync_short_args\t-aHAXS\nrsync_long_args\t--numeric-ids\nlockfile\t/run/sf-move-pull-0.pid\n'
                   'retain\tdaily\t7\nbackup\troot@old:/srv/a/\ta/\n')


class MoveUnits(unittest.TestCase):
    """write_new, own_file and restart_replaced of the move script, run in bash on files in the test's folder."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        body = moves.SCRIPT_BODY
        start = body.index('REPLACED=()')
        self.fns = body[start:body.index('install_step() {', start)]

    def run_fns(self, script: str) -> subprocess.CompletedProcess:
        (self.tmp / 'bin').mkdir(exist_ok=True)
        sc = self.tmp / 'bin' / 'systemctl'
        sc.write_text(f'#!/bin/sh\necho "$@" >>{self.tmp}/systemctl.log\n')
        sc.chmod(0o755)
        text = ('set -uo pipefail\nPLAN=pull\nPATH=' + str(self.tmp / 'bin') + ':$PATH\n'
                'ok() { echo "OK $*"; }; doing() { echo "DOING $*"; }; conflict() { echo "CONFLICT $*"; }\n' + self.fns + script)
        f = self.tmp / 'fns.sh'
        f.write_text(text)
        self.assertEqual(subprocess.run(['bash', '-n', str(f)]).returncode, 0)
        if SHELLCHECK:
            r = subprocess.run([SHELLCHECK, '-S', 'warning', '-s', 'bash', str(f)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)
        return subprocess.run(['bash', str(f)], capture_output=True, text=True, timeout=30)

    def put(self, name: str, text: str) -> Path:
        p = self.tmp / name
        p.write_text(text)
        return p

    def test_a_new_unit_carries_the_line_and_is_replaced_while_unchanged(self):
        u = self.tmp / 'sf-move-pull-0.timer'
        r = self.run_fns(f'write_new {u} "$(printf "[Unit]\\nDescription=StorageForge mirror timer: a")"\n'
                         f'write_new {u} "$(printf "[Unit]\\nDescription=StorageForge mirror timer: a")"\n'
                         f'write_new {u} "$(printf "[Unit]\\nDescription=StorageForge mirror timer: b")"\nrestart_replaced\n')
        self.assertEqual([ln.split()[0] for ln in r.stdout.splitlines()], ['DOING', 'OK', 'DOING', 'OK'], r.stdout + r.stderr)
        first, rest = u.read_text().split('\n', 1)
        self.assertTrue(first.startswith('# Written by StorageForge (move plan pull)'), first)
        self.assertEqual(rest, '[Unit]\nDescription=StorageForge mirror timer: b\n')
        self.assertEqual((self.tmp / 'systemctl.log').read_text(), 'restart sf-move-pull-0.timer\n', 'a replaced timer is armed again')

    def test_one_changed_by_hand_is_left_alone(self):
        u = self.tmp / 'sf-move-pull-0.timer'
        self.run_fns(f'write_new {u} "$(printf "[Unit]\\nDescription=StorageForge mirror timer: a")"\n')
        u.write_text(u.read_text().replace('timer: a', 'timer: mine'))
        before = u.read_text()
        r = self.run_fns(f'write_new {u} "$(printf "[Unit]\\nDescription=StorageForge mirror timer: b")"\nrestart_replaced\n')
        self.assertIn('CONFLICT', r.stdout)
        self.assertEqual(u.read_text(), before)
        self.assertFalse((self.tmp / 'systemctl.log').exists())

    def test_v0611_units_are_recognised_and_replaced(self):
        svc, tmr = self.put('sf-move-pull-0.service', V0611_SERVICE), self.put('sf-move-pull-0.timer', V0611_TIMER)
        conf = self.put('sf-move-pull-0.conf', V0611_RSNAPSHOT)
        r = self.run_fns(''.join(f'write_new {p} "new {p.name}"\n' for p in (svc, tmr, conf)) + 'restart_replaced\n')
        self.assertEqual(r.stdout.count('DOING replace'), 3, r.stdout + r.stderr)
        for p in (svc, tmr, conf):
            self.assertEqual(p.read_text().split('\n', 1)[1], f'new {p.name}\n')
        self.assertEqual((self.tmp / 'systemctl.log').read_text(), 'restart sf-move-pull-0.timer\n')

    def test_a_foreign_unit_is_a_conflict(self):
        foreign = {
            'sf-move-pull-0.service': V0611_SERVICE.replace('Nice=10', 'Nice=10\nUser=backup'),          # changed by hand
            'sf-move-pull-1.service': '[Unit]\nDescription=My own mirror\n\n[Service]\nExecStart=/bin/true\n',
            'sf-move-pull-1.conf': V0611_RSNAPSHOT.replace('sf-move-pull-0', 'other'),                    # another lockfile
            'sf-move-pull-2.conf': V0611_RSNAPSHOT + 'include_conf\t/etc/x\n',
        }
        paths = [self.put(n, t) for n, t in foreign.items()]
        r = self.run_fns(''.join(f'write_new {p} new\n' for p in paths))
        self.assertEqual(r.stdout.count('CONFLICT'), len(paths), r.stdout + r.stderr)
        self.assertEqual(r.stdout.count('move it aside and run --install again'), len(paths), 'each says what to do')
        self.assertIn('acknowledge this host in the crypto inventory', r.stdout)
        for p in paths:
            self.assertEqual(p.read_text(), foreign[p.name])

    def test_the_whole_move_script_passes_bash_n_and_shellcheck(self):
        conn = dbfactory.make(self, self.tmp / 'idx.db').connect()
        self.addCleanup(conn.close)
        dbfactory.make(self, self.tmp / 'idx.db').migrate(conn)
        f = self.put('move.sh', moves.script(conn, moves.normalize(Legacy.MOVE)))
        self.assertEqual(subprocess.run(['bash', '-n', str(f)]).returncode, 0)
        if SHELLCHECK:      # SC1007 (x= y=) and SC2034 (an array the summary alone reads) are the script's style from before
            r = subprocess.run([SHELLCHECK, '-S', 'warning', '-e', 'SC1007,SC2034', '-s', 'bash', str(f)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)


# ── pm-sshseam-2: the plan check agrees with the conf the same plan writes ──
class PlanCheck(Jobs):

    def levels(self, plan) -> list[tuple[str, str]]:
        return [(it['level'], it['text']) for st in moves.check(self.conn, plan)['steps'] for it in st['items'] if 'key exchange' in it['text']]

    def test_a_shared_address_with_an_exception_agrees_with_src_kex(self):
        self.conn.execute("UPDATE network_devices SET address = '10.0.0.6' WHERE name = 'sw'")     # old's address, no exception
        pqpolicy.record(self.conn, 'host', 'old', 22, '10.0.0.6', ['curve25519-sha256'], 'SSH-2.0-OpenSSH_8.4')
        plan = mirror_plan(3)
        (level, text), = self.levels(plan)
        spec, = jobs.specs(self.conn, plan)
        self.assertEqual((level, spec['src_kex']), ('crit', 'strict'), 'no exception: refused, and the conf says strict')
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        self.assertEqual(pqpolicy.subject_state(self.conn, 'host', 'old')['shared_with'], ['device sw'])
        (level, text), = self.levels(plan)
        spec, = jobs.specs(self.conn, plan)
        self.assertEqual(spec['src_kex'], 'prefer', 'the conf names the host: its exception decides')
        self.assertEqual(level, 'note', 'the plan check says the same: used under the exception, not refused')
        self.assertIn('used under the exception', text)
        self.assertNotIn('is refused', text)
        self.assertIn('shared with device sw', text)
        self.assertIn('SRC_KEX=prefer', jobs.conf_text(spec, None))

    def test_a_shared_address_with_an_exception_agrees_with_repo_kex(self):
        self.conn.execute("UPDATE network_devices SET address = '10.0.0.6' WHERE name = 'sw'")     # old's address, no exception
        pqpolicy.record(self.conn, 'host', 'old', 22, '10.0.0.6', ['curve25519-sha256'], 'SSH-2.0-OpenSSH_8.4')
        plan = moves.normalize({'name': 'bk', 'steps': [{'id': 1, 'method': 'backup', 'src': {'host': 'nas', 'path': '/srv/a'},
                                                         'dst': {'host': 'old', 'path': '/srv/repo'},
                                                         'options': {'tool': 'restic', 'repo_kind': 'host', 'key_secret': 'K', 'keep': {'daily': 7},
                                                                     'schedule': 'daily'}}]})
        plan['id'] = 5
        pin = mock.patch.object(jobs, 'pinned_key', return_value='storageforge-repo ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPinned\n')
        pin.start()
        self.addCleanup(pin.stop)
        (level, text), = self.levels(plan)
        spec, = jobs.specs(self.conn, plan)
        self.assertEqual((level, spec['repo_server'], spec['repo_kex']), ('crit', 'old', 'strict'), 'no exception: refused, and the conf says strict')
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance with OpenSSH 8.4', 'gabe')
        (level, text), = self.levels(plan)
        spec, = jobs.specs(self.conn, plan)
        self.assertEqual((level, spec['repo_kex']), ('note', 'prefer'), 'the repository host is named: its exception decides both')
        self.assertIn('used under the exception', text)
        self.assertIn('REPO_KEX=prefer', jobs.conf_text(spec, None))


if __name__ == '__main__':
    unittest.main()
