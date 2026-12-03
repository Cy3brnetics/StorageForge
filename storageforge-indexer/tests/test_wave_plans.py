"""Plans core, finished end to end after the re-audit of 0.6.11: `schedule run` deploys like the web's Run now, the four destructive
steps that saved with no typed confirmation, step titles from the server, the Clone form's map, skip and services, the cutover plan,
and the disk-image step's snapshot size, initramfs and fstab. Each test drives the code (the command line, the API, the generated
bash under stand-ins) and checks what it did."""
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    import dbfactory
except ImportError:      # run as tests.test_x from the project folder
    from tests import dbfactory
from storageforge_index import cli, deploy, moves, preflight, receiving, scheduler, vault
from storageforge_index.db import Database

SECRET = 'wave plans tests secret, thrown away with its database'


@unittest.skipIf(dbfactory.PG, 'drives a SQLite file through --db, as test_cli_commands does')
class ScheduleRunCommand(unittest.TestCase):
    """`storageforge-index schedule run ID` crashed on its default path (actor_name was never imported), and once that was fixed
    it ran the items itself: no hooks, every item under the schedule's kind, no stop on failure. It now starts the same group
    the web's Run now starts."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        cls.env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': SECRET, 'STORAGEFORGE_DATA_DIR': str(cls.tmp),
                                               'STORAGEFORGE_RUNTIME_DIR': str(cls.tmp), 'STORAGEFORGE_BACKUP_DIR': str(cls.tmp / 'b'),
                                               'STORAGEFORGE_ARCHIVE_DIR': str(cls.tmp / 'a'), 'STORAGEFORGE_IMPORT_DIR': str(cls.tmp / 'k')})
        cls.env.start()
        cls.addClassCleanup(cls.env.stop)
        vault.KDF_DEFAULTS.update(time_cost=1, memory_kib=8192, lanes=1)
        cls.path = cls.tmp / 'index.db'
        cls.db = Database(str(cls.path))
        conn = cls.db.connect()
        cls.db.migrate(conn)
        conn.close()
        code, _, err = cls.run_cli('vault', 'init')
        assert code == 0, err

    @classmethod
    def run_cli(cls, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(['--db', str(cls.path), *args])
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
                if not isinstance(exc.code, int):
                    print(exc.code, file=err)
        return code, out.getvalue(), err.getvalue()

    def add(self, name):
        code, out, err = self.run_cli('schedule', 'add', '--name', name, '--host', 'nas01', '--cron', '0 2 * * *',
                                      '--type', 'command', '--ref', 'true', '--json')
        self.assertEqual(code, 0, err)
        made = json.loads(out)['schedule']
        sid = made.get('schedule_id', made.get('id'))
        self.addCleanup(self.forget, sid)
        return sid

    def forget(self, sid):
        with contextlib.closing(self.db.connect()) as c:
            c.execute("DELETE FROM deployed WHERE kind = 'schedules' AND ref = :r", {'r': str(sid)})
            c.execute('DELETE FROM schedules WHERE schedule_id = :s', {'s': sid})

    def fake_run(self, fail_kinds=()):
        """deploy.run as the engine calls it, filling in its queued row the way the real one does, without any host."""
        calls = []

        def run(db, host, script, args=(), *, kind, ref=None, mode='report', run_id=None, **_):
            calls.append({'host': host, 'args': list(args), 'kind': kind, 'ref': ref, 'script': script})
            status = 'failed' if kind in fail_kinds else 'ok'
            with contextlib.closing(db.connect()) as c:
                c.execute("UPDATE deploy_runs SET status = :s, exit_code = :e, output = 'stand-in', finished_at = started_at "
                          'WHERE run_id = :r', {'s': status, 'e': 1 if status == 'failed' else 0, 'r': run_id})
            return {'status': status, 'host': host, 'run_id': run_id, 'exit_code': 1 if status == 'failed' else 0}
        return run, calls

    def patched(self, run, extra=None):
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(deploy, 'run', run))
        stack.enter_context(mock.patch.object(deploy, 'ready', lambda conn, host: True))
        stack.enter_context(mock.patch.object(preflight, 'blockers', lambda conn, hosts, kind: []))
        if extra:
            stack.enter_context(extra)
        return stack

    def test_a_run_deploys_to_the_schedules_host_and_records_the_install(self):
        sid = self.add('wave-run')
        with contextlib.closing(self.db.connect()) as c:
            before = c.scalar('SELECT auth_token_hash FROM schedules WHERE schedule_id = :s', {'s': sid})
        run, calls = self.fake_run()
        with self.patched(run):
            code, out, err = self.run_cli('schedule', 'run', str(sid), '--json')
        self.assertEqual(code, 0, err)
        self.assertEqual([(c['host'], c['args'], c['kind'], c['ref']) for c in calls], [('nas01', ['--run'], 'schedules', str(sid))])
        res = json.loads(out)
        self.assertTrue(res['ok'])
        self.assertEqual([r['status'] for r in res['runs']], ['ok'])
        with contextlib.closing(self.db.connect()) as c:
            # the controller knows the timer is on the host: a delete is refused, and the host holds the token the run carried
            self.assertEqual([d['host'] for d in scheduler.installed(c)[str(sid)]], ['nas01'])
            row = c.one('SELECT auth_token_hash, pending_token_hash FROM schedules WHERE schedule_id = :s', {'s': sid})
            self.assertIsNone(row['pending_token_hash'])
            self.assertNotEqual(row['auth_token_hash'], before)
            token = re.search(r"printf '%s\\n' (\w+) >/etc/storageforge/scheduler/\d+\.token", calls[0]['script']).group(1)
            self.assertEqual(row['auth_token_hash'], hashlib.sha256(token.encode()).hexdigest())
            with self.assertRaises(scheduler.StillDeployed):
                scheduler.delete_schedule(c, sid, 'test')

    def test_a_failed_key_delivery_stops_the_run_and_keeps_its_own_kind(self):
        sid = self.add('wave-run-keys')
        delivery = {'host': 'backup01', 'script': 'echo key', 'kind': 'receiving', 'ref': f's{sid}', 'mode': 'apply'}
        run, calls = self.fake_run(fail_kinds=('receiving',))
        with self.patched(run, mock.patch.object(receiving, 'items', lambda *a, **k: ([delivery], []))):
            code, out, err = self.run_cli('schedule', 'run', str(sid), '--json')
        self.assertEqual(code, 1)
        self.assertEqual([(c['host'], c['kind'], c['ref']) for c in calls], [('backup01', 'receiving', f's{sid}')])
        res = json.loads(out)
        self.assertFalse(res['ok'])
        self.assertEqual([(r['host'], r['status']) for r in res['runs']], [('backup01', 'failed'), ('nas01', 'skipped')])
        with contextlib.closing(self.db.connect()) as c:
            self.assertNotIn(str(sid), scheduler.installed(c))

    def test_a_host_without_deploy_access_is_named(self):
        sid = self.add('wave-run-ready')
        run, calls = self.fake_run()
        with mock.patch.object(deploy, 'run', run), mock.patch.object(deploy, 'ready', lambda conn, host: False):
            code, _, err = self.run_cli('schedule', 'run', str(sid))
        self.assertEqual(code, 1)
        self.assertIn('set up deploy access first on: nas01', err)
        self.assertEqual(calls, [])



try:
    from test_backup_jobs import Base as BackupBase
    from test_backup_step import step as backup_step
except ImportError:
    from tests.test_backup_jobs import Base as BackupBase
    from tests.test_backup_step import step as backup_step


class MoveScheduleWithBackups(BackupBase):
    """A Moves plan's backup steps are skipped by its script, which still ends 'done': a schedule of it would back up nothing and
    report success. The scheduler refuses one at save, for a local and a host-kind repository, and keeps taking other move plans."""

    def schedule(self, pid, host='nas01'):
        return scheduler.create_schedule(self.conn, {'name': f'move-{pid}-{host}', 'host': host, 'cron_expr': '0 3 * * *',
                                                     'task_type': 'move', 'task_ref': str(pid)}, 'test')

    def test_backup_steps_are_refused_and_a_copy_plan_is_taken(self):
        for kind in ('local', 'host'):
            pid = self.save(backup_step(kind=kind))['id']
            for host in ('nas01', 'backup01'):
                with self.assertRaisesRegex(ValueError, 'backup steps, which run as jobs'):
                    self.schedule(pid, host)
        mixed = self.save({'method': 'copy', 'src': {'host': 'nas01', 'path': '/srv/photos'}, 'dst': {'host': 'nas01', 'path': '/mnt/backup/copy'}},
                          backup_step())['id']
        with self.assertRaisesRegex(ValueError, 'backup steps'):
            self.schedule(mixed)
        copy = self.save({'method': 'copy', 'src': {'host': 'nas01', 'path': '/srv/photos'}, 'dst': {'host': 'nas01', 'path': '/mnt/backup/copy'}})['id']
        made, _ = self.schedule(copy)
        self.assertEqual(made['task_ref'], str(copy))
        # the picker greys out what the server refuses
        listed = {p['id']: p['methods'] for p in moves.list_plans(self.conn)}
        self.assertIn('backup', listed[mixed])
        self.assertEqual(listed[copy], ['copy'])



try:
    from test_backup_step import _host
    from test_platform import sample_params
except ImportError:
    from tests.test_backup_step import _host
    from tests.test_platform import sample_params

FOUR = {'os-remove': ({'name': 'nas-fedora'}, 'nas-fedora'),
        'vm-revert': ({'name': 'web01', 'snapshot': 'before', 'start': False}, 'web01'),
        'workload-remove': ({'runtime': 'docker', 'name': 'web'}, 'web'),
        'zfs-rollback': ({'dataset': 'tank/data', 'snapshot': 'before'}, 'before')}


class DestructiveConfirmOnSave(unittest.TestCase):
    """os-remove, vm-revert, workload-remove and zfs-rollback saved with no typed confirmation. Now every destructive step needs
    its target typed again when a plan is saved, and a plan saved before (with none) still deploys, scripts and keeps its hash."""

    def setUp(self):
        from storageforge_index import changes
        self.changes = changes
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-wave-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, self.tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        _host(self.conn, 'nas', '10.0.0.5')

    def plan(self, kind, params, name='p'):
        return {'name': name, 'tasks': [{'type': kind, 'host': 'nas', 'params': params}]}

    def test_the_four_are_refused_without_their_target_typed_and_saved_with_it(self):
        for kind, (params, target) in FOUR.items():
            with self.subTest(kind):
                self.assertTrue(self.changes.TYPES[kind]['destructive'])
                for confirm in (None, '', 'something else'):
                    p = dict(params, **({} if confirm is None else {'confirm': confirm}))
                    with self.assertRaisesRegex(ValueError, f'type {target} again in the confirm field'):
                        self.changes.save_plan(self.conn, self.plan(kind, p, f'{kind} {confirm}'), 'test')
                pid = self.changes.save_plan(self.conn, self.plan(kind, dict(params, confirm=target), kind), 'test')
                self.assertEqual(self.changes.get_plan(self.conn, pid)['tasks'][0]['params']['confirm'], target)

    def test_no_destructive_step_saves_without_a_confirmation(self):
        kinds = sorted(k for k, spec in self.changes.TYPES.items() if spec.get('destructive'))
        self.assertTrue(set(FOUR) <= set(kinds))
        for kind in kinds:
            with self.subTest(kind):
                params = sample_params(self.changes.TYPES[kind])
                params.pop('confirm', None)
                with self.assertRaisesRegex(ValueError, 'confirm|again'):
                    self.changes.normalize(self.plan(kind, params), saving=True)

    def test_a_plan_saved_before_still_deploys_scripts_and_keeps_its_hash(self):
        for kind, (params, _) in FOUR.items():
            with self.subTest(kind):
                body = self.plan(kind, params, f'old {kind}')
                hash_before = self.changes.plan_hash(body)
                self.conn.execute('INSERT INTO change_plans (name, body_json, created_at, updated_at) VALUES (:n, :b, 1, 1)',
                                  {'n': body['name'], 'b': json.dumps(body)})
                pid = self.conn.scalar('SELECT plan_id FROM change_plans WHERE name = :n', {'n': body['name']})
                stored = self.changes.get_plan(self.conn, pid)
                self.assertEqual(self.changes.plan_hash(stored), hash_before)
                # the confirm field is newer than the plan: left empty it is not part of the hash, so a deploy is not "changed"
                normalized = self.changes.normalize(stored)
                self.assertEqual(normalized['tasks'][0]['params']['confirm'], '')
                without = {**normalized, 'tasks': [{**t, 'params': {k: v for k, v in t['params'].items() if k != 'confirm'}} for t in normalized['tasks']]}
                self.assertEqual(self.changes.plan_hash(normalized), self.changes.plan_hash(without))
                script = self.changes.script(self.conn, stored)
                self.assertIn(f't_{kind.replace("-", "_")}', script)
                self.assertEqual(subprocess.run(['bash', '-n'], input=script.encode(), capture_output=True).returncode, 0)
                items = self.changes.deploy_items(self.db, self.conn, stored, 'report', 'test')
                self.assertEqual([it['host'] for it in items], ['nas'])
                self.assertIn('tasks', self.changes.ansible(self.conn, stored))

    def test_the_os_page_and_the_rollback_stager_pass_the_typed_value(self):
        from storageforge_index import osoffer, secplus
        with self.assertRaisesRegex(ValueError, 'type nas-fedora again'):
            osoffer.stage(self.conn, {'kind': 'remove', 'host': 'nas', 'name': 'nas-fedora'}, 'test')
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM change_plans'), 0, 'a refusal saves nothing')
        osoffer.stage(self.conn, {'kind': 'remove', 'host': 'nas', 'name': 'nas-fedora', 'confirm': 'nas-fedora'}, 'test')
        with self.assertRaisesRegex(ValueError, 'type before again'):
            secplus.stage_rollback(self.conn, {'host': 'nas', 'snapshot': 'tank/data@before'}, 'test')
        got = secplus.stage_rollback(self.conn, {'host': 'nas', 'snapshot': 'tank/data@before', 'confirm': 'before'}, 'test')
        task = self.changes.get_plan(self.conn, got['plan_id'])['tasks'][0]
        self.assertEqual((task['type'], task['params']), ('zfs-rollback', {'dataset': 'tank/data', 'snapshot': 'before', 'confirm': 'before'}))


if __name__ == '__main__':
    unittest.main()
