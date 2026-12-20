"""A backup job whose repository key is released at each run (key mode run, design 2026-11-27-backup-tools-design, BK-09): no timer on the
host and no key file, StorageForge's own tick starts each run on the step's schedule (hourly, daily, weekly, monthly or a five-field cron
expression), once when it is due and once to catch up after it was down, with the key and credentials on the signed runner's stdin, which
storageforge-job reads into variables and hands to the tool through a pipe or its environment, never a file. A scheduled run acts as the
person who last deployed the job, and stops with an alert when that person can no longer deploy or when a secret it needs is sensitive."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import json
import os
import shutil
import subprocess
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

try:
    from test_backup_jobs import (BORG_CREATE, GCS_JSON, KEY, KOPIA_CREATE, PW, RCLONE_LINES, RESTIC_SUMMARY, S3_ID, S3_KEY, Base,
                                  Program, plan)
    from test_backup_step import step
    from test_backuptools import STAND_IN
except ImportError:
    from tests.test_backup_jobs import (BORG_CREATE, GCS_JSON, KEY, KOPIA_CREATE, PW, RCLONE_LINES, RESTIC_SUMMARY, S3_ID, S3_KEY, Base,
                                        Program, plan)
    from tests.test_backup_step import step
    from tests.test_backuptools import STAND_IN

from storageforge_index import alerts, backupjobs, backuptools, deploy, jobs, moves, secretstore, users

DAY = 86400


def run_step(**kw):
    """A run job that checks nothing unless told, so its check's times do not mix with its runs'."""
    return step(key_mode='run', **{'schedule': 'daily', 'check': 'none', **kw})


class Deployed(Base):
    """A run job as the jobs deploy leaves it: its spec, its row and who deployed it."""

    def deployed(self, *steps, actor='web:gabe', at=None):
        p = self.save(*steps)
        items = jobs.deploy_items(self.db, self.conn, p, 'apply', 'https://sf.example', actor)
        if at is not None:
            self.conn.execute('UPDATE jobs SET deployed_at = :t WHERE plan_id = :p', {'t': int(at), 'p': p['id']})
        return p, items

    def operator(self, name='gabe', role='operator'):
        users.create(self.conn, name, PW, role)


class Specs(Deployed):
    def test_a_key_released_at_each_run_is_deployed_now(self):
        sp = self.specs(run_step(schedule='30 2 * * *'))[0]
        self.assertEqual((sp['schedule'], sp['backup']['key_mode']), ('30 2 * * *', 'run'))
        conf = jobs.conf_text(sp, 'https://sf.example')
        self.assertIn('KEY_MODE=run\n', conf)
        self.assertIn('KEY_NAME=RESTIC-PHOTOS\n', conf)
        self.assertNotIn(KEY, conf)

    def test_no_timer_on_the_host_and_the_services_stay_for_a_person_to_read(self):
        sp = self.specs(run_step(check='weekly'))[0]
        files, timers = jobs.units(sp)
        self.assertEqual(timers, [], 'StorageForge starts every run and check itself')
        self.assertIn(f'sf-job-{sp["id"]}.service', files)
        self.assertFalse([f for f in files if f.endswith('.timer')])

    def test_a_backend_job_names_its_credentials_in_its_conf_for_the_run_to_find_them(self):
        self.v.store_credential('S3-ID', 'secret', S3_ID, made={'origin': 'given'})
        sp = self.specs(step('restic', 'backend', key_mode='run', schedule='daily'))[0]
        conf = jobs.conf_text(sp, None)
        self.assertIn('RUN_CREDS=(AWS_ACCESS_KEY_ID=S3-ID AWS_SECRET_ACCESS_KEY=S3-KEY)\n', conf)
        self.assertNotIn(S3_ID, conf)

    def test_a_file_mode_conf_is_as_before(self):
        conf = jobs.conf_text(self.specs(step())[0], None)
        self.assertNotIn('RUN_CREDS', conf)
        self.assertNotIn('RUN_RCLONE_REMOTE', conf)

    def test_the_retention_job_of_an_append_only_repository_keeps_its_key_in_a_file(self):
        """The design: ID-retain holds the repository key in its own .repokey, mode file only, so it runs on its own timer."""
        sp = jobs._retain_spec({'id': 1}, {'options': {'schedule': '30 2 * * *'}}, {}, {
            'id': 'p1-s1', 'method': 'backup', 'name': 'backup nas01:/srv/photos -> restic backup01:/srv/backup/photos', 'runner': 'nas01', 'repo_server': 'backup01',
            'backup': backuptools.validate({'id': 'p1-s1', 'tool': 'restic', 'kind': 'host', 'src': '/srv/photos', 'repo': '/srv/backup/photos',
                                            'repo_host': 'backup01', 'repo_port': 22, 'host': 'nas01', 'key_secret': 'RESTIC-PHOTOS',
                                            'keep': {'daily': 7}, 'append_only': True, 'key_mode': 'run'})}, set())
        self.assertEqual(sp['backup']['key_mode'], 'file')
        self.assertTrue(jobs.units(sp)[1], 'the retention job has its timer')


class Deploy(Deployed):
    def test_a_report_says_the_key_is_released_at_each_run_and_brings_nothing(self):
        p = self.save(run_step())
        items = jobs.deploy_items(self.db, self.conn, p, 'report', None, 'test')
        text = items[0]['script']
        self.assertEqual(items[0]['args'], [])
        self.assertNotIn('data', items[0])
        self.assertIn('released at each run', text)
        self.assertIn('backups stop while the controller is down', text)
        self.assertIn('s dry run to see what it would delete', text)
        self.assertNotIn('bk_key_in RESTIC-PHOTOS', text)
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0)

    def test_an_apply_keeps_no_key_on_the_host_and_its_job_test_makes_the_repository_with_one(self):
        p, items = self.deployed(run_step())
        jid = f'p{p["id"]}-s1'
        runner = next(it for it in items if it['kind'] == 'jobs')
        self.assertEqual(runner['args'], ['--apply'], 'nothing comes on the host script\'s stdin')
        self.assertNotIn('data', runner)
        text = runner['script']
        self.assertNotIn('bk_key_in RESTIC-PHOTOS', text)
        for f in ('.repokey', '.env', '.gcs.json', '.rclone.conf', '.kopia'):
            self.assertIn(f'/etc/storageforge/jobs/{jid}{f}', text, f'a key or credential file left by an earlier mode goes: {f}')
        self.assertNotIn(f'sf-job-{jid}.timer', text)
        test = next(it for it in items if it['kind'] == 'job-test')
        self.assertIn(f'/usr/local/sbin/storageforge-job init {jid} --key-stdin', test['script'])
        self.assertNotIn(f'storageforge-job test {jid}', test['script'])
        data = b''.join(test['data'])
        self.assertIn(b'RESTIC-PHOTOS ' + base64.b64encode((KEY + '\n').encode()), data)
        self.assertEqual(subprocess.run(['bash', '-n'], input=test['script'], text=True, capture_output=True).returncode, 0)
        for where in (text, test['script'], json.dumps(p)):
            self.assertNotIn(KEY, where)
        spec = json.loads(self.conn.scalar('SELECT spec_json FROM jobs WHERE job_id = :j', {'j': jid}))
        self.assertEqual(spec['deployed_by'], 'web:gabe')
        self.assertEqual(self.everywhere(KEY), [])

    def test_its_releases_are_recorded_as_run_repokey_once_a_day(self):
        _, items = self.deployed(run_step())
        b''.join(next(it for it in items if it['kind'] == 'job-test')['data'])
        row = self.conn.one("SELECT step, how, last_at FROM secret_deliveries WHERE name = 'RESTIC-PHOTOS' AND host = 'nas01'")
        self.assertEqual((row['step'], row['how']), ('backup', 'run-repokey'))
        secretstore.delivered(self.conn, 'RESTIC-PHOTOS', 'nas01', 'backup', 'run-repokey')
        self.assertEqual(self.conn.scalar("SELECT last_at FROM secret_deliveries WHERE name = 'RESTIC-PHOTOS'"), row['last_at'],
                         'at most once per host and day, so the table does not grow with every backup')
        rp = secretstore.rotate_plan(self.conn, 'RESTIC-PHOTOS')
        self.assertEqual([(h['host'], h['sends']) for h in rp['hosts']], [('nas01', False)])
        self.assertIn('restic key passwd', rp['hosts'][0]['why'])
        self.assertTrue(rp['blocked'])

    def test_a_run_release_never_replaces_a_plan_delivery(self):
        secretstore.delivered(self.conn, 'RESTIC-PHOTOS', 'nas01', 'backup', 'plan-repokey')
        secretstore.delivered(self.conn, 'RESTIC-PHOTOS', 'nas01', 'backup', 'run-repokey')
        self.assertEqual(self.conn.scalar("SELECT how FROM secret_deliveries WHERE name = 'RESTIC-PHOTOS'"), 'plan-repokey')

    def test_a_credential_released_at_each_run_is_not_sent_by_a_rotation(self):
        self.v.store_credential('S3-ID', 'secret', S3_ID, made={'origin': 'given'})
        secretstore.delivered(self.conn, 'S3-ID', 'nas01', 'backup', 'run')
        rp = secretstore.rotate_plan(self.conn, 'S3-ID')
        self.assertEqual([(h['host'], h['sends'], h['reloads']) for h in rp['hosts']], [('nas01', False, [])])
        self.assertIn('released at each run', rp['hosts'][0]['why'])
        self.assertEqual(rp['blocked'], [])
        with mock.patch.object(deploy, 'run') as run:
            got = secretstore.rotate(self.db, self.conn, self.v, 'S3-ID', 'gabe', 'AKIA-NEW')
        self.assertTrue(got['rotated'], got)
        run.assert_not_called()
        self.assertIn('released at each run', got['results'][0]['stage'])

    def test_a_credential_a_job_held_in_a_file_is_not_sent_by_a_rotation_once_the_job_releases_it_at_each_run(self):
        """A job deployed with its key on the host first recorded its credential as plan; once it is applied in run mode, the run
        releases replace that record, so a rotation no longer sends the value there or waits for that host."""
        self.v.store_credential('S3-ID', 'secret', S3_ID, made={'origin': 'given'})
        self.v.store_credential('S3-KEY', 'secret', S3_KEY, made={'origin': 'given'})
        p, items = self.deployed(step('restic', 'backend', schedule='daily'))
        b''.join(next(it for it in items if it['kind'] == 'jobs')['data'])
        self.assertEqual(self.conn.scalar("SELECT how FROM secret_deliveries WHERE name = 'S3-ID' AND host = 'nas01'"), 'plan')
        secretstore.delivered(self.conn, 'S3-ID', 'nas01', 'backup', 'run')
        self.assertEqual(self.conn.scalar("SELECT how FROM secret_deliveries WHERE name = 'S3-ID' AND host = 'nas01'"), 'plan',
                         'a file-mode job there still holds it, so its record stays')
        moves.save_plan(self.conn, plan(step('restic', 'backend', key_mode='run', schedule='daily'), name=p['name']), 'test', p['id'])
        items = jobs.deploy_items(self.db, self.conn, moves.get_plan(self.conn, p['id']), 'apply', 'https://sf.example', 'web:gabe')
        b''.join(next(it for it in items if it['kind'] == 'job-test')['data'])
        self.assertEqual(jobs.credential_jobs(self.conn, 'nas01', 'S3-ID'), [])
        self.assertEqual(self.conn.scalar("SELECT how FROM secret_deliveries WHERE name = 'S3-ID' AND host = 'nas01'"), 'run')
        rp = secretstore.rotate_plan(self.conn, 'S3-ID')
        self.assertEqual([(h['host'], h['sends'], h['reloads']) for h in rp['hosts']], [('nas01', False, [])])
        self.assertEqual(rp['blocked'], [])

    def test_a_run_release_never_replaces_a_send_secret_or_a_repository_key_record(self):
        for how in ('send-secret', 'plan-hash'):
            with self.subTest(how):
                secretstore.delivered(self.conn, 'X-' + how, 'nas01', 'backup', how)
                before = self.conn.scalar('SELECT how FROM secret_deliveries WHERE name = :n', {'n': 'X-' + how})
                secretstore.delivered(self.conn, 'X-' + how, 'nas01', 'backup', 'run')
                self.assertEqual(self.conn.scalar('SELECT how FROM secret_deliveries WHERE name = :n', {'n': 'X-' + how}), before)

    def test_a_run_job_holds_no_storage_credential_on_its_host(self):
        self.v.store_credential('S3-ID', 'secret', S3_ID, made={'origin': 'given'})
        self.v.store_credential('S3-KEY', 'secret', S3_KEY, made={'origin': 'given'})
        self.deployed(step('restic', 'backend', key_mode='run', schedule='daily'))
        self.assertEqual(jobs.credential_jobs(self.conn, 'nas01', 'S3-ID'), [])


class Check(Deployed):
    def items(self, s):
        return [it for st in moves.check(self.conn, moves.normalize({'name': 'x', 'steps': [s]}))['steps'] for it in st['items']]

    def said(self, s, level):
        return [it['text'] for it in self.items(s) if it['level'] == level]

    def test_a_schedule_more_often_than_every_six_hours_is_a_warning_of_the_release_rate(self):
        for sched in ('hourly', '*/30 * * * *', '0 */4 * * *'):
            with self.subTest(sched):
                self.assertTrue([t for t in self.said(run_step(schedule=sched), 'warn') if 'audit log' in t and 'enclave' in t], self.said(run_step(schedule=sched), 'warn'))
        for sched in ('daily', '0 */6 * * *', '30 2 * * 0'):
            with self.subTest(sched):
                self.assertFalse([t for t in self.said(run_step(schedule=sched), 'warn') if 'enclave' in t])

    def test_it_says_who_scheduled_runs_act_as(self):
        self.assertTrue([t for t in self.said(run_step(), 'note') if 'schedule:' in t and 'can no longer deploy' in t])

    def test_a_sensitive_credential_is_a_crit_as_a_sensitive_key_is(self):
        pol = {'steps': [], 'hosts': [], 'platforms': [], 'sensitive': True}
        self.v.store_credential('S3-ID', 'secret', S3_ID, made={'origin': 'given'}, policy=pol)
        self.v.store_credential('S3-KEY', 'secret', S3_KEY, made={'origin': 'given'})
        crit = self.said(step('restic', 'backend', key_mode='run', schedule='daily'), 'crit')
        self.assertTrue([t for t in crit if 'S3-ID' in t and 'sensitive' in t], crit)
        self.assertFalse([t for t in self.said(step('restic', 'backend', schedule='daily'), 'crit') if 'sensitive' in t],
                         'a key kept on the host is released once, at deploy, by a person')

    def test_the_warning_says_backups_stop_while_storageforge_is_down(self):
        self.assertTrue([t for t in self.said(run_step(), 'warn') if 'backups stop while the controller is down' in t])


class Tick(Deployed):
    """backupjobs.tick: the controller's 60-second pass starts each due run job once, as a deploy task, with its key on stdin."""

    def setUp(self):
        super().setUp()
        self.operator()
        self.started = []
        backupjobs.forget()
        self.addCleanup(backupjobs.forget)

        def start_task(db, host, kind, ref, actor, fn):
            self.started.append({'host': host, 'kind': kind, 'ref': ref, 'actor': actor, 'fn': fn})
            return 'g' * 32
        p = mock.patch.object(deploy, 'start_task', start_task)
        p.start()
        self.addCleanup(p.stop)

    def ran(self, jid, at, kind='run', rc=0):
        jobs.ingest(self.conn, {'run': str(uuid.uuid4()), 'job': jid, 'kind': kind, 'start': int(at), 'end': int(at) + 60, 'rc': rc}, 'test')

    def test_invalid_saved_schedule_records_one_failure_and_still_checks(self):
        now = 1_767_225_600  # Thursday, 2026-01-01 UTC
        with self.assertRaisesRegex(ValueError, 'schedule has no occurrence'):
            self.deployed(run_step(schedule='0 0 31 2 *'))
        p, _ = self.deployed(run_step(check='weekly'), at=now - 14 * DAY)
        jid = f'p{p["id"]}-s1'
        self.conn.execute("UPDATE jobs SET schedule = '0 0 31 2 *' WHERE job_id = :j", {'j': jid})
        self.assertEqual(backupjobs.tick(self.db, now), 1)
        self.assertEqual([r['ref'] for r in self.started], [f'{jid}:verify'])
        backupjobs.forget()  # restarting the controller must not duplicate the error
        self.ran(jid, now, kind='verify')
        self.assertEqual(backupjobs.tick(self.db, now + 60), 0)
        failures = [r for r in jobs.runs(self.conn, jid) if r['rc']]
        self.assertEqual(len(failures), 1)
        self.assertIn('schedule has no occurrence', failures[0]['message'])

    def test_a_due_job_starts_once_not_twice(self):
        now = time.time()
        p, _ = self.deployed(run_step(), at=now - 2 * DAY)
        jid = f'p{p["id"]}-s1'
        self.assertEqual(backupjobs.tick(self.db, now), 1)
        self.assertEqual([(s['host'], s['ref'], s['actor']) for s in self.started], [('nas01', f'{jid}:run', 'schedule:gabe')])
        self.assertEqual(backupjobs.tick(self.db, now + 60), 0, 'it was started a minute ago')
        self.assertEqual(len(self.started), 1)

    def test_a_missed_time_runs_once_on_return(self):
        now = time.time()
        p, _ = self.deployed(run_step(schedule='hourly'), at=now - 10 * DAY)
        jid = f'p{p["id"]}-s1'
        self.ran(jid, now - 3 * DAY)         # then StorageForge was down for three days: 72 hourly times passed
        self.assertEqual(backupjobs.tick(self.db, now), 1)
        self.assertEqual(backupjobs.tick(self.db, now + 120), 0)
        self.assertEqual(len(self.started), 1)

    def test_a_job_that_ran_is_not_due_until_its_next_time(self):
        now = int(time.time()) // DAY * DAY - DAY + 3 * 3600      # 03:00 UTC yesterday: a run line is never dated ahead
        p, _ = self.deployed(run_step(schedule='30 2 * * *'), at=now - 5 * DAY)
        jid = f'p{p["id"]}-s1'
        self.ran(jid, now - 1800)          # 02:30 today
        self.assertEqual(backupjobs.tick(self.db, now), 0)
        self.assertEqual(backupjobs.next_time(self.conn, jid, now), now - 1800 + DAY)
        self.assertEqual(backupjobs.tick(self.db, now - 1800 + DAY + 30), 1)

    def test_paused_file_mode_and_removed_jobs_never_start(self):
        now = time.time()
        p, _ = self.deployed(run_step(), at=now - 2 * DAY)
        self.conn.execute('UPDATE jobs SET paused = 1')
        self.deployed(step(schedule='daily'), at=now - 2 * DAY)
        self.assertEqual(backupjobs.tick(self.db, now), 0)
        self.conn.execute('UPDATE jobs SET paused = 0, removed_at = 1')
        self.assertEqual(backupjobs.tick(self.db, now), 0)
        self.assertEqual(self.started, [])

    def test_the_task_runs_the_job_with_its_key_on_stdin(self):
        now = time.time()
        p, _ = self.deployed(run_step(), at=now - 2 * DAY)
        jid = f'p{p["id"]}-s1'
        backupjobs.tick(self.db, now)
        calls = []

        def run(db, host, script, args=(), **kw):
            calls.append({'host': host, 'script': script, **kw, 'data': b''.join(kw.get('data') or ())})
            return {'status': 'ok', 'output': 'result: rc=0', 'run_id': 1}
        with mock.patch.object(deploy, 'run', run):
            self.started[0]['fn']('g' * 32)
        c = calls[0]
        self.assertIn(f'storageforge-job run {jid} --key-stdin', c['script'])
        self.assertEqual((c['kind'], c['ref'], c['actor'], c['group_id'], c['mode']), ('job-action', f'{jid}:run', 'schedule:gabe', 'g' * 32, 'apply'))
        self.assertIn(b'RESTIC-PHOTOS ' + base64.b64encode((KEY + '\n').encode()), c['data'])
        self.assertNotIn(KEY, c['script'])

    def test_a_run_that_never_reached_its_host_is_a_failed_run(self):
        now = time.time()
        p, _ = self.deployed(run_step(), at=now - 2 * DAY)
        jid = f'p{p["id"]}-s1'
        backupjobs.tick(self.db, now)
        with mock.patch.object(deploy, 'run', lambda *a, **kw: {'status': 'failed', 'output': 'nas01 is not set up for deploys yet', 'run_id': 1}):
            self.started[0]['fn']('g' * 32)
        last = jobs.runs(self.conn, jid)[0]
        self.assertNotEqual(last['rc'], 0)
        self.assertIn('nas01 is not set up for deploys yet', last['message'])
        self.assertIn(f'job-failed:{jid}', alerts._job_problems(self.conn))

    def test_a_sensitive_secret_is_never_released_for_a_scheduled_run(self):
        self.v.store_credential('RESTIC-PHOTOS', 'secret', KEY, made={'origin': 'given'},
                                policy={'steps': [], 'hosts': [], 'platforms': [], 'sensitive': True})
        now = time.time()
        p, _ = self.deployed(run_step(), at=now - 2 * DAY)
        jid = f'p{p["id"]}-s1'
        self.assertEqual(backupjobs.tick(self.db, now), 0)
        self.assertEqual(self.started, [])
        last = jobs.runs(self.conn, jid)[0]
        self.assertIn('RESTIC-PHOTOS is marked sensitive', last['message'])
        self.assertIn(f'job-failed:{jid}', alerts._job_problems(self.conn))
        self.assertEqual(backupjobs.tick(self.db, now + 60), 0)
        self.assertEqual(len(jobs.runs(self.conn, jid)), 1, 'one failed run per time it was due, not one a minute')

    def test_it_stops_with_an_alert_when_the_person_who_deployed_it_can_no_longer_deploy(self):
        now = time.time()
        p, _ = self.deployed(run_step(), at=now - 2 * DAY)
        jid = f'p{p["id"]}-s1'
        users.save_role(self.conn, 'reader', 'test', ['plans.view', 'deploy.view'], 'test', True)
        users.set_role(self.conn, 'gabe', 'reader')
        self.assertEqual(backupjobs.tick(self.db, now), 0)
        last = jobs.runs(self.conn, jid)[0]
        self.assertIn('web:gabe', last['message'])
        self.assertIn('can no longer deploy', last['message'])
        self.assertIn(f'job-failed:{jid}', alerts._job_problems(self.conn))
        for change in (lambda: users.set_disabled(self.conn, 'gabe', True), lambda: users.remove(self.conn, 'gabe')):
            users.set_role(self.conn, 'gabe', 'operator') if self.conn.scalar("SELECT count(*) FROM users WHERE username = 'gabe'") else None
            change()
            backupjobs.forget()
            self.assertFalse(backupjobs.may_run(self.conn, 'web:gabe'))

    def test_who_may_start_a_scheduled_run(self):
        self.assertTrue(backupjobs.may_run(self.conn, 'web:gabe'))
        self.assertFalse(backupjobs.may_run(self.conn, 'web:nobody'))
        self.assertTrue(backupjobs.may_run(self.conn, 'cli:root'), 'whoever runs the CLI on the controller holds the database itself')
        self.assertFalse(backupjobs.may_run(self.conn, None))
        self.assertFalse(backupjobs.may_run(self.conn, 'schedule:gabe'))

    def test_one_pass_stays_inside_the_enclaves_release_rate(self):
        now = time.time()
        steps = [{**run_step(), 'id': f's{i}', 'src': {'host': 'nas01', 'path': f'/srv/p{i}'}, 'dst': {'host': 'nas01', 'path': f'/mnt/backup/p{i}'}}
                 for i in range(backupjobs.RELEASES_PER_PASS + 5)]
        self.deployed(*steps, at=now - 2 * DAY)
        self.assertEqual(backupjobs.tick(self.db, now), backupjobs.RELEASES_PER_PASS)
        self.assertEqual(backupjobs.tick(self.db, now + 60), 5, 'the rest go in the next pass')

    def test_the_check_runs_on_its_own_times(self):
        now = time.time()
        p, _ = self.deployed(run_step(check='weekly'), at=now - 9 * DAY)
        jid = f'p{p["id"]}-s1'
        self.ran(jid, now - 60)
        self.assertEqual(backupjobs.tick(self.db, now), 1)
        self.assertEqual([s['ref'] for s in self.started], [f'{jid}:verify'])

    def test_a_cron_schedule_turns_stale_by_its_own_period_and_says_why(self):
        now = time.time()
        p, _ = self.deployed(run_step(schedule='0 */2 * * *'), at=now - 2 * DAY)
        jid = f'p{p["id"]}-s1'
        self.ran(jid, now - 6 * 3600)
        row = next(j for j in jobs.overview(self.conn, now) if j['id'] == jid)
        self.assertEqual((row['state'], row['period'], row['key_mode']), ('stale', 7200, 'run'))
        msg = alerts._job_problems(self.conn)[f'job-stale:{jid}'][3]
        self.assertIn('released at each run', msg)


class Actions(Deployed):
    def test_early_dispatch_exception_finishes_group_and_records_job_failure(self):
        p, _ = self.deployed(run_step())
        jid = f'p{p["id"]}-s1'
        with mock.patch.object(deploy, 'run', side_effect=RuntimeError('dispatch failed')), mock.patch('storageforge_index.errlog.trace'):
            result = backupjobs.start(self.db, self.conn, jid, 'run', 'web:gabe', None)
            deadline = time.monotonic() + 5
            group = deploy.group(self.conn, result['group'])
            while group and group[0]['status'] == 'running' and time.monotonic() < deadline:
                time.sleep(0.01)
                group = deploy.group(self.conn, result['group'])
        self.assertEqual([r['status'] for r in group], ['failed'])
        self.assertIn('dispatch failed', group[0]['output'])
        self.assertIn('dispatch failed', jobs.runs(self.conn, jid)[0]['message'])

    def test_run_and_check_start_as_a_task_with_the_key_on_stdin_and_dry_run_answers(self):
        p, _ = self.deployed(run_step())
        jid = f'p{p["id"]}-s1'
        tasks, runs = [], []
        with mock.patch.object(deploy, 'start_task', lambda db, host, kind, ref, actor, fn: tasks.append((ref, actor, fn)) or 'g' * 32), \
                mock.patch.object(deploy, 'run', lambda db, host, script, args=(), **kw: runs.append((script, b''.join(kw.get('data') or ()))) or {'status': 'ok', 'output': 'would back up', 'run_id': 2}):
            got = jobs.action(self.db, self.conn, jid, 'run', 'web:ana')
            self.assertEqual((got['status'], got['group']), ('ok', 'g' * 32))
            jobs.action(self.db, self.conn, jid, 'verify', 'web:ana')
            self.assertEqual([(r, a) for r, a, _ in tasks], [(f'{jid}:run', 'web:ana'), (f'{jid}:verify', 'web:ana')])
            got = jobs.action(self.db, self.conn, jid, 'dryrun', 'web:ana')
        self.assertEqual(got['output'], 'would back up')
        self.assertIn(f'storageforge-job dryrun {jid} --key-stdin', runs[0][0])
        self.assertIn(b'RESTIC-PHOTOS ', runs[0][1])


# ── storageforge-job with the key on stdin ──────────────────────────
STAND_IN_PW = STAND_IN.replace('t=$(basename "$0")\n', 't=$(basename "$0")\n'
                               'pw=\n'
                               '[[ -n ${RESTIC_PASSWORD_FILE:-} ]] && pw=$(cat -- "$RESTIC_PASSWORD_FILE" 2>&1)\n'
                               '[[ -n ${BORG_PASSPHRASE_FD:-} ]] && pw=$(cat <&"$BORG_PASSPHRASE_FD" 2>&1)\n'
                               'printf "%s" "$pw" >"$FAKE_DIR/pw.$n"\n'
                               'ls -A "$FAKE_DIR/../var/storageforge/jobs" >"$FAKE_DIR/runs.$n" 2>/dev/null\n')


def payload(*pairs, refused=()):
    return (b'SF-SECRETS 1\n' + b''.join(f'{n} '.encode() + base64.b64encode((v + '\n').encode()) + b'\n' for n, v in pairs)
            + b''.join(f'REFUSED {n} {why}\n'.encode() for n, why in refused) + b'END\n')


@unittest.skipUnless(shutil.which('bash') and shutil.which('flock') and shutil.which('base64'), 'needs bash, flock and base64')
class RunProgram(unittest.TestCase):
    """storageforge-job with the key on stdin, against stand-in tools that also say what they read from their password file or descriptor
    (the stand-in's $(cat) drops the last line break) and which run folders were there while they ran."""
    install, answer, runs = Program.install, Program.answer, Program.runs

    def setUp(self):
        Program.setUp(self)
        for t in backuptools.TOOLS:
            (self.bin / t).write_text(STAND_IN_PW)

    def spec(self, tool='restic', **kw):
        s = Program.spec(self, tool, **kw)
        s['backup'] = backuptools.validate({**s['backup'], 'key_mode': 'run'})
        return s

    def sj(self, *args, stdin=b''):
        for f in list(self.fake.glob('call.*')) + list(self.fake.glob('pw.*')) + list(self.fake.glob('runs.*')):
            f.unlink()
        r = subprocess.run([str(self.job), *args], capture_output=True, input=stdin, timeout=60,
                           env={'PATH': f'{self.bin}:/usr/bin:/bin', 'FAKE_DIR': str(self.fake), 'HOME': str(self.tmp),
                                'STORAGEFORGE_JOB_ETC': str(self.etc), 'STORAGEFORGE_JOB_VAR': str(self.var)})
        r = subprocess.CompletedProcess(r.args, r.returncode, r.stdout.decode(), r.stderr.decode())
        calls, n = [], 1
        while (self.fake / f'call.{n}.argv').exists():
            argv = (self.fake / f'call.{n}.argv').read_bytes().decode().split('\0')[:-1]
            env = dict(x.split('=', 1) for x in (self.fake / f'call.{n}.env').read_bytes().decode().split('\0') if '=' in x)
            pw = (self.fake / f'pw.{n}').read_text() if (self.fake / f'pw.{n}').exists() else None
            during = (self.fake / f'runs.{n}').read_text().split() if (self.fake / f'runs.{n}').exists() else []
            calls.append({'argv': argv, 'env': env, 'pw': pw, 'run_dirs': during})
            n += 1
        for c in calls:
            self.assertNotIn(KEY, '\0'.join(c['argv']))
        self.assertNotIn(KEY, r.stdout + r.stderr)
        return r, calls

    def no_key_on_disk(self, *values):
        for f in self.tmp.rglob('*'):
            if f.is_file() and self.fake not in f.parents:
                text = f.read_bytes()
                for v in (KEY,) + values:
                    self.assertNotIn(v.encode(), text, f)
        self.assertEqual([x for x in (self.var / 'storageforge' / 'jobs').glob('p1-s1*')] if (self.var / 'storageforge' / 'jobs').exists() else [],
                         [], 'the run\'s folder under /run is gone')

    def test_restic_reads_the_key_from_a_pipe(self):
        s = self.spec()
        self.install(s, key=False)
        self.answer('restic', RESTIC_SUMMARY)
        r, calls = self.sj('run', 'p1-s1', '--key-stdin', stdin=payload(('RESTIC-PHOTOS', KEY)))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([c['argv'][1] for c in calls], ['backup', 'forget'])
        for c in calls:
            self.assertEqual(c['env']['RESTIC_PASSWORD_FILE'], '/dev/fd/3')
            self.assertEqual(c['pw'], KEY)
            self.assertNotIn('BK_KEY', c['env'])
        self.assertEqual((self.runs()[-1]['rc'], self.runs()[-1]['kind']), (0, 'run'))
        self.no_key_on_disk()

    def test_borg_reads_the_key_from_a_descriptor(self):
        s = self.spec('borg')
        self.install(s, key=False)
        self.answer('borg', BORG_CREATE)
        r, calls = self.sj('run', 'p1-s1', '--key-stdin', stdin=payload(('RESTIC-PHOTOS', KEY)))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for c in calls:
            self.assertEqual(c['env']['BORG_PASSPHRASE_FD'], '3')
            self.assertNotIn('BORG_PASSCOMMAND', c['env'])
            self.assertEqual(c['pw'], KEY)
        self.no_key_on_disk()

    def test_kopia_connects_from_memory_and_its_connection_goes_with_the_run(self):
        s = self.spec('kopia')
        self.install(s, key=False)
        self.answer('kopia', KOPIA_CREATE)
        r, calls = self.sj('run', 'p1-s1', '--key-stdin', stdin=payload(('RESTIC-PHOTOS', KEY)))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([c['argv'][3:5] for c in calls][:2], [['repository', 'connect'], ['snapshot', 'create']])
        self.assertEqual(calls[1]['env']['KOPIA_PASSWORD'], KEY)
        conf = calls[0]['argv'][1]
        self.assertTrue(conf.startswith(f'--config-file={self.var}/storageforge/jobs/p1-s1.'), conf)
        self.assertTrue(calls[0]['run_dirs'], 'the run folder is there while the tool runs')
        self.assertFalse((self.etc / 'jobs' / 'p1-s1.kopia').exists())
        self.no_key_on_disk()

    def test_without_the_key_on_stdin_a_run_fails_and_says_who_starts_it(self):
        s = self.spec()
        self.install(s, key=False)
        r, calls = self.sj('run', 'p1-s1')
        self.assertEqual((r.returncode, calls), (3, []))
        self.assertIn('released at each run', self.runs()[-1]['message'])

    def test_a_refused_release_fails_the_run_with_the_reason(self):
        s = self.spec()
        self.install(s, key=False)
        r, calls = self.sj('run', 'p1-s1', '--key-stdin', stdin=payload(refused=[('RESTIC-PHOTOS', 'the vault is locked')]))
        self.assertEqual((r.returncode, calls), (3, []))
        self.assertIn('did not release the repository key RESTIC-PHOTOS: the vault is locked', self.runs()[-1]['message'])

    def test_a_key_file_left_on_the_host_is_never_used(self):
        s = self.spec()
        self.install(s, key=True)
        r, calls = self.sj('run', 'p1-s1')
        self.assertEqual((r.returncode, calls), (3, []))

    def test_pre_commands_never_see_the_payload(self):
        log = self.tmp / 'hook.out'
        s = self.spec(pre=[f'cat >{log}'])
        self.install(s, key=False)
        self.answer('restic', RESTIC_SUMMARY)
        r, _ = self.sj('run', 'p1-s1', '--key-stdin', stdin=payload(('RESTIC-PHOTOS', KEY)) + b'trailing\n')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(log.read_text(), '')

    def backend(self, tool, backend, where, creds):
        s = self.spec(tool)
        s.update(backup=backuptools.validate({**s['backup'], 'kind': 'backend', 'backend': backend, 'where': where, 'credentials': creds}), dst='')
        return s

    def test_credentials_reach_the_tools_environment_and_files_go_with_the_run_even_when_it_fails(self):
        s = self.backend('restic', 'gs', 'bucket:/photos', [{'env': 'GOOGLE_APPLICATION_CREDENTIALS', 'secret': 'GCS-JSON'}])
        self.install(s, key=False)
        self.answer('restic', '', 'Fatal: unable to open repository', 1)
        r, calls = self.sj('run', 'p1-s1', '--key-stdin', stdin=payload(('RESTIC-PHOTOS', KEY), ('GCS-JSON', GCS_JSON)))
        self.assertEqual(r.returncode, 1)
        gcs = calls[0]['env']['GOOGLE_APPLICATION_CREDENTIALS']
        self.assertTrue(gcs.startswith(f'{self.var}/storageforge/jobs/p1-s1.') and gcs.endswith('/p1-s1.gcs.json'), gcs)
        self.assertFalse(Path(gcs).exists())
        self.no_key_on_disk(GCS_JSON)

        s = self.backend('restic', 's3', 's3.example.com/photos/nas01',
                         [{'env': 'AWS_ACCESS_KEY_ID', 'secret': 'S3-ID'}, {'env': 'AWS_SECRET_ACCESS_KEY', 'secret': 'S3-KEY'}])
        self.install(s, key=False)
        self.answer('restic', RESTIC_SUMMARY)
        r, calls = self.sj('run', 'p1-s1', '--key-stdin', stdin=payload(('RESTIC-PHOTOS', KEY), ('S3-ID', S3_ID), ('S3-KEY', S3_KEY)))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((calls[0]['env']['AWS_ACCESS_KEY_ID'], calls[0]['env']['AWS_SECRET_ACCESS_KEY']), (S3_ID, S3_KEY))
        self.assertNotIn(S3_KEY, r.stdout + r.stderr + json.dumps(self.runs()))
        self.no_key_on_disk(S3_ID, S3_KEY)

    def test_an_rclone_remote_gets_its_file_under_run(self):
        s = self.backend('kopia', 'rclone', 'gdrive:backup/nas01', [{'env': 'RCLONE_CONFIG_SECRET', 'secret': 'RCLONE-CONF'}])
        self.install(s, key=False)
        self.answer('kopia', KOPIA_CREATE)
        r, calls = self.sj('run', 'p1-s1', '--key-stdin', stdin=payload(('RESTIC-PHOTOS', KEY), ('RCLONE-CONF', RCLONE_LINES)))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(calls[0]['env']['RCLONE_CONFIG'].endswith('/p1-s1.rclone.conf'))
        self.no_key_on_disk('rc-SECRET-never-a-word')

    def test_a_missing_credential_fails_the_run(self):
        s = self.backend('restic', 's3', 's3.example.com/photos/nas01', [{'env': 'AWS_ACCESS_KEY_ID', 'secret': 'S3-ID'}])
        self.install(s, key=False)
        r, calls = self.sj('run', 'p1-s1', '--key-stdin', stdin=payload(('RESTIC-PHOTOS', KEY)))
        self.assertEqual((r.returncode, calls), (3, []))
        self.assertIn('S3-ID', self.runs()[-1]['message'])

    def test_init_dry_run_and_check_take_the_key_the_same_way(self):
        s = self.spec()
        self.install(s, key=False)
        self.answer('restic', '', 'Fatal: repository does not exist', 10)
        (self.fake / 'once').write_text('')
        r, calls = self.sj('init', 'p1-s1', '--key-stdin', stdin=payload(('RESTIC-PHOTOS', KEY)))
        (self.fake / 'once').unlink()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([c['argv'][1] for c in calls], ['cat', 'init'])
        self.assertEqual([c['pw'] for c in calls], [KEY] * 2)
        self.answer('restic', RESTIC_SUMMARY)
        r, calls = self.sj('dryrun', 'p1-s1', '--key-stdin', stdin=payload(('RESTIC-PHOTOS', KEY)))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(calls and all(c['pw'] == KEY for c in calls))
        r, calls = self.sj('verify', 'p1-s1', '--key-stdin', stdin=payload(('RESTIC-PHOTOS', KEY)))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.runs()[-1]['kind'], calls[0]['pw']), ('verify', KEY))
        self.no_key_on_disk()

    def test_a_btrfs_snapshot_backup_gets_the_key_through_its_namespace(self):
        for name, body in (
                ('stat', '#!/bin/bash\nfor a; do case $a in -f) echo btrfs; exit 0 ;; %i) echo 256; exit 0 ;; esac; done\nexec /usr/bin/stat "$@"\n'),
                ('btrfs', '#!/bin/bash\ncase "$1 $2" in "subvolume snapshot") mkdir -p "${@: -1}" ;; "subvolume delete") rm -rf "$3" ;; esac\nexit 0\n'),
                ('unshare', '#!/bin/bash\nwhile [[ $1 != -- ]]; do shift; done; shift; exec "$@"\n'),
                ('mount', '#!/bin/bash\nexit 0\n')):
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)
        s = self.spec(snapshot=True)
        self.install(s, key=False)
        self.answer('restic', RESTIC_SUMMARY)
        r, calls = self.sj('run', 'p1-s1', '--key-stdin', stdin=payload(('RESTIC-PHOTOS', KEY)))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([c['pw'] for c in calls], [KEY] * 2)
        self.no_key_on_disk()


if __name__ == '__main__':
    unittest.main()
