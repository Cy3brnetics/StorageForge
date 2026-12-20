"""Backup jobs in the rest of StorageForge (design 2026-11-27-backup-tools-design, BK-14): Protection's 3-2-1 matrix counts a backup job
as a backup of its folder and as off site only where it is one (a repository host StorageForge marks off site, a storage service whose
step keeps the off-site tick, never a folder of the same host), and leaves out a detected repository a job writes; a failed repository
check raises the verify alert; a restore test can name a backup job instead of a repository and a key, and runs on that job's host with
the job's own files (storageforge-job restore-latest), and Kopia joins the restore tests; Kopia's Toolbox panel is a backup tool's, and
each backup tool's panel lists the host's backup jobs of that tool; the Jobs page's route stages a restore test of a job; and the
command line has a group 'jobs'."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock
from signin import sign_in

try:
    import dbfactory
    import test_backup_hostkind as hk
    import test_backup_jobs as bj
    from test_backup_restore import RESTIC_ID
    from test_backup_step import _host, _mount, step
    from test_backuptools import STAND_IN
except ImportError:
    from tests import dbfactory
    from tests import test_backup_hostkind as hk
    from tests import test_backup_jobs as bj
    from tests.test_backup_restore import RESTIC_ID
    from tests.test_backup_step import _host, _mount, step
    from tests.test_backuptools import STAND_IN

from storageforge_index import (alerts, backuptools, changes, cli, deploy, jobs, permissions, protection, secretstore, server,
                                steps_restoretest, tbadapters, tbadapters_c, toolbox, users)

GiB = 1 << 30
PW = bj.PW
ROWS = [{'path': '/srv/photos'}, {'path': '/srv/docs'}]


def good_run(conn, jid, at=None):
    at = at or int(time.time() - 3600)
    jobs.ingest(conn, {'run': str(uuid.uuid4()), 'job': jid, 'kind': 'run', 'start': at, 'end': at, 'rc': 0}, 'test')


def cell(rows, path='/srv/photos'):
    return next(r for r in rows if r['path'] == path).get('backup') or {}


class Protection(hk.HostBase):
    """nas01 backs up /srv/photos; backup01 can hold its repository; the matrix of nas01 is read through protection.overlay."""

    def setUp(self):
        super().setUp()
        for name, value in (('S3-ID', 'AKIA-ID'), ('S3-KEY', 's3-KEY-never-a-word')):
            self.v.store_credential(name, 'secret', value, made={'origin': 'given'})

    def deployed(self, *steps):
        p, items = self.items('apply', *steps)
        jid = f'p{p["id"]}-s1'
        good_run(self.conn, jid)
        return jid

    def test_a_folder_of_the_same_host_is_a_backup_and_never_off_site(self):
        jid = self.deployed(step('restic'))
        protection.set_offsite(self.conn, 'nas01', True, 'test')     # even a host marked off site does not take its own disk away
        b = cell(protection.overlay(self.conn, 'nas01', ROWS))
        self.assertEqual((b['target'], b['offsite'], b['enc']), ('restic nas01:/mnt/backup/photos', False, 'repokey'))
        self.assertEqual(b['last'], time.strftime('%Y-%m-%d', time.localtime(time.time() - 3600)))
        row = next(r for r in protection.overlay(self.conn, 'nas01', ROWS) if r['path'] == '/srv/photos')
        self.assertIn(f'job backup nas01:/srv/photos -> restic nas01:/mnt/backup/photos', row['deployed'])
        self.assertEqual(next(f for f in protection._facts_from_jobs(self.conn, 'nas01', set()) if f.get('backup'))['job'], jid)
        self.assertEqual(cell(protection.overlay(self.conn, 'nas01', ROWS), '/srv/docs'), {}, 'only the folder it backs up')

    def test_another_host_is_off_site_when_that_host_is_marked_so(self):
        self.deployed(step('borg', 'host'))
        b = cell(protection.overlay(self.conn, 'nas01', ROWS))
        self.assertEqual((b['target'], b['offsite']), ('borg backup01:/srv/backup/photos', False))
        protection.set_offsite(self.conn, 'backup01', True, 'test')
        self.assertTrue(cell(protection.overlay(self.conn, 'nas01', ROWS))['offsite'])
        self.assertEqual(protection.overlay(self.conn, 'backup01', [{'path': '/srv/backup'}])[0].get('deployed'), None,
                         'the repository host holds the repository, not a backup of its own folders')

    def test_a_storage_service_is_off_site_unless_its_step_says_it_is_not(self):
        self.deployed(step('restic', 'backend'))
        b = cell(protection.overlay(self.conn, 'nas01', ROWS))
        self.assertEqual((b['target'], b['offsite']), ('restic s3:s3.example.com/photos/nas01', True))
        self.conn.execute('DELETE FROM jobs')
        self.deployed(step('restic', 'backend', offsite=False))
        self.assertFalse(cell(protection.overlay(self.conn, 'nas01', ROWS))['offsite'], 'a MinIO on the LAN is not off site')

    def test_an_append_only_repositorys_retention_job_is_not_a_backup_of_the_repository_host(self):
        self.deployed(step('restic', 'host', append_only=True))
        self.assertEqual([f for f in protection._facts_from_jobs(self.conn, 'backup01', set()) if f.get('backup')], [])
        self.assertEqual(len([f for f in protection._facts_from_jobs(self.conn, 'nas01', set()) if f.get('backup')]), 1)

    def index_repo(self, path):
        m = self.conn.scalar("SELECT mount_id FROM mounts WHERE host_id = :h AND mount_point = '/mnt/backup'", {'h': self.nas})
        d = self.conn.scalar('INSERT INTO directories (mount_id, path) VALUES (:m, :p) RETURNING dir_id', {'m': m, 'p': path})
        for name in ('keys', 'snapshots', 'index', 'data', 'config'):
            self.conn.execute(f"""INSERT INTO file_records (mount_id, dir_id, filename, file_size_bytes, modified_at, checksum_hash)
                                  VALUES (:m, :d, :n, 10, {self.conn.ts(':t')}, 'x')""", {'m': m, 'd': d, 'n': name, 't': int(time.time())})

    def test_a_repository_a_backup_job_writes_is_not_detected_as_a_backup_of_the_other_folders(self):
        self.index_repo('/mnt/backup/photos')
        self.assertEqual([f['repo'] for f in protection._facts_detected(self.conn, 'nas01')], ['/mnt/backup/photos'])
        self.assertIn('(detected)', cell(protection.overlay(self.conn, 'nas01', ROWS), '/srv/docs')['target'])
        self.deployed(step('restic'))
        self.assertEqual(protection._facts_detected(self.conn, 'nas01'), [], 'the job says what it backs up')
        self.assertEqual(cell(protection.overlay(self.conn, 'nas01', ROWS), '/srv/docs'), {})


class Alerts(bj.Base):
    def test_a_failed_repository_check_raises_the_verify_alert(self):
        p = self.save(step())
        jobs.deploy_items(self.db, self.conn, p, 'apply', None, 'test')
        jid = f'p{p["id"]}-s1'
        good_run(self.conn, jid)
        at = int(time.time())
        jobs.ingest(self.conn, {'run': str(uuid.uuid4()), 'job': jid, 'kind': 'verify', 'start': at, 'end': at, 'rc': 1,
                                'message': 'Fatal: repository contains errors'}, 'test')
        kind, _, title, message, level = alerts._job_problems(self.conn)[f'verify:{jid}']
        self.assertEqual((kind, level, message), ('verify', 'warn', 'Fatal: repository contains errors'))
        self.assertTrue(title.startswith('The repository check failed: backup nas01:/srv/photos'), title)


def rt(**p):
    base = {'name': 'photos', 'tool': 'restic', 'repo': '', 'secret': '', 'source': '/srv/photos', 'scratch': '/srv/restore-test',
            'sample': '50', 'schedule': 'weekly'}
    return {'name': 'r', 'tasks': [{'host': 'nas01', 'type': 'restore-test', 'params': {**base, **p}}]}


class RestoreTestOfAJob(bj.Base):
    """A restore-test step that names a backup job: tool, repository, key and credentials are the job's, on the job's host."""

    def deployed(self, *steps):
        p = self.save(*steps)
        jobs.deploy_items(self.db, self.conn, p, 'apply', None, 'test')
        return f'p{p["id"]}-s1'

    def says(self, plan):
        got = changes.check(self.conn, changes.normalize(plan))['tasks'][0]['items']
        return {lv: ' | '.join(i['text'] for i in got if i['level'] == lv) for lv in ('crit', 'warn', 'note')}

    def test_a_plan_saved_before_the_field_keeps_its_hash_and_its_script_line(self):
        old = changes.normalize(rt(repo='/srv/backup/repo', secret='restic-photos'))
        self.assertEqual(changes.plan_hash(old), '27b22a58f19d12a0', 'taken before the job field existed')
        self.assertEqual(old['tasks'][0]['params']['job'], '')
        text = changes.script(self.conn, old)
        line = next(x for x in text.splitlines() if x.startswith('run 1 '))
        self.assertTrue(line.endswith(" /srv/restore-test 50 weekly"), line)

    def test_a_job_takes_the_place_of_the_repository_and_the_key(self):
        jid = self.deployed(step())
        plan = changes.normalize(rt(job=jid))
        self.assertEqual(self.says(rt(job=jid))['crit'], '')
        self.assertIn(f'restores the newest snapshot of backup job {jid} with its own key and settings', self.says(rt(job=jid))['note'])
        self.assertEqual(secretstore.plan_secrets(self.conn, plan), {}, 'no second copy of the key: the job has it')
        text = changes.script(self.conn, plan)
        self.assertIn(f" weekly {jid}\n", text)
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, capture_output=True, text=True).returncode, 0)
        self.assertNotIn(bj.KEY, text)
        with self.assertRaisesRegex(ValueError, 'Repository is required'):
            changes.normalize(rt())
        with self.assertRaisesRegex(ValueError, 'takes the repository and its key from the job'):
            changes.normalize(rt(job=jid, repo='/srv/x', secret='k'))
        with self.assertRaisesRegex(ValueError, "Backup job, instead of the repository and its key 'P1.S1' is not valid"):
            changes.normalize(rt(job='P1.S1'))

    def test_the_check_refuses_a_job_it_cannot_test_with_the_jobs_own_files(self):
        jid = self.deployed(step())
        self.assertIn('no backup job p99-s1 is deployed', self.says(rt(job='p99-s1'))['crit'])
        self.assertIn(f'{jid} backs up with restic', self.says(rt(job=jid, tool='borg'))['crit'])
        self.assertIn('/srv is not the folder', self.says(rt(job=jid, source='/srv'))['crit'])
        self.assertEqual(self.says(rt(job=jid, source='/srv/photos/june'))['crit'], '', 'a folder inside it is in each snapshot')
        self.assertIn('inside the folder', self.says(rt(job=jid, source='/srv/photos/june', scratch='/srv/photos/tmp'))['crit'])
        plan = rt(job=jid)
        plan['tasks'][0]['host'] = 'backup01'
        _host(self.conn, 'backup01', '10.0.0.6')
        self.assertIn(f'{jid} runs on nas01', self.says(plan)['crit'])
        run = self.deployed(step(key_mode='run', schedule='daily'))
        self.assertIn('released at each run', self.says(rt(job=run))['crit'])
        self.conn.execute("""INSERT INTO jobs (job_id, name, method, runner_host, source_host, spec_json, paused, deployed_at)
                             VALUES ('x-bk-1', 'borgmatic main', 'backup', 'nas01', 'nas01', :s, 0, 1)""",
                          {'s': json.dumps({'imported': True, 'tool': 'borg'})})
        self.assertIn('the controller did not deploy', self.says(rt(job='x-bk-1', tool='borg'))['crit'])

    def test_kopia_restore_tests_name_a_folder_repository_or_a_job(self):
        self.assertEqual(self.says(rt(tool='kopia', repo='/srv/backup/kopia', secret='restic-photos'))['crit'], '')
        self.assertIn('a Kopia repository named here is a folder', self.says(rt(tool='kopia', repo='s3:bucket/x', secret='restic-photos'))['crit'])
        jid = self.deployed(step('kopia'))
        self.assertEqual(self.says(rt(tool='kopia', job=jid))['crit'], '')

    def test_the_jobs_page_stages_a_restore_test_of_a_job(self):
        jid = self.deployed(step())
        users.create(self.conn, 'alice', PW)
        users.save_role(self.conn, 'looker', 'test', ['plans.view', 'deploy.view', 'deploy.report', 'hosts.view'], 'test', True)
        users.create(self.conn, 'bob', PW, role='looker')
        web = server.create_app(server.App(self.db), 's' * 48)
        bob, alice = web.test_client(), web.test_client()
        sign_in(bob, 'bob')
        sign_in(alice, 'alice')
        self.assertEqual(bob.post(f'/api/deploy/jobs/{jid}/restore-test', json={'scratch': '/srv/restore-test'}).status_code, 403)
        r = alice.post(f'/api/deploy/jobs/{jid}/restore-test', json={'scratch': '/srv/restore-test', 'schedule': 'weekly'})
        self.assertEqual(r.status_code, 201, r.get_json())
        got = r.get_json()
        t = changes.get_plan(self.conn, got['plan_id'])['tasks'][0]
        self.assertEqual((t['host'], t['type']), ('nas01', 'restore-test'))
        self.assertEqual({k: t['params'][k] for k in ('name', 'tool', 'repo', 'secret', 'source', 'job', 'schedule')},
                         {'name': jid, 'tool': 'restic', 'repo': '', 'secret': '', 'source': '/srv/photos', 'job': jid, 'schedule': 'weekly'})
        row = self.conn.all("SELECT detail_json FROM audit_log WHERE action = 'deploy.job-restore-test'")
        self.assertEqual(len(row), 1)
        self.assertNotIn(bj.KEY, json.dumps([list(r) for r in row], default=str))
        r = alice.post(f'/api/deploy/jobs/{jid}/restore-test', json={})
        self.assertEqual(r.status_code, 400, r.get_json())
        self.assertIn('scratch folder', r.get_json()['error'])
        self.assertEqual(alice.post('/api/deploy/jobs/p99-s1/restore-test', json={'scratch': '/srv/restore-test'}).status_code, 404)
        self.assertEqual(permissions.required('POST', f'/api/deploy/jobs/{jid}/restore-test'), 'plans.edit')


# a stand-in that restores a whole snapshot: the folder backed up, with a file, a setuid file and a pipe, where each tool puts it
WHOLE = STAND_IN.replace('exit "$rc"\n', r'''tree() { mkdir -p -- "$1" && echo x >"$1/a.jpg" && echo s >"$1/s" && chmod 4755 "$1/s" && mkfifo "$1/p"; }
if ((rc == 0)); then
  case $t in
    restic) if [[ ${1:-} == restore ]]; then for a; do case $a in --target=*) T=${a#--target=} ;; --include=*) I=${a#--include=} ;; esac; done
              tree "$T$I"; fi ;;
    borg) if [[ ${1:-} == extract ]]; then tree "$PWD/${3#pp:}"; fi ;;
    kopia) for ((i = 1; i <= $#; i++)); do [[ ${!i} == restore ]] && { j=$((i + 2)); tree "${!j}"; }; done ;;
  esac
fi
exit "$rc"
''')
RESTIC_LIST = ('[{"time":"2026-10-01T03:00:00.1+00:00","id":"' + '1' * 64 + '","short_id":"11111111"},'
               '{"time":"2026-10-02T03:00:00.5+00:00","id":"' + RESTIC_ID + '","short_id":"3f2a9c1e"}]\n')
BORG_LIST = ('{\n    "archives": [\n        {\n            "archive": "sf-p1-s1.2026-10-01T03:00:00",\n            "name": "sf-p1-s1.2026-10-01T03:00:00",\n'
             '            "time": "2026-10-01T03:00:00.000000"\n        },\n        {\n            "archive": "sf-p1-s1.2026-10-02T03:00:00",\n'
             '            "name": "sf-p1-s1.2026-10-02T03:00:00",\n            "time": "2026-10-02T03:00:00.000000"\n        }\n    ]\n}\n')
KOPIA_LIST = ('[\n  {\n    "id": "' + 'a' * 32 + '",\n    "startTime": "2026-10-01T03:00:00Z",\n    "rootEntry": {\n      "obj": "k' + 'b' * 32 + '"\n    }\n  },\n'
              '  {\n    "id": "' + 'd' * 32 + '",\n    "startTime": "2026-10-02T03:00:00Z",\n    "rootEntry": {\n      "obj": "k' + 'c' * 32 + '"\n    }\n  }\n]\n')


@unittest.skipUnless(shutil.which('bash') and shutil.which('flock') and shutil.which('mkfifo'), 'needs bash, flock and mkfifo')
class RestoreLatest(unittest.TestCase):
    """storageforge-job restore-latest: the newest snapshot of the job's folder, whole, into an empty folder the restore test made."""
    spec, install, answer, sj = bj.Program.spec, bj.Program.install, bj.Program.answer, bj.Program.sj

    def setUp(self):
        bj.Program.setUp(self)
        for t in backuptools.TOOLS:
            (self.bin / t).write_text(WHOLE)
        self.scratch = self.tmp / 'scratch' / 'sf-restore-x'
        self.scratch.mkdir(parents=True, mode=0o700)

    def test_each_tool_restores_its_newest_snapshot_of_the_folder_and_the_restore_is_cleaned(self):
        for tool, listing, snap, when in (('restic', RESTIC_LIST, RESTIC_ID, '2026-10-02T03:00:00.5+00:00'),
                                          ('borg', BORG_LIST, 'sf-p1-s1.2026-10-02T03:00:00', '2026-10-02T03:00:00.000000'),
                                          ('kopia', KOPIA_LIST, 'k' + 'c' * 32, '2026-10-02T03:00:00Z')):
            with self.subTest(tool=tool):
                s = self.spec(tool)
                self.install(s)
                self.answer(tool, listing)
                (self.fake / f'out.{tool}').write_text(listing)
                r, calls = self.sj('restore-latest', 'p1-s1', str(self.scratch))
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(r.stdout.splitlines()[0], f'snapshot {snap} of {when}')
                last = calls[-1]['argv']
                self.assertEqual(last[0], tool)
                self.assertIn(snap if tool != 'borg' else f'::{snap}', last)
                got = Path(str(self.scratch) + s['src'])
                self.assertEqual(sorted(os.listdir(got)), ['a.jpg', 's'], 'the pipe is removed')
                self.assertFalse(os.stat(got / 's').st_mode & (stat.S_ISUID | stat.S_ISGID))
                self.assertIn('removed setuid/setgid from 1', r.stdout)
                shutil.rmtree(self.scratch)
                self.scratch.mkdir(mode=0o700)

    def test_it_never_restores_over_anything_or_inside_the_folder(self):
        s = self.spec()
        self.install(s)
        self.answer('restic', RESTIC_LIST)
        (self.scratch / 'there').write_text('x')
        inside = Path(s['src']) / 'scratch'
        inside.mkdir()
        for target in (str(self.scratch), str(inside), 'relative', str(self.tmp / 'nothere')):
            with self.subTest(target=target):
                r, calls = self.sj('restore-latest', 'p1-s1', target)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(calls, [])

    def test_no_snapshot_and_a_repository_that_does_not_open_fail(self):
        s = self.spec()
        self.install(s)
        self.answer('restic', '[]\n')
        r, _ = self.sj('restore-latest', 'p1-s1', str(self.scratch))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('no snapshot of job p1-s1', r.stderr)
        self.install(s, key=False)
        (self.etc / 'jobs' / 'p1-s1.repokey').unlink()
        r, calls = self.sj('restore-latest', 'p1-s1', str(self.scratch))
        self.assertEqual((r.returncode, calls), (3, []))


class Toolbox(bj.Base):
    def test_kopia_is_a_backup_tool_whose_entry_says_it_holds_credentials(self):
        self.assertIsInstance(tbadapters.ADAPTERS['kopia'], tbadapters_c.BackupTool)
        e = toolbox.find(self.conn, 'kopia')['entry']
        self.assertEqual(e['gui']['level'], 'full')
        self.assertIn('holds-credentials', [r['label'] for r in toolbox.risks(e)])
        self.assertIn('kopia', steps_restoretest.TOOLS)

    def test_a_backup_tools_panel_lists_the_hosts_backup_jobs_of_that_tool(self):
        p = self.save(step('restic'))
        jobs.deploy_items(self.db, self.conn, p, 'apply', None, 'test')
        jid = f'p{p["id"]}-s1'
        at = int(time.time())
        jobs.ingest(self.conn, {'run': str(uuid.uuid4()), 'job': jid, 'kind': 'run', 'start': at, 'end': at, 'rc': 2, 'message': 'repository locked'}, 'test')
        reading = {'toolbox': {'c': tbadapters_c.read_c(['v\trestic\trestic 0.16.4', 'v\tkopia\tkopia 0.19.0'])}}
        ctx = tbadapters.context(self.conn, 'nas01', reading)
        self.assertEqual([j['id'] for j in ctx['backup_jobs']], [jid])
        a = tbadapters.ADAPTERS['restic']
        st = a.status(reading, ctx, a.detect(reading, ctx))
        tiles = {t['label']: t for t in st['tiles']}
        self.assertEqual(tiles[f'Backup job {jid}']['level'], 'crit')
        self.assertIn('failed', tiles[f'Backup job {jid}']['value'])
        self.assertEqual([(j['id'], j['state']) for j in st['jobs']], [(jid, 'failed')])
        self.assertEqual(st['health'], 'down')
        k = tbadapters.ADAPTERS['kopia']
        self.assertEqual(k.status(reading, ctx, k.detect(reading, ctx))['jobs'], [], 'only the jobs of that tool')
        tbadapters.refresh(self.conn, 'nas01', reading)
        row = next(r for r in tbadapters.status_rows(self.conn, 'nas01') if r['tool'] == 'restic')
        self.assertEqual([j['id'] for j in row['jobs']], [jid], 'kept with the tiles for the panel')


@unittest.skipIf(dbfactory.PG, 'drives a SQLite file through --db; the functions it calls are tested on PostgreSQL above')
class Commands(bj.Base):
    """storageforge-index jobs: list, snapshots, found, import, take-over, give-back and restore-test, through the functions the web
    calls, with the same audit rows."""

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(['--db', str(self.tmp / 'index.db'), 'jobs', *args])
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def found(self):
        inv = json.loads(self.conn.scalar("SELECT inventory_json FROM hosts WHERE hostname = 'nas01'") or '{}')
        inv['backupjobs'] = [{'key': 'borgmatic:/etc/borgmatic/config.yaml', 'tool': 'borg', 'via': 'borgmatic', 'name': 'config.yaml',
                              'config': '/etc/borgmatic/config.yaml', 'repositories': ['/mnt/backup/borg'], 'sources': ['/srv/photos'],
                              'keep': {'daily': 7}, 'schedule': [], 'secrets': ['encryption_passphrase']}]
        self.conn.execute("UPDATE hosts SET inventory_json = :i WHERE hostname = 'nas01'", {'i': json.dumps(inv)})

    def test_list_found_and_import(self):
        p = self.save(step())
        jobs.deploy_items(self.db, self.conn, p, 'apply', None, 'test')
        code, out, _ = self.cli('list', '--host', 'nas01')
        self.assertEqual(code, 0)
        self.assertIn(f'p{p["id"]}-s1', out)
        self.assertIn('restic', out)
        code, out, _ = self.cli('list', '--format', 'json')
        self.assertEqual(json.loads(out)[0]['id'], f'p{p["id"]}-s1')
        self.found()
        code, out, _ = self.cli('found', '--host', 'nas01')
        self.assertEqual(code, 0)
        self.assertIn('borgmatic:/etc/borgmatic/config.yaml', out)
        code, out, err = self.cli('import', 'nas01', 'borgmatic:/etc/borgmatic/config.yaml')
        self.assertEqual(code, 0, err)
        jid = out.split()[-1]
        self.assertTrue(jid.startswith('x-bk-'), out)
        audit = self.conn.all("SELECT actor, detail_json FROM audit_log WHERE action = 'deploy.job-import'")
        self.assertEqual(len(audit), 1)
        self.assertTrue(audit[0][0].startswith('cli:'))
        code, out, _ = self.cli('found')
        self.assertIn(jid, out)

    def test_take_over_and_give_back(self):
        self.found()
        self.cli('import', 'nas01', 'borgmatic:/etc/borgmatic/config.yaml')
        jid = self.conn.scalar("SELECT job_id FROM jobs WHERE job_id LIKE 'x-bk-%'")
        code, out, err = self.cli('take-over', jid, '--key-secret', 'RESTIC-PHOTOS')
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r'Moves plan #\d+')
        self.assertEqual(len(self.conn.all("SELECT 1 FROM audit_log WHERE action = 'deploy.job-take-over'")), 1)
        code, out, err = self.cli('give-back', jid)
        self.assertEqual(code, 1, 'nothing was taken over from a config without a cron line or timer')
        self.assertIn('nothing to give back', err)
        with mock.patch('storageforge_index.backtakeover.give_back', return_value={'status': 'ok', 'output': '', 'note': 'runs again'}) as gb:
            code, out, err = self.cli('give-back', jid)
        self.assertEqual((code, out.strip()), (0, 'runs again'), err)
        self.assertEqual(gb.call_args.args[2:], (jid, gb.call_args.args[3]))
        self.assertTrue(gb.call_args.args[3].startswith('cli:'))
        self.assertEqual(len(self.conn.all("SELECT 1 FROM audit_log WHERE action = 'deploy.job-give-back'")), 1)

    def test_snapshots_and_a_restore_test(self):
        p = self.save(step())
        jobs.deploy_items(self.db, self.conn, p, 'apply', None, 'test')
        jid = f'p{p["id"]}-s1'
        with mock.patch.object(deploy, 'run', return_value={'status': 'ok', 'output': RESTIC_LIST}):
            code, out, err = self.cli('snapshots', jid)
        self.assertEqual(code, 0, err)
        self.assertLess(out.index('3f2a9c1e'), out.index('11111111'), 'newest first')
        code, out, err = self.cli('restore-test', jid, '--scratch', '/srv/restore-test')
        self.assertEqual(code, 0, err)
        pid = int(re.search(r'change plan #(\d+)', out)[1])
        self.assertEqual(changes.get_plan(self.conn, pid)['tasks'][0]['params']['job'], jid)
        self.assertEqual(len(self.conn.all("SELECT 1 FROM audit_log WHERE action = 'deploy.job-restore-test'")), 1)
        code, _, err = self.cli('give-back', jid)
        self.assertEqual(code, 1)
        self.assertIn('nothing to give back', err)


if __name__ == '__main__':
    unittest.main()
