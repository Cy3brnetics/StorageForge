"""Backup jobs deployed and run, the local kind end to end (design 2026-11-27-backup-tools-design, BK-05): a backup step becomes a job
(jobs.specs, its conf and its units), the jobs deploy brings the repository key from the vault on the signed runner's stdin into a
root-only file and makes the repository once, never over one, and storageforge-job runs the backup, the retention, the check, the dry
run and the job test with stand-in restic, Borg and Kopia. Retention needs deploy.destructive to deploy, a backup job turns stale as a
mirror does, and the key's value is in no plan, conf, script, row or output. Plans without a backup step deploy byte for byte as before."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock
from signin import sign_in

try:
    import dbfactory
    from test_backup_step import _host, _mount, plan, step
    from test_backuptools import STAND_IN
except ImportError:
    from tests import dbfactory
    from tests.test_backup_step import _host, _mount, plan, step
    from tests.test_backuptools import STAND_IN

from storageforge_index import alerts, backuptools, deploy, jobs, jobscript, moves, readings, secretstore, server, users, vault

GiB = 1 << 30
KEY = 'k3y-0f-the-rep0-NEVER-a-word'
VAULT_SECRET = 'v' * 48
PW = 'a long enough password'


class Base(unittest.TestCase):
    """nas01 holds /srv/photos and a second disk at /mnt/backup, with restic, Borg and Kopia read in its last infrastructure reading,
    and a vault holding the repository key."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-bk05-'))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.db = dbfactory.make(self, self.tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        p = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': VAULT_SECRET})
        p.start()
        self.addCleanup(p.stop)
        c = self.conn
        self.nas = _host(c, 'nas01', '10.0.0.5')
        _mount(c, self.nas, '/', 100 * GiB, 10 * GiB)
        _mount(c, self.nas, '/srv', 100 * GiB, 60 * GiB, 'indexed')
        _mount(c, self.nas, '/mnt/backup', 400 * GiB, 10 * GiB)
        readings.save(c, 'nas01', 'infra', 1700000000, 'test', {'toolbox': {'c': {'versions': {
            'restic': 'restic 0.16.4 compiled with go1.22.2 on linux/amd64', 'borg': 'borg 1.2.8', 'kopia': backuptools.kopia_pin()},
            'units': {}, 'restore_tests': [], 'seal': None}}})
        vault.Vault(self.db, c, VAULT_SECRET.encode()).init()
        self.v = vault.Vault(self.db, c).unlock()
        self.addCleanup(self.v.close)
        self.v.store_credential('RESTIC-PHOTOS', 'secret', KEY, made={'origin': 'given'})

    def save(self, *steps, name=None):
        self.saved = getattr(self, 'saved', 0) + 1
        pid = moves.save_plan(self.conn, plan(*steps, name=name or f'Photos {self.saved}'), 'test')
        return moves.get_plan(self.conn, pid)

    def specs(self, *steps):
        return jobs.specs(self.conn, self.save(*steps))

    def everywhere(self, value: str) -> list[str]:
        """Every row of every table that holds value, as the secret store's tests search."""
        if self.db.dialect == 'sqlite':
            tables = [r[0] for r in self.conn.all("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")]
        else:
            tables = [r[0] for r in self.conn.all("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")]
        hits = []
        for t in tables:
            for row in self.conn.all(f'SELECT * FROM {t}'):
                if any(value in (bytes(x).decode('latin-1') if isinstance(x, (bytes, bytearray, memoryview)) else str(x)) for x in row if x is not None):
                    hits.append(t)
        return hits


class Specs(Base):
    def test_a_local_backup_step_becomes_a_job_on_the_host_that_holds_the_folder(self):
        sp = self.specs({**step(schedule='Sun *-*-* 03:00:00', check='monthly', check_data=5), 'excludes': ['*.tmp']})[0]
        pid = sp['plan_id']
        self.assertEqual((sp['id'], sp['method'], sp['runner'], sp['source'], sp['local']), (f'p{pid}-s1', 'backup', 'nas01', 'nas01', True))
        self.assertEqual((sp['src'], sp['dst'], sp['dst_mount']), ('/srv/photos', '/mnt/backup/photos', '/mnt/backup'))
        self.assertEqual((sp['schedule'], sp['verify']), ('Sun *-*-* 03:00:00', 'monthly'))
        self.assertEqual(sp['name'], 'backup nas01:/srv/photos -> restic nas01:/mnt/backup/photos')
        bk = sp['backup']
        self.assertEqual((bk['id'], bk['tool'], bk['kind'], bk['src'], bk['repo'], bk['host'], bk['key_secret'], bk['check_data']),
                         (sp['id'], 'restic', 'local', '/srv/photos', '/mnt/backup/photos', 'nas01', 'RESTIC-PHOTOS', 5))
        self.assertEqual(bk['keep'], {'last': 0, 'hourly': 0, 'daily': 7, 'weekly': 4, 'monthly': 12, 'yearly': 0})
        self.assertEqual(bk['excludes'], ['*.tmp'])
        self.assertIsNone(self.specs(step(check='none'))[0]['verify'])

    def test_no_kind_is_refused_at_deploy_any_more(self):
        """BK-09 built the last one, a key released at each run (test_backup_runmode)."""
        self.assertEqual(self.specs(step(key_mode='run', schedule='30 2 * * *'))[0]['backup']['key_mode'], 'run')

    def test_the_conf_holds_the_backup_keys_and_names_the_vault_secret_only(self):
        sp = self.specs(step(keep={'daily': 7}, compression='max'))[0]
        conf = jobs.conf_text(sp, 'https://sf.example')
        for line in ('METHOD=backup', 'TOOL=restic', 'REPO_KIND=local', 'REPO=/mnt/backup/photos', 'KEY_NAME=RESTIC-PHOTOS', 'KEEP_DAILY=7',
                     'KEEP_WEEKLY=0', 'PRUNE=with-retention', 'COMPRESSION=max', 'KEY_MODE=file', 'BK_HOST=nas01', 'SRC=/srv/photos',
                     'DST_MOUNT=/mnt/backup', 'KOPIA_STORAGE=()'):
            self.assertIn(line + '\n', conf)
        self.assertNotIn(KEY, conf)
        self.assertEqual(subprocess.run(['bash', '-n'], input=conf, text=True, capture_output=True).returncode, 0)

    def test_units_run_on_the_schedule_and_check_on_the_checks(self):
        sp = self.specs(step(schedule='daily', check='weekly'))[0]
        files, timers = jobs.units(sp)
        jid = sp['id']
        self.assertEqual(timers, [f'sf-job-{jid}.timer', f'sf-job-{jid}-verify.timer'])
        self.assertIn(f'ExecStart=/usr/local/sbin/storageforge-job run {jid}\n', files[f'sf-job-{jid}.service'])
        self.assertIn('RequiresMountsFor=/mnt/backup\n', files[f'sf-job-{jid}.service'])
        self.assertIn('OnCalendar=daily\n', files[f'sf-job-{jid}.timer'])
        self.assertIn('restic check of the repository', files[f'sf-job-{jid}-verify.service'])
        self.assertIn(f'OnCalendar={jobs.VERIFY_CAL["weekly"]}\n', files[f'sf-job-{jid}-verify.timer'])
        none = self.specs(step(check='none'))[0]
        files, timers = jobs.units(none)
        self.assertEqual(timers, [f'sf-job-{none["id"]}.timer'])
        self.assertIn(f'sf-job-{none["id"]}-verify.service', files, 'a check can still be started by hand')

    def test_a_backup_job_is_scheduled_so_it_turns_stale(self):
        self.assertIn('backup', jobs.SCHEDULED)


class Deploy(Base):
    def items(self, mode, *steps):
        p = self.save(*steps)
        return p, jobs.deploy_items(self.db, self.conn, p, mode, 'https://sf.example', 'test')

    def test_a_report_brings_no_secret_and_says_what_an_apply_would_do(self):
        p, items = self.items('report', step())
        self.assertEqual([(it['host'], it['args'], 'data' in it) for it in items], [('nas01', [], False)])
        text = items[0]['script']
        jid = f'p{p["id"]}-s1'
        self.assertIn('need restic ', text)
        self.assertIn(f'/etc/storageforge/jobs/{jid}.repokey', text)
        self.assertIn('would create a restic repository at /mnt/backup/photos', text)
        self.assertIn('retention is deleting', text)
        self.assertIn('an apply removes its copy under /run/storageforge/secrets once the key is in ' + f'/etc/storageforge/jobs/{jid}.repokey', text)
        self.assertNotIn('\nbk_keys_drop\n', text, 'a report removes nothing')
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0, text[-2000:])
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM jobs'), 0, 'a report stores nothing')

    def test_an_apply_streams_the_key_on_stdin_and_records_it_as_a_repository_key(self):
        p, items = self.items('apply', step())
        jid = f'p{p["id"]}-s1'
        runner = next(it for it in items if it['kind'] == 'jobs')
        self.assertEqual(runner['args'], ['--apply', '--secrets-stdin'])
        data = b''.join(runner['data'])
        self.assertTrue(data.startswith(b'SF-SECRETS 1\n'))
        self.assertIn(b'RESTIC-PHOTOS ' + base64.b64encode((KEY + '\n').encode()) + b'\n', data)
        self.assertEqual(self.conn.one("SELECT step, how FROM secret_deliveries WHERE name = 'RESTIC-PHOTOS' AND host = 'nas01'"),
                         {'step': 'backup', 'how': 'plan-repokey'})
        rp = secretstore.rotate_plan(self.conn, 'RESTIC-PHOTOS')
        self.assertEqual([(h['host'], h['sends']) for h in rp['hosts']], [('nas01', False)])
        self.assertIn('restic key passwd', rp['hosts'][0]['why'])
        test = next(it for it in items if it['kind'] == 'job-test')
        self.assertIn(f'/usr/local/sbin/storageforge-job test {jid} || rc=1\n', test['script'])
        text = runner['script']
        self.assertIn('sf_secrets_in', text)
        self.assertIn(f'bk_key_in RESTIC-PHOTOS /etc/storageforge/jobs/{jid}.repokey', text)
        self.assertIn(f'"$SELF_BIN" init {jid}', text)
        self.assertLess(text.index(f'bk_key_in RESTIC-PHOTOS'), text.index('\nbk_keys_drop\n'), 'the /run copy goes after the copy into the job file')
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0)
        spec = json.loads(self.conn.scalar('SELECT spec_json FROM jobs WHERE job_id = :j', {'j': jid}))
        self.assertEqual(spec['backup']['key_secret'], 'RESTIC-PHOTOS')
        for where in (text, json.dumps(p), json.dumps(spec), test['script']):
            self.assertNotIn(KEY, where)
        self.assertEqual(self.everywhere(KEY), [], 'the value is sealed in the vault, and nowhere else in the database')

    def test_two_jobs_of_one_key_on_one_host_release_it_once(self):
        _, items = self.items('apply', step(), {**step(), 'src': {'host': 'nas01', 'path': '/srv/music'}, 'dst': {'host': 'nas01', 'path': '/mnt/backup/music'}})
        data = b''.join(next(it for it in items if it['kind'] == 'jobs')['data'])
        self.assertEqual(data.count(b'RESTIC-PHOTOS '), 1)

    def test_a_refused_release_says_why_on_the_host(self):
        self.v.store_credential('RESTIC-PHOTOS', 'secret', KEY, made={'origin': 'given'}, policy={'steps': ['tailscale'], 'hosts': [], 'platforms': [], 'sensitive': False})
        _, items = self.items('apply', step())
        data = b''.join(next(it for it in items if it['kind'] == 'jobs')['data'])
        self.assertIn(b'REFUSED RESTIC-PHOTOS ', data)
        self.assertNotIn(KEY.encode(), data)
        self.assertNotIn(base64.b64encode((KEY + '\n').encode()), data)

    def test_a_removed_backup_job_takes_its_key_file_and_caches_and_never_the_repository(self):
        p, _ = self.items('apply', step())
        deploy.mark_deployed(self.conn, 'nas01', 'jobs', f'p{p["id"]}', 'x', {}, 'test')     # what the apply's hook leaves
        _, items = self.items_of({**p, 'steps': []}, 'apply')
        text = items[0]['script']
        for f in ('.repokey', '.env', '.gcs.json', '.rclone.conf'):
            self.assertIn(f'"${{f%.conf}}{f}"', text)
        self.assertIn('"${f%.conf}.kopia"', text)
        self.assertNotIn('/mnt/backup/photos', text)
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0)

    def items_of(self, p, mode):
        return p, jobs.deploy_items(self.db, self.conn, p, mode, 'https://sf.example', 'test')


def _old_spec(m, local=False, **kw):
    s = {'id': f'p7-{m}', 'plan_id': 7, 'step': m, 'method': m, 'name': f'{m} a:/srv/a -> b:/srv/b', 'runner': 'b', 'source': 'b' if local else 'a',
         'local': local, 'src_host': '10.0.0.1', 'src_port': 22, 'src': '/srv/a', 'dst': '/srv/b', 'dst_mount': '/srv', 'flags': 'delete',
         'excludes': ['*.tmp'], 'schedule': 'daily' if m in ('mirror', 'rsnapshot', 'git') else None, 'window': '', 'bw_day': None,
         'bw_night': None, 'night': '', 'pre': ['echo hi'], 'post': [], 'snapshot': False, 'verify': 'weekly', 'keep': 'daily=3',
         'lowest': 'daily', 'paused': False, 'routes': [], 'dedup': False, 'hash': 'sha256', 'transport': 'rsync', 'preflight': False,
         'reserve_gb': 1, 'extent_dedup': None, 'hostkey': ''}
    s.update(kw)
    return s


class OldPlans(unittest.TestCase):
    """A plan without a backup step deploys the same host scripts, confs and units across non-backup edits, apart from the date line
    and the bigger storageforge-job (the hashes reflect 1a2cdee, which added INDEXED_BYTES and live-status helpers, with the date and
    heredoc tags fixed). The host scripts' hashes changed again with pqssh: the shared helpers gained sf_kex_opt and sf_kex_for (pqpolicy.SHELL_FN),
    nothing else. They changed once more with fixsshsites, with the confs: SHELL_FN gained sf_kex_mode (a prefer ends at its until), and
    every conf now says its key exchange, strict too (SRC_KEX, COMP_KEX, REPO_KEX and their _UNTIL lines), as storageforge-job runs a
    conf with none of them strict and says it is from before the policy. And the helpers gained other_conf, which writes another plan's
    conf and keeps the job records on the host true. Then want_file noted the sum of the storageforge-job it brings, and the end of an
    applied run gives it to the other plans' records once the program holds it (JOBBIN_RECORDS), nothing else."""

    def test_host_scripts_confs_and_units_are_as_before(self):
        specs = [_old_spec('copy'), _old_spec('mirror'), _old_spec('rsnapshot'), _old_spec('git', verify=None), _old_spec('copy', local=True)]
        got = {}
        with mock.patch.object(jobs, 'now_text', lambda: 'DATE'):
            for mode, sec in (('report', None), ('apply', {s['id']: {'token': 'T', 'key': 'K\n', 'pub': 'ssh-ed25519 AAAA'} for s in specs})):
                for host in ('a', 'b'):
                    text = jobs.host_script({'id': 7, 'name': 'old'}, host, [s for s in specs if s['runner'] == host],
                                            [s for s in specs if s['source'] == host], 'https://sf.example', sec)
                    i = text.find(jobscript.JOB_SCRIPT)
                    self.assertGreaterEqual(i, 0)
                    text = re.sub(r'SF_[0-9A-F]{12}X?', 'SF_TAG', text[:i] + '<JOB_SCRIPT>' + text[i + len(jobscript.JOB_SCRIPT):])
                    got[f'{mode}-{host}'] = hashlib.sha256(text.encode()).hexdigest()
        for s in specs:
            got['conf-' + s['id'] + str(s['local'])] = hashlib.sha256(jobs.conf_text(s, 'https://sf').encode()).hexdigest()
            got['units-' + s['id'] + str(s['local'])] = hashlib.sha256(json.dumps(jobs.units(s), sort_keys=True).encode()).hexdigest()
        self.assertEqual(got, OLD_HASHES)


OLD_HASHES = {
    "apply-a": "cc277f5c9d1941370379cb48c70a3c58b69f09d255d034e7baeb5fa24a089097",
    "apply-b": "c26ff22ea90593c00124302740c294d41a92525f87968d584f4817f4966d7039",
    "conf-p7-copyFalse": "64a91009a6d9dbf9704b742fea89b296973d512a59696464725e068319ff9636",
    "conf-p7-copyTrue": "e5dd883b87c8eda260c8f5d75c0eec8c777791c0da8ea5900a6f2895a2c90b18",
    "conf-p7-gitFalse": "5867ee556caf96bb76b59badf9f7e8c86bd83957e1a56113fa5a2e8844544aa7",
    "conf-p7-mirrorFalse": "e754a5d79c4b6f78628aac1893e284912f0fc2b801550e9ae9888877d5a47f40",
    "conf-p7-rsnapshotFalse": "d758332f4ea82c47eecda959a9bf2410b185e9b9cd2ed0b2bd0d7d55294c65ad",
    "report-a": "1d0e7cef08194b4264fdbac0e0dc73b9f765828ef5ec525b488987e0bcdbf4b0",
    "report-b": "62aa2d55854fb353a9031e1d772c1ed32b219ad93692e8486602a6e8d8e0b6c6",
    "units-p7-copyFalse": "945efb43164880fcfb6d5ace01fa02d3b26e982379494e1821dcad7ff806161b",
    "units-p7-copyTrue": "945efb43164880fcfb6d5ace01fa02d3b26e982379494e1821dcad7ff806161b",
    "units-p7-gitFalse": "eae3f444f34748548e7910343d0f08a23446998dc45ac3267cd668d8ca1d8a0c",
    "units-p7-mirrorFalse": "f6e6efab406943bb01fd3994c64f38d2bd359abcf366afee7fe8c830e3296f13",
    "units-p7-rsnapshotFalse": "236c0180f5887a15b79efbfc67211b179107f9d244172280f813e008627d9740",
}


class Retention(Base):
    """Deploying a plan whose backup step deletes snapshots by its retention takes deploy.destructive; one that keeps every snapshot does not."""

    def test_the_plan_says_whether_its_retention_deletes(self):
        self.assertTrue(moves.retention_deletes(plan(step())))
        self.assertFalse(moves.retention_deletes(plan(step(keep={}))))
        self.assertFalse(moves.retention_deletes(plan({'method': 'rsnapshot', 'src': {'host': 'a', 'path': '/a'}, 'dst': {'host': 'b', 'path': '/b'}})))

    def client(self, role):
        users.create(self.conn, role, PW, role)
        web = server.create_app(server.App(self.db), 's' * 48)
        c = web.test_client()
        self.assertEqual(sign_in(c, role).status_code, 200)
        return c

    def test_deploying_retention_takes_deploy_destructive(self):
        users.save_role(self.conn, 'deployer', 'test', ['plans.view', 'deploy.view', 'deploy.report', 'deploy.apply', 'hosts.view'], 'test', True)
        deletes, keeps = self.save(step()), self.save(step(keep={}), name='keeps')
        c = self.client('deployer')
        r = c.post('/api/deploy/start', json={'kind': 'jobs', 'ref': deletes['id'], 'mode': 'apply'})
        self.assertEqual(r.status_code, 403, r.get_json())
        r = c.post('/api/deploy/start', json={'kind': 'jobs', 'ref': deletes['id'], 'mode': 'report'})
        self.assertNotEqual(r.status_code, 403, 'a dry run deletes nothing')
        r = c.post('/api/deploy/start', json={'kind': 'jobs', 'ref': keeps['id'], 'mode': 'apply'})
        self.assertNotEqual(r.status_code, 403, r.get_json())
        r = c.post('/api/deploy/start', json={'kind': 'jobs', 'ref': deletes['id'], 'mode': 'apply', 'remove': True})
        self.assertNotEqual(r.status_code, 403, 'taking the jobs off deletes no snapshot')


class Stale(Base):
    def test_a_backup_job_that_has_not_run_for_two_periods_is_stale_and_alerts(self):
        p = self.save(step(schedule='daily'))
        jobs.deploy_items(self.db, self.conn, p, 'apply', None, 'test')
        jid = f'p{p["id"]}-s1'
        now = time.time()
        self.conn.execute('UPDATE jobs SET deployed_at = :t WHERE job_id = :j', {'t': int(now - 5 * 86400), 'j': jid})
        jobs.ingest(self.conn, {'run': str(uuid.uuid4()), 'job': jid, 'kind': 'run', 'start': int(now - 4 * 86400), 'end': int(now - 4 * 86400), 'rc': 0}, 'test')
        row = next(j for j in jobs.overview(self.conn, now) if j['id'] == jid)
        self.assertEqual((row['state'], row['period']), ('stale', 86400))
        self.assertEqual(alerts._job_problems(self.conn)[f'job-stale:{jid}'][0], 'job-stale')


S3_ID, S3_KEY = 'AKIA-ID-never-a-word', 's3-SECRET-never-a-word'
GCS_JSON = '{"type":"service_account","private_key":"gcs-PRIVATE-never-a-word"}'
RCLONE_LINES = '[whatever]\ntype = s3\naccess_key_id = rc-ID\nsecret_access_key = rc-SECRET-never-a-word'


class Backend(Base):
    """BK-06: a backup step into a storage service. restic's and Kopia's backends, the credential names each allows, and the credentials
    brought from the vault on the runner's stdin into the job's own root-only files (the env file, the GCS and rclone files), named and
    never shown; Borg refused."""

    def setUp(self):
        super().setUp()
        for name, value in (('S3-ID', S3_ID), ('S3-KEY', S3_KEY), ('GCS-JSON', GCS_JSON)):
            self.v.store_credential(name, 'secret', value, made={'origin': 'given'})
        self.v.store_credential('RCLONE-CONF', 'secret', RCLONE_LINES, made={'origin': 'given'})

    def items(self, mode, *steps):
        p = self.save(*steps)
        return p, jobs.deploy_items(self.db, self.conn, p, mode, 'https://sf.example', 'test')

    def test_a_backend_step_becomes_a_job_whose_conf_names_the_backend_and_the_secrets_only(self):
        sp = self.specs(step('restic', 'backend'))[0]
        jid = sp['id']
        self.assertEqual((sp['runner'], sp['source'], sp['local'], sp['dst'], sp['dst_mount']), ('nas01', 'nas01', True, '', '/'))
        self.assertEqual(sp['name'], 'backup nas01:/srv/photos -> restic s3:s3.example.com/photos/nas01')
        bk = sp['backup']
        self.assertEqual((bk['kind'], bk['backend'], bk['where']), ('backend', 's3', 's3.example.com/photos/nas01'))
        self.assertEqual(bk['credentials'], [{'env': 'AWS_ACCESS_KEY_ID', 'secret': 'S3-ID'}, {'env': 'AWS_SECRET_ACCESS_KEY', 'secret': 'S3-KEY'}])
        conf = jobs.conf_text(sp, None)
        for line in ('REPO_KIND=backend', 'BACKEND=s3', 'REPO=s3:s3.example.com/photos/nas01', "DST=''", 'DST_MOUNT=/'):
            self.assertIn(line + '\n', conf)
        files, _ = jobs.units(sp)
        self.assertNotIn('RequiresMountsFor', files[f'sf-job-{jid}.service'])
        kopia = self.specs(step('kopia', 'backend', backend='b2', backend_where='photos:nas01',
                                credentials=[{'env': 'B2_KEY_ID', 'secret': 'S3-ID'}, {'env': 'B2_KEY', 'secret': 'S3-KEY'}]))[0]
        self.assertIn("KOPIA_STORAGE=(b2 --bucket=photos --prefix=nas01/)\n", jobs.conf_text(kopia, None))
        for value in (S3_ID, S3_KEY):
            self.assertNotIn(value, conf + json.dumps(sp) + jobs.conf_text(kopia, None))

    def test_borg_cannot_use_a_backend(self):
        with self.assertRaises(ValueError) as cm:
            self.specs(step('borg', 'backend'))
        self.assertIn(backuptools.BORG_BACKEND, str(cm.exception))

    def test_a_credential_off_the_backends_list_is_refused(self):
        for env in ('LD_PRELOAD', 'PATH', 'BORG_RSH', 'B2_KEY'):
            with self.subTest(env), self.assertRaises(ValueError) as cm:
                self.specs(step('restic', 'backend', credentials=[{'env': env, 'secret': 'S3-ID'}]))
            self.assertIn('is not a credential restic takes for s3', str(cm.exception))

    def test_a_report_says_which_files_an_apply_writes_and_brings_nothing(self):
        p, items = self.items('report', step('restic', 'backend'))
        jid = f'p{p["id"]}-s1'
        self.assertEqual([(it['host'], it['args'], 'data' in it) for it in items], [('nas01', [], False)])
        text = items[0]['script']
        self.assertIn(f'would write /etc/storageforge/jobs/{jid}.env from the vault secrets S3-ID and S3-KEY (AWS_ACCESS_KEY_ID and '
                      'AWS_SECRET_ACCESS_KEY), root only', text)
        self.assertIn('would create a restic repository at s3:s3.example.com/photos/nas01', text)
        self.assertIn('an apply removes the copies of its credentials under /run/storageforge/secrets', text)
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0, text[-2000:])

    def test_an_apply_streams_the_credentials_and_records_them_as_rotatable(self):
        p, items = self.items('apply', step('restic', 'backend'))
        jid = f'p{p["id"]}-s1'
        runner = next(it for it in items if it['kind'] == 'jobs')
        self.assertEqual(runner['args'], ['--apply', '--secrets-stdin'])
        data = b''.join(runner['data'])
        for name, value in (('RESTIC-PHOTOS', KEY), ('S3-ID', S3_ID), ('S3-KEY', S3_KEY)):
            self.assertIn(name.encode() + b' ' + base64.b64encode((value + '\n').encode()) + b'\n', data)
        got = {r[0]: (r[1], r[2]) for r in self.conn.all("SELECT name, step, how FROM secret_deliveries WHERE host = 'nas01'")}
        self.assertEqual(got, {'RESTIC-PHOTOS': ('backup', 'plan-repokey'), 'S3-ID': ('backup', 'plan'), 'S3-KEY': ('backup', 'plan')})
        self.assertEqual([h['sends'] for h in secretstore.rotate_plan(self.conn, 'S3-KEY')['hosts']], [True], 'a credential can be rotated')
        text = runner['script']
        self.assertIn(f'bk_creds_in /etc/storageforge/jobs/{jid}.env AWS_ACCESS_KEY_ID S3-ID AWS_SECRET_ACCESS_KEY S3-KEY || bk_ok=0', text)
        self.assertLess(text.index('bk_creds_in'), text.index(f'"$SELF_BIN" init {jid}'))
        self.assertLess(text.index('bk_creds_in'), text.index('\nbk_keys_drop\n'))
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0)
        spec = self.conn.scalar('SELECT spec_json FROM jobs WHERE job_id = :j', {'j': jid})
        test = next(it for it in items if it['kind'] == 'job-test')
        for value in (KEY, S3_ID, S3_KEY):
            for where in (text, json.dumps(p), spec, test['script']):
                self.assertNotIn(value, where)
            self.assertEqual(self.everywhere(value), [], 'sealed in the vault, and nowhere else in the database')

    def test_gcs_and_rclone_credentials_are_files_and_rclone_is_installed(self):
        _, items = self.items('apply', step('restic', 'backend', backend='gs', backend_where='photos:nas01',
                                            credentials=[{'env': 'GOOGLE_APPLICATION_CREDENTIALS', 'secret': 'GCS-JSON'}]))
        text = next(it for it in items if it['kind'] == 'jobs')['script']
        self.assertRegex(text, r'bk_cred_file GCS-JSON /etc/storageforge/jobs/p\d+-s1\.gcs\.json GOOGLE_APPLICATION_CREDENTIALS \|\| bk_ok=0')
        self.assertNotIn('bk_creds_in /etc', text, 'no env file for a credential that is a file')
        self.assertNotIn('need_cmd rclone', text)
        _, items = self.items('apply', step('kopia', 'backend', backend='rclone', backend_where='gdrive:backup/nas01',
                                            credentials=[{'env': 'RCLONE_CONFIG_SECRET', 'secret': 'RCLONE-CONF'}]))
        text = next(it for it in items if it['kind'] == 'jobs')['script']
        self.assertRegex(text, r'bk_cred_file RCLONE-CONF /etc/storageforge/jobs/p\d+-s1\.rclone\.conf RCLONE_CONFIG_SECRET gdrive \|\| bk_ok=0')
        self.assertIn('need_cmd rclone', text, 'restic and Kopia start rclone on the runner')
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0)
        data = b''.join(next(it for it in items if it['kind'] == 'jobs')['data'])
        self.assertIn(b'RCLONE-CONF ' + base64.b64encode((RCLONE_LINES + '\n').encode()), data)

    def test_a_job_that_no_longer_takes_credentials_loses_their_files(self):
        _, items = self.items('apply', step())
        text = next(it for it in items if it['kind'] == 'jobs')['script']
        self.assertRegex(text, r'bk_cred_gone /etc/storageforge/jobs/p\d+-s1\.env /etc/storageforge/jobs/p\d+-s1\.gcs\.json '
                               r'/etc/storageforge/jobs/p\d+-s1\.rclone\.conf\n')

    def test_a_refused_credential_says_why_and_shows_nothing(self):
        self.v.store_credential('S3-KEY', 'secret', S3_KEY, made={'origin': 'given'},
                                policy={'steps': ['tailscale'], 'hosts': [], 'platforms': [], 'sensitive': False})
        _, items = self.items('apply', step('restic', 'backend'))
        data = b''.join(next(it for it in items if it['kind'] == 'jobs')['data'])
        self.assertIn(b'REFUSED S3-KEY ', data)
        self.assertNotIn(base64.b64encode((S3_KEY + '\n').encode()), data)

    def test_the_check_says_the_deploy_installs_rclone_for_an_rclone_backend(self):
        s = step('restic', 'backend', backend='rclone', backend_where='gdrive:backup', credentials=[{'env': 'RCLONE_CONFIG_SECRET', 'secret': 'RCLONE-CONF'}])
        got = moves.check(self.conn, moves.normalize(plan(s, name='p')))
        texts = [it['text'] for it in got['steps'][0]['items']]
        self.assertTrue(any('rclone' in t and 'nas01' in t for t in texts), texts)


class Reload(Base):
    """BK-07: rotating a vault secret that a backup job holds as a storage credential. The deploy removed its copy under /run, so the
    stage phase stages it for the job anyway, the commit puts it there, and a third phase, reload-secrets, copies it into the job's own
    files (its line of the env file, or the GCS or rclone file) and removes the /run copy again. deploy.run is replaced by bash running
    each signed script against folders standing in for /run/storageforge/secrets and /etc/storageforge/jobs on the host."""

    def setUp(self):
        super().setUp()
        for name, value in (('S3-ID', S3_ID), ('S3-KEY', S3_KEY), ('GCS-JSON', GCS_JSON)):
            self.v.store_credential(name, 'secret', value, made={'origin': 'given'})
        self.run_dir, self.jobs_dir = self.tmp / 'run', self.tmp / 'etc-jobs'
        self.run_dir.mkdir()
        self.jobs_dir.mkdir()
        self.runs, self.outputs, self.fail_on = [], [], set()
        for name, fn in (('ready', lambda conn, h: True), ('canonical', lambda conn, h: h), ('run', self.fake_run)):
            p = mock.patch.object(deploy, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def fake_run(self, db, host, script, args=(), *, kind, ref=None, mode='report', actor=None, data=None, timeout=1800, **kw):
        stdin = b''.join(data) if data and not isinstance(data, bytes) else (data or b'')
        self.runs.append((host, list(args)))
        if (host, args[1]) in self.fail_on:
            return {'status': 'failed', 'output': 'ssh: connect to host refused\n', 'run_id': len(self.runs)}
        script = script.replace('/etc/storageforge/jobs/', f'{self.jobs_dir}/')
        self.assertEqual(subprocess.run(['bash', '-n'], input=script, text=True, capture_output=True).returncode, 0, script[-2000:])
        p = subprocess.run(['bash', '-c', script, 'storageforge-run', *args], input=stdin, capture_output=True, timeout=30,
                           env={**os.environ, 'SF_SECRET_DIR': str(self.run_dir)})
        out = (p.stdout + p.stderr).decode()
        self.outputs.append(out)
        return {'status': 'ok' if p.returncode == 0 else 'failed', 'output': out, 'run_id': len(self.runs)}

    def deploy(self, *steps):
        """An apply as far as the controller goes: the job's row, and the deliveries its stream records. The host side is the files the
        deploy script leaves: the job's files written, the copies under /run removed."""
        p = self.save(*steps)
        with mock.patch.object(deploy, 'run', side_effect=AssertionError('the deploy itself is not run here')):
            items = jobs.deploy_items(self.db, self.conn, p, 'apply', 'https://sf.example', 'test')
        b''.join(next(it for it in items if it['kind'] == 'jobs')['data'])
        return f'p{p["id"]}-s1'

    def test_the_dry_run_names_the_jobs_that_take_the_new_value(self):
        jid = self.deploy(step('restic', 'backend'))
        plan = secretstore.rotate_plan(self.conn, 'S3-KEY')
        self.assertEqual(plan['blocked'], [])
        self.assertEqual([(h['host'], h['sends'], h['reloads']) for h in plan['hosts']], [('nas01', True, [jid])])
        self.assertTrue(secretstore.rotate_plan(self.conn, 'RESTIC-PHOTOS')['blocked'], 'the repository key is still never rotated')
        self.assertEqual(self.runs, [])

    def test_a_rotated_credential_reaches_its_line_of_the_env_file_and_leaves_run(self):
        jid = self.deploy(step('restic', 'backend'))
        env = self.jobs_dir / f'{jid}.env'
        env.write_text(f'AWS_ACCESS_KEY_ID={S3_ID}\nAWS_SECRET_ACCESS_KEY={S3_KEY}\n')
        env.chmod(0o600)
        new = 's3-NEW-secret-never-a-word'
        got = secretstore.rotate(self.db, self.conn, self.v, 'S3-KEY', 'gabe', new)
        self.assertTrue(got['rotated'], got)
        self.assertEqual(got['why'], '')
        self.assertEqual([a[1:] for _, a in self.runs], [['stage', 'held'], ['commit'], ['reload-secrets', 'drop']])
        self.assertEqual([(r['stage'], r['commit'], r['reload']) for r in got['results']], [('held', 'switched', 'reloaded')])
        self.assertEqual(env.read_text(), f'AWS_ACCESS_KEY_ID={S3_ID}\nAWS_SECRET_ACCESS_KEY={new}\n', 'the other line and the order stay')
        self.assertEqual(oct(env.stat().st_mode & 0o777), '0o600')
        self.assertEqual(list(self.run_dir.iterdir()), [], 'one copy stays on the host: the job\'s')
        self.assertEqual(sorted(p.name for p in self.jobs_dir.iterdir()), [f'{jid}.env'], 'no temporary file is left')
        self.assertEqual(self.v.credential('S3-KEY')['password'], new)
        for value in (new, S3_ID, S3_KEY):
            self.assertNotIn(value, ''.join(self.outputs))
        self.assertEqual(self.everywhere(new), [], 'sealed in the vault, and nowhere else in the database')

    def test_a_credential_that_is_a_file_is_rewritten_whole(self):
        jid = self.deploy(step('restic', 'backend', backend='gs', backend_where='photos:nas01',
                               credentials=[{'env': 'GOOGLE_APPLICATION_CREDENTIALS', 'secret': 'GCS-JSON'}]))
        f = self.jobs_dir / f'{jid}.gcs.json'
        f.write_text(GCS_JSON + '\n')
        new = '{"type":"service_account","private_key":"gcs-NEW-never-a-word"}'
        got = secretstore.rotate(self.db, self.conn, self.v, 'GCS-JSON', 'gabe', new)
        self.assertTrue(got['rotated'], got)
        self.assertEqual(got['results'][0]['reload'], 'reloaded')
        self.assertEqual(f.read_text(), new + '\n')
        self.assertEqual(oct(f.stat().st_mode & 0o777), '0o600')
        self.assertNotIn('gcs-NEW', ''.join(self.outputs))

    def test_a_kopia_job_connects_again_with_the_new_credential(self):
        """Kopia keeps the storage credentials in its connection file: it goes, and the next run connects with the env file's."""
        jid = self.deploy(step('kopia', 'backend', backend='b2', backend_where='photos:nas01',
                               credentials=[{'env': 'B2_KEY_ID', 'secret': 'S3-ID'}, {'env': 'B2_KEY', 'secret': 'S3-KEY'}]))
        (self.jobs_dir / f'{jid}.env').write_text(f'B2_KEY_ID={S3_ID}\nB2_KEY={S3_KEY}\n')
        conn_file = self.jobs_dir / f'{jid}.kopia' / 'repository.config'
        conn_file.parent.mkdir()
        conn_file.write_text('{"storage": {"config": {"key": "old"}}}')
        got = secretstore.rotate(self.db, self.conn, self.v, 'S3-KEY', 'gabe', 'b2-NEW-never-a-word')
        self.assertEqual(got['results'][0]['reload'], 'reloaded', got)
        self.assertFalse(conn_file.exists())
        self.assertIn('next run connects', ''.join(self.outputs))

    def test_a_job_that_cannot_take_it_is_named_and_its_run_copy_stays(self):
        self.deploy(step('restic', 'backend'))       # its env file is not on the host
        got = secretstore.rotate(self.db, self.conn, self.v, 'S3-KEY', 'gabe', 's3-NEW-never-a-word')
        self.assertTrue(got['rotated'], 'the vault and /run hold the new value')
        self.assertEqual(got['results'][0]['reload'], 'failed')
        self.assertIn('nas01', got['why'])
        self.assertIn('apply its Moves plan again', got['why'])
        self.assertEqual((self.run_dir / 'S3-KEY').read_text(), 's3-NEW-never-a-word\n', 'kept for the next apply')

    def test_a_run_copy_another_step_reads_stays(self):
        jid = self.deploy(step('restic', 'backend'))
        env = self.jobs_dir / f'{jid}.env'
        env.write_text(f'AWS_ACCESS_KEY_ID={S3_ID}\nAWS_SECRET_ACCESS_KEY={S3_KEY}\n')
        (self.run_dir / 'S3-KEY').write_text(S3_KEY + '\n')
        got = secretstore.rotate(self.db, self.conn, self.v, 'S3-KEY', 'gabe', 's3-NEW-never-a-word')
        self.assertEqual([a[1:] for _, a in self.runs], [['stage', 'held'], ['commit'], ['reload-secrets', 'keep']])
        self.assertEqual(got['results'][0]['stage'], 'staged')
        self.assertEqual((self.run_dir / 'S3-KEY').read_text(), 's3-NEW-never-a-word\n')
        self.assertIn('AWS_SECRET_ACCESS_KEY=s3-NEW-never-a-word\n', env.read_text())

    def test_a_credential_sent_with_vault_send_secret_before_the_apply_can_still_be_rotated(self):
        """vault send-secret --step backup, to try a storage credential before the first apply, records it as a repository key, since
        no job holds it yet. The apply delivers it as the job's credential, so its record says so and a rotation reaches the job."""
        secretstore.delivered(self.conn, 'S3-KEY', 'nas01', 'backup', 'send-secret')
        self.assertTrue(secretstore.rotate_plan(self.conn, 'S3-KEY')['blocked'], 'no job holds it yet: it may be a repository key')
        jid = self.deploy(step('restic', 'backend'))
        how = {r[0]: r[1] for r in self.conn.all("SELECT name, how FROM secret_deliveries WHERE host = 'nas01'")}
        self.assertEqual((how['S3-KEY'], how['RESTIC-PHOTOS']), ('plan', 'plan-repokey'))
        plan = secretstore.rotate_plan(self.conn, 'S3-KEY')
        self.assertEqual((plan['blocked'], [(h['sends'], h['reloads']) for h in plan['hosts']]), ([], [(True, [jid])]))
        secretstore.delivered(self.conn, 'S3-KEY', 'nas01', 'backup', 'send-secret')
        self.assertEqual(secretstore.rotate_plan(self.conn, 'S3-KEY')['blocked'], [], 'send-secret of a credential a job holds is no repository key')
        secretstore.delivered(self.conn, 'RESTIC-PHOTOS', 'nas01', 'backup', 'send-secret')
        self.assertTrue(secretstore.rotate_plan(self.conn, 'RESTIC-PHOTOS')['blocked'], 'the repository key is still never rotated')

    def test_a_host_without_a_backup_job_rotates_as_before(self):
        jid = self.deploy(step('restic', 'backend'))
        self.conn.execute('UPDATE jobs SET removed_at = 1 WHERE job_id = :j', {'j': jid})
        (self.run_dir / 'S3-KEY').write_text(S3_KEY + '\n')
        got = secretstore.rotate(self.db, self.conn, self.v, 'S3-KEY', 'gabe', 's3-NEW-never-a-word')
        self.assertTrue(got['rotated'], got)
        self.assertEqual([a for _, a in self.runs], [['S3-KEY', 'stage'], ['S3-KEY', 'commit']])
        self.assertNotIn('reload', got['results'][0])


# ── storageforge-job itself, with stand-in tools ────────────────────
RESTIC_SUMMARY = ('{"message_type":"status","percent_done":0.5,"total_files":3,"files_done":1}\n'
                  '{"message_type":"summary","files_new":3,"files_changed":0,"data_added":4096,"total_files_processed":3,'
                  '"total_bytes_processed":9000,"snapshot_id":"3f2a9c1e0123456789abcdef0123456789abcdef0123456789abcdef01234567"}\n')
RESTIC_FORGET = ('[{"tags":["sf-job:p1-s1"],"host":"nas01","paths":["/srv/photos"],"keep":[{"time":"2026-11-02T03:00:00Z","tree":"aa",'
                 '"paths":["/srv/photos"],"hostname":"nas01","id":"' + 'b' * 64 + '","short_id":"bbbbbbbb"}],"remove":[{"time":"2026-10-02T03:00:00.5+00:00",'
                 '"tree":"cc","paths":["/srv/photos"],"hostname":"nas01","tags":["sf-job:p1-s1"],"id":"' + 'c' * 64 + '","short_id":"cccccccc"},'
                 '{"time":"2026-10-01T03:00:00Z","tree":"dd","paths":["/srv/\\"time\\":\\"x\\""],"hostname":"nas01","id":"' + 'd' * 64
                 + '","short_id":"dddddddd"}],"reasons":[{"snapshot":{"time":"2026-11-02T03:00:00Z","short_id":"bbbbbbbb"},"matches":["daily snapshot"]}]}]\n')
BORG_CREATE = json.dumps({'archive': {'name': 'sf-p1-s1.2026-11-27T03:00:00', 'stats': {'deduplicated_size': 2048, 'nfiles': 7}},
                          'cache': {'stats': {'deduplicated_size': 999999}}, 'repository': {'id': 'x'}}, indent=4, sort_keys=True) + '\n'
BORG_PRUNE = ('Keeping archive (rule: daily #1):     sf-p1-s1.2026-11-02T03:00:00   Mon, 2026-11-02 03:00:00 [aaaa]\n'
              'Pruning archive (1/2):                 sf-p1-s1.2026-10-02T03:00:00   Fri, 2026-10-02 03:00:00 [bbbb]\n'
              'Would prune:                           sf-p1-s1.2026-10-01T03:00:00   Thu, 2026-10-01 03:00:00 [cccc]\n')
KOPIA_CREATE = json.dumps({'id': 'm1', 'rootEntry': {'obj': 'k' + 'e' * 32, 'summ': {'size': 10}}, 'stats': {'fileCount': 4}}) + '\n'


@unittest.skipUnless(shutil.which('bash') and shutil.which('flock'), 'needs bash and flock')
class Program(unittest.TestCase):
    """storageforge-job run, verify, dryrun, init, forget and test for a backup job, against stand-in restic, borg and kopia that record their
    words and environment, and stand-in unshare, mount and btrfs for a backup of a btrfs snapshot."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-bk05job-'))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.etc, self.var, self.fake, self.bin = (self.tmp / x for x in ('etc', 'var', 'fake', 'bin'))
        for d in (self.etc / 'jobs', self.etc / 'serve', self.var, self.fake, self.bin, self.tmp / 'srv' / 'photos', self.tmp / 'repo'):
            d.mkdir(parents=True)
        for t in backuptools.TOOLS:
            (self.bin / t).write_text(STAND_IN)
            (self.bin / t).chmod(0o755)
        self.job = self.tmp / 'storageforge-job'
        self.job.write_text(jobscript.JOB_SCRIPT.replace('export LC_ALL=C PATH=', 'export LC_ALL=C PATH="$PATH":'))
        self.job.chmod(0o755)

    def spec(self, tool='restic', **kw):
        bk = backuptools.validate({'id': 'p1-s1', 'tool': tool, 'kind': 'local', 'src': str(self.tmp / 'srv' / 'photos'), 'repo': str(self.tmp / 'repo'),
                                   'host': 'nas01', 'key_secret': 'RESTIC-PHOTOS', 'keep': kw.pop('keep', {'daily': 7, 'weekly': 4}),
                                   'prune': kw.pop('prune', None), 'check_data': kw.pop('check_data', 0)})
        s = {'id': 'p1-s1', 'plan_id': 1, 'step': 's1', 'method': 'backup', 'name': f'backup nas01:/srv/photos -> {tool} nas01:/repo', 'runner': 'nas01',
             'source': 'nas01', 'local': True, 'src_host': '10.0.0.5', 'src_port': 22, 'src': bk['src'], 'dst': bk['repo'], 'dst_mount': '/',
             'flags': '', 'excludes': [], 'schedule': 'daily', 'window': '', 'bw_day': None, 'bw_night': None, 'night': '', 'pre': [], 'post': [],
             'snapshot': False, 'verify': 'weekly', 'keep': '', 'lowest': 'daily', 'paused': False, 'routes': [], 'dedup': False, 'hash': 'sha256',
             'transport': 'rsync', 'preflight': False, 'reserve_gb': 1, 'extent_dedup': None, 'hostkey': '', 'backup': bk}
        s.update(kw)
        return s

    def install(self, s, key=True):
        (self.etc / 'jobs' / f'{s["id"]}.conf').write_text(jobs.conf_text(s, None))
        (self.etc / 'serve' / f'{s["id"]}.conf').write_text(jobs.serve_text(s))
        if key:
            (self.etc / 'jobs' / f'{s["id"]}.repokey').write_text(KEY + '\n')

    def answer(self, tool, out='', err='', rc=0):
        (self.fake / f'out.{tool}').write_text(out)
        (self.fake / f'err.{tool}').write_text(err)
        (self.fake / f'rc.{tool}').write_text(str(rc))

    def sj(self, *args):
        for f in self.fake.glob('call.*'):
            f.unlink()
        r = subprocess.run([str(self.job), *args], capture_output=True, text=True, timeout=60,
                           env={'PATH': f'{self.bin}:/usr/bin:/bin', 'FAKE_DIR': str(self.fake), 'HOME': str(self.tmp),
                                'STORAGEFORGE_JOB_ETC': str(self.etc), 'STORAGEFORGE_JOB_VAR': str(self.var)})
        calls, n = [], 1
        while (self.fake / f'call.{n}.argv').exists():
            argv = (self.fake / f'call.{n}.argv').read_bytes().decode().split('\0')[:-1]
            env = dict(x.split('=', 1) for x in (self.fake / f'call.{n}.env').read_bytes().decode().split('\0') if '=' in x)
            calls.append({'argv': argv, 'env': env})
            n += 1
        for c in calls:
            self.assertNotIn(KEY, '\0'.join(c['argv']))
        self.assertNotIn(KEY, r.stdout + r.stderr)
        return r, calls

    def runs(self):
        f = self.var / 'jobs' / 'p1-s1' / 'runs.jsonl'
        return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []

    def words(self, s, verb, **kw):
        return [c['argv'] for c in backuptools.words(s['backup'], verb, etc=str(self.etc), var=str(self.var), cache=str(self.var / 'cache'), **kw)]

    def test_a_restic_run_backs_up_then_forgets_and_reports(self):
        s = self.spec()
        self.install(s)
        self.answer('restic', RESTIC_SUMMARY)
        r, calls = self.sj('run', 'p1-s1')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([c['argv'] for c in calls], self.words(s, 'backup') + self.words(s, 'forget'))
        self.assertIn('--prune', calls[1]['argv'])
        self.assertEqual(calls[0]['env']['RESTIC_PASSWORD_FILE'], str(self.etc / 'jobs' / 'p1-s1.repokey'))
        run = self.runs()[-1]
        self.assertEqual((run['kind'], run['rc'], run['bytes'], run['files']), ('run', 0, 4096, 3))
        self.assertIn('snapshot 3f2a9c1e saved', run['message'])

    def test_retention_counts_what_it_deleted(self):
        s = self.spec()
        self.install(s)
        self.answer('restic', RESTIC_SUMMARY + RESTIC_FORGET)
        self.sj('run', 'p1-s1')
        self.assertIn('2 snapshot(s) deleted by retention', self.runs()[-1]['message'])

    def test_without_its_key_file_a_run_fails_and_says_how_to_bring_it(self):
        s = self.spec()
        self.install(s, key=False)
        r, calls = self.sj('run', 'p1-s1')
        self.assertEqual((r.returncode, calls), (3, []))
        self.assertIn('apply the plan from StorageForge, which brings it from the vault', self.runs()[-1]['message'])

    def test_a_failed_backup_runs_no_retention(self):
        s = self.spec()
        self.install(s)
        self.answer('restic', '', 'Fatal: unable to open config file: does not exist', 1)
        r, calls = self.sj('run', 'p1-s1')
        self.assertEqual(r.returncode, 1)
        self.assertEqual(len(calls), 1)
        self.assertIn('restic backup failed (exit 1)', self.runs()[-1]['message'])

    def test_keeping_everything_runs_no_retention(self):
        s = self.spec(keep={})
        self.install(s)
        self.answer('restic', RESTIC_SUMMARY)
        r, calls = self.sj('run', 'p1-s1')
        self.assertEqual([c['argv'][1] for c in calls], ['backup'])

    def test_borg_prunes_and_compacts_and_reads_its_json(self):
        s = self.spec('borg')
        self.install(s)
        self.answer('borg', BORG_CREATE, BORG_PRUNE)
        r, calls = self.sj('run', 'p1-s1')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([c['argv'][1] for c in calls], ['create', 'prune', 'compact'])
        run = self.runs()[-1]
        self.assertEqual((run['bytes'], run['files']), (2048, 7))
        self.assertIn('snapshot sf-p1-s1.2026-11-27T03:00:00 saved', run['message'])
        self.assertEqual(calls[0]['env']['BORG_PASSCOMMAND'], f'cat {self.etc}/jobs/p1-s1.repokey')

    def test_kopia_connects_its_own_config_first_and_leaves_retention_to_kopia(self):
        s = self.spec('kopia')
        self.install(s)
        self.answer('kopia', KOPIA_CREATE)
        r, calls = self.sj('run', 'p1-s1')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([c['argv'][3:5] for c in calls][:2], [['repository', 'connect'], ['snapshot', 'create']])
        self.assertEqual(calls[1]['env']['KOPIA_PASSWORD'], KEY)
        self.assertNotIn('expire', [w for c in calls for w in c['argv']])
        self.assertEqual(self.runs()[-1]['files'], 4)

    def test_weekly_prune_gives_space_back_once_a_week(self):
        s = self.spec(prune='weekly')
        self.install(s)
        self.answer('restic', RESTIC_SUMMARY)
        _, calls = self.sj('run', 'p1-s1')
        self.assertEqual([c['argv'][1] for c in calls], ['backup', 'forget', 'prune'])
        self.assertNotIn('--prune', calls[1]['argv'])
        _, calls = self.sj('run', 'p1-s1')
        self.assertEqual([c['argv'][1] for c in calls], ['backup', 'forget'])

    def test_verify_runs_the_tools_check_as_a_verify_run(self):
        s = self.spec(check_data=10)
        self.install(s)
        r, calls = self.sj('verify', 'p1-s1')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([c['argv'] for c in calls], self.words(s, 'check'))
        self.assertEqual((self.runs()[-1]['kind'], self.runs()[-1]['rc']), ('verify', 0))
        self.answer('restic', '', 'Fatal: pack 1234 damaged', 1)
        r, _ = self.sj('verify', 'p1-s1')
        self.assertEqual(r.returncode, 1)
        self.assertIn('restic check failed (exit 1)', self.runs()[-1]['message'])

    def test_the_dry_run_lists_what_retention_would_delete_and_changes_nothing(self):
        s = self.spec()
        self.install(s)
        self.answer('restic', RESTIC_SUMMARY + RESTIC_FORGET)
        r, calls = self.sj('dryrun', 'p1-s1')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([c['argv'] for c in calls], self.words(s, 'dryrun') + self.words(s, 'forget-dry'))
        self.assertIn('would read 3 files (9000 bytes) and add about 4096 bytes to the repository', r.stdout)
        self.assertIn('would delete snapshot cccccccc of 2026-10-02 03:00:00 (keeps 7 daily and 4 weekly)', r.stdout)
        self.assertIn('would delete snapshot dddddddd of 2026-10-01 03:00:00', r.stdout)
        self.assertNotIn('bbbbbbbb', r.stdout, 'a kept snapshot is not listed')
        self.assertEqual(self.runs(), [], 'a dry run is not a run')
        self.answer('borg', '', BORG_PRUNE)
        self.install(self.spec('borg'))
        r, _ = self.sj('forget', 'p1-s1', '--dry-run')
        self.assertIn('would delete snapshot sf-p1-s1.2026-10-02T03:00:00 of 2026-10-02 03:00:00', r.stdout)

    def test_init_looks_first_and_never_makes_a_repository_over_one(self):
        s = self.spec()
        self.install(s)
        self.answer('restic', '', 'Fatal: repository does not exist', 10)
        (self.fake / 'once').write_text('')
        r, calls = self.sj('init', 'p1-s1')
        (self.fake / 'once').unlink()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([c['argv'] for c in calls], self.words(s, 'exists') + self.words(s, 'create'))
        self.assertIn('made a restic repository', r.stdout)
        self.answer('restic', '', 'Fatal: wrong password or no key found', 12)
        r, calls = self.sj('init', 'p1-s1')
        self.assertEqual((r.returncode, len(calls)), (3, 1))
        self.assertIn('the vault key RESTIC-PHOTOS does not open it: nothing was changed', r.stderr)
        self.answer('restic', '', 'Fatal: repository does not exist', 10)
        r, calls = self.sj('init', 'p1-s1', '--look')
        self.assertEqual((r.stdout.strip(), len(calls)), ('absent', 1))

    def test_kopia_init_sets_the_policy_of_the_folder(self):
        s = self.spec('kopia')
        self.install(s)
        r, calls = self.sj('init', 'p1-s1')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([c['argv'][3:5] for c in calls], [['repository', 'connect'], ['policy', 'set']])

    def test_the_job_test_opens_the_repository(self):
        s = self.spec()
        self.install(s)
        r, _ = self.sj('test', 'p1-s1')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('opens with the vault key RESTIC-PHOTOS', r.stdout)
        self.answer('restic', '', 'Fatal: repository does not exist', 10)
        r, _ = self.sj('test', 'p1-s1')
        self.assertEqual(r.returncode, 1)

    def test_pre_and_post_commands_run_around_the_backup(self):
        log = self.tmp / 'hooks.log'
        s = self.spec(pre=[f'echo pre >>{log}'], post=[f'echo post >>{log}'])
        self.install(s)
        self.answer('restic', RESTIC_SUMMARY)
        r, _ = self.sj('run', 'p1-s1')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(log.read_text(), 'pre\npost\n')

    def test_a_btrfs_snapshot_is_backed_up_at_the_folders_own_path(self):
        """The snapshot is bound over the folder in a mount namespace of the backup's own, so the repository keeps one path per folder
        and browse and restore find it there."""
        mlog = self.tmp / 'mount.log'
        for name, body in (
                ('stat', '#!/bin/bash\nfor a; do case $a in -f) echo btrfs; exit 0 ;; %i) echo 256; exit 0 ;; esac; done\nexec /usr/bin/stat "$@"\n'),
                ('btrfs', '#!/bin/bash\ncase "$1 $2" in "subvolume snapshot") mkdir -p "${@: -1}" ;; "subvolume delete") rm -rf "$3" ;; esac\nexit 0\n'),
                ('unshare', '#!/bin/bash\nprintf "unshare %s\\n" "$*" >>' + shlex.quote(str(mlog)) + '\nwhile [[ $1 != -- ]]; do shift; done; shift; exec "$@"\n'),
                ('mount', '#!/bin/bash\nprintf "mount %s\\n" "$*" >>' + shlex.quote(str(mlog)) + '\n')):
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)
        s = self.spec(snapshot=True)
        self.install(s)
        self.answer('restic', RESTIC_SUMMARY)
        r, calls = self.sj('run', 'p1-s1')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        log = mlog.read_text()
        self.assertIn('unshare --mount --propagation private -- ', log)
        m = re.search(r'^mount --bind -- (\S+) (\S+)$', log, re.M)
        self.assertTrue(m, log)
        self.assertIn('/.storageforge-snap/p1-s1', m[1])
        self.assertEqual(m[2], s['src'])
        self.assertEqual(calls[0]['argv'][-1], s['src'], 'the folder, as the repository knows it')

    def backend_spec(self, tool, backend, where, creds):
        s = self.spec(tool)
        s.update(backup=backuptools.validate({**s['backup'], 'kind': 'backend', 'backend': backend, 'where': where, 'credentials': creds}), dst='')
        return s

    def test_a_backend_job_gives_its_credentials_to_the_tool_only(self):
        """BK-06: the env file's names on the backend's list reach the tool's environment, never a word, a line or the run line."""
        s = self.backend_spec('restic', 's3', 's3.example.com/photos/nas01',
                              [{'env': 'AWS_ACCESS_KEY_ID', 'secret': 'S3-ID'}, {'env': 'AWS_SECRET_ACCESS_KEY', 'secret': 'S3-KEY'}])
        self.install(s)
        (self.etc / 'jobs' / 'p1-s1.env').write_text(f'AWS_ACCESS_KEY_ID={S3_ID}\nAWS_SECRET_ACCESS_KEY={S3_KEY}\nLD_PRELOAD=/tmp/x.so\n')
        self.answer('restic', RESTIC_SUMMARY)
        r, calls = self.sj('run', 'p1-s1')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        env = calls[0]['env']
        self.assertEqual((env['RESTIC_REPOSITORY'], env['AWS_ACCESS_KEY_ID'], env['AWS_SECRET_ACCESS_KEY']),
                         ('s3:s3.example.com/photos/nas01', S3_ID, S3_KEY))
        self.assertNotIn('LD_PRELOAD', env)
        for value in (S3_ID, S3_KEY):
            self.assertNotIn(value, '\0'.join(w for c in calls for w in c['argv']) + r.stdout + r.stderr + json.dumps(self.runs()))

    def test_a_kopia_job_on_an_rclone_remote_names_its_rclone_file(self):
        s = self.backend_spec('kopia', 'rclone', 'gdrive:backup/nas01', [{'env': 'RCLONE_CONFIG_SECRET', 'secret': 'RCLONE-CONF'}])
        self.install(s)
        (self.etc / 'jobs' / 'p1-s1.rclone.conf').write_text('[gdrive]\ntype = drive\n')
        self.answer('kopia', KOPIA_CREATE)
        r, calls = self.sj('run', 'p1-s1')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(calls[0]['argv'][3:7], ['repository', 'connect', 'rclone', '--remote-path=gdrive:backup/nas01'])
        self.assertEqual(calls[0]['env']['RCLONE_CONFIG'], str(self.etc / 'jobs' / 'p1-s1.rclone.conf'))


@unittest.skipUnless(shutil.which('bash'), 'needs bash')
class KeyIn(unittest.TestCase):
    """The deploy script's bk_key_in: the key from where sf_secrets_in put it into the job's own root-only file, only when it differs."""

    def run_key_in(self, d, dst):
        script = ('set -uo pipefail\nAPPLY=1 WANT=()\n' + jobs.HOST_FUNCS.split('ETC=/etc/storageforge')[0] + jobs.BACKUP_FUNCS
                  + f'bk_key_in RESTIC-PHOTOS {shlex.quote(str(dst))}\necho "problems=$PROBLEMS"\n')
        return subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=30, env={**os.environ, 'SF_SECRET_DIR': str(d)})

    def test_the_key_is_copied_root_only_and_only_when_it_differs(self):
        tmp = Path(tempfile.mkdtemp(prefix='sf-bk05key-'))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        d, dst = tmp / 'secrets', tmp / 'etc' / 'jobs' / 'p1-s1.repokey'
        d.mkdir()
        dst.parent.mkdir(parents=True)
        (d / 'RESTIC-PHOTOS').write_text(KEY + '\n')
        r = self.run_key_in(d, dst)
        self.assertIn('problems=0', r.stdout)
        self.assertEqual(dst.read_text(), KEY + '\n')
        self.assertEqual(oct(dst.stat().st_mode & 0o777), '0o600')
        self.assertNotIn(KEY, r.stdout + r.stderr)
        r = self.run_key_in(d, dst)
        self.assertIn('ok', r.stdout)
        self.assertNotIn('wrote', r.stdout)
        (d / 'RESTIC-PHOTOS').unlink()
        r = self.run_key_in(d, dst)
        self.assertIn('problems=0', r.stdout, 'the key it has stays when none was sent')
        dst.unlink()
        r = self.run_key_in(d, dst)
        self.assertIn('problems=1', r.stdout)
        self.assertIn('brings it from the vault', r.stdout)

    def run_body(self, d, body):
        script = ('set -uo pipefail\nAPPLY=1 WANT=()\n' + jobs.HOST_FUNCS.split('ETC=/etc/storageforge')[0] + jobs.BACKUP_FUNCS
                  + body + 'echo "problems=$PROBLEMS"\n')
        return subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=30, env={**os.environ, 'SF_SECRET_DIR': str(d)})

    def test_the_run_copy_goes_once_every_job_has_the_key_and_a_rerun_without_it_works(self):
        """BK-05's checkpoint: once the key is in the job's file, sf_secrets_in's copy is removed, so one copy stays on the host. Two
        jobs of one key on one host both get it before it goes; a rerun with the key already in place and no /run copy still works."""
        tmp = Path(tempfile.mkdtemp(prefix='sf-bk05drop-'))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        d, jobsd = tmp / 'secrets', tmp / 'etc' / 'jobs'
        d.mkdir()
        jobsd.mkdir(parents=True)
        (d / 'RESTIC-PHOTOS').write_text(KEY + '\n')
        (d / 'OTHER').write_text('not a backup key\n')
        a, b = jobsd / 'p1-s1.repokey', jobsd / 'p1-s2.repokey'
        body = f'bk_key_in RESTIC-PHOTOS {shlex.quote(str(a))}\nbk_key_in RESTIC-PHOTOS {shlex.quote(str(b))}\nbk_keys_drop\n'
        r = self.run_body(d, body)
        self.assertIn('problems=0', r.stdout, r.stdout + r.stderr)
        self.assertEqual(a.read_text(), KEY + '\n')
        self.assertEqual(b.read_text(), KEY + '\n', 'the second job of the key gets it before the copy goes')
        self.assertFalse((d / 'RESTIC-PHOTOS').exists(), 'one copy stays on the host')
        self.assertTrue((d / 'OTHER').exists(), 'another secret is left alone')
        self.assertEqual(r.stdout.count(f'removed {d}/RESTIC-PHOTOS'), 1, r.stdout)
        self.assertNotIn(KEY, r.stdout + r.stderr)
        r = self.run_body(d, body)
        self.assertIn('problems=0', r.stdout, 'a rerun with the key in place and no copy under /run works')
        self.assertNotIn('removed', r.stdout)
        self.assertEqual(a.read_text(), KEY + '\n')

    def test_the_run_copy_stays_when_a_job_of_that_key_did_not_get_it(self):
        tmp = Path(tempfile.mkdtemp(prefix='sf-bk05keep-'))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        d, jobsd = tmp / 'secrets', tmp / 'etc' / 'jobs'
        d.mkdir()
        jobsd.mkdir(parents=True)
        (d / 'RESTIC-PHOTOS').write_text(KEY + '\n')
        a, bad = jobsd / 'p1-s1.repokey', tmp / 'nowhere' / 'p1-s2.repokey'
        r = self.run_body(d, f'bk_key_in RESTIC-PHOTOS {shlex.quote(str(a))}\nbk_key_in RESTIC-PHOTOS {shlex.quote(str(bad))}\nbk_keys_drop\n')
        self.assertIn('problems=1', r.stdout, r.stdout + r.stderr)
        self.assertTrue((d / 'RESTIC-PHOTOS').exists(), 'kept for the job that could not write its file')
        self.assertIn(f'{d}/RESTIC-PHOTOS stays', r.stdout)


@unittest.skipUnless(shutil.which('bash'), 'needs bash')
class CredsIn(unittest.TestCase):
    """BK-06 in the deploy script: a backend's credentials from where sf_secrets_in put them into the job's own root-only files (NAME=value
    lines of the env file, the GCS file, the rclone file under the remote's name), only when they differ, never shown; their copies under
    /run go once every job has them, as the repository key's do (the owner's BK-05 checkpoint)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-bk06-'))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.d, self.jobsd = self.tmp / 'secrets', self.tmp / 'etc' / 'jobs'
        self.d.mkdir()
        self.jobsd.mkdir(parents=True)

    def run_body(self, body):
        script = ('set -uo pipefail\nAPPLY=1 WANT=()\n' + jobs.HOST_FUNCS.split('ETC=/etc/storageforge')[0] + jobs.BACKUP_FUNCS
                  + body + 'echo "problems=$PROBLEMS"\n')
        r = subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=30, env={**os.environ, 'SF_SECRET_DIR': str(self.d)})
        for value in (S3_ID, S3_KEY, 'gcs-PRIVATE', 'rc-SECRET'):
            self.assertNotIn(value, r.stdout + r.stderr)
        return r

    def test_the_env_file_holds_one_line_per_credential_root_only_and_is_rewritten_only_when_it_differs(self):
        (self.d / 'S3-ID').write_text(S3_ID + '\n')
        (self.d / 'S3-KEY').write_text(S3_KEY + '\n')
        env = self.jobsd / 'p1-s1.env'
        body = f'bk_creds_in {shlex.quote(str(env))} AWS_ACCESS_KEY_ID S3-ID AWS_SECRET_ACCESS_KEY S3-KEY\n'
        r = self.run_body(body + 'bk_keys_drop\n')
        self.assertIn('problems=0', r.stdout, r.stdout + r.stderr)
        self.assertEqual(env.read_text(), f'AWS_ACCESS_KEY_ID={S3_ID}\nAWS_SECRET_ACCESS_KEY={S3_KEY}\n')
        self.assertEqual(oct(env.stat().st_mode & 0o777), '0o600')
        self.assertFalse((self.d / 'S3-ID').exists() or (self.d / 'S3-KEY').exists(), 'one copy stays on the host')
        r = self.run_body(body)
        self.assertIn('problems=0', r.stdout, 'a credential that did not come leaves the file as it was')
        self.assertIn('stays as it was', r.stdout)
        self.assertEqual(env.read_text(), f'AWS_ACCESS_KEY_ID={S3_ID}\nAWS_SECRET_ACCESS_KEY={S3_KEY}\n')
        (self.d / 'S3-ID').write_text(S3_ID + '\n')
        (self.d / 'S3-KEY').write_text(S3_KEY + '\n')
        r = self.run_body(body)
        self.assertIn('ok', r.stdout)
        self.assertNotIn('wrote', r.stdout)
        env.unlink()
        (self.d / 'S3-KEY').unlink()
        r = self.run_body(body + 'bk_keys_drop\n')
        self.assertIn('problems=1', r.stdout)
        self.assertIn('S3-KEY', r.stdout)
        self.assertFalse(env.exists())
        self.assertTrue((self.d / 'S3-ID').exists(), 'a copy stays while its job has no file')

    def test_a_credential_of_several_lines_is_not_an_environment_value(self):
        (self.d / 'S3-ID').write_text(S3_ID + '\nLD_PRELOAD=/tmp/x.so\n')
        env = self.jobsd / 'p1-s1.env'
        r = self.run_body(f'bk_creds_in {shlex.quote(str(env))} AWS_ACCESS_KEY_ID S3-ID\nbk_keys_drop\n')
        self.assertIn('problems=1', r.stdout)
        self.assertIn('more than one line', r.stdout)
        self.assertFalse(env.exists())
        self.assertEqual(list(self.jobsd.iterdir()), [], 'no temporary file is left')
        self.assertTrue((self.d / 'S3-ID').exists())

    def test_a_value_without_its_last_line_break_still_ends_its_line(self):
        (self.d / 'A').write_text('one')
        (self.d / 'B').write_text('two')
        env = self.jobsd / 'p1-s1.env'
        self.run_body(f'bk_creds_in {shlex.quote(str(env))} AWS_ACCESS_KEY_ID A AWS_SECRET_ACCESS_KEY B\n')
        self.assertEqual(env.read_text(), 'AWS_ACCESS_KEY_ID=one\nAWS_SECRET_ACCESS_KEY=two\n')

    def test_the_gcs_file_is_the_secret_as_it_is(self):
        (self.d / 'GCS-JSON').write_text(GCS_JSON + '\n')
        f = self.jobsd / 'p1-s1.gcs.json'
        r = self.run_body(f'bk_cred_file GCS-JSON {shlex.quote(str(f))} GOOGLE_APPLICATION_CREDENTIALS\nbk_keys_drop\n')
        self.assertIn('problems=0', r.stdout, r.stdout + r.stderr)
        self.assertEqual(f.read_text(), GCS_JSON + '\n')
        self.assertEqual(oct(f.stat().st_mode & 0o777), '0o600')
        self.assertFalse((self.d / 'GCS-JSON').exists())

    def test_the_rclone_file_is_the_remote_of_the_address_with_the_secrets_lines(self):
        (self.d / 'RCLONE-CONF').write_text(RCLONE_LINES + '\n')
        f = self.jobsd / 'p1-s1.rclone.conf'
        r = self.run_body(f'bk_cred_file RCLONE-CONF {shlex.quote(str(f))} RCLONE_CONFIG_SECRET gdrive\n')
        self.assertIn('problems=0', r.stdout, r.stdout + r.stderr)
        self.assertEqual(f.read_text(), '[gdrive]\ntype = s3\naccess_key_id = rc-ID\nsecret_access_key = rc-SECRET-never-a-word\n')
        (self.d / 'RCLONE-CONF').write_text('access_key_id = rc-ID\n')
        r = self.run_body(f'bk_cred_file RCLONE-CONF {shlex.quote(str(f))} RCLONE_CONFIG_SECRET gdrive\n')
        self.assertIn('problems=1', r.stdout)
        self.assertIn('type =', r.stdout)
        self.assertIn('rc-SECRET', f.read_text(), 'the file it had stays')

    def test_files_a_job_no_longer_takes_are_removed(self):
        a, b = self.jobsd / 'p1-s1.env', self.jobsd / 'p1-s1.gcs.json'
        a.write_text('AWS_ACCESS_KEY_ID=x\n')
        r = self.run_body(f'bk_cred_gone {shlex.quote(str(a))} {shlex.quote(str(b))}\n')
        self.assertIn('problems=0', r.stdout)
        self.assertFalse(a.exists())
        self.assertIn(f'removed {a}', r.stdout)


@unittest.skipUnless(shutil.which('bash'), 'needs bash')
class RemovedInBash(unittest.TestCase):
    """bk_removed reads what restic, Borg and Kopia print for a retention as backuptools.parse_retention does."""

    def removed(self, tool, text):
        script = f'TOOL={tool}\n' + backuptools.BASH + 'bk_removed\n'
        r = subprocess.run(['bash', '-c', script], input=text, capture_output=True, text=True, timeout=30)
        return [tuple(x.split('\t')) for x in r.stdout.splitlines()]

    def test_restic_borg_and_kopia(self):
        self.assertEqual(self.removed('restic', RESTIC_FORGET), [('cccccccc', '2026-10-02 03:00:00'), ('dddddddd', '2026-10-01 03:00:00')])
        self.assertEqual([s['id'][:8] for s in backuptools.parse_retention('restic', RESTIC_FORGET)], ['cccccccc', 'dddddddd'])
        self.assertEqual(self.removed('restic', '[{"tags":null,"keep":[],"remove":null,"reasons":[]}]'), [])
        self.assertEqual(self.removed('borg', BORG_PRUNE), [('sf-p1-s1.2026-10-02T03:00:00', '2026-10-02 03:00:00'),
                                                            ('sf-p1-s1.2026-10-01T03:00:00', '2026-10-01 03:00:00')])
        self.assertEqual([s['id'] for s in backuptools.parse_retention('borg', BORG_PRUNE)], [x[0] for x in self.removed('borg', BORG_PRUNE)])
        kopia = 'k' + 'a' * 32 + ' 2026-10-02 03:00:00 UTC  would delete\nnot a line\n'
        self.assertEqual(self.removed('kopia', kopia), [('k' + 'a' * 32, '2026-10-02 03:00:00')])


if __name__ == '__main__':
    unittest.main()
