"""The backup step of a Moves plan (design 2026-11-27-backup-tools-design, BK-04): the method in moves.normalize, the step check with the
Toolbox fix offer and the retention warning, the downloadable script that reports a backup step and never runs it, and the jobs deploy
that refuses the kinds it does not make yet. Plans saved before the method existed keep their plan_hash."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import shutil
import subprocess
import tempfile
import unittest
import uuid
from pathlib import Path
from signin import sign_in

try:
    import dbfactory
except ImportError:
    from tests import dbfactory

from storageforge_index import backuptools, jobs, moves, readings

GiB = 1 << 30


def step(tool='restic', kind='local', **opts):
    s = {'method': 'backup', 'src': {'host': 'nas01', 'path': '/srv/photos'},
         'options': {'tool': tool, 'repo_kind': kind, 'key_secret': 'RESTIC-PHOTOS', 'keep': {'daily': 7, 'weekly': 4, 'monthly': 12}, **opts}}
    if kind == 'local':
        s['dst'] = {'host': 'nas01', 'path': '/mnt/backup/photos'}
    elif kind == 'host':
        s['dst'] = {'host': 'backup01', 'path': '/srv/backup/photos'}
    else:
        s['options'].setdefault('backend', 's3')
        s['options'].setdefault('backend_where', 's3.example.com/photos/nas01')
        s['options'].setdefault('credentials', [{'env': 'AWS_ACCESS_KEY_ID', 'secret': 'S3-ID'}, {'env': 'AWS_SECRET_ACCESS_KEY', 'secret': 'S3-KEY'}])
    return s


def plan(*steps, name='Photos'):
    return {'name': name, 'steps': list(steps)}


class OldPlans(unittest.TestCase):
    """A plan saved before the backup method keeps its fingerprint, so its deployed jobs do not all turn up as changed. The hashes were
    taken at f3ed43d, before the method existed."""
    S = staticmethod(lambda m, **kw: {'method': m, 'src': {'host': 'nas01', 'path': '/srv/a'}, 'dst': {'host': 'backup01', 'path': '/srv/b'}, **kw})

    def plans(self):
        S = self.S
        return {
            '302271b54f5a03ac': {'name': 'copy', 'steps': [S('copy')]},
            '37fc2f510f28dafd': {'name': 'all', 'steps': [
                S('copy', options={'checksum': True, 'bwlimit': 100}), S('move'),
                S('mirror', options={'delete': True, 'schedule': 'hourly', 'verify': 'weekly'}),
                S('rsnapshot', options={'keep': {'daily': 3}}),
                S('git', src={'host': 'nas01', 'path': '/srv/r.git'}, dst={'host': 'backup01', 'path': '/srv/r.git'}),
                S('archive', options={'archive_codec': 'xz-extreme'}),
                S('mirror', options={'dedup': True, 'routes': [{'via': 'lan', 'address': '10.0.0.5'}], 'pre': ['echo hi']}),
                S('copy', options={'dirs_only': True, 'keep_replaced': True, 'compress': 'zstd', 'window': '01:00-05:00', 'bwlimit_night': 50})]},
        }

    def test_every_old_method_keeps_its_plan_hash(self):
        for want, p in self.plans().items():
            self.assertEqual(jobs.plan_hash(p), want, p['name'])

    def test_an_old_step_gains_no_backup_option(self):
        for p in self.plans().values():
            for s in moves.normalize(p)['steps']:
                self.assertFalse(set(s['options']) & {'tool', 'repo_kind', 'key_secret', 'key_mode', 'credentials', 'prune', 'check'}, s)
                self.assertEqual(set(s['options']['keep']), {'hourly', 'daily', 'weekly', 'monthly'})
                self.assertIn('path', s['dst'])


class Normalize(unittest.TestCase):
    def one(self, s):
        return moves.normalize(plan(s))['steps'][0]

    def refused(self, s, words):
        with self.assertRaises(ValueError) as cm:
            moves.normalize(plan(s))
        self.assertIn(words, str(cm.exception))
        self.assertTrue(str(cm.exception).startswith('step 1: '), str(cm.exception))

    def test_local_kind(self):
        s = self.one(step())
        self.assertEqual((s['method'], s['src'], s['dst']), ('backup', {'host': 'nas01', 'path': '/srv/photos'}, {'host': 'nas01', 'path': '/mnt/backup/photos'}))
        o = s['options']
        self.assertEqual((o['tool'], o['repo_kind'], o['key_secret'], o['key_mode'], o['prune'], o['check'], o['check_data']),
                         ('restic', 'local', 'RESTIC-PHOTOS', 'file', 'with-retention', 'weekly', 0))
        self.assertEqual(o['keep'], {'last': 0, 'hourly': 0, 'daily': 7, 'weekly': 4, 'monthly': 12, 'yearly': 0})
        self.assertEqual((o['backend'], o['backend_where'], o['credentials'], o['append_only'], o['offsite']), (None, None, [], False, False))
        self.assertEqual((o['checksum'], o['delete'], o['link_back'], o['verify'], o['src_login']), (False, False, False, None, None))

    def test_a_local_repository_with_no_host_given_is_on_the_source(self):
        s = step()
        del s['dst']['host']
        self.assertEqual(self.one(s)['dst'], {'host': 'nas01', 'path': '/mnt/backup/photos'})

    def test_host_kind(self):
        s = self.one(step('borg', 'host', compression='zstd,3', append_only=True))
        self.assertEqual(s['dst'], {'host': 'backup01', 'path': '/srv/backup/photos'})
        self.assertEqual((s['options']['repo_kind'], s['options']['compression'], s['options']['append_only']), ('host', 'zstd,3', True))

    def test_backend_kind_holds_only_the_source_host_as_its_destination(self):
        s = self.one(step('kopia', 'backend', dst={'host': 'elsewhere', 'path': '/x'}))
        self.assertEqual(s['dst'], {'host': 'nas01'})
        o = s['options']
        self.assertEqual((o['backend'], o['backend_where'], o['offsite']), ('s3', 's3.example.com/photos/nas01', True))
        self.assertEqual(o['credentials'], [{'env': 'AWS_ACCESS_KEY_ID', 'secret': 'S3-ID'}, {'env': 'AWS_SECRET_ACCESS_KEY', 'secret': 'S3-KEY'}])
        self.assertFalse(self.one(step('restic', 'backend', offsite=False))['options']['offsite'], 'a MinIO on the LAN is not off site')

    def test_refusals(self):
        self.refused(step('borg', 'backend'), backuptools.BORG_BACKEND)
        self.refused(step('kopia', 'host', append_only=True), 'Kopia cannot keep an append-only repository')
        self.refused(step(append_only=True), 'append-only needs a repository on another managed host')
        self.refused(step(tool='duplicati'), 'tool must be one of restic, borg, kopia')
        self.refused(step(kind='nfs'), 'repository kind must be one of')
        self.refused({**step(), 'dst': {'host': 'nas01', 'path': '/srv/photos/repo'}}, 'cannot be the folder backed up or inside it')
        self.refused({**step(), 'dst': {'host': 'backup01', 'path': '/srv/r'}}, 'a repository of this host is a folder on nas01')
        self.refused({**step('restic', 'host'), 'dst': {'host': 'nas01', 'path': '/srv/r'}}, 'the repository host is the host backed up')
        self.refused(step(key_secret=''), 'the repository key is the name of a vault secret')
        self.refused(step('restic', 'backend', credentials=[{'env': 'LD_PRELOAD', 'secret': 'X'}]), 'LD_PRELOAD is not a credential restic takes')
        self.refused(step('restic', 'backend', backend_where='https://user:pw@rest.example/'), 'put the password in the vault')
        self.refused(step(keep={'daily': 10000}), 'keep daily is a number from 0 to 9999')
        self.refused(step(compression='zstd'), 'restic compression is one of auto, max, off')
        self.refused(step(extent_dedup='weekly'), 'a backup step')
        self.refused(step(preflight=True), 'a backup step')
        self.refused(step(dedup=True), 'file dedup is for copy, move and mirror')
        self.refused(step(transport='btrfs'), 'only mirror steps can use btrfs')
        self.refused(step(key_mode='run', schedule='Mon..Fri 22:00'), 'a key released at each run')

    def test_a_run_job_takes_a_named_schedule_or_a_cron_expression(self):
        self.assertEqual(self.one(step(key_mode='run', schedule='0 3 * * *'))['options']['schedule'], '0 3 * * *')
        self.assertEqual(self.one(step(key_mode='run', schedule='hourly'))['options']['key_mode'], 'run')
        self.assertEqual(self.one(step(schedule='Mon..Fri 22:00'))['options']['schedule'], 'Mon..Fri 22:00', 'a timer on the host reads OnCalendar')

    def test_keep_everything_is_all_zero(self):
        self.assertEqual(set(self.one(step(keep={}))['options']['keep'].values()), {0})

    def test_the_plan_holds_names_of_secrets_only(self):
        s = self.one(step('restic', 'backend'))
        self.assertEqual(s['options']['key_secret'], 'RESTIC-PHOTOS')
        self.assertNotIn('password', json.dumps(s).lower())


def _host(conn, name, addr, inv=None):
    conn.execute(f"""INSERT INTO hosts (hostname, ssh_host, ssh_user, ssh_port, ip_address, created_at, last_scanned_at, inventory_json)
                     VALUES (:n, :a, 'root', 22, :a, {conn.ts(':t')}, {conn.ts(':t')}, :inv)""",
                 {'n': name, 'a': addr, 't': 1700000000, 'inv': json.dumps(inv or {'packages': 'pm apt-get\nhave rsync\n'})})
    return conn.scalar('SELECT host_id FROM hosts WHERE hostname = :n', {'n': name})


def _mount(conn, hid, target, total, used, state='skipped'):
    return conn.scalar("""INSERT INTO mounts (host_id, mount_point, source, filesystem_type, total_bytes, used_bytes, scan_state, mount_options)
                          VALUES (:h, :t, '/dev/x', 'ext4', :tot, :u, :s, 'rw') RETURNING mount_id""",
                       {'h': hid, 't': target, 'tot': total, 'u': used, 's': state})


class Check(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-bk04-'))
        self.db = dbfactory.make(self, self.tmp / 'index.db')
        self.conn = self.db.connect()
        self.db.migrate(self.conn)
        c = self.conn
        self.nas = _host(c, 'nas01', '10.0.0.5')
        self.backup = _host(c, 'backup01', '10.0.0.6', {'packages': 'pm apt-get\nhave rsync\n'})
        _mount(c, self.nas, '/', 100 * GiB, 10 * GiB)
        m = _mount(c, self.nas, '/srv', 100 * GiB, 60 * GiB, 'indexed')
        d = c.scalar("INSERT INTO directories (mount_id, path) VALUES (:m, '/srv/photos') RETURNING dir_id", {'m': m})
        mtime = '1700000000' if c.dialect == 'sqlite' else 'to_timestamp(1700000000)'
        no = 0 if c.dialect == 'sqlite' else False
        c.execute(f"""INSERT INTO file_records (mount_id, dir_id, filename, extension, file_size_bytes, is_directory, is_symlink, modified_at)
                      VALUES (:m, :d, 'a.jpg', 'jpg', :b, :f, :f, {mtime})""", {'m': m, 'd': d, 'b': 30 * GiB, 'f': no})
        _mount(c, self.nas, '/mnt/backup', 40 * GiB, 10 * GiB)
        _mount(c, self.backup, '/', 1000 * GiB, 10 * GiB)
        self.versions('nas01', restic='restic 0.16.4 compiled with go1.22.2 on linux/amd64', borg='borg 1.2.8')
        self.versions('backup01', borg='borg 1.4.0')
        for name in ('RESTIC-PHOTOS', 'S3-ID', 'S3-KEY'):
            self.secret(name)

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def versions(self, host, **tools):
        readings.save(self.conn, host, 'infra', 1700000000, 'test', {'toolbox': {'c': {'versions': tools, 'units': {}, 'restore_tests': [], 'seal': None}}})

    def secret(self, name, policy=None):
        self.conn.execute('DELETE FROM device_credentials WHERE name = :n', {'n': name})
        self.conn.execute("""INSERT INTO device_credentials (cred_uuid, name, username, dek_nonce, wrapped_dek, nonce, ciphertext, created_at, policy_json)
                             VALUES (:u, :n, 'secret', :b, :b, :b, :b, 1700000000, :p)""",
                          {'u': str(uuid.uuid4()), 'n': name, 'b': b'x', 'p': json.dumps(policy) if policy else None})

    def items(self, *steps):
        got = moves.check(self.conn, moves.normalize(plan(*steps)))
        return got['steps'][0]['items']

    def lines(self, *steps, level=None):
        return [it['text'] for it in self.items(*steps) if level in (None, it['level'])]

    def has(self, level, words, *steps):
        items = self.items(*steps)
        hit = [it for it in items if it['level'] == level and words in it['text']]
        self.assertTrue(hit, f'no {level} saying {words!r} in {json.dumps(items, indent=1)}')
        return hit[0]

    def test_the_tool_on_the_runner(self):
        self.has('ok', 'restic 0.16.4', step())
        fix = self.has('crit', 'Kopia is not installed on nas01: install it from the Toolbox', step('kopia'))
        self.assertEqual(fix['fix'], {'toolbox': 'kopia', 'host': 'nas01'})
        self.versions('nas01', restic='restic 0.12.1 compiled with go1.15')
        fix = self.has('crit', 'restic 0.12.1 is older than 0.14', step())
        self.assertEqual(fix['fix'], {'toolbox': 'restic', 'host': 'nas01'})
        self.versions('nas01', kopia=f'{backuptools.kopia_pin()} build: x from: kopia/kopia')
        self.has('ok', f'{backuptools.kopia_pin()}', step('kopia'))

    def test_a_host_with_no_reading_of_its_programs_is_a_warning_with_the_offer(self):
        self.conn.execute("DELETE FROM security_measurements WHERE host = 'nas01'")
        fix = self.has('warn', 'cannot tell whether restic is installed', step())
        self.assertEqual(fix['fix'], {'toolbox': 'restic', 'host': 'nas01'})

    def test_retention_is_deleting(self):
        self.has('warn', 'deletes snapshots of /srv/photos older than the 7 daily, 4 weekly and 12 monthly it keeps, at each run: '
                         'retention is deleting, and gives their space back', step())
        self.assertNotIn('space back', self.has('warn', 'retention is deleting', step(prune='weekly'))['text'])
        self.has('note', 'keeps every snapshot: the repository only grows', step(keep={}))
        self.assertFalse([t for t in self.lines(step(keep={})) if 'retention is deleting' in t])
        self.versions('nas01', kopia=f'{backuptools.kopia_pin()}')
        self.has('note', 'Kopia applies its retention after each snapshot', step('kopia'))

    def test_the_repository_folder(self):
        self.has('warn', "a repository on the source's own disk dies with it", {**step(), 'dst': {'host': 'nas01', 'path': '/srv/repo'}})
        self.has('warn', '/mnt/backup on nas01 has 30.0 GiB free', step())             # 30 GiB of photos, 30 GiB free: under 1.2 times
        self.assertFalse([t for t in self.lines(step()) if 'dies with it' in t], 'another filesystem of the same host')

    def test_the_vault(self):
        self.conn.execute("DELETE FROM device_credentials WHERE name = 'RESTIC-PHOTOS'")
        self.has('crit', 'vault secret RESTIC-PHOTOS, the repository key, is not in the vault', step())
        self.secret('RESTIC-PHOTOS', {'steps': ['tailscale'], 'hosts': [], 'platforms': [], 'sensitive': False})
        self.has('crit', 'its policy has to name the step backup', step())
        self.secret('RESTIC-PHOTOS', {'steps': ['backup'], 'hosts': ['web01'], 'platforms': [], 'sensitive': False})
        self.has('crit', 'its policy has to name nas01', step())
        self.secret('RESTIC-PHOTOS', {'steps': ['backup'], 'hosts': ['nas01'], 'platforms': [], 'sensitive': False})
        self.assertFalse([t for t in self.lines(step(), level='crit') if 'RESTIC-PHOTOS' in t])
        self.conn.execute("DELETE FROM device_credentials WHERE name = 'S3-KEY'")
        self.has('crit', 'vault secret S3-KEY, the credential AWS_SECRET_ACCESS_KEY, is not in the vault', step('restic', 'backend'))

    def test_a_key_released_at_each_run(self):
        self.has('warn', 'Released at each run: the repository key never stays on nas01', step(key_mode='run'))
        self.assertIn('backups stop while the controller is down or its vault is locked', self.has('warn', 'Released at each run', step(key_mode='run'))['text'])
        self.assertFalse([t for t in self.lines(step()) if 'Released at each run' in t])
        self.secret('RESTIC-PHOTOS', {'steps': [], 'hosts': [], 'platforms': [], 'sensitive': True})
        self.has('crit', 'a sensitive secret needs a person\'s step-up at each release, and a scheduled run has nobody to give it', step(key_mode='run'))
        self.assertFalse([t for t in self.lines(step(), level='crit') if 'step-up' in t], 'mode file releases it at deploy, with a person there')

    def test_the_repository_host(self):
        self.has('crit', 'backup01 is not set up for deploys', step('restic', 'host'))
        self.conn.execute("INSERT INTO deploy_access (host, state, updated_at) VALUES ('backup01', 'ready', 1)")
        self.assertFalse([t for t in self.lines(step('restic', 'host')) if 'set up for deploys' in t])
        self.has('note', 'rclone is not installed on backup01: the deploy installs rclone with apt-get', step('restic', 'host'))
        self.has('ok', 'borg 1.4.0 on backup01', step('borg', 'host'))
        self.versions('backup01')
        fix = self.has('crit', 'Borg is not installed on backup01, which holds the repository: install it from the Toolbox', step('borg', 'host'))
        self.assertEqual(fix['fix'], {'toolbox': 'borg', 'host': 'backup01'})
        self.has('crit', 'repository host nowhere has not been scanned', {**step('restic', 'host'), 'dst': {'host': 'nowhere', 'path': '/r'}})

    def test_borg_of_another_major_version_on_the_repository_host(self):
        self.conn.execute("INSERT INTO deploy_access (host, state, updated_at) VALUES ('backup01', 'ready', 1)")
        self.versions('backup01', borg='borg 2.0.0b14')
        self.has('crit', 'backup01: borg 2.0.0 is not supported', step('borg', 'host'))

    def test_a_backend(self):
        self.has('note', 'an object lock or bucket versioning on the backend protects the repository', step('restic', 'backend'))

    def test_two_borg_jobs_on_one_repository(self):
        two = moves.check(self.conn, moves.normalize(plan(step('borg'), {**step('borg'), 'src': {'host': 'nas01', 'path': '/srv/music'}})))
        for st in two['steps']:
            self.assertTrue([it for it in st['items'] if it['level'] == 'warn' and 'wait for each other' in it['text']], st)
        one = moves.check(self.conn, moves.normalize(plan(step(), {**step(), 'src': {'host': 'nas01', 'path': '/srv/music'}})))
        self.assertFalse([it for st in one['steps'] for it in st['items'] if 'wait for each other' in it['text']], 'restic has several writers')

    def test_the_check_counts_its_levels_and_the_source_size(self):
        got = moves.check(self.conn, moves.normalize(plan(step(), name='p')))
        self.assertEqual(got['steps'][0]['runner'], 'nas01')
        self.assertEqual(got['bytes'], 30 * GiB)
        self.assertEqual(got['crit'], sum(1 for it in got['steps'][0]['items'] if it['level'] == 'crit'))

    def test_the_jobs_deploy_makes_every_kind_now(self):
        """BK-05 to BK-08 deploy the local, backend and host kinds (test_backup_jobs, test_backup_hostkind), and BK-09 a key released at
        each run (test_backup_runmode): the deploy refuses none of them any more. A report stores nothing."""
        pid = moves.save_plan(self.conn, plan(step(key_mode='run', schedule='30 2 * * *')), 'test')
        saved = moves.get_plan(self.conn, pid)
        self.assertEqual(saved['steps'][0]['method'], 'backup', 'saved')
        items = jobs.deploy_items(self.db, self.conn, saved, 'report', None, 'test')
        self.assertEqual([it['host'] for it in items], ['nas01'])
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM jobs'), 0, 'nothing stored')

    def test_the_downloadable_script_reports_a_backup_step_and_never_runs_it(self):
        text = moves.script(self.conn, plan(step(), {'method': 'copy', 'src': {'host': 'nas01', 'path': '/srv/a'}, 'dst': {'host': 'nas01', 'path': '/mnt/backup/a'}}))
        self.assertIn('backup nas01:/srv/photos -> restic nas01:/mnt/backup/photos', text)
        self.assertIn('backup steps need their repository key from the vault: deploy the plan from StorageForge', text)
        self.assertNotIn('RESTIC-PHOTOS', text.split('PLAN=')[1].split('\n')[0])
        if shutil.which('bash'):
            self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0)
        backend = moves.script(self.conn, plan(step('restic', 'backend')))
        self.assertIn('backup nas01:/srv/photos -> restic s3:s3.example.com/photos/nas01', backend)


class Api(unittest.TestCase):
    def setUp(self):
        from storageforge_index import server, users
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-bk04api-'))
        self.db = dbfactory.make(self, self.tmp / 'idx.db')
        self.conn = self.db.connect()
        self.db.migrate(self.conn)
        _host(self.conn, 'nas01', '10.0.0.5')
        users.create(self.conn, 'alice', 'a long enough password')
        self.client = server.create_app(server.App(self.db), 's' * 48).test_client()
        sign_in(self.client, 'alice')

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_a_plan_with_a_backup_step_is_saved_and_checked(self):
        body = plan(step())
        r = self.client.post('/api/moves', json=body)
        self.assertEqual(r.status_code, 201, r.get_json())
        self.assertEqual(r.get_json()['steps'][0]['options']['tool'], 'restic')
        r = self.client.post('/api/moves/check', json=body)
        self.assertEqual(r.status_code, 200)
        fixes = [it['fix'] for it in r.get_json()['steps'][0]['items'] if it.get('fix')]
        self.assertIn({'toolbox': 'restic', 'host': 'nas01'}, fixes)
        form = self.client.get('/api/moves').get_json()['backup']
        self.assertEqual(form['backends']['borg'], [])
        self.assertEqual(form['credentials']['restic:s3'], ['AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN'])
        self.assertIn('backups stop while the controller is down', form['run_warning'])
        r = self.client.post('/api/moves', json=plan(step('borg', 'backend'), name='other'))
        self.assertEqual(r.status_code, 400)
        self.assertIn('Borg reaches a folder or another host over SSH only', r.get_json()['error'])


if __name__ == '__main__':
    unittest.main()
