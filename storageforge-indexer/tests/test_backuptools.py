"""The adapter per backup tool (backuptools.py, design 2026-11-27-backup-tools-design, BK-03): what each tool can reach and which
versions it runs, the credential names a backend may set, the words of every verb for each tool and kind, the parsers of what the tools
print, and the Bash of storageforge-job, which is built from the same tables and runs the same words (Bash, against stand-in tools)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from storageforge_index import backuptools as bt
from storageforge_index import pqpolicy

KEY = 'k3y-0f-the-rep0-NEVER-a-word'
SECRETS = {'AWS_ACCESS_KEY_ID': 'AKIAEXAMPLEKEYID', 'AWS_SECRET_ACCESS_KEY': 's3cr3t/acc3ss=key'}


def job(tool='restic', kind='local', **kw):
    j = {'id': 'p12-s1', 'tool': tool, 'kind': kind, 'src': '/srv/photos', 'host': 'nas01', 'key_secret': 'RESTIC-PHOTOS',
         'keep': {'daily': 7, 'weekly': 4, 'monthly': 12}}
    if kind in ('local', 'host'):
        j['repo'] = '/srv/backup/photos'
    if kind == 'host':
        j.update(repo_host='backup01', repo_port=2222)
    if kind == 'backend':
        j.update(backend='s3', where='s3.example.com/photos/nas01',
                 credentials=[{'env': 'AWS_ACCESS_KEY_ID', 'secret': 'S3-ID'}, {'env': 'AWS_SECRET_ACCESS_KEY', 'secret': 'S3-KEY'}])
    j.update(kw)
    return bt.validate(j)


def argvs(cmds):
    return [c['argv'] for c in cmds]


class Targets(unittest.TestCase):
    def test_borg_with_a_backend_is_refused_with_the_reason(self):
        self.assertEqual(bt.target_refusal('borg', 'backend', 's3'), bt.BORG_BACKEND)
        self.assertIn('use restic or Kopia', bt.BORG_BACKEND)
        with self.assertRaisesRegex(ValueError, 'Borg reaches a folder or another host over SSH only'):
            job('borg', 'backend')

    def test_each_tool_reaches_its_kinds_and_backends(self):
        for tool in bt.TOOLS:
            for kind in ('local', 'host'):
                self.assertIsNone(bt.target_refusal(tool, kind), (tool, kind))
        for b in bt.BACKENDS['restic']:
            self.assertIsNone(bt.target_refusal('restic', 'backend', b))
        for b in bt.BACKENDS['kopia']:
            self.assertIsNone(bt.target_refusal('kopia', 'backend', b))
        self.assertIn('reaches these backends', bt.target_refusal('kopia', 'backend', 'swift'))
        self.assertIn('reaches these backends', bt.target_refusal('restic', 'backend', 'gcs'))
        self.assertIn('tool must be', bt.target_refusal('duplicati', 'local'))

    def test_append_only_is_for_restic_or_borg_on_another_host(self):
        self.assertIsNone(bt.append_only_refusal('restic', 'host'))
        self.assertIsNone(bt.append_only_refusal('borg', 'host'))
        self.assertEqual(bt.append_only_refusal('kopia', 'host'), bt.KOPIA_APPEND_ONLY)
        self.assertEqual(bt.append_only_refusal('restic', 'local'), bt.APPEND_ONLY_KIND)
        self.assertTrue(job('borg', 'host', append_only=True)['append_only'])
        with self.assertRaisesRegex(ValueError, 'Kopia cannot keep an append-only'):
            job('kopia', 'host', append_only=True)


class Versions(unittest.TestCase):
    def test_what_each_tool_prints_reads_as_a_version(self):
        self.assertEqual(bt.parse_version('restic', 'restic 0.16.4 compiled with go1.21.6 on linux/amd64'), (0, 16, 4))
        self.assertEqual(bt.parse_version('restic', 'restic 0.14.0 (v0.14.0-0-g1234) compiled with go1.19.8 on linux/amd64'), (0, 14, 0))
        self.assertEqual(bt.parse_version('borg', 'borg 1.2.8'), (1, 2, 8))
        self.assertEqual(bt.parse_version('kopia', '0.19.0 build: 1a2b3c from: kopia/kopia'), (0, 19, 0))
        self.assertIsNone(bt.parse_version('restic', 'command not found'))
        self.assertIsNone(bt.parse_version('restic', ''))

    def test_the_floors(self):
        self.assertIn('older than 0.14', bt.version_refusal('restic', 'restic 0.13.1 compiled with go'))
        self.assertIsNone(bt.version_refusal('restic', 'restic 0.14.0 compiled with go'))
        self.assertIn('restic 0.17', bt.version_refusal('restic', 'restic 0.16.4', 'rest', 'backend'))
        self.assertIsNone(bt.version_refusal('restic', 'restic 0.17.0', 'rest', 'backend'))
        self.assertIsNone(bt.version_refusal('restic', 'restic 0.16.4', 's3', 'backend'))
        self.assertIn('older than 1.2', bt.version_refusal('borg', 'borg 1.1.18'))
        self.assertIsNone(bt.version_refusal('borg', 'borg 1.2.4'))
        self.assertIsNone(bt.version_refusal('borg', 'borg 1.4.0'))
        self.assertIn('not supported', bt.version_refusal('borg', 'borg 2.0.0b14'))
        self.assertIn('not installed', bt.version_refusal('kopia', None))
        self.assertIn('cannot read the version', bt.version_refusal('borg', 'borg: error'))

    def test_kopia_runs_the_version_the_toolbox_pins(self):
        catalog = (Path(bt.__file__).parent / 'catalog' / 'kopia.yaml').read_text()
        self.assertIn(f'app_version: {bt.kopia_pin()}\n', catalog)
        self.assertIsNone(bt.version_refusal('kopia', f'{bt.kopia_pin()} build: x from: kopia/kopia'))
        self.assertIn('install it from the Toolbox', bt.version_refusal('kopia', '0.18.2 build: x'))


class Credentials(unittest.TestCase):
    def test_only_the_names_of_the_backend_are_allowed(self):
        self.assertIsNone(bt.credential_refusal('restic', 's3', 'AWS_SECRET_ACCESS_KEY'))
        self.assertIsNone(bt.credential_refusal('kopia', 'b2', 'B2_KEY'))
        for env in ('LD_PRELOAD', 'PATH', 'BORG_RSH', 'RESTIC_PASSWORD', 'KOPIA_PASSWORD', 'B2_KEY'):
            with self.subTest(env):
                self.assertIn('is not a credential restic takes for s3', bt.credential_refusal('restic', 's3', env))
        self.assertIn('takes no credentials', bt.credential_refusal('borg', None, 'AWS_ACCESS_KEY_ID'))

    def test_a_job_names_credentials_by_vault_secret(self):
        with self.assertRaisesRegex(ValueError, 'LD_PRELOAD is not a credential'):
            job('restic', 'backend', credentials=[{'env': 'LD_PRELOAD', 'secret': 'X'}])
        with self.assertRaisesRegex(ValueError, 'name of a vault secret'):
            job('restic', 'backend', credentials=[{'env': 'AWS_ACCESS_KEY_ID', 'secret': 'not a name'}])
        with self.assertRaisesRegex(ValueError, 'named twice'):
            job('restic', 'backend', credentials=[{'env': 'AWS_ACCESS_KEY_ID', 'secret': 'A'}] * 2)
        with self.assertRaisesRegex(ValueError, 'at most 8'):
            job('restic', 'backend', credentials=[{'env': 'AWS_ACCESS_KEY_ID', 'secret': 'A'}] * 9)

    def test_file_credentials_are_files_and_every_name_is_in_the_bash(self):
        for (tool, backend), envs in bt.CREDENTIALS.items():
            for env in envs:
                self.assertIn(f'{tool}:{backend}:{env}', bt.BASH)
        self.assertEqual(set(bt.FILE_CREDENTIALS), {'GOOGLE_APPLICATION_CREDENTIALS', 'RCLONE_CONFIG_SECRET'})


class Where(unittest.TestCase):
    def test_an_address_with_a_password_is_refused(self):
        self.assertIn('put the password in the vault', bt.where_refusal('restic', 'rest', 'https://user:pass@backup.example:8000/photos'))
        self.assertIn('put the password in the vault', bt.where_refusal('kopia', 'webdav', 'https://u@dav.example/x'))

    def test_shapes(self):
        for backend, where in (('s3', 's3.amazonaws.com/photos/nas01'), ('s3', 'http://minio:9000/photos'), ('b2', 'photos:nas01'),
                               ('rest', 'https://backup.example:8000/photos'), ('rclone', 'gdrive:backups/nas01'), ('azure', 'photos'),
                               ('gs', 'photos:/nas01'), ('swift', 'photos:/nas01')):
            self.assertIsNone(bt.where_refusal('restic', backend, where), (backend, where))
        for backend, where in (('s3', 'photos'), ('rest', 'backup.example'), ('rclone', 'nocolon'), ('b2', 'a/b')):
            self.assertIsNotNone(bt.where_refusal('restic', backend, where), (backend, where))
        for where in ('-o evil', 'a b', "a'b", 'a"b', 'a\nb', '', '$(x)', 'a`b`'):
            self.assertIn('no spaces, quotes', bt.where_refusal('restic', 's3', where), repr(where))

    def test_kopia_storage_words(self):
        self.assertEqual(bt.kopia_storage('s3', 's3.amazonaws.com/photos/nas01'), ['s3', '--bucket=photos', '--endpoint=s3.amazonaws.com', '--prefix=nas01/'])
        self.assertEqual(bt.kopia_storage('s3', 'http://minio:9000/photos'), ['s3', '--bucket=photos', '--endpoint=minio:9000', '--disable-tls'])
        self.assertEqual(bt.kopia_storage('b2', 'photos:nas01'), ['b2', '--bucket=photos', '--prefix=nas01/'])
        self.assertEqual(bt.kopia_storage('azure', 'photos'), ['azure', '--container=photos'])
        self.assertEqual(bt.kopia_storage('gcs', 'photos:x', {'GOOGLE_APPLICATION_CREDENTIALS': '/etc/storageforge/jobs/j.gcs.json'}),
                         ['gcs', '--bucket=photos', '--prefix=x/', '--credentials-file=/etc/storageforge/jobs/j.gcs.json'])
        self.assertEqual(bt.kopia_storage('rclone', 'gdrive:nas01'), ['rclone', '--remote-path=gdrive:nas01'])
        self.assertEqual(bt.restic_repository('b2', 'photos:nas01'), 'b2:photos:nas01')


class Validate(unittest.TestCase):
    def test_defaults(self):
        j = job()
        self.assertEqual((j['prune'], j['check'], j['check_data'], j['key_mode'], j['compression']), ('with-retention', 'weekly', 0, 'file', None))
        self.assertEqual(j['keep'], {'last': 0, 'hourly': 0, 'daily': 7, 'weekly': 4, 'monthly': 12, 'yearly': 0})

    def test_refusals(self):
        for kw, why in (({'id': 'P1'}, 'job id'), ({'src': 'srv'}, 'absolute path'), ({'src': '/srv/../etc'}, 'absolute path'),
                        ({'repo': '/srv/photos/repo'}, 'inside it'), ({'repo': '/srv/photos'}, 'inside it'), ({'host': 'a:b'}, 'host name'),
                        ({'key_secret': ''}, 'vault secret'), ({'keep': {'daily': 10000}}, 'keep daily'), ({'keep': {'often': 1}}, 'retention keeps'),
                        ({'keep': {'daily': True}}, 'keep daily'), ({'compression': 'zstd'}, 'restic compression'), ({'check_data': 101}, 'percentage'),
                        ({'excludes': ['a\nb']}, 'exclude rule'), ({'key_mode': 'agent'}, 'key mode'), ({'prune': 'never'}, 'prune'),
                        ({'append_only': True}, 'append-only needs')):
            with self.subTest(kw), self.assertRaisesRegex(ValueError, why):
                job(**kw)
        with self.assertRaisesRegex(ValueError, 'port'):
            job('borg', 'host', repo_port=70000)
        with self.assertRaisesRegex(ValueError, 'repository host'):
            job('borg', 'host', repo_host='-oProxyCommand=x')

    def test_retention_is_deleting(self):
        self.assertEqual(bt.retention_sentence(job()), 'deletes snapshots of /srv/photos older than the 7 daily, 4 weekly and 12 monthly it keeps, '
                                                       'at each run: retention is deleting, and gives their space back')
        self.assertEqual(bt.retention_sentence(job(keep={})), 'keeps every snapshot: the repository only grows')


class Words(unittest.TestCase):
    def test_restic_local(self):
        j = job(excludes=['*.tmp'], one_fs=True, compression='max', check_data=10)
        self.assertEqual(argvs(bt.words(j, 'backup', bw=500)), [['restic', 'backup', '--json', '--tag=sf-job:p12-s1', '--host=nas01', '--one-file-system',
                                                                 '--exclude-file=/var/lib/storageforge/jobs/p12-s1/excludes', '--compression=max',
                                                                 '--limit-upload=500', '/srv/photos']])
        self.assertEqual(argvs(bt.words(j, 'forget')), [['restic', 'forget', '--json', '--tag=sf-job:p12-s1', '--host=nas01', '--group-by=host,tags',
                                                         '--keep-daily=7', '--keep-weekly=4', '--keep-monthly=12', '--prune']])
        self.assertIn('--dry-run', argvs(bt.words(j, 'forget-dry'))[0])
        self.assertNotIn('--prune', argvs(bt.words(j, 'forget-dry'))[0])
        self.assertEqual(argvs(bt.words(j, 'check')), [['restic', 'check', '--read-data-subset=10%']])
        self.assertEqual(argvs(bt.words(job(check_data=100), 'check')), [['restic', 'check', '--read-data']])
        self.assertEqual(argvs(bt.words(j, 'ls', snapshot='3f2a9c1e', rel='2026/june')), [['restic', 'ls', '--json', '3f2a9c1e', '/srv/photos/2026/june']])
        self.assertEqual(argvs(bt.words(j, 'restore', snapshot='3f2a9c1e', rel='a.jpg', target='/srv/photos/a.jpg.restored-1')),
                         [['restic', 'restore', '3f2a9c1e', '--target=/srv/photos/a.jpg.restored-1', '--include=/srv/photos/a.jpg']])
        env = bt.words(j, 'backup')[0]['env']
        self.assertEqual(env, {'RESTIC_REPOSITORY': '/srv/backup/photos', 'RESTIC_PASSWORD_FILE': '/etc/storageforge/jobs/p12-s1.repokey',
                               'RESTIC_CACHE_DIR': '/var/cache/storageforge/restic/p12-s1'})

    def test_restic_backend_and_host(self):
        env = bt.words(job('restic', 'backend'), 'snapshots')[0]['env']
        self.assertEqual(env['RESTIC_REPOSITORY'], 's3:s3.example.com/photos/nas01')
        self.assertNotIn('AWS_ACCESS_KEY_ID', env, 'a credential comes from the env file on the host, never from the words')
        a = argvs(bt.words(job('restic', 'host'), 'snapshots'))[0]
        self.assertEqual(a[:4], ['restic', '-o', 'rclone.program=ssh', '-o'])
        # the policy's key exchange word comes first (pqpolicy): ssh keeps the first value of an option
        self.assertTrue(a[4].startswith(f"rclone.args={pqpolicy.word('strict')} -o BatchMode=yes") and a[4].endswith(' -o StrictHostKeyChecking=yes storageforge-deploy@backup01'), a[4])
        self.assertIn('-p 2222', a[4])
        self.assertEqual(bt.words(job('restic', 'host'), 'snapshots')[0]['env']['RESTIC_REPOSITORY'], 'rclone:storageforge:p12-s1')
        gs = job('restic', 'backend', backend='gs', where='photos:/x', credentials=[{'env': 'GOOGLE_APPLICATION_CREDENTIALS', 'secret': 'G'}])
        self.assertEqual(bt.words(gs, 'check')[0]['env']['GOOGLE_APPLICATION_CREDENTIALS'], '/etc/storageforge/jobs/p12-s1.gcs.json')

    def test_borg(self):
        j = job('borg', excludes=['*.tmp'], compression='zstd,3', check_data=5)
        self.assertEqual(argvs(bt.words(j, 'backup')), [['borg', 'create', '--json', '--lock-wait=600', '--exclude-from=/var/lib/storageforge/jobs/p12-s1/excludes',
                                                         '--compression=zstd,3', '::sf-p12-s1.{now:%Y-%m-%dT%H:%M:%S}', '/srv/photos']])
        self.assertEqual(argvs(bt.words(j, 'forget')), [['borg', 'prune', '--lock-wait=600', '--list', '--glob-archives=sf-p12-s1.*',
                                                         '--keep-daily=7', '--keep-weekly=4', '--keep-monthly=12'], ['borg', 'compact', '--lock-wait=600']])
        self.assertEqual(argvs(bt.words(job('borg', prune='weekly'), 'forget')), [['borg', 'prune', '--lock-wait=600', '--list', '--glob-archives=sf-p12-s1.*',
                                                                                 '--keep-daily=7', '--keep-weekly=4', '--keep-monthly=12']])
        self.assertEqual(argvs(bt.words(j, 'check')), [['borg', 'check', '--lock-wait=600', '--verify-data']])
        snap = 'sf-p12-s1.2026-10-02T03:00:00'
        self.assertEqual(argvs(bt.words(j, 'ls', snapshot=snap, rel='june')),
                         [['borg', 'list', '--format={type}{TAB}{size}{TAB}{isomtime}{TAB}{path}{NUL}', f'::{snap}', 'pp:srv/photos/june']])
        r = bt.words(j, 'restore', snapshot=snap, rel='-x.jpg', target='/srv/photos/-x.jpg.restored-1')[0]
        self.assertEqual((r['argv'], r['cwd']), (['borg', 'extract', f'::{snap}', 'pp:srv/photos/-x.jpg'], '/srv/photos/-x.jpg.restored-1'))
        self.assertEqual(r['env']['BORG_PASSCOMMAND'], 'cat /etc/storageforge/jobs/p12-s1.repokey')
        self.assertEqual(r['env']['BORG_BASE_DIR'], '/var/lib/storageforge/borg/p12-s1')
        h = bt.words(job('borg', 'host'), 'snapshots')[0]['env']
        self.assertEqual(h['BORG_REPO'], 'ssh://storageforge-deploy@backup01:2222/srv/backup/photos')
        self.assertTrue(h['BORG_RSH'].startswith(f"ssh {pqpolicy.word('strict')} -o BatchMode=yes") and '-i /etc/storageforge/jobs/p12-s1.key' in h['BORG_RSH'])

    def test_kopia(self):
        j = job('kopia', excludes=['*.tmp', '-dash'], compression='zstd', check_data=3)
        g = ['kopia', '--config-file=/etc/storageforge/jobs/p12-s1.kopia/repository.config', '--log-dir=/var/cache/storageforge/kopia/p12-s1/logs']
        who = ['--override-username=sf-p12-s1', '--override-hostname=nas01', '--cache-directory=/var/cache/storageforge/kopia/p12-s1', '--no-persist-credentials']
        self.assertEqual(argvs(bt.words(j, 'create')), [g + ['repository', 'create', 'filesystem', '--path=/srv/backup/photos'] + who, g + ['maintenance', 'set', '--owner=me']])
        self.assertEqual(argvs(bt.words(j, 'policy')), [g + ['policy', 'set', '/srv/photos', '--keep-latest=0', '--keep-hourly=0', '--keep-daily=7', '--keep-weekly=4',
                                                             '--keep-monthly=12', '--keep-annual=0', '--compression=zstd', '--one-file-system=false', '--clear-ignore',
                                                             '--add-ignore=*.tmp', '--add-ignore=-dash']])
        self.assertEqual(argvs(bt.words(j, 'forget-dry')), [g + ['snapshot', 'expire', '/srv/photos']])
        self.assertEqual(argvs(bt.words(j, 'forget')), [g + ['snapshot', 'expire', '/srv/photos', '--delete']])
        self.assertEqual(argvs(bt.words(j, 'check')), [g + ['snapshot', 'verify', '--verify-files-percent=3', '--sources=sf-p12-s1@nas01:/srv/photos']])
        self.assertEqual(argvs(bt.words(j, 'ls', snapshot='k' + 'a' * 32, rel='june/')), [g + ['ls', '-l', 'k' + 'a' * 32 + '/june']])
        self.assertEqual(bt.words(j, 'backup')[0]['password_from'], '/etc/storageforge/jobs/p12-s1.repokey')
        self.assertNotIn('KOPIA_PASSWORD', bt.words(j, 'backup')[0]['env'])
        self.assertIn('KOPIA_PASSWORD=<from /etc/storageforge/jobs/p12-s1.repokey>', bt.shell(bt.words(j, 'backup')[0]))
        b = job('kopia', 'backend', backend='b2', where='photos:nas01', credentials=[{'env': 'B2_KEY_ID', 'secret': 'A'}, {'env': 'B2_KEY', 'secret': 'B'}])
        self.assertEqual(argvs(bt.words(b, 'exists'))[0][3:8], ['repository', 'connect', 'b2', '--bucket=photos', '--prefix=nas01/'])
        h = argvs(bt.words(job('kopia', 'host'), 'exists'))[0]
        self.assertEqual(h[5:12], ['sftp', '--path=/', '--host=backup01', '--port=2222', '--username=storageforge-deploy', '--external', '--ssh-command=/etc/storageforge/jobs/p12-s1.kopia/ssh'])
        self.assertNotIn('ConnectTimeout', h[12], 'the route chooses it, at each call')

    def test_keep_everything(self):
        j = job(keep={})
        self.assertEqual(bt.words(j, 'forget'), [])
        self.assertEqual(bt.words(job('borg', keep={}), 'forget-dry'), [])
        self.assertIn(f'--keep-latest={bt.KOPIA_KEEP_ALL}', argvs(bt.words(job('kopia', keep={}), 'policy'))[0])

    def test_retention_looks_only_at_the_jobs_own_snapshots(self):
        import fnmatch
        mine, other = job('borg'), job('borg', id='p12-s1-2')
        glob = argvs(bt.words(mine, 'forget'))[0][4].split('=', 1)[1]
        self.assertTrue(fnmatch.fnmatchcase('sf-p12-s1.2026-10-02T03:00:00', glob))
        self.assertFalse(fnmatch.fnmatchcase('sf-p12-s1-2.2026-10-02T03:00:00', glob), 'another job whose id starts with this one')
        self.assertIn('--tag=sf-job:p12-s1', argvs(bt.words(job(), 'forget'))[0])
        self.assertIn('--override-username=sf-p12-s1', argvs(bt.words(job('kopia'), 'exists'))[0])

    def test_no_value_reads_as_an_option_and_the_ids_are_checked(self):
        j = job(src='/-rf', repo='/-x/repo', excludes=['--exclude=/'])
        for tool in bt.TOOLS:
            jj = job(tool, src='/-rf', repo='/-x/repo', excludes=['--exclude=/'])
            for verb in bt.VERBS:
                kw = {}
                if verb in ('ls', 'restore'):
                    kw = {'snapshot': {'restic': 'abcdef12', 'borg': 'sf-p12-s1.2026-10-02T03:00:00', 'kopia': 'k' + 'b' * 32}[tool], 'rel': '-a', 'target': '/-t'}
                for c in bt.words(jj, verb, **kw):
                    for w in c['argv'][1:]:
                        self.assertFalse(w.startswith('-') and not w.startswith('--') and w not in ('-o', '-l'), (tool, verb, w))
                        self.assertNotIn('\n', w)
                    self.assertNotIn('--exclude=/', c['argv'], 'an exclude rule is a line of a file, never a word')
        self.assertEqual(j['src'], '/-rf')
        for tool, bad in (('restic', '-x'), ('borg', 'sf-a-2026'), ('kopia', 'zz')):
            with self.assertRaisesRegex(ValueError, 'snapshot id'):
                bt.words(job(tool), 'ls', snapshot=bad)
        with self.assertRaisesRegex(ValueError, 'bad path'):
            bt.words(job(), 'ls', snapshot='abcdef12', rel='../etc')

    def test_the_conf_holds_names_and_plain_settings(self):
        text = bt.conf_lines(job('kopia', 'backend', backend='s3', where='s3.example.com/photos/x'))
        self.assertIn("TOOL=kopia\nREPO_KIND=backend\nREPO=s3.example.com/photos/x\n", text)
        self.assertIn('KEY_NAME=RESTIC-PHOTOS\n', text)
        self.assertIn("KOPIA_STORAGE=(s3 --bucket=photos --endpoint=s3.example.com --prefix=x/)\n", text)
        self.assertIn('KEEP_DAILY=7\n', text)


RESTIC_SNAPSHOTS = json.dumps([
    {'time': '2026-10-02T03:00:00.123456789+02:00', 'tree': 'aa', 'paths': ['/srv/photos'], 'hostname': 'nas01', 'tags': ['sf-job:p12-s1'],
     'id': '3f2a9c1e' + '0' * 56, 'short_id': '3f2a9c1e', 'summary': {'total_bytes_processed': 1234}},
    {'time': '2026-10-03T03:00:00Z', 'paths': ['/srv/photos'], 'id': '9b1c' + '1' * 60},
    {'time': 'x', 'id': 'not-hex'}, 'junk'])
BORG_LIST = json.dumps({'archives': [{'archive': 'sf-p12-s1.2026-10-02T03:00:00', 'id': 'ab', 'time': '2026-10-02T03:00:00.000000'},
                                     {'archive': 'manual-2026', 'time': '2026-10-01T03:00:00'}], 'repository': {}})
KOPIA_LIST = json.dumps([{'id': 'f' * 32, 'source': {'host': 'nas01', 'userName': 'sf-p12-s1', 'path': '/srv/photos'}, 'startTime': '2026-10-02T03:00:00.5Z',
                          'rootEntry': {'obj': 'k' + 'c' * 32, 'summ': {'size': 99}}}])


class Parsers(unittest.TestCase):
    def test_snapshots(self):
        r = bt.parse_snapshots('restic', RESTIC_SNAPSHOTS)
        self.assertEqual([s['id'][:4] for s in r], ['9b1c', '3f2a'])
        self.assertEqual(r[1]['time'], 1790902800)     # 03:00 at +02:00
        self.assertEqual((r[1]['size'], r[1]['paths']), (1234, ['/srv/photos']))
        b = bt.parse_snapshots('borg', BORG_LIST)
        self.assertEqual([s['id'] for s in b], ['sf-p12-s1.2026-10-02T03:00:00'])
        k = bt.parse_snapshots('kopia', KOPIA_LIST)
        self.assertEqual((k[0]['id'], k[0]['size'], k[0]['paths']), ('k' + 'c' * 32, 99, ['/srv/photos']))
        for tool in bt.TOOLS:
            self.assertEqual(bt.parse_snapshots(tool, 'Fatal: wrong password'), [])

    def test_listing(self):
        restic = '\n'.join([json.dumps({'time': '2026', 'struct_type': 'snapshot'}),
                            json.dumps({'name': 'june', 'type': 'dir', 'path': '/srv/photos/june', 'mtime': '2026-06-01T00:00:00Z', 'struct_type': 'node'}),
                            json.dumps({'name': 'a.jpg', 'type': 'file', 'path': '/srv/photos/june/a.jpg', 'size': 5, 'struct_type': 'node'}),
                            json.dumps({'name': 'b.jpg', 'type': 'file', 'path': '/srv/photos/b.jpg', 'size': 7, 'mtime': '2026-06-02T00:00:00Z', 'struct_type': 'node'}),
                            json.dumps({'name': 'dev', 'type': 'dev', 'path': '/srv/photos/dev'})])
        self.assertEqual(bt.parse_listing('restic', restic, '/srv/photos'),
                         [{'type': 'f', 'size': 7, 'mtime': 1780358400, 'name': 'b.jpg'}, {'type': 'd', 'size': 0, 'mtime': 1780272000, 'name': 'june'}])
        borg = 'f\t12\t2026-06-01T00:00:00.000000\ta b.jpg\nd\t0\t2026-06-01T00:00:00\tjune\nx\t1\t2\tdev\nf\tbad\t2026\tc\n'
        self.assertEqual([e['name'] for e in bt.parse_listing('borg', borg)], ['a b.jpg', 'june'])
        kopia = ('drwxr-xr-x            0 2026-06-01 00:00:00 UTC k0123456789abcdef0123456789abcdef  june/\n'
                 '-rw-r--r--         1234 2026-06-02 00:00:00 UTC 0123456789abcdef0123456789abcdef  a b.jpg\n')
        self.assertEqual(bt.parse_listing('kopia', kopia), [{'type': 'f', 'size': 1234, 'mtime': 1780358400, 'name': 'a b.jpg'},
                                                            {'type': 'd', 'size': 0, 'mtime': 1780272000, 'name': 'june'}])
        many = '\n'.join(f'f\t1\t2026-06-01T00:00:00\tf{i:05}' for i in range(2500))
        self.assertEqual(len(bt.parse_listing('borg', many)), bt.LIST_MAX)

    def test_summary(self):
        r = '{"message_type":"status","percent_done":0.5}\n{"message_type":"summary","data_added":4096,"total_files_processed":12,"snapshot_id":"3f2a9c1e"}\n'
        self.assertEqual(bt.parse_summary('restic', r), {'snapshot': '3f2a9c1e', 'bytes': 4096, 'files': 12})
        b = json.dumps({'archive': {'name': 'sf-p12-s1.2026-10-02T03:00:00', 'stats': {'nfiles': 3, 'deduplicated_size': 77}}})
        self.assertEqual(bt.parse_summary('borg', b), {'snapshot': 'sf-p12-s1.2026-10-02T03:00:00', 'bytes': 77, 'files': 3})
        k = json.dumps({'id': 'f' * 32, 'rootEntry': {'obj': 'k' + 'c' * 32}, 'stats': {'fileCount': 9}})
        self.assertEqual(bt.parse_summary('kopia', 'Snapshotting...\n' + k), {'snapshot': 'k' + 'c' * 32, 'bytes': None, 'files': 9})
        self.assertEqual(bt.parse_summary('borg', 'no'), {'snapshot': None, 'bytes': None, 'files': None})

    def test_retention(self):
        r = json.dumps([{'tags': ['sf-job:p12-s1'], 'keep': [{'id': 'a' * 64}], 'remove': [{'id': 'b' * 64, 'time': '2026-10-02T03:00:00Z'}]},
                        {'remove': None}])
        self.assertEqual(bt.parse_retention('restic', r), [{'id': 'b' * 64, 'time': 1790910000}])
        b = ('Keeping archive (rule: daily #1):    sf-p12-s1.2026-10-03T03:00:00     Sat, 2026-10-03 03:00:00 [aa]\n'
             'Would prune:                        sf-p12-s1.2026-10-02T03:00:00     Fri, 2026-10-02 03:00:00 [bb]\n')
        self.assertEqual(bt.parse_retention('borg', b), [{'id': 'sf-p12-s1.2026-10-02T03:00:00', 'time': 1790910000}])
        k = 'Would delete k0123456789abcdef0123456789abcdef 2026-10-02 03:00:00 UTC\n'
        self.assertEqual(bt.parse_retention('kopia', k), [{'id': 'k0123456789abcdef0123456789abcdef', 'time': 1790910000}])


STAND_IN = r"""#!/bin/bash
# a stand-in backup tool: records its words, its working folder and its environment, prints what the test left for it
n=$(ls "$FAKE_DIR" | grep -c '^call\.' || true); n=$((n / 3 + 1))
printf '%s\0' "$(basename "$0")" "$@" >"$FAKE_DIR/call.$n.argv"
env -0 >"$FAKE_DIR/call.$n.env"; pwd >"$FAKE_DIR/call.$n.cwd"
t=$(basename "$0")
[[ -f $FAKE_DIR/out.$t ]] && cat "$FAKE_DIR/out.$t"
[[ -f $FAKE_DIR/err.$t ]] && cat "$FAKE_DIR/err.$t" >&2
rc=$(cat "$FAKE_DIR/rc.$t" 2>/dev/null || echo 0)
[[ -f $FAKE_DIR/once ]] && rm -f "$FAKE_DIR/rc.$t" "$FAKE_DIR/err.$t"     # the answer was for the first call only
exit "$rc"
"""
# an OpenSSH that knows every key exchange StorageForge allows, which is the one words() writes its line for: the list of the ssh of the
# machine the tests run on (10.2 has no mlkem768nistp256-sha256) is not what they are about
ALL_KEX_SSH = ('#!/bin/bash\n[[ $* == "-Q kex" ]] || { echo "stand-in ssh: $*" >&2; exit 1; }\n'
               f"printf '%s\\n' {' '.join(pqpolicy.PQ_KEX + pqpolicy.CLASSICAL_KEX)}\n")


@unittest.skipUnless(shutil.which('bash'), 'needs bash')
class Bash(unittest.TestCase):
    """The bk_* functions run in bash against stand-in restic, borg and kopia: the same words as words(), the key and the credentials
    never a word, the env file read line by line with only the backend's names taken."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-bk-'))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.etc, self.var, self.fake, self.bin = (self.tmp / x for x in ('etc', 'var', 'fake', 'bin'))
        for d in (self.etc / 'jobs', self.var, self.fake, self.bin):
            d.mkdir(parents=True)
        for t in bt.TOOLS:
            (self.bin / t).write_text(STAND_IN)
            (self.bin / t).chmod(0o755)
        (self.bin / 'ssh').write_text(ALL_KEX_SSH)
        (self.bin / 'ssh').chmod(0o755)

    def run_bk(self, j, call, excludes=(), env_file=None):
        (self.etc / 'jobs' / f'{j["id"]}.repokey').write_text(KEY + '\n')
        if env_file is not None:
            (self.etc / 'jobs' / f'{j["id"]}.env').write_text(env_file)
        for f in self.fake.glob('call.*'):
            f.unlink()
        script = ('set -uo pipefail\n' f'ETC={shlex.quote(str(self.etc))} VAR={shlex.quote(str(self.var))}\n'
                  'die() { echo "storageforge-job: $*" >&2; exit 2; }\n' + pqpolicy.SHELL_FN + pqpolicy.KEX_FOR + bt.BASH
                  + f'ID={shlex.quote(j["id"])} SRC={shlex.quote(j["src"])}\n' + bt.conf_lines(j)
                  + 'EXCLUDES=(' + ' '.join(shlex.quote(x) for x in excludes) + ')\n' + 'bk_paths\n' + call + '\n')
        r = subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=30,
                           env={'PATH': f'{self.bin}:/usr/bin:/bin', 'FAKE_DIR': str(self.fake), 'HOME': str(self.tmp)})
        calls = []
        n = 1
        while (self.fake / f'call.{n}.argv').exists():
            argv = (self.fake / f'call.{n}.argv').read_bytes().decode().split('\0')[:-1]
            env = dict(x.split('=', 1) for x in (self.fake / f'call.{n}.env').read_bytes().decode().split('\0') if '=' in x)
            calls.append({'argv': argv, 'env': env, 'cwd': (self.fake / f'call.{n}.cwd').read_text().strip()})
            n += 1
        return r, calls

    def words(self, j, verb, **kw):
        return bt.words(j, verb, etc=str(self.etc), var=str(self.var), cache=str(self.var / 'cache'), **kw)

    def test_the_kit_passes_bash_n_and_shellcheck(self):
        self.assertEqual(subprocess.run(['bash', '-n'], input=bt.BASH, capture_output=True, text=True).returncode, 0)
        sc = shutil.which('shellcheck')
        if not sc:
            self.skipTest('needs shellcheck: pip install -e ".[test]"')
        r = subprocess.run([sc, '-s', 'bash', '-'], input='#!/bin/bash\n' + ''.join(f'{v}=\'\'\n' for v in ('ETC', 'VAR', 'ID', 'SRC', 'TOOL', 'BACKEND', 'REPO', 'REPO_KIND', 'REPO_HOST', 'REPO_PORT', 'BK_HOST',
                                                                       'PRUNE', 'CHECK_DATA', 'COMPRESSION', 'ONE_FS', 'KEY_NAME'))
                           + 'EXCLUDES=(); KOPIA_STORAGE=()\ndie() { exit 2; }\n' + bt.BASH,
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout[:3000])

    def test_bash_runs_the_words_python_gives(self):
        cases = [(job(t, k, excludes=['*.tmp'], one_fs=True, check_data=10, compression={'restic': 'max', 'borg': 'lz4', 'kopia': 'zstd'}[t]), k)
                 for t in bt.TOOLS for k in ('local', 'host')] + [(job('restic', 'backend'), 'backend'),
                                                                  (job('kopia', 'backend', backend='b2', where='photos:nas01', credentials=[{'env': 'B2_KEY', 'secret': 'B'}]), 'backend')]
        snap = {'restic': 'abcdef12', 'borg': 'sf-p12-s1.2026-10-02T03:00:00', 'kopia': 'k' + 'd' * 32}
        verbs = [('exists', 'bk_TOOL_exists', {}), ('create', 'bk_TOOL_create', {}), ('backup', 'bk_TOOL_backup', {}), ('dryrun', 'bk_TOOL_backup --dry-run', {}),
                 ('forget', 'bk_TOOL_forget', {}), ('forget-dry', 'bk_TOOL_forget --dry-run', {}), ('prune', 'bk_TOOL_prune', {}), ('check', 'bk_TOOL_check', {}),
                 ('snapshots', 'bk_TOOL_snapshots', {}), ('ls', 'bk_TOOL_ls SNAP june', {'rel': 'june'}),
                 ('restore', 'bk_TOOL_restore SNAP june/a.jpg TARGET', {'rel': 'june/a.jpg'}), ('policy', 'bk_TOOL_policy', {})]
        target = self.tmp / 'restored'
        target.mkdir()
        for j, kind in cases:
            t = j['tool']
            for verb, call, kw in verbs:
                if verb == 'policy' and t != 'kopia':
                    continue
                if verb in ('ls', 'restore'):
                    kw = dict(kw, snapshot=snap[t], target=str(target))
                with self.subTest(tool=t, kind=kind, verb=verb):
                    want = self.words(j, verb, **kw)
                    r, calls = self.run_bk(j, call.replace('TOOL', t).replace('SNAP', snap[t]).replace('TARGET', str(target)), excludes=j['excludes'])
                    if verb == 'ls' and t == 'borg':
                        self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual([c['argv'] for c in calls], [w['argv'] for w in want], r.stderr)
                    for c, w in zip(calls, want):
                        for k, v in w['env'].items():
                            self.assertEqual(c['env'].get(k), v, k)
                        if w['cwd']:
                            self.assertEqual(c['cwd'], w['cwd'])
                        self.assertEqual(c['env'].get('KOPIA_PASSWORD'), KEY if t == 'kopia' else None)
                        self.assertNotIn(KEY, '\0'.join(c['argv']))

    def test_the_key_exchange_is_kept_to_what_the_hosts_own_ssh_knows(self):
        """In the policy's order, whatever the order the ssh lists them in; with none left, a word ssh refuses to start with."""
        older = [k for k in pqpolicy.PQ_KEX if k != 'mlkem768nistp256-sha256']
        for known, want in ((reversed([*pqpolicy.CLASSICAL_KEX, *older]), '-oKexAlgorithms=' + ','.join(older)),
                            (pqpolicy.CLASSICAL_KEX, pqpolicy.REFUSED_WORD)):
            (self.bin / 'ssh').write_text(f'#!/bin/bash\nprintf "%s\\n" {" ".join(known)}\n')
            r, calls = self.run_bk(job('restic', 'host'), 'bk_restic_snapshots')
            self.assertTrue([w for w in calls[0]['argv'] if w.startswith(f'rclone.args={want} ')], (calls[0]['argv'], r.stderr))

    def test_the_exclude_file_holds_the_rules_one_per_line(self):
        rules = ['*.tmp', '--exclude=/', "it's $(here)"]
        self.run_bk(job(), 'bk_restic_backup', excludes=rules)
        self.assertEqual((self.var / 'jobs' / 'p12-s1' / 'excludes').read_text(), ''.join(x + '\n' for x in rules))
        self.assertEqual(oct((self.var / 'jobs' / 'p12-s1').stat().st_mode & 0o777), '0o700')

    def test_the_env_file_is_read_line_by_line_and_only_the_backends_names_are_taken(self):
        env_file = ('AWS_ACCESS_KEY_ID=AKIAEXAMPLEKEYID\nAWS_SECRET_ACCESS_KEY=s3cr3t/acc3ss=key\nLD_PRELOAD=/tmp/evil.so\nPATH=/tmp/evilpath\n'
                    'BORG_RSH=sh -c evil\nnot a line with a hidden-value\n$(touch /tmp/sf-bk-canary)\n# a comment\n')
        r, calls = self.run_bk(job('restic', 'backend'), 'bk_restic_snapshots', env_file=env_file)
        env = calls[0]['env']
        self.assertEqual((env['AWS_ACCESS_KEY_ID'], env['AWS_SECRET_ACCESS_KEY']), (SECRETS['AWS_ACCESS_KEY_ID'], SECRETS['AWS_SECRET_ACCESS_KEY']))
        self.assertNotIn('LD_PRELOAD', env)
        self.assertNotIn('BORG_RSH', env)
        self.assertNotEqual(env['PATH'], '/tmp/evilpath')
        self.assertFalse(Path('/tmp/sf-bk-canary').exists())
        for v in ('s3cr3t', 'AKIA', 'evil', 'hidden-value'):
            self.assertNotIn(v, r.stderr)
            self.assertNotIn(v, '\0'.join(calls[0]['argv']))
        self.assertIn('line 3 of the credentials of job p12-s1 is not a credential restic takes for s3: ignored', r.stderr)
        # a credential of another backend is not taken either: B2's names on an S3 job
        _, calls = self.run_bk(job('restic', 'backend'), 'bk_restic_snapshots', env_file='B2_ACCOUNT_KEY=x\n')
        self.assertNotIn('B2_ACCOUNT_KEY', calls[0]['env'])

    def test_file_credentials_are_named_by_path(self):
        j = job('restic', 'backend', backend='rclone', where='gdrive:nas01', credentials=[{'env': 'RCLONE_CONFIG_SECRET', 'secret': 'R'}])
        (self.etc / 'jobs' / 'p12-s1.rclone.conf').write_text('[gdrive]\ntoken = x\n')
        _, calls = self.run_bk(j, 'bk_restic_snapshots')
        self.assertEqual(calls[0]['env']['RCLONE_CONFIG'], str(self.etc / 'jobs' / 'p12-s1.rclone.conf'))
        self.assertNotIn('GOOGLE_APPLICATION_CREDENTIALS', calls[0]['env'])

    def test_init_looks_first_and_never_makes_a_repository_over_one(self):
        for tool, absent, closed in (('restic', (10, 'Fatal: repository does not exist'), (12, 'Fatal: wrong password or no key found')),
                                     ('borg', (2, 'Repository /srv/backup/photos does not exist.'), (2, 'passphrase supplied in BORG_PASSPHRASE, by BORG_PASSCOMMAND or via BORG_PASSPHRASE_FD is incorrect.')),
                                     ('kopia', (1, 'ERROR repository not initialized in the provided storage'), (1, 'ERROR invalid repository password'))):
            j = job(tool)
            with self.subTest(tool):
                (self.fake / f'rc.{tool}').write_text(str(absent[0]))
                (self.fake / f'err.{tool}').write_text(absent[1])
                (self.fake / 'once').write_text('')
                r, calls = self.run_bk(j, 'bk_init')
                (self.fake / 'once').unlink()
                create = argvs(self.words(j, 'create'))
                self.assertEqual([c['argv'] for c in calls][1:], create, r.stderr)
                (self.fake / f'rc.{tool}').write_text(str(closed[0]))
                (self.fake / f'err.{tool}').write_text(closed[1])
                r, calls = self.run_bk(j, 'bk_init')
                self.assertEqual(r.returncode, 3)
                self.assertEqual(len(calls), 1, 'only the look: nothing is made')
                self.assertIn('a repository is there and the vault key RESTIC-PHOTOS does not open it: nothing was changed', r.stderr)
                (self.fake / f'rc.{tool}').write_text('0')
                (self.fake / f'err.{tool}').write_text('')
                r, calls = self.run_bk(j, 'bk_init')
                self.assertEqual((r.returncode, len(calls)), (0, 1))
                self.assertIn('opens with the vault key RESTIC-PHOTOS', r.stdout)
                (self.fake / f'rc.{tool}').write_text('1')
                (self.fake / f'err.{tool}').write_text('network unreachable')
                r, calls = self.run_bk(j, 'bk_init')
                self.assertEqual((r.returncode, len(calls)), (2, 1))
                self.assertIn('cannot tell whether a', r.stderr)
                for f in self.fake.glob('[re][cr]*'):
                    f.unlink()

    def test_a_borg_listing_keeps_the_direct_children_up_to_the_limit(self):
        recs = ['d\t0\t2026-06-01T00:00:00\tsrv/photos/june', '-\t5\t2026-06-01T00:00:00\tsrv/photos/june/a.jpg',
                'd\t0\t2026-06-01T00:00:00\tsrv/photos/june/deep', '-\t1\t2026-06-01T00:00:00\tsrv/photos/june/deep/x',
                '-\t2\t2026-06-01T00:00:00\tsrv/photos/june/tab\tname', 'c\t0\t2026-06-01T00:00:00\tsrv/photos/june/dev',
                '-\t3\t2026-06-01T00:00:00\tsrv/photos/june/new\nline', '-\t4\t2026-06-01T00:00:00\tsrv/photos/junet']
        (self.fake / 'out.borg').write_bytes('\0'.join(recs).encode() + b'\0')
        r, _ = self.run_bk(job('borg'), 'bk_borg_ls sf-p12-s1.2026-10-02T03:00:00 june')
        self.assertEqual(r.stdout, 'f\t5\t2026-06-01T00:00:00\ta.jpg\nd\t0\t2026-06-01T00:00:00\tdeep\n')
        (self.fake / 'out.borg').write_bytes(b''.join(f'-\t1\t2026-06-01T00:00:00\tsrv/photos/f{i}\0'.encode() for i in range(2100)))
        r, _ = self.run_bk(job('borg'), 'bk_borg_ls sf-p12-s1.2026-10-02T03:00:00 ""')
        self.assertEqual(len(r.stdout.splitlines()), bt.LIST_MAX)

    def test_a_bad_snapshot_id_or_path_stops_before_the_tool(self):
        for tool, call in (('restic', 'bk_restic_ls -abc ""'), ('borg', 'bk_borg_ls "sf-x; rm" ""'), ('kopia', 'bk_kopia_ls kzz ""'),
                           ('restic', 'bk_restic_ls abcdef12 ../etc')):
            r, calls = self.run_bk(job(tool), call)
            self.assertEqual((r.returncode, calls), (2, []), (tool, call))

    def test_the_dispatcher(self):
        r, calls = self.run_bk(job('kopia'), 'bk snapshots')
        self.assertEqual(calls[0]['argv'][3:], ['snapshot', 'list', '/srv/photos', '--json'])
        r, calls = self.run_bk(job('restic'), 'bk policy')
        self.assertEqual((r.returncode, calls), (0, []))
        r, _ = self.run_bk(job('restic'), 'bk rm')
        self.assertEqual(r.returncode, 2)

    def test_keep_everything_runs_no_retention(self):
        for tool in ('restic', 'borg'):
            r, calls = self.run_bk(job(tool, keep={}), f'bk_{tool}_forget')
            self.assertEqual((r.returncode, calls), (0, []))


if __name__ == '__main__':
    unittest.main()
