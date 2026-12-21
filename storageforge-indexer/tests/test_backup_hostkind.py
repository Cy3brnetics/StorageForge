"""Backup jobs into a repository on another StorageForge host, and append-only (design 2026-11-27-backup-tools-design, BK-08).

The job runs on the host that holds the folder and reaches the repository host with a job key of its own, the host key StorageForge pinned
and the step's routes. On the repository host the key's forced command serves exactly one thing, chosen by a serve conf read line by line
and never sourced: rclone serve restic --stdio for restic, rclone serve sftp --stdio for Kopia, borg serve kept to the folder for Borg,
whatever the client asks. sshd_config is never touched. With append-only, the job's key cannot delete, and retention runs on the
repository host as a second job, ID-retain, which holds the repository key too."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

try:
    import dbfactory  # noqa: F401
    import test_backup_jobs as bj
    from test_backup_step import _host, _mount, step
    from test_backuptools import STAND_IN
except ImportError:
    from tests import test_backup_jobs as bj
    from tests.test_backup_step import _host, _mount, step
    from tests.test_backuptools import STAND_IN

from storageforge_index import backuptools, jobs, jobscript, moves, pqpolicy, readings, secretstore

GiB = 1 << 30
KEY, RESTIC_FORGET, RESTIC_SUMMARY, BORG_PRUNE = bj.KEY, bj.RESTIC_FORGET, bj.RESTIC_SUMMARY, bj.BORG_PRUNE
PUB = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


class HostBase(bj.Base):
    """nas01 holds /srv/photos; backup01 (10.0.0.6) is set up for deploys, has rclone and Borg, and StorageForge pinned its host key."""

    def setUp(self):
        super().setUp()
        c = self.conn
        self.backup = _host(c, 'backup01', '10.0.0.6', {'packages': 'pm apt-get\nhave rsync\nhave rclone\n'})
        _mount(c, self.backup, '/', 100 * GiB, 10 * GiB)
        _mount(c, self.backup, '/srv/backup', 400 * GiB, 10 * GiB)
        c.execute("INSERT INTO deploy_access (host, state, updated_at) VALUES ('backup01', 'ready', 1)")
        readings.save(c, 'backup01', 'infra', 1700000000, 'test', {'toolbox': {'c': {'versions': {
            'restic': 'restic 0.16.4 compiled with go1.22.2 on linux/amd64', 'borg': 'borg 1.2.8'}, 'units': {}, 'restore_tests': [], 'seal': None}}})
        self.kh = self.tmp / 'known_hosts'
        self.kh.write_text(f'10.0.0.6 {PUB}\n')
        p = mock.patch.object(jobs, 'known_hosts_path', lambda: self.kh)
        p.start()
        self.addCleanup(p.stop)

    def items(self, mode, *steps):
        p = self.save(*steps)
        return p, jobs.deploy_items(self.db, self.conn, p, mode, 'https://sf.example', 'test')


class HostKind(HostBase):
    def test_a_host_step_runs_where_the_folder_is_and_the_repository_host_serves_it(self):
        sp = self.specs(step('restic', 'host', routes=[{'via': 'mesh', 'address': '100.64.0.6', 'iface': 'tailscale0'}]))
        self.assertEqual(len(sp), 1)
        s = sp[0]
        self.assertEqual((s['runner'], s['source'], s['local'], s['repo_server']), ('nas01', 'nas01', True, 'backup01'))
        self.assertEqual(s['dst_mount'], '/', 'the repository is not on a disk of the runner')
        bk = s['backup']
        self.assertEqual((bk['kind'], bk['repo'], bk['repo_host'], bk['repo_port']), ('host', '/srv/backup/photos', '10.0.0.6', 22))
        self.assertEqual(s['hostkey'], f'storageforge-repo {" ".join(PUB.split()[:2])}\n', 'the repository host key StorageForge pinned')
        conf = jobs.conf_text(s, None)
        self.assertIn('REPO_HOST=10.0.0.6\n', conf)
        self.assertIn("ROUTES=('mesh|100.64.0.6|tailscale0')\n", conf, 'the routes reach the repository host')
        self.assertIn('SRC_LOCAL=1\n', conf, 'pre and post commands still run here')
        self.assertEqual(subprocess.run(['bash', '-n'], input=conf, text=True, capture_output=True).returncode, 0)

    def test_without_a_pinned_host_key_the_deploy_is_refused(self):
        self.kh.write_text('')
        with self.assertRaises(ValueError) as cm:
            self.specs(step('restic', 'host'))
        self.assertIn('no pinned SSH host key of backup01', str(cm.exception))
        got = moves.check(self.conn, moves.normalize({'name': 'p', 'steps': [step('restic', 'host')]}))
        self.assertIn(('crit', 'the controller holds no pinned SSH host key of backup01: scan it, so the job reaches that host and no other'),
                      [(it['level'], it['text']) for it in got['steps'][0]['items']])

    def test_the_serve_conf_names_one_server_and_is_written_to_be_read_line_by_line(self):
        for tool in ('restic', 'borg', 'kopia'):
            s = self.specs(step(tool, 'host'))[0]
            text = jobs.repo_serve_text(s)
            self.assertEqual(text.splitlines()[1:], [f'REPO_TOOL={tool}', 'REPO_ROOT=/srv/backup/photos', 'APPEND_ONLY=0'])
            self.assertTrue(text.startswith('# StorageForge: what job '))

    def test_an_apply_serves_the_repository_first_then_gives_the_runner_its_key(self):
        p, items = self.items('apply', step('restic', 'host'))
        jid = f'p{p["id"]}-s1'
        self.assertEqual([(it['host'], it['kind'], it['phase']) for it in items],
                         [('backup01', 'jobs', 0), ('nas01', 'jobs', 0), ('nas01', 'job-test', 2)],
                         'the job test makes the repository, after both scripts')
        repo, runner = items[0], items[1]
        self.assertEqual(repo['args'], ['--apply'], 'no secret goes to the repository host of a job without append-only')
        self.assertNotIn('data', repo)
        rt = repo['script']
        self.assertIn(f'want_file /etc/storageforge/serve/{jid}.conf 0644', rt)
        self.assertIn('REPO_TOOL=restic\nREPO_ROOT=/srv/backup/photos\nAPPEND_ONLY=0\n', rt)
        pub = json.loads(self.conn.scalar('SELECT spec_json FROM jobs WHERE job_id = :j', {'j': jid}))['pub']
        self.assertIn(f'restrict,command="sudo -n /usr/local/sbin/storageforge-job --serve {jid} \\"$SSH_ORIGINAL_COMMAND\\"" {pub} storageforge:job:{jid}', rt)
        self.assertIn('need_cmd rclone "rclone"', rt, 'the deploy installs rclone on the repository host')
        self.assertIn('want_file /usr/local/sbin/storageforge-job 0755', rt)
        self.assertNotIn('sshd_config', rt)
        self.assertNotIn('need restic', rt, 'restic runs on the runner only')
        nt = runner['script']
        self.assertIn(f'secret_file /etc/storageforge/jobs/{jid}.key', nt)
        self.assertIn(f'want_file /etc/storageforge/jobs/{jid}.hostkey 0644', nt)
        self.assertIn('storageforge-repo ssh-ed25519 ', nt)
        self.assertNotIn(f'"$SELF_BIN" init {jid}', nt, 'backup01 allows the new job key in only at the end of its own script')
        self.assertIn('is made, when none is there, by the job test', nt)
        self.assertIn('need restic ', nt)
        self.assertNotIn('need_cmd rclone', nt, 'restic starts ssh, not rclone, on the runner')
        for t in (rt, nt):
            self.assertEqual(subprocess.run(['bash', '-n'], input=t, text=True, capture_output=True).returncode, 0, t[-2000:])
            self.assertNotIn(KEY, t)
        self.assertNotIn('BEGIN OPENSSH PRIVATE KEY', rt, 'the job key stays on the runner')
        self.assertEqual(items[2]['script'], f'/usr/local/sbin/storageforge-job init {jid} || rc=1\n'
                                             f'/usr/local/sbin/storageforge-job test {jid} || rc=1\nexit ${{rc:-0}}\n')

    def test_two_hosts_that_hold_each_others_repository_make_both_after_both_scripts(self):
        """Each job key is new on each apply and its repository host allows it in at the end of its own script, so with each host the
        other's repository host, no order of the two scripts lets an init inside them reach the other: the job tests make them."""
        self.kh.write_text(f'10.0.0.6 {PUB}\n10.0.0.5 {PUB}\n')
        back = {'method': 'backup', 'src': {'host': 'backup01', 'path': '/srv/backup/photos'}, 'dst': {'host': 'nas01', 'path': '/mnt/backup/b01'},
                'options': {'tool': 'borg', 'repo_kind': 'host', 'key_secret': 'RESTIC-PHOTOS', 'keep': {}}}
        p, items = self.items('apply', step('borg', 'host', keep={}), back)
        a, b = f'p{p["id"]}-s1', f'p{p["id"]}-s2'
        self.assertEqual([(it['host'], it['kind'], it['phase']) for it in items],
                         [('backup01', 'jobs', 0), ('nas01', 'jobs', 0), ('backup01', 'job-test', 2), ('nas01', 'job-test', 2)])
        for it in items[:2]:
            self.assertNotIn('"$SELF_BIN" init p', it['script'])
        self.assertIn(f'storageforge-job init {b} || rc=1', items[2]['script'])
        self.assertIn(f'storageforge-job init {a} || rc=1', items[3]['script'])

    def test_a_retention_job_is_tested_after_the_job_test_made_its_repository(self):
        p, items = self.items('apply', step('restic', 'host', append_only=True))
        jid = f'p{p["id"]}-s1'
        tests = [(it['host'], it['phase'], it['script']) for it in items if it['kind'] == 'job-test']
        self.assertEqual([(h, ph) for h, ph, _ in tests], [('nas01', 2), ('backup01', 3)])
        self.assertIn(f'init {jid} || rc=1', tests[0][2])
        self.assertIn(f'test {jid}-retain || rc=1', tests[1][2])

    def test_borg_needs_borg_on_the_repository_host_and_the_deploy_never_installs_it(self):
        _, items = self.items('apply', step('borg', 'host'))
        rt = items[0]['script']
        self.assertIn('need borg ', rt)
        self.assertNotIn('need_cmd rclone', rt)

    def test_a_report_says_what_an_apply_would_serve_and_brings_nothing(self):
        p, items = self.items('report', step('kopia', 'host'))
        self.assertEqual([(it['host'], it['args'], 'data' in it) for it in items], [('backup01', [], False), ('nas01', [], False)])
        rt, nt = items[0]['script'], items[1]['script']
        self.assertIn("KEYLINES=''", rt)
        self.assertIn('/srv/backup/photos', rt)
        self.assertIn('would create a Kopia repository at backup01:/srv/backup/photos', nt)
        for t in (rt, nt):
            self.assertEqual(subprocess.run(['bash', '-n'], input=t, text=True, capture_output=True).returncode, 0)

    def test_a_removed_host_job_leaves_the_repository_host_with_nothing_of_it(self):
        p, _ = self.items('apply', step('restic', 'host'))
        from storageforge_index import deploy
        for h in ('nas01', 'backup01'):
            deploy.mark_deployed(self.conn, h, 'jobs', f'p{p["id"]}', 'x', {}, 'test')
        items = jobs.deploy_items(self.db, self.conn, {**p, 'steps': []}, 'apply', 'https://sf.example', 'test')
        self.assertEqual(sorted(it['host'] for it in items), ['backup01', 'nas01'])
        rt = next(it for it in items if it['host'] == 'backup01')['script']
        self.assertIn('"$ETC"/serve/"$PREFIX"*.conf', rt)
        self.assertNotIn('/srv/backup/photos', rt, 'the repository is never removed')


class AppendOnly(HostBase):
    def test_retention_runs_on_the_repository_host_as_a_second_job_with_its_own_key_file(self):
        sp = self.specs(step('restic', 'host', append_only=True, schedule='daily'))
        self.assertEqual([s['id'] for s in sp], [sp[0]['id'], sp[0]['id'] + '-retain'])
        b, r = sp
        self.assertTrue(b['backup']['append_only'])
        self.assertEqual((r['runner'], r['source'], r['local'], r.get('repo_server')), ('backup01', 'backup01', True, None))
        self.assertEqual((r['backup']['kind'], r['backup']['repo'], r['backup']['of'], r['backup']['host']),
                         ('local', '/srv/backup/photos', b['id'], 'nas01'), 'it looks at the snapshots nas01 made, and no others')
        self.assertEqual((r['backup']['key_secret'], r['backup']['append_only'], r['backup']['key_mode']), ('RESTIC-PHOTOS', False, 'file'))
        self.assertEqual((r['dst_mount'], r['pre'], r['post'], r['snapshot'], r['verify']), ('/srv/backup', [], [], False, None))
        self.assertEqual(r['schedule'], jobs.RETAIN_CAL['daily'])
        self.assertIn('retention', r['name'])
        conf = jobs.conf_text(r, None)
        self.assertIn(f'RETAIN_OF={b["id"]}\n', conf)
        self.assertIn('APPEND_ONLY=1\n', jobs.conf_text(b, None))
        self.assertNotIn('RETAIN_OF', jobs.conf_text(b, None))

    def test_keeping_everything_needs_no_retention_job_and_no_key_on_the_repository_host(self):
        sp = self.specs(step('restic', 'host', append_only=True, keep={}))
        self.assertEqual(len(sp), 1)

    def test_an_apply_brings_the_key_to_the_repository_host_for_the_retention_job_only(self):
        p, items = self.items('apply', step('borg', 'host', append_only=True))
        jid = f'p{p["id"]}-s1'
        repo = items[0]
        self.assertEqual((repo['host'], repo['args']), ('backup01', ['--apply', '--secrets-stdin']))
        self.assertIn(b'RESTIC-PHOTOS ' + base64.b64encode((KEY + '\n').encode()) + b'\n', b''.join(repo['data']))
        rt = repo['script']
        self.assertIn('REPO_TOOL=borg\nREPO_ROOT=/srv/backup/photos\nAPPEND_ONLY=1\n', rt)
        self.assertIn(f'bk_key_in RESTIC-PHOTOS /etc/storageforge/jobs/{jid}-retain.repokey', rt)
        self.assertNotIn(f'"$SELF_BIN" init {jid}-retain 2>&1', rt, 'the runner makes the repository, through the server')
        self.assertIn(f'"$SELF_BIN" init {jid}-retain --look', rt)
        self.assertIn(f'sf-job-{jid}-retain.timer', rt)
        self.assertNotIn(f'serves job {jid}-retain', rt, 'the retention job has no hooks, so no serve conf of its own')
        self.assertIn('need borg ', rt)
        self.assertNotIn(KEY, rt)
        self.assertEqual(subprocess.run(['bash', '-n'], input=rt, text=True, capture_output=True).returncode, 0, rt[-2000:])
        b''.join(items[1]['data'])
        hosts = sorted(r[0] for r in self.conn.all("SELECT host FROM secret_deliveries WHERE name = 'RESTIC-PHOTOS' AND how = 'plan-repokey'"))
        self.assertEqual(hosts, ['backup01', 'nas01'])
        self.assertEqual(sorted(h['host'] for h in secretstore.rotate_plan(self.conn, 'RESTIC-PHOTOS')['hosts'] if not h['sends']), ['backup01', 'nas01'])
        tests = [it for it in items if it['kind'] == 'job-test']
        self.assertEqual(sorted(t['host'] for t in tests), ['backup01', 'nas01'])

    def test_restic_append_only_needs_restic_on_the_repository_host_and_the_policy_names_it(self):
        readings.save(self.conn, 'backup01', 'infra', 1700000001, 'test', {'toolbox': {'c': {'versions': {'borg': 'borg 1.2.8'}, 'units': {}, 'restore_tests': [], 'seal': None}}})
        self.v.store_credential('RESTIC-PHOTOS', 'secret', KEY, made={'origin': 'given'}, policy={'steps': ['backup'], 'hosts': ['nas01'], 'platforms': [], 'sensitive': False})
        got = moves.check(self.conn, moves.normalize({'name': 'p', 'steps': [step('restic', 'host', append_only=True)]}))
        lines = [(it['level'], it['text']) for it in got['steps'][0]['items']]
        self.assertIn(('crit', 'restic is not installed on backup01, which runs the retention: install it from the Toolbox'), lines)
        self.assertTrue(any(lv == 'crit' and 'released only for nas01: its policy has to name backup01' in t for lv, t in lines), lines)


@unittest.skipUnless(shutil.which('bash') and shutil.which('flock'), 'needs bash and flock')
class RepoServe(unittest.TestCase):
    """The repository host's side: storageforge-job --serve for a job whose serve conf names REPO_TOOL starts exactly that server in that
    folder, whatever the ssh command says, and reads the conf line by line without ever running it."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-bk08serve-'))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.etc, self.var, self.fake, self.bin = (self.tmp / x for x in ('etc', 'var', 'fake', 'bin'))
        for d in (self.etc / 'serve', self.var, self.fake, self.bin):
            d.mkdir(parents=True)
        for t in ('rclone', 'borg'):
            (self.bin / t).write_text(STAND_IN)
            (self.bin / t).chmod(0o755)
        self.job = self.tmp / 'storageforge-job'
        self.job.write_text(jobscript.JOB_SCRIPT.replace('export LC_ALL=C PATH=', 'export LC_ALL=C PATH="$PATH":'))
        self.job.chmod(0o755)
        self.root = self.tmp / 'srv' / 'backup' / 'photos'

    def conf(self, text):
        (self.etc / 'serve' / 'p1-s1.conf').write_text(text)

    def spec(self, tool, append_only=False):
        return {'id': 'p1-s1', 'backup': {'tool': tool, 'repo': str(self.root), 'append_only': append_only}}

    def serve(self, cmd):
        for f in self.fake.glob('call.*'):
            f.unlink()
        r = subprocess.run([str(self.job), '--serve', 'p1-s1', cmd], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL,
                           env={'PATH': f'{self.bin}:/usr/bin:/bin', 'FAKE_DIR': str(self.fake), 'HOME': str(self.tmp),
                                'STORAGEFORGE_JOB_ETC': str(self.etc), 'STORAGEFORGE_JOB_VAR': str(self.var)})
        calls, n = [], 1
        while (self.fake / f'call.{n}.argv').exists():
            calls.append((self.fake / f'call.{n}.argv').read_bytes().decode().split('\0')[:-1])
            n += 1
        return r, calls

    def test_each_tool_gets_its_one_server_whatever_the_client_asks(self):
        want = {'restic': ['rclone', 'serve', 'restic', '--stdio', str(self.root)],
                'kopia': ['rclone', 'serve', 'sftp', '--stdio', str(self.root)],
                'borg': ['borg', 'serve', f'--restrict-to-path={self.root}', f'--restrict-to-repository={self.root}', '--umask=077']}
        for tool, argv in want.items():
            self.conf(jobs.repo_serve_text(self.spec(tool)))
            for cmd in ('storageforge:p1-s1', 'bash -i', f'rclone serve restic --stdio /etc', 'borg serve --restrict-to-path /', '/usr/lib/openssh/sftp-server', 'ping', 'pre'):
                with self.subTest(tool=tool, cmd=cmd):
                    r, calls = self.serve(cmd)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(calls, [argv])
                    self.assertNotIn('pong', r.stdout)

    def test_append_only_reaches_the_server(self):
        self.conf(jobs.repo_serve_text(self.spec('restic', True)))
        self.assertEqual(self.serve('x')[1], [['rclone', 'serve', 'restic', '--stdio', '--append-only', str(self.root)]])
        self.conf(jobs.repo_serve_text(self.spec('borg', True)))
        self.assertIn('--append-only', self.serve('x')[1][0])

    def test_the_folder_is_made_root_only_on_first_use(self):
        self.conf(jobs.repo_serve_text(self.spec('restic')))
        self.assertFalse(self.root.exists())
        self.serve('x')
        self.assertTrue(self.root.is_dir())
        self.assertEqual(oct(self.root.stat().st_mode & 0o777), '0o700')

    def test_a_bad_conf_is_refused_and_nothing_starts(self):
        for text, words in ((f'REPO_TOOL=restic\nREPO_ROOT={self.root}/../../etc\nAPPEND_ONLY=0\n', 'repository folder'),
                            ('REPO_TOOL=restic\nREPO_ROOT=srv/backup\nAPPEND_ONLY=0\n', 'repository folder'),
                            (f'REPO_TOOL=sh\nREPO_ROOT={self.root}\nAPPEND_ONLY=0\n', 'no repository server'),
                            (f'REPO_TOOL=restic\nREPO_ROOT={self.root}\nAPPEND_ONLY=yes\n', 'append-only')):
            with self.subTest(text):
                self.conf(text)
                r, calls = self.serve('x')
                self.assertEqual((r.returncode, calls), (2, []))
                self.assertIn(words, r.stderr)

    def test_the_conf_is_never_run(self):
        marker = self.tmp / 'ran'
        self.conf(f'REPO_TOOL=restic\ntouch {marker}\nREPO_ROOT={self.root}\nAPPEND_ONLY=0\nPRE=("touch {marker}")\n')
        r, calls = self.serve('pre')
        self.assertEqual(calls, [['rclone', 'serve', 'restic', '--stdio', str(self.root)]])
        self.assertFalse(marker.exists(), 'no line of the conf ran')

    def test_a_serve_conf_without_a_repository_keeps_its_verbs(self):
        (self.etc / 'serve' / 'p1-s1.conf').write_text(f'ROOT={self.tmp}\nSNAP=0\nPRE=()\nPOST=()\n')
        r, calls = self.serve('ping')
        self.assertEqual((r.stdout.strip(), calls), ('pong', []))


@unittest.skipUnless(shutil.which('bash') and shutil.which('flock'), 'needs bash and flock')
class HostProgram(unittest.TestCase):
    """The runner's side of a host kind job and both sides of append-only, with stand-in tools and a stand-in ssh. The harness is
    test_backup_jobs.Program's, without its tests."""
    spec, install, answer, sj, runs, words = bj.Program.spec, bj.Program.install, bj.Program.answer, bj.Program.sj, bj.Program.runs, bj.Program.words

    def setUp(self):
        bj.Program.setUp(self)
        self.sshlog = self.tmp / 'ssh.log'
        # it answers -Q kex as a current OpenSSH does, unlogged: storageforge-job asks it which key exchange to use (pqpolicy)
        (self.bin / 'ssh').write_text('#!/bin/bash\n[ "$*" = "-Q kex" ] && { printf "%s\\n" ' + ' '.join(pqpolicy.PQ_KEX + pqpolicy.CLASSICAL_KEX) + '; exit 0; }\n'
                                      'printf "%s\\n" "$*" >>' + shlex.quote(str(self.sshlog)) + '\n'
                                      'case " $* " in *" HostName=192.0.2.1 "*) exit 255 ;; esac\nexit 0\n')
        (self.bin / 'ssh').chmod(0o755)

    def host_spec(self, tool='restic', routes=(), append_only=False, **kw):
        s = self.spec(tool, **kw)
        bk = backuptools.validate({**s['backup'], 'kind': 'host', 'repo': '/srv/backup/photos', 'repo_host': '10.0.0.6', 'repo_port': 22,
                                   'append_only': append_only})
        s.update(backup=bk, dst='/srv/backup/photos', routes=list(routes), repo_server='backup01', hostkey='storageforge-repo ssh-ed25519 AAAA\n')
        return s

    def test_a_restic_run_reaches_the_repository_through_the_job_key_and_the_pinned_host_key(self):
        s = self.host_spec()
        self.install(s)
        self.answer('restic', RESTIC_SUMMARY)
        r, calls = self.sj('run', 'p1-s1')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([c['argv'] for c in calls], self.words(s, 'backup') + self.words(s, 'forget'))
        args = calls[0]['argv'][4]
        self.assertTrue(args.startswith(f"rclone.args={pqpolicy.word('strict')} -o BatchMode=yes"), args)   # the policy's word first (pqpolicy)
        for w in (f'-i {self.etc}/jobs/p1-s1.key', 'HostKeyAlias=storageforge-repo', f'UserKnownHostsFile={self.etc}/jobs/p1-s1.hostkey',
                  'StrictHostKeyChecking=yes', 'storageforge-deploy@10.0.0.6'):
            self.assertIn(w, args)
        self.assertEqual(calls[0]['env']['RESTIC_REPOSITORY'], 'rclone:storageforge:p1-s1')

    def test_the_first_route_that_answers_with_the_pinned_key_carries_the_job(self):
        s = self.host_spec('borg', routes=[{'via': 'lan', 'address': '192.0.2.1', 'iface': None},
                                           {'via': 'mesh', 'address': '100.64.0.6', 'iface': None}])
        self.install(s)
        self.answer('borg', '{"archive": {"name": "sf-p1-s1.2026-11-27T03:00:00", "stats": {}}}\n')
        r, calls = self.sj('run', 'p1-s1')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        tried = self.sshlog.read_text().splitlines()
        self.assertIn('HostName=192.0.2.1', tried[0])
        self.assertIn('HostName=100.64.0.6', tried[1])
        rsh = calls[0]['env']['BORG_RSH']
        self.assertIn('-o HostName=100.64.0.6', rsh)
        self.assertEqual(calls[0]['env']['BORG_REPO'], 'ssh://storageforge-deploy@10.0.0.6:22/srv/backup/photos',
                         'the repository keeps one address, whichever route carries it, so Borg never takes it for a moved one')

    def test_kopia_keeps_no_route_in_its_config_and_takes_the_one_each_run_chose(self):
        """Kopia keeps the ssh words it was given at connect in its config file and every later call uses them, so a route kept there
        would carry every later run, answering or not. Its ssh command adds the route the run chose, at each call."""
        s = self.host_spec('kopia', routes=[{'via': 'lan', 'address': '192.0.2.1', 'iface': None},
                                            {'via': 'mesh', 'address': '100.64.0.6', 'iface': None}])
        self.install(s)
        r, calls = self.sj('init', 'p1-s1')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        connect = calls[0]['argv']
        self.assertEqual(connect, self.words(s, 'exists')[0])
        wrapper = self.etc / 'jobs' / 'p1-s1.kopia' / 'ssh'
        self.assertIn(f'--ssh-command={wrapper}', connect)
        kept = next(w for w in connect if w.startswith('--ssh-args='))
        for w in ('HostName', 'BindInterface', 'ConnectTimeout', 'ServerAlive'):
            self.assertNotIn(w, kept)
        self.assertEqual(oct(wrapper.stat().st_mode & 0o777), '0o700')
        self.assertEqual(calls[0]['env']['BK_ADDR'], '100.64.0.6')

        def through(env):
            self.sshlog.write_text('')
            r = subprocess.run([str(wrapper), '-o', 'BatchMode=yes', '-s', 'storageforge-deploy@10.0.0.6', 'sftp'], capture_output=True, text=True,
                               env={'PATH': f'{self.bin}:/usr/bin:/bin', **env})
            self.assertEqual(r.returncode, 0, r.stderr)
            return self.sshlog.read_text().split()

        # first the key exchange the run worked out (pqpolicy: the stand-in ssh offers every algorithm), then the route
        got = through({k: v for k, v in calls[0]['env'].items() if k.startswith('BK_')})
        self.assertEqual(got[0], pqpolicy.word('strict'))
        got = got[1:]
        self.assertEqual(got[:8], ['-o', 'ConnectTimeout=15', '-o', 'HostName=100.64.0.6', '-o', 'ServerAliveInterval=10', '-o', 'ServerAliveCountMax=3'])
        self.assertEqual(got[8:], ['-o', 'BatchMode=yes', '-s', 'storageforge-deploy@10.0.0.6', 'sftp'], "then Kopia's own words")
        got = through({'BK_ADDR': '10.0.0.6', 'BK_IFACE': 'eth0', 'BK_VIA': 'lan', 'BK_KEX': pqpolicy.word('strict')})[1:]
        self.assertEqual(got[:2] + got[8:10], ['-o', 'ConnectTimeout=4', '-o', 'BindInterface=eth0'])
        self.assertIn('HostName=10.0.0.6', got, 'a later run that found the LAN answering again goes by the LAN')
        self.assertEqual(through({}), ['-oKexAlgorithms=refused-by-storageforge-policy', '-o', 'ConnectTimeout=15', '-o', 'BatchMode=yes', '-s',
                                       'storageforge-deploy@10.0.0.6', 'sftp'], 'without the word of a run, ssh is given one that refuses: never classical')

    def test_no_route_answering_fails_the_run_and_says_which(self):
        s = self.host_spec(routes=[{'via': 'lan', 'address': '192.0.2.1', 'iface': None}])
        self.install(s)
        r, calls = self.sj('run', 'p1-s1')
        self.assertEqual((r.returncode, calls), (8, []))
        self.assertIn('no route to the repository host answers', self.runs()[-1]['message'])

    def test_an_append_only_job_backs_up_and_leaves_retention_to_the_repository_host(self):
        s = self.host_spec(append_only=True)
        self.install(s)
        self.answer('restic', RESTIC_SUMMARY)
        r, calls = self.sj('run', 'p1-s1')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([c['argv'][5] for c in calls], ['backup'])
        self.assertIn('append-only: retention runs on the repository host', self.runs()[-1]['message'])
        r, calls = self.sj('forget', 'p1-s1')
        self.assertEqual((r.returncode, calls), (2, []))
        self.assertIn('append-only', r.stderr)
        r, calls = self.sj('forget', 'p1-s1', '--dry-run')
        self.assertEqual((r.returncode, calls), (0, []))
        self.assertIn('append-only: this host cannot delete its own backups; retention runs on the repository host', r.stdout)

    def retain_spec(self, tool='restic'):
        s = self.spec(tool)
        bk = backuptools.validate({**s['backup'], 'id': 'p1-s1-retain', 'of': 'p1-s1'})
        s.update(id='p1-s1-retain', backup=bk, schedule=jobs.RETAIN_CAL['daily'], verify=None)
        return s

    def test_the_retention_job_runs_only_the_retention_of_the_job_it_serves(self):
        s = self.retain_spec()
        self.install(s)
        self.answer('restic', RESTIC_FORGET)
        r, calls = self.sj('run', 'p1-s1-retain')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([c['argv'] for c in calls], self.words(s, 'forget'))
        self.assertIn('--tag=sf-job:p1-s1', calls[0]['argv'], 'the snapshots of the job it serves, never its own id')
        self.assertIn('--host=nas01', calls[0]['argv'])
        self.assertEqual(calls[0]['env']['RESTIC_PASSWORD_FILE'], str(self.etc / 'jobs' / 'p1-s1-retain.repokey'))
        f = self.var / 'jobs' / 'p1-s1-retain' / 'runs.jsonl'
        run = json.loads(f.read_text().splitlines()[-1])
        self.assertIn('retention of job p1-s1, 2 snapshot(s) deleted by retention', run['message'])
        r, calls = self.sj('dryrun', 'p1-s1-retain')
        self.assertEqual([c['argv'] for c in calls], self.words(s, 'forget-dry'))
        self.assertNotIn('would back up', r.stdout)

    def test_a_borg_retention_job_prunes_the_served_jobs_archives_and_compacts(self):
        s = self.retain_spec('borg')
        self.install(s)
        self.answer('borg', '', BORG_PRUNE)
        r, calls = self.sj('run', 'p1-s1-retain')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([c['argv'][1] for c in calls], ['prune', 'compact'])
        self.assertIn('--glob-archives=sf-p1-s1.*', calls[0]['argv'])


if __name__ == '__main__':
    unittest.main()
