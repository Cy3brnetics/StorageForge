"""restic, Borg and Kopia backups StorageForge did not deploy, once imported (design 2026-11-27-backup-tools-design, BK-12): tracking them
as jobs, their actions through the host's own setup, pausing a cron line the scan only saw redacted, and retention changed in place with
a backup of the file and the put-back.
Run with: python3 -m unittest tests.test_backadopt"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import datetime as dt
import json
import os
import shlex
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from signin import sign_in

try:
    import dbfactory
    from test_backfind import BORGMATIC, KOPIA, RESTICPROFILE_TOML, SECRETS, redact
except ImportError:      # run as tests.test_x from the project folder
    from tests import dbfactory
    from tests.test_backfind import BORGMATIC, KOPIA, RESTICPROFILE_TOML, SECRETS, redact
from storageforge_index import backadopt, backfind, deploy, jobs, server, snapfind, snapjobs, users

BM = '/etc/borgmatic/config.yaml'
RP = '/etc/resticprofile/profiles.toml'
KC = '/root/.config/kopia/repository.config'
CRON = '0 3 * * * root RESTIC_PASSWORD=hunter2a restic -r /srv/restic/home backup /home'


def conf_lines(tool: str, path: str, text: str) -> list[str]:
    return [f'H\t{tool}\t{path}'] + [f'K\t{tool}\t{path}\t{line}' for line in redact(tool, text.splitlines()).splitlines()]


def found_text(kopia_password=True) -> str:
    lines = conf_lines('borgmatic', BM, BORGMATIC) + conf_lines('resticprofile', RP, RESTICPROFILE_TOML) + conf_lines('kopia', KC, KOPIA)
    lines += [f'C\t/etc/cron.d/borgmatic\t1\t{redact("cron", ["0 2 * * * root borgmatic --config " + BM]).strip()}',
              f'C\t/etc/cron.d/restic\t1\t{redact("cron", [CRON]).strip()}']
    if kopia_password:
        lines.append(f'X\tkopia\t{KC}\tpassword-file')
    return '\n'.join(lines)


BORGMATIC_LIST = json.dumps([{'repository': {'location': '/srv/borg/local'}, 'archives': [
    {'archive': 'nas-2026-11-26T02:00:01', 'time': '2026-11-26T02:00:01.000000'},
    {'archive': 'nas-2026-11-27T02:00:01', 'time': '2026-11-27T02:00:01.000000'}]}])
AFTER_BORGMATIC_RUN = dt.datetime(2026, 11, 27, 12, tzinfo=dt.timezone.utc).timestamp()
RESTIC_LIST = json.dumps([{'id': 'a' * 64, 'time': '2026-11-27T02:00:00Z', 'paths': ['/srv/photos']},
                          {'id': 'b' * 64, 'time': '2026-11-26T02:00:00Z', 'paths': ['/srv/photos']}])
KOPIA_LIST = json.dumps([{'id': 'm1', 'source': {'host': 'nas01', 'userName': 'root', 'path': '/srv/data'}, 'startTime': '2026-11-27T02:00:00Z',
                          'rootEntry': {'obj': 'k' + 'c' * 32, 'summ': {'size': 10}}}])


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.db = dbfactory.make(self, Path(self.tmp) / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        self.scan(found_text())

    def scan(self, text, host='nas01'):
        inv = json.dumps({'backupjobs': backfind.parse(text)})
        if self.conn.scalar('SELECT 1 FROM hosts WHERE hostname = :h', {'h': host}):
            self.conn.execute('UPDATE hosts SET inventory_json = :i WHERE hostname = :h', {'i': inv, 'h': host})
        else:
            self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES (:h, :h, 'scan', :i)", {'h': host, 'i': inv})

    def job(self, jid, now=None):
        return next(j for j in jobs.overview(self.conn, now=now) if j['id'] == jid)

    def imp(self, key):
        return backadopt.import_job(self.conn, 'nas01', key, 't')


class Import(Base):
    def test_found_then_imported_as_a_backup_job_that_carries_no_secret(self):
        keys = {c['key']: c for c in backadopt.candidates(self.conn)}
        self.assertIsNone(keys[f'borgmatic:{BM}']['job'])
        jid = self.imp(f'borgmatic:{BM}')
        self.assertRegex(jid, r'^x-bk-[0-9a-f]{12}$')
        self.assertEqual(self.imp(f'borgmatic:{BM}'), jid, 'the same backup on the same host is the same job')
        self.assertEqual({c['job'] for c in backadopt.candidates(self.conn) if c['key'] == f'borgmatic:{BM}'}, {jid})
        j = self.job(jid)
        self.assertEqual((j['method'], j['imported'], j['state'], j['runner'], j['plan_id']), ('backup', True, 'unseen', 'nas01', None))
        self.assertEqual(j['sources'], ['/home', '/etc'])
        self.assertEqual(j['levels'], {'daily': 7, 'weekly': 4, 'monthly': 6})
        self.assertTrue(j['snapshots'], 'borgmatic opens its own repository')
        self.assertEqual(j['schedule'], '*-*-* 2:0:00')
        spec = jobs.get(self.conn, jid)['spec']
        self.assertEqual((spec['tool'], spec['via'], spec['config']), ('borg', 'borgmatic', BM))
        row = json.dumps(self.conn.all('SELECT * FROM jobs'))
        for s in SECRETS:
            self.assertNotIn(s, row)

    def test_each_kind_and_what_it_opens(self):
        rp = self.job(self.imp(f'resticprofile:{RP}#photos'))
        self.assertEqual((rp['tool'], rp['levels'], rp['sources']), ('restic', {'last': 10}, ['/srv/photos']))
        self.assertTrue(rp['snapshots'])
        kc = self.job(self.imp(f'kopia:{KC}'))
        self.assertTrue(kc['snapshots'], 'its password is saved beside its config')
        cron = self.job(self.imp('restic:/srv/restic/home'))
        self.assertFalse(cron['snapshots'], 'a cron line hides its password from us: nothing here can open its repository')
        self.assertEqual(cron['sources'], [])
        self.assertTrue(any('cron line' in f['text'] for f in cron['fit']))
        self.scan(found_text(kopia_password=False))
        backadopt.refresh(self.conn, 'nas01', backadopt.found_on(self.conn, 'nas01'))
        self.assertFalse(self.job(kc['id'])['snapshots'])

    def test_what_cannot_be_imported(self):
        with self.assertRaises(LookupError):
            self.imp('borgmatic:/etc/none.yaml')
        with self.assertRaisesRegex(ValueError, 'tool'):
            backadopt.import_job(self.conn, 'nas01', f'borgmatic:{BM}', 't', tool='restic')
        self.scan('N\tborgmatic\t/etc/borgmatic.d/x.yaml')
        with self.assertRaisesRegex(ValueError, 'look on nas01 as root'):
            self.imp('borgmatic:/etc/borgmatic.d/x.yaml')
        self.scan(found_text().replace(f'X\tkopia\t{KC}\tpassword-file', '') + '\nU\tkopia-server\t/etc/systemd/system/kopia-server.service\t\tenabled\t\n'
                  f'V\tkopia-server\tExecStart=/usr/bin/kopia --config-file {KC} server start')
        with self.assertRaisesRegex(ValueError, 'Kopia server'):
            self.imp(f'kopia:{KC}')

    def test_gone_from_the_host_is_missing_and_snapjobs_leaves_it_alone(self):
        jid = self.imp(f'borgmatic:{BM}')
        snapjobs.refresh(self.conn, 'nas01', [])          # rsnapshot's refresh knows nothing of backups: it must not touch one
        self.assertEqual(self.job(jid)['state'], 'unseen')
        backadopt.refresh(self.conn, 'nas01', [])
        self.assertEqual(self.job(jid)['state'], 'missing')
        backadopt.refresh(self.conn, 'nas01', backadopt.found_on(self.conn, 'nas01'))
        self.assertEqual(self.job(jid)['state'], 'unseen')

    def test_a_paused_cron_line_is_a_paused_job(self):
        self.scan(f'C\t/etc/cron.d/restic\t1\t{snapfind.PAUSED}{redact("cron", [CRON]).strip()}')
        self.assertEqual(self.job(self.imp('restic:/srv/restic/home'))['state'], 'paused')

    def test_forget_only_drops_the_row(self):
        jid = self.imp(f'borgmatic:{BM}')
        with mock.patch.object(deploy, 'run', side_effect=AssertionError):
            snapjobs.forget(self.conn, jid)
        self.assertNotIn(jid, [j['id'] for j in jobs.overview(self.conn)])


class Actions(Base):
    def script(self, key, verb):
        return backadopt.script(jobs.get(self.conn, self.imp(key)), verb)

    def test_run_goes_through_the_hosts_own_setup(self):
        self.assertIn(f'borgmatic --config {BM} create', self.script(f'borgmatic:{BM}', 'run'))
        self.assertIn(f'resticprofile --config {RP} --name photos backup', self.script(f'resticprofile:{RP}#photos', 'run'))
        self.assertIn(f'kopia --config-file {KC} snapshot create --all', self.script(f'kopia:{KC}', 'run'))
        for key in (f'borgmatic:{BM}', f'resticprofile:{RP}#photos', f'kopia:{KC}'):
            for verb in backadopt.VERBS:
                if key.startswith('borgmatic') or verb not in ('pause', 'resume'):      # only borgmatic's has a cron line here
                    self.assertNotIn(deploy.JOBBIN, self.script(key, verb))
        with self.assertRaisesRegex(ValueError, 'nothing to pause'):
            self.script(f'kopia:{KC}', 'pause')
        with self.assertRaisesRegex(ValueError, 'cron line'):
            self.script('restic:/srv/restic/home', 'run')
        for verb in ('check', 'verify', 'cutover', 'dedupe'):
            with self.assertRaises(ValueError):
                self.script(f'borgmatic:{BM}', verb)

    def test_a_unit_is_started_as_the_host_starts_it(self):
        self.scan('U\trestic-home\t/etc/systemd/system/restic-home.service\ttimer\tenabled\tdaily\n'
                  'V\trestic-home\tExecStart=/usr/bin/restic -r /srv/r backup /home\nV\trestic-home\tEnvironmentFile=/etc/restic.env')
        jid = self.imp('restic:/srv/r')
        j = jobs.get(self.conn, jid)
        self.assertIn('systemctl start --no-block restic-home.service', backadopt.script(j, 'run'))
        self.assertIn('systemctl disable --now restic-home.timer', backadopt.script(j, 'pause'))
        self.assertIn('-u restic-home.service', backadopt.script(j, 'log'))
        with self.assertRaisesRegex(ValueError, 'open'):
            backadopt.script(j, 'snapshots')

    def test_through_jobs_the_action_reaches_the_import_and_snapshots_note_a_run(self):
        jid = self.imp(f'borgmatic:{BM}')
        calls = []
        with mock.patch.object(deploy, 'run', lambda db, host, s, **k: calls.append((host, s, k)) or {'status': 'ok', 'output': BORGMATIC_LIST}):
            res = jobs.action(None, self.conn, jid, 'snapshots', 't')
        self.assertIn(f'borgmatic --config {BM} list --json', calls[0][1])
        self.assertEqual([s['name'] for s in res['snapshots']], ['nas-2026-11-27T02:00:01', 'nas-2026-11-26T02:00:01'])
        j = self.job(jid, now=AFTER_BORGMATIC_RUN)
        self.assertEqual(j['state'], 'ok')
        self.assertIn('nas-2026-11-27T02:00:01', j['last_ok']['message'])
        with mock.patch.object(deploy, 'run', lambda *a, **k: {'status': 'ok', 'output': BORGMATIC_LIST}):
            jobs.action(None, self.conn, jid, 'snapshots', 't')
        self.assertEqual(len(jobs.runs(self.conn, jid)), 1, 'the same snapshot seen twice is one run')
        with mock.patch.object(deploy, 'run', lambda *a, **k: {'status': 'ok', 'output': ''}):
            jobs.action(None, self.conn, jid, 'pause', 't')
        self.assertTrue(jobs.get(self.conn, jid)['paused'])

    def test_snapshots_of_restic_and_kopia(self):
        rp = self.imp(f'resticprofile:{RP}#photos')
        with mock.patch.object(deploy, 'run', lambda *a, **k: {'status': 'ok', 'output': RESTIC_LIST}):
            res = jobs.action(None, self.conn, rp, 'snapshots', 't')
        self.assertEqual([s['label'] for s in res['snapshots']], ['a' * 8, 'b' * 8])
        kc = self.imp(f'kopia:{KC}')
        with mock.patch.object(deploy, 'run', lambda *a, **k: {'status': 'ok', 'output': KOPIA_LIST}):
            res = jobs.action(None, self.conn, kc, 'snapshots', 't')
        self.assertEqual(res['snapshots'][0]['name'], 'k' + 'c' * 32)
        self.assertEqual(jobs.get(self.conn, kc)['spec']['seen'], {'k' + 'c' * 32: '/srv/data'})

    def test_browse_and_restore_check_what_they_are_given(self):
        rp = self.imp(f'resticprofile:{RP}#photos')
        calls = []
        out = '\n'.join(json.dumps(d) for d in ({'struct_type': 'node', 'name': 'a.jpg', 'type': 'file', 'path': '/srv/photos/a.jpg', 'size': 3},
                                                 {'struct_type': 'node', 'name': 'x', 'type': 'file', 'path': '/srv/photos/sub/x', 'size': 1}))
        with mock.patch.object(deploy, 'run', lambda db, host, s, **k: calls.append(s) or {'status': 'ok', 'output': out}):
            res = jobs.browse(None, self.conn, rp, 'a' * 64, 'srv/photos', 't')
        self.assertEqual([e['name'] for e in res['entries']], ['a.jpg'])
        self.assertIn('ls --json', calls[0])
        for snap, rel in (('../x', 'srv'), ('a' * 64, '../etc'), ('a' * 64, '/etc'), ('-r' + 'a' * 8, 'srv')):
            with self.assertRaises(ValueError):
                jobs.browse(None, self.conn, rp, snap, rel, 't')
        j, target, parent = jobs.restore_target(self.conn, rp, 'a' * 64, 'srv/photos/a.jpg')
        self.assertRegex(target, r'^/srv/photos/a\.jpg\.restored-\d{8}-\d{6}$')
        self.assertEqual(parent, '/srv/photos')
        kc = self.imp(f'kopia:{KC}')
        with self.assertRaisesRegex(ValueError, 'list its snapshots'):
            jobs.restore_target(self.conn, kc, 'k' + 'c' * 32, 'x/y')
        cron = self.imp('restic:/srv/restic/home')
        with self.assertRaisesRegex(ValueError, 'open'):
            jobs.browse(None, self.conn, cron, 'a' * 64, '', 't')

    def test_the_scan_reads_runs_where_the_host_opens_the_repository_at_most_hourly(self):
        jid = self.imp(f'borgmatic:{BM}')
        self.imp('restic:/srv/restic/home')
        self.conn.execute("INSERT INTO deploy_access (host, state, updated_at) VALUES ('nas01', 'ready', 1)")
        calls = []

        def run(db, host, s, **k):
            calls.append((s, k))
            return {'status': 'ok', 'output': f'@@sf-job {jid}\n{BORGMATIC_LIST}\n'}
        with mock.patch.object(deploy, 'run', run):
            backadopt.after_scan(None, self.conn, 'nas01', backfind.parse(found_text()))
            backadopt.after_scan(None, self.conn, 'nas01', backfind.parse(found_text()))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1]['mode'], 'report')
        self.assertNotIn('/srv/restic/home', calls[0][0], 'a job nothing here can open is not looked at')
        self.assertEqual(self.job(jid, now=AFTER_BORGMATIC_RUN)['state'], 'ok')


class Retention(Base):
    def test_only_levels_its_config_has_and_only_where_a_file_holds_them(self):
        jid = self.imp(f'borgmatic:{BM}')
        for keep in ({'hourly': 3}, {'daily': -1}, {'daily': 'x; rm -rf /'}, {}, {'daily': True}):
            with self.assertRaises(ValueError):
                backadopt.retention(None, self.conn, jid, keep, 't')
        with mock.patch.object(deploy, 'run', lambda *a, **k: {'status': 'ok', 'output': ''}):
            backadopt.retention(None, self.conn, jid, {'daily': 14}, 't')
        self.assertEqual(jobs.get(self.conn, jid)['spec']['levels']['daily'], 14)
        with self.assertRaisesRegex(ValueError, 'command line'):
            backadopt.retention(None, self.conn, self.imp('restic:/srv/restic/home'), {'daily': 1}, 't')
        kc = jobs.get(self.conn, self.imp(f'kopia:{KC}'))
        body = backadopt.retention_script(kc['spec'], {'daily': 7, 'yearly': 2})
        self.assertIn('policy set --global --keep-daily 7 --keep-annual 2', body)
        self.assertIn('policy show --global --json', body)

    def test_snapjobs_never_edits_an_imported_backup(self):
        jid = self.imp(f'borgmatic:{BM}')
        with mock.patch.object(deploy, 'run', side_effect=AssertionError):
            for call in (lambda: snapjobs.retention(None, self.conn, jid, {'daily': 3}, 't'),
                         lambda: snapjobs.edit_job(None, self.conn, jid, {'keep': {'daily': 3}}, 't')):
                with self.assertRaisesRegex(ValueError, 'retention'):
                    call()


class Scripts(unittest.TestCase):
    """The bash that really runs, against stand-ins for the host's tools."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.stubs = self.tmp / 'bin'
        self.stubs.mkdir()
        self.stub('stat', 'if [[ $1 == -c && $2 == %u ]]; then echo 0; else echo 640; fi')

    def stub(self, name, body):
        f = self.stubs / name
        f.write_text(f'#!/bin/bash\n{body}\n')
        f.chmod(0o755)

    def bash(self, script):
        return subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=30,
                              env={**os.environ, 'PATH': f'{self.stubs}:{os.environ["PATH"]}'})

    def test_the_scripts_parse(self):
        spec = {'imported': True, 'tool': 'borg', 'via': 'borgmatic', 'config': BM, 'levels': {'daily': 7}, 'schedule': [], 'opens': True,
                'repositories': ['/srv/b']}
        j = {'id': 'x-bk-1', 'runner': 'nas01', 'method': 'backup', 'spec': spec}
        for verb in backadopt.VERBS:
            if verb in ('pause', 'resume'):
                continue
            r = subprocess.run(['bash', '-n'], input=backadopt.script(j, verb), capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, verb + r.stderr)

    def test_pause_and_resume_find_a_cron_line_the_scan_saw_redacted(self):
        cron = self.tmp / 'cron.d-restic'
        other = '0 5 * * * root RESTIC_PASSWORD=other restic -r /srv/x backup /x'
        cron.write_text(f'MAILTO=me\n{CRON}\n{other}\n')
        cron.chmod(0o640)
        entry = backfind.parse(f'C\t/etc/cron.d/restic\t1\t{redact("cron", [CRON]).strip()}')[0]['schedule'][0]
        self.assertNotIn('hunter2a', entry['line'])
        body = backadopt.cron_swap(str(cron), entry['line'], pause=True)
        r = self.bash(body)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(cron.read_text(), f'MAILTO=me\n{snapfind.PAUSED}{CRON}\n{other}\n')
        self.assertEqual(stat.S_IMODE(cron.stat().st_mode), 0o640)
        self.assertNotIn('hunter2a', body, 'the script names the line as the scan saw it')
        r = self.bash(backadopt.cron_swap(str(cron), entry['line'], pause=False))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(cron.read_text(), f'MAILTO=me\n{CRON}\n{other}\n')
        r = self.bash(backadopt.cron_swap(str(cron), 'no such line', pause=True))
        self.assertIn('not found', r.stdout)
        self.assertEqual(cron.read_text(), f'MAILTO=me\n{CRON}\n{other}\n')

    def test_a_users_crontab_goes_back_through_crontab(self):
        tab = self.tmp / 'tab'
        tab.write_text(f'{CRON}\n')
        self.stub('crontab', f'if [[ $3 == -l ]]; then cat {tab}; else cat "$3" >{tab}; fi')
        entry = backfind.parse(f'C\tcrontab:root\t1\t{redact("cron", [CRON]).strip()}')[0]['schedule'][0]
        spec = {'tool': 'restic', 'via': 'cron', 'schedule': [entry]}
        r = self.bash(backadopt.script({'id': 'x-bk-1', 'spec': spec}, 'pause'))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("changed root's crontab", r.stdout)
        self.assertEqual(tab.read_text(), f'{snapfind.PAUSED}{CRON}\n')

    def test_every_script_passes_shellcheck(self):
        sc = shutil.which('shellcheck') or shutil.which('shellcheck', path=str(Path(os.sys.executable).parent))
        if not sc:
            self.skipTest('needs shellcheck: pip install -e ".[test]"')
        cron = [{'kind': 'cron', 'file': '/etc/cron.d/b', 'line': '0 2 * * * root borgmatic', 'enabled': True},
                {'kind': 'cron', 'file': 'crontab:root', 'line': '0 3 * * * borgmatic', 'enabled': True},
                {'kind': 'timer', 'unit': 'borgmatic', 'file': '/x', 'enabled': True}, {'kind': 'script', 'file': '/etc/cron.daily/b', 'enabled': True}]
        specs = [{'tool': 'borg', 'via': 'borgmatic', 'config': BM, 'levels': {'daily': 7}, 'opens': True, 'repositories': ['/a', '/b'], 'schedule': cron},
                 {'tool': 'restic', 'via': 'resticprofile', 'config': RP, 'profile': 'photos', 'levels': {'last': 3}, 'opens': True, 'schedule': []},
                 {'tool': 'kopia', 'via': 'kopia', 'config': KC, 'levels': {}, 'opens': True, 'schedule': []}]
        snaps = {'borg': 'nas-2026-11-27T02:00:01', 'restic': 'a' * 64, 'kopia': 'k' + 'a' * 32}
        for spec in specs:
            j = {'id': 'x-bk-1', 'runner': 'nas01', 'method': 'backup', 'spec': spec}
            bodies = [backadopt.script(j, v) for v in backadopt.VERBS if spec['schedule'] or v not in ('pause', 'resume')]
            bodies += [backadopt.browse_script(spec, snaps[spec['tool']], 'srv/x'),
                       backadopt.restore_script(spec, snaps[spec['tool']], 'srv/x', '/srv/x.restored-1'),
                       backadopt.retention_script(spec, {'last': 4} if spec['tool'] == 'restic' else {'daily': 3})]
            for body in bodies:
                r = subprocess.run([sc, '-s', 'bash', '-S', 'warning', '-'], input='#!/bin/bash\n' + body, capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 0, r.stdout[:2000])

    def retain(self, spec, keep):
        return self.bash(backadopt.retention_script(spec, keep))

    def test_borgmatic_retention_changes_one_line_and_is_put_back_when_refused(self):
        conf = self.tmp / 'config.yaml'
        conf.write_text(BORGMATIC)
        conf.chmod(0o600)
        self.stub('borgmatic', 'exit 0')
        spec = {'tool': 'borg', 'via': 'borgmatic', 'config': str(conf)}
        r = self.retain(spec, {'daily': 14, 'monthly': 12})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(conf.read_text(), BORGMATIC.replace('keep_daily: 7', 'keep_daily: 14').replace('keep_monthly: 6', 'keep_monthly: 12'))
        self.assertEqual(Path(str(conf) + '.sf-bak').read_text(), BORGMATIC)
        self.assertEqual(stat.S_IMODE(conf.stat().st_mode), 0o600)
        before = conf.read_text()
        self.stub('borgmatic', 'echo "At encryption_passphrase: hunter2u is not valid" >&2; exit 1')
        r = self.retain(spec, {'daily': 3})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('back as it was', r.stderr)
        self.assertNotIn('hunter2u', r.stdout + r.stderr, 'what the validator quotes of the config stays on the host')
        self.assertEqual(conf.read_text(), before)

    def test_resticprofile_retention_keeps_comments_and_refuses_a_key_set_twice(self):
        conf = self.tmp / 'profiles.toml'
        text = RESTICPROFILE_TOML.replace('keep-last = 10', 'keep-last = 10   # ten is plenty')
        conf.write_text(text)
        self.stub('resticprofile', 'exit 0')
        spec = {'tool': 'restic', 'via': 'resticprofile', 'config': str(conf), 'profile': 'photos'}
        r = self.retain(spec, {'last': 20})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('keep-last = 20   # ten is plenty\n', conf.read_text())
        twice = text + '\n[other.forget]\nkeep-last = 3\n'
        conf.write_text(twice)
        r = self.retain(spec, {'last': 5})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('more than once', r.stderr)
        self.assertEqual(conf.read_text(), twice)

    def test_a_config_others_can_write_is_not_run_as_root(self):
        self.stub('stat', 'if [[ $1 == -c && $2 == %u ]]; then echo 1000; else echo 600; fi')
        self.stub('borgmatic', 'exit 0')
        conf = self.tmp / 'config.yaml'
        conf.write_text(BORGMATIC)
        r = self.retain({'tool': 'borg', 'via': 'borgmatic', 'config': str(conf)}, {'daily': 1})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('not owned by root', r.stderr)
        self.assertEqual(conf.read_text(), BORGMATIC)

    def test_a_restore_lands_in_a_new_folder_cleaned_before_it_opens(self):
        conf = self.tmp / 'profiles.toml'
        conf.write_text(RESTICPROFILE_TOML)
        # the stand-in restores /srv/photos/a.jpg, setuid, under --target as restic does
        self.stub('resticprofile', 'while [[ $# -gt 0 ]]; do case $1 in --target) t=$2; shift ;; esac; shift; done\n'
                                   'mkdir -p "$t/srv/photos" && echo data >"$t/srv/photos/a.jpg" && chmod 4755 "$t/srv/photos/a.jpg"')
        target = self.tmp / 'a.jpg.restored-1'
        spec = {'tool': 'restic', 'via': 'resticprofile', 'config': str(conf), 'profile': 'photos', 'opens': True}
        r = self.bash(backadopt.restore_script(spec, 'a' * 64, 'srv/photos/a.jpg', str(target)))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        got = target / 'a.jpg'
        self.assertEqual(got.read_text(), 'data\n')
        self.assertFalse(got.stat().st_mode & 0o6000)
        self.assertEqual(sorted(p.name for p in target.iterdir()), ['a.jpg'])
        r = self.bash(backadopt.restore_script(spec, 'a' * 64, 'srv/photos/a.jpg', str(target)))
        self.assertIn('already exists', r.stderr)


PW = 'a long enough password'


class Routes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.db = dbfactory.make(self, Path(self.tmp) / 'index.db')
        conn = self.db.connect()
        self.db.migrate(conn)
        users.create(conn, 'admin', PW, 'admin')
        conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('nas01', 'nas01', 'scan', :i)",
                     {'i': json.dumps({'backupjobs': backfind.parse(found_text())})})
        conn.close()
        self.c = server.create_app(server.App(self.db), 's' * 48).test_client()
        self.assertEqual(sign_in(self.c, 'admin').status_code, 200)

    def test_import_is_audited_and_retention_goes_to_the_import(self):
        r = self.c.post('/api/deploy/backupjobs/import', json={'host': 'nas01', 'key': f'borgmatic:{BM}'})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        jid = r.get_json()['job']
        self.assertEqual([j['job'] for j in self.c.get('/api/deploy/backupjobs').get_json()['found'] if j['key'] == f'borgmatic:{BM}'], [jid])
        scripts = []
        with mock.patch.object(deploy, 'run', lambda db, host, s, **k: scripts.append(s) or {'status': 'ok', 'output': ''}):
            r = self.c.post(f'/api/deploy/jobs/{jid}/retention', json={'keep': {'daily': 10}})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertIn('keep_daily', scripts[0])
        conn = self.db.connect()
        self.addCleanup(conn.close)
        rows = conn.all("SELECT target_host, detail_json FROM audit_log WHERE action = 'deploy.job-import'")
        self.assertEqual(rows[0][0], 'nas01')
        self.assertIn(jid, str(rows[0][1]))
        audit = json.dumps(conn.all('SELECT * FROM audit_log'))
        for s in SECRETS:
            self.assertNotIn(s, audit)


if __name__ == '__main__':
    unittest.main()
