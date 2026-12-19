"""Taking over a restic, Borg or Kopia backup StorageForge did not deploy, and giving it back (design 2026-11-27-backup-tools-design,
BK-13). Take over turns an imported backup into backup steps of a new Moves plan; the apply backs up the old config as
CONFIG.sf-takeover-<time>, comments out its cron line as #sf-taken-over <line> or disables its timer, and deletes nothing. The key comes
from the vault, or stays in the host's own root-only password file, named by path and never read by the controller (the owner's answer
to question 10). Removing the new job from its plan does not bring the old one back; Give back does.
Run with: python3 -m unittest tests.test_backtakeover"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    import dbfactory
    from test_backadopt import BM, CRON, KC, PW, RP, found_text
    from test_backfind import SECRETS, redact
    from test_backup_step import _host, _mount
    from test_backuptools import STAND_IN
except ImportError:      # run as tests.test_x from the project folder
    from tests import dbfactory
    from tests.test_backadopt import BM, CRON, KC, PW, RP, found_text
    from tests.test_backfind import SECRETS, redact
    from tests.test_backup_step import _host, _mount
    from tests.test_backuptools import STAND_IN
from storageforge_index import (backadopt, backfind, backtakeover, backuptools, deploy, jobs, jobscript, moves, scriptkit, server,
                                snapjobs, users)
from signin import sign_in

GiB = 1 << 30


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.db = dbfactory.make(self, Path(self.tmp) / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        nas = _host(self.conn, 'nas01', '10.0.0.5', {'backupjobs': backfind.parse(found_text())})
        _mount(self.conn, nas, '/', 100 * GiB, 10 * GiB)
        _mount(self.conn, nas, '/srv', 100 * GiB, 60 * GiB)

    def imp(self, key):
        return backadopt.import_job(self.conn, 'nas01', key, 't')

    def take(self, key, **kw):
        jid = self.imp(key)
        return jid, backtakeover.take_over(self.conn, jid, 't', **kw)

    def plan(self, res):
        return moves.get_plan(self.conn, res['plan'])


class TakeOver(Base):
    def test_a_borgmatic_backup_becomes_a_plan_with_a_step_per_folder_that_names_no_secret(self):
        jid, res = self.take(f'borgmatic:{BM}', key_secret='BORG-NAS')
        p = self.plan(res)
        self.assertIn('taken over from nas01', p['name'])
        self.assertEqual([s['src']['path'] for s in p['steps']], ['/home', '/etc'])
        for s in p['steps']:
            o = s['options']
            self.assertEqual((s['method'], o['tool'], o['repo_kind'], s['dst']['path']), ('backup', 'borg', 'local', '/srv/borg/local'))
            self.assertEqual((o['takeover'], o['key_secret'], o['key_mode']), (jid, 'BORG-NAS', 'file'))
            self.assertEqual(o['keep'], {'last': 0, 'hourly': 0, 'daily': 7, 'weekly': 4, 'monthly': 6, 'yearly': 0})
            self.assertEqual(o['schedule'], '*-*-* 2:0:00')
            self.assertNotIn('key_file', o)
        self.assertTrue(any('ssh://' in n for n in res['notes']), 'the repository it could not take is named')
        taken = jobs.get(self.conn, jid)['spec']['taken_over']
        self.assertEqual(taken['plan'], res['plan'])
        self.assertEqual((taken['record']['config'], [e['file'] for e in taken['record']['schedule']]), (BM, ['/etc/cron.d/borgmatic']))
        everything = json.dumps([p, self.conn.all('SELECT * FROM jobs'), self.conn.all('SELECT * FROM move_plans')])
        for s in SECRETS:
            self.assertNotIn(s, everything)

    def test_the_key_can_stay_in_the_hosts_own_password_file(self):
        _, res = self.take(f'resticprofile:{RP}#photos', key_file='/etc/resticprofile/photos.key')
        [s] = self.plan(res)['steps']
        o = s['options']
        self.assertEqual((o['tool'], s['src']['path'], s['dst']['path'], o['key_file'], o['key_secret']),
                         ('restic', '/srv/photos', '/srv/restic/photos', '/etc/resticprofile/photos.key', None))
        self.assertEqual(o['keep']['last'], 10)

    def test_a_storage_service_and_folders_it_does_not_name(self):
        _, res = self.take(f'kopia:{KC}', key_secret='KOPIA-NAS', sources=['/srv/data'],
                           credentials=[{'env': 'AWS_ACCESS_KEY_ID', 'secret': 'S3-ID'}, {'env': 'AWS_SECRET_ACCESS_KEY', 'secret': 'S3-KEY'}])
        [s] = self.plan(res)['steps']
        o = s['options']
        self.assertEqual((o['repo_kind'], o['backend'], o['backend_where']), ('backend', 's3', 's3.example/backups/kopia'))
        self.assertEqual([c['env'] for c in o['credentials']], ['AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY'])
        _, res = self.take('restic:/srv/restic/home', key_secret='RESTIC-HOME', sources=['/home'])
        [s] = self.plan(res)['steps']
        self.assertEqual((s['options']['repo_kind'], s['dst']['path'], s['src']['path']), ('local', '/srv/restic/home', '/home'))
        self.assertEqual(jobs.get(self.conn, self.imp('restic:/srv/restic/home'))['spec']['taken_over']['record']['schedule'][0]['line'],
                         redact('cron', [CRON]).strip(), 'the line as the scan saw it, redacted')

    def test_what_take_over_refuses(self):
        jid = self.imp(f'borgmatic:{BM}')
        for kw, why in (({}, 'vault secret'), ({'key_secret': 'A', 'key_file': '/k'}, 'not both'), ({'key_file': 'k'}, 'absolute'),
                        ({'key_file': '/etc/../k'}, 'absolute'), ({'key_secret': 'A', 'repository': '/srv/other'}, 'not a repository'),
                        ({'key_secret': 'bad name!'}, 'vault secret')):
            with self.assertRaisesRegex(ValueError, why):
                backtakeover.take_over(self.conn, jid, 't', **kw)
        with self.assertRaisesRegex(ValueError, 'which folder'):
            backtakeover.take_over(self.conn, self.imp(f'kopia:{KC}'), 't', key_secret='A')
        with self.assertRaisesRegex(ValueError, 'imported'):
            backtakeover.take_over(self.conn, 'p1-s1', 't', key_secret='A')
        backtakeover.take_over(self.conn, jid, 't', key_secret='A')
        with self.assertRaisesRegex(ValueError, 'already taken over'):
            backtakeover.take_over(self.conn, jid, 't', key_secret='A')

    def test_a_taken_over_backup_keeps_its_record_through_scans_and_its_own_actions_wait(self):
        jid, res = self.take(f'borgmatic:{BM}', key_secret='B')
        backadopt.refresh(self.conn, 'nas01', backadopt.found_on(self.conn, 'nas01'))
        self.assertEqual(jobs.get(self.conn, jid)['spec']['taken_over']['plan'], res['plan'])
        self.assertEqual(self.imp(f'borgmatic:{BM}'), jid)
        self.assertIn('taken_over', jobs.get(self.conn, jid)['spec'], 'importing it again keeps the record')
        with mock.patch.object(deploy, 'run', side_effect=AssertionError):
            for verb in ('run', 'pause', 'resume'):
                with self.assertRaisesRegex(ValueError, 'taken over'):
                    jobs.action(None, self.conn, jid, verb, 't')
        row = next(j for j in jobs.overview(self.conn) if j['id'] == jid)
        self.assertEqual(row['taken_over']['plan'], res['plan'])


class Normalize(unittest.TestCase):
    def step(self, **o):
        return {'method': 'backup', 'src': {'host': 'nas01', 'path': '/srv/photos'}, 'dst': {'host': 'nas01', 'path': '/srv/repo'},
                'options': {'tool': 'restic', 'repo_kind': 'local', **o}}

    def test_the_hosts_own_password_file_is_only_for_a_backup_taken_over(self):
        def norm(**o):
            return moves.normalize({'name': 'x', 'steps': [self.step(**o)]})['steps'][0]['options']
        o = norm(key_secret='K')
        self.assertNotIn('takeover', o)
        self.assertNotIn('key_file', o)
        with self.assertRaisesRegex(ValueError, 'taken over'):
            norm(key_file='/etc/k')
        o = norm(key_file='/etc/k', takeover='x-bk-0123456789ab')
        self.assertEqual((o['key_file'], o['key_secret'], o['takeover']), ('/etc/k', None, 'x-bk-0123456789ab'))
        for bad, why in (({'takeover': 'p1-s1', 'key_secret': 'K'}, 'imported backup'),
                         ({'takeover': 'x-bk-0123456789ab', 'key_file': '/etc/k', 'key_secret': 'K'}, 'not both'),
                         ({'takeover': 'x-bk-0123456789ab', 'key_file': '/etc/k', 'key_mode': 'run', 'schedule': 'daily'}, 'released at each run'),
                         ({'takeover': 'x-bk-0123456789ab', 'key_file': 'etc/k'}, 'absolute'),
                         ({'takeover': 'x-bk-0123456789ab', 'key_file': '/etc/k -n /etc/shadow'}, 'without spaces')):
            with self.assertRaisesRegex(ValueError, why):
                norm(**bad)


class Deploy(Base):
    def items(self, p, mode='apply'):
        return jobs.deploy_items(self.db, self.conn, p, mode, None, 'test')

    def test_the_apply_takes_it_over_after_the_new_job_and_brings_no_key(self):
        jid, res = self.take(f'borgmatic:{BM}', key_file='/root/borg.key', sources=['/home'])
        p = self.plan(res)
        sp = jobs.specs(self.conn, p)
        rec = sp[0]['took_over']
        self.assertEqual((rec['from'], rec['config'], rec['schedule'][0]['file']), (jid, BM, '/etc/cron.d/borgmatic'))
        conf = jobs.conf_text(sp[0], None)
        self.assertIn('KEY_FILE=/root/borg.key\n', conf)
        self.assertIn("KEY_NAME=''\n", conf)
        report = self.items(p, 'report')[0]['script']
        self.assertIn('would copy', report)
        self.assertIn('would comment out', report)
        items = self.items(p)
        runner = next(it for it in items if it['kind'] == 'jobs')
        self.assertNotIn('data', runner, 'no key comes from the vault: it stays in the host\'s own file')
        self.assertNotIn('--secrets-stdin', runner['args'])
        text = runner['script']
        self.assertIn('bk_key_file /root/borg.key', text)
        self.assertNotRegex(text, r'bk_key_in [^(]', 'no key file of its own: the host keeps the one it has')
        self.assertIn('to_take_conf', text)
        self.assertIn('to_cron 1 /etc/cron.d/borgmatic', text)
        self.assertLess(text.index('to_cron 1'), text.index('\nTIMERS=('), 'the old one is taken over before the new timer is on')
        self.assertIn('((PROBLEMS == 0))', text)
        r = subprocess.run(['bash', '-n'], input=text, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        row = jobs.get(self.conn, sp[0]['id'])
        self.assertEqual(row['spec']['took_over']['from'], jid)
        self.assertNotIn('/root/borg.key', json.dumps(self.conn.all('SELECT * FROM secret_deliveries')))

    def test_another_plan_cannot_take_it_over_too(self):
        _, res = self.take(f'borgmatic:{BM}', key_secret='B', sources=['/home'])
        copy = moves.get_plan(self.conn, moves.copy_plan(self.conn, res['plan'], 't'))
        with self.assertRaisesRegex(ValueError, 'not taken over into this plan'):
            jobs.specs(self.conn, copy)

    def test_removing_the_job_from_its_plan_does_not_give_it_back(self):
        _, res = self.take(f'borgmatic:{BM}', key_file='/root/borg.key', sources=['/home'])
        p = self.plan(res)
        self.items(p)
        deploy.mark_deployed(self.conn, 'nas01', 'jobs', f'p{p["id"]}', 'x', {}, 'test')
        text = self.items({**p, 'steps': []})[0]['script']
        self.assertNotIn('to_uncron', text)
        self.assertNotIn('#sf-taken-over', text)

    def test_given_back_it_is_not_taken_over_again(self):
        jid, res = self.take(f'borgmatic:{BM}', key_file='/root/borg.key', sources=['/home'])
        p = self.plan(res)
        self.items(p)
        new = f'p{p["id"]}-s1'
        scripts = []
        with mock.patch.object(deploy, 'run', lambda db, host, s, **k: scripts.append((host, s, k)) or {'status': 'ok', 'output': ''}):
            res2 = backtakeover.give_back(None, self.conn, new, 't')
        self.assertEqual(res2['status'], 'ok')
        self.assertEqual(scripts[0][0], 'nas01')
        self.assertIn('to_uncron /etc/cron.d/borgmatic', scripts[0][1])
        self.assertNotIn('rm ', scripts[0][1].split('to_uncron() {')[0].split('TO_RED=')[0], 'giving back deletes nothing')
        self.assertTrue(jobs.get(self.conn, new)['spec']['took_over']['given_back'])
        self.assertTrue(jobs.get(self.conn, jid)['spec']['taken_over']['given_back'])
        text = next(it for it in self.items(p) if it['kind'] == 'jobs')['script']
        self.assertNotIn('to_cron 1', text)
        self.assertIn('given back', text)
        with self.assertRaisesRegex(ValueError, 'given back'):
            backtakeover.give_back(None, self.conn, new, 't')

    def test_the_imported_backup_gives_back_when_its_new_job_is_gone(self):
        jid, res = self.take(f'borgmatic:{BM}', key_file='/root/borg.key', sources=['/home'])
        with mock.patch.object(deploy, 'run', lambda db, host, s, **k: {'status': 'ok', 'output': ''}):
            backtakeover.give_back(None, self.conn, jid, 't')
        self.assertTrue(jobs.get(self.conn, jid)['spec']['taken_over']['given_back'])
        with self.assertRaisesRegex(ValueError, 'took nothing over'):
            backtakeover.give_back(None, self.conn, self.imp(f'resticprofile:{RP}#photos'), 't')


@unittest.skipUnless(shutil.which('bash'), 'needs bash')
class Bash(unittest.TestCase):
    """The take-over and give-back Bash, run against a cron file, a config and stand-in systemctl, crontab and stat."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.bin = self.tmp / 'bin'
        self.bin.mkdir()
        self.stub('stat', 'if [[ $2 == %u ]]; then echo "${OWNER:-0}"; else echo "${MODE:-600}"; fi')
        self.stub('systemctl', f'echo "$*" >>{self.tmp}/systemctl.log; '
                               'if [[ $1 == is-enabled ]]; then [[ -e ' + str(self.tmp) + '/$2.off ]] && { echo disabled; exit 1; }; echo enabled; fi; '
                               f'if [[ $1 == disable ]]; then touch {self.tmp}/${{@: -1}}.off; fi; if [[ $1 == enable ]]; then rm -f {self.tmp}/${{@: -1}}.off; fi')
        p = mock.patch.object(snapjobs, '_cron_file', lambda f: f)
        p.start()
        self.addCleanup(p.stop)

    def stub(self, name, body):
        f = self.bin / name
        f.write_text(f'#!/bin/bash\n{body}\n')
        f.chmod(0o755)

    def bash(self, body, **env):
        return subprocess.run(['bash', '-c', 'APPLY=1\n' + scriptkit.HELPERS + body], capture_output=True, text=True, timeout=30,
                              env={**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}', **env})

    def record(self, cron, conf, units=()):
        entry = backfind.parse(f'C\t{cron}\t1\t{redact("cron", [CRON]).strip()}')[0]['schedule'][0]
        return {'from': 'x-bk-0123456789ab', 'name': 'restic', 'host': 'nas01', 'tool': 'restic', 'via': 'cron', 'config': str(conf),
                'schedule': [entry] + [{'kind': 'timer', 'unit': u, 'file': f'/etc/systemd/system/{u}.service', 'line': ''} for u in units]}

    def test_take_over_comments_the_line_and_backs_up_the_config_and_give_back_puts_it_back(self):
        cron, conf = self.tmp / 'cron.d-restic', self.tmp / 'borgmatic.yaml'
        other = '0 5 * * * root RESTIC_PASSWORD=other restic -r /srv/x backup /x'
        cron.write_text(f'MAILTO=me\n{CRON}\n{other}\n')
        cron.chmod(0o640)
        conf.write_text('keep_daily: 7\n')
        rec = self.record(cron, conf, units=['restic-home'])
        body = backtakeover.TAKEOVER_KIT + backtakeover.host_section(rec, apply=False, paused=False)
        self.assertNotIn('hunter2a', body)
        r = self.bash(body)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('would comment out', r.stdout)
        self.assertEqual(cron.read_text(), f'MAILTO=me\n{CRON}\n{other}\n', 'a report changes nothing')
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir() if 'sf-takeover' in p.name), [])
        body = backtakeover.TAKEOVER_KIT + backtakeover.host_section(rec, apply=True, paused=False)
        r = self.bash(body)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(cron.read_text(), f'MAILTO=me\n{backtakeover.MARK}{CRON}\n{other}\n')
        self.assertEqual(stat.S_IMODE(cron.stat().st_mode), 0o640)
        self.assertEqual(conf.read_text(), 'keep_daily: 7\n', 'the config is left where it is')
        [bak] = [p for p in self.tmp.iterdir() if p.name.startswith('borgmatic.yaml.sf-takeover-')]
        self.assertEqual(bak.read_text(), 'keep_daily: 7\n')
        self.assertIn('disable --now restic-home.timer', (self.tmp / 'systemctl.log').read_text())
        self.assertNotIn('hunter2a', r.stdout + r.stderr)
        r = self.bash(body)          # a second apply: all done already, one backup of the config
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len([p for p in self.tmp.iterdir() if 'sf-takeover' in p.name]), 1)
        self.assertEqual(cron.read_text().count(backtakeover.MARK), 1)
        r = self.bash(backtakeover.give_back_script(rec))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(cron.read_text(), f'MAILTO=me\n{CRON}\n{other}\n')
        self.assertIn('enable --now restic-home.timer', (self.tmp / 'systemctl.log').read_text())
        self.assertTrue(bak.exists(), 'giving back deletes nothing, the backup of the config included')

    def test_a_problem_before_it_leaves_the_old_backup_running(self):
        cron = self.tmp / 'cron.d-restic'
        cron.write_text(f'{CRON}\n')
        body = backtakeover.TAKEOVER_KIT + 'conflict "the new job could not be set up"\n' + backtakeover.host_section(
            self.record(cron, self.tmp / 'none.yaml'), apply=True, paused=False)
        r = self.bash(body)
        self.assertIn('keeps running', r.stdout)
        self.assertEqual(cron.read_text(), f'{CRON}\n')
        r = self.bash(backtakeover.TAKEOVER_KIT + backtakeover.host_section(self.record(cron, self.tmp / 'none.yaml'), apply=True, paused=True))
        self.assertIn('paused', r.stdout)
        self.assertEqual(cron.read_text(), f'{CRON}\n')

    def test_the_hosts_own_password_file_must_be_root_only_and_is_never_printed(self):
        key = self.tmp / 'restic.key'
        key.write_text('hunter2a\n')
        fn = 'WANT=()\n' + jobs.BACKUP_FUNCS + f'bk_key_file {key}\n'
        r = self.bash(fn)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('ok', r.stdout)
        self.assertNotIn('hunter2a', r.stdout + r.stderr)
        r = self.bash(fn + 'echo "PROBLEMS=$PROBLEMS"', MODE='644')
        self.assertIn('PROBLEMS=1', r.stdout)
        self.assertIn('only root', r.stdout)
        r = self.bash(fn + 'echo "PROBLEMS=$PROBLEMS"', OWNER='1000')
        self.assertIn('PROBLEMS=1', r.stdout)
        r = self.bash('WANT=()\n' + jobs.BACKUP_FUNCS + f'bk_key_file {self.tmp}/none\necho "PROBLEMS=$PROBLEMS"')
        self.assertIn('PROBLEMS=1', r.stdout)

    def test_give_back_restores_script_execute_bits_without_broadening_read_access(self):
        (self.bin / 'stat').unlink()  # check the real mode of a temporary file
        script = self.tmp / 'backup'
        script.write_text('#!/bin/sh\n')
        rec = {'name': 'backup', 'schedule': [{'kind': 'script', 'file': str(script)}]}
        for original in (0o700, 0o750, 0o755):
            with self.subTest(original=oct(original)):
                script.chmod(original)
                for _ in range(2):
                    result = self.bash(backtakeover.TAKEOVER_KIT + backtakeover.host_section(rec, True, False))
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual(script.stat().st_mode & 0o777, original & ~0o111)
                result = self.bash(backtakeover.give_back_script(rec))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(script.stat().st_mode & 0o777, original)
        script.chmod(0o600)  # a takeover created by an older StorageForge
        result = self.bash(backtakeover.give_back_script(rec))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(script.stat().st_mode & 0o777, 0o700)

    def test_every_script_passes_shellcheck(self):
        sc = shutil.which('shellcheck') or shutil.which('shellcheck', path=str(Path(os.sys.executable).parent))
        if not sc:
            self.skipTest('needs shellcheck: pip install -e ".[test]"')
        rec = self.record('/etc/cron.d/restic', '/etc/borgmatic/config.yaml', units=['restic-home'])
        rec['schedule'] += [{'kind': 'cron', 'file': 'crontab:root', 'line': '0 3 * * * borgmatic'},
                            {'kind': 'script', 'file': '/etc/cron.daily/b', 'line': 'borgmatic'},
                            {'kind': 'service', 'unit': 'borgmatic', 'file': '/x', 'line': ''}]
        for body in (backtakeover.TAKEOVER_KIT + backtakeover.host_section(rec, apply=True, paused=False),
                     backtakeover.TAKEOVER_KIT + backtakeover.host_section(rec, apply=False, paused=False),
                     backtakeover.give_back_script(rec)):
            # SC1007: HELPERS' own G= Y= R= when not on a terminal, as every deploy script has it
            r = subprocess.run([sc, '-s', 'bash', '-S', 'warning', '-e', 'SC1007', '-'], input='#!/bin/bash\nAPPLY=1\n' + scriptkit.HELPERS + body,
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stdout[:2000])


@unittest.skipUnless(shutil.which('bash') and shutil.which('flock'), 'needs bash and flock')
class Program(unittest.TestCase):
    """storageforge-job reads the repository key from the host's own file when the conf names one."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.etc, self.var, self.fake, self.bin = (self.tmp / x for x in ('etc', 'var', 'fake', 'bin'))
        for d in (self.etc / 'jobs', self.etc / 'serve', self.var, self.fake, self.bin, self.tmp / 'srv' / 'photos', self.tmp / 'repo'):
            d.mkdir(parents=True)
        (self.bin / 'restic').write_text(STAND_IN)
        (self.bin / 'restic').chmod(0o755)
        self.job = self.tmp / 'storageforge-job'
        self.job.write_text(jobscript.JOB_SCRIPT.replace('export LC_ALL=C PATH=', 'export LC_ALL=C PATH="$PATH":'))
        self.job.chmod(0o755)
        self.key = self.tmp / 'own.key'
        bk = backuptools.validate({'id': 'p1-s1', 'tool': 'restic', 'kind': 'local', 'src': str(self.tmp / 'srv' / 'photos'),
                                   'repo': str(self.tmp / 'repo'), 'host': 'nas01', 'key_file': str(self.key), 'keep': {'daily': 7}})
        self.assertIsNone(bk['key_secret'])
        s = {'id': 'p1-s1', 'plan_id': 1, 'step': 's1', 'method': 'backup', 'name': 'backup', 'runner': 'nas01', 'source': 'nas01', 'local': True,
             'src_host': '10.0.0.5', 'src_port': 22, 'src': bk['src'], 'dst': bk['repo'], 'dst_mount': '/', 'flags': '', 'excludes': [],
             'schedule': 'daily', 'window': '', 'bw_day': None, 'bw_night': None, 'night': '', 'pre': [], 'post': [], 'snapshot': False,
             'verify': 'weekly', 'keep': '', 'lowest': 'daily', 'paused': False, 'routes': [], 'dedup': False, 'hash': 'sha256',
             'transport': 'rsync', 'preflight': False, 'reserve_gb': 1, 'extent_dedup': None, 'hostkey': '', 'backup': bk}
        (self.etc / 'jobs' / 'p1-s1.conf').write_text(jobs.conf_text(s, None))
        (self.etc / 'serve' / 'p1-s1.conf').write_text(jobs.serve_text(s))

    def sj(self, *args):
        return subprocess.run([str(self.job), *args], capture_output=True, text=True, timeout=60,
                              env={'PATH': f'{self.bin}:/usr/bin:/bin', 'FAKE_DIR': str(self.fake), 'HOME': str(self.tmp),
                                   'STORAGEFORGE_JOB_ETC': str(self.etc), 'STORAGEFORGE_JOB_VAR': str(self.var)})

    def test_the_tool_reads_the_hosts_own_file_and_a_missing_one_is_named(self):
        r = self.sj('run', 'p1-s1')
        self.assertEqual(r.returncode, 3)
        runs = (self.var / 'jobs' / 'p1-s1' / 'runs.jsonl').read_text()
        self.assertIn(f'the password file {self.key}', runs)
        self.assertNotIn('vault', runs)
        self.key.write_text('hunter2a\n')
        (self.fake / 'out.restic').write_text('{"message_type":"summary","snapshot_id":"3f2a9c1e00","data_added":1,"total_files_processed":1}\n')
        r = self.sj('run', 'p1-s1')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        env = (self.fake / 'call.1.env').read_bytes().decode().split('\0')
        self.assertIn(f'RESTIC_PASSWORD_FILE={self.key}', env)
        self.assertNotIn('hunter2a', r.stdout + r.stderr)


class Routes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.db = dbfactory.make(self, Path(self.tmp) / 'index.db')
        conn = self.db.connect()
        self.db.migrate(conn)
        users.create(conn, 'admin', PW, 'admin')
        users.save_role(conn, 'deployer', 'deploys, never plans', ['deploy.view', 'deploy.report', 'deploy.apply', 'plans.view', 'hosts.view'], 't', True)
        users.create(conn, 'ops', PW, 'deployer')
        nas = _host(conn, 'nas01', '10.0.0.5', {'backupjobs': backfind.parse(found_text())})
        _mount(conn, nas, '/', 100 * GiB, 10 * GiB)
        _mount(conn, nas, '/srv', 100 * GiB, 60 * GiB)
        self.jid = backadopt.import_job(conn, 'nas01', f'borgmatic:{BM}', 't')
        conn.close()
        self.app = server.create_app(server.App(self.db), 's' * 48)

    def client(self, who):
        c = self.app.test_client()
        self.assertEqual(sign_in(c, who).status_code, 200)
        return c

    def test_take_over_writes_a_plan_and_give_back_is_audited_without_a_value(self):
        c = self.client('admin')
        r = c.post('/api/deploy/backupjobs/take-over', json={'job': self.jid, 'key_file': '/root/borg.key', 'sources': ['/home']})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        pid = r.get_json()['plan']
        self.assertEqual(c.get(f'/api/moves/{pid}').status_code, 200)
        with mock.patch.object(deploy, 'run', lambda db, host, s, **k: {'status': 'ok', 'output': 'given back'}):
            r = c.post(f'/api/deploy/jobs/{self.jid}/give-back', json={})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        conn = self.db.connect()
        self.addCleanup(conn.close)
        rows = {a: d for a, d in conn.all("SELECT action, detail_json FROM audit_log WHERE action LIKE 'deploy.job-%'")}
        self.assertIn(self.jid, str(rows['deploy.job-take-over']))
        self.assertIn(str(pid), str(rows['deploy.job-take-over']))
        self.assertIn(self.jid, str(rows['deploy.job-give-back']))
        audit = json.dumps(conn.all('SELECT * FROM audit_log'))
        for s in SECRETS:
            self.assertNotIn(s, audit)

    def test_take_over_needs_plans_edit_as_well(self):
        c = self.client('ops')
        r = c.post('/api/deploy/backupjobs/take-over', json={'job': self.jid, 'key_secret': 'B', 'sources': ['/home']})
        self.assertEqual(r.status_code, 403, r.get_data(as_text=True))


if __name__ == '__main__':
    unittest.main()
