"""restic, Borg and Kopia backups nobody here deployed: BACKFIND's search and its redaction on the host, its parse, the scan's section, the
root probe and its routes, and Kopia repositories in Protection (design 2026-11-27-backup-tools-design, BK-11).
Run with: python3 -m unittest tests.test_backfind"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from signin import sign_in

try:
    import dbfactory
except ImportError:      # run as tests.test_x from the project folder
    from tests import dbfactory
from storageforge_index import backadopt, backfind, deploy, protection, remote, server, users
from storageforge_index.remote import INVENTORY_SCRIPT, SECTIONS

# every value a test puts where a secret goes: none may come out
SECRETS = ['hunter2a', 'hunter2b', 'hunter2c', 'hunter2d', 'hunter2e', 'AKIAHUNTER', 'SKHUNTER', 'hunter2f', 'hunter2g', 'hunter2h', 'hunter2i',
           'hunter2j', 'hunter2k', 'hunter2l', 'KEYIDHUNTER', 'B2HUNTER', 'hunter2m', 'hunter2n', 'hunter2o', 'hunter2p', 'hunter2q', 'hunter2r',
           'hunter2s', 'hunter2t', 'TOKHUNTER', 'hunter2u', 'hunter2v', 'hunter2w', 'hunter2x', 'hunter2y', 'hunter2z', 'AZHUNTER']

CRON_LINES = [
    '0 3 * * * root RESTIC_PASSWORD=hunter2a restic -r /srv/restic/photos backup /home',
    '15 3 * * * root restic --password hunter2b -r /srv/r forget --keep-daily 7',
    '20 3 * * * root restic --password=hunter2c backup /etc',
    "25 3 * * * root BORG_PASSPHRASE='hunter2d and more' borg create /srv/borg::{now} /home",
    '30 3 * * * root BORG_PASSPHRASE="hunter2e x" BORG_REPO=/srv/borg borg prune --keep-daily=7',
    '35 3 * * * root kopia repository connect s3 --bucket b --access-key AKIAHUNTER --secret-access-key SKHUNTER',
    '40 3 * * * root restic -r rest:https://backup:hunter2f@rest.example:8000/photos backup /srv',
    "45 3 * * * root sh -c 'restic --password hunter2g -r /srv/r backup /data'",
    '50 3 * * * root echo hunter2h | borg create /srv/b::x /data',
    '55 3 * * * root restic -r /srv/r backup /data <<< hunter2i',
    '5 4 * * * root sshpass -p hunter2j borg create ssh://u@h/./r::x /data',
    '10 4 * * * root borg create /srv/b::x /data %hunter2k',
    '15 4 * * * root RESTIC_PASSWORD=hunter\\ 2l restic backup /x',
    '20 4 * * * root kopia repository connect b2 --bucket b --key-id KEYIDHUNTER --key B2HUNTER',
    '25 4 * * * root restic -r rclone::s3,access_key_id=hunter2m,secret_access_key=hunter2n:bucket/x backup /d',
    '30 4 * * * root env "RESTIC_PASSWORD=hunter2o x" restic backup /d',
    '35 4 * * * root restic --password-command "pass show hunter2p" backup /d',
    "40 4 * * * root bash -c \"BORG_PASSPHRASE=hunter2q borg create /b::x /d\"",
    '45 4 * * * root RESTIC_REPOSITORY=/srv/r restic --passphrase hunter2r backup /d',
    '50 4 * * * root kopia repository connect azure --container c --storage-account a --storage-key AZHUNTER',
    '55 4 * * * root restic -o s3.secret=hunter2s backup /d',
    '0 5 * * * root kopia server start --server-password hunter2t --address 0.0.0.0:51515',
    '5 5 * * * root restic -r s3:https://TOKHUNTER@s3.example/b backup /d',
]


def redact(mode: str, lines: list[str]) -> str:
    """The host's redaction itself: BACKFIND's awk program over these lines."""
    return subprocess.run(['awk', '-v', f'm={mode}', backfind.REDACT], input='\n'.join(lines) + '\n', capture_output=True, text=True, timeout=30,
                          check=True).stdout


BORGMATIC = """# borgmatic config
location:
    source_directories:
        - /home
        - /etc   # the system's config
    repositories:
        - path: ssh://borg@backup01:2222/./photos
          label: offsite
        - /srv/borg/local
storage:
    encryption_passphrase: "hunter2u"
    encryption_passcommand: cat /root/hunter2v
    ssh_command: ssh -i /root/.ssh/borg
    extra_borg_options:
        init: --hunter2w
retention:
    keep_daily: 7
    keep_weekly: 4
    keep_monthly: 6
"""
BORGMATIC_BLOCK = """source_directories: [/srv/data]
repositories:
    - path: /srv/borg/data
encryption_passphrase: |
    hunter2x
    repositories:
        - hunter2x2
keep_daily: 3
"""
RESTICPROFILE_YAML = """version: "1"
global:
  priority: low
default:
  repository: "rest:https://u:hunter2y@rest.example/r"
  password-file: /etc/resticprofile/key
  env:
    RESTIC_PASSWORD: hunter2z
    AWS_SECRET_ACCESS_KEY: SKHUNTER
  backup:
    source:
      - /home
      - /srv
    schedule: daily
  retention:
    keep-daily: 7
    keep-weekly: 4
"""
RESTICPROFILE_TOML = """[photos]
repository = "/srv/restic/photos"
password-file = "/etc/resticprofile/photos.key"

[photos.backup]
source = ["/srv/photos"]
schedule = "*-*-* 02:00"

[photos.forget]
keep-last = 10
"""
KOPIA = """{
  "storage": {
    "type": "s3",
    "config": {
      "bucket": "backups",
      "prefix": "kopia/",
      "endpoint": "s3.example",
      "accessKeyID": "AKIAHUNTER",
      "secretAccessKey": "SKHUNTER",
      "sessionToken": "TOKHUNTER"
    }
  },
  "caching": {"cacheDirectory": "/root/.cache/kopia/abc"},
  "hostname": "nas01",
  "username": "root",
  "description": "Repository in S3"
}
"""


class Redaction(unittest.TestCase):
    """Each line holds a secret in another place. What comes out of the host has none of them."""

    def assertNoSecret(self, text):
        for s in SECRETS:
            self.assertNotIn(s, text)
        self.assertNotIn('hunter', text.replace('<hidden>', ''))

    def test_a_cron_line_keeps_its_command_and_loses_every_secret(self):
        out = redact('cron', CRON_LINES)
        self.assertNoSecret(out)
        lines = out.splitlines()
        self.assertEqual(len(lines), len(CRON_LINES))
        self.assertEqual(lines[0], '0 3 * * * root RESTIC_PASSWORD=<hidden> restic -r /srv/restic/photos backup /home')
        self.assertEqual(lines[1], '15 3 * * * root restic --password <hidden> -r /srv/r forget --keep-daily 7')
        self.assertIn('--password=<hidden> backup /etc', lines[2])
        self.assertIn('BORG_REPO=/srv/borg borg prune --keep-daily=7', lines[4])
        self.assertIn('--bucket b --access-key <hidden> --secret-access-key <hidden>', lines[5])
        self.assertIn('rest:https://<hidden>@rest.example:8000/photos', lines[6])
        self.assertIn("'restic --password <hidden> -r /srv/r backup /data'", lines[7])
        self.assertIn('ssh://u@h/./r::x', lines[10])
        self.assertTrue(lines[11].endswith('/data %<hidden>'))
        self.assertIn('RESTIC_REPOSITORY=/srv/r restic --passphrase <hidden>', lines[18])

    def test_a_percent_escaped_in_cron_is_not_cut(self):
        self.assertEqual(redact('cron', ['0 1 * * * borg create /b::{now:\\%Y} /d']).strip(), '0 1 * * * borg create /b::{now:\\%Y} /d')

    def test_a_script_line_keeps_its_percent(self):
        self.assertEqual(redact('sh', ['borg create /b::$(date +%F) /d']).strip(), 'borg create /b::$(date +%F) /d')

    def test_a_unit_keeps_its_safe_names_and_hides_the_rest(self):
        out = redact('unit', ['Environment="RESTIC_PASSWORD=hunter2a" RESTIC_REPOSITORY=/srv/r B2_ACCOUNT_KEY=B2HUNTER',
                              'ExecStart=/usr/bin/restic --password hunter2b backup /home', 'EnvironmentFile=-/etc/restic.env'])
        self.assertNoSecret(out)
        self.assertIn('RESTIC_REPOSITORY=/srv/r', out)
        self.assertIn('ExecStart=/usr/bin/restic --password <hidden> backup /home', out)
        self.assertIn('EnvironmentFile=-/etc/restic.env', out)

    def test_an_env_file_keeps_only_safe_values(self):
        out = redact('env', ['export RESTIC_PASSWORD=hunter2a', 'B2_ACCOUNT_ID=KEYIDHUNTER', 'B2_ACCOUNT_KEY="B2HUNTER x"', 'RESTIC_REPOSITORY=b2:bucket:/x'])
        self.assertNoSecret(out)
        self.assertEqual(out.splitlines()[-1], 'RESTIC_REPOSITORY=b2:bucket:/x')

    def test_a_borgmatic_config_prints_its_fields_and_only_that_a_passphrase_is_set(self):
        out = redact('borgmatic', BORGMATIC.splitlines()) + redact('borgmatic', BORGMATIC_BLOCK.splitlines())
        self.assertNoSecret(out)
        self.assertNotIn('ssh -i', out)
        self.assertIn('encryption_passphrase\tset', out)
        self.assertIn('encryption_passcommand\tset', out)
        self.assertIn('keep_daily\t7', out)

    def test_a_resticprofile_and_a_kopia_config_print_no_secret(self):
        out = redact('resticprofile', RESTICPROFILE_YAML.splitlines()) + redact('resticprofile', RESTICPROFILE_TOML.splitlines()) + redact('kopia', KOPIA.splitlines())
        self.assertNoSecret(out)
        self.assertIn('rest:https://<hidden>@rest.example/r', out)
        self.assertIn('RESTIC_PASSWORD\tset', out)
        self.assertIn('secretAccessKey\tset', out)
        self.assertNotIn('cacheDirectory', out)

    def test_the_program_has_no_single_quote(self):
        """It sits in single quotes in the script."""
        self.assertNotIn("'", backfind.REDACT)

    def test_the_program_is_posix_awk(self):
        """gawk --posix refuses its extensions, so the program runs on mawk and busybox too."""
        try:
            out = subprocess.run(['gawk', '--posix', '-v', 'm=cron', backfind.REDACT], input=CRON_LINES[0] + '\n', capture_output=True, text=True, timeout=30)
        except FileNotFoundError:
            self.skipTest('no gawk to check with')
        self.assertEqual(out.stderr, '')
        self.assertIn('RESTIC_PASSWORD=<hidden>', out.stdout)


def sandbox(test) -> Path:
    tmp = Path(tempfile.mkdtemp())
    test.addCleanup(shutil.rmtree, tmp)
    for d in ('etc/cron.d', 'etc/cron.daily', 'etc/systemd/system', 'etc/borgmatic', 'etc/resticprofile', 'root/.config/kopia', 'var/spool/cron/crontabs'):
        (tmp / d).mkdir(parents=True)
    (tmp / 'etc/cron.d/restic').write_text('MAILTO=root\n' + '\n'.join(CRON_LINES[:3]) + '\n#sf-paused 0 6 * * * root restic -r /srv/r check\n'
                                           '0 7 * * * root /usr/local/bin/storageforge-job run x\n')
    script = tmp / 'etc/cron.daily/borg'
    script.write_text('#!/bin/sh\nexport BORG_PASSPHRASE=hunter2d\nborg create --passphrase hunter2e /srv/b::daily /home\n')
    script.chmod(0o755)
    (tmp / 'var/spool/cron/crontabs/root').write_text('@daily kopia snapshot create /srv --password hunter2g\n')
    (tmp / 'etc/systemd/system/borgmatic.service').write_text(
        '[Service]\nType=oneshot\nEnvironment="BORG_PASSPHRASE=hunter2h"\nEnvironmentFile=-/etc/borg.env\nExecStart=/usr/bin/borgmatic --verbosity 1\n')
    (tmp / 'etc/systemd/system/borgmatic.timer').write_text('[Timer]\nOnCalendar=daily\n')
    (tmp / 'etc/systemd/system/sf-job-p1-s1.service').write_text('[Service]\nExecStart=/usr/bin/restic --password hunter2i backup /x\n')
    (tmp / 'etc/systemd/system/photos.service').write_text('[Service]\nEnvironmentFile=/etc/restic-photos.env\nExecStart=/usr/bin/restic backup /srv/photos\n')
    (tmp / 'etc/restic-photos.env').write_text('# photos\nRESTIC_REPOSITORY=s3:s3.example/photos\nAWS_SECRET_ACCESS_KEY=SKHUNTER\nRESTIC_PASSWORD=hunter2j\n')
    (tmp / 'etc/borg.env').write_text('BORG_PASSCOMMAND="echo hunter2k"\n')
    (tmp / 'etc/borgmatic/config.yaml').write_text(BORGMATIC)
    (tmp / 'etc/resticprofile/profiles.yaml').write_text(RESTICPROFILE_YAML)
    (tmp / 'etc/resticprofile/profiles.yaml.sf-bak').write_text(RESTICPROFILE_YAML)
    (tmp / 'root/.config/kopia/repository.config').write_text(KOPIA)
    (tmp / 'root/.config/kopia/repository.config.kopia-password').write_text('hunter2l')
    return tmp


def run_search(tmp: Path) -> str:
    script = backfind.BACKFIND.replace('ROOT=\n', f'ROOT={tmp}\n', 1).replace('crontab -l', 'true')
    assert script != backfind.BACKFIND
    return subprocess.run(['sh', '-c', script], capture_output=True, text=True, timeout=60).stdout


class Search(unittest.TestCase):
    """The real script, with its roots pointed at a sandbox."""

    def test_it_finds_each_kind_and_prints_no_secret(self):
        tmp = sandbox(self)
        out = run_search(tmp)
        for s in SECRETS:
            self.assertNotIn(s, out)
        self.assertNotIn('storageforge-job', out)
        self.assertNotIn('sf-job-p1-s1', out)
        by = {j['key']: j for j in backfind.parse(out)}
        bm = by[f'borgmatic:{tmp}/etc/borgmatic/config.yaml']
        self.assertEqual((bm['tool'], bm['via']), ('borg', 'borgmatic'))
        self.assertEqual(bm['repositories'], ['ssh://borg@backup01:2222/./photos', '/srv/borg/local'])
        self.assertEqual(bm['sources'], ['/home', '/etc'])
        self.assertEqual(bm['keep'], {'daily': 7, 'weekly': 4, 'monthly': 6})
        self.assertEqual(sorted(bm['secrets']), ['encryption_passcommand', 'encryption_passphrase'])
        self.assertEqual([(s['kind'], s['unit'], s['calendar']) for s in bm['schedule']], [('timer', 'borgmatic', 'daily')])
        self.assertEqual(bm['schedule'][0]['env_files'], ['/etc/borg.env'])
        self.assertEqual(bm['schedule'][0]['secrets'], ['BORG_PASSCOMMAND', 'BORG_PASSPHRASE'])
        rp = by[f'resticprofile:{tmp}/etc/resticprofile/profiles.yaml#default']
        self.assertEqual((rp['repository'], rp['password_file'], rp['sources'], rp['keep']),
                         ('rest:https://<hidden>@rest.example/r', '/etc/resticprofile/key', ['/home', '/srv'], {'daily': 7, 'weekly': 4}))
        self.assertNotIn(f'resticprofile:{tmp}/etc/resticprofile/profiles.yaml.sf-bak#default', by)
        ko = by[f'kopia:{tmp}/root/.config/kopia/repository.config']
        self.assertEqual(ko['storage'], {'type': 's3', 'bucket': 'backups', 'prefix': 'kopia/', 'endpoint': 's3.example'})
        self.assertEqual((ko['hostname'], ko['password_saved']), ('nas01', True))
        self.assertEqual([s['file'] for s in ko['schedule']], ['crontab:root'])     # the one connection file a plain kopia line uses
        photos = by['restic:/srv/restic/photos']
        self.assertEqual((photos['via'], photos['schedule'][0]['calendar']), ('cron', '*-*-* 3:0:00'))
        self.assertEqual(by['restic:/srv/r']['verbs'], ['forget', 'check'])
        self.assertFalse(by['restic:/srv/r']['schedule'][-1]['enabled'])        # the paused line
        unit = by['restic:s3:s3.example/photos']
        self.assertEqual((unit['via'], unit['schedule'][0]['kind'], unit['schedule'][0]['secrets']), ('systemd', 'service', ['AWS_SECRET_ACCESS_KEY', 'RESTIC_PASSWORD']))
        daily = by[f'borg:/srv/b']
        self.assertEqual((daily['schedule'][0]['kind'], daily['schedule'][0]['calendar'], daily['schedule'][0]['enabled']), ('script', 'daily', True))

    def test_a_config_it_cannot_read_is_named_for_the_root_probe(self):
        tmp = sandbox(self)
        conf = tmp / 'etc/borgmatic/config.yaml'
        conf.chmod(0)
        self.addCleanup(conf.chmod, 0o600)
        if conf.stat().st_mode & 0o777 == 0 and subprocess.run(['sh', '-c', f'[ -r "{conf}" ]']).returncode == 0:
            self.skipTest('running as root: every file is readable')
        by = {j['key']: j for j in backfind.parse(run_search(tmp))}
        bm = by[f'borgmatic:{conf}']
        self.assertFalse(bm['readable'])
        self.assertEqual(bm['schedule'][0]['unit'], 'borgmatic')


class Parse(unittest.TestCase):
    def test_a_line_that_runs_no_tool_or_is_a_comment_is_left_out(self):
        text = '\n'.join(['C\t/etc/crontab\t1\t# 0 3 * * * root restic backup /x', 'C\t/etc/crontab\t1\t0 3 * * * root /usr/local/bin/borg-backup.sh',
                          'C\t/etc/crontab\t1\t0 3 * * * root cat /srv/restic/notes'])
        self.assertEqual(backfind.parse(text), [])

    def test_resticprofile_lines_reach_their_profile(self):
        conf = '/etc/resticprofile/profiles.toml'
        lines = [f'H\tresticprofile\t{conf}'] + [f'K\tresticprofile\t{conf}\t{l}' for l in redact('resticprofile', RESTICPROFILE_TOML.splitlines()).splitlines()]
        lines.append(f'C\t/etc/cron.d/rp\t1\t0 2 * * * root resticprofile -c {conf} photos.backup')
        lines.append('C\t/etc/cron.d/rp\t1\t0 4 * * * root resticprofile --name photos forget')
        (j,) = backfind.parse('\n'.join(lines))
        self.assertEqual((j['profile'], j['repository'], j['sources'], j['keep']), ('photos', '/srv/restic/photos', ['/srv/photos'], {'last': 10}))
        self.assertEqual(j['schedule'][0]['calendar'], '*-*-* 2:0:00')
        self.assertEqual(j['verbs'], ['backup', 'forget'])

    def test_a_command_is_read_from_its_redacted_words(self):
        c = backfind.command('0 3 * * * root RESTIC_PASSWORD=<hidden> nice -n 19 /usr/bin/restic -r /srv/r backup /home')
        self.assertEqual((c['tool'], c['verb'], c['repository'], c['env']), ('restic', 'backup', '/srv/r', {'RESTIC_PASSWORD': 'set'}))
        self.assertEqual(backfind.command("sh -c 'borg create /b::x /d'")['repository'], '/b')
        self.assertIsNone(backfind.command('RESTIC_REPOSITORY=/srv/restic cat /x'))
        self.assertEqual(backfind.command('resticprofile run-schedule backup@home')['profile'], 'home')


class InTheScan(unittest.TestCase):
    def test_the_section_is_in_the_scan(self):
        self.assertIn('backupjobs', SECTIONS)
        self.assertNotIn('@@BACKFIND@@', INVENTORY_SCRIPT)
        self.assertIn(backfind.REDACT, INVENTORY_SCRIPT)

    def test_the_inventory_carries_what_was_found(self):
        text = 'C\t/etc/cron.d/r\t1\t0 3 * * * root restic -r /srv/r backup /home'
        inv = remote.inventory_of({'findmnt': json.dumps({'filesystems': [{'target': '/', 'source': '/dev/sda1', 'fstype': 'ext4'}]}), 'backupjobs': text}, 'pi')
        self.assertEqual([j['key'] for j in inv.backupjobs], ['restic:/srv/r'])
        self.assertEqual(json.loads(inv.to_json())['backupjobs'][0]['repository'], '/srv/r')


class Probe(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.db = dbfactory.make(self, Path(self.tmp) / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        inv = json.dumps({'backupjobs': backfind.parse('N\tborgmatic\t/etc/borgmatic/config.yaml\nC\t/etc/cron.d/r\t1\t0 3 * * * root restic -r /srv/r backup /h')})
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('pi', 'pi', 'scan', :i)", {'i': inv})

    def root_output(self):
        conf = '/etc/borgmatic/config.yaml'
        return '\n'.join([f'H\tborgmatic\t{conf}'] + [f'K\tborgmatic\t{conf}\t{l}' for l in redact('borgmatic', BORGMATIC.splitlines()).splitlines()])

    def test_a_root_look_fills_in_what_the_scan_could_not_read(self):
        found = {j['key']: j for j in backadopt.candidates(self.conn)}
        self.assertFalse(found['borgmatic:/etc/borgmatic/config.yaml']['readable'])
        calls = []
        with mock.patch.object(deploy, 'run', lambda *a, **k: calls.append((a, k)) or {'status': 'ok', 'output': self.root_output()}):
            backadopt.probe(None, self.conn, 'pi', 't')
        (a, k), = calls
        self.assertEqual((a[1], a[2], k['mode'], k['kind']), ('pi', backfind.BACKFIND + '\n', 'report', 'job-probe'))
        found = {j['key']: j for j in backadopt.candidates(self.conn)}
        self.assertTrue(found['borgmatic:/etc/borgmatic/config.yaml']['readable'])
        self.assertEqual(found['borgmatic:/etc/borgmatic/config.yaml']['host'], 'pi')
        self.assertIn('restic:/srv/r', found)      # what the scan saw stays

    def test_a_probe_that_fails_says_so(self):
        with mock.patch.object(deploy, 'run', lambda *a, **k: {'status': 'failed', 'output': 'no access'}):
            with self.assertRaisesRegex(ValueError, 'could not look on pi'):
                backadopt.probe(None, self.conn, 'pi', 't')


PW = 'a long enough password'


class Routes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.db = dbfactory.make(self, Path(self.tmp) / 'index.db')
        conn = self.db.connect()
        self.db.migrate(conn)
        users.create(conn, 'admin', PW, 'admin')
        conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('pi', 'pi', 'scan', :i)",
                     {'i': json.dumps({'backupjobs': backfind.parse('C\t/etc/cron.d/r\t1\t0 3 * * * root restic -r /srv/r backup /h')})})
        conn.close()
        self.c = server.create_app(server.App(self.db), 's' * 48).test_client()
        self.assertEqual(sign_in(self.c, 'admin').status_code, 200)

    def test_found_is_listed_and_a_probe_is_audited_without_a_value(self):
        self.assertEqual([j['key'] for j in self.c.get('/api/deploy/backupjobs').get_json()['found']], ['restic:/srv/r'])
        out = 'C\tcrontab:root\t1\t0 4 * * * RESTIC_PASSWORD=<hidden> restic -r /srv/root backup /root'
        with mock.patch.object(deploy, 'run', lambda *a, **k: {'status': 'ok', 'output': out}):
            r = self.c.post('/api/deploy/backupjobs/probe', json={'host': 'pi'})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(sorted(j['key'] for j in r.get_json()['found']), ['restic:/srv/r', 'restic:/srv/root'])
        conn = self.db.connect()
        self.addCleanup(conn.close)
        rows = conn.all("SELECT target_host, detail_json FROM audit_log WHERE action = 'deploy.backupjobs-probe'")
        self.assertEqual(rows[0][0], 'pi')
        self.assertNotIn('/srv/root', str(rows[0][1]))


class KopiaInProtection(unittest.TestCase):
    def test_a_kopia_repository_in_the_index_is_detected(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        db = dbfactory.make(self, Path(tmp) / 'index.db')
        conn = db.connect()
        self.addCleanup(conn.close)
        db.migrate(conn)
        conn.execute("INSERT INTO hosts (hostname) VALUES ('nas')")
        hid = conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'nas'")
        conn.execute("INSERT INTO mounts (host_id, mount_point, filesystem_type, scan_state) VALUES (:i, '/srv', 'ext4', 'indexed')", {'i': hid})
        mid = conn.scalar('SELECT mount_id FROM mounts WHERE host_id = :i', {'i': hid})
        conn.execute("INSERT INTO directories (mount_id, path) VALUES (:m, '/srv/kopia')", {'m': mid})
        did = conn.scalar("SELECT dir_id FROM directories WHERE path = '/srv/kopia'")
        for name in ('kopia.repository.f', 'kopia.blobcfg.f'):
            conn.execute(f"""INSERT INTO file_records (mount_id, dir_id, filename, file_size_bytes, modified_at, checksum_hash)
                             VALUES (:m, :d, :n, 10, {db.ts(':t')}, 'x')""", {'m': mid, 'd': did, 'n': name, 't': int(time.time())})
        facts = protection._facts_detected(conn, 'nas')
        self.assertEqual([(f['tool'], f['repo']) for f in facts], [('kopia', '/srv/kopia')])


if __name__ == '__main__':
    unittest.main()
