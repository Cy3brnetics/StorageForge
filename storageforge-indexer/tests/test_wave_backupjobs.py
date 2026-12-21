"""Wave-2 behavioral tests for the backupjobs work package (13 items).

Covers:
  - 3.1-autorestic-takeover
  - 3.1-resticprofile-inherit-retention
  - 3.1-takeover-compression
  - 3.1-takeover-excludes
  - 3.1-takeover-onefs
  - 3.1-takeover-check
  - 3.1-takeover-ui-repository
  - 3.1-restoretest-ui
  - 3.1-cutover-button
  - 3.1-jobrow-buttons
  - 3.1-kopia-bwlimit (Option B)
  - 3.1-kopia-bytes
  - 3.1-borg-parse-snapshots

Run with:
  SSH_CONNECTION="" PYTHONPATH=tests:. python -m unittest test_wave_backupjobs
"""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    import dbfactory
    from test_backfind import redact
    from test_backup_step import _host, _mount
    from test_backuptools import job as bt_job
except ImportError:
    from tests import dbfactory
    from tests.test_backfind import redact
    from tests.test_backup_step import _host, _mount
    from tests.test_backuptools import job as bt_job

from storageforge_index import (
    backadopt,
    backfind,
    backtakeover,
    backuptools,
    jobs,
    jobscript,
    moves,
    pqpolicy,
    steps_restoretest,
)

GiB = 1 << 30
STATIC_DIR = Path(__file__).resolve().parent.parent / 'storageforge_index' / 'static'


def _cfg_lines(tool: str, path: str, body: str) -> str:
    red = redact(tool, body.splitlines())
    out = [f'H\t{tool}\t{path}']
    for line in red.splitlines():
        out.append(f'K\t{tool}\t{path}\t{line}')
    return '\n'.join(out) + '\n'


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.db = dbfactory.make(self, Path(self.tmp) / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        self.nas = _host(self.conn, 'nas01', '10.0.0.5', {'backupjobs': []})
        _mount(self.conn, self.nas, '/', 100 * GiB, 10 * GiB)
        _mount(self.conn, self.nas, '/srv', 100 * GiB, 60 * GiB)

    def _set_found(self, found: list[dict]):
        self.conn.execute(
            'UPDATE hosts SET inventory_json = :inv WHERE host_id = :h',
            {'inv': json.dumps({'backupjobs': found}), 'h': self.nas},
        )


class AutoresticTakeoverTests(Base):
    """3.1-autorestic-takeover."""

    CONFIG = """version: 2
backends:
  local:
    type: local
    path: /srv/restic/shared
locations:
  docs:
    from: /srv/docs
    to: local
    cron: '0 3 * * *'
    forget: prune
    options:
      forget:
        keep-daily: 7
  photos:
    from: /srv/photos
    to: local
    cron: '30 4 * * *'
    forget: prune
    options:
      forget:
        keep-daily: 14
"""

    def _parsed(self, cron_line: str):
        text = _cfg_lines('autorestic', '/etc/autorestic.yml', self.CONFIG)
        text += f'C\t/etc/cron.d/autorestic\t1\t{cron_line}\n'
        return backfind.parse(text)

    def test_cron_marks_shared_and_location_flag_targets_one(self):
        found = self._parsed('*/5 * * * * root autorestic -c /etc/autorestic.yml --ci cron')
        by_prof = {j['profile']: j for j in found}
        self.assertEqual(set(by_prof), {'docs', 'photos'})
        self.assertEqual(by_prof['docs']['schedule'][0]['shared_with'], ['autorestic:/etc/autorestic.yml#photos'])
        self.assertEqual(by_prof['photos']['schedule'][0]['shared_with'], ['autorestic:/etc/autorestic.yml#docs'])

        one = self._parsed('0 2 * * * root autorestic -c /etc/autorestic.yml backup -l docs')
        by_one = {j['profile']: j for j in one}
        self.assertEqual(len(by_one['docs']['schedule']), 1)
        self.assertNotIn('shared_with', by_one['docs']['schedule'][0])
        self.assertEqual(by_one['photos']['schedule'], [])

    def test_distinct_names_and_own_schedule_and_refuses_single_shared_takeover(self):
        found = self._parsed('*/5 * * * * root autorestic -c /etc/autorestic.yml --ci cron')
        self._set_found(found)
        j_docs = backadopt.import_job(self.conn, 'nas01', 'autorestic:/etc/autorestic.yml#docs', 't')
        j_photos = backadopt.import_job(self.conn, 'nas01', 'autorestic:/etc/autorestic.yml#photos', 't')
        docs_row = jobs.get(self.conn, j_docs)
        photos_row = jobs.get(self.conn, j_photos)
        self.assertNotEqual(docs_row['name'], photos_row['name'])
        self.assertIn('docs', docs_row['name'])
        self.assertIn('photos', photos_row['name'])
        self.assertEqual(docs_row['schedule'], '*-*-* 3:0:00')
        self.assertEqual(photos_row['schedule'], '*-*-* 4:30:00')

        with self.assertRaisesRegex(ValueError, 'also runs locations photos'):
            backtakeover.take_over(self.conn, j_docs, 't', key_secret='RESTIC-SHARED')

        res = backtakeover.take_over(self.conn, j_docs, 't', key_secret='RESTIC-SHARED', also=[j_photos])
        plan = moves.get_plan(self.conn, res['plan'])
        self.assertEqual(len(plan['steps']), 2)
        by_src = {s['src']['path']: s for s in plan['steps']}
        self.assertEqual(by_src['/srv/docs']['options']['schedule'], '*-*-* 3:0:00')
        self.assertEqual(by_src['/srv/photos']['options']['schedule'], '*-*-* 4:30:00')

    def test_ssh_options_not_carried_and_noted(self):
        bm = """source_directories:
    - /srv/docs
repositories:
    - /srv/borg/local
ssh_command: ssh -i /root/.ssh/legacy_rsa
keep_daily: 7
"""
        out = redact('borgmatic', bm.splitlines())
        self.assertNotIn('legacy_rsa', out)
        text = _cfg_lines('borgmatic', '/etc/borgmatic/config.yaml', bm)
        found = backfind.parse(text)
        self.assertTrue(found[0].get('ssh_options_present'))
        self._set_found(found)
        jid = backadopt.import_job(self.conn, 'nas01', 'borgmatic:/etc/borgmatic/config.yaml', 't')
        res = backtakeover.take_over(self.conn, jid, 't', key_secret='BORG-KEY')
        self.assertTrue(any('key exchange policy' in n for n in res['notes']))
        plan = moves.get_plan(self.conn, res['plan'])
        self.assertNotIn('ssh_command', json.dumps(plan))


class ResticprofileInheritRetentionTests(Base):
    """3.1-resticprofile-inherit-retention."""

    CONFIG = """version: "1"
base:
  repository: /srv/restic/base
  retention:
    keep-daily: 7
    keep-monthly: 6
child:
  inherit: base
  backup:
    source: /srv/docs
  retention:
    keep-weekly: 4
"""

    def test_inherited_keep_refused_and_own_keep_allowed(self):
        found = backfind.parse(_cfg_lines('resticprofile', '/etc/resticprofile/profiles.yaml', self.CONFIG))
        child = next(j for j in found if j.get('profile') == 'child')
        self.assertEqual(child['keep_from'], {'daily': 'base', 'monthly': 'base'})
        self.assertNotIn('weekly', child['keep_from'])

        self._set_found(found)
        jid = backadopt.import_job(self.conn, 'nas01', 'resticprofile:/etc/resticprofile/profiles.yaml#child', 't')
        with self.assertRaisesRegex(ValueError, 'keep-daily is inherited from profile base'):
            backadopt.retention(self.db, self.conn, jid, {'daily': 2}, 't')

        with mock.patch.object(backadopt.deploy, 'run', return_value={'status': 'ok', 'output': 'ok'}):
            res = backadopt.retention(self.db, self.conn, jid, {'weekly': 8}, 't')
        self.assertEqual(res['status'], 'ok')


class TakeoverCarriedSettingsTests(Base):
    """3.1-takeover-compression, 3.1-takeover-excludes, 3.1-takeover-onefs, 3.1-takeover-check."""

    def test_borgmatic_compression_onefs_and_checks_carried(self):
        bm = """source_directories:
    - /srv/docs
repositories:
    - /srv/borg/local
compression: zstd,3
one_file_system: true
checks:
    - name: repository
      frequency: 2 weeks
    - name: data
      frequency: 1 month
check_last: 3
keep_daily: 7
"""
        found = backfind.parse(_cfg_lines('borgmatic', '/etc/borgmatic/config.yaml', bm))
        self._set_found(found)
        jid = backadopt.import_job(self.conn, 'nas01', 'borgmatic:/etc/borgmatic/config.yaml', 't')
        res = backtakeover.take_over(self.conn, jid, 't', key_secret='BORG-KEY')
        [step] = moves.get_plan(self.conn, res['plan'])['steps']
        o = step['options']
        self.assertEqual(o['compression'], 'zstd,3')
        self.assertNotIn('compress', o)
        self.assertTrue(o['one_fs'])
        self.assertEqual(o['check'], 'monthly')
        self.assertEqual(o['check_data'], 100)
        self.assertTrue(any('check_last=3' in n for n in res['notes']))

    def test_unsupported_compression_noted_and_onefs_defaults_false(self):
        bm = """source_directories:
    - /srv/docs
repositories:
    - /srv/borg/local
compression: auto,zstd,6
keep_daily: 7
"""
        found = backfind.parse(_cfg_lines('borgmatic', '/etc/borgmatic/config.yaml', bm))
        self._set_found(found)
        jid = backadopt.import_job(self.conn, 'nas01', 'borgmatic:/etc/borgmatic/config.yaml', 't')
        res = backtakeover.take_over(self.conn, jid, 't', key_secret='BORG-KEY')
        [step] = moves.get_plan(self.conn, res['plan'])['steps']
        self.assertFalse(step['options']['one_fs'])
        self.assertIsNone(step['options']['compression'])
        self.assertTrue(any('auto,zstd,6' in n for n in res['notes']))

    def test_resticprofile_excludes_compression_onefs_and_check_subset(self):
        rp = """version: "1"
photos:
  repository: /srv/restic/photos
  compression: max
  backup:
    source: /srv/photos
    one-file-system: true
    exclude:
      - "*.tmp"
      - ".cache"
    exclude-file: /etc/restic/excludes.txt
  check:
    schedule: weekly
    read-data-subset: 25%
"""
        found = backfind.parse(_cfg_lines('resticprofile', '/etc/resticprofile/profiles.yaml', rp))
        self._set_found(found)
        jid = backadopt.import_job(self.conn, 'nas01', 'resticprofile:/etc/resticprofile/profiles.yaml#photos', 't')
        res = backtakeover.take_over(self.conn, jid, 't', key_secret='RESTIC-KEY')
        [step] = moves.get_plan(self.conn, res['plan'])['steps']
        self.assertEqual(step['excludes'], ['*.tmp', '.cache'])
        self.assertEqual(step['options']['compression'], 'max')
        self.assertTrue(step['options']['one_fs'])
        self.assertEqual(step['options']['check'], 'weekly')
        self.assertEqual(step['options']['check_data'], 25)
        self.assertTrue(any('/etc/restic/excludes.txt' in n for n in res['notes']))

    def test_plain_restic_cron_excludes_and_onefs_and_digits_bound(self):
        text = 'C\t/etc/cron.d/bk\t1\t0 2 * * * root restic -r /srv/r backup --one-file-system -e "*.log" --exclude-file=/etc/ex /srv/data\n'
        found = backfind.parse(text)
        self.assertEqual(found[0]['excludes'], ['*.log'])
        self.assertEqual(found[0]['exclude_files'], ['/etc/ex'])
        self.assertTrue(found[0]['one_fs'])

        # Non-ASCII superscript digit in read-data-subset must not crash or parse as number
        bad_rp = 'version: "1"\np:\n  repository: /srv/r\n  check:\n    read-data-subset: ²5%\n'
        parsed_bad = backfind.parse(_cfg_lines('resticprofile', '/etc/resticprofile/profiles.yaml', bad_rp))
        self.assertIsNone(parsed_bad[0]['check_data'])
        self.assertTrue(any('read-data-subset=' in u for u in parsed_bad[0]['check_unmapped']))

    def test_check_backup_emits_nested_mount_note(self):
        _mount(self.conn, self.nas, '/srv/child', 50 * GiB, 5 * GiB)
        for one_fs, needle in ((True, 'one filesystem only'), (False, 'mounts inside the source are included')):
            plan = moves.normalize({
                'name': f'nested-{one_fs}',
                'steps': [{
                    'method': 'backup',
                    'src': {'host': 'nas01', 'path': '/srv'},
                    'dst': {'host': 'nas01', 'path': '/var/backups/repo'},
                    'options': {'tool': 'restic', 'repo_kind': 'local', 'key_secret': 'K', 'one_fs': one_fs},
                }],
            })
            chk = moves.check(self.conn, plan)
            texts = [it['text'] for it in chk['steps'][0]['items']]
            self.assertTrue(any(needle in t and '/srv/child' in t for t in texts), texts)


class OverviewAndUiContractTests(Base):
    """3.1-takeover-ui-repository, 3.1-restoretest-ui, 3.1-cutover-button, 3.1-jobrow-buttons."""

    def test_overview_repositories_runnable_and_local_flags(self):
        bm = """source_directories:
    - /srv/docs
repositories:
    - /srv/borg/one
    - /srv/borg/two
keep_daily: 7
"""
        text = _cfg_lines('borgmatic', '/etc/borgmatic/config.yaml', bm)
        text += 'C\t/etc/cron.d/plain\t1\t0 3 * * * root restic -r /srv/r backup /srv/a\n'
        text += _cfg_lines('kopia', '/root/.config/kopia/repository.config', '{"storage":{"type":"filesystem","config":{"path":"/srv/k"}}}\n')
        found = backfind.parse(text)
        self._set_found(found)
        j_bm = backadopt.import_job(self.conn, 'nas01', 'borgmatic:/etc/borgmatic/config.yaml', 't')
        j_cron = backadopt.import_job(self.conn, 'nas01', 'restic:/srv/r', 't')
        j_kopia = backadopt.import_job(self.conn, 'nas01', 'kopia:/root/.config/kopia/repository.config', 't')

        # Also add a same-host and a cross-host move job directly
        self.conn.execute(
            """INSERT INTO jobs (job_id, plan_id, name, method, runner_host, source_host, schedule, spec_json, paused, deployed_at)
               VALUES ('p1-s1', 1, 'local move', 'move', 'nas01', 'nas01', NULL, :s1, 0, 1),
                      ('p1-s2', 1, 'cross move', 'move', 'nas02', 'nas01', NULL, :s2, 0, 1)""",
            {'s1': json.dumps({'local': True, 'src': '/srv/a', 'dst': '/srv/b'}),
             's2': json.dumps({'local': False, 'src': '/srv/a', 'dst': '/srv/b'})},
        )
        ov = {j['id']: j for j in jobs.overview(self.conn)}
        self.assertEqual(ov[j_bm]['repositories'], ['/srv/borg/one', '/srv/borg/two'])
        self.assertTrue(ov[j_bm]['runnable'])
        self.assertFalse(ov[j_cron]['runnable'])
        self.assertFalse(ov[j_kopia]['runnable'])
        self.assertTrue(any('can be paused and resumed; run it on the host or take it over' in f['text'] for f in ov[j_cron]['fit']))
        self.assertTrue(ov['p1-s1']['local'])
        self.assertFalse(ov['p1-s2']['local'])

    def test_deployview_js_contracts_and_restore_test_payload(self):
        js = (STATIC_DIR / 'deployview.js').read_text()
        # 3.1-takeover-ui-repository: select of j.repositories
        self.assertIn("type: 'select', value: j.repositories[0] || '', options: j.repositories", js)
        # 3.1-restoretest-ui: gated on j.snapshots, sends scratch/schedule/sample/name, drops expect
        self.assertIn("j.method === 'backup' && j.snapshots && !run && can('plans.edit')", js)
        self.assertIn("name: 'scratch'", js)
        self.assertNotIn("name: 'expect'", js)
        # 3.1-cutover-button: gated on j.local
        self.assertIn("j.method === 'move' && j.local ?", js)
        self.assertNotIn('!j.src_host', js)
        # 3.1-jobrow-buttons: runnable gate and hiding Retention/Dry run when taken
        self.assertIn('const canRun = !taken && j.runnable !== false;', js)
        self.assertIn('!taken && j.snapshots ? { label: \'Retention…\'', js)

        # Verify steps_restoretest.for_job accepts the exact payload addRestoreTest posts
        self.conn.execute(
            """INSERT INTO jobs (job_id, plan_id, name, method, runner_host, source_host, schedule, spec_json, paused, deployed_at)
               VALUES ('p2-s1', 2, 'bk', 'backup', 'nas01', 'nas01', 'daily', :sp, 0, 1)""",
            {'sp': json.dumps({'runner': 'nas01', 'backup': {'tool': 'restic', 'src': '/srv/docs', 'key_mode': 'file'}})},
        )
        staged = steps_restoretest.for_job(self.conn, 'p2-s1', {'scratch': '/srv/restore-test', 'schedule': 'weekly', 'sample': '200', 'name': 'p2-s1'}, 't')
        self.assertEqual(staged['tasks'][0]['params']['scratch'], '/srv/restore-test')
        self.assertEqual(staged['tasks'][0]['params']['schedule'], 'weekly')


class KopiaAndBorgTests(Base):
    """3.1-kopia-bwlimit (Option B), 3.1-kopia-bytes, 3.1-borg-parse-snapshots."""

    def test_kopia_bwlimit_option_b_crit_ui_and_dryrun(self):
        plan = moves.normalize({
            'name': 'kopia-bw',
            'steps': [{
                'method': 'backup',
                'src': {'host': 'nas01', 'path': '/srv'},
                'dst': {'host': 'nas01', 'path': '/var/backups/krepo'},
                'options': {'tool': 'kopia', 'repo_kind': 'local', 'key_secret': 'K', 'bwlimit': 500},
            }],
        })
        chk = moves.check(self.conn, plan)
        crits = [it['text'] for it in chk['steps'][0]['items'] if it['level'] == 'crit']
        self.assertTrue(any('bandwidth-limit' in t for t in crits), crits)

        moves_js = (STATIC_DIR / 'moves.js').read_text()
        self.assertIn("const isKopia = o.tool === 'kopia';", moves_js)
        self.assertIn('o.bwlimit = null; o.bwlimit_night = null;', moves_js)

        script = jobscript.JOB_SCRIPT
        self.assertIn('if [[ $METHOD != backup || $TOOL != kopia ]]; then local bw; bw=$(bwlimit);', script)

    def test_kopia_bytes_empty_in_bash_and_null_in_report_message(self):
        kopia_json = json.dumps({'rootEntry': {'obj': 'k' + 'a' * 32}, 'stats': {'fileCount': 42, 'totalSize': 99999}})
        self.assertEqual(backuptools.parse_summary('kopia', kopia_json), {'snapshot': 'k' + 'a' * 32, 'bytes': None, 'files': 42})

        bash = backuptools.BASH + '\nTOOL=kopia\nbk_summary "$1"\nprintf "SNAP=%s|BYTES=%s|FILES=%s\\n" "$BK_SNAP" "$BYTES" "$FILES"\n'
        r = subprocess.run(['bash', '-c', bash, '--', kopia_json], capture_output=True, text=True, check=True)
        self.assertEqual(r.stdout.strip(), f'SNAP=k{"a" * 32}|BYTES=|FILES=42')

        # Verify jobscript.py omits ", 0 bytes added" when BYTES is empty and emits null bytes in JSON
        self.assertIn('msg="snapshot ${BK_SNAP:-} saved: $FILES files read${BYTES:+, $BYTES bytes added}"', jobscript.JOB_SCRIPT)
        self.assertIn('"${BYTES:-null}"', jobscript.JOB_SCRIPT)

    def test_borg_snapshots_words_pq_and_parse_size_and_paths(self):
        j = bt_job('borg', 'host')
        cmds = backuptools.words(j, 'snapshots')
        self.assertEqual(len(cmds), 1)
        self.assertIn('info', cmds[0]['argv'])
        self.assertIn('--last', cmds[0]['argv'])
        self.assertIn('--glob-archives=sf-p12-s1.*', cmds[0]['argv'])
        rsh = cmds[0]['env']['BORG_RSH']
        self.assertTrue(rsh.startswith('ssh ' + pqpolicy.word(j.get('repo_kex') or 'strict')), rsh)

        list_out = json.dumps({'archives': [
            {'name': 'sf-p12-s1.2026-10-01T02:00:00', 'time': '2026-10-01T02:00:00.000000'},
            {'name': 'sf-p12-s1.2026-10-02T02:00:00', 'time': '2026-10-02T02:00:00.000000'},
        ]})
        info_out = json.dumps({'archives': [
            {'name': 'sf-p12-s1.2026-10-02T02:00:00', 'start': '2026-10-02T02:00:00.000000',
             'stats': {'original_size': 1234567}},
        ]})
        snaps = backuptools.parse_snapshots('borg', list_out + '\n' + info_out, src='/srv/photos')
        self.assertEqual([s['id'] for s in snaps], ['sf-p12-s1.2026-10-02T02:00:00', 'sf-p12-s1.2026-10-01T02:00:00'])
        self.assertEqual(snaps[0]['size'], 1234567)
        self.assertEqual(snaps[0]['paths'], ['/srv/photos'])
        self.assertIsNone(snaps[1]['size'])
        self.assertEqual(snaps[1]['paths'], ['/srv/photos'])

        # Oversized / non-numeric original_size must read as None, never raise
        bad_info = json.dumps({'archives': [
            {'name': 'sf-p12-s1.2026-10-02T02:00:00', 'start': '2026-10-02T02:00:00.000000',
             'stats': {'original_size': 10 ** 30}},
        ]})
        bad_snaps = backuptools.parse_snapshots('borg', bad_info, src='/srv/photos')
        self.assertIsNone(bad_snaps[0]['size'])

        # Verify jobs._backup_snapshots passes src through
        fake_job = {'id': 'p12-s1', 'runner': 'nas01', 'spec': {'backup': {'tool': 'borg', 'src': '/srv/photos', 'key_mode': 'file'}}}
        with mock.patch.object(jobs.deploy, 'run', return_value={'status': 'ok', 'output': list_out + '\n' + info_out}):
            res = jobs._backup_snapshots(self.db, fake_job, 't')
        self.assertEqual(res['snapshots'][0]['size'], 1234567)
        self.assertEqual(res['snapshots'][0]['paths'], ['/srv/photos'])

    def test_bash_n_on_jobscript_and_backfind(self):
        for name, script in (('JOB_SCRIPT', jobscript.JOB_SCRIPT), ('BACKFIND', backfind.BACKFIND)):
            with self.subTest(script=name):
                r = subprocess.run(['bash', '-n'], input=script, text=True, capture_output=True)
                self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == '__main__':
    os.environ['SSH_CONNECTION'] = ''
    unittest.main()
