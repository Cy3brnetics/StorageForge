"""Snapshots, browse and restore of a backup job from the Jobs page, and its check as an action (design 2026-11-27-backup-tools-design,
BK-10): storageforge-job lists the job's own snapshots, one folder of one of them (Borg's subtree cut to its direct children) and
restores a file or folder into a new folder beside the original, never over anything, then removes device nodes, pipes and sockets and
clears setuid and setgid before it opens the folder, as unpack does. The controller checks each tool's snapshot id, parses what the tool
printed, and for a job whose key is released at each run sends the key on the signed run's stdin."""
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
import unittest
from unittest import mock

try:
    import test_backup_jobs as bj
    import test_backup_runmode as rm
    from test_backup_step import step
    from test_backuptools import STAND_IN
except ImportError:
    from tests import test_backup_jobs as bj
    from tests import test_backup_runmode as rm
    from tests.test_backup_step import step
    from tests.test_backuptools import STAND_IN

from storageforge_index import backupjobs, backuptools, deploy, jobs, permissions

RESTIC_ID = '3f2a9c1e' + '0' * 56
BORG_ID = 'sf-p1-s1.2026-10-02T03:00:00'
KOPIA_ID = 'k' + 'c' * 32

# a stand-in that also restores: a folder holding a file, a setuid file and a pipe, where each tool would put it
RESTORER = STAND_IN.replace('exit "$rc"\n', r'''tree() { mkdir -p -- "$1" && echo x >"$1/a.jpg" && echo s >"$1/s" && chmod 4755 "$1/s" && mkfifo "$1/p"; }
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


@unittest.skipUnless(shutil.which('bash') and shutil.which('flock') and shutil.which('mkfifo'), 'needs bash, flock and mkfifo')
class Program(unittest.TestCase):
    """storageforge-job snapshots, ls and restore for a backup job, against stand-in restic, borg and kopia."""
    spec, install, answer, sj, words = bj.Program.spec, bj.Program.install, bj.Program.answer, bj.Program.sj, bj.Program.words

    def setUp(self):
        bj.Program.setUp(self)
        for t in backuptools.TOOLS:
            (self.bin / t).write_text(RESTORER)

    def test_snapshots_lists_the_jobs_own_with_the_tool(self):
        for tool, out in (('restic', '[]\n'), ('borg', '{\n    "archives": []\n}\n'), ('kopia', '[]\n')):
            with self.subTest(tool=tool):
                s = self.spec(tool)
                self.install(s)
                self.answer(tool, out)
                r, calls = self.sj('snapshots', 'p1-s1')
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual([c['argv'] for c in calls][-1:], self.words(s, 'snapshots'))
                self.assertEqual(r.stdout, out, 'the host only prints it; the controller reads it')

    def test_snapshots_without_the_key_says_how_to_bring_it(self):
        s = self.spec()
        self.install(s, key=False)
        r, calls = self.sj('snapshots', 'p1-s1')
        self.assertEqual((r.returncode, calls), (3, []))
        self.assertIn('apply the plan from StorageForge', r.stderr)

    def test_ls_runs_the_tools_listing_of_one_folder(self):
        s = self.spec()
        self.install(s)
        r, calls = self.sj('ls', 'p1-s1', RESTIC_ID, 'june')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([c['argv'] for c in calls], self.words(s, 'ls', snapshot=RESTIC_ID, rel='june'))

    def test_a_borg_listing_keeps_the_direct_children(self):
        s = self.spec('borg')
        self.install(s)
        src = s['src'].lstrip('/')
        self.answer('borg', f'd\t0\t2026-06-01T00:00:00\t{src}/june\0-\t5\t2026-06-01T00:00:00\t{src}/june/a.jpg\0'
                            f'-\t7\t2026-06-01T00:00:00\t{src}/june/sub/b.jpg\0')
        r, _ = self.sj('ls', 'p1-s1', BORG_ID, 'june')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, 'f\t5\t2026-06-01T00:00:00\ta.jpg\n')

    def test_a_bad_snapshot_id_a_path_out_or_another_jobs_archive_stops_before_the_tool(self):
        for tool, args in (('restic', ('-abc', '')), ('restic', (RESTIC_ID, '../etc')), ('kopia', ('kzz', '')),
                           ('borg', ('sf-p1-s2.2026-10-02T03:00:00', '')), ('borg', ('sf-p1.2026-10-02T03:00:00', ''))):
            with self.subTest(tool=tool, args=args):
                self.install(self.spec(tool))
                r, calls = self.sj('ls', 'p1-s1', *args)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(calls, [])

    def restored(self, tool, snap):
        s = self.spec(tool)
        self.install(s)
        (self.tmp / 'srv' / 'photos' / 'june').mkdir()
        target = f'{s["src"]}/june.restored-20261128-120000'
        r, calls = self.sj('restore', 'p1-s1', snap, 'june', target)
        return s, target, r, calls

    def test_restore_puts_the_folder_in_a_new_folder_beside_the_original_and_cleans_it(self):
        for tool, snap in (('restic', RESTIC_ID), ('borg', BORG_ID), ('kopia', KOPIA_ID)):
            with self.subTest(tool=tool):
                s, target, r, calls = self.restored(tool, snap)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual([c['argv'][0] for c in calls][-1], tool)
                self.assertEqual(sorted(os.listdir(target)), ['june'], 'only what was asked for, under its own name')
                got = os.path.join(target, 'june')
                self.assertEqual(sorted(os.listdir(got)), ['a.jpg', 's'], 'the pipe is removed')
                self.assertFalse(os.stat(os.path.join(got, 's')).st_mode & (stat.S_ISUID | stat.S_ISGID))
                self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o755)
                self.assertIn(f'restored into {target}', r.stdout)
                self.assertIn('removed 1 device node(s), pipe(s) or socket(s)', r.stdout)
                self.assertIn('removed setuid/setgid from 1', r.stdout)
                self.assertTrue((self.tmp / 'srv' / 'photos' / 'june').is_dir(), 'the original stays')
                shutil.rmtree(target)
                shutil.rmtree(self.tmp / 'srv' / 'photos' / 'june')

    def test_restore_never_overwrites_and_stays_inside_the_folder(self):
        s = self.spec()
        self.install(s)
        there = self.tmp / 'srv' / 'photos' / 'june.restored-1'
        there.mkdir()
        for target in (str(there), str(self.tmp / 'elsewhere'), f'{s["src"]}/../x.restored-1', 'relative.restored-1'):
            with self.subTest(target=target):
                r, calls = self.sj('restore', 'p1-s1', RESTIC_ID, 'june', target)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(calls, [])
        self.assertEqual(os.listdir(there), [])
        r, calls = self.sj('restore', 'p1-s1', RESTIC_ID, '', f'{s["src"]}/x.restored-1')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('pick a file or folder', r.stderr)

    def test_a_failed_restore_leaves_no_empty_folder(self):
        s = self.spec()
        self.install(s)
        self.answer('restic', '', 'Fatal: no matching ID found', 1)
        target = f'{s["src"]}/june.restored-1'
        r, _ = self.sj('restore', 'p1-s1', RESTIC_ID, 'june', target)
        self.assertEqual(r.returncode, 1)
        self.assertIn('no matching ID found', r.stderr)
        self.assertFalse(os.path.exists(target))

    def test_a_snapshot_without_that_path_says_so(self):
        s = self.spec()
        self.install(s)
        target = f'{s["src"]}/nothere.restored-1'
        (self.bin / 'restic').write_text(STAND_IN)      # restores nothing
        r, _ = self.sj('restore', 'p1-s1', RESTIC_ID, 'nothere', target)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('nothere is not in snapshot', r.stderr)
        self.assertFalse(os.path.exists(target))


@unittest.skipUnless(shutil.which('bash') and shutil.which('flock') and shutil.which('base64'), 'needs bash, flock and base64')
class RunProgram(unittest.TestCase):
    """A job whose key is released at each run takes it on stdin for each of these too."""
    spec, install, answer, sj, no_key_on_disk = rm.RunProgram.spec, bj.Program.install, bj.Program.answer, rm.RunProgram.sj, rm.RunProgram.no_key_on_disk

    def setUp(self):
        rm.RunProgram.setUp(self)

    def test_snapshots_ls_and_restore_read_the_key_from_stdin(self):
        s = self.spec()
        self.install(s, key=False)
        r, calls = self.sj('snapshots', 'p1-s1', '--key-stdin', stdin=rm.payload(('RESTIC-PHOTOS', bj.KEY)))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((calls[0]['argv'][1], calls[0]['env']['RESTIC_PASSWORD_FILE'], calls[0]['pw']), ('snapshots', '/dev/fd/3', bj.KEY))
        r, calls = self.sj('ls', 'p1-s1', RESTIC_ID, '', '--key-stdin', stdin=rm.payload(('RESTIC-PHOTOS', bj.KEY)))
        self.assertEqual((r.returncode, calls[0]['argv'][1], calls[0]['pw']), (0, 'ls', bj.KEY))
        r, calls = self.sj('snapshots', 'p1-s1')
        self.assertEqual((r.returncode, calls), (3, []))
        self.assertIn('released at each run', r.stderr)
        self.no_key_on_disk()


class Controller(rm.Deployed):
    """jobs.action, browse and restore for a deployed backup job, with the host's answer stood in."""

    def deployed_job(self, tool='restic', **kw):
        p, _ = self.deployed(step(tool, **kw))
        return f'p{p["id"]}-s1'

    def host(self, output='', status='ok'):
        self.calls = []

        def run(db, host, script, args=(), **kw):
            self.calls.append({'host': host, 'script': script, 'kind': kw.get('kind'), 'data': b''.join(kw.get('data') or ()),
                               'group': kw.get('group_id')})
            return {'status': status, 'output': output, 'run_id': 1}
        return mock.patch.object(deploy, 'run', run)

    def test_snapshots_are_read_from_each_tools_json_newest_first(self):
        for tool, out, first in (('restic', json.dumps([{'id': RESTIC_ID, 'time': '2026-10-02T03:00:00Z', 'short_id': '3f2a9c1e'},
                                                           {'id': '9b1c' + '1' * 60, 'time': '2026-10-03T03:00:00Z'}]), '9b1c' + '1' * 60),
                                 ('borg', json.dumps({'archives': [{'archive': BORG_ID.replace('p1-', 'pX-'), 'time': '2026-10-02T03:00:00'}]}, indent=4), None),
                                 ('kopia', json.dumps([{'startTime': '2026-10-02T03:00:00Z', 'rootEntry': {'obj': KOPIA_ID, 'summ': {'size': 9}}}], indent=2), KOPIA_ID)):
            with self.subTest(tool=tool):
                jid = self.deployed_job(tool)
                if tool == 'borg':
                    out, first = out.replace('pX-', f'{jid.split("-")[0]}-'), BORG_ID.replace('p1-', f'{jid.split("-")[0]}-')
                with self.host(out):
                    res = jobs.action(self.db, self.conn, jid, 'snapshots', 'web:ana')
                self.assertEqual(self.calls[0]['script'], f'exec {deploy.JOBBIN} snapshots {jid}')
                self.assertEqual(res['snapshots'][0]['name'], first)
                self.assertTrue(res['snapshots'][0]['time'])
                self.assertIn('label', res['snapshots'][0])

    def test_browse_checks_the_tools_snapshot_id_and_reads_its_listing(self):
        jid = self.deployed_job()
        listing = '\n'.join(json.dumps(d) for d in (
            {'name': 'june', 'type': 'dir', 'path': '/srv/photos/june', 'mtime': '2026-06-01T00:00:00Z', 'struct_type': 'node'},
            {'name': 'a.jpg', 'type': 'file', 'path': '/srv/photos/june/a.jpg', 'size': 5, 'struct_type': 'node'}))
        with self.host(listing):
            got = jobs.browse(self.db, self.conn, jid, RESTIC_ID, '', 'web:ana')
        self.assertEqual(self.calls[0]['script'], f"exec {deploy.JOBBIN} ls {jid} {RESTIC_ID} ''")
        self.assertEqual([e['name'] for e in got['entries']], ['june'])
        self.assertIsNone(got['error'])
        for bad in ('daily.0', '../x', 'abc', RESTIC_ID + ';x'):
            with self.subTest(snapshot=bad), self.assertRaises(ValueError):
                jobs.browse(self.db, self.conn, jid, bad, '', 'web:ana')
        with self.assertRaises(ValueError):
            jobs.browse(self.db, self.conn, jid, RESTIC_ID, '../etc', 'web:ana')

    def test_a_borg_job_browses_only_its_own_archives(self):
        jid = self.deployed_job('borg')
        with self.assertRaises(ValueError):
            jobs.browse(self.db, self.conn, jid, 'sf-p99-s1.2026-10-02T03:00:00', '', 'web:ana')
        with self.host(''):
            jobs.browse(self.db, self.conn, jid, f'sf-{jid}.2026-10-02T03:00:00', 'june', 'web:ana')
        self.assertEqual(len(self.calls), 1)

    def test_restore_is_one_signed_run_on_the_host_into_a_new_folder_beside_the_original(self):
        jid = self.deployed_job()
        j, target, parent = jobs.restore_target(self.conn, jid, RESTIC_ID, 'june/a.jpg')
        self.assertTrue(target.startswith('/srv/photos/june/a.jpg.restored-'))
        self.assertEqual(parent, '/srv/photos/june')
        with self.host('restored into x'):
            res = jobs.restore(self.db, self.conn, jid, RESTIC_ID, 'june/a.jpg', 'web:ana', gid='g' * 32, target=target)
        self.assertEqual(len(self.calls), 1)
        c = self.calls[0]
        self.assertEqual((c['host'], c['kind'], c['group']), ('nas01', 'restore', 'g' * 32))
        self.assertEqual(c['script'], f'exec {deploy.JOBBIN} restore {jid} {RESTIC_ID} june/a.jpg {target}')
        self.assertEqual(c['data'], b'')
        self.assertEqual((res['target'], res['parent']), (target, parent))
        with self.assertRaises(ValueError):
            jobs.restore_target(self.conn, jid, RESTIC_ID, '')

    def test_a_run_job_sends_its_key_for_each_of_them(self):
        jid = self.deployed_job(key_mode='run', schedule='daily', check='none')
        with self.host('[]'):
            jobs.action(self.db, self.conn, jid, 'snapshots', 'web:ana')
            jobs.browse(self.db, self.conn, jid, RESTIC_ID, 'june', 'web:ana')
            jobs.restore(self.db, self.conn, jid, RESTIC_ID, 'june', 'web:ana', target='/srv/photos/june.restored-1')
        self.assertEqual([c['script'].split()[2] for c in self.calls], ['snapshots', 'ls', 'restore'])
        for c in self.calls:
            self.assertTrue(c['script'].rstrip().endswith('--key-stdin'), c['script'])
            self.assertIn(b'RESTIC-PHOTOS ', c['data'])
            self.assertNotIn(bj.KEY, c['script'])

    def test_check_starts_the_repository_check(self):
        jid = self.deployed_job()
        with self.host('started'):
            jobs.action(self.db, self.conn, jid, 'check', 'web:ana')
        self.assertEqual(self.calls[0]['script'], jobs.ACTIONS['check'](jid))
        run = self.deployed_job(key_mode='run', schedule='daily', check='none')
        with mock.patch.object(backupjobs, 'start', lambda db, conn, j, verb, actor, token: {'verb': verb}):
            self.assertEqual(jobs.action(self.db, self.conn, run, 'check', 'web:ana'), {'verb': 'verify'})

    def test_check_is_for_backup_jobs(self):
        jid = self.deployed_job()
        self.conn.execute("UPDATE jobs SET method = 'mirror' WHERE job_id = :j", {'j': jid})
        with self.assertRaises(ValueError):
            jobs.action(self.db, self.conn, jid, 'check', 'web:ana')

    def test_the_jobs_list_offers_snapshots_for_a_backup_job(self):
        jid = self.deployed_job()
        row = next(j for j in jobs.overview(self.conn) if j['id'] == jid)
        self.assertTrue(row['snapshots'])
        self.assertEqual(row['tool'], 'restic')


class Routes(unittest.TestCase):
    def test_check_is_a_verb_and_takes_deploy_apply(self):
        self.assertEqual(permissions.required('POST', '/api/deploy/jobs/p1-s1/check'), 'deploy.apply')


if __name__ == '__main__':
    unittest.main()
