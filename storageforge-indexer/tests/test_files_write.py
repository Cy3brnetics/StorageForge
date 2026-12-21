"""SF Files phase 2, the guarded write path: the helper's write in bash against a folder of the test's own (hash at load, a temporary
file, owner and mode kept, the old file in the trash, one rename), its refusals (conflict, symlink, FIFO, outside the roots, the deny
list, a short or too large content), and the web route (CSRF, roles, rules, the managed-file warning, the second factor's hook, audit)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import hashlib
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from storageforge_files import paths, transport

from filesfake import Files, allow

HAVE = shutil.which('bash') and shutil.which('find') and shutil.which('realpath') and shutil.which('sha256sum')
T = 1_700_000_000


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@unittest.skipUnless(HAVE, 'bash and GNU coreutils')
class HelperWrite(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sff-write-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / 'srv'
        (self.root / 'sub').mkdir(parents=True)
        self.file = self.root / 'sub' / 'notes.txt'
        self.file.write_bytes(b'first\n')
        os.chmod(self.file, 0o640)
        (self.tmp / 'roots').write_text(f'{self.root}\n')
        self.helper = self.tmp / 'helper'
        self.helper.write_text(transport.helper_text().replace('ROOTS=/etc/storageforge-files/roots', f'ROOTS={self.tmp}/roots')
                               .replace('LIMITS=/etc/storageforge-files/max-read', f'LIMITS={self.tmp}/max-read')
                               .replace('/etc/storageforge-files/free-reserve', f'{self.tmp}/free-reserve')
                               .replace('/etc/storageforge-files/trash-days', f'{self.tmp}/trash-days'))

    def write(self, path, data: bytes, loaded, size=None):
        req = transport.write_request(os.fsencode(path), len(data) if size is None else size, loaded)
        out = subprocess.run(['bash', str(self.helper)], input=req + data, capture_output=True, timeout=30).stdout
        status, words, rest = transport.split_answer(out)
        if status == 'ERR':
            raise transport.error_of(words, rest)
        return transport.write_answer(words)

    def test_a_save_replaces_the_file_keeps_its_mode_and_the_old_one_in_the_trash(self):
        got = self.write(self.file, b'second\n', sha(b'first\n'))
        self.assertEqual((self.file.read_bytes(), got['sha256'], got['size']), (b'second\n', sha(b'second\n'), 7))
        self.assertEqual(oct(self.file.stat().st_mode & 0o777), '0o640')
        backup = Path(os.fsdecode(got['backup']))
        self.assertTrue(str(backup).startswith(f'{self.root}/.storageforge-trash/{time.strftime("%Y-%m-%d")}{self.root}/sub/notes.txt'))
        self.assertEqual(backup.read_bytes(), b'first\n')
        self.assertEqual([p.name for p in (self.root / 'sub').iterdir() if p.name.startswith('.sff-')], [])   # no temporary left
        again = self.write(self.file, b'third\n', sha(b'second\n'))                                            # a second save that day
        self.assertNotEqual(again['backup'], got['backup'])

    def test_replacement_survives_lost_watchdog_term_and_preserves_payload(self):
        # The watchdog must not consume stdin, or signal the helper after the
        # old file opens and before it stages the replacement.
        self.helper.write_text(self.helper.read_text().replace('OPEN_WAIT=10', 'OPEN_WAIT=1'))
        data = b'new content\n'
        req = transport.write_request(os.fsencode(self.file), len(data), sha(b'first\n'))
        r = subprocess.run(['bash', '-c', 'trap "" TERM; exec bash "$1"', 'watch-test', str(self.helper)],
                           input=req + data, capture_output=True, timeout=30)
        self.assertEqual(r.returncode, 0, (r.stdout, r.stderr))
        self.assertTrue(r.stdout.startswith(b'OK write '), r.stdout)
        self.assertEqual(self.file.read_bytes(), data)

    def test_unsafe_or_unreadable_metadata_refuses_before_backup(self):
        # Simulate kernel inspection results, never create a privileged file.
        original = self.helper.read_text()
        inode = self.file.stat().st_ino
        for result in ("return ['security.capability']", "return ['security.ima']", "raise PermissionError()"):
            with self.subTest(result=result):
                fixture = f'def simulated(fd):\n    {result}\nos.listxattr = simulated\n'
                self.helper.write_text(original.replace('def metadata(fd):', fixture + 'def metadata(fd):'))
                with self.assertRaises(transport.TransportError) as caught:
                    self.write(self.file, b'second\n', sha(b'first\n'))
                self.assertEqual(caught.exception.kind, 'denied')
                self.assertEqual((self.file.stat().st_ino, self.file.read_bytes()), (inode, b'first\n'))
                self.assertFalse((self.root / '.storageforge-trash').exists())

    def test_extended_attributes_and_acls_are_kept(self):
        try:
            os.setxattr(self.file, 'user.storageforge', b'keep me')
        except OSError:
            self.skipTest('no user extended attributes on this filesystem')
        if shutil.which('setfacl'):
            subprocess.run(['setfacl', '-m', 'u:65534:r', str(self.file)], check=True)
        before = {name: os.getxattr(self.file, name) for name in os.listxattr(self.file)}
        self.write(self.file, b'second\n', sha(b'first\n'))
        self.assertEqual({name: os.getxattr(self.file, name) for name in os.listxattr(self.file)}, before)
        self.assertEqual(os.getxattr(self.file, 'user.storageforge'), b'keep me')
        if shutil.which('getfacl'):
            acl = subprocess.run(['getfacl', '-n', '-c', str(self.file)], capture_output=True, text=True).stdout
            self.assertIn('user:65534:r--', acl)

    def test_trash_opened_directory_is_checked_before_use(self):
        # Model a mode discrepancy at cd, without a concurrent filesystem race.
        self.helper.write_text('cd() { builtin cd "$@" || return; if [[ $PWD == */.storageforge-trash ]]; '
                               'then chmod 0755 .; fi; }\n' + self.helper.read_text())
        with self.assertRaises(transport.TransportError) as caught:
            self.write(self.file, b'second\n', sha(b'first\n'))
        self.assertEqual(caught.exception.kind, 'denied')
        self.assertEqual(self.file.read_bytes(), b'first\n')
        self.assertEqual(list((self.root / '.storageforge-trash').iterdir()), [])

    def test_trash_flush_failure_preserves_original(self):
        original = self.helper.read_text()
        for arg in ('/proc/self/fd/6', '.'):
            with self.subTest(arg=arg):
                hook = ('sync() { if [[ -f /proc/self/fd/6 && $1 == ' + arg + ' ]]; then return 1; fi; '
                        'command sync "$@"; }\n')
                self.helper.write_text(hook + original)
                with self.assertRaises(transport.TransportError) as caught:
                    self.write(self.file, b'second\n', sha(b'first\n'))
                self.assertEqual(caught.exception.kind, 'io')
                self.assertEqual(self.file.read_bytes(), b'first\n')
                self.assertFalse(list((self.root / '.storageforge-trash').rglob(self.file.name)))

    def test_old_days_of_the_trash_are_pruned_and_a_full_disk_refuses_the_save(self):
        self.write(self.file, b'second\n', sha(b'first\n'))
        trash = self.root / '.storageforge-trash'
        old = trash / '2001-01-01'
        old.mkdir(mode=0o700)
        (old / 'x').write_text('very old')
        (self.tmp / 'trash-days').write_text('30\n')
        self.write(self.file, b'third\n', sha(b'second\n'))
        self.assertFalse(old.exists())
        self.assertTrue((trash / time.strftime('%Y-%m-%d')).exists())
        (self.tmp / 'free-reserve').write_text('1000000000000000\n')       # more than any disk here has free
        with self.assertRaises(transport.TransportError) as caught:
            self.write(self.file, b'fourth\n', sha(b'third\n'))
        self.assertEqual(caught.exception.kind, 'nospace')
        self.assertEqual(self.file.read_bytes(), b'third\n')

    def test_a_file_that_changed_since_it_was_loaded_is_not_overwritten(self):
        self.file.write_bytes(b'someone else\n')
        with self.assertRaises(transport.TransportError) as caught:
            self.write(self.file, b'mine\n', sha(b'first\n'))
        self.assertEqual(caught.exception.kind, 'conflict')
        self.assertNotIn(sha(b'someone else\n'), str(caught.exception))     # what it is now is not handed out (review L1)
        self.assertEqual(self.file.read_bytes(), b'someone else\n')

    def test_new_makes_a_file_only_when_none_is_there(self):
        new = self.root / 'sub' / 'new.txt'
        got = self.write(new, b'hello', None)
        self.assertEqual((new.read_bytes(), got['backup']), (b'hello', None))
        self.assertEqual(oct(new.stat().st_mode & 0o777), '0o644')
        with self.assertRaises(transport.TransportError) as caught:
            self.write(new, b'again', None)
        self.assertEqual(caught.exception.kind, 'conflict')
        with self.assertRaises(transport.TransportError) as caught:
            self.write(self.root / 'sub' / 'gone.txt', b'x', sha(b'x'))
        self.assertEqual(caught.exception.kind, 'conflict')

    def test_symlinks_fifos_folders_and_paths_outside_are_refused(self):
        os.symlink(self.file, self.root / 'link')
        os.symlink(self.root / 'sub', self.root / 'linkdir')
        os.mkfifo(self.root / 'fifo')
        (self.root / '.ssh').mkdir()
        cases = [(self.root / 'link', sha(b'first\n'), 'symlink'), (self.root / 'linkdir' / 'notes.txt', sha(b'first\n'), 'symlink'),
                 (self.root / 'fifo', sha(b''), 'notfile'), (self.root / 'sub', sha(b''), 'notfile'),
                 (self.tmp / 'outside.txt', None, 'denied'), (self.root / '.ssh' / 'authorized_keys', None, 'denied'),
                 (self.root / 'nowhere' / 'x', None, 'notfound')]
        for path, loaded, kind in cases:
            with self.assertRaises(transport.TransportError, msg=path) as caught:
                self.write(path, b'x', loaded)
            self.assertEqual(caught.exception.kind, kind, path)
        self.assertFalse((self.tmp / 'outside.txt').exists())

    def test_nothing_is_written_into_the_trash(self):
        trash = self.root / '.storageforge-trash'
        trash.mkdir(mode=0o700)
        with self.assertRaises(transport.TransportError) as caught:
            self.write(trash / 'planted', b'x', None)
        self.assertEqual(caught.exception.kind, 'denied')
        self.assertFalse((trash / 'planted').exists())

    def test_content_shorter_than_its_size_or_over_the_cap_changes_nothing(self):
        with self.assertRaises(transport.TransportError) as caught:
            self.write(self.file, b'abc', sha(b'first\n'), size=10)
        self.assertEqual(caught.exception.kind, 'short')
        (self.tmp / 'max-read').write_text('4\n')
        with self.assertRaises(transport.TransportError) as caught:
            self.write(self.file, b'too long', sha(b'first\n'))
        self.assertEqual(caught.exception.kind, 'toolarge')
        self.assertEqual(self.file.read_bytes(), b'first\n')
        self.assertEqual([p.name for p in (self.root / 'sub').iterdir() if p.name.startswith('.sff-')], [])

    def test_a_save_ended_by_a_signal_leaves_no_temporary_file(self):
        import signal
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            proc = subprocess.Popen(['bash', str(self.helper)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            proc.stdin.write(transport.write_request(os.fsencode(self.file), 100, sha(b'first\n')) + b'part of it')
            proc.stdin.flush()
            for _ in range(200):
                if [p for p in (self.root / 'sub').iterdir() if p.name.startswith('.sff-')]:
                    break
                time.sleep(0.02)
            proc.send_signal(sig)
            proc.stdin.close()
            proc.stdin = None
            proc.communicate(timeout=30)
            self.assertEqual([p.name for p in (self.root / 'sub').iterdir() if p.name.startswith('.sff-')], [], sig)
            self.assertEqual(self.file.read_bytes(), b'first\n')

    def test_a_file_swapped_for_a_fifo_before_the_hash_does_not_hang_it(self):
        slow = self.tmp / 'slow'
        text = self.helper.read_text()
        slow.write_text(text.replace('exec 3< "$P"', 'sleep 1; exec 3< "$P"', 1).replace('OPEN_WAIT=10', 'OPEN_WAIT=2'))
        proc = subprocess.Popen(['bash', str(slow)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        proc.stdin.write(transport.write_request(os.fsencode(self.file), 1, sha(b'first\n')) + b'x')
        proc.stdin.close()
        proc.stdin = None
        time.sleep(0.4)
        self.file.unlink()
        os.mkfifo(self.file)
        try:
            out = proc.communicate(timeout=15)[0]
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            self.fail('the helper hung on a FIFO')
        self.assertFalse(out.startswith(b'OK'), out)


class WriteRoute(unittest.TestCase):
    def setUp(self):
        host = {'/srv': ('dir', 0, T, None), '/srv/a.txt': ('file', None, T, b'one\n'), '/etc': ('dir', 0, T, None),
                '/etc/fstab': ('file', None, T, b'# fstab\n')}
        self.f = Files(hosts={'nas': host}, rules=[allow(ops=('read', 'write'))])
        self.addCleanup(self.f.close)
        self.f.index.managed_paths['nas'] = {'/etc/fstab'}
        self.ed = self.f.browser('erin', 'editor')

    def save(self, browser, path=b'/srv/a.txt', content=b'two\n', loaded=sha(b'one\n'), **extra):
        return browser.post('/api/write', {'host': 'nas', 'p': paths.b64(path), 'sha256': loaded,
                                           'content': base64.b64encode(content).decode(), **extra})

    def test_an_editor_saves_and_it_is_audited_with_both_digests(self):
        r = self.save(self.ed)
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(r.get_json()['sha256'], sha(b'two\n'))
        self.assertEqual(self.f.transport.files['nas'][b'/srv/a.txt'][3], b'two\n')
        entry = [e for e in self.f.audit() if e['action'] == 'file.write'][0]
        self.assertEqual((entry['actor'], entry['outcome']), ('authelia:erin', 'ok'))
        self.assertEqual((entry['detail']['old_sha256'], entry['detail']['new_sha256']), (sha(b'one\n'), sha(b'two\n')))
        self.assertNotIn('two', str(entry['detail']).replace(sha(b'two\n'), ''))

    def test_a_save_checks_the_size_and_hash_before_auditing_success(self):
        real = self.f.transport.write
        for name, wrong in [(b'short', {'size': 3}), (b'changed', {'sha256': '0' * 64})]:
            with self.subTest(name=name):
                self.f.transport.write = lambda *a, **k: real(*a, **k) | wrong
                r = self.save(self.ed, path=b'/srv/' + name, loaded=None)
                self.assertEqual(r.status_code, 502)
                entry = next(e for e in self.f.audit() if e['action'] == 'file.write')
                self.assertEqual(entry['outcome'], 'mismatch')
                self.assertEqual(entry['detail']['new_sha256'], sha(b'two\n'))

    def test_the_hash_at_load_comes_with_the_file(self):
        r = self.ed.get(f'/api/bytes?host=nas&p={paths.b64(b"/srv/a.txt")}')
        self.assertEqual(r.headers['X-File-SHA256'], sha(b'one\n'))

    def test_a_conflict_says_so_without_the_hash_now_and_a_forced_save_waits_for_the_second_factor(self):
        r = self.save(self.ed, loaded=sha(b'something else'))
        self.assertEqual(r.status_code, 409)
        self.assertTrue(r.get_json()['conflict'])
        self.assertNotIn('sha256', r.get_json())                         # no hash to resend: forcing waits for the second factor
        self.assertNotIn(sha(b'one\n'), r.get_data(as_text=True))
        r = self.save(self.ed, loaded=sha(b'something else'), force=True)
        self.assertEqual(r.status_code, 403)
        self.assertTrue(r.get_json()['second_factor'])
        self.assertEqual(self.f.transport.files['nas'][b'/srv/a.txt'][3], b'one\n')

    def test_a_file_storageforge_manages_is_warned_about_first(self):
        r = self.save(self.ed, b'/etc/fstab', b'# mine\n', sha(b'# fstab\n'))
        self.assertEqual((r.status_code, r.get_json()['managed']), (409, True))
        r = self.save(self.ed, b'/etc/fstab', b'# mine\n', sha(b'# fstab\n'), managed_ok=True)
        self.assertEqual(r.status_code, 200)
        self.assertTrue([e for e in self.f.audit() if e['action'] == 'file.write'][0]['detail']['managed'])

    def test_when_the_controller_cannot_say_whether_a_file_is_managed_it_is_asked_too(self):
        self.f.index.down = True
        r = self.save(self.ed)
        self.assertEqual((r.status_code, r.get_json()['managed']), (409, 'unknown'))
        self.assertIn('could not be asked', r.get_json()['error'])
        self.assertEqual(self.f.transport.files['nas'][b'/srv/a.txt'][3], b'one\n')
        self.assertEqual(self.save(self.ed, managed_ok=True).status_code, 200)

    def test_viewers_no_rule_and_other_sites_are_refused(self):
        self.assertEqual(self.save(self.f.browser('vic', 'viewer')).status_code, 403)
        self.f.set_rules([allow(ops=('read',))])
        self.assertEqual(self.save(self.ed).status_code, 403)
        self.f.set_rules([allow(ops=('read', 'write'))])
        body = {'host': 'nas', 'p': paths.b64(b'/srv/a.txt'), 'sha256': sha(b'one\n'), 'content': base64.b64encode(b'x').decode()}
        for h in ({'Sec-Fetch-Site': 'cross-site'}, {'Sec-Fetch-Site': '', 'Origin': 'https://evil.example'}):
            self.assertEqual(self.ed.post('/api/write', body, headers=h).status_code, 403, h)
        r = self.ed.client.post('/api/write', data='host=nas', headers={**self.ed.identity, 'Sec-Fetch-Site': 'same-origin'},
                                content_type='application/x-www-form-urlencoded', base_url='https://localhost')
        self.assertEqual(r.status_code, 415)
        self.assertEqual(self.f.transport.files['nas'][b'/srv/a.txt'][3], b'one\n')

    def test_refusals_before_the_host_is_reached_are_audited(self):
        self.f.set_rules([allow(ops=('read',))])
        self.assertEqual(self.save(self.ed).status_code, 403)
        self.f.set_rules([allow(ops=('read', 'write'))])
        self.assertEqual(self.save(self.ed, loaded=sha(b'x'), force=True).status_code, 403)          # the second factor
        self.assertEqual(self.save(self.ed, b'/etc/fstab', b'# mine\n', sha(b'# fstab\n')).status_code, 409)   # managed
        outcomes = [e['outcome'] for e in self.f.audit() if e['action'] == 'file.write']
        self.assertEqual(sorted(outcomes), ['refused: 403', 'refused: 403', 'refused: 409'])

    def test_bad_values_are_refused(self):
        for extra in ({'sha256': 'abc'}, {'content': '!!'}, {'host': 'nas;x'}, {'p': paths.b64(b'/srv/../etc/shadow')}):
            r = self.ed.post('/api/write', {'host': 'nas', 'p': paths.b64(b'/srv/a.txt'), 'sha256': sha(b'one\n'), 'content': '', **extra})
            self.assertEqual(r.status_code, 400, extra)


if __name__ == '__main__':
    unittest.main()
