"""SF Files' host helper (storageforge_files/helper.sh) in bash against a folder of the test's own, its roots file pointed there: one
folder, never below it; a cap with one record past it; names that are not UTF-8; symlinks reported, never followed; the deny list; a
request that is not one. And SshTransport end to end through a stand-in ssh that runs the helper: the certificate, the pinned host
key, the key exchange option, and the request on standard input, never on a command line."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from storageforge_files import cli, paths, sshcert, store, transport

HAVE = shutil.which('bash') and shutil.which('find') and shutil.which('realpath') and shutil.which('dd')


class _Tree(unittest.TestCase):
    """A root of the test's own with the helper's roots file pointed at it."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sff-helper-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / 'srv'
        (self.root / 'sub' / 'deeper').mkdir(parents=True)
        (self.root / 'a.txt').write_bytes(b'0123456789')
        (self.root / 'sub' / 'deeper' / 'hidden.txt').write_text('below')
        os.symlink('/etc', self.root / 'to-etc')
        os.symlink(self.root / 'sub', self.root / 'to-sub')
        (self.root / '.ssh').mkdir()
        (self.root / '.ssh' / 'id').write_text('key')
        with open(os.fsencode(self.root) + b'/caf\xe9 \n.bin', 'wb') as f:
            f.write(b'odd')
        self.roots = self.tmp / 'roots'
        self.roots.write_text(f'{self.root}\n')
        self.helper = self.tmp / 'helper'
        self.helper.write_text(transport.helper_text().replace('ROOTS=/etc/storageforge-files/roots', f'ROOTS={self.roots}')
                               .replace('LIMITS=/etc/storageforge-files/max-read', f'LIMITS={self.tmp}/max-read'))

    def ask(self, line: bytes) -> bytes:
        return subprocess.run(['bash', str(self.helper)], input=line, capture_output=True, timeout=30).stdout

    def answer(self, *words):
        return self.ask(transport.request(*words))


@unittest.skipUnless(HAVE, 'bash and GNU findutils/coreutils')
class HelperBash(_Tree):
    def test_one_folder_not_below_it_with_odd_names_as_bytes(self):
        status, _, rest = transport.split_answer(self.answer('list', os.fsencode(self.root), 100))
        self.assertEqual(status, 'OK')
        got = {e.name: e for e in transport.parse_records(rest)}
        self.assertEqual(set(got), {b'a.txt', b'sub', b'to-etc', b'to-sub', b'.ssh', b'caf\xe9 \n.bin'})
        self.assertEqual((got[b'a.txt'].type, got[b'a.txt'].size), ('file', 10))
        self.assertEqual((got[b'to-etc'].type, got[b'to-etc'].target), ('symlink', b'/etc'))
        self.assertEqual(got[b'sub'].type, 'dir')

    def test_the_cap_sends_one_record_past_it(self):
        for i in range(20):
            (self.root / 'sub' / f'f{i:02d}').write_text('x')
        out = self.answer('list', os.fsencode(self.root / 'sub'), 5)
        entries = transport.parse_records(transport.split_answer(out)[2])
        self.assertEqual(len(entries), 6)

    def test_symlinks_are_never_followed(self):
        for op, path in (('list', self.root / 'to-sub'), ('read', self.root / 'to-sub' / 'deeper' / 'hidden.txt')):
            words = (op, os.fsencode(path), 0, 10) if op == 'read' else (op, os.fsencode(path), 10)
            status, words_, _ = transport.split_answer(self.answer(*words))
            self.assertEqual((status, words_[0]), ('ERR', 'symlink'), path)
        status, _, rest = transport.split_answer(self.answer('stat', os.fsencode(self.root / 'to-etc')))
        self.assertEqual(transport.parse_records(rest)[0].type, 'symlink')

    def test_read_takes_an_offset_and_a_length(self):
        out = self.answer('read', os.fsencode(self.root / 'a.txt'), 3, 4)
        self.assertEqual(out, b'OK read 10\n3456')

    def test_outside_the_roots_and_the_deny_list_are_refused(self):
        for path in (b'/etc', os.fsencode(self.tmp), os.fsencode(self.root / '.ssh' / 'id'), os.fsencode(self.root / '.ssh')):
            status, words, _ = transport.split_answer(self.answer('stat', path))
            self.assertEqual((status, words[0]), ('ERR', 'denied'), path)
        self.roots.write_text('')
        self.assertTrue(self.answer('list', os.fsencode(self.root), 10).startswith(b'ERR denied'))

    def test_secret_stores_are_never_served_whatever_the_roots_say(self):
        for rel in ('.gnupg/pubring.kbx', 'home/u/.aws/credentials', 'home/u/.kube/config', 'home/u/.netrc', 'home/u/.pgpass',
                    'home/u/.docker/config.json', 'home/u/.password-store/x.gpg'):
            f = self.root / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text('secret')
            status, words, _ = transport.split_answer(self.answer('read', os.fsencode(f), 0, 10))
            self.assertEqual((status, words[0]), ('ERR', 'denied'), rel)
        text = transport.helper_text()
        for path in ('/etc/ssl/private', '/etc/pki/*/private', '/etc/krb5.keytab', '/etc/wireguard', '/etc/letsencrypt',
                     '/etc/NetworkManager/system-connections', '/etc/ipsec.secrets', '/etc/openvpn'):
            self.assertIn(path, text)

    def test_a_read_is_capped_by_the_hosts_own_limit(self):
        (self.tmp / 'max-read').write_text('4\n')
        self.assertEqual(self.answer('read', os.fsencode(self.root / 'a.txt'), 0, 10), b'OK read 10\n0123')
        self.assertNotIn('1099511627776', transport.helper_text())

    def test_a_hardlinked_file_of_the_roots_owner_is_read(self):
        os.link(self.root / 'a.txt', self.root / 'twin.txt')
        self.assertTrue(self.answer('read', os.fsencode(self.root / 'twin.txt'), 0, 3).startswith(b'OK read 10'))

    def test_a_request_that_is_not_one_is_refused(self):
        b64 = lambda raw: base64.b64encode(raw).decode()        # noqa: E731
        for line in (b'', b'write ' + b64(b'/srv').encode() + b'\n', b'list !!! 10\n', b'list ' + b64(b'/srv/../etc').encode() + b' 10\n',
                     b'list ' + b64(b'relative').encode() + b' 10\n', b'list ' + b64(b'/srv\0x').encode() + b' 10\n',
                     b'list ' + b64(b'/srv//x').encode() + b' 10\n', b'list ' + b64(os.fsencode(self.root)).encode() + b' 10 extra\n',
                     b'read ' + b64(os.fsencode(self.root / 'a.txt')).encode() + b' -1 5\n', b'list $(id) 10\n'):
            self.assertTrue(self.ask(line).startswith(b'ERR '), line)

    def test_a_file_swapped_for_a_fifo_while_it_is_opened_does_not_hang_the_helper(self):
        # the window between the regular-file check and the open, widened as the review's probe did
        slow = self.tmp / 'slow-helper'
        text = self.helper.read_text()
        self.assertIn('exec 3< "$P"', text)
        slow.write_text(text.replace('exec 3< "$P"', 'sleep 1; exec 3< "$P"', 1).replace('OPEN_WAIT=10', 'OPEN_WAIT=2'))
        target = self.root / 'swapped'
        target.write_text('x')
        proc = subprocess.Popen(['bash', str(slow)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        proc.stdin.write(transport.request('read', os.fsencode(target), 0, 10))
        proc.stdin.close()
        proc.stdin = None
        time.sleep(0.4)
        target.unlink()
        os.mkfifo(target)
        try:
            out = proc.communicate(timeout=15)[0]
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            self.fail('the helper hung on a FIFO')
        self.assertFalse(out.startswith(b'OK'), out)

    def test_open_cancellation_does_not_depend_on_watchdog_receiving_term(self):
        # Model TERM being lost during watchdog startup. An already-open file must
        # not be killed by an alarm while the helper waits for its child to exit.
        watched = self.tmp / 'watched'
        watched.write_text(self.helper.read_text().replace('OPEN_WAIT=10', 'OPEN_WAIT=1'))
        r = subprocess.run(['bash', '-c', 'trap "" TERM; exec bash "$1"', 'watch-test', str(watched)],
                           input=transport.request('read', os.fsencode(self.root / 'a.txt'), 3, 4),
                           capture_output=True, timeout=10)
        self.assertEqual((r.returncode, r.stdout), (0, b'OK read 10\n3456'), r.stderr)

    def test_the_open_watchdog_leaves_no_sleeper_behind(self):
        unique = '13.57913'
        h = self.tmp / 'watched'
        h.write_text(self.helper.read_text().replace('OPEN_WAIT=10', f'OPEN_WAIT={unique}'))
        out = subprocess.run(['bash', str(h)], input=transport.request('read', os.fsencode(self.root / 'a.txt'), 0, 3),
                             capture_output=True, timeout=30).stdout
        self.assertTrue(out.startswith(b'OK read'))
        time.sleep(0.3)
        left = subprocess.run(['pgrep', '-f', f'sleep {unique}'], capture_output=True, text=True).stdout.split()
        for pid in left:
            subprocess.run(['kill', pid], capture_output=True)
        self.assertEqual(left, [], 'a sleep of the watchdog outlived the helper')

    def test_it_passes_shellcheck(self):
        try:
            from shellcheck_py import shellcheck   # noqa: F401
        except ImportError:
            if not shutil.which('shellcheck'):
                self.skipTest('shellcheck (the test extra) is not installed')
        exe = shutil.which('shellcheck') or os.path.join(os.path.dirname(os.sys.executable), 'shellcheck')
        r = subprocess.run([exe, '-s', 'bash', str(self.helper)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)


SSH_STANDIN = r"""#!/bin/bash
# a stand-in ssh: says which key exchange it knows, records its arguments, checks the files it was given exist, then runs the helper
printf '%s\n' "$@" >> "$SFF_ARGS"
case " $* " in *" -Q kex "*) printf 'mlkem768x25519-sha256\nsntrup761x25519-sha512@openssh.com\ncurve25519-sha256\n'; exit 0 ;; esac
case " $* " in *" -O exit "*) exit 0 ;; esac
key=""; prev=""
for a in "$@"; do
  if [ "$prev" = -i ]; then key=$a; fi
  case "$a" in UserKnownHostsFile=*) cp "${a#UserKnownHostsFile=}" "$SFF_KNOWN" ;; esac
  prev=$a
done
[ -f "$key" ] && [ -f "$key-cert.pub" ] || { echo 'no key or certificate' >&2; exit 255; }
cp "$key-cert.pub" "$SFF_CERT"
[ "${SFF_DOWN:-}" = 1 ] && { echo 'ssh: connect to host nas.lan port 22: Connection refused' >&2; exit 255; }
[ "${SFF_HANG:-}" = before ] && exec sleep 30
[ "${SFF_HANG:-}" = after ] && { printf 'OK read 1000000\n'; head -c 70000 /dev/zero; exec sleep 30; }
exec bash "$SFF_HELPER"
"""


@unittest.skipUnless(HAVE, 'bash and GNU findutils/coreutils')
class ThroughSsh(_Tree):
    def setUp(self):
        super().setUp()
        bindir = self.tmp / 'bin'
        bindir.mkdir()
        (bindir / 'ssh').write_text(SSH_STANDIN)
        (bindir / 'ssh').chmod(0o755)
        self.env = {'PATH': f'{bindir}:{os.environ["PATH"]}', 'SFF_ARGS': str(self.tmp / 'args'), 'SFF_KNOWN': str(self.tmp / 'known'),
                    'SFF_CERT': str(self.tmp / 'cert'), 'SFF_HELPER': str(self.helper)}
        self.saved = {k: os.environ.get(k) for k in [*self.env, 'SFF_DOWN', 'SFF_HANG']}
        os.environ.update(self.env)
        self.addCleanup(self.restore)
        from storageforge_index import pqpolicy
        pqpolicy.forget_local()
        self.addCleanup(pqpolicy.forget_local)
        self.ca = sshcert.CA.generate(self.tmp / 'ca.key')
        self.host = {'name': 'nas', 'address': 'nas.lan', 'port': 22, 'user': 'sf-files',
                     'host_keys': ['ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'], 'kex_mode': 'strict', 'via': None}
        self.t = transport.SshTransport(lambda name: self.host if name == 'nas' else None, self.ca, tmp=str(self.tmp))

    def restore(self):
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_a_listing_over_ssh_with_a_certificate_of_minutes_for_that_person(self):
        entries, truncated = self.t.list_dir('nas', os.fsencode(self.root), 100, actor='alice')
        self.assertFalse(truncated)
        self.assertIn(b'caf\xe9 \n.bin', {e.name for e in entries})
        args = Path(self.env['SFF_ARGS']).read_text().splitlines()
        self.assertIn('StrictHostKeyChecking=yes', args)
        self.assertIn('/dev/null', args)                                     # -F /dev/null: nobody's ssh config
        self.assertIn('KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com', args)
        self.assertNotIn(os.fsdecode(self.root), '\n'.join(args))             # the path is never on a command line
        self.assertEqual(Path(self.env['SFF_KNOWN']).read_text(), f'nas.lan {self.host["host_keys"][0]}\n')
        cert = Path(self.env['SFF_CERT']).read_text().split()
        self.assertTrue(cert[0].startswith('ssh-ed25519-cert-v01'))
        self.assertTrue(cert[2].startswith('sf-files:alice:'))
        self.assertEqual([p for p in self.tmp.iterdir() if p.name.startswith('sff-ssh-')], [])    # the key is gone after

    def test_a_write_goes_over_ssh_with_its_content_on_standard_input(self):
        import hashlib
        target = self.root / 'a.txt'
        got = self.t.write('nas', os.fsencode(target), b'new content', 11, hashlib.sha256(b'0123456789').hexdigest(), actor='erin')
        self.assertEqual((target.read_bytes(), got['size']), (b'new content', 11))
        self.assertEqual(Path(os.fsdecode(got['backup'])).read_bytes(), b'0123456789')
        args = Path(self.env['SFF_ARGS']).read_text()
        self.assertNotIn('new content', args)
        with self.assertRaises(transport.TransportError) as caught:
            self.t.write('nas', os.fsencode(target), b'x', 1, hashlib.sha256(b'0123456789').hexdigest())
        self.assertEqual(caught.exception.kind, 'conflict')

    def test_reading_a_file_streams_it(self):
        size, chunks = self.t.read('nas', os.fsencode(self.root / 'a.txt'), 2, 5, actor='bob')
        self.assertEqual((size, b''.join(chunks)), (10, b'23456'))
        with self.assertRaises(transport.TransportError) as caught:
            self.t.read('nas', os.fsencode(self.root / 'to-sub' / 'deeper' / 'hidden.txt'), 0, 5)
        self.assertEqual(caught.exception.kind, 'symlink')

    def test_a_read_that_goes_silent_is_given_up_before_and_after_its_first_block(self):
        from unittest import mock
        with mock.patch.object(transport, 'READ_IDLE', 1.5):
            os.environ['SFF_HANG'] = 'before'
            t0 = time.monotonic()
            with self.assertRaises(transport.TransportError) as caught:
                self.t.read('nas', os.fsencode(self.root / 'a.txt'), 0, 5)
            self.assertLess(time.monotonic() - t0, 10)
            self.assertEqual(caught.exception.kind, 'unreachable')
            os.environ['SFF_HANG'] = 'after'
            t0 = time.monotonic()
            size, chunks = self.t.read('nas', os.fsencode(self.root / 'a.txt'), 0, 1000000)
            with self.assertRaises(transport.TransportError):
                for _ in chunks:
                    pass
            self.assertLess(time.monotonic() - t0, 10)
        os.environ.pop('SFF_HANG', None)

    def test_a_host_that_does_not_answer_or_is_not_known_is_unreachable(self):
        os.environ['SFF_DOWN'] = '1'
        with self.assertRaises(transport.TransportError) as caught:
            self.t.list_dir('nas', os.fsencode(self.root), 10)
        self.assertEqual(caught.exception.kind, 'unreachable')
        self.assertIn('Connection refused', str(caught.exception))
        with self.assertRaises(transport.TransportError):
            self.t.stat('elsewhere', b'/')

    def test_the_host_script_installs_this_helper_and_only_this_ca_for_one_account(self):
        script = cli.host_script(self.ca.public_line, ['/srv', '/mnt/media'])
        self.assertEqual(subprocess.run(['bash', '-n'], input=script.encode()).returncode, 0)
        self.assertIn(f'cert-authority,principals="sf-files",restrict,command="sudo -n {sshcert.HELPER}" {self.ca.public_line}', script)
        self.assertIn("sf-files ALL=(root) NOPASSWD: /usr/local/libexec/storageforge-files-helper", script)
        self.assertIn('visudo -cf', script)
        encoded = script.split("printf '%s' '", 1)[1].split("'", 1)[0]
        self.assertEqual(base64.b64decode(encoded).decode(), transport.helper_text())
        self.assertEqual(subprocess.run(['bash', '-n'], input=cli.host_script(self.ca.public_line, [], remove=True).encode()).returncode, 0)
        self.assertEqual(subprocess.run(['bash', '-n'], input=cli.host_script(self.ca.public_line, []).encode()).returncode, 0)
        with self.assertRaises(ValueError):
            cli.host_script(self.ca.public_line, ["/srv'\n rm -rf /"])
        # the review's L7 and L8: no arguments to the helper through sudo, a key file its account cannot change, hardlinks protected
        self.assertIn('NOPASSWD: /usr/local/libexec/storageforge-files-helper ""', script)
        self.assertIn('install -d -m 0755 -o root -g root "$home/.ssh"', script)
        self.assertIn('chown root:root "$home/.ssh/authorized_keys"; chmod 0644', script)
        self.assertIn('/proc/sys/fs/protected_hardlinks', script)

    def test_the_inventory_pins_what_it_is_given(self):
        with self.assertRaises(store.StoreError):
            store.check_host('nas', '-oProxyCommand=x', host_keys=self.host['host_keys'])
        with self.assertRaises(store.StoreError):
            store.check_host('nas', 'nas.lan', host_keys=[])
        self.assertEqual(paths.check(b'/srv'), b'/srv')


if __name__ == '__main__':
    unittest.main()
