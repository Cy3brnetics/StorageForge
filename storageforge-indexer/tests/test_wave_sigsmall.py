"""The smaller signature findings of the second post-quantum fix round (package sigsmall): one line grammar for signers files in
Python and the agent, host-said text kept printable where it is stored and printed, the old-openssl reason of a scan, an old key
enclave image named as one, CI signing the enclave image with both halves, and an evidence verify recipe that works as written.

Real crypto throughout: Python's cryptography, the agent's verifier built with cargo (the sigcheck example), the real ssh-keygen and
openssl (4.1.1 here), and enclave/image/sign.sh as the owner runs it."""
import base64
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_wave_pqsign as wpq  # noqa: E402  (the vector builder, the fixed keys)
import test_wave_pqsign_rs as wrs  # noqa: E402  (the agent's verifier, built once)
from storageforge_index import pqsign  # noqa: E402

ROOT = HERE.parent
VECTORS = HERE / 'vectors' / 'pqsign'
CARGO = shutil.which('cargo')


def cli_verify(d: Path, namespace: str, principal: str | None = None) -> tuple[int, str]:
    """`python -m storageforge_index.pqsign verify`, in this process, as sign.sh --verify runs it: the files as they are on disk."""
    out, err = io.StringIO(), io.StringIO()
    argv = ['verify', '--signers', str(d / 'signers'), '--namespace', namespace, '--signature', str(d / 'signature'), str(d / 'message')]
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = pqsign.main(argv + (['--principal', principal] if principal else []))
    return rc, out.getvalue() + err.getvalue()


class SignersLineGrammar(unittest.TestCase):
    """pm-sigseam-2: a signers file whose lines are broken by anything but LF (or CRLF), or that holds any other control or non-ASCII
    character, is refused as a whole by Python, the owner CLI, the server's check of the enclave image and the agent alike: never read
    by one as an mldsa87 line more than by another, which let the agent take an Ed25519 signature alone."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sigsmall-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def cases(self) -> list[dict]:
        index = json.loads((VECTORS / 'index.json').read_text())['cases']
        names = [n for n in index if n.startswith(('signers-break-', 'signers-cr', 'signers-non-ascii'))]
        return [json.loads((VECTORS / f'{n}.json').read_text()) for n in names]

    def write(self, d: Path, case: dict) -> None:
        d.mkdir()
        (d / 'signers').write_bytes(case['signers'].encode('utf-8'))
        (d / 'message').write_bytes(base64.b64decode(case['message_b64']))
        (d / 'signature').write_bytes(case['signature'].encode('utf-8'))

    def test_the_vectors_cover_every_line_break_with_and_without_a_comment(self):
        names = {c['name'] for c in self.cases()}
        for name, _ in wpq.SIGNERS_SEPARATORS:
            self.assertLessEqual({f'signers-break-{name}', f'signers-break-{name}-comment'}, names)
        self.assertLessEqual({'signers-cr-only-line-ends', 'signers-cr-mid-line', 'signers-crlf'}, names)

    def test_python_and_the_owner_cli_give_each_case_its_verdict(self):
        for i, case in enumerate(self.cases()):
            with self.subTest(case['name']):
                d = self.tmp / f'c{i}'
                self.write(d, case)
                try:
                    pqsign.verify(base64.b64decode(case['message_b64']), case['signature'], case['signers'], case['namespace'])
                    py = 'accept'
                except pqsign.PQSignError as exc:
                    py = 'refuse'
                    if case['name'] != 'signers-crlf-ed25519-only-signature':
                        self.assertIn('control character or a character that is not ASCII', str(exc))
                        self.assertIn('write it again as plain ASCII', str(exc))
                rc, said = cli_verify(d, case['namespace'])
                self.assertEqual({py, {0: 'accept', 1: 'refuse'}[rc]}, {case['verdict']}, said)

    @unittest.skipUnless(CARGO, 'needs cargo for the agent')
    def test_the_agent_gives_each_case_the_same_verdict(self):
        sigcheck = wrs.sigcheck()
        for i, case in enumerate(self.cases()):
            with self.subTest(case['name']):
                d = self.tmp / f'r{i}'
                self.write(d, case)
                p = subprocess.run([str(sigcheck), str(d / 'signers'), case['namespace'], str(d / 'message'), str(d / 'signature')],
                                   capture_output=True, text=True, timeout=60)
                self.assertIn(p.returncode, (0, 1), p.stderr)
                self.assertEqual({0: 'accept', 1: 'refuse'}[p.returncode], case['verdict'], p.stdout + p.stderr)

    def test_a_str_holding_a_unicode_line_break_is_refused_before_it_is_split(self):
        ed, _, pq, _ = wpq.fixed_keys()
        ed_line = wpq.signers_text(ed).rstrip('\n')
        pq_line = pqsign.signer_line('storageforge', wpq.NS, wpq.pq_raw(pq))
        for sep in ('\r', '\x0b', '\x0c', '\x1c', '\x1f', '\x85', ' ', ' ', '\x00', '\x7f'):
            with self.subTest(repr(sep)), self.assertRaisesRegex(pqsign.PQSignError, 'signers line 1 holds a control character'):
                pqsign.parse_signers(ed_line + sep + pq_line + '\n')
        got = pqsign.parse_signers('# a comment\r\n' + ed_line + '\t\r\n' + pq_line + '\r\n')
        self.assertEqual((len(got.mldsa), got.ssh), (1, ed_line + '\n'))

    @unittest.skipUnless(shutil.which('ssh-keygen') and shutil.which('sha256sum'), 'needs ssh-keygen and sha256sum')
    def test_sign_sh_verify_and_the_server_read_the_file_as_its_bytes(self):
        """sign.sh --verify (bash, through the owner CLI) and enclave_vm.image_signed once read the file in text mode, which turned
        CR-only line ends into LF and took a file the agent refuses."""
        from storageforge_index import enclave_vm
        image = self.tmp / 'image'
        image.mkdir()
        (image / 'vmlinux').write_text('a kernel')
        (image / 'SHA256SUMS').write_text(subprocess.run(['sha256sum', 'vmlinux'], cwd=image, capture_output=True, text=True).stdout)
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(self.tmp / 'release')], check=True)
        shim = self.tmp / 'bin'
        shim.mkdir()
        (shim / 'python3').write_text(f'#!/bin/sh\nexec {sys.executable} "$@"\n')
        (shim / 'python3').chmod(0o755)
        env = {**os.environ, 'PATH': f'{shim}:{os.environ["PATH"]}'}
        seed = self.tmp / 'pq.key'
        seed.write_text(pqsign.SEED_HEADER + ' ' + base64.b64encode(b'\x07' * 32).decode() + '\n')
        sign = ROOT / 'enclave' / 'image' / 'sign.sh'
        subprocess.run(['sh', str(sign), str(image), str(self.tmp / 'release'), str(seed)], check=True, capture_output=True, env=env)
        ed = ' '.join((self.tmp / 'release.pub').read_text().split()[:2])
        ed_line = f'storageforge namespaces="storageforge-enclave" {ed}'
        pq_line = pqsign.signer_line('storageforge', 'storageforge-enclave', pqsign.load_seed(seed).public)
        signers = self.tmp / 'signers'
        for name, text, ok in (('LF', f'{ed_line}\n{pq_line}\n', True), ('CRLF', f'{ed_line}\r\n{pq_line}\r\n', True),
                               ('CR-only', f'# release\r{ed_line}\r{pq_line}\r', False), ('U+2028', f'{ed_line} {pq_line}\n', False),
                               ('NEL in a comment', f'# café\n{ed_line}\n{pq_line}\n', False)):
            with self.subTest(name):
                signers.write_bytes(text.encode('utf-8'))
                p = subprocess.run(['sh', str(sign), '--verify', str(image), str(signers)], capture_output=True, text=True, env=env)
                self.assertEqual(p.returncode, 0 if ok else 1, p.stdout + p.stderr)
                if ok:
                    enclave_vm.image_signed(image, signers)
                else:
                    self.assertIn('control character', p.stderr)
                    with self.assertRaisesRegex(enclave_vm.EnclaveVMError, 'control character'):
                        enclave_vm.image_signed(image, signers)

    def test_the_inventory_and_the_toolbox_read_the_release_signers_as_the_agent_does(self):
        import dbfactory
        from storageforge_index import cryptoinventory, toolbox
        line = pqsign.signer_line('storageforge', 'storageforge-enclave', pqsign.LocalSigner.from_seed(bytes(range(32))).public)
        ed = 'storageforge namespaces="storageforge-enclave" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'
        signers = self.tmp / 'allowed_signers'
        db = dbfactory.make(self, self.tmp / 'idx.db')
        conn = db.connect()
        self.addCleanup(conn.close)
        db.migrate(conn)
        for name, text, status in (('CRLF', f'{ed}\r\n{line}\r\n', 'hybrid'), ('CR-only', f'{ed}\r{line}\r', 'needs-action'),
                                   ('not UTF-8', b'# \xff\n' + f'{ed}\n{line}\n'.encode(), 'needs-action')):
            with self.subTest(name):
                signers.write_bytes(text if isinstance(text, bytes) else text.encode())
                with mock.patch.dict(os.environ, {'STORAGEFORGE_ENCLAVE_SIGNERS': str(signers), 'STORAGEFORGE_ENCLAVE': ''}):
                    row = {r['id']: r for r in cryptoinventory.rows(cryptoinventory.inventory(conn))}['release-signers-enclave']
                self.assertEqual(row['status'], status, row)
                if status == 'needs-action':
                    self.assertIn('control character', row['detail'])
        catalog = self.tmp / 'release_signers'
        catalog.write_bytes(f'# release\r{ed} {line}\n'.encode())
        with mock.patch.object(toolbox, 'RELEASE_SIGNERS', catalog):
            kept = toolbox.release_signers()
        self.assertNotIn('\n' + line, kept, 'a line break that is not LF does not split the line')
        with self.assertRaises(pqsign.PQSignError):
            pqsign.parse_signers(kept)



def migrated(case: unittest.TestCase, tmp: Path):
    import dbfactory
    db = dbfactory.make(case, tmp / 'idx.db')
    conn = db.connect()
    case.addCleanup(conn.close)
    db.migrate(conn)
    return db, conn


def run_cli(db, *argv) -> str:
    from storageforge_index import cli
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(['--db', db.url, *argv])
    assert rc == 0, err.getvalue()
    return out.getvalue()


def control_chars(text: str) -> list[str]:
    return sorted({c for c in text if not c.isprintable() and c != '\n'})


class HostSaidText(unittest.TestCase):
    """pm-sigseam-4: the reason the scan access setup gives for having no ML-DSA-87 key is the host's own text. It is stored as
    printable ASCII of at most 200 characters, by every writer of scan_signers.mldsa_note, and `access signing` and `crypto inventory`
    escape any control character in what they print, so a row stored before this fix cannot drive the terminal either."""

    ED = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'
    HOSTILE = '\x1b]0;owned\x07\x1b[2J\x1b[31mfake text from the host\x9b2J \u202e' + 'x' * 400

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sigsmall-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db, self.conn = migrated(self, self.tmp)

    def grant(self, stdout: str) -> dict:
        from storageforge_index import access
        p = subprocess.CompletedProcess([], 0, stdout, '')
        done = {'host': 'nas', 'port': 22, 'user': 'scan', 'via': 'scan', **access._finish(p, 'pw', 'nas', 'scan', 'scan')}
        with mock.patch.object(access, 'sudo_run', return_value=done):
            return access.grant(self.db, self.conn, 'nas', 'pw')

    def assert_clean(self, note: str) -> None:
        self.assertLessEqual(len(note), 200)
        self.assertTrue(all(0x20 <= ord(c) < 0x7f for c in note), repr(note))

    def test_the_setups_reason_is_stored_and_printed_clean(self):
        from storageforge_index import scansign
        self.grant(f'SFSIGNKEY {self.ED}\nSFSIGNMLDSA0 {self.HOSTILE}\n')
        note, = [r['mldsa_note'] for r in scansign.pinned_list(self.conn)]
        self.assert_clean(note)
        self.assertIn('fake text from the host', note)
        for argv in (('access', 'signing'), ('crypto', 'inventory')):
            with self.subTest(argv):
                out = run_cli(self.db, *argv)
                self.assertIn('fake text from the host', out)
                self.assertEqual(control_chars(out), [])

    def test_the_warning_of_a_host_that_signed_with_both_before_is_clean_too(self):
        from storageforge_index import scansign
        scansign.pin(self.conn, 'nas', 22, self.ED, 'first', mldsa=pqsign.LocalSigner.from_seed(bytes(32)).public)
        res = self.grant(f'SFSIGNKEY {self.ED}\nSFSIGNMLDSA0 {self.HOSTILE}\n')
        self.assertIn('fake text from the host', res['warning'])
        self.assertEqual(control_chars(res['warning']), [])

    def test_every_writer_of_the_note_keeps_it_clean(self):
        from storageforge_index import scansign
        scansign.pin(self.conn, 'nas', 22, self.ED, 'by hand', note=self.HOSTILE)
        self.assert_clean(scansign.pinned_list(self.conn)[0]['mldsa_note'])
        scansign.note_mldsa(self.conn, 'nas', 22, 'Ed25519 alone: ' + self.HOSTILE)
        note = scansign.pinned_list(self.conn)[0]['mldsa_note']
        self.assert_clean(note)
        self.assertTrue(note.startswith(']0;owned'), note)     # the prefix the CLI says itself is still taken off

    def test_a_row_stored_before_the_fix_is_printed_escaped(self):
        from storageforge_index import scansign
        scansign.pin(self.conn, 'nas', 22, self.ED, 'by hand', note='fine')
        self.conn.execute('UPDATE scan_signers SET mldsa_note = :n', {'n': '\x1b]0;owned\x07\x1b[2Jold text\u2028more'})
        for argv in (('access', 'signing'), ('crypto', 'inventory')):
            with self.subTest(argv):
                out = run_cli(self.db, *argv)
                self.assertEqual(control_chars(out), [])
                self.assertIn('\\x1b]0;owned\\x07\\x1b[2Jold text\\u2028more', out)



class OldEnclave:
    """A key enclave as v0.6.11 answers the post-quantum handshake (enclave/src/main.rs at the tag, handshake): it reads the 4-byte
    length of the first frame, takes any length but 32 for no client, counts a bad request (five lock it down) and hangs up."""

    def __init__(self, path: Path):
        import socket
        import threading
        self.bad, self.path = 0, path
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(str(path))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        import struct
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            with conn:
                conn.settimeout(5)
                head = b''
                while len(head) < 4:
                    got = conn.recv(4 - len(head))
                    if not got:
                        break
                    head += got
                if len(head) == 4 and struct.unpack('>I', head)[0] != 32:
                    self.bad += 1

    def close(self):
        self.stop.set()
        self.thread.join(5)
        self.sock.close()


class OldEnclaveImage(unittest.TestCase):
    """pm-upgrade-4: a v0.6.11 key enclave still running after the upgrade (a separate container whose image was not replaced) hangs
    up on the post-quantum handshake. That is an error of its own kind (enclave.OLD_IMAGE_CODE), so the crypto inventory flags the
    channel with the remedy, and the start, the starter and the Keys page say to replace the image instead of 'does not answer'."""

    def setUp(self):
        from storageforge_index import enclave
        self.enclave = enclave
        self.tmp = Path(tempfile.mkdtemp(prefix='sigsmall-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.old = OldEnclave(self.tmp / 'enclave.sock')
        self.addCleanup(self.old.close)
        self.address = f'unix:{self.tmp / "enclave.sock"}'
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_ENCLAVE': self.address, 'STORAGEFORGE_ENCLAVE_RUN_DIR': str(self.tmp / 'run')})
        env.start()
        self.addCleanup(env.stop)
        (self.tmp / 'run').mkdir()
        for name in ('STORAGEFORGE_VAULT_SECRET', 'STORAGEFORGE_VAULT_SECRET_FILE', 'STORAGEFORGE_ENCLAVE_KEY', 'STORAGEFORGE_ENCLAVE_SIGNERS'):
            os.environ.pop(name, None)

    def test_the_hang_up_is_an_old_image_error(self):
        with self.assertRaises(self.enclave.EnclaveError) as got, self.enclave.Enclave(self.address, timeout=5) as e:
            e.status()
        self.assertEqual(got.exception.code, self.enclave.OLD_IMAGE_CODE)
        self.assertIn(self.enclave.OLD_IMAGE, str(got.exception))
        self.assertEqual(self.old.bad, 1, 'each probe of an old image is one bad request to it')

    def test_an_old_protocol_in_the_status_is_one_too(self):
        with mock.patch.object(self.enclave.Enclave, 'request', return_value={'ok': True, 'protocol': 3, 'state': 'locked'}):
            with self.assertRaises(self.enclave.EnclaveError) as got:
                self.enclave.Enclave(self.address).status()
        self.assertEqual(got.exception.code, self.enclave.OLD_IMAGE_CODE)

    def test_the_inventory_flags_the_channel_with_the_remedy(self):
        _, conn = migrated(self, self.tmp)
        from storageforge_index import cryptoinventory
        row = {r['id']: r for r in cryptoinventory.rows(cryptoinventory.inventory(conn))}['enclave-channel']
        self.assertEqual((row['status'], row['action']), ('needs-action', self.enclave.OLD_IMAGE), row)
        self.assertIn('from before the post-quantum channel', row['detail'])
        self.assertNotIn('did not answer', row['detail'])

    def test_an_enclave_that_is_down_is_not_called_old(self):
        _, conn = migrated(self, self.tmp)
        from storageforge_index import cryptoinventory
        with mock.patch.dict(os.environ, {'STORAGEFORGE_ENCLAVE': f'unix:{self.tmp / "nothing.sock"}'}):
            row = {r['id']: r for r in cryptoinventory.rows(cryptoinventory.inventory(conn))}['enclave-channel']
        self.assertEqual((row['status'], row['action']), ('hybrid', ''), row)
        self.assertIn('did not answer now', row['detail'])

    def test_the_start_and_the_starter_name_the_old_image(self):
        from storageforge_index import enclave_start, vault
        self.assertEqual(enclave_start.state_of(self.address), 'old-image')
        with self.assertRaises(vault.VaultLocked) as got:
            enclave_start.hand_over(None, None, bytearray(b'x' * 40), self.address)
        self.assertIn(self.enclave.OLD_IMAGE, str(got.exception))
        self.assertNotIn('does not answer', str(got.exception))
        with self.assertRaises(vault.VaultLocked) as got:              # the server's start, given no secret: it says why all the same
            enclave_start.at_server_start(None)
        self.assertIn(self.enclave.OLD_IMAGE, str(got.exception))
        before, said = self.old.bad, []
        self.assertEqual(enclave_start.starter(None, self.address, wait=30, say=said.append, pause=0.01), 1)
        self.assertEqual(len(said), 1, said)
        self.assertIn(self.enclave.OLD_IMAGE, said[0])
        self.assertNotIn('no key enclave answered', said[0])
        self.assertEqual(self.old.bad - before, 1, 'the starter stops at the first look instead of pushing the old image into lockdown')

    def test_an_old_image_is_a_locked_vault_to_its_callers(self):
        # As 'down' was before the marker: every caller that handles a locked vault (the audit chain's MAC, the unlock) handles it.
        from storageforge_index import vault
        db, conn = migrated(self, self.tmp)
        with self.assertRaises(vault.VaultLocked) as got:
            vault._asked(self.enclave.Enclave(self.address, timeout=5).status)
        self.assertIn(self.enclave.OLD_IMAGE, str(got.exception))
        log = vault.AuditLog(db, conn, vault.EnclaveMacKey(self.address))
        log.append('system', 'probe', 'ok', None, None, {})
        self.assertEqual([r[0] for r in conn.all('SELECT hash_alg FROM audit_log')], ['sha256'])
        self.assertEqual(log.head_check()['ok'], None)                  # it cannot be asked, and says so instead of raising

    def test_the_owner_can_still_sign_in(self):
        from storageforge_index import server, users
        db, conn = migrated(self, self.tmp)
        users.create(conn, 'admin', 'pw-long-enough-123!', 'admin')
        client = server.create_app(server.App(db), 's' * 48).test_client()
        r = client.post('/api/login', json={'username': 'admin', 'password': 'pw-long-enough-123!'})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(r.get_json()['username'], 'admin')
        self.assertIn('web.login', [a for (a,) in conn.all('SELECT action FROM audit_log')])

    def test_the_keys_page_names_it(self):
        from storageforge_index import enclave_vm
        with mock.patch.object(enclave_vm, 'missing', return_value=None):
            got = self.enclave.describe()
        self.assertEqual(got['label'], 'Key enclave: an image from before the post-quantum channel')
        self.assertIn(self.enclave.OLD_IMAGE, got['detail'])



@unittest.skipUnless(shutil.which('ssh-keygen') and shutil.which('sha256sum'), 'needs ssh-keygen and sha256sum')
class CiSigning(unittest.TestCase):
    """pm-inventory-9: the "Signed with the release key" step of both CI workflows signs the enclave image with the ML-DSA-87 half
    too when it is given STORAGEFORGE_RELEASE_MLDSA_KEY, and stops with a clear message when allowed_signers names an mldsa87 key and
    it is not. The step's own script is run, as the runner runs it (bash -eo pipefail), in a copy of the tree with its /tmp paths
    moved into a folder of this test, beside a python that takes pip install for done."""

    def setUp(self):
        import yaml
        self.tmp = Path(tempfile.mkdtemp(prefix='sigsmall-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        scripts = []
        for path in ('.github/workflows/ci.yml', '.forgejo/workflows/ci.yml'):
            steps = yaml.safe_load((ROOT.parent / path).read_text())['jobs']['enclave']['steps']
            step, = [st for st in steps if st.get('name') == 'Signed with the release key']
            scripts.append((step['env'], step['run']))
        self.assertEqual(scripts[0], scripts[1], 'both forges sign the same way')
        self.env_names, run = scripts[0]
        self.work = self.tmp / 'tmp'
        self.work.mkdir()
        self.script = run.replace('/tmp/', f'{self.work}/')
        self.tree = self.tmp / 'tree'
        (self.tree / 'enclave' / 'image').mkdir(parents=True)
        shutil.copy(ROOT / 'enclave' / 'image' / 'sign.sh', self.tree / 'enclave' / 'image' / 'sign.sh')
        (self.tree / 'storageforge_index').symlink_to(ROOT / 'storageforge_index')
        shim = self.tmp / 'bin'
        shim.mkdir()
        # Each program the step starts notes which of the two secrets its environment holds (${X+X} is X when X is set, even empty).
        seen = f'echo "$(basename "$0") ${{RELEASE_KEY+RELEASE_KEY}} ${{RELEASE_MLDSA_KEY+RELEASE_MLDSA_KEY}}" >> {self.tmp}/child-env\n'
        for name in ('python', 'python3'):
            (shim / name).write_text(f'#!/bin/sh\n{seen}[ "$1 $2 $3" = "-m pip install" ] && echo "$@" >> {self.tmp}/pip-calls && exit 0\n'
                                     f'exec {sys.executable} "$@"\n')
            (shim / name).chmod(0o755)
        (shim / 'ssh-keygen').write_text(f'#!/bin/sh\n{seen}exec {shutil.which("ssh-keygen")} "$@"\n')
        (shim / 'ssh-keygen').chmod(0o755)
        self.path = f'{shim}:{os.environ["PATH"]}'
        for out in ('enclave-a', 'enclave-arm64'):
            d = self.work / out
            d.mkdir()
            (d / 'vmlinux').write_text(f'a kernel for {out}')
            (d / 'SHA256SUMS').write_text(subprocess.run(['sha256sum', 'vmlinux'], cwd=d, capture_output=True, text=True).stdout)
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', '', '-f', str(self.tmp / 'release')], check=True)
        self.release_key = (self.tmp / 'release').read_text()
        self.ed_line = 'storageforge namespaces="storageforge-enclave" ' + ' '.join((self.tmp / 'release.pub').read_text().split()[:2])
        self.seed_text = pqsign.SEED_HEADER + ' ' + base64.b64encode(b'\x09' * 32).decode()
        self.pq_line = pqsign.signer_line('storageforge', 'storageforge-enclave', pqsign.LocalSigner.from_seed(b'\x09' * 32).public)

    def step(self, signers: str | None = None, **secrets):
        if signers is not None:
            (self.tree / 'enclave' / 'image' / 'allowed_signers').write_text(signers)
        env = {'PATH': self.path, 'HOME': str(self.tmp), 'RELEASE_KEY': secrets.get('key', ''), 'RELEASE_MLDSA_KEY': secrets.get('mldsa', '')}
        p = subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', self.script], cwd=self.tree, env=env,
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(sorted(x.name for x in self.work.iterdir()), ['enclave-a', 'enclave-arm64'], 'no key is left behind')
        self.assertNotIn(self.seed_text.split()[1], p.stdout + p.stderr, 'the seed is never printed')
        return p

    def sig(self, out='enclave-a') -> str:
        return (self.work / out / 'SHA256SUMS.sig').read_text()

    def test_it_reads_the_mldsa_secret(self):
        self.assertEqual(self.env_names, {'RELEASE_KEY': '${{ secrets.STORAGEFORGE_RELEASE_KEY }}',
                                          'RELEASE_MLDSA_KEY': '${{ secrets.STORAGEFORGE_RELEASE_MLDSA_KEY }}'})

    def install_steps(self):
        import yaml
        for path in ('.github/workflows/ci.yml', '.forgejo/workflows/ci.yml'):
            steps = yaml.safe_load((ROOT.parent / path).read_text())['jobs']['enclave']['steps']
            at = [st.get('name') for st in steps].index('Signed with the release key')
            yield path, steps, [st for st in steps[:at] if 'pip install' in str(st.get('run', ''))]

    def test_what_the_signing_step_imports_is_pinned_by_hash_as_wheels(self):
        # The one install before the signing step takes the hash-pinned file and wheels only, in a step that holds no secret, and
        # the signing step itself installs nothing.
        import shlex
        for path, steps, installs in self.install_steps():
            with self.subTest(path):
                self.assertEqual(len(installs), 1)
                self.assertEqual(shlex.split(installs[0]['run']), ['python', '-m', 'pip', 'install', '--quiet', '--require-hashes',
                                                                   '--only-binary=:all:', '-r', 'enclave/image/sign-requirements.txt'])
                self.assertNotIn('secrets.', json.dumps(installs[0]))
                self.assertFalse([st.get('name') for st in steps if 'secrets.' in json.dumps(st) and 'pip' in str(st.get('run', ''))])
        p = self.step(self.ed_line + '\n' + self.pq_line + '\n', key=self.release_key, mldsa=self.seed_text)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertFalse((self.tmp / 'pip-calls').exists(), 'the signing step ran pip install')

    def test_the_signing_requirements_are_the_locks_entries(self):
        # cryptography, cffi and pycparser with the lock's versions, markers and hashes, and nothing else: the two cannot drift, and
        # pip's --require-hashes takes no dependency that is not in the file.
        import re

        def entries(path):
            text = re.sub(r'\\\n', ' ', path.read_text())
            out = {}
            for line in text.splitlines():
                if line.strip() and not line.lstrip().startswith('#'):
                    spec, *hashes = [part.strip() for part in line.split('--hash=')]
                    out[re.match(r'[A-Za-z0-9_.-]+', spec)[0].lower()] = (spec, sorted(hashes))
            return out
        mine = entries(ROOT / 'enclave' / 'image' / 'sign-requirements.txt')
        lock = entries(ROOT / 'docker' / 'requirements.lock')
        self.assertEqual(sorted(mine), ['cffi', 'cryptography', 'pycparser'])
        for name, (spec, hashes) in mine.items():
            with self.subTest(name):
                self.assertTrue(hashes and all(re.fullmatch(r'sha256:[0-9a-f]{64}', h) for h in hashes), hashes)
                self.assertEqual((spec, hashes), lock[name])
        # Its header says what the pin limits, as the workflows' comment and the toolbox do: the third-party packages the step
        # imports, not everything it runs (the standard library and pqsign from the checkout are not pinned here).
        header = ' '.join(line.lstrip('# ') for line in (ROOT / 'enclave' / 'image' / 'sign-requirements.txt').read_text().splitlines()
                          if line.startswith('#'))
        self.assertIn("Besides the interpreter's standard library and storageforge_index.pqsign from the checkout, these three are the "
                      "only packages the step's Python imports.", header)
        self.assertNotIn('runs no code that was not pinned', header)

    def test_the_secrets_do_not_reach_what_signs(self):
        # Once the key files are written the step unsets both secrets: sign.sh's ssh-keygen and Python get the files they sign with
        # and nothing else, so what they import cannot read the secrets from their environment.
        p = self.step(self.ed_line + '\n' + self.pq_line + '\n', key=self.release_key, mldsa=self.seed_text)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        seen = (self.tmp / 'child-env').read_text().splitlines()
        self.assertEqual(sorted({line.split()[0] for line in seen}), ['python3', 'ssh-keygen'], seen)
        self.assertEqual([line for line in seen if 'RELEASE' in line], [])
        self.assertIn(pqsign.BEGIN, self.sig())

    def test_no_key_signs_nothing(self):
        p = self.step()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('not signed', p.stdout)
        self.assertFalse((self.work / 'enclave-a' / 'SHA256SUMS.sig').exists())

    def test_ed25519_alone_where_no_mldsa87_line_is_pinned(self):
        p = self.step(f'{self.ed_line}\n', key=self.release_key)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertNotIn(pqsign.BEGIN, self.sig())

    def test_both_halves_with_the_mldsa_secret_and_the_verify_takes_them(self):
        p = self.step(f'{self.ed_line}\n{self.pq_line}\n', key=self.release_key, mldsa=self.seed_text)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        for out in ('enclave-a', 'enclave-arm64'):
            self.assertIn(pqsign.BEGIN, self.sig(out))
            data = (self.work / out / 'SHA256SUMS').read_bytes()
            self.assertEqual(pqsign.verify_mldsa(data, self.sig(out), f'{self.ed_line}\n{self.pq_line}\n', 'storageforge-enclave'), 'storageforge')
        self.assertIn('signed by storageforge, and every file is the one that was signed', p.stdout)

    def test_an_mldsa87_line_without_the_secret_stops_with_what_to_do(self):
        p = self.step(f'{self.ed_line}\n{self.pq_line}\n', key=self.release_key)
        self.assertEqual(p.returncode, 1)
        self.assertIn('no STORAGEFORGE_RELEASE_MLDSA_KEY', p.stdout)
        self.assertIn('in both forges', p.stdout)
        self.assertFalse((self.work / 'enclave-a' / 'SHA256SUMS.sig').exists(), 'nothing is signed')
        # a comment that names mldsa87 is not such a line
        p = self.step(f'# the mldsa87 line goes here once CI has its seed\n{self.ed_line}\n', key=self.release_key)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_the_inventory_says_to_give_ci_the_seed_first(self):
        from storageforge_index import cryptoinventory
        _, conn = migrated(self, self.tmp)
        signers = self.tmp / 'allowed_signers'
        signers.write_text(f'{self.ed_line}\n')
        with mock.patch.dict(os.environ, {'STORAGEFORGE_ENCLAVE_SIGNERS': str(signers), 'STORAGEFORGE_ENCLAVE': ''}):
            row = {r['id']: r for r in cryptoinventory.rows(cryptoinventory.inventory(conn))}['release-signers-enclave']
        self.assertEqual(row['status'], 'needs-action')
        self.assertIn('pqsign keygen', row['action'])
        self.assertIn('STORAGEFORGE_RELEASE_MLDSA_KEY', row['action'])
        self.assertLess(row['action'].index('STORAGEFORGE_RELEASE_MLDSA_KEY'), row['action'].index('enclave/image/allowed_signers'))


    def test_the_security_page_row_says_to_give_ci_the_seed_first_too(self):
        # integ#4: security.md's needs-action row for the release signers gives the order the inventory and the toolbox give: the
        # seed into CI's secrets before the mldsa87 line goes into the enclave's signers, with a link to the owner's steps that resolves.
        import re
        doc = (ROOT.parent / 'docs' / 'security.md').read_text()
        row, = [line for line in doc.splitlines() if line.startswith('| Release signers (')]
        seed = row.index('STORAGEFORGE_RELEASE_MLDSA_KEY')
        self.assertIn('both forges', row)
        for later in ('`enclave/image/allowed_signers`', 'STORAGEFORGE_ENCLAVE_SIGNERS', 'printed `mldsa87` line'):
            self.assertLess(seed, row.index(later), later)
        link = re.search(r'\(toolbox\.md#([a-z0-9-]+)\)', row)
        self.assertIsNotNone(link, row)
        slugs = {re.sub(r'[^a-z0-9 -]', '', h.lower()).replace(' ', '-')
                 for h in re.findall(r'^#+ (.+)$', (ROOT.parent / 'docs' / 'toolbox.md').read_text(), re.M)}
        self.assertIn(link[1], slugs)

    def test_the_toolbox_step_says_what_to_add_and_what_the_pin_limits(self):
        # The owner's step tells them to add the seed by name (no "it" that a sentence in between makes read as something else), and
        # what it says of the pin is true: it limits the packages the step's Python imports, beside the standard library and pqsign.
        import re
        doc = (ROOT.parent / 'docs' / 'toolbox.md').read_text()
        step, = [line for line in doc.splitlines() if line.startswith('2. **Give CI the seed first**')]
        sentences = re.split(r'(?<=[.;])\s+(?=[A-Z`])', step)
        add, = [x for x in sentences if 'secrets in both forges' in x]
        self.assertTrue(add.startswith('Add the seed to '), add)
        pin, = [x for x in sentences if 'pycparser' in x]
        for named in ('standard library', '`storageforge_index.pqsign`', 'cryptography, cffi and pycparser', '`docker/requirements.lock`',
                      '`enclave/image/sign-requirements.txt`'):
            self.assertIn(named, pin)


@unittest.skipUnless(shutil.which('ssh-keygen'), 'needs ssh-keygen')
class SignerNoteReadsLines(unittest.TestCase):
    """sigsmall#3: the note verify-evidence prints beside the Ed25519 fingerprint counts the SSH keys the signers allow for
    storageforge-evidence, reading each line's options as ssh-keygen does. Each line is given to the real ssh-keygen (10.6p2 here)
    with a signature its key made, and the note's reader must take exactly the lines ssh-keygen takes."""

    NS = 'storageforge-evidence'

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix='sigsmall-note-'))
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(cls.tmp / 'k')], check=True)
        cls.pub = ' '.join((cls.tmp / 'k.pub').read_text().split()[:2])
        (cls.tmp / 'm').write_bytes(b'evidence')
        subprocess.run(['ssh-keygen', '-q', '-Y', 'sign', '-f', str(cls.tmp / 'k'), '-n', cls.NS, str(cls.tmp / 'm')], check=True,
                       capture_output=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def ssh_keygen_takes(self, line: str) -> bool:
        (self.tmp / 'signers').write_text(line + '\n')
        with open(self.tmp / 'm', 'rb') as m:
            return subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', str(self.tmp / 'signers'), '-I', 'p', '-n', self.NS,
                                   '-s', str(self.tmp / 'm.sig')], stdin=m, capture_output=True).returncode == 0

    def test_the_note_takes_the_lines_ssh_keygen_takes(self):
        long = 'x' * 1100
        cases = ('', 'namespaces="storageforge-evidence"', 'NAMESPACES="storageforge-evidence"', 'namespaces="Storageforge-evidence"',
                 'namespaces="storageforge-*"', 'namespaces="storageforge-?vidence"', 'namespaces="*,!storageforge-evidence"',
                 'namespaces="!storageforge-evidence,*"', 'namespaces=""', 'namespaces=","', 'namespaces="!"',
                 'namespaces="storageforge-deploy,storageforge-evidence,"', 'namespaces=",storageforge-evidence"',
                 f'namespaces="{long},storageforge-evidence"', f'namespaces="storageforge-evidence,{long}"',
                 f'namespaces="{"x" * 1022},storageforge-evidence"', f'namespaces="{"x" * 1023},storageforge-evidence"',
                 f'namespaces="!{"x" * 1023},storageforge-evidence"', f'namespaces="{"*" * 40}X"', f'namespaces="{"*" * 40}e"',
                 'namespaces="*e*v*i*d*e*n*c*e"', 'namespaces="a\\"b,storageforge-evidence"', 'namespaces="storageforge-evidence\\""',
                 '"namespaces=storageforge-evidence"', 'namespaces=storageforge-evidence', 'namespaces="storageforge-evidence",',
                 'namespaces="storageforge-evidence"x', 'namespaces="storageforge-evidence",namespaces="storageforge-evidence"',
                 'namespaces="storageforge-evidence",bogus="x"', 'no-cert-authority', 'cert-authorityx',
                 'valid-before="20200101"', 'valid-before="20991231"', 'valid-after="20991231"', 'valid-after="20200101"',
                 'valid-after="20200101Z",valid-before="20991231UTC"', 'VALID-BEFORE="209912312359"', 'valid-before="20991231235959z"',
                 'valid-before="2020"', 'valid-before="0"', 'valid-after="20300101",valid-before="20250101"',
                 'valid-before="20991231",valid-before="20991231"', 'namespaces="storageforge-evidence",valid-after="20200101"',
                 # An empty option, at the start or between two commas, is passed over; a lone comma or one at the end is refused.
                 ',namespaces="storageforge-evidence"', 'namespaces="storageforge-evidence",,valid-before="20991231"',
                 ',,valid-after="20200101"', ',namespaces="storageforge-*,*,"', ',,namespaces="storageforge-deploy"', ',', ',,',
                 'namespaces="storageforge-evidence",,', ',bogus',
                 # A time before the epoch wraps round in sshsigopt_parse's unsigned field: a valid-before then never expires,
                 # and a valid-after is never reached.
                 ',valid-before="19690101"', 'valid-before="00000101"', 'valid-after="19690101"', 'valid-after="00000101"',
                 'valid-after="19690101",valid-before="20991231"', 'valid-after="20200101",valid-before="19690101"')
        for options in cases:
            line = f'p {options} {self.pub}'.replace('  ', ' ')
            with self.subTest(options[:80]):
                started = time.monotonic()
                counted = bool(pqsign._ssh_keys_for(line, self.NS))
                self.assertLess(time.monotonic() - started, 1)
                self.assertEqual(counted, self.ssh_keygen_takes(line), line[:200])

    def test_the_note_takes_the_keys_ssh_keygen_takes(self):
        # The key itself is read as ssh-keygen reads it (sshkey_read): a blob that holds only the key type, a key cut short or one
        # with bytes after it is no key, right after the principals or after options. Each line goes before the line of the key
        # that signed, under the same principal, and ssh-keygen says ':1: invalid key' exactly when it did not read a key there.
        kind, body = self.pub.split()
        blob = base64.b64decode(body)
        ssh = lambda raw: base64.b64encode(raw).decode()  # noqa: E731
        other = ssh(blob[:19] + b'\x07' * 32)
        bodies = (('the key type alone', ssh(blob[:15]), False), ('a key cut short', ssh(blob[:-1]), False),
                  ('a key with a byte after it', ssh(blob + b'\0'), False), ('a key with a string after it', ssh(blob + b'\0' * 4), False),
                  ('another key', other, True), ('the key unpadded', other.rstrip('='), True), ('not base64', 'AAAA!AAA', False),
                  ('the type of another key', ssh(b'\0\0\0\x13ecdsa-sha2-nistp256' + blob[15:]), False))
        for name, b64, takes in bodies:
            for options in ('', ' namespaces="storageforge-evidence"', ' ,namespaces="storageforge-evidence"'):
                line = f'p{options} {kind} {b64}'
                with self.subTest(name, options=options):
                    (self.tmp / 'signers').write_text(f'{line}\np {self.pub}\n')
                    with open(self.tmp / 'm', 'rb') as m:
                        p = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', str(self.tmp / 'signers'), '-I', 'p', '-n', self.NS,
                                            '-s', str(self.tmp / 'm.sig')], stdin=m, capture_output=True, text=True)
                    self.assertEqual(p.returncode, 0, p.stderr)
                    self.assertEqual(':1: invalid key' not in p.stderr, takes, p.stderr)
                    self.assertEqual(len(pqsign._ssh_keys_for(line, self.NS)), int(takes), line)
                    # With the key that signed: one key, or two when this line's is another.
                    self.assertEqual(len(pqsign._ssh_keys_for(f'{line}\np {self.pub}', self.NS)), 1 + (takes and b64 != body))

    def test_a_cert_authority_is_counted_with_the_options_it_takes(self):
        # A certificate authority line vouches for any key it certifies, so the note counts it as a key that can sign for the
        # namespace; its options are read as for any other line.
        for options, counted in (('cert-authority', 1), ('CERT-AUTHORITY,namespaces="storageforge-evidence"', 1),
                                 ('cert-authority,namespaces="storageforge-deploy"', 0), ('cert-authority,bogus', 0)):
            with self.subTest(options):
                self.assertEqual(len(pqsign._ssh_keys_for(f'p {options} {self.pub}', self.NS)), counted)

    def test_a_long_list_is_read_in_linear_time(self):
        started = time.monotonic()
        self.assertEqual(pqsign._ssh_keys_for(f'p namespaces="{",".join(["*" * 30 + "X"] * 200000)}" {self.pub}', self.NS), set())
        self.assertLess(time.monotonic() - started, 10)


@unittest.skipUnless(shutil.which('ssh-keygen'), 'needs ssh-keygen')
class EvidenceRecipe(unittest.TestCase):
    """pm-inventory-10: the verify recipe the evidence export hands out works as written, on the file the Security page saves:
    `pqsign verify-evidence FILE`, and by hand with jq (jq -j for the document, whose exact bytes are signed). A real vault, the deploy
    key made as the first deploy setup makes it, and the twin made by the first export."""

    def setUp(self):
        import dbfactory
        from storageforge_index import deploy, vault
        self.tmp = Path(tempfile.mkdtemp(prefix='sigsmall-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': wpq.SECRET.decode(), 'STORAGEFORGE_DATA_DIR': str(self.tmp / 'data')})
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop('STORAGEFORGE_ENCLAVE', None)
        self.db = dbfactory.make(self, self.tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        vault.Vault(self.db, self.conn, wpq.SECRET).init()
        self.deploy = deploy

    def export(self) -> dict:
        """The export as the Security page saves it: the route's answer, JSON.stringify(r, null, 1)."""
        from storageforge_index import secplus
        with vault_unlocked(self) as v:
            self.deploy.ensure_keys(v)
        r = secplus.evidence(self.db, self.conn, None, None, None, 'auditor')
        (self.tmp / secplus.EVIDENCE_FILE).write_text(json.dumps(r, indent=1))
        return r

    def run_sh(self, line: str) -> subprocess.CompletedProcess:
        # The timeout turns a hang on a hostile file into a failure rather than a run that never ends.
        line = line.replace('python -m', f'{sys.executable} -m', 1)
        return subprocess.run(['sh', '-c', line], cwd=self.tmp, capture_output=True, text=True, env={**os.environ, 'PYTHONPATH': str(ROOT)},
                              timeout=60)

    def test_an_install_with_no_deploy_key_cannot_export_and_says_why(self):
        from storageforge_index import deploy, secplus
        with self.assertRaisesRegex(deploy.DeployError, 'set up deploy access on a host first'):
            secplus.evidence(self.db, self.conn, None, None, None, 'auditor')

    def test_verify_evidence_reads_the_saved_file_as_it_is(self):
        from storageforge_index import secplus
        r = self.export()
        command = secplus.EVIDENCE_VERIFY.split('   (')[0]
        p = self.run_sh(command)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('Ed25519 and ML-DSA-87', p.stdout)
        self.assertIn(r['mldsa87_fingerprint'], p.stdout)
        fp = subprocess.run(['ssh-keygen', '-l', '-f', '/dev/stdin'], input=r['public_key'], capture_output=True, text=True).stdout.split()[1]
        self.assertIn(fp, p.stdout)
        path = self.tmp / secplus.EVIDENCE_FILE
        for name, change in (('a changed document', lambda d: {**d, 'document': d['document'].replace('auditor', 'auditer')}),
                             ('a newline after the document', lambda d: {**d, 'document': d['document'] + '\n'}),
                             ('the Ed25519 half alone', lambda d: {**d, 'signature': d['signature'][:d['signature'].index(pqsign.BEGIN)]}),
                             ('no ML-DSA-87 signer', lambda d: {**d, 'signers': d['signers'].replace(d['signer_mldsa87'] + '\n', ''),
                                                                'signature': d['signature'][:d['signature'].index(pqsign.BEGIN)]}),
                             ('not an export', lambda d: ['nothing'])):
            with self.subTest(name):
                path.write_text(json.dumps(change(r)))
                p = self.run_sh(command)
                self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                self.assertIn('refused', p.stderr)
        # against signers the auditor trusts instead of those in the file
        path.write_text(json.dumps(r))
        other = pqsign.signer_line('storageforge', ['storageforge-evidence'], pqsign.LocalSigner.from_seed(bytes(32)).public)
        (self.tmp / 'trusted').write_text(r['signers'].replace(r['signer_mldsa87'], other))
        p = self.run_sh(f'{command} --signers trusted')
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn('not among the signers', p.stderr)

    def verify_saved(self, r=None, extra: str = '') -> subprocess.CompletedProcess:
        from storageforge_index import secplus
        if r is not None:
            (self.tmp / secplus.EVIDENCE_FILE).write_text(json.dumps(r))
        return self.run_sh(f'{secplus.EVIDENCE_VERIFY.split("   (")[0]} {extra}')

    def test_a_large_export_verifies(self):
        # An export has no size limit, and the page escapes it once more: one far above the 4 MiB once read is checked whole.
        from storageforge_index import secplus
        now = int(time.time())
        with self.conn.tx():
            for i in range(2200):
                self.conn.execute('INSERT INTO security_events (uuid, host, kind, severity, occurred_at, received_at, via, summary) '
                                  "VALUES (:u, 'nas', 'fim', 'warn', :o, :o, 'agent', :m)",
                                  {'u': f'00000000-0000-4000-8000-{i:012d}', 'o': now - 1000 - i, 'm': 'a file changed: "' + 'x' * 2500 + '"'})
        r = self.export()
        self.assertGreater((self.tmp / secplus.EVIDENCE_FILE).stat().st_size, 5 << 20)
        p = self.verify_saved()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(r['mldsa87_fingerprint'], p.stdout)

    def test_a_malformed_export_is_refused_not_a_traceback(self):
        r = self.export()
        cases = (('a lone surrogate in the document', {**r, 'document': r['document'] + '\ud800'}),
                 ('a lone surrogate in the signature', {**r, 'signature': r['signature'] + '\udfff'}),
                 ('a lone surrogate in the signers', {**r, 'signers': r['signers'] + '\ud800'}))
        for name, export in cases:
            with self.subTest(name):
                p = self.verify_saved(export)
                self.assertNotIn('Traceback', p.stderr)
                self.assertTrue(p.stderr.startswith('refused: '), p.stderr)
                self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        # JSON nested deeper than Python's stack, alone or inside the document: json.loads raises RecursionError, which is refused too.
        from storageforge_index import secplus
        path = self.tmp / secplus.EVIDENCE_FILE
        deep = '[' * 200000 + ']' * 200000
        for name, body in (('deep nesting', deep), ('deep nesting in the document', f'{{"document":{deep},"signature":"x","signers":"y"}}')):
            with self.subTest(name):
                path.write_text(body)
                p = self.verify_saved()
                self.assertNotIn('Traceback', p.stderr)
                self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                self.assertTrue(p.stderr.startswith('refused: ') and 'is not a StorageForge evidence export' in p.stderr, p.stderr)
        # An extra SSH line whose key is not base64, after the real one: the grammar and ssh-keygen take the file, as pqsign verify
        # does, so it verifies; what is printed is the key that signed, read from the signature, and the note leaves the line out, as
        # ssh-keygen reads no key from it.
        with self.subTest('an SSH line whose key is not base64'):
            p = self.verify_saved({**r, 'signers': r['signers'] + 'x namespaces="storageforge-evidence" ssh-ed25519 AAAAA\n'})
            self.assertNotIn('Traceback', p.stderr)
            self.assertEqual(p.returncode, 0, p.stderr)
            fp = subprocess.run(['ssh-keygen', '-l', '-f', '/dev/stdin'], input=r['public_key'], capture_output=True, text=True).stdout.split()[1]
            self.assertIn(f'Ed25519 {fp}; ML-DSA-87 ', p.stdout)

    def test_a_file_saved_again_with_a_byte_order_mark_verifies(self):
        # A Windows editor that saves the export again puts a UTF-8 BOM before the JSON: outside the document, so it changes no
        # signed byte, and the file verifies as it did.
        from storageforge_index import secplus
        r = self.export()
        (self.tmp / secplus.EVIDENCE_FILE).write_bytes(b'\xef\xbb\xbf' + json.dumps(r, indent=1).encode())
        p = self.verify_saved()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('Ed25519 and ML-DSA-87. Keys: Ed25519 ', p.stdout)
        self.assertIn(r['mldsa87_fingerprint'], p.stdout)

    def test_the_note_counts_distinct_keys_for_the_evidence_namespace(self):
        # The note beside the fingerprint counts the SSH keys the signers allow for storageforge-evidence, each once: the same key
        # listed twice, or listed once more for another namespace only, is still one key, so the genuine signer is named alone.
        r = self.export()
        pub, real = r['public_key'], r['signers'].split('\n')[0]
        raw = b'\0\0\0\x0bssh-ed25519\0\0\0\x20' + b'\x07' * 32
        wire = lambda blob: base64.b64encode(blob).decode()  # noqa: E731
        other = 'ssh-ed25519 ' + wire(raw)
        cases = (('the same line twice', real + '\n', None),
                 ('the same key again for another namespace', f'storageforge namespaces="storageforge-deploy" {pub}\n', None),
                 ('the same key again under another principal', f'auditor namespaces="storageforge-evidence" {pub}\n', None),
                 ('another key for another namespace only', f'x namespaces="storageforge-deploy,!storageforge-evidence" {other}\n', None),
                 ('another key that a ! pattern excludes', f'x namespaces="storageforge-*,!storageforge-evidence" {other}\n', None),
                 ('another key for storageforge-evidence', f'x namespaces="storageforge-evidence" {other}\n', 2),
                 ('another key a pattern takes', f'x namespaces="storageforge-ev*" {other}\n', 2),
                 ('another key with no namespaces option (every namespace)', f'x {other}\n', 2),
                 # Lines ssh-keygen refuses or that it would not take for the namespace now are not counted (see SignerNoteReadsLines).
                 ('another key under an option ssh-keygen refuses', f'x "namespaces=storageforge-deploy" {other}\n', None),
                 ('another key whose valid-before has passed', f'x valid-before="20200101" {other}\n', None),
                 ('another key whose list has a subpattern of 1023 characters', f'x namespaces="{"x" * 1100},storageforge-evidence" {other}\n', None),
                 ('another key behind an escaped quote', f'x namespaces="a\\"b,storageforge-evidence" {other}\n', 2),
                 ('another key behind an empty option', f'x ,namespaces="storageforge-evidence",,valid-after="20200101" {other}\n', 2),
                 ('another key whose valid-before is before 1970 (it never expires)', f'x valid-before="19690101" {other}\n', 2),
                 ('another key whose valid-after is before 1970 (it is never reached)', f'x valid-after="19690101" {other}\n', None),
                 # A key ssh-keygen does not read ('invalid key'): the blob holds the key type alone, or the key cut short, or
                 # bytes after it.
                 ('the key type alone', f'x namespaces="storageforge-evidence" ssh-ed25519 {wire(raw[:15])}\n', None),
                 ('another key cut short', f'x ssh-ed25519 {wire(raw[:-1])}\n', None),
                 ('another key with bytes after it', f'x ssh-ed25519 {wire(raw + bytes(4))}\n', None))
        fp = subprocess.run(['ssh-keygen', '-l', '-f', '/dev/stdin'], input=pub, capture_output=True, text=True).stdout.split()[1]
        for name, extra, count in cases:
            with self.subTest(name):
                p = self.verify_saved({**r, 'signers': r['signers'] + extra})
                self.assertEqual(p.returncode, 0, p.stderr)
                if count is None:
                    self.assertIn(f'Ed25519 {fp}; ML-DSA-87 ', p.stdout)
                    self.assertNotIn('the signers carry', p.stdout)
                else:
                    self.assertIn(f'Ed25519 {fp} (the signers carry {count} SSH keys for storageforge-evidence; this is the one that signed)', p.stdout)
        # A namespaces pattern built to make a backtracking matcher take exponential time, from whoever edited the export: it is
        # read in linear time, takes nothing, and the export verifies at once (a regex took minutes for 40 stars).
        for stars in (40, 100000):
            with self.subTest('a pathological pattern', stars=stars):
                started = time.monotonic()
                p = self.verify_saved({**r, 'signers': r['signers'] + f'x namespaces="{"*" * stars}X" {other}\n'})
                self.assertLess(time.monotonic() - started, 20)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertIn(f'Ed25519 {fp}; ML-DSA-87 ', p.stdout)

    def test_the_key_named_is_the_one_that_signed(self):
        # A forged export whose signers list the forger's key beside the real deploy key: the fingerprint printed is the forger's,
        # read from the signature, so an auditor comparing it with Keys → Vault sees no match.
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
        r = self.export()
        forger, forger_pq = ed25519.Ed25519PrivateKey.generate(), pqsign.LocalSigner.from_seed(b'\x05' * 32)
        doc = r['document'].replace('auditor', 'forger!')
        sig = self.deploy.sshsig(forger, doc.encode(), 'storageforge-evidence') + pqsign.sign(forger_pq, 'storageforge-evidence', doc.encode())
        pub = forger.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        signers = (f'storageforge namespaces="storageforge-evidence" {pub}\n' + r['signers'].split('\n')[0] + '\n'
                   + pqsign.signer_line('storageforge', ['storageforge-evidence'], forger_pq.public) + '\n')
        p = self.verify_saved({**r, 'document': doc, 'signature': sig, 'signers': signers})
        self.assertEqual(p.returncode, 0, p.stderr)              # it is signed: by keys the auditor must not trust
        fp = lambda key: subprocess.run(['ssh-keygen', '-l', '-f', '/dev/stdin'], input=key, capture_output=True, text=True).stdout.split()[1]  # noqa: E731
        self.assertNotIn(fp(r['public_key']), p.stdout)
        self.assertIn(f'Ed25519 {fp(pub)}', p.stdout)
        self.assertIn('the signers carry 2 SSH keys for storageforge-evidence; this is the one that signed', p.stdout)
        self.assertIn(pqsign.fingerprint(forger_pq.public), p.stdout)
        p = self.verify_saved(r)                                    # the genuine export names its one key and says nothing more
        self.assertIn(f'Ed25519 {fp(r["public_key"])};', p.stdout)

    def test_a_host_export_names_the_file_it_is_saved_as(self):
        from storageforge_index import secplus
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port) VALUES ('nas', '10.0.0.3', 22)")
        with vault_unlocked(self) as v:
            self.deploy.ensure_keys(v)
        r = secplus.evidence(self.db, self.conn, 'nas', None, None, 'auditor')
        (self.tmp / 'storageforge-evidence-nas.json').write_text(json.dumps(r, indent=1))     # the name securitymore.js saves it under
        self.assertNotIn(secplus.EVIDENCE_FILE + ' ', r['verify'])
        p = self.run_sh(r['verify'].split('   (')[0])
        self.assertEqual(p.returncode, 0, p.stderr)
        if shutil.which('jq'):
            for line in secplus.evidence_by_hand('storageforge-evidence-nas.json'):
                self.assertIn(line, r['verify'])
                p = self.run_sh(line)
                self.assertEqual(p.returncode, 0, f'{line}: {p.stdout}{p.stderr}')

    @unittest.skipUnless(shutil.which('jq'), 'needs jq')
    def test_the_recipe_by_hand_works_as_written_with_jq(self):
        from storageforge_index import secplus
        self.export()
        self.assertIn('; '.join(secplus.EVIDENCE_BY_HAND), secplus.EVIDENCE_VERIFY)
        for line in secplus.EVIDENCE_BY_HAND:
            p = self.run_sh(line)
            self.assertEqual(p.returncode, 0, f'{line}: {p.stdout}{p.stderr}')
        self.assertIn('Ed25519 and ML-DSA-87', p.stdout)
        # jq -r, the usual way, adds a newline the signature does not cover: the recipe says jq -j for that reason
        self.run_sh(secplus.EVIDENCE_BY_HAND[0].replace('jq -j', 'jq -r'))
        self.assertEqual(self.run_sh(secplus.EVIDENCE_BY_HAND[-1]).returncode, 1)


@contextlib.contextmanager
def vault_unlocked(case):
    from storageforge_index import vault
    with vault.Vault(case.db, case.conn).unlock() as v:
        yield v


if __name__ == '__main__':
    unittest.main()
