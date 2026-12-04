"""Hybrid signatures on scan payloads (fix package fixscan, finding downgrade-9): a host whose openssl is 3.5 or later signs every scan
payload with its Ed25519 scan key and its ML-DSA-87 key together, in the SFSIG-MLDSA87 v1 format, and once the controller pinned the
ML-DSA-87 key it takes nothing without both.

What is real here: the scan wrapper (scansign.WRAP with pqsign.BASH_SIGN) run by sh on this machine, as test_scansign runs it, with the
real ssh-keygen and the real openssl (4.1.1 here) making the keys and the signatures; the setup's key step (access.MLDSA_SETUP); the
signature checked by Python's cryptography, by openssl pkeyutl and by the agent's Rust verifier (the sigcheck example, with ml-dsa).
A stand-in openssl that knows no ML-DSA plays a host whose openssl is older than 3.5."""
import base64
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dbfactory  # noqa: E402
from storageforge_index import access, cryptoinventory, pqsign, scansign  # noqa: E402
from storageforge_index.scansign import BadSignature, Signing  # noqa: E402
from test_scansign import Here  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
OPENSSL = shutil.which('openssl')
HAVE_SIGN = shutil.which('ssh-keygen') and subprocess.run(['ssh-keygen', '-Y', 'sign'], capture_output=True).returncode != 127
HAVE_MLDSA = bool(OPENSSL) and 'ML-DSA-87' in subprocess.run([OPENSSL, 'list', '-signature-algorithms'], capture_output=True, text=True).stdout
NEEDS = unittest.skipUnless(HAVE_SIGN and HAVE_MLDSA, 'needs ssh-keygen -Y sign and an openssl with ML-DSA-87 (3.5 or later)')
SIGCHECK = None


def stand_in_openssl(d: Path) -> Path:
    """An openssl older than 3.5: it lists no ML-DSA and refuses to make or use such a key; everything else is the real one."""
    p = d / 'openssl'
    p.write_text('#!/bin/sh\n'
                 'case "$1" in\n'
                 '  list) echo "  { 1.3.101.112, ED25519 } @ default"; echo "  RSA @ default"; exit 0 ;;\n'
                 '  genpkey|pkeyutl) echo "unknown algorithm" >&2; exit 1 ;;\n'
                 'esac\n'
                 f'exec {OPENSSL} "$@"\n')
    p.chmod(0o755)
    return p


def mldsa_key(path: Path) -> bytes:
    """An ML-DSA-87 key made by openssl, as the setup makes it; its raw public half, read back by cryptography from the DER."""
    subprocess.run([OPENSSL, 'genpkey', '-algorithm', 'ML-DSA-87', '-out', str(path)], check=True, capture_output=True)
    der = subprocess.run([OPENSSL, 'pkey', '-in', str(path), '-pubout', '-outform', 'DER'], check=True, capture_output=True).stdout
    return serialization.load_der_public_key(der).public_bytes_raw()


def sigcheck():
    """The agent's verifier as a program (agent/examples/sigcheck.rs), built once. None where there is no cargo."""
    global SIGCHECK
    if SIGCHECK is None and shutil.which('cargo'):
        p = subprocess.run(['cargo', 'build', '--quiet', '--locked', '--offline', '-j', '4', '-p', 'storageforge-agent', '--example', 'sigcheck'],
                           cwd=ROOT, capture_output=True, text=True)
        out = ROOT / 'target' / 'debug' / 'examples' / 'sigcheck'
        if p.returncode or not out.exists():
            raise AssertionError(f'cargo is here and sigcheck does not build:\n{p.stderr[-2000:]}')
        SIGCHECK = out
    return SIGCHECK


class Keys(unittest.TestCase):
    """A host's two scan keys in a temporary folder, and a way to run a scan command through the real wrapper and keep what it sent."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-fixscan-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.key = self.tmp / 'scan-sign'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(self.key)], check=True)
        self.pub = ' '.join(self.key.with_suffix('.pub').read_text().split()[:2])
        self.pq = self.tmp / 'scan-sign-mldsa87'
        self.pq_raw = mldsa_key(self.pq)
        self.other_pq = self.tmp / 'other-mldsa87'
        self.other_raw = mldsa_key(self.other_pq)
        (self.tmp / 'old').mkdir()
        self.old_openssl = stand_in_openssl(self.tmp / 'old')

    def signing(self, **kw) -> Signing:
        kw.setdefault('key_paths', [str(self.key)])
        kw.setdefault('mldsa_key', str(self.pq))
        return Signing([], **kw)

    def run_kept(self, s: Signing, cmd: str = 'printf "payload\\n"'):
        """Runs cmd signed, and returns (output, nonce, digest, the signature line) so a test can change what came back."""
        t = Here('box')
        t.signing = s
        kept = {}
        real = s.check

        def keep(nonce, digest, tail, what='x'):
            kept.update(nonce=nonce, digest=digest, mark=[line for line in tail if line.startswith('SFSIG')][-1])
            return real(nonce, digest, tail, what)
        s.check = keep
        try:
            out = t.run(cmd)
        finally:
            s.check = real
        return out, kept['nonce'], kept['digest'], kept['mark']

    @staticmethod
    def text_of(mark: str) -> str:
        return base64.b64decode(mark.split(' ')[2]).decode()

    @staticmethod
    def mark_of(digest: str, text: str, why: str = '') -> str:
        return f'SFSIG1 {digest} {base64.b64encode(text.encode()).decode()}' + (f' {why}' if why else '')


@NEEDS
class HostSignsBoth(Keys):
    def test_a_hybrid_payload_from_the_pinned_keys_is_used(self):
        s = self.signing(pinned=self.pub, mldsa=self.pq_raw)
        out, nonce, digest, mark = self.run_kept(s)
        self.assertEqual(out, 'payload\n')
        self.assertEqual((s.signed, s.hybrid, s.summary()['hybrid']), (1, 1, 1))
        self.assertIn(scansign.MLDSA_TAG + pqsign.fingerprint(self.pq_raw), s.summary()['keys'], 'the scan says it was signed by both keys')
        text = self.text_of(mark)
        parts = pqsign.split(text)
        self.assertEqual((parts.ssh_count, len(parts.blocks), parts.broken), (1, 1, False))
        ns, public, sig = pqsign.decode_block(parts.blocks[0])
        self.assertEqual((ns, public, len(sig)), (scansign.NAMESPACE, self.pq_raw, pqsign.SIGNATURE_LEN))
        self.assertTrue(all(len(line) <= 70 for line in text.splitlines()))

    def test_the_signature_verifies_with_cryptography_and_openssl_over_m_prime(self):
        s = self.signing(pinned=self.pub, mldsa=self.pq_raw)
        _, nonce, digest, mark = self.run_kept(s)
        _, public, sig = pqsign.decode_block(pqsign.split(self.text_of(mark)).blocks[0])
        m = pqsign.message(scansign.NAMESPACE, scansign.message(nonce, digest))
        self.assertEqual(m[:24], b'STORAGEFORGE-MLDSA87-V1\x00')
        mldsa.MLDSA87PublicKey.from_public_bytes(public).verify(sig, m)              # pure, empty context: raises if not
        (self.tmp / 'mp').write_bytes(m)
        (self.tmp / 'sig').write_bytes(sig)
        (self.tmp / 'pub.der').write_bytes(pqsign.spki_der(public))
        ok = subprocess.run([OPENSSL, 'pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', str(self.tmp / 'pub.der'), '-rawin',
                             '-in', str(self.tmp / 'mp'), '-sigfile', str(self.tmp / 'sig')], capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        two = self.text_of(self.run_kept(self.signing(pinned=self.pub, mldsa=self.pq_raw))[3])
        self.assertNotEqual(pqsign.split(two).blocks[0], pqsign.split(self.text_of(mark)).blocks[0], 'a new nonce, a new signature')

    def test_the_whole_text_verifies_with_pqsign_verify_against_a_signers_file(self):
        s = self.signing(pinned=self.pub, mldsa=self.pq_raw)
        _, nonce, digest, mark = self.run_kept(s)
        signers = (f'scan namespaces="{scansign.NAMESPACE}" {self.pub}\n'
                   + pqsign.signer_line('scan', scansign.NAMESPACE, self.pq_raw) + '\n')
        data = scansign.message(nonce, digest)
        self.assertEqual(pqsign.verify(data, self.text_of(mark), signers, scansign.NAMESPACE), 'scan')
        with self.assertRaises(pqsign.PQSignError):
            pqsign.verify(data + b'x', self.text_of(mark), signers, scansign.NAMESPACE)

    def test_the_first_hybrid_signature_pins_the_mldsa_key_beside_the_pinned_ed25519_one(self):
        got = []
        s = self.signing(pinned=self.pub, pin_mldsa=got.append)
        self.run_kept(s)
        self.assertEqual(got, [self.pq_raw])
        self.assertEqual(s.mldsa, self.pq_raw)
        self.run_kept(s)
        self.assertEqual(got, [self.pq_raw], 'pinned once')
        s.mldsa_key = str(self.other_pq)                                           # and from then on it is the key
        with self.assertRaisesRegex(BadSignature, 'not among the signers'):
            self.run_kept(s)

    def test_a_fresh_host_has_both_keys_pinned_on_its_first_signed_scan(self):
        ed, pq = [], []
        s = self.signing(pin=ed.append, pin_mldsa=pq.append)
        self.run_kept(s)
        self.assertEqual((ed, pq), ([self.pub], [self.pq_raw]))


@NEEDS
class Refusals(Keys):
    def test_bytes_changed_on_the_way_are_refused(self):
        t = Here('box')
        t.tamper = 's/payload/forged/'
        t.signing = self.signing(pinned=self.pub, mldsa=self.pq_raw)
        with self.assertRaisesRegex(BadSignature, 'changed on the way'):
            t.run('printf "payload\\n"')

    def test_another_mldsa_key_is_refused_once_one_is_pinned(self):
        s = self.signing(pinned=self.pub, mldsa=self.pq_raw, mldsa_key=str(self.other_pq))
        with self.assertRaisesRegex(BadSignature, 'post-quantum .*not among the signers'):
            self.run_kept(s)
        self.assertEqual(s.signed, 0)

    def test_a_pinned_host_that_sends_ed25519_alone_is_refused(self):
        s = self.signing(pinned=self.pub, mldsa=self.pq_raw, mldsa_key=str(self.tmp / 'gone'))
        with self.assertRaisesRegex(BadSignature, 'pinned an ML-DSA-87 scan signing key.*Ed25519 alone.*can read no ML-DSA-87'):
            self.run_kept(s)
        s = self.signing(pinned=self.pub, mldsa=self.pq_raw, openssl=str(self.old_openssl))
        with self.assertRaisesRegex(BadSignature, 'Ed25519 alone.*older than 3.5'):
            self.run_kept(s)

    def test_a_block_stripped_on_the_way_is_refused_even_when_signed_scans_are_not_required(self):
        s = self.signing(pinned=self.pub, mldsa=self.pq_raw)
        _, nonce, digest, mark = self.run_kept(s)
        ssh_only = pqsign.split(self.text_of(mark)).ssh
        for why in ('', 'Ed25519 alone: the openssl here is older than 3.5'):
            with self.assertRaisesRegex(BadSignature, 'Ed25519 alone'):
                self.signing(pinned=self.pub, mldsa=self.pq_raw).check(nonce, digest, [self.mark_of(digest, ssh_only, why)])

    def test_a_changed_mldsa_signature_or_namespace_is_refused(self):
        s = self.signing(pinned=self.pub, mldsa=self.pq_raw)
        _, nonce, digest, mark = self.run_kept(s)
        text = self.text_of(mark)
        parts = pqsign.split(text)
        ns, public, sig = pqsign.decode_block(parts.blocks[0])
        flipped = parts.ssh + pqsign.encode_block(ns, public, sig[:-1] + bytes([sig[-1] ^ 1]))
        other_ns = parts.ssh + pqsign.encode_block('storageforge-agentctl', public, sig)
        two = text + pqsign.encode_block(ns, public, sig)
        for bad, why in ((flipped, 'does not verify'), (other_ns, 'not storageforge-scan'), (two, 'over 16 KiB|2 ML-DSA blocks'),
                         (parts.ssh + text[len(parts.ssh):][:-60], 'broken|cut short|not base64')):
            with self.assertRaisesRegex(BadSignature, why):
                self.signing(pinned=self.pub, mldsa=self.pq_raw).check(nonce, digest, [self.mark_of(digest, bad)])
        # nothing pinned yet: a block that does not hold up is refused too, and nothing gets pinned
        pins = []
        with self.assertRaisesRegex(BadSignature, 'does not verify'):
            self.signing(pinned=self.pub, pin_mldsa=pins.append).check(nonce, digest, [self.mark_of(digest, flipped)])
        self.assertEqual(pins, [])

    def test_an_old_mldsa_signature_cannot_stand_beside_a_new_ed25519_one(self):
        """The ML-DSA half is bound to the nonce too: a block from an earlier payload, with this payload's fresh SSHSIG, is refused."""
        s = self.signing(pinned=self.pub, mldsa=self.pq_raw)
        _, _, _, old = self.run_kept(s, 'printf "payload\\n"')
        _, nonce, digest, new = self.run_kept(s, 'printf "payload\\n"')
        mixed = pqsign.split(self.text_of(new)).ssh + pqsign.BEGIN + '\n' + pqsign.split(self.text_of(old)).blocks[0] + '\n' + pqsign.END + '\n'
        with self.assertRaisesRegex(BadSignature, 'does not verify'):
            self.signing(pinned=self.pub, mldsa=self.pq_raw).check(nonce, digest, [self.mark_of(digest, mixed)])

    def test_a_refused_payload_pins_nothing(self):
        ed, pq = [], []
        s = self.signing(pin=ed.append, pin_mldsa=pq.append)
        _, nonce, digest, mark = self.run_kept(self.signing())
        parts = pqsign.split(self.text_of(mark))
        ns, public, sig = pqsign.decode_block(parts.blocks[0])
        bad = parts.ssh + pqsign.encode_block(ns, public, bytes(len(sig)))
        with self.assertRaises(BadSignature):
            s.check(nonce, digest, [self.mark_of(digest, bad)])
        self.assertEqual((ed, pq, s.pinned, s.mldsa), ([], [], None, None))


@unittest.skipUnless(HAVE_SIGN and OPENSSL, 'needs ssh-keygen -Y sign and openssl')
class OldOpenssl(Keys):
    """A host whose openssl is older than 3.5: Ed25519 alone, said why, and recorded for the inventory."""

    def setUp(self):
        if not HAVE_MLDSA:
            self.skipTest('this openssl cannot make the ML-DSA-87 key the other host has')
        super().setUp()

    def test_it_signs_with_ed25519_alone_and_says_why(self):
        notes = []
        s = self.signing(pinned=self.pub, openssl=str(self.old_openssl), note_pq=notes.append)
        out, nonce, digest, mark = self.run_kept(s)
        self.assertEqual(out, 'payload\n')
        self.assertEqual((s.signed, s.hybrid), (1, 0))
        self.assertEqual(pqsign.split(self.text_of(mark)).blocks, [])
        self.assertIn('older than 3.5', mark)
        self.assertEqual(len(notes), 1)
        self.assertIn('older than 3.5', notes[0])
        self.run_kept(s)
        self.assertEqual(len(notes), 1, 'said once a scan')
        self.assertEqual(s.summary()['pq_reasons'], notes)

    def test_without_its_mldsa_key_it_says_to_run_the_setup_again(self):
        s = self.signing(pinned=self.pub, mldsa_key=str(self.tmp / 'missing'))
        self.run_kept(s)
        self.assertIn('run the read-only scan access setup again', s.summary()['pq_reasons'][0])

    def test_the_setup_says_the_openssl_is_too_old_and_makes_no_key(self):
        p = run_setup(self.tmp / 'host', path_first=self.tmp / 'old')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertRegex(p.stdout, r'(?m)^SFSIGNMLDSA0 .*older than 3\.5')
        self.assertNotIn('SFSIGNMLDSA ', p.stdout)
        self.assertFalse((self.tmp / 'host' / 'scan-sign-mldsa87').exists())


def run_setup(d: Path, path_first: Path | None = None) -> subprocess.CompletedProcess:
    """access.MLDSA_SETUP as the setup runs it (D the folder, G the scan group), with chown a stand-in: only root may give a file to root."""
    d.mkdir(parents=True, exist_ok=True)
    bin_ = d.parent / 'bin'
    bin_.mkdir(exist_ok=True)
    (bin_ / 'chown').write_text('#!/bin/sh\necho "$@" >> "$(dirname "$0")/chown.log"\n')
    (bin_ / 'chown').chmod(0o755)
    path = ':'.join(str(p) for p in (path_first, bin_) if p) + ':' + os.environ.get('PATH', '/usr/bin:/bin')
    script = f'set -eu\nD={d}\nG=storageforge-scan\n' + access.MLDSA_SETUP + '\necho done\n'
    return subprocess.run(['sh', '-c', script], capture_output=True, text=True, env={**os.environ, 'PATH': path})


@NEEDS
class Setup(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-fixscan-setup-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_the_setup_makes_the_mldsa_key_and_prints_its_raw_public_half(self):
        p = run_setup(self.tmp / 'host')
        self.assertEqual(p.returncode, 0, p.stderr)
        key = self.tmp / 'host' / 'scan-sign-mldsa87'
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o640, 'readable by the scan group, which signs with it')
        self.assertIn('root:storageforge-scan', (self.tmp / 'bin' / 'chown.log').read_text())
        b64 = next(line.split()[1] for line in p.stdout.splitlines() if line.startswith('SFSIGNMLDSA '))
        der = subprocess.run([OPENSSL, 'pkey', '-in', str(key), '-pubout', '-outform', 'DER'], check=True, capture_output=True).stdout
        self.assertEqual(der[:22], pqsign.SPKI_PREFIX)
        self.assertEqual(pqsign.public_raw(f'mldsa87 {b64}'), serialization.load_der_public_key(der).public_bytes_raw())
        again = run_setup(self.tmp / 'host')                                        # a second run keeps the key it made
        self.assertIn(f'SFSIGNMLDSA {b64}', again.stdout)

    def test_a_key_it_cannot_read_is_named_not_blamed_on_the_openssl(self):
        (self.tmp / 'host').mkdir()
        (self.tmp / 'host' / 'scan-sign-mldsa87').write_text('not a key\n')
        p = run_setup(self.tmp / 'host')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertRegex(p.stdout, r'(?m)^SFSIGNMLDSA0 .*could not make or read the ML-DSA-87 key .*remove that file')
        self.assertNotIn('older than 3.5', p.stdout)
        self.assertNotIn('SFSIGNMLDSA ', p.stdout)

    def test_the_setup_script_carries_it_and_still_passes_shellcheck(self):
        s = access.setup_script('scanuser')
        self.assertLess(s.index('SFSIGNKEY'), s.index('SFSIGNMLDSA'))
        self.assertEqual(subprocess.run(['sh', '-n'], input=s, text=True, capture_output=True).returncode, 0)
        if shutil.which('shellcheck'):
            p = subprocess.run(['shellcheck', '-s', 'sh', '-S', 'warning', '-'], input=s, text=True, capture_output=True)
            self.assertEqual(p.returncode, 0, p.stdout)


class Wrapper(unittest.TestCase):
    """The wrapper with BASH_SIGN in it is POSIX sh: the scan may land in dash or busybox."""

    def test_it_parses_and_passes_shellcheck_as_posix_sh(self):
        w = scansign.wrap('echo x', 'ab')
        for sh in (['sh', '-n'], ['bash', '--posix', '-n'], ['dash', '-n'], ['busybox', 'sh', '-n']):
            if shutil.which(sh[0]):
                p = subprocess.run(sh, input=w, text=True, capture_output=True)
                self.assertEqual(p.returncode, 0, f'{sh}: {p.stderr}')
        if shutil.which('shellcheck'):
            for text in (w, pqsign.BASH_SIGN):
                p = subprocess.run(['shellcheck', '-s', 'sh', '-S', 'warning', '-'], input=text, text=True, capture_output=True)
                self.assertEqual(p.returncode, 0, p.stdout)
        self.assertNotIn("'", pqsign.BASH_SIGN, 'no apostrophe, so it can sit inside a quoted change-plan text')

    @NEEDS
    def test_bash_sign_makes_the_same_block_in_other_shells(self):
        tmp = Path(tempfile.mkdtemp(prefix='sf-fixscan-sh-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        raw = mldsa_key(tmp / 'k')
        (tmp / 'data').write_bytes(b'one\x00two\n')
        shells = [s for s in (['sh', '-c'], ['bash', '--posix', '-c'], ['zsh', '--emulate', 'sh', '-c'], ['dash', '-c'], ['busybox', 'sh', '-c'])
                  if shutil.which(s[0])]
        for sh in shells:
            p = subprocess.run(sh + [pqsign.BASH_SIGN + 'sf_mldsa_sign "$1" "$2" storageforge-scan "$3"\n', 'sh', str(tmp / 'k'),
                                     str(tmp / 'data'), str(tmp)], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, f'{sh}: {p.stderr}')
            signers = pqsign.Signers('', [pqsign.Signer('h', ('storageforge-scan',), raw)])
            self.assertEqual(pqsign.verify_mldsa(b'one\x00two\n', p.stdout, signers, 'storageforge-scan'), 'h', sh)
        p = subprocess.run(['sh', '-c', pqsign.BASH_SIGN + 'sf_mldsa_sign "$1" "$2" "bad name" "$3"\n', 'sh', str(tmp / 'k'), str(tmp / 'data'),
                            str(tmp)], capture_output=True, text=True)
        self.assertEqual((p.returncode, p.stdout), (1, ''))


class Records(unittest.TestCase):
    """What is pinned, kept and forgotten, through the database, the setup's answer, and the inventory."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-fixscan-db-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, self.tmp / 'idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        self.ed = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEw1bmk3t2sT4o4l6c8X3f4l4m7q8r9s0t1u2v3w4x5y'
        self.raw = mldsa.MLDSA87PrivateKey.generate().public_key().public_bytes_raw()

    def grant(self, stdout: str) -> dict:
        """access.grant with the setup's answer as a real run would give it (through _finish, which cuts the output to its tail)."""
        p = subprocess.CompletedProcess([], 0, stdout, '')
        done = {'host': 'nas', 'port': 22, 'user': 'scan', 'via': 'scan', **access._finish(p, 'pw', 'nas', 'scan', 'scan')}
        with mock.patch.object(access, 'sudo_run', return_value=done):
            return access.grant(self.db, self.conn, 'nas', 'pw')

    def test_the_setup_pins_both_keys_even_behind_a_long_output(self):
        noise = 'x' * 3000 + '\n'                                                   # more than the 2000 characters of output kept
        res = self.grant(f'SFSIGNKEY {self.ed}\nSFSIGNMLDSA {pqsign.public_b64(self.raw)}\n{noise}read-only scan access is ready\n')
        self.assertEqual(scansign.pinned_mldsa(self.conn, 'nas', 22), self.raw)
        self.assertEqual(res['scan_signing_mldsa87'], pqsign.fingerprint(self.raw))
        self.assertNotIn('SFSIGNMLDSA', res['output'])
        self.assertNotIn('signing', res)
        row = scansign.pinned_list(self.conn)[0]
        self.assertEqual((row['signatures'], row['mldsa_fingerprint']), ('ed25519+mldsa87', pqsign.fingerprint(self.raw)))

    def test_the_mldsa_key_is_sticky_until_a_person_forgets_it(self):
        self.grant(f'SFSIGNKEY {self.ed}\nSFSIGNMLDSA {pqsign.public_b64(self.raw)}\n')
        res = self.grant(f'SFSIGNKEY {self.ed}\nSFSIGNMLDSA0 the openssl here is older than 3.5\n')         # openssl went back
        self.assertEqual(scansign.pinned_mldsa(self.conn, 'nas', 22), self.raw, 'a setup run does not drop it')
        self.assertIn('refused until it signs with both again', res['warning'])
        scansign.pin(self.conn, 'nas', 22, self.ed, 'first signed scan')
        self.assertEqual(scansign.pinned_mldsa(self.conn, 'nas', 22), self.raw, 'nor does pinning the Ed25519 key again')
        s = scansign.for_scan(self.conn, 'nas', 22, None)
        self.assertEqual(s.mldsa, self.raw)
        with self.assertRaisesRegex(BadSignature, 'has signed its scans before'):
            s.check('n', 'd' * 64, ['SFSIG0 ssh-keygen could not sign here'])
        self.assertTrue(scansign.forget(self.conn, 'nas', 22))                      # the admin action
        self.assertIsNone(scansign.pinned_mldsa(self.conn, 'nas', 22))
        self.assertEqual(scansign.for_scan(self.conn, 'nas', 22, None).check('n', 'd' * 64, ['SFSIG0 x']), 'unsigned')

    def test_a_host_with_an_old_openssl_needs_action_in_the_inventory(self):
        self.grant(f'SFSIGNKEY {self.ed}\nSFSIGNMLDSA0 the openssl here is older than 3.5 (or missing), so this host signs its scans with '
                   'Ed25519 alone: upgrade it and run this setup again\n')
        scansign.pin(self.conn, 'box', 2222, self.ed, 'first signed scan', mldsa=self.raw)
        rows = {r['id']: r for sec in cryptoinventory.inventory(self.conn)['sections'] for r in sec['rows'] if r['id'].startswith('scan-signing')}
        self.assertEqual(rows['scan-signing']['status'], 'hybrid')
        self.assertIn('2 host signer(s) pinned, 1 with ML-DSA-87', rows['scan-signing']['detail'])
        old = rows['scan-signing:nas']
        self.assertEqual((old['status'], old['host']), ('needs-action', 'nas'))
        self.assertIn('older than 3.5', old['detail'])
        self.assertIn('upgrade it', old['action'])
        self.assertIn('scan access setup again', old['action'])
        self.assertEqual((rows['scan-signing:box:2222']['status'], rows['scan-signing:box:2222']['host']), ('hybrid', 'box'))

    def test_a_scan_notes_why_and_pins_the_first_hybrid_key_through_the_record(self):
        scansign.pin(self.conn, 'nas', 22, self.ed, 'first signed scan')
        s = scansign.for_scan(self.conn, 'nas', 22, None)
        s._note('Ed25519 alone: the openssl here is older than 3.5 and cannot sign with ML-DSA-87')
        self.assertIn('older than 3.5', scansign.pinned_list(self.conn)[0]['mldsa_note'])
        s._pin_mldsa(self.raw)
        self.assertEqual(scansign.pinned_mldsa(self.conn, 'nas', 22), self.raw)
        s._note('later')                                                             # a note never overwrites how it was pinned
        self.assertIn('vouched for by the pinned key', scansign.pinned_list(self.conn)[0]['mldsa_note'])

    def test_a_short_or_garbled_key_from_the_setup_is_not_pinned(self):
        res = self.grant(f'SFSIGNKEY {self.ed}\nSFSIGNMLDSA {pqsign.public_b64(self.raw[:-1])}\n')
        self.assertIsNone(scansign.pinned_mldsa(self.conn, 'nas', 22))
        self.assertIn('refused', res['warning'])
        with self.assertRaises(pqsign.PQSignError):
            scansign.pin(self.conn, 'nas', 22, self.ed, 'x', mldsa=b'short')


@NEEDS
class WholeScan(Keys):
    """A whole scan of a folder through scan_host, with the Signing for_scan builds from the database: both keys pinned on the first
    scan, and the next scan of the same host refused when its ML-DSA-87 half goes missing."""

    def setUp(self):
        super().setUp()
        from storageforge_index.scanner import ScanOptions
        self.tree = self.tmp / 'tree'
        (self.tree / 'a').mkdir(parents=True)
        for i in range(5):
            (self.tree / 'a' / f'f{i}.txt').write_text(str(i))
        self.opts = ScanOptions(roots=[str(self.tree)], include_tmpfs=True, include_fstypes=['overlay'])
        self.db = dbfactory.make(self, self.tmp / 'idx.db')
        conn = self.db.connect()
        self.db.migrate(conn)
        conn.close()

    def scan(self, mldsa_key):
        from storageforge_index.scanner import scan_host
        conn = self.db.connect()
        self.addCleanup(conn.close)
        t = Here('box')
        t.signing = scansign.for_scan(conn, 'box', 22, None)
        t.signing.key_paths, t.signing.mldsa_key = (str(self.key),), str(mldsa_key)
        return scan_host(self.db, t, self.opts, log=lambda m: None), conn

    def test_both_keys_are_pinned_and_then_required(self):
        result, conn = self.scan(self.pq)
        self.assertEqual((result['status'], result['signed']['state']), ('ok', 'signed'))
        self.assertEqual(result['signed']['hybrid'], result['signed']['signed'])
        self.assertEqual(scansign.pinned_key(conn, 'box', 22), self.pub)
        self.assertEqual(scansign.pinned_mldsa(conn, 'box', 22), self.pq_raw)
        with self.assertRaisesRegex(BadSignature, 'Ed25519 alone'):
            self.scan(self.tmp / 'gone')                                            # the inventory is the first payload, and is refused


@NEEDS
@unittest.skipUnless(shutil.which('cargo'), 'needs cargo')
class AgentVerifierAgrees(Keys):
    """One scan signature, made by the bash on this machine, checked by the agent's Rust verifier (sig::verify, ml-dsa)."""

    def test_the_rust_verifier_takes_it_and_refuses_it_changed(self):
        exe = sigcheck()
        s = self.signing(pinned=self.pub, mldsa=self.pq_raw)
        _, nonce, digest, mark = self.run_kept(s)
        (self.tmp / 'signers').write_text(f'scan namespaces="{scansign.NAMESPACE}" {self.pub}\n'
                                          + pqsign.signer_line('scan', scansign.NAMESPACE, self.pq_raw) + '\n')
        (self.tmp / 'message').write_bytes(scansign.message(nonce, digest))
        (self.tmp / 'signature').write_text(self.text_of(mark))
        argv = [str(exe), str(self.tmp / 'signers'), scansign.NAMESPACE, str(self.tmp / 'message'), str(self.tmp / 'signature')]
        p = subprocess.run(argv, capture_output=True, text=True)
        self.assertEqual((p.returncode, p.stdout.strip()), (0, 'scan'), p.stderr)
        (self.tmp / 'message').write_bytes(scansign.message('0' * 32, digest))     # another request
        self.assertEqual(subprocess.run(argv, capture_output=True).returncode, 1)
        (self.tmp / 'message').write_bytes(scansign.message(nonce, digest))
        (self.tmp / 'signature').write_text(pqsign.split(self.text_of(mark)).ssh)  # the ML-DSA half stripped
        p = subprocess.run(argv, capture_output=True, text=True)
        self.assertEqual(p.returncode, 1, p.stderr)


if __name__ == '__main__':
    unittest.main()
