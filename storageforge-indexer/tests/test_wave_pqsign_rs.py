"""Dual signatures in Rust (the post-quantum wave, package pqsign-rs): the agent checks Ed25519 and ML-DSA-87 where it pinned both
keys, and the key enclave makes ML-DSA-87 keys and signs with them inside.

What is real here: signatures made by Python's `cryptography` from the SFSIG-MLDSA87 v1 format as COMMON.md writes it, checked by
the agent's own verifier (`sig::verify`, through the `sigcheck` example built with cargo); the enclave program on a socket file,
as tests/test_enclave.py runs it; OpenSSL's command line checking what the enclave signed. Skipped where there is no cargo.

The vectors in tests/vectors/pqsign-rs/ were written by `write_vectors` below and are checked on every run, so another verifier
(pqsign-py's) can be run against the same files: each case is a folder of signers, namespace, message, signature and expected
(`accept` or `refuse`)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

ROOT = Path(__file__).resolve().parents[1]
VECTORS = Path(__file__).resolve().parent / 'vectors' / 'pqsign-rs'
SIGCHECK = None

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_enclave  # noqa: E402  (the enclave harness: the program on a socket file, beside a vault the Python code made)
from storageforge_index import deploy, vault  # noqa: E402

DOMAIN = b'STORAGEFORGE-MLDSA87-V1\x00'
PQ_BEGIN = '-----BEGIN STORAGEFORGE MLDSA87 SIGNATURE-----'
PQ_END = '-----END STORAGEFORGE MLDSA87 SIGNATURE-----'
NS = 'storageforge-agentctl'


def sigcheck():
    """The agent's verifier as a program, built once for the run. None where it cannot be."""
    global SIGCHECK
    if SIGCHECK is None and shutil.which('cargo'):
        p = subprocess.run(['cargo', 'build', '--quiet', '--locked', '--offline', '-j', '4', '-p', 'storageforge-agent', '--example', 'sigcheck'],
                           cwd=ROOT, capture_output=True, text=True)
        out = ROOT / 'target' / 'debug' / 'examples' / 'sigcheck'
        SIGCHECK = out if p.returncode == 0 and out.exists() else False
        if not SIGCHECK:
            raise AssertionError(f'cargo is here and sigcheck does not build:\n{p.stderr[-2000:]}')
    return SIGCHECK


# ── the format, from COMMON.md, written here without the Rust code ──

def m_prime(namespace: str, message: bytes) -> bytes:
    return DOMAIN + namespace.encode() + b'\x00' + hashlib.sha512(message).digest()


def _s(b: bytes) -> bytes:
    return struct.pack('>I', len(b)) + b


def armor(raw: bytes) -> str:
    b64 = base64.b64encode(raw).decode()
    return PQ_BEGIN + '\n' + ''.join(b64[i:i + 70] + '\n' for i in range(0, len(b64), 70)) + PQ_END + '\n'


def pq_raw(namespace: str, public: bytes, sig: bytes) -> bytes:
    return b'SFSIG1' + _s(namespace.encode()) + _s(public) + _s(sig)


def pq_block(key: mldsa.MLDSA87PrivateKey, namespace: str, message: bytes, signed_namespace: str | None = None) -> str:
    sig = key.sign(m_prime(signed_namespace or namespace, message))          # pure, empty context, hedged by the library
    return armor(pq_raw(namespace, key.public_key().public_bytes_raw(), sig))


def ed_line(name: str, namespaces: str, key: ed25519.Ed25519PrivateKey) -> str:
    pub = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    return f'{name} namespaces="{namespaces}" {pub}\n'


def pq_line(name: str, namespaces: str, public: bytes) -> str:
    return f'{name} namespaces="{namespaces}" mldsa87 {base64.b64encode(public).decode()} a comment\n'


def keys():
    """The keys of the vectors, from fixed seeds: two Ed25519, two ML-DSA-87."""
    ed = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([1]) * 32)
    ed_other = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([2]) * 32)
    pq = mldsa.MLDSA87PrivateKey.from_seed_bytes(bytes([3]) * 32)
    pq_other = mldsa.MLDSA87PrivateKey.from_seed_bytes(bytes([4]) * 32)
    return ed, ed_other, pq, pq_other


def cases() -> dict:
    """name -> (signers, namespace, message, signature, expected). Each refusal is one thing wrong with a good hybrid signature."""
    ed, ed_other, pq, pq_other = keys()
    msg = b'{"op":"status","machine":"0123456789abcdef0123456789abcdef","issued":1794960000,"nonce":"' + b'ab' * 16 + b'"}'
    both = ed_line('controller', NS, ed) + pq_line('controller', NS, pq.public_key().public_bytes_raw())
    ed_only = ed_line('controller', NS, ed)
    ssh = deploy.sshsig(ed, msg, NS)
    good_block = pq_block(pq, NS, msg)
    raw = base64.b64decode(''.join(good_block.splitlines()[1:-1]))
    flipped = bytearray(raw)
    flipped[-1] ^= 1
    return {
        'good': (both, NS, msg, ssh + good_block, 'accept'),
        'missing-block': (both, NS, msg, ssh, 'refuse'),
        'wrong-namespace': (both, NS, msg, ssh + pq_block(pq, 'storageforge-agent-manifest', msg), 'refuse'),
        'namespace-relabelled': (both, NS, msg, ssh + pq_block(pq, NS, msg, signed_namespace='storageforge-agent-manifest'), 'refuse'),
        'key-not-pinned': (both, NS, msg, ssh + pq_block(pq_other, NS, msg), 'refuse'),
        'flipped-byte': (both, NS, msg, ssh + armor(bytes(flipped)), 'refuse'),
        'truncated-block': (both, NS, msg, ssh + armor(raw[:-100]), 'refuse'),
        'two-blocks': (both, NS, msg, ssh + good_block + good_block, 'refuse'),
        'oversized': (both, NS, msg, ssh + good_block + ' ' * (16 << 10), 'refuse'),
        'block-before-ssh': (both, NS, msg, good_block + ssh, 'refuse'),
        'other-message': (both, NS, msg, ssh + pq_block(pq, NS, msg + b' '), 'refuse'),
        'ed25519-only-signers-ignore-block': (ed_only, NS, msg, ssh + good_block, 'accept'),
        'ed25519-only-signers-ignore-bad-block': (ed_only, NS, msg, ssh + armor(bytes(flipped)), 'accept'),
        'ed25519-only-signers-old-text': (ed_only, NS, msg, ssh, 'accept'),
        'ed25519-wrong-key-good-mldsa': (both, NS, msg, deploy.sshsig(ed_other, msg, NS) + good_block, 'refuse'),
        'ed25519-other-message-good-mldsa': (both, NS, msg, deploy.sshsig(ed, msg + b' ', NS) + good_block, 'refuse'),
        'mldsa87-signer-alone': (pq_line('controller', NS, pq.public_key().public_bytes_raw()), NS, msg, ssh + good_block, 'refuse'),
        'mldsa87-signer-other-namespace': (ed_line('controller', NS, ed) + pq_line('controller', 'storageforge-agent-manifest', pq.public_key().public_bytes_raw()), NS, msg, ssh, 'accept'),
    }


def write_case(d: Path, signers: str, namespace: str, message: bytes, signature: str, expected: str):
    d.mkdir(parents=True, exist_ok=True)
    (d / 'signers').write_text(signers)
    (d / 'namespace').write_text(namespace)
    (d / 'message').write_bytes(message)
    (d / 'signature').write_text(signature)
    (d / 'expected').write_text(expected + '\n')


def write_vectors(into: Path):
    """The vector files, as they are in tests/vectors/pqsign-rs: `python tests/test_wave_pqsign_rs.py write DIR` writes them again."""
    for name, case in cases().items():
        write_case(into / name, *case)


def check(d: Path) -> subprocess.CompletedProcess:
    return subprocess.run([str(sigcheck()), str(d / 'signers'), (d / 'namespace').read_text(), str(d / 'message'), str(d / 'signature')],
                          capture_output=True, text=True, timeout=60)


@unittest.skipUnless(shutil.which('cargo'), 'needs cargo to build the agent (CI builds it)')
class AgentVerifiesPythonSignatures(unittest.TestCase):
    """Signatures Python made from the spec, checked by the agent's verifier: both halves where both keys are pinned, the old rule
    where only the Ed25519 key is."""

    def setUp(self):
        sigcheck()
        self.tmp = Path(tempfile.mkdtemp(prefix='pqsign-rs-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def verdict(self, d: Path) -> tuple[str, str]:
        p = check(d)
        self.assertIn(p.returncode, (0, 1), p.stderr)
        return ('accept' if p.returncode == 0 else 'refuse'), (p.stdout + p.stderr).strip()

    def test_fresh_vectors_from_python_get_the_verdicts_the_format_gives(self):
        write_vectors(self.tmp)
        seen = {}
        for d in sorted(self.tmp.iterdir()):
            with self.subTest(d.name):
                got, said = self.verdict(d)
                self.assertEqual(got, (d / 'expected').read_text().strip(), said)
                seen[d.name] = said
        self.assertEqual(seen['good'], 'controller', 'it names the Ed25519 signer')
        self.assertIn('ML-DSA-87 signature this needs is missing', seen['missing-block'])
        self.assertIn('made for another use', seen['wrong-namespace'])
        self.assertIn('not one that is trusted', seen['key-not-pinned'])
        self.assertIn('does not verify', seen['namespace-relabelled'])
        self.assertIn('too large', seen['oversized'])
        self.assertIn('does not verify', seen['ed25519-other-message-good-mldsa'])

    def test_the_committed_vectors_still_get_their_verdicts(self):
        names = sorted(d.name for d in VECTORS.iterdir() if d.is_dir())
        self.assertEqual(names, sorted(cases()), 'tests/vectors/pqsign-rs holds every case')
        for d in sorted(VECTORS.iterdir()):
            with self.subTest(d.name):
                self.assertEqual(self.verdict(d)[0], (d / 'expected').read_text().strip())
                # and what is in them is what the format says: the good one verifies in Python as written
                if d.name == 'good':
                    text = (d / 'signature').read_text()
                    block = text[text.index(PQ_BEGIN):]
                    raw = base64.b64decode(''.join(block.splitlines()[1:-1]))
                    self.assertEqual(raw[:6], b'SFSIG1')
                    ns_len = struct.unpack('>I', raw[6:10])[0]
                    public = raw[14 + ns_len:14 + ns_len + 2592]
                    sig = raw[-4627:]
                    mldsa.MLDSA87PublicKey.from_public_bytes(public).verify(sig, m_prime(NS, (d / 'message').read_bytes()))

    def test_a_python_signature_verifies_with_any_hedge_and_one_changed_bit_anywhere_is_refused(self):
        ed, _, pq, _ = keys()
        both = ed_line('c', NS, ed) + pq_line('c', NS, pq.public_key().public_bytes_raw())
        msg = b'a manifest'
        ssh = deploy.sshsig(ed, msg, NS)
        for i in range(3):                      # three hedged signatures of the same message: each is different, each verifies
            write_case(self.tmp / f'ok{i}', both, NS, msg, ssh + pq_block(pq, NS, msg), 'accept')
            self.assertEqual(self.verdict(self.tmp / f'ok{i}')[0], 'accept')
        raw = pq_raw(NS, pq.public_key().public_bytes_raw(), pq.sign(m_prime(NS, msg)))
        for at in (0, 5, 6, 9, 10 + 3, 10 + len(NS) + 3, 2000, len(raw) - 4627 - 1, len(raw) - 3000, len(raw) - 1):
            bad = bytearray(raw)
            bad[at] ^= 0x10
            write_case(self.tmp / f'bad{at}', both, NS, msg, ssh + armor(bytes(bad)), 'refuse')
            self.assertEqual(self.verdict(self.tmp / f'bad{at}')[0], 'refuse', at)

    def test_a_signers_file_with_a_bad_mldsa87_line_trusts_nobody(self):
        ed, _, pq, _ = keys()
        msg = b'm'
        good = deploy.sshsig(ed, msg, NS) + pq_block(pq, NS, msg)
        public = pq.public_key().public_bytes_raw()
        for name, line in (('short', pq_line('c', NS, public[:-1])), ('long', pq_line('c', NS, public + b'\0')),
                           ('no-namespaces', f'c mldsa87 {base64.b64encode(public).decode()}\n'), ('mldsa65', pq_line('c', NS, public).replace('mldsa87', 'mldsa65'))):
            with self.subTest(name):
                write_case(self.tmp / name, ed_line('c', NS, ed) + line, NS, msg, good, 'refuse')
                got, said = self.verdict(self.tmp / name)
                self.assertEqual(got, 'refuse')
                self.assertIn('signers line 2', said)


@unittest.skipUnless(shutil.which('cargo'), 'needs cargo to build the enclave (CI builds it)')
class EnclaveMlDsa(test_enclave.Harness):
    """The enclave program makes ML-DSA-87 keys and signs with them inside: Python cryptography, OpenSSL and the agent's verifier
    all accept what it signs."""

    def setUp(self):
        super().setUp()
        self.unlock()

    def make(self, uuid='ab' * 16, comment='storageforge-signing-mldsa87'):
        made = self.e.generate(uuid, 'mldsa87', comment)
        return made, {'key_uuid': uuid, **{k: made[k] for k in ('dek_nonce', 'wrapped_dek', 'key_nonce', 'ciphertext')}}

    def test_a_key_made_inside_signs_m_prime_and_python_and_openssl_verify_it(self):
        made, row = self.make()
        kind, b64, comment = made['public_key'].split(' ')
        self.assertEqual((kind, comment), ('mldsa87', 'storageforge-signing-mldsa87'))
        public = base64.b64decode(b64)
        self.assertEqual(len(public), 2592)
        m = m_prime(NS, b'a request')
        sig, said_public = self.e.sign(row, m, flags=4, task='sign')          # flags mean nothing to an ML-DSA-87 key
        self.assertEqual((len(sig), said_public), (4627, public))
        key = mldsa.MLDSA87PublicKey.from_public_bytes(public)
        key.verify(sig, m)                                                    # pure, empty context
        again, _ = self.e.sign(row, m, task='sign')
        self.assertNotEqual(again, sig, 'hedged: 32 random bytes go into each signature')
        key.verify(again, m)
        # OpenSSL >= 3.5 checks it too, with nothing of ours in between
        d = self.tmp / 'openssl'
        d.mkdir()
        (d / 'pub.pem').write_bytes(key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        (d / 'm').write_bytes(m)
        (d / 'sig').write_bytes(sig)
        p = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', str(d / 'pub.pem'), '-rawin', '-in', str(d / 'm'), '-sigfile', str(d / 'sig')],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        (d / 'm').write_bytes(m_prime(NS, b'another request'))
        p = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', str(d / 'pub.pem'), '-rawin', '-in', str(d / 'm'), '-sigfile', str(d / 'sig')],
                           capture_output=True, text=True)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(self.e.status()['tasks']['sign']['signed'], 2)

    def test_what_the_enclave_signs_the_agent_accepts_beside_the_ed25519_signature(self):
        made, row = self.make()
        public = base64.b64decode(made['public_key'].split(' ')[1])
        ed = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([9]) * 32)
        msg = b'{"op":"status"}'
        sig, _ = self.e.sign(row, m_prime(NS, msg), task='sign')
        signers = ed_line('controller', f'{NS},storageforge-agent-manifest', ed) + pq_line('controller', f'{NS},storageforge-agent-manifest', public)
        write_case(self.tmp / 'v', signers, NS, msg, deploy.sshsig(ed, msg, NS) + armor(pq_raw(NS, public, sig)), 'accept')
        self.assertEqual(check(self.tmp / 'v').returncode, 0, check(self.tmp / 'v').stderr)
        # the same signature does not pass for a manifest
        write_case(self.tmp / 'w', signers, 'storageforge-agent-manifest', msg, deploy.sshsig(ed, msg, 'storageforge-agent-manifest') + armor(pq_raw('storageforge-agent-manifest', public, sig)), 'refuse')
        self.assertEqual(check(self.tmp / 'w').returncode, 1)

    def test_a_seed_sealed_by_the_vault_in_process_signs_inside_as_the_same_key(self):
        """A key made without the enclave (the 32-byte seed sealed like any key) is one the enclave opens later, and the other way."""
        seed = os.urandom(32)
        uuid = 'cd' * 16
        kek = self.vault._need_kek()
        dek = os.urandom(32)
        dn, wd = vault.seal(kek, dek, f'storageforge:dek:{uuid}'.encode())
        kn, ct = vault.seal(dek, seed, f'storageforge:key:{uuid}'.encode())
        row = {'key_uuid': uuid, 'dek_nonce': dn, 'wrapped_dek': wd, 'key_nonce': kn, 'ciphertext': ct}
        m = m_prime('storageforge-deploy', b'x')
        sig, public = self.e.sign(row, m)
        self.assertEqual(public, mldsa.MLDSA87PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw())
        mldsa.MLDSA87PublicKey.from_public_bytes(public).verify(sig, m)
        # and a key the enclave made opens in the vault as a seed cryptography makes the same key from
        made, _ = self.make('ce' * 16)
        with vault.open_into(kek, made['dek_nonce'], made['wrapped_dek'], b'storageforge:dek:' + b'ce' * 16) as d:
            with vault.open_into(d.view(), made['key_nonce'], made['ciphertext'], b'storageforge:key:' + b'ce' * 16) as s:
                inside = bytes(s.view())
        self.assertEqual(len(inside), 32)
        self.assertEqual(base64.b64encode(mldsa.MLDSA87PrivateKey.from_seed_bytes(inside).public_key().public_bytes_raw()).decode(), made['public_key'].split(' ')[1])

    def test_it_signs_only_m_prime_takes_no_mldsa87_key_in_and_keeps_its_limits(self):
        made, row = self.make()
        for data in (b'what ssh asks an agent to sign', m_prime(NS, b'x')[:-1], m_prime(NS, b'x') + b'\0', DOMAIN + b'\x00' + b'h' * 64):
            with self.subTest(data[:30]):
                self.assertIn('SFSIG-MLDSA87', self.refused('key', self.e.sign, row, data))
        self.refused('key', self.e.request, 'import', uuid='12' * 16, kind='mldsa87', private=base64.b64encode(os.urandom(32)).decode())
        self.refused('key', self.e.import_key, '12' * 16, os.urandom(32))          # a bare seed is no OpenSSH private key
        self.refused('bad-request', self.e.generate, '13' * 16, 'mldsa65')
        # a ciphertext moved to another row does not open, as for every kind
        self.refused('auth', self.e.sign, {**row, 'key_uuid': 'ef' * 16}, m_prime(NS, b'x'))
        self.assertEqual(self.e.status()['tasks']['other']['signed'], 0, 'nothing that was refused was counted as signed')


if __name__ == '__main__':
    if sys.argv[1:2] == ['write']:
        write_vectors(Path(sys.argv[2]))
    else:
        unittest.main()
