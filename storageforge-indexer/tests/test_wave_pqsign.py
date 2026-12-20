"""Post-quantum signatures, the Python side (re-audit package pqsign-py): Ed25519 and ML-DSA-87 together, in the SFSIG-MLDSA87 v1
format (pqsign.py), wherever StorageForge makes or checks a signature of its own.

Real crypto throughout: cryptography's ML-DSA-87 and Ed25519, the real ssh-keygen for every SSH signature, and the real openssl
(4.1.1 here) for the bash verifiers on hosts, beside a stand-in openssl with no ML-DSA for the hosts that cannot check one. The deploy
runner, the SFNet directory step and the agent's setup are run by bash, unprivileged, as the existing tests of each run them. The key
enclave is a fake that answers per the contract with pqsign-rs; the vault, its sealing and the database are real.

tests/vectors/pqsign/ holds cases for the Rust verifier to be checked against (pqsign-rs): `python tests/test_wave_pqsign.py
--write-vectors` writes the cases that have no file yet, with fresh signatures (ML-DSA signing is hedged, so the bytes differ each
time; delete a file to write it again)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import hashlib
import json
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
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

import dbfactory
from storageforge_index import deploy, pqsign, sfagent, vault

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
VECTORS = HERE / 'vectors' / 'pqsign'
SECRET = b'correct horse battery staple, but longer than 32'
NS = 'storageforge-test'
OPENSSL = shutil.which('openssl')
SHELLCHECK = shutil.which('shellcheck') or shutil.which('shellcheck', path=str(Path(sys.executable).parent))


def has_mldsa_openssl() -> bool:
    if not OPENSSL:
        return False
    p = subprocess.run([OPENSSL, 'list', '-signature-algorithms'], capture_output=True, text=True)
    return 'ML-DSA-87' in p.stdout


MLDSA_OPENSSL = has_mldsa_openssl()


def ed_line(key: ed25519.Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


def pq_raw(key: mldsa.MLDSA87PrivateKey) -> bytes:
    return key.public_key().public_bytes_raw()


def signers_text(ed, pq=None, namespaces=NS, principal='storageforge') -> str:
    text = f'{principal} namespaces="{namespaces}" {ed_line(ed)}\n'
    for k in ([pq] if isinstance(pq, mldsa.MLDSA87PrivateKey) else list(pq or [])):
        text += pqsign.signer_line(principal, namespaces.split(','), pq_raw(k)) + '\n'
    return text


def no_mldsa_openssl(d: Path) -> Path:
    """A stand-in openssl from before 3.5: it lists signature algorithms without ML-DSA, and does nothing else."""
    p = d / 'openssl'
    p.write_text('#!/bin/bash\nif [[ $1 == list ]]; then printf "  RSA-SHA256\\n  ED25519 @ default\\n"; exit 0; fi\n'
                 'echo "openssl stand-in: $*" >&2\nexit 1\n')
    p.chmod(0o755)
    return p


def fixed_keys():
    """The keys the vectors are made with, from fixed seeds: anyone can make them again."""
    ed = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    other_ed = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
    pq = mldsa.MLDSA87PrivateKey.from_seed_bytes(b'\x07' * 32)
    other_pq = mldsa.MLDSA87PrivateKey.from_seed_bytes(b'\x08' * 32)
    return ed, other_ed, pq, other_pq


def make_cases() -> list[dict]:
    """Every case the rule decides, with the verdict: the round trip, each refusal, and the blocks that are ignored."""
    ed, other_ed, pq, other_pq = fixed_keys()
    msg = b'a manifest, or a request: the bytes that were signed\n'
    both = signers_text(ed, pq)
    ed_only = signers_text(ed)
    good = pqsign.hybrid(ed, pq, msg, NS)
    ssh_part, pq_part = good.split(pqsign.BEGIN)
    pq_part = pqsign.BEGIN + pq_part
    body = ''.join(pq_part.splitlines()[1:-1])
    raw = bytearray(base64.b64decode(body))
    raw[-1] ^= 1
    flipped = ssh_part + pqsign.BEGIN + '\n' + base64.b64encode(bytes(raw)).decode() + '\n' + pqsign.END + '\n'
    lines = pq_part.splitlines()
    truncated = ssh_part + '\n'.join(lines[:len(lines) // 2] + [pqsign.END]) + '\n'
    unterminated = ssh_part + '\n'.join(lines[:-1]) + '\n'
    oversized = good + ('# padding\n' * 1700)
    cases = [
        ('good', both, good, 'accept', 'both keys pinned, both signatures good'),
        ('ignored-without-mldsa-signers', ed_only, good, 'accept', 'no mldsa87 signer for the namespace: the ML-DSA block is ignored'),
        ('ignored-mldsa-signer-of-another-namespace', ed_only + pqsign.signer_line('storageforge', 'another-namespace', pq_raw(pq)) + '\n', good,
         'accept', 'the only mldsa87 signer is for another namespace'),
        ('ed25519-only-text-with-ed25519-only-signers', ed_only, ssh_part, 'accept', 'as before this change'),
        ('missing-block', both, ssh_part, 'refuse', 'an mldsa87 signer is pinned and the text has no ML-DSA block'),
        ('wrong-namespace', both, ssh_part + pqsign.sign(pq, 'storageforge-other', msg), 'refuse', 'the ML-DSA block is for another namespace'),
        ('key-not-among-signers', both, ssh_part + pqsign.sign(other_pq, NS, msg), 'refuse', 'the ML-DSA key is not pinned'),
        ('flipped-signature-byte', both, flipped, 'refuse', 'the last byte of the ML-DSA signature flipped'),
        ('truncated-block', both, truncated, 'refuse', 'the ML-DSA block cut in half'),
        ('unterminated-block', both, unterminated, 'refuse', 'an ML-DSA block with no END line'),
        ('two-blocks', both, good + pq_part, 'refuse', 'the same ML-DSA block twice'),
        ('oversized', both, oversized, 'refuse', 'a text over 16 KiB'),
        ('ed25519-fails-mldsa-good', both, pqsign.hybrid(other_ed, pq, msg, NS), 'refuse', 'a good ML-DSA block does not stand in for the Ed25519 signature'),
        ('mldsa-over-other-message', both, ssh_part + pqsign.sign(pq, NS, msg + b'x'), 'refuse', 'the ML-DSA signature is of other bytes'),
    ] + shape_cases(ssh_part, pq_part, both, ed_only) + signers_cases(ed, pq, ssh_part) + signers_line_cases(ed, pq, ssh_part, good)
    return [{'name': n, 'namespace': NS, 'message_b64': base64.b64encode(msg).decode(), 'signers': s, 'signature': t, 'verdict': v, 'why': w,
             **({'signers_grammar': True} if n.startswith('signers-') else {})}
            for n, s, t, v, w in cases]


def signers_cases(ed, pq, ssh_part: str) -> list[tuple]:
    """A signers file with an mldsa87 line written wrong, beside an Ed25519 signature alone (findings sig-1, downgrade-5): the whole
    file is refused, by Python and the agent alike, rather than read as one with no ML-DSA key, which would take Ed25519 alone."""
    ed_only = signers_text(ed)
    b64 = base64.b64encode(pq_raw(pq)).decode()
    wrong = [('signers-option-before-namespaces', f'storageforge valid-after="20270101" namespaces="{NS}" mldsa87 {b64}'),
             ('signers-option-after-namespaces', f'storageforge namespaces="{NS}" valid-after="20270101" mldsa87 {b64}'),
             ('signers-cert-authority', f'storageforge cert-authority namespaces="{NS}" mldsa87 {b64}'),
             ('signers-key-type-upper-case', f'storageforge namespaces="{NS}" MLDSA87 {b64}'),
             ('signers-key-type-ml-dsa-87', f'storageforge namespaces="{NS}" ML-DSA-87 {b64}'),
             ('signers-key-type-mldsa-87', f'storageforge namespaces="{NS}" mldsa-87 {b64}'),
             ('signers-key-type-mldsa65', f'storageforge namespaces="{NS}" mldsa65 {b64}'),
             ('signers-namespace-upper-case', f'storageforge namespaces="Storageforge-Test" mldsa87 {b64}'),
             ('signers-type-glued-to-key', f'storageforge namespaces="{NS}" mldsa87{b64}'),
             ('signers-type-missing', f'storageforge namespaces="{NS}" {b64}'),
             ('signers-type-quoted', f'storageforge namespaces="{NS}" "mldsa87" {b64}'),
             ('signers-type-dilithium5', f'storageforge namespaces="{NS}" dilithium5 {b64}'),
             ('signers-ed25519-type-mldsa-key', f'storageforge namespaces="{NS}" ssh-ed25519 {b64}')]
    out = [(name, ed_only + line + '\n', ssh_part, 'refuse', 'an mldsa87 line written wrong refuses the whole file') for name, line in wrong]
    out.append(('signers-comment-names-mldsa', ed_only.rstrip('\n') + ' the release key, beside its mldsa87 twin\n', ssh_part, 'accept',
                'a comment after the key is not read'))
    return out


# The line breaks str.splitlines() knows and LF does not: each once split a signers file where the agent saw one line (pm-sigseam-2).
SIGNERS_SEPARATORS = (('cr', '\r'), ('vt', '\x0b'), ('ff', '\x0c'), ('fs', '\x1c'), ('gs', '\x1d'), ('rs', '\x1e'), ('nel', '\x85'),
                      ('u2028', ' '), ('u2029', ' '))


def signers_line_cases(ed, pq, ssh_part: str, hybrid: str) -> list[tuple]:
    """The line grammar of a signers file (pqsign.parse_signers, sig.rs Signers::parse): LF ends a line, a CR right before it is
    dropped, and any other control or non-ASCII character refuses the file. Each refuse case is a good file whose ssh-ed25519 and
    mldsa87 lines are joined by another line break, with an Ed25519 signature alone: Python once read two lines and required the
    ML-DSA block, and the agent one line whose comment held the mldsa87 line, and took the signature."""
    ed_line, pq_line = signers_text(ed).rstrip('\n'), pqsign.signer_line('storageforge', NS, pq_raw(pq))
    out = []
    for name, sep in SIGNERS_SEPARATORS:
        for suffix, comment in (('', ''), ('-comment', ' the release key')):
            out.append((f'signers-break-{name}{suffix}', ed_line + comment + sep + pq_line + '\n', ssh_part, 'refuse',
                        f'U+{ord(sep):04X} between the lines: only LF ends a line, and any other control or non-ASCII character refuses the file'))
    out += [('signers-cr-only-line-ends', '# the release key\r' + ed_line + '\r' + pq_line + '\r', hybrid, 'refuse',
             'CR-only line ends (an old Mac file): not LF, so the file is refused'),
            ('signers-cr-mid-line', ed_line + ' the\rrelease key\n' + pq_line + '\n', hybrid, 'refuse', 'a CR inside a comment'),
            ('signers-non-ascii-comment', '# café\n' + ed_line + '\n' + pq_line + '\n', hybrid, 'refuse', 'a comment that is not ASCII'),
            ('signers-crlf', '# the release key\r\n' + ed_line + '\t the release key\r\n' + pq_line + '\r\n', hybrid, 'accept',
             'CRLF line ends and a tab: one CR right before LF is dropped'),
            ('signers-crlf-ed25519-only-signature', ed_line + '\r\n' + pq_line + '\r\n', ssh_part, 'refuse',
             'CRLF line ends: the mldsa87 line is read, so an Ed25519 signature alone is not enough')]
    return out


def shape_cases(ssh_part: str, pq_part: str, both: str, ed_only: str) -> list[tuple]:
    """The grammar of the signature text (pqsign.SHAPE_PY, docs/security.md): each case is a good signature reformatted, never a
    forgery, and every verifier (Python, the agent, the bash of the hosts, the pull script) gives it the same verdict. Before the
    grammar was written down, each of these got different verdicts from different verifiers (finding sig-2, and block-before-ssh)."""
    good = ssh_part + pq_part
    ssh_b64 = ''.join(ssh_part.splitlines()[1:-1])
    pq_b64 = ''.join(pq_part.splitlines()[1:-1])
    alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    tail = ssh_b64.rstrip('=')
    assert tail != ssh_b64, 'the SSH signature of this namespace is padded'
    flipped = tail[:-1] + alphabet[alphabet.index(tail[-1]) ^ 1] + ssh_b64[len(tail):]       # a bit after the last whole byte
    assert base64.b64decode(flipped) == base64.b64decode(ssh_b64)
    raw = base64.b64decode(pq_b64)
    halves = pqsign.BEGIN + '\n' + base64.b64encode(raw[:1000]).decode() + '\n' + base64.b64encode(raw[1000:]).decode() + '\n' + pqsign.END + '\n'
    ssh_end = ssh_part.rstrip('\n')[:-len(pqsign.SSH_END)]
    return [
        ('shape-crlf', both, good.replace('\n', '\r\n'), 'accept', 'CRLF line ends'),
        ('shape-indented', both, ''.join(f'  {line}\t\n' for line in good.splitlines()), 'accept', 'every line indented, a tab after it'),
        ('shape-blank-lines', both, '\n\n' + ssh_part + '\n \n' + pq_part + '\n\n', 'accept', 'blank lines before, between and after'),
        ('shape-no-final-newline', both, good.rstrip('\n'), 'accept', 'no LF after the last END line'),
        ('shape-junk-before', both, 'hello\n' + good, 'refuse', 'a line before the SSH signature'),
        ('shape-junk-between', both, ssh_part + 'hello\n' + pq_part, 'refuse', 'a line between the blocks'),
        ('shape-junk-after', both, good + 'hello\n', 'refuse', 'a line after the ML-DSA block'),
        ('shape-block-before-ssh', both, pq_part + ssh_part, 'refuse', 'the ML-DSA block before the SSH signature'),
        ('shape-second-block-indented', both, good + '  ' + pqsign.BEGIN + '\nAAAA\n' + pqsign.END + ' \n', 'refuse',
         'a second ML-DSA block, its markers indented or with a space after'),
        ('shape-two-ssh-blocks', both, ssh_part + ssh_part + pq_part, 'refuse', 'the SSH signature twice'),
        ('shape-two-ssh-blocks-ed25519-only', ed_only, ssh_part + ssh_part, 'refuse', 'the SSH signature twice, with no mldsa87 signer'),
        ('shape-ssh-end-and-block-begin-on-one-line', both, ssh_end + pqsign.SSH_END + pqsign.BEGIN + '\n' + pq_part.split('\n', 1)[1], 'refuse',
         'the SSH END and the ML-DSA BEGIN on the same line'),
        ('shape-marker-with-text', both, good.replace(pqsign.END, pqsign.END + ' x'), 'refuse', 'text after a marker on its line'),
        ('shape-vertical-tab', both, good.replace('\n', '\x0b\n', 3), 'refuse', 'a vertical tab, which is not one of the four whitespace bytes'),
        ('shape-no-break-space', both, good.replace('\n', '\u00a0\n', 3), 'refuse', 'a no-break space: not ASCII'),
        ('shape-line-separator', both, good.replace('\n', '\u2028\n', 3), 'refuse', 'U+2028: not ASCII'),
        ('shape-non-canonical-base64', both, pqsign.SSH_BEGIN + '\n' + flipped + '\n' + pqsign.SSH_END + '\n' + pq_part, 'refuse',
         'the last character of the SSH body has a bit set after the last whole byte: the same bytes, not canonical'),
        ('shape-padded-halves', both, ssh_part + halves, 'refuse', 'the ML-DSA body as two separately padded halves'),
        ('shape-padded-halves-ed25519-only', ed_only, ssh_part + halves, 'refuse', 'the shape is checked even where the block is not read'),
        ('shape-empty-block', ed_only, ssh_part + pqsign.BEGIN + '\n' + pqsign.END + '\n', 'refuse', 'an ML-DSA block with nothing in it'),
        ('shape-spaces-inside-a-line', both, good.replace(pq_b64[:8], pq_b64[:4] + ' \t' + pq_b64[4:8], 1), 'accept',
         'spaces and tabs inside a base64 line are not read'),
    ]


def write_vectors(folder: Path = VECTORS) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    cases = make_cases()
    for c in cases:
        if not (folder / f'{c["name"]}.json').exists():       # a case written before is kept as it is: delete its file to make it again
            (folder / f'{c["name"]}.json').write_text(json.dumps(c, indent=1) + '\n')
    (folder / 'index.json').write_text(json.dumps({
        'format': 'SFSIG-MLDSA87 v1 cases (docs/security.md, storageforge_index/pqsign.py). Each case file: namespace, message_b64 (the '
                  'signed bytes), signers (an allowed-signers text with ssh-ed25519 and mldsa87 lines), signature (the whole signature '
                  'text), verdict (accept or refuse) and why. A verifier accepts a case only when the SSHSIG block verifies with an '
                  'ssh-ed25519 signer and the ML-DSA rule holds; any principal may sign. The shape of the signature text is one grammar '
                  '(docs/security.md, pqsign.SHAPE_PY, agent/src/sig.rs): the shape-* cases are good signatures reformatted, each with one '
                  'verdict for every verifier, checked whatever the signers name. The signers-* cases (signers_grammar: true) hold an '
                  'mldsa87 line written wrong, or lines broken by anything but LF (or CRLF), which refuses the whole file; hosts read no '
                  'signers file, so only Python (pqsign.verify and the owner CLI sign.sh --verify runs) and the agent run them. '
                  'Keys come from fixed seeds (tests/test_wave_pqsign.py '
                  'fixed_keys); the ML-DSA signatures are hedged, so writing the cases again gives other bytes and the same verdicts.',
        'cases': [c['name'] for c in cases]}, indent=1) + '\n')


def verdict(case: dict) -> str:
    try:
        pqsign.verify(base64.b64decode(case['message_b64']), case['signature'], case['signers'], case['namespace'])
        return 'accept'
    except pqsign.PQSignError:
        return 'refuse'


# ── the format ──────────────────────────────────────────────────────
class Format(unittest.TestCase):
    """pqsign-core: M', the armored block, signer lines and the rule, once, in Python."""

    def setUp(self):
        self.ed, self.other_ed, self.pq, self.other_pq = fixed_keys()

    def test_a_round_trip_verifies_and_openssl_agrees_on_m_prime(self):
        data = b'the bytes of a request'
        text = pqsign.hybrid(self.ed, self.pq, data, NS)
        self.assertLess(len(text), pqsign.MAX_TEXT)
        self.assertEqual(pqsign.verify(data, text, signers_text(self.ed, self.pq), NS), 'storageforge')
        self.assertEqual(pqsign.verify_mldsa(data, text, signers_text(self.ed, self.pq), NS), 'storageforge')
        parts = pqsign.split(text)
        self.assertEqual(parts.ssh, text[:text.index(pqsign.BEGIN)], 'the SSH half armored again is the one signed: canonical, 70 columns')
        ns, public, sig = pqsign.decode_block(parts.pq)
        self.assertEqual((ns, public, len(sig)), (NS, pq_raw(self.pq), pqsign.SIGNATURE_LEN))
        self.assertTrue(all(len(line) <= 70 for line in text.splitlines()))
        m = pqsign.message(NS, data)
        self.assertEqual(len(m), 24 + len(NS) + 1 + 64)
        self.assertTrue(m.startswith(b'STORAGEFORGE-MLDSA87-V1\x00' + NS.encode() + b'\x00'))
        if MLDSA_OPENSSL:            # the command a host runs takes the same signature over the same M'
            d = Path(tempfile.mkdtemp())
            self.addCleanup(shutil.rmtree, d, True)
            (d / 'm').write_bytes(m)
            (d / 'sig').write_bytes(sig)
            (d / 'pub.der').write_bytes(pqsign.spki_der(public))
            ok = subprocess.run([OPENSSL, 'pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', str(d / 'pub.der'), '-rawin', '-in', str(d / 'm'),
                                 '-sigfile', str(d / 'sig')], capture_output=True)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(pqsign.spki_der(public), self.pq.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
        # the SSH half is ssh-keygen's own format: it verifies alone
        ssh = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, ssh, True)
        (ssh / 'signers').write_text(signers_text(self.ed))
        (ssh / 'sig').write_text(parts.ssh)
        p = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', str(ssh / 'signers'), '-I', 'storageforge', '-n', NS, '-s', str(ssh / 'sig')], input=data, capture_output=True)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_every_case_gets_its_verdict_with_the_reason(self):
        reasons = {'missing-block': 'there is none', 'wrong-namespace': 'is for storageforge-other', 'key-not-among-signers': 'not among the signers',
                   'flipped-signature-byte': 'does not verify', 'truncated-block': 'not base64', 'unterminated-block': 'no END line',
                   'two-blocks': 'over 16 KiB',                     # two whole blocks never fit in 16 KiB; the count is checked below as well
                   'oversized': 'over 16 KiB', 'ed25519-fails-mldsa-good': 'Ed25519', 'mldsa-over-other-message': 'does not verify',
                   'shape-junk-before': 'before the SSH signature', 'shape-junk-between': 'after the SSH signature that is not',
                   'shape-junk-after': 'after the ML-DSA-87 block', 'shape-block-before-ssh': 'comes before the SSH signature',
                   'shape-second-block-indented': 'more than one ML-DSA-87 block', 'shape-two-ssh-blocks': 'more than one SSH signature',
                   'shape-two-ssh-blocks-ed25519-only': 'more than one SSH signature', 'shape-ssh-end-and-block-begin-on-one-line': 'is not base64',
                   'shape-marker-with-text': 'is not base64', 'shape-vertical-tab': 'not printable ASCII', 'shape-no-break-space': 'not printable ASCII',
                   'shape-line-separator': 'not printable ASCII', 'shape-non-canonical-base64': 'canonical', 'shape-padded-halves': 'canonical',
                   'shape-padded-halves-ed25519-only': 'canonical', 'shape-empty-block': 'canonical',
                   'signers-crlf-ed25519-only-signature': 'there is none'}
        reasons.update({f'signers-break-{n}{c}': 'holds a control character' for n, _ in SIGNERS_SEPARATORS for c in ('', '-comment')})
        reasons.update(dict.fromkeys(('signers-cr-only-line-ends', 'signers-cr-mid-line', 'signers-non-ascii-comment'), 'holds a control character'))
        for case in make_cases():
            with self.subTest(case['name']):
                self.assertEqual(verdict(case), case['verdict'], case['why'])
                if case['verdict'] == 'refuse':
                    with self.assertRaises(pqsign.PQSignError) as got:
                        pqsign.verify(base64.b64decode(case['message_b64']), case['signature'], case['signers'], NS)
                    self.assertIn(reasons.get(case['name']) or 'names an ML-DSA key and is not', str(got.exception))

    def test_the_vector_files_hold_their_verdicts(self):
        index = json.loads((VECTORS / 'index.json').read_text())
        self.assertEqual(sorted(index['cases']), sorted(c['name'] for c in make_cases()), 'every case has a file, and only those')
        for name in index['cases']:
            case = json.loads((VECTORS / f'{name}.json').read_text())
            with self.subTest(name):
                self.assertEqual(verdict(case), case['verdict'], case['why'])

    def test_a_signers_line_reads_back_and_a_malformed_one_is_refused(self):
        line = pqsign.signer_line('release', ('storageforge-catalog', 'storageforge-plugin'), pq_raw(self.pq), 'owner 2026')
        got = pqsign.parse_signers(signers_text(self.ed) + '# a comment\n\n' + line + '\n')
        self.assertEqual(got.ssh, signers_text(self.ed))
        self.assertEqual([(s.principal, s.namespaces, s.public) for s in got.mldsa], [('release', ('storageforge-catalog', 'storageforge-plugin'), pq_raw(self.pq))])
        self.assertEqual(got.for_namespace('storageforge-plugin')[0].principal, 'release')
        self.assertEqual(got.for_namespace(NS), [])
        b64 = base64.b64encode(pq_raw(self.pq)).decode()
        for bad in (f'release mldsa87 {b64}', f'release namespaces="x" mldsa87 {b64[:-8]}', f'release namespaces="x" mldsa87 !!{b64[2:]}',
                    f'release namespaces="" mldsa87 {b64}', f'release namespaces="a b" mldsa87 {b64}', 'release namespaces="x" mldsa87'):
            with self.subTest(bad[:40]), self.assertRaises(pqsign.PQSignError):
                pqsign.parse_signers(signers_text(self.ed) + bad + '\n')
        # and verification refuses rather than read such a file as one with no ML-DSA signer
        text = pqsign.hybrid(self.ed, self.pq, b'x', NS)
        with self.assertRaises(pqsign.PQSignError):
            pqsign.verify(b'x', text, signers_text(self.ed) + f'storageforge namespaces="{NS}" mldsa87 AAAA\n', NS)

    def test_hostile_blocks_are_refused_without_an_exception_of_another_kind(self):
        good = pqsign.hybrid(self.ed, self.pq, b'x', NS)
        ssh_part = good.split(pqsign.BEGIN)[0]
        both = signers_text(self.ed, self.pq)
        for body in ('', '!!!!', 'AAAA', base64.b64encode(b'SFSIG1').decode(), base64.b64encode(b'SFSIG1\xff\xff\xff\xff').decode(),
                     base64.b64encode(b'SFSIG1\x00\x00\x00\x02ns\x00\x00\x0a\x20').decode(), base64.b64encode(b'XXXXXX' + b'\x00' * 7000).decode(),
                     base64.b64encode(b'SFSIG1\x00\x00\x00\x03\xff\xfe\xfd' + b'\x00' * 7300).decode()):
            text = ssh_part + pqsign.BEGIN + '\n' + body + '\n' + pqsign.END + '\n'
            with self.subTest(body[:20]), self.assertRaises(pqsign.PQSignError):
                pqsign.verify(b'x', text, both, NS)
        with self.assertRaisesRegex(pqsign.PQSignError, 'more than one ML-DSA-87 block'):       # a second block that fits under 16 KiB
            pqsign.verify(b'x', good + pqsign.BEGIN + '\nAAAA\n' + pqsign.END + '\n', both, NS)
        for text in ('', 'hello', '\x00' * 100, pqsign.END + '\n' + good, good.replace(pqsign.SSH_END, pqsign.BEGIN)):
            with self.subTest(text[:20]), self.assertRaises(pqsign.PQSignError):
                pqsign.verify(b'x', text, both, NS)

    def test_a_signer_that_answers_wrongly_is_caught_before_its_signature_goes_out(self):
        class Liar:
            def __init__(self, sig, pub):
                self.sig, self.pub = sig, pub

            def sign_mldsa(self, m):
                return self.sig, self.pub
        real = pqsign.LocalSigner(self.pq)
        sig, pub = real.sign_mldsa(pqsign.message(NS, b'x'))
        for liar in (Liar(sig, pub[:-1]), Liar(sig[:-1], pub), Liar(bytes(len(sig)), pub), Liar(sig, pq_raw(self.other_pq))):
            with self.assertRaises(pqsign.PQSignError):
                pqsign.sign(liar, NS, b'x')
        with self.assertRaises(pqsign.PQSignError):
            pqsign.sign(real, NS, b'x', expect=pq_raw(self.other_pq))
        self.assertIn(pqsign.BEGIN, pqsign.sign(real, NS, b'x', expect=pq_raw(self.pq)))

    def test_the_owner_tools_make_a_key_sign_and_verify(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        env = {**os.environ, 'PYTHONPATH': str(ROOT)}
        tool = [sys.executable, '-m', 'storageforge_index.pqsign']
        made = subprocess.run(tool + ['keygen', '--out', str(d / 'release.mldsa87'), '--principal', 'storageforge', '--namespaces', 'storageforge-catalog'],
                              capture_output=True, text=True, env=env)
        self.assertEqual(made.returncode, 0, made.stderr)
        self.assertEqual(stat.S_IMODE((d / 'release.mldsa87').stat().st_mode), 0o600)
        line = made.stdout.strip()
        self.assertEqual(pqsign.parse_signers(line).mldsa[0].namespaces, ('storageforge-catalog',))
        self.assertEqual((d / 'release.mldsa87.pub').read_text().strip(), line)
        again = subprocess.run(tool + ['keygen', '--out', str(d / 'release.mldsa87')], capture_output=True, text=True, env=env)
        self.assertNotEqual(again.returncode, 0, 'a release key is never overwritten')
        self.assertEqual((d / 'release.mldsa87.pub').read_text().strip(), line)
        # the release Ed25519 key signs with ssh-keygen, the ML-DSA block is appended, and both are checked
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(d / 'release')], check=True)
        (d / 'catalog.json').write_text('{"serial": 3}\n')
        subprocess.run(['ssh-keygen', '-Y', 'sign', '-q', '-f', str(d / 'release'), '-n', 'storageforge-catalog', str(d / 'catalog.json')], check=True)
        block = subprocess.run(tool + ['sign', '--key', str(d / 'release.mldsa87'), '--namespace', 'storageforge-catalog', str(d / 'catalog.json')],
                               capture_output=True, text=True, env=env)
        self.assertEqual(block.returncode, 0, block.stderr)
        with open(d / 'catalog.json.sig', 'a') as f:
            f.write(block.stdout)
        (d / 'signers').write_text(f'storageforge namespaces="storageforge-catalog" {(d / "release.pub").read_text().split()[0]} '
                                   f'{(d / "release.pub").read_text().split()[1]}\n{line}\n')
        check = lambda: subprocess.run(tool + ['verify', '--signers', str(d / 'signers'), '--namespace', 'storageforge-catalog', '--signature',  # noqa: E731
                                               str(d / 'catalog.json.sig'), str(d / 'catalog.json')], capture_output=True, text=True, env=env)
        ok = check()
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn('Ed25519 and ML-DSA-87', ok.stdout)
        (d / 'catalog.json').write_text('{"serial": 4}\n')
        self.assertEqual(check().returncode, 1)
        self.assertIn('refused', check().stderr)


# ── the vault ───────────────────────────────────────────────────────
class FakeEnclave:
    """The key enclave as pqsign-rs's contract says it answers for mldsa87 keys: generate seals a fresh seed and gives the public
    line, sign signs M' with the row's key and gives (signature, public), both raw. The seed is kept here, by the row's uuid."""
    seeds: dict = {}
    calls: list = []
    answer_with = None          # a key to sign with instead of the row's: an enclave of another version, or at fault

    def __init__(self, address):
        self.address = address

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def generate(self, uuid, kind='ed25519', comment='', token=None):
        FakeEnclave.calls.append(('generate', uuid, kind, comment))
        assert kind == 'mldsa87'
        seed = os.urandom(32)
        FakeEnclave.seeds[uuid] = seed
        public = mldsa.MLDSA87PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
        return {'public_key': f'mldsa87 {base64.b64encode(public).decode()} {comment}', 'dek_nonce': b'n' * 12, 'wrapped_dek': b'w' * 48,
                'key_nonce': b'k' * 12, 'ciphertext': b'c' * 48}

    def sign(self, row, data, flags=0, task='other'):
        FakeEnclave.calls.append(('sign', row['key_uuid'], bytes(data), flags, task))
        key = FakeEnclave.answer_with or mldsa.MLDSA87PrivateKey.from_seed_bytes(FakeEnclave.seeds[row['key_uuid']])
        return key.sign(bytes(data)), key.public_key().public_bytes_raw()


class VaultKeys(unittest.TestCase):
    """The mldsa87 key kind: made, sealed and used in this process, or inside the enclave, with the same shapes either way."""

    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        p = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': SECRET.decode(), 'STORAGEFORGE_DATA_DIR': str(tmp / 'data')})
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop('STORAGEFORGE_ENCLAVE', None)
        self.db = dbfactory.make(self, tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        vault.Vault(self.db, self.conn, SECRET).init()
        self.v = vault.Vault(self.db, self.conn).unlock()
        self.addCleanup(self.v.close)
        FakeEnclave.seeds, FakeEnclave.calls, FakeEnclave.answer_with = {}, [], None

    def kid(self, name):
        return self.conn.scalar('SELECT key_id FROM ssh_keys WHERE name = :n', {'n': name})

    def check_key(self, name):
        made = self.v.public_key(name)
        public = pqsign.public_raw(made)
        row = next(k for k in self.v.list_keys() if k['name'] == name)
        self.assertEqual(row['type'], 'mldsa87')
        self.assertEqual(row['fingerprint'], 'SHA256:' + base64.b64encode(hashlib.sha256(public).digest()).decode().rstrip('='))
        signer = self.v.signing_key(self.kid(name))
        block = pqsign.sign(signer, NS, b'data', expect=public)
        ns, pub, sig = pqsign.decode_block(''.join(block.splitlines()[1:-1]))
        mldsa.MLDSA87PublicKey.from_public_bytes(pub).verify(sig, pqsign.message(NS, b'data'))
        return public

    def test_in_process_the_seed_is_sealed_and_signs(self):
        line = pqsign.ensure_twin(self.v, 'storageforge-signing', 'storageforge:signing-mldsa87')
        self.assertEqual(pqsign.ensure_twin(self.v, 'storageforge-signing'), line, 'made once')
        self.assertTrue(line.endswith(' storageforge:signing-mldsa87'))
        public = self.check_key('storageforge-signing-mldsa87')
        dn, wd, kn, ct = self.conn.all('SELECT dek_nonce, wrapped_dek, key_nonce, ciphertext FROM ssh_keys WHERE name = :n', {'n': 'storageforge-signing-mldsa87'})[0]
        self.assertEqual(len(bytes(ct)), 32 + 16, 'the 32-byte seed under AES-256-GCM, nothing else')
        with self.v.decrypt_key(self.kid('storageforge-signing-mldsa87'), 'sign') as buf:
            self.assertEqual(pqsign.LocalSigner.from_seed(buf.view()).public, public)

    def test_an_mldsa_key_logs_in_nowhere(self):
        pqsign.ensure_twin(self.v, 'storageforge-signing')
        kid = self.kid('storageforge-signing-mldsa87')
        for task in ('deploy', 'scan', 'access', 'console', 'other'):
            with self.subTest(task), self.assertRaisesRegex(vault.VaultError, 'logs in nowhere'):
                self.v.decrypt_key(kid, task)
        with self.assertRaisesRegex(vault.VaultError, 'logs in nowhere'):
            self.v.bind('storageforge-signing-mldsa87', '10.0.0.9', 'root')
        from storageforge_index import cloudinit_store, rotation
        self.assertNotIn('storageforge-signing-mldsa87', cloudinit_store.vault_key_names(self.conn))
        self.assertEqual(cloudinit_store.public_keys(self.conn, ['storageforge-signing-mldsa87']), {})
        self.assertEqual(rotation.managed(self.conn, 'storageforge-signing-mldsa87'), 'deploy signing key', 'never called unneeded')
        self.assertEqual(rotation.managed(self.conn, 'storageforge-agent-signing-mldsa87'), 'agent keys')

    def test_with_the_enclave_it_is_made_and_used_inside(self):
        self.v.enclave = 'fc:/run/enclave.sock:7000'
        with mock.patch.object(vault._enclave, 'Enclave', FakeEnclave):
            line = pqsign.ensure_twin(self.v, 'storageforge-agent-signing', 'storageforge:agent-signing-mldsa87')
            self.assertEqual(FakeEnclave.calls[0][2:], ('mldsa87', 'storageforge:agent-signing-mldsa87'))
            self.assertEqual(bytes(self.conn.scalar('SELECT ciphertext FROM ssh_keys WHERE name = :n', {'n': 'storageforge-agent-signing-mldsa87'})), b'c' * 48)
            signer = self.v.signing_key(self.kid('storageforge-agent-signing-mldsa87'))
            self.assertIsInstance(signer, vault.EnclaveMlDsaKey)
            public = self.check_key('storageforge-agent-signing-mldsa87')
            self.assertEqual(pqsign.public_raw(line), public)
            sign_call = [c for c in FakeEnclave.calls if c[0] == 'sign'][-1]
            self.assertEqual(sign_call[2], pqsign.message(NS, b'data'), 'the enclave is given M\', never the message itself')
            self.assertEqual(sign_call[4], 'sign')
            with self.assertRaisesRegex(vault.VaultError, 'never as an SSH key'):
                signer.sign(b'data')
            # an enclave that signs with another key is caught here
            FakeEnclave.answer_with = mldsa.MLDSA87PrivateKey.generate()
            with self.assertRaisesRegex(vault.VaultError, 'another key'):
                pqsign.sign(signer, NS, b'data')

    def test_keys_are_listed_with_their_kind_and_fingerprint_everywhere(self):
        from storageforge_index import rotation
        deploy.ensure_keys(self.v)
        deploy.ensure_pq_key(self.v)
        fp = next(k['fingerprint'] for k in self.v.list_keys() if k['name'] == 'storageforge-signing-mldsa87')
        got = rotation.plan(self.db, self.conn)
        row = next(k for k in got['keys'] if k['key'] == 'storageforge-signing-mldsa87')
        self.assertEqual((row['fingerprint'], row['managed']), (fp, 'deploy signing key'))


# ── the deploy runner ───────────────────────────────────────────────
class Runner(unittest.TestCase):
    """pqsign-deploy: storageforge-run v2, run by bash as the existing deploy tests run it, with the real openssl and a stand-in."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.key, self.other = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
        self.pq, self.other_pq = mldsa.MLDSA87PrivateKey.generate(), mldsa.MLDSA87PrivateKey.generate()
        (self.d / 'etc').mkdir()
        (self.d / 'bin').mkdir()
        (self.d / 'etc/allowed_signers').write_text(f'storageforge namespaces="storageforge-deploy" {ed_line(self.key)}\n')
        (self.d / 'mid').write_text('a' * 32 + '\n')
        (self.d / 'run').write_text(deploy.RUNNER_SCRIPT)
        self.env = {**os.environ, 'STORAGEFORGE_RUN_ETC': str(self.d / 'etc'), 'STORAGEFORGE_RUN_STATE': str(self.d / 's'),
                    'STORAGEFORGE_RUN_LOG': str(self.d / 'l'), 'STORAGEFORGE_RUN_MACHINE_ID': str(self.d / 'mid')}
        self.mark = self.d / 'RAN'
        self.script = f'touch {self.mark}\n'
        self.me = os.uname().nodename

    def pin(self, openssl=None, key=None):
        """What the setup does on a host (deploy.PIN_PQ), with this openssl."""
        env = {**os.environ, 'PATH': f'{openssl.parent}:{os.environ["PATH"]}'} if openssl else os.environ
        p = subprocess.run(['bash', '-c', deploy.pin_pq_script(pqsign.public_line(pq_raw(key or self.pq)), str(self.d / 'etc'))], capture_output=True, text=True, env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def go(self, req, **env):
        self.mark.unlink(missing_ok=True)
        p = subprocess.run(['bash', str(self.d / 'run')], input=req, capture_output=True, env={**self.env, **env}, timeout=30)
        return p.returncode, self.mark.exists(), p.stderr.decode()

    def ran(self, req, **env):
        rc, ran, err = self.go(req, **env)
        self.assertEqual((rc, ran), (0, True), err)

    def refused(self, req, says, **env):
        rc, ran, err = self.go(req, **env)
        self.assertEqual((rc, ran), (deploy.REFUSED, False), err)
        self.assertIn(says, err)

    def v2(self, pq=None, script=None, **kw):
        return deploy.request(self.key, self.me, script or self.script, pq=pq or self.pq, **kw)

    def assemble(self, sig_text: str, script=None):
        """A version 2 request with this signature text over the payload request() would sign."""
        good = deploy.request(self.key, self.me, script or self.script)
        _, plen, _slen, rest = good.split(b'\n', 3)
        payload = rest[:int(plen)]
        sig = sig_text(payload).encode()
        return b'STORAGEFORGE-RUN 2\n%d\n%d\n' % (len(payload), len(sig)) + payload + sig

    @unittest.skipUnless(MLDSA_OPENSSL, 'needs openssl 3.5 or later')
    def test_a_pinned_host_runs_a_request_with_both_signatures_and_logs_it(self):
        self.assertEqual(self.pin(), 'storageforge-pq-signatures: required\n')
        self.assertEqual((self.d / 'etc/pq_signatures').read_text(), 'required\n')
        self.assertEqual((self.d / 'etc/mldsa87.pub').read_text().strip(), base64.b64encode(pq_raw(self.pq)).decode())
        self.ran(self.v2())
        self.assertIn('pq=verified', (self.d / 'l').read_text())

    @unittest.skipUnless(MLDSA_OPENSSL, 'needs openssl 3.5 or later')
    def test_a_pinned_host_refuses_every_request_short_of_both(self):
        self.pin()
        ns = 'storageforge-deploy'
        self.refused(deploy.request(self.key, self.me, self.script), 'version 1 request has no such signature')
        self.refused(self.assemble(lambda p: deploy.sshsig(self.key, p)), 'is missing')
        self.refused(self.assemble(lambda p: pqsign.hybrid(self.key, self.other_pq, p, ns)), 'not by the key pinned here')
        self.refused(self.assemble(lambda p: pqsign.hybrid(self.key, self.pq, p, 'storageforge-evidence')), 'does not verify')     # the SSH half fails first
        self.refused(self.assemble(lambda p: deploy.sshsig(self.key, p) + pqsign.sign(self.pq, 'storageforge-evidence', p)), 'signature for storageforge-deploy')
        self.refused(self.assemble(lambda p: deploy.sshsig(self.key, p) + pqsign.sign(self.pq, 'storageforge-deploz', p)), 'not for storageforge-deploy')
        self.refused(self.assemble(lambda p: deploy.sshsig(self.key, p) + pqsign.sign(self.pq, ns, p + b'x')), 'post-quantum (ML-DSA-87) signature does not verify')
        self.refused(self.assemble(lambda p: pqsign.hybrid(self.key, self.pq, p, ns) + pqsign.sign(self.pq, ns, p)), 'over 16 KiB')
        two = self.assemble(lambda p: pqsign.hybrid(self.key, self.pq, p, ns) + pqsign.BEGIN + '\nAAAA\n' + pqsign.END + '\n')
        self.refused(two, 'holds more than one ML-DSA-87 block')
        self.refused(self.assemble(lambda p: pqsign.hybrid(self.other, self.pq, p, ns)), 'the signature does not verify')
        self.refused(self.assemble(lambda p: pqsign.hybrid(self.key, self.pq, p, ns).replace(pqsign.END + '\n', '')), 'no END line')
        # the payload changed after it was signed, by the same length: the Ed25519 half fails, and with it the whole
        req = self.v2(script='true # ' + 'x' * len(self.script))
        self.refused(req.replace(b'true # ' + b'x' * len(self.script), (self.script + '#' * 7).encode()), 'does not verify')
        self.assertFalse(self.mark.exists())
        self.refused(b'STORAGEFORGE-RUN 2\n10\n20000\n' + b'x' * 30, 'over 16 KiB')

    def test_without_ml_dsa_in_openssl_required_refuses_and_preferred_logs(self):
        stand_in = no_mldsa_openssl(self.d / 'bin')
        self.assertEqual(self.pin(stand_in), 'storageforge-pq-signatures: preferred\n')
        self.ran(self.v2(), STORAGEFORGE_RUN_OPENSSL=str(stand_in))
        log = (self.d / 'l').read_text()
        self.assertIn('post-quantum signature not checked', log)
        self.assertIn('pq=unchecked', log)
        self.refused(deploy.request(self.key, self.me, self.script), 'version 1 request', STORAGEFORGE_RUN_OPENSSL=str(stand_in))
        (self.d / 'etc/pq_signatures').write_text('required\n')
        self.refused(self.v2(), 'cannot verify ML-DSA-87', STORAGEFORGE_RUN_OPENSSL=str(stand_in))
        (self.d / 'etc/pq_signatures').write_text('anything else\n')
        self.refused(self.v2(), 'cannot verify ML-DSA-87', STORAGEFORGE_RUN_OPENSSL=str(stand_in))
        if MLDSA_OPENSSL:        # preferred, with an openssl that can: checked all the same
            (self.d / 'etc/pq_signatures').write_text('preferred\n')
            self.refused(self.v2(pq=self.other_pq), 'not by the key pinned here')
            self.ran(self.v2())

    def test_an_openssl_still_writing_its_list_is_not_one_that_cannot(self):
        """The runner has pipefail: were the list piped into grep -q, openssl killed by SIGPIPE after the match would read as an openssl
        without ML-DSA-87, and a host on preferred would then run the script with that signature unchecked."""
        d = self.d / 'slow'
        d.mkdir()
        stand_in = d / 'openssl'
        stand_in.write_text('#!/bin/bash\n[[ $1 == list ]] || exit 1\nprintf "  ML-DSA-87 @ default\\n"\nsleep 0.3\nprintf "  SLH-DSA @ default\\n"\n')
        stand_in.chmod(0o755)
        self.pin(stand_in)
        for mode in ('required', 'preferred'):
            (self.d / 'etc/pq_signatures').write_text(mode + '\n')
            self.refused(self.v2(), 'openssl did not hash the message', STORAGEFORGE_RUN_OPENSSL=str(stand_in))

    def test_a_host_with_no_key_pinned_takes_both_versions(self):
        self.ran(deploy.request(self.key, self.me, self.script))
        self.ran(self.v2())                                  # a runner brought up to date by RUNNER_UPDATE, set up before
        self.assertIn('pq=none', (self.d / 'l').read_text())
        self.refused(deploy.request(self.other, self.me, self.script, pq=self.pq), 'does not verify')

    def test_the_scripts_pass_bash_and_shellcheck(self):
        texts = {'runner': deploy.RUNNER_SCRIPT, 'update': deploy.RUNNER_UPDATE + 'true\n', 'pin': deploy.pin_pq_script(pqsign.public_line(pq_raw(self.pq))),
                 'probe': deploy.PROBE, 'setup': deploy.setup_script(ed_line(self.key), ed_line(self.other), mldsa_pub=pqsign.public_line(pq_raw(self.pq)))}
        for name, text in texts.items():
            with self.subTest(name):
                self.assertEqual(subprocess.run(['bash', '-n'], input=text, capture_output=True, text=True).returncode, 0)
                if SHELLCHECK:
                    # SC1007 (a=) and SC2086 (set -- $ver) are the runner's and the setup's from before; nothing new may warn
                    r = subprocess.run([SHELLCHECK, '--severity=warning', '-e', 'SC1007,SC2086,SC1091', '-s', 'bash', '-'], input=text, capture_output=True, text=True)
                    self.assertEqual(r.returncode, 0, r.stdout[:3000])
        self.assertNotIn("'", pqsign.BASH_VERIFY, 'it goes into change-plan text, which holds no apostrophe')


# ── the controller side of deploys ──────────────────────────────────
class DeployFlow(unittest.TestCase):
    """The controller signs version 2 only for a host that pinned the ML-DSA twin, records each host as its probe finds it, and finds
    out by itself what a hand-run setup did. The host is the real runner in a folder, reached through a stand-in for ssh."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': SECRET.decode(), 'STORAGEFORGE_DATA_DIR': str(self.tmp / 'data')})
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop('STORAGEFORGE_ENCLAVE', None)
        self.db = dbfactory.make(self, self.tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        vault.Vault(self.db, self.conn, SECRET).init()
        self.me = os.uname().nodename
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port, machine_id, inventory_json) VALUES (:h, '10.0.0.3', 22, :m, :i)",
                          {'h': self.me, 'm': 'a' * 32, 'i': json.dumps({'packages': 'pm apt-get\ninit systemd\nprobed 1\nhave bash\nhave sudo\n'})})
        for d in ('etc', 'bin'):
            (self.tmp / d).mkdir()
        (self.tmp / 'mid').write_text('a' * 32 + '\n')
        self.runner = self.tmp / 'run'
        self.runner.write_text(deploy.RUNNER_SCRIPT)
        self.openssl = OPENSSL or 'openssl'
        self.requests = []

    def keys(self):
        with vault.Vault(self.db, self.conn).unlock() as v:
            signer, _ = deploy.ensure_keys(v)
            return signer, deploy.ensure_pq_key(v)

    def set_up_host(self, pq=True, openssl=None):
        """What a setup leaves on the host: the Ed25519 signer, and the twin pinned by PIN_PQ when pq."""
        signer, twin = self.keys()
        (self.tmp / 'etc/allowed_signers').write_text(f'storageforge namespaces="storageforge-deploy" {" ".join(signer.split()[:2])}\n')
        if pq:
            env = {**os.environ, 'PATH': f'{Path(openssl).parent}:{os.environ["PATH"]}'} if openssl else os.environ
            out = subprocess.run(['bash', '-c', deploy.pin_pq_script(twin, str(self.tmp / 'etc'))], capture_output=True, text=True, env=env)
            return out.stdout
        return ''

    def transport(self):
        """ssh to the host, stood in for: the request goes to the real runner, which sees this folder as its /etc/storageforge."""
        argv = ['env', f'STORAGEFORGE_RUN_ETC={self.tmp / "etc"}', f'STORAGEFORGE_RUN_STATE={self.tmp / "s"}', f'STORAGEFORGE_RUN_LOG={self.tmp / "log"}',
                f'STORAGEFORGE_RUN_MACHINE_ID={self.tmp / "mid"}', f'STORAGEFORGE_RUN_OPENSSL={self.openssl}', 'bash', str(self.runner)]
        fake = mock.MagicMock()
        fake.return_value.argv.return_value = argv
        real = deploy.request

        def seen(*a, **kw):
            out = real(*a, **kw)
            self.requests.append(out.split(b'\n', 1)[0].decode())
            return out
        return [mock.patch.object(deploy, 'Transport', fake), mock.patch.object(deploy, 'ephemeral_agent'), mock.patch.object(deploy, 'request', seen)]

    def run_on_host(self, fn, *a, **kw):
        from contextlib import ExitStack
        with ExitStack() as stack:
            for p in self.transport():
                stack.enter_context(p)
            return fn(*a, **kw)

    def adopt(self):
        return self.run_on_host(deploy.adopt, self.db, self.conn, self.me, actor='test')

    @unittest.skipUnless(MLDSA_OPENSSL, 'needs openssl 3.5 or later')
    def test_a_host_set_up_by_this_version_is_found_pinned_and_sent_version_2(self):
        self.set_up_host()
        got = self.adopt()
        self.assertEqual(got['state'], 'ready', got['output'])
        self.assertEqual(self.requests, ['STORAGEFORGE-RUN 2'])
        row = pqsign.pinned(self.conn, 'deploy', self.me)
        self.assertEqual((row['mode'], row['mldsa_capable'], row['runner_version']), ('required', 1, 2))
        self.assertEqual(row['mldsa_sha256'], pqsign.sha256_hex(self.keys()[1]))
        self.assertEqual(deploy.pq_flagged(self.conn), [])
        r = self.run_on_host(deploy.run, self.db, self.me, 'echo "ran as $(id -un)"', kind='shares', ref='x', mode='apply', actor='test')
        self.assertEqual(r['status'], 'ok', r['output'])
        self.assertEqual(self.requests[-1], 'STORAGEFORGE-RUN 2')
        self.assertIn('pq=verified', (self.tmp / 'log').read_text())
        inventory = {(x['kind'], x['host']): x for x in pqsign.verifiers(self.conn)}
        self.assertEqual(inventory[('deploy', self.me)]['signatures'], 'ed25519+mldsa87')

    def test_a_host_set_up_before_gets_version_1_and_is_flagged(self):
        self.set_up_host(pq=False)
        old = deploy.RUNNER_SCRIPT.replace("  'STORAGEFORGE-RUN 2') version=2 ;;\n", '')       # the runner of the version before
        self.assertNotEqual(old, deploy.RUNNER_SCRIPT)
        self.runner.write_text(old)
        got = self.adopt()
        self.assertEqual(got['state'], 'ready', got['output'])
        self.assertEqual(self.requests, ['STORAGEFORGE-RUN 2', 'STORAGEFORGE-RUN 1'], 'version 2 first, then version 1 for the old runner')
        self.assertIsNone(pqsign.pinned(self.conn, 'deploy', self.me))
        flagged = deploy.pq_flagged(self.conn)
        self.assertEqual([(f['host'], f['setup_again']) for f in flagged], [(self.me, 'set up deploy access again to get post-quantum signatures')])
        r = self.run_on_host(deploy.run, self.db, self.me, 'true', kind='shares', ref='x', mode='apply', actor='test')
        self.assertEqual((r['status'], self.requests[-1]), ('ok', 'STORAGEFORGE-RUN 1'), r['output'])

    def test_a_host_with_the_new_runner_and_no_key_is_flagged_too(self):
        self.set_up_host(pq=False)
        got = self.adopt()
        self.assertEqual(got['state'], 'ready', got['output'])
        self.assertEqual(self.requests, ['STORAGEFORGE-RUN 2'])
        self.assertIsNone(pqsign.pinned(self.conn, 'deploy', self.me))
        self.assertEqual(len(deploy.pq_flagged(self.conn)), 1)
        self.run_on_host(deploy.run, self.db, self.me, 'true', kind='shares', ref='x', mode='apply', actor='test')
        self.assertEqual(self.requests[-1], 'STORAGEFORGE-RUN 1')

    def test_a_preferred_host_is_recorded_as_one(self):
        stand_in = no_mldsa_openssl(self.tmp / 'bin')
        self.assertIn('preferred', self.set_up_host(openssl=stand_in))
        self.openssl = str(stand_in)
        got = self.adopt()
        self.assertEqual(got['state'], 'ready', got['output'])
        row = pqsign.pinned(self.conn, 'deploy', self.me)
        self.assertEqual(row['mode'], 'preferred')
        self.assertIn('post-quantum signature not checked', (self.tmp / 'log').read_text())

    @unittest.skipUnless(MLDSA_OPENSSL, 'needs openssl 3.5 or later')
    def test_a_twin_that_is_gone_or_another_stops_the_run_with_the_reason(self):
        self.set_up_host()
        self.assertEqual(self.adopt()['state'], 'ready')
        with vault.Vault(self.db, self.conn).unlock() as v:
            v.remove_key(deploy.PQ_KEY)
            deploy.ensure_pq_key(v)                      # another twin, which the host never pinned
        r = self.run_on_host(deploy.run, self.db, self.me, 'true', kind='shares', ref='x', mode='apply', actor='test')
        self.assertEqual(r['status'], 'failed')
        self.assertIn('pinned another ML-DSA-87 key', r['output'])
        self.assertNotIn('STORAGEFORGE-RUN 1', self.requests, 'never Ed25519 alone to a host that pinned a key')

    def test_enroll_records_what_the_setup_said_and_remove_forgets_it(self):
        from storageforge_index import access
        said = {'output': 'storageforge-pq-signatures: required\ndeploy access is ready', 'port': 22, 'via': 'password'}
        scripts = []

        def sudo(db, conn, addr, make, password, admin_user=None, admin_key=None):
            scripts.append(make('admin'))
            return said
        probe = {'status': 'ok', 'output': 'signed runs work\nstorageforge-pq: mode=required key=%s openssl-mldsa=yes\n'}
        twin = self.keys()[1]
        probe['output'] %= pqsign.sha256_hex(twin)
        with mock.patch.object(access, 'sudo_run', sudo), mock.patch.object(deploy, 'run', return_value=probe) as run:
            self.assertEqual(deploy.enroll(self.db, self.conn, self.me, 'pw', actor='test')['state'], 'ready')
        self.assertIn(pqsign.public_b64(twin), scripts[0], 'the setup pins the twin')
        self.assertEqual(pqsign.pinned(self.conn, 'deploy', self.me)['mode'], 'required')
        self.assertIsNone(run.call_args.kwargs.get('pq'), 'the probe is signed as the host pinned: version 2')
        self.assertIn('deploy.setup', self.conn.scalar("SELECT action FROM audit_log WHERE action = 'deploy.setup'"))
        detail = json.loads(self.conn.scalar("SELECT detail_json FROM audit_log WHERE action = 'deploy.setup'"))
        self.assertEqual(detail['pq_signatures'], 'required')
        said['output'] = 'deploy access removed'
        with mock.patch.object(access, 'sudo_run', sudo):
            deploy.enroll(self.db, self.conn, self.me, 'pw', actor='test', remove=True)
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM pq_verifiers'), 0)
        self.assertIn('mldsa87.pub', scripts[-1], 'the removal takes the pinned key away too')

    def test_retiring_the_host_forgets_its_deploy_pin_and_keeps_its_agent_pin(self):
        from storageforge_index import retire
        twin = self.keys()[1]
        pqsign.record(self.conn, 'deploy', self.me, mode='required', public=twin, capable=True, runner_version=2)
        pqsign.record(self.conn, 'agent', self.me, mode='required', public=twin)
        retire.retire(self.conn, self.me)
        self.assertIsNone(pqsign.pinned(self.conn, 'deploy', self.me))
        self.assertEqual(pqsign.pinned(self.conn, 'agent', self.me)['mldsa_sha256'], pqsign.sha256_hex(twin),
                         'the agent stays, and its host still takes only requests signed with both')


# ── the agent ───────────────────────────────────────────────────────
class AgentSignatures(unittest.TestCase):
    """pqsign-agent: requests and manifests carry both signatures for a host whose controller signers pinned the twin, and Ed25519
    alone for the others, which are flagged. The setup pins the twin only where the program reads mldsa87 lines."""

    MARKED = b'\x7fELF a storageforge-agentctl that knows STORAGEFORGE-MLDSA87-V1 ' + b'\x00' * 64
    OLD = b'\x7fELF a storageforge-agentctl from before ' + b'\x00' * 64

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': SECRET.decode(), 'STORAGEFORGE_DATA_DIR': str(self.tmp / 'data')})
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop('STORAGEFORGE_ENCLAVE', None)
        self.db = dbfactory.make(self, self.tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        vault.Vault(self.db, self.conn, SECRET).init()
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port, machine_id) VALUES ('nas', '10.0.0.3', 22, :m)", {'m': 'b' * 32})
        with vault.Vault(self.db, self.conn).unlock() as v:
            self.signing, self.login = sfagent.ensure_keys(v)
            self.twin = sfagent.ensure_pq_key(v)

    def host(self):
        from test_agent import Host
        h = Host(self, runtimes=())
        (h.root / 'etc/ssh').mkdir(parents=True, exist_ok=True)
        (h.root / 'etc/ssh/ssh_host_ed25519_key.pub').write_text(ed_line(ed25519.Ed25519PrivateKey.generate()) + ' root@nas\n')
        return h

    def setup(self, host, program, **kw):
        return host.run_setup(sfagent.setup_script(self.signing, self.login, program, mldsa_pub=self.twin, **kw), program)

    def signers_file(self, host):
        return (host.root / 'etc/storageforge-agent/controller_signers').read_text()

    def test_the_setup_pins_the_twin_where_the_program_reads_it(self):
        h = self.host()
        p = self.setup(h, self.MARKED)
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        self.assertEqual(self.signers_file(h), sfagent.signers_text(self.signing, self.twin) + '\n')
        got = pqsign.parse_signers(self.signers_file(h))
        self.assertEqual([s.namespaces for s in got.mldsa], [(sfagent.NS_REQUEST, sfagent.NS_MANIFEST)])
        self.assertEqual(got.mldsa[0].public, pqsign.public_raw(self.twin))
        out = p.stdout.decode()
        self.assertIn(f'mldsa87={pqsign.sha256_hex(self.twin)}', out)
        self.assertEqual(sfagent.record_pq(self.conn, 'nas', out, 'test')['mode'], 'required')
        # the same line pasted by an admin, for a monitoring-only host
        from storageforge_index import agentmonitor
        adopt_line = next(line for line in out.splitlines() if line.startswith('storageforge-agent-adopt'))
        self.assertTrue(agentmonitor.ADOPT_RE.search(adopt_line), adopt_line)

    def test_an_old_program_gets_the_ed25519_line_alone_and_the_host_is_flagged(self):
        h = self.host()
        p = self.setup(h, self.OLD)
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        self.assertEqual(self.signers_file(h), sfagent.signers_line(self.signing) + '\n')
        self.assertNotIn('mldsa87=', p.stdout.decode())
        self.assertIsNone(sfagent.record_pq(self.conn, 'nas', p.stdout.decode(), 'test'))
        self.conn.execute("INSERT INTO agents (host, enabled, state, fingerprint, updated_at, updated_by) VALUES ('nas', 1, 'running', 'SHA256:x', 1, 'test')")
        self.assertEqual([(f['host'], f['setup_again']) for f in sfagent.pq_flagged(self.conn)], [('nas', pqsign.SETUP_AGAIN['agent'])])
        # an action that works on an enrolled agent: Set up again, in place (sfagent.setup_again), never Install, which refuses it
        self.assertIn('storageforge-index agent setup-again HOST', pqsign.SETUP_AGAIN['agent'])

    def test_adding_the_twin_to_a_host_set_up_before_is_no_change_of_key_and_taking_it_away_is(self):
        h = self.host()
        self.assertEqual(self.setup(h, self.OLD).returncode, 0)
        p = self.setup(h, self.MARKED)
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        self.assertEqual(self.signers_file(h), sfagent.signers_text(self.signing, self.twin) + '\n')
        before = self.signers_file(h)
        p = self.setup(h, self.OLD)
        self.assertEqual(p.returncode, 7, 'an ML-DSA key taken away is a change a person accepts')
        self.assertEqual(self.signers_file(h), before)
        other = pqsign.public_line(pq_raw(mldsa.MLDSA87PrivateKey.generate()))
        p = h.run_setup(sfagent.setup_script(self.signing, self.login, self.MARKED, mldsa_pub=other), self.MARKED)
        self.assertEqual(p.returncode, 7, 'another ML-DSA key is another controller')
        self.assertEqual(self.signers_file(h), before)
        p = h.run_setup(sfagent.setup_script(self.signing, self.login, self.MARKED, accept_new_key=True, mldsa_pub=other), self.MARKED)
        self.assertEqual(p.returncode, 0)
        self.assertIn(pqsign.public_b64(other), self.signers_file(h))

    def test_requests_and_manifests_carry_both_signatures_only_where_pinned(self):
        sent = []

        def fake_send(_v, _c, _n, req, _t, log=None):
            sent.append(req)
            return 0, b'{"ok": true}\n', b''
        signers = sfagent.signers_text(self.signing, self.twin)

        def check(req, namespace=sfagent.NS_REQUEST):
            head, rest = req.split(b'\n', 1)
            plen, slen, body = rest.split(b'\n', 2)
            payload, sig = body[:int(plen)], body[int(plen):].decode()
            self.assertEqual(len(sig), int(slen))
            return pqsign.verify(payload, sig, signers, namespace), pqsign.verify_mldsa(payload, sig, signers, namespace)
        with mock.patch.object(sfagent, '_send', fake_send):
            sfagent.call(self.db, 'nas', 'status')
            with self.assertRaisesRegex(pqsign.PQSignError, 'there is none'):
                check(sent[-1])                    # not pinned yet: Ed25519 alone, which a pinned verifier refuses
            self.assertNotIn(pqsign.BEGIN.encode(), sent[-1])
            sfagent.record_pq(self.conn, 'nas', f'storageforge-agent-adopt {"b" * 32} ssh-ed25519 KEY mldsa87={pqsign.sha256_hex(self.twin)}', 'test')
            sfagent.call(self.db, 'nas', 'status')
            self.assertEqual(check(sent[-1]), ('controller', 'controller'))
        with vault.Vault(self.db, self.conn).unlock() as v:
            pq, public = sfagent._pq_signer(v, self.conn, 'nas')
            text, sig = sfagent.manifest(sfagent._signer(v), 'SHA256:x', 'b' * 32, 1, 'r/a@sha256:' + 'c' * 64, [], pq=pq, pq_public=public)
        self.assertEqual(pqsign.verify(text.encode(), sig, signers, sfagent.NS_MANIFEST), 'controller')
        self.assertEqual(pqsign.verify_mldsa(text.encode(), sig, signers, sfagent.NS_MANIFEST), 'controller')
        with self.assertRaises(pqsign.PQSignError):        # a request's signature is no manifest's
            pqsign.verify_mldsa(text.encode(), sig, signers.replace(sfagent.NS_MANIFEST, 'x'), sfagent.NS_REQUEST)

    def test_release_signatures_pass_through_whole(self):
        ed, pq = ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA87PrivateKey.generate()
        sig = pqsign.hybrid(ed, pq, b'digest\n', 'storageforge-agent-image')
        self.assertGreater(len(sig), 4096)
        folder = self.tmp / 'agentdir'
        (folder / 'plugins/x86_64').mkdir(parents=True)
        (folder / 'image.sig').write_text(sig)
        (folder / 'plugins/x86_64/probe.plugin.json').write_bytes(b'{"name": "probe"}')
        (folder / 'plugins/x86_64/probe.plugin.sig').write_text(sig)
        with mock.patch.dict(os.environ, {'STORAGEFORGE_AGENT_DIR': str(folder), 'STORAGEFORGE_AGENT_PLUGINS': str(folder / 'plugins')}), \
                mock.patch.object(sfagent.agenttunnel, 'plugins_dir', return_value=folder / 'plugins'):
            self.assertEqual(sfagent.image_signature(), sig)
            self.assertEqual(sfagent.release_plugin('x86_64', 'probe')[1], sig)
            (folder / 'plugins/x86_64/probe.plugin.sig').write_text(sig + '#' * pqsign.MAX_TEXT)
            with self.assertRaisesRegex(sfagent.AgentError, 'over 16 KiB'):
                sfagent.release_plugin('x86_64', 'probe')
            (folder / 'image.sig').write_text(sig + '#' * pqsign.MAX_TEXT)
            with self.assertRaisesRegex(sfagent.AgentError, 'is not an SSH signature'):
                sfagent.image_signature()


# ── release-signed things ───────────────────────────────────────────
class ReleaseSignatures(unittest.TestCase):
    """pqsign-release: the Toolbox catalog and the enclave image need the ML-DSA block once the release signers name an mldsa87 key."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.ed, self.pq = ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA87PrivateKey.generate()

    def test_the_catalog_needs_the_block_once_the_release_signers_name_an_mldsa_key(self):
        from storageforge_index import toolbox
        manifest = toolbox.manifest_of({}, 7)
        sig = pqsign.hybrid(self.ed, self.pq, manifest.encode(), toolbox.NAMESPACE)
        ed_only = deploy.sshsig(self.ed, manifest.encode(), toolbox.NAMESPACE)
        signers = self.tmp / 'release_signers'
        with mock.patch.object(toolbox, 'RELEASE_SIGNERS', signers):
            signers.write_text('# the release keys\n' + signers_text(self.ed, namespaces=toolbox.NAMESPACE))
            self.assertEqual(toolbox._official_from(manifest, sig, {}, 'update')['state'], 'release-signed', 'a block with no ML-DSA signer is ignored')
            self.assertEqual(toolbox._official_from(manifest, ed_only, {}, 'update')['state'], 'release-signed')
            signers.write_text(signers_text(self.ed, self.pq, namespaces=toolbox.NAMESPACE))
            self.assertEqual(toolbox._official_from(manifest, sig, {}, 'update')['state'], 'release-signed')
            self.assertEqual(toolbox._official_from(manifest, ed_only, {}, 'update')['state'], 'refused', 'the ML-DSA block is required now')
            other = pqsign.hybrid(self.ed, mldsa.MLDSA87PrivateKey.generate(), manifest.encode(), toolbox.NAMESPACE)
            self.assertEqual(toolbox._official_from(manifest, other, {}, 'update')['state'], 'refused')
            signers.write_text(signers_text(self.ed, namespaces=toolbox.NAMESPACE) + f'storageforge namespaces="{toolbox.NAMESPACE}" mldsa87 short\n')
            self.assertEqual(toolbox._official_from(manifest, sig, {}, 'update')['state'], 'refused', 'a broken mldsa87 line refuses, never relaxes')

    def test_the_enclave_image_needs_the_block_once_its_signers_name_an_mldsa_key(self):
        from storageforge_index import enclave_vm
        image = self.tmp / 'image'
        image.mkdir()
        (image / 'SHA256SUMS').write_text('0' * 64 + '  vmlinux\n')
        data = (image / 'SHA256SUMS').read_bytes()
        signers = self.tmp / 'allowed_signers'
        ns = enclave_vm.SIGN_NAMESPACE
        (image / 'SHA256SUMS.sig').write_text(pqsign.hybrid(self.ed, self.pq, data, ns))
        signers.write_text(signers_text(self.ed, self.pq, namespaces=ns))
        enclave_vm.image_signed(image, signers)
        (image / 'SHA256SUMS.sig').write_text(deploy.sshsig(self.ed, data, ns))
        with self.assertRaisesRegex(enclave_vm.EnclaveVMError, 'there is none'):
            enclave_vm.image_signed(image, signers)
        signers.write_text(signers_text(self.ed, namespaces=ns))
        enclave_vm.image_signed(image, signers)                      # an Ed25519-only signers file takes it as before
        signers.write_text(signers_text(self.ed, self.pq, namespaces=ns, principal='someone-else'))
        (image / 'SHA256SUMS.sig').write_text(pqsign.hybrid(self.ed, self.pq, data, ns))
        with self.assertRaisesRegex(enclave_vm.EnclaveVMError, 'not signed by storageforge'):
            enclave_vm.image_signed(image, signers)

    def test_sign_sh_signs_with_both_and_its_verify_checks_both(self):
        image = self.tmp / 'image'
        image.mkdir()
        (image / 'SHA256SUMS').write_text('0' * 64 + '  vmlinux\n')
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(self.tmp / 'release')], check=True)
        env = {**os.environ, 'PYTHONPATH': str(ROOT)}
        tool = [sys.executable, '-m', 'storageforge_index.pqsign']
        line = subprocess.run(tool + ['keygen', '--out', str(self.tmp / 'release.mldsa87'), '--namespaces', 'storageforge-enclave'],
                              capture_output=True, text=True, env=env, check=True).stdout.strip()
        sign = ROOT / 'enclave' / 'image' / 'sign.sh'
        shim = self.tmp / 'bin'
        shim.mkdir()
        (shim / 'python3').write_text(f'#!/bin/sh\nexec {sys.executable} "$@"\n')     # sign.sh runs python3: this one, which has cryptography
        (shim / 'python3').chmod(0o755)
        env['PATH'] = f'{shim}:{env["PATH"]}'
        (image / 'vmlinux').write_text('')
        subprocess.run(['sh', str(sign), str(image), str(self.tmp / 'release'), str(self.tmp / 'release.mldsa87')], check=True, capture_output=True, env=env)
        self.assertIn(pqsign.BEGIN, (image / 'SHA256SUMS.sig').read_text())
        (self.tmp / 'signers').write_text(f'storageforge namespaces="storageforge-enclave" {(self.tmp / "release.pub").read_text().strip()}\n{line}\n')
        verify = lambda: subprocess.run(['sh', str(sign), '--verify', str(image), str(self.tmp / 'signers')], capture_output=True, text=True, env=env)  # noqa: E731
        (image / 'SHA256SUMS').write_text(subprocess.run(['sha256sum', 'vmlinux'], cwd=image, capture_output=True, text=True).stdout)
        subprocess.run(['sh', str(sign), str(image), str(self.tmp / 'release'), str(self.tmp / 'release.mldsa87')], check=True, capture_output=True, env=env)
        ok = verify()
        self.assertEqual(ok.returncode, 0, ok.stderr)
        subprocess.run(['sh', str(sign), str(image), str(self.tmp / 'release')], check=True, capture_output=True, env=env)
        no = verify()
        self.assertEqual(no.returncode, 1)
        self.assertIn('(ML-DSA-87) signature is required here, and there is none', no.stderr)


# ── the SFNet directory ─────────────────────────────────────────────
try:
    from test_wave_keys import STEP_HARNESS, SfnetDirectoryCase
except ImportError:           # run as tests.test_x from the project folder
    from tests.test_wave_keys import STEP_HARNESS, SfnetDirectoryCase


class SfnetDirectory(SfnetDirectoryCase):
    """pqsign-sfnet: the directory is signed with the deploy signing key and its twin, checked with both on members and roaming peers."""

    def setUp(self):
        super().setUp()
        self.state = self.tmp / 'state'
        self.bin = self.tmp / 'bin'
        self.bin.mkdir()
        (self.bin / 'wg').write_text('#!/bin/bash\nexit 0\n')
        (self.bin / 'wg').chmod(0o755)
        self.env = {**os.environ, 'SFNET_STATE': str(self.state), 'PATH': f'{self.bin}:{os.environ["PATH"]}'}

    def step(self, *words, env=None):
        import shlex
        from storageforge_index import steps_infra
        script = STEP_HARNESS + 'APPLY=1\n' + steps_infra.SFNET_DIR_BASH + '\nt_sfnet_directory ' + ' '.join(shlex.quote(w) for w in words) + '\n'
        return subprocess.run(['bash', '-c', script], capture_output=True, text=True, env=env or self.env, timeout=30).stdout

    def words(self):
        from storageforge_index import steps_infra
        return ['present', *steps_infra._sfnet_directory_args(self.conn, {'params': {'state': 'present'}})]

    def test_the_record_carries_both_signatures_and_verify_needs_both_where_both_are_pinned(self):
        from storageforge_index import sfnet
        rec = self.sign(self.client())
        twin = pqsign.twin_public(self.conn, deploy.SIGNING_KEY)
        self.assertEqual(rec['signer_mldsa87'], twin)
        self.assertEqual(json.loads(rec['directory_json'])['format'], 1, 'the directory itself is as it was')
        got = sfnet.verify_directory(rec['directory_json'], rec['signature'], [self.signer], mldsa_signers=[twin])
        self.assertEqual(got['seq'], rec['directory']['seq'])
        self.assertEqual(sfnet.verify_directory(rec['directory_json'], rec['signature'], [self.signer])['seq'], got['seq'], 'Ed25519 alone where only it is pinned')
        ssh_only = rec['signature'].split(pqsign.BEGIN)[0]
        with self.assertRaisesRegex(sfnet.NetworkError, 'there is none'):
            sfnet.verify_directory(rec['directory_json'], ssh_only, [self.signer], mldsa_signers=[twin])
        other = pqsign.public_line(pq_raw(mldsa.MLDSA87PrivateKey.generate()))
        with self.assertRaisesRegex(sfnet.NetworkError, 'not among the signers'):
            sfnet.verify_directory(rec['directory_json'], rec['signature'], [self.signer], mldsa_signers=[other])

    @unittest.skipUnless(MLDSA_OPENSSL, 'needs openssl 3.5 or later')
    def test_a_member_checks_both_and_writes_only_what_verifies(self):
        self.sign(self.client())
        good = self.words()
        self.assertTrue(good[6], 'the plan carries the twin')                 # then whether the member is required from the start (fixsig)
        bad = good[:6] + [pqsign.public_b64(pq_raw(mldsa.MLDSA87PrivateKey.generate()))] + good[7:]
        out = self.step(*bad)
        self.assertIn('post-quantum (ML-DSA-87) signature of the directory is not for storageforge-sfnet-directory, or not by the key pinned here', out)
        self.assertFalse((self.state / 'directory.json').exists())
        rec = json.loads(base64.b64decode(good[1]))
        cut = base64.b64encode(rec['signature'].split(pqsign.BEGIN)[0].encode()).decode()
        out = self.step(*good[:3], cut, *good[4:])
        self.assertIn('is missing', out)
        self.assertFalse((self.state / 'directory.json').exists())
        out = self.step(*good)
        self.assertIn('directory.json holds the signed directory, seq 1', out)
        self.assertNotIn('not checked', out)

    def test_a_member_whose_openssl_cannot_says_so_and_writes(self):
        self.sign(self.client())
        no_mldsa_openssl(self.bin)
        out = self.step(*self.words())
        self.assertIn('openssl here cannot verify ML-DSA-87', out)
        self.assertIn('directory.json holds the signed directory, seq 1', out)

    @unittest.skipUnless(MLDSA_OPENSSL, 'needs openssl 3.5 or later')
    def test_a_roaming_peer_checks_both(self):
        from storageforge_index import sfnet
        self.sign(self.client(), public=True)
        self.step(*self.words())
        twin = pqsign.twin_public(self.conn, deploy.SIGNING_KEY)
        pull = lambda keys: subprocess.run(['bash', '-c', sfnet.mirror_pull_script(['http://127.0.0.1:9/x.json'], [self.signer], mldsa_signers=keys)],  # noqa: E731
                                           capture_output=True, text=True, env=self.env, timeout=60)
        p = pull([twin])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('took the signed directory, seq 1', p.stdout)
        p = pull([pqsign.public_line(pq_raw(mldsa.MLDSA87PrivateKey.generate()))])
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('not by a pinned key', p.stderr)


# ── the keys page ───────────────────────────────────────────────────
try:
    from test_wave_keys import NODE, PageCase
except ImportError:
    from tests.test_wave_keys import NODE, PageCase


@unittest.skipUnless(NODE, 'needs node')
class KeysPage(PageCase):
    """The vault key list shows an ML-DSA key with its kind and fingerprint, and offers it for no install and no binding."""

    def test_the_list_shows_the_kind_and_fingerprint_and_the_selects_leave_it_out(self):
        deploy.ensure_keys(self.v)
        deploy.ensure_pq_key(self.v)
        fp = next(k['fingerprint'] for k in self.v.list_keys() if k['name'] == deploy.PQ_KEY)
        admin = self.client()
        keys = admin.get('/api/keys').get_json()['keys']
        self.assertEqual(next(k for k in keys if k['name'] == deploy.PQ_KEY)['type'], 'mldsa87')
        got, _ = self.page(admin, r"""
globalThis.Option = function (label, value) { const o = document.createElement('option'); o.textContent = label; o.value = value; return o; };
for (const [tag, id] of [['div', 'ad-generate-key'], ['ul', 'keys'], ['select', 'instkey'], ['select', 'bindkey']]) document.body.append(Object.assign(document.createElement(tag), { id }));
setMe(await sfMe());
await loadKeys();
done({ items: document.querySelectorAll('#keys li').map((li) => li.textContent), inst: document.querySelectorAll('#instkey option').map((o) => o.value),
       bind: document.querySelectorAll('#bindkey option').map((o) => o.value) });
""", files=('adminview.js',))
        item = next(t for t in got['items'] if t.startswith(deploy.PQ_KEY))
        self.assertIn('ML-DSA-87 signing key', item)
        self.assertIn(fp, item)
        self.assertNotIn(deploy.PQ_KEY, got['inst'])
        self.assertNotIn(deploy.PQ_KEY, got['bind'])
        self.assertIn(deploy.SIGNING_KEY, got['inst'])


if __name__ == '__main__':
    if '--write-vectors' in sys.argv:
        write_vectors()
        print(f'wrote {len(make_cases())} cases to {VECTORS}')
    else:
        unittest.main()
