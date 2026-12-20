"""The signature fixes of the post-quantum re-audit (package fixsig): one grammar for the signature text, kept the same by every
verifier, and the findings about signatures around it.

Real crypto throughout: Python's cryptography, the agent's verifier built with cargo (the sigcheck example), the real ssh-keygen and
the real openssl (4.1.1 here) for the bash of the hosts, beside a stand-in openssl with no ML-DSA where a host cannot check one."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_wave_pqsign as wpq  # noqa: E402  (the vector builder, the keys and the stand-in openssl)
import test_wave_pqsign_rs as wrs  # noqa: E402  (the agent's verifier, built once)
from storageforge_index import pqsign, sfnet  # noqa: E402

PY_VECTORS = HERE / 'vectors' / 'pqsign'
RS_VECTORS = HERE / 'vectors' / 'pqsign-rs'
CARGO = shutil.which('cargo')


def vector_cases() -> list[dict]:
    """Every committed case of both vector sets, as (name, signers, namespace, message, signature bytes, expected)."""
    out = []
    for name in json.loads((PY_VECTORS / 'index.json').read_text())['cases']:
        c = json.loads((PY_VECTORS / f'{name}.json').read_text())
        out.append({'name': f'pqsign/{name}', 'signers': c['signers'], 'namespace': c['namespace'], 'message': base64.b64decode(c['message_b64']),
                    'signature': c['signature'].encode('utf-8'), 'expected': c['verdict'], 'signers_grammar': bool(c.get('signers_grammar'))})
    for d in sorted(p for p in RS_VECTORS.iterdir() if p.is_dir()):
        out.append({'name': f'pqsign-rs/{d.name}', 'signers': (d / 'signers').read_text(), 'namespace': (d / 'namespace').read_text(),
                    'message': (d / 'message').read_bytes(), 'signature': (d / 'signature').read_bytes(),
                    'expected': (d / 'expected').read_text().strip(), 'signers_grammar': False})
    return out


def host_pins(signers: str, namespace: str) -> tuple[str, list[str]]:
    """What a host pins, read from a well-formed signers file without pqsign: its ssh-ed25519 lines (allowed_signers) and the base64
    of each mldsa87 key for the namespace (mldsa87.pub). Hosts never read a signers file; their setup writes these two."""
    ssh, pq = [], []
    for line in signers.splitlines():
        w = line.split()
        if len(w) >= 4 and w[2] == 'ssh-ed25519':
            ssh.append(line + '\n')
        elif len(w) >= 4 and w[2] == 'mldsa87' and namespace in w[1].removeprefix('namespaces="').rstrip('"').split(','):
            pq.append(w[3])
    return ''.join(ssh), pq


BASH_HARNESS = pqsign.BASH_VERIFY + r"""
# the runner's order: the shape, the SSH signature with ssh-keygen, then the ML-DSA block against each key pinned for the namespace
c=$1 w=$2 ossl=${3:-openssl}
why=$(sf_sig_split "$c/signature" "$w") || { echo "shape: $why"; exit 1; }
names=$(ssh-keygen -Y find-principals -f "$c/allowed" -n "$(cat "$c/namespace")" -s "$w/sig.ssh" 2>/dev/null) || { echo "no principal"; exit 1; }
ok=
for n in $names; do
  if ssh-keygen -Y verify -f "$c/allowed" -I "$n" -n "$(cat "$c/namespace")" -s "$w/sig.ssh" <"$c/message" >/dev/null 2>&1; then ok=$n; break; fi
done
[[ -n $ok ]] || { echo "ssh: does not verify"; exit 1; }
shopt -s nullglob
pubs=("$c"/pub.*)
((${#pubs[@]})) || { echo "accept $ok"; exit 0; }
for p in "${pubs[@]}"; do
  why=$(sf_mldsa_verify "$c/signature" "$c/message" "$p" "$(cat "$c/namespace")" "$w" "$ossl"); rc=$?
  ((rc == 0)) && { echo "accept $ok"; exit 0; }
  ((rc == 2)) && { echo "openssl cannot"; exit 2; }
done
echo "mldsa: $why"; exit 1
"""


def write_case(d: Path, case: dict) -> None:
    d.mkdir(parents=True)
    ssh, pq = host_pins(case['signers'], case['namespace'])
    (d / 'signers').write_text(case['signers'])
    (d / 'allowed').write_text(ssh)
    (d / 'namespace').write_text(case['namespace'])
    (d / 'message').write_bytes(case['message'])
    (d / 'signature').write_bytes(case['signature'])
    for i, k in enumerate(pq):
        (d / f'pub.{i}').write_text(k + '\n')


def python_verdict(case: dict) -> str:
    try:
        pqsign.verify(case['message'], case['signature'].decode('utf-8'), case['signers'], case['namespace'])
        return 'accept'
    except pqsign.PQSignError:
        return 'refuse'


def rust_verdict(d: Path) -> str:
    p = subprocess.run([str(wrs.sigcheck()), str(d / 'signers'), (d / 'namespace').read_text(), str(d / 'message'), str(d / 'signature')],
                       capture_output=True, text=True, timeout=60)
    assert p.returncode in (0, 1), p.stderr
    return 'accept' if p.returncode == 0 else 'refuse'


def bash_verdict(d: Path, work: Path) -> str:
    work.mkdir()
    p = subprocess.run(['bash', '-c', BASH_HARNESS, 'harness', str(d), str(work)], capture_output=True, text=True, timeout=60)
    assert p.returncode in (0, 1), p.stdout + p.stderr
    return 'accept' if p.returncode == 0 else 'refuse'


def pull_verdict(case: dict, d: Path, work: Path) -> str:
    """The roaming peer's check: the grammar and mldsa_ok the pull script carries, run as it runs them, with ssh-keygen between."""
    work.mkdir()
    g: dict = {}
    exec('import subprocess, sys\n' + pqsign.SHAPE_PY + sfnet._PULL_MLDSA, g)        # noqa: S102  (the script's own text)
    _, pins = host_pins(case['signers'], case['namespace'])
    try:
        ssh_b64, pq_b64 = g['sig_shape'](case['signature'].decode('utf-8'))
    except ValueError:
        return 'refuse'
    (work / 'ssh.sig').write_text(pqsign.SSH_BEGIN + '\n' + ssh_b64 + '\n' + pqsign.SSH_END + '\n')
    found = subprocess.run(['ssh-keygen', '-Y', 'find-principals', '-f', str(d / 'allowed'), '-n', case['namespace'], '-s', str(work / 'ssh.sig')],
                           capture_output=True, text=True)
    if found.returncode != 0 or not any(subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', str(d / 'allowed'), '-I', n, '-n', case['namespace'],
                                                        '-s', str(work / 'ssh.sig')], input=case['message'], capture_output=True).returncode == 0
                                        for n in found.stdout.split()):
        return 'refuse'
    try:
        g['mldsa_ok'](pq_b64, case['message'].decode('latin-1'), pins, case['namespace'], work)
    except SystemExit:
        return 'refuse'
    return 'accept'


@unittest.skipUnless(CARGO and wpq.MLDSA_OPENSSL, 'needs cargo for the agent and openssl 3.5 or later for the hosts')
class OneGrammar(unittest.TestCase):
    """sig-2 and block-before-ssh: every case of both vector sets gets the same verdict from Python, the agent, the bash a host runs
    (storageforge-run's order: sf_sig_split, ssh-keygen, sf_mldsa_verify) and a roaming peer's pull script."""

    def setUp(self):
        wrs.sigcheck()
        self.tmp = Path(tempfile.mkdtemp(prefix='fixsig-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_every_vector_gets_one_verdict_from_every_verifier(self):
        cases = vector_cases()
        self.assertGreater(len([c for c in cases if c['name'].startswith('pqsign/shape-')]), 15)
        for i, case in enumerate(cases):
            with self.subTest(case['name']):
                d = self.tmp / f'c{i}'
                write_case(d, case)
                got = {'python': python_verdict(case), 'rust': rust_verdict(d)}
                if not case['signers_grammar']:          # hosts and peers pin keys their setup wrote, and read no signers file
                    got['bash'] = bash_verdict(d, self.tmp / f'b{i}')
                    if case['message'].isascii():        # the pull script signs a directory's JSON text
                        got['pull'] = pull_verdict(case, d, self.tmp / f'p{i}')
                self.assertEqual(set(got.values()), {case['expected']}, got)

    def test_the_pull_script_carries_the_grammar_word_for_word(self):
        script = sfnet.mirror_pull_script(['https://c.example/sfnet/directory.json'], ['ssh-ed25519 AAAA'], mldsa_signers=[pqsign.public_line(b'\x01' * 2592)])
        self.assertIn(pqsign.SHAPE_PY.strip(), script)
        self.assertIn(sfnet._PULL_MLDSA.strip(), script)


class NothingBeforeTheGrammar(unittest.TestCase):
    """sig-2: the owner CLI and toolbox.verify hand the grammar the text as it is, so they refuse what pqsign.verify, the agent and the
    hosts refuse: no newline translation (CR-only line ends), no Unicode strip (NBSP, VT, FF, U+2028, \\x1c at either end)."""

    def setUp(self):
        from storageforge_index import toolbox
        self.toolbox = toolbox
        ed, _, pq, _ = wpq.fixed_keys()
        self.ns = toolbox.NAMESPACE
        self.data = b'a catalog\n'
        self.text = pqsign.hybrid(ed, pq, self.data, self.ns)
        self.signers = wpq.signers_text(ed, pq, namespaces=self.ns)
        self.tmp = Path(tempfile.mkdtemp(prefix='fixsig-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def cli(self, text: str):
        (self.tmp / 'signers').write_text(self.signers)
        (self.tmp / 'data').write_bytes(self.data)
        (self.tmp / 'sig').write_bytes(text.encode('utf-8'))
        return subprocess.run([sys.executable, '-m', 'storageforge_index.pqsign', 'verify', '--signers', str(self.tmp / 'signers'), '--namespace',
                               self.ns, '--signature', str(self.tmp / 'sig'), str(self.tmp / 'data')],
                              capture_output=True, text=True, env={**os.environ, 'PYTHONPATH': str(HERE.parent)})

    def test_the_cli_reads_the_signature_as_it_is(self):
        self.assertEqual(self.cli(self.text).returncode, 0)
        self.assertEqual(self.cli(self.text.replace('\n', '\r\n')).returncode, 0)           # CRLF is in the grammar
        p = self.cli(self.text.replace('\n', '\r'))
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn('refused', p.stderr)
        with self.assertRaises(pqsign.PQSignError):
            pqsign.verify(self.data, self.text.replace('\n', '\r'), self.signers, self.ns)
        self.assertEqual(self.cli(self.text + '\u00a0').returncode, 1)

    def test_toolbox_verify_strips_nothing_the_grammar_refuses(self):
        self.toolbox._verify_cached.cache_clear()
        self.assertEqual(self.toolbox.verify(self.data, self.text, self.signers), 'storageforge')
        self.assertEqual(self.toolbox.verify(self.data, '\n  ' + self.text + ' \t\r\n\n', self.signers), 'storageforge')
        for name, text in (('trailing NBSP', self.text + '\u00a0'), ('leading VT and FF', '\x0b\x0c' + self.text),
                           ('trailing U+2028', self.text + '\u2028'), ('leading \\x1c', '\x1c' + self.text)):
            with self.subTest(name):
                self.assertIsNone(self.toolbox.verify(self.data, text, self.signers))
                with self.assertRaises(pqsign.PQSignError):
                    pqsign.verify(self.data, text, self.signers, self.ns)


class SignersLines(unittest.TestCase):
    """sig-1, downgrade-5: a signers line ssh-keygen would skip is refused, so a mistyped ML-DSA line can never make the ML-DSA
    signature optional (the vectors signers-type-* run the same through the agent); the SSH lines ssh-keygen reads still pass."""

    def setUp(self):
        ed, _, pq, _ = wpq.fixed_keys()
        self.ed_line = wpq.signers_text(ed).strip()
        self.ed_key = self.ed_line.split()[-1]
        self.b64 = base64.b64encode(wpq.pq_raw(pq)).decode()

    def parse(self, line: str):
        return pqsign.parse_signers(self.ed_line + '\n' + line + '\n')

    def test_a_line_ssh_keygen_would_skip_is_refused(self):
        for name, line in (('glued', f'storageforge namespaces="ns" mldsa87{self.b64}'),
                           ('type left out', f'storageforge namespaces="ns" {self.b64}'),
                           ('quoted type', f'storageforge namespaces="ns" "mldsa87" {self.b64}'),
                           ('dilithium5', f'storageforge namespaces="ns" dilithium5 {self.b64}'),
                           ('ML-DSA key under ssh-ed25519', f'storageforge namespaces="ns" ssh-ed25519 {self.b64}'),
                           ('glued, upper case', f'storageforge namespaces="ns" ML-DSA-87{self.b64[:60]}'),
                           ('unknown type, short key', f'storageforge namespaces="ns" dilithium5 {self.ed_key}'),
                           ('no type, short key', f'storageforge namespaces="ns" {self.ed_key}'),
                           ('no key', 'storageforge namespaces="ns" ssh-ed25519')):
            with self.subTest(name), self.assertRaisesRegex(pqsign.PQSignError, 'signers line 2'):
                self.parse(line)

    def test_ssh_lines_ssh_keygen_reads_still_pass(self):
        for line in (f'storageforge cert-authority,namespaces="ns" ssh-ed25519 {self.ed_key}',
                     f'storageforge ssh-ed25519 {self.ed_key}',
                     f'a,b namespaces="ns" ecdsa-sha2-nistp256 {self.ed_key} a comment',
                     f'storageforge namespaces="ns" ssh-ed25519 {self.ed_key} beside its mldsa87 twin',
                     f'storageforge namespaces="ns-mldsa" ssh-ed25519 {self.ed_key}'):
            with self.subTest(line):
                got = self.parse(line)
                self.assertEqual(got.mldsa, [])
                self.assertIn(line, got.ssh)
        got = self.parse(f'storageforge namespaces="ns" mldsa87 {self.b64} its comment')
        self.assertEqual(len(got.mldsa), 1)


class Principals(unittest.TestCase):
    """sig-5: the ML-DSA half takes any mldsa87 signer of the namespace, as the rule and the agent do; the SSH half keeps its principal."""

    def setUp(self):
        self.ed, _, self.pq, self.other_pq = wpq.fixed_keys()
        self.tmp = Path(tempfile.mkdtemp(prefix='fixsig-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_an_mldsa87_line_under_another_principal_counts(self):
        from storageforge_index import enclave_vm
        ns = enclave_vm.SIGN_NAMESPACE
        data = b'abc  vmlinux\n'
        text = pqsign.hybrid(self.ed, self.pq, data, ns)
        signers = wpq.signers_text(self.ed, namespaces=ns) + pqsign.signer_line('release', ns, wpq.pq_raw(self.pq)) + '\n'
        self.assertEqual(pqsign.verify(data, text, signers, ns, principal='storageforge'), 'storageforge')
        self.assertEqual(pqsign.verify_mldsa(data, text, signers, ns), 'release')
        # the SSH half still binds the principal it is asked for
        with self.assertRaisesRegex(pqsign.PQSignError, 'Ed25519'):
            pqsign.verify(data, text, signers, ns, principal='release')
        # and the ML-DSA half still needs a pinned key: another key under the asked principal is refused
        other = wpq.signers_text(self.ed, namespaces=ns) + pqsign.signer_line('storageforge', ns, wpq.pq_raw(self.other_pq)) + '\n'
        with self.assertRaisesRegex(pqsign.PQSignError, 'not among the signers'):
            pqsign.verify(data, text, other, ns, principal='storageforge')
        # the server's check before it starts the enclave image, as sign.sh signs one
        img = self.tmp / 'img'
        img.mkdir()
        (img / 'SHA256SUMS').write_bytes(data)
        (img / 'SHA256SUMS.sig').write_text(text)
        (self.tmp / 'signers').write_text(signers)
        enclave_vm.image_signed(img, self.tmp / 'signers', 'storageforge')
        # the owner tool
        p = subprocess.run([sys.executable, '-m', 'storageforge_index.pqsign', 'verify', '--signers', str(self.tmp / 'signers'), '--namespace', ns,
                            '--principal', 'storageforge', '--signature', str(img / 'SHA256SUMS.sig'), str(img / 'SHA256SUMS')],
                           capture_output=True, text=True, env={**os.environ, 'PYTHONPATH': str(HERE.parent)})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('Ed25519 and ML-DSA-87', p.stdout)


@unittest.skipUnless(shutil.which('ssh-keygen') and shutil.which('sha256sum'), 'needs ssh-keygen and sha256sum')
class SignShVerify(unittest.TestCase):
    """sig-6: enclave/image/sign.sh --verify finds an mldsa87 line whatever the spacing, and a line written wrong is refused, as the
    server (enclave_vm.image_signed) refuses them."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='fixsig-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.image = self.tmp / 'image'
        self.image.mkdir()
        (self.image / 'vmlinux').write_text('a kernel')
        (self.image / 'SHA256SUMS').write_text(subprocess.run(['sha256sum', 'vmlinux'], cwd=self.image, capture_output=True, text=True).stdout)
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(self.tmp / 'release')], check=True)
        self.sign = HERE.parent / 'enclave' / 'image' / 'sign.sh'
        shim = self.tmp / 'bin'
        shim.mkdir()
        (shim / 'python3').write_text(f'#!/bin/sh\nexec {sys.executable} "$@"\n')     # sign.sh runs python3: this one, which has cryptography
        (shim / 'python3').chmod(0o755)
        self.env = {**os.environ, 'PATH': f'{shim}:{os.environ["PATH"]}'}
        _, _, pq, _ = wpq.fixed_keys()
        self.b64 = base64.b64encode(wpq.pq_raw(pq)).decode()
        self.ed = ' '.join((self.tmp / 'release.pub').read_text().split()[:2])
        # signed with the Ed25519 release key alone: what a signers file naming an ML-DSA key must refuse
        subprocess.run(['sh', str(self.sign), str(self.image), str(self.tmp / 'release')], check=True, capture_output=True, env=self.env)

    def verify(self, pq_line: str):
        (self.tmp / 'signers').write_text(f'storageforge namespaces="storageforge-enclave" {self.ed}\n{pq_line}\n')
        return subprocess.run(['sh', str(self.sign), '--verify', str(self.image), str(self.tmp / 'signers')], capture_output=True, text=True, env=self.env)

    def test_an_mldsa87_line_with_tabs_or_written_wrong_is_not_skipped(self):
        from storageforge_index import enclave_vm
        for name, line in (('tabs', f'storageforge\tnamespaces="storageforge-enclave"\tmldsa87\t{self.b64}'),
                           ('a tab before', f'storageforge namespaces="storageforge-enclave"\tmldsa87 {self.b64}'),
                           ('leading spaces', f'  storageforge namespaces="storageforge-enclave" mldsa87 {self.b64}'),
                           ('upper case', f'storageforge namespaces="storageforge-enclave" MLDSA87 {self.b64}'),
                           ('ML-DSA-87', f'storageforge namespaces="storageforge-enclave" ML-DSA-87 {self.b64}')):
            with self.subTest(name):
                p = self.verify(line)
                self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                self.assertNotIn('signed by storageforge', p.stdout)
                with self.assertRaises(enclave_vm.EnclaveVMError):            # and the server agrees
                    enclave_vm.image_signed(self.image, self.tmp / 'signers')
        # a comment that names one is not a signer line
        p = self.verify('# storageforge namespaces="storageforge-enclave" mldsa87 (the key goes here)')
        self.assertEqual(p.returncode, 0, p.stderr)


    def test_the_shape_is_checked_with_ed25519_only_signers_as_the_server_does(self):
        """sig-6: a signature the server refuses by its shape is refused here too, whatever the signers name."""
        from storageforge_index import enclave_vm
        seed = self.tmp / 'pq.key'
        seed.write_text(pqsign.SEED_HEADER + ' ' + base64.b64encode(b'\x07' * 32).decode() + '\n')
        subprocess.run(['sh', str(self.sign), str(self.image), str(self.tmp / 'release'), str(seed)], check=True, capture_output=True, env=self.env)
        sig = self.image / 'SHA256SUMS.sig'
        good = sig.read_text()
        block = pqsign.BEGIN + good.split(pqsign.BEGIN, 1)[1]
        (self.tmp / 'signers').write_text(f'storageforge namespaces="storageforge-enclave" {self.ed}\n')
        for name, text, ok in (('as signed', good, True), ('block appended twice', good + block, False), ('junk after', good + 'hello\n', False)):
            with self.subTest(name):
                sig.write_text(text)
                p = subprocess.run(['sh', str(self.sign), '--verify', str(self.image), str(self.tmp / 'signers')], capture_output=True, text=True, env=self.env)
                self.assertEqual(p.returncode, 0 if ok else 1, p.stdout + p.stderr)
                if ok:
                    enclave_vm.image_signed(self.image, self.tmp / 'signers')
                else:
                    self.assertNotIn('signed by storageforge', p.stdout)
                    with self.assertRaises(enclave_vm.EnclaveVMError):        # the server refuses the same
                        enclave_vm.image_signed(self.image, self.tmp / 'signers')


class Keygen(unittest.TestCase):
    """upgrade-7: pqsign keygen never overwrites the seed or its .pub, and never writes through a symlink."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='fixsig-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def keygen(self, out: Path):
        return subprocess.run([sys.executable, '-m', 'storageforge_index.pqsign', 'keygen', '--out', str(out)], capture_output=True, text=True,
                              env={**os.environ, 'PYTHONPATH': str(HERE.parent)})

    def test_a_stale_pub_a_symlink_and_a_dangling_symlink_are_refused_and_nothing_is_made(self):
        first = self.keygen(self.tmp / 'rel.key')
        self.assertEqual(first.returncode, 0, first.stderr)
        old_line = (self.tmp / 'rel.key.pub').read_text()
        (self.tmp / 'rel.key').rename(self.tmp / 'offline.key')         # the seed moved to offline storage, its .pub kept
        again = self.keygen(self.tmp / 'rel.key')
        self.assertEqual(again.returncode, 2)
        self.assertIn('never overwritten', again.stderr)
        self.assertEqual((self.tmp / 'rel.key.pub').read_text(), old_line)
        self.assertFalse((self.tmp / 'rel.key').exists(), 'no seed without its line')
        victim = self.tmp / 'victim'
        victim.write_text('mine\n')
        (self.tmp / 'new.key.pub').symlink_to(victim)
        self.assertEqual(self.keygen(self.tmp / 'new.key').returncode, 2)
        self.assertEqual(victim.read_text(), 'mine\n')
        self.assertFalse((self.tmp / 'new.key').exists())
        (self.tmp / 'dangling.key.pub').symlink_to(self.tmp / 'nowhere')
        self.assertEqual(self.keygen(self.tmp / 'dangling.key').returncode, 2)
        self.assertFalse((self.tmp / 'nowhere').exists(), 'nothing is created through a dangling symlink')
        self.assertFalse((self.tmp / 'dangling.key').exists())
        (self.tmp / 'seedlink.key').symlink_to(self.tmp / 'elsewhere')
        self.assertEqual(self.keygen(self.tmp / 'seedlink.key').returncode, 2)
        self.assertFalse((self.tmp / 'elsewhere').exists())
        self.assertFalse((self.tmp / 'seedlink.key.pub').exists())


class Evidence(unittest.TestCase):
    """sig-4, downgrade-9: the evidence export is signed by the deploy key and its ML-DSA-87 twin, and the recipe it hands out checks
    both halves. A real vault, real keys, and the command the auditor is told to run."""

    def setUp(self):
        from unittest import mock

        import dbfactory
        from storageforge_index import vault
        self.tmp = Path(tempfile.mkdtemp(prefix='fixsig-'))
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
        with vault.Vault(self.db, self.conn).unlock() as v:
            from storageforge_index import deploy
            deploy.ensure_keys(v)                    # a deploy key, as after the first setup; its twin is not made yet

    def verify(self, doc: str, sig: str, signers: str):
        # the export as the Security page saves it (pm-inventory-10: the recipe reads it as it is, with nothing extracted by hand)
        (self.tmp / 'storageforge-evidence.json').write_text(json.dumps({'document': doc, 'signature': sig, 'signers': signers}, indent=1))
        # the recipe as handed out, run where the file is
        cmd = [sys.executable] + secplus_recipe()[1:]
        return subprocess.run(cmd, cwd=self.tmp, capture_output=True, text=True, env={**os.environ, 'PYTHONPATH': str(HERE.parent)})

    def test_both_signatures_and_a_recipe_that_checks_both(self):
        from storageforge_index import cryptoinventory, deploy, secplus
        self.assertIsNone(pqsign.twin_public(self.conn, deploy.SIGNING_KEY))
        r = secplus.evidence(self.db, self.conn, None, None, None, 'auditor')
        twin = pqsign.twin_public(self.conn, deploy.SIGNING_KEY)
        self.assertTrue(twin, 'the twin is made the first time evidence is signed')
        self.assertIn(pqsign.BEGIN, r['signature'])
        self.assertEqual(pqsign.parse_signers(r['signers']).for_namespace('storageforge-evidence')[0].public, pqsign.public_raw(twin))
        self.assertIn(r['signer_mldsa87'], r['signers'])
        good = self.verify(r['document'], r['signature'], r['signers'])
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertIn('Ed25519 and ML-DSA-87', good.stdout)
        ssh_only = r['signature'][:r['signature'].index(pqsign.BEGIN)]
        self.assertEqual(self.verify(r['document'], ssh_only, r['signers']).returncode, 1, 'the Ed25519 half alone is refused')
        self.assertEqual(self.verify(r['document'].replace('auditor', 'auditer'), r['signature'], r['signers']).returncode, 1)
        other = pqsign.signer_line('storageforge', ['storageforge-evidence'], wpq.mldsa.MLDSA87PrivateKey.generate().public_key().public_bytes_raw())
        swapped = r['signers'].replace(r['signer_mldsa87'], other)
        self.assertEqual(self.verify(r['document'], r['signature'], swapped).returncode, 1, 'another ML-DSA-87 key is refused')
        rows = {x['id']: x for x in cryptoinventory.rows(cryptoinventory.inventory(self.conn))}
        self.assertEqual(rows['evidence-signatures']['status'], 'hybrid')


class PreferredRunners(unittest.TestCase):
    """sig-3, downgrade-4: a deploy host set up 'preferred' whose openssl cannot verify ML-DSA-87 is labelled Ed25519 and flagged, its
    runner says on each run whether it checked the ML-DSA-87 signature, and the controller's record follows what it said. The host is
    the real runner in a folder, as in test_wave_pqsign.DeployFlow, whose helpers these are."""
    setUp = wpq.DeployFlow.setUp
    keys, set_up_host, transport, run_on_host, adopt = (wpq.DeployFlow.keys, wpq.DeployFlow.set_up_host, wpq.DeployFlow.transport,
                                                        wpq.DeployFlow.run_on_host, wpq.DeployFlow.adopt)

    def preferred_host(self):
        self.stand_in = wpq.no_mldsa_openssl(self.tmp / 'bin')
        self.assertIn('preferred', self.set_up_host(openssl=self.stand_in))
        self.openssl = str(self.stand_in)
        got = self.adopt()
        self.assertEqual(got['state'], 'ready', got['output'])

    def deploy(self, script='echo ran'):
        from storageforge_index import deploy
        r = self.run_on_host(deploy.run, self.db, self.me, script, kind='shares', ref='x', mode='apply', actor='test')
        self.assertEqual(r['status'], 'ok', r['output'])
        return r

    def view(self):
        from storageforge_index import cryptoinventory, deploy
        v = {(x['kind'], x['host']): x for x in pqsign.verifiers(self.conn)}[('deploy', self.me)]
        row = {x['id']: x for x in cryptoinventory.rows(cryptoinventory.inventory(self.conn))}[f'verifier:deploy:{self.me}']
        return v, row, [f['host'] for f in deploy.pq_flagged(self.conn)]

    def test_a_host_whose_openssl_cannot_is_ed25519_and_flagged(self):
        self.preferred_host()
        v, row, flagged = self.view()
        self.assertEqual((v['mode'], v['signatures'], v['needs'], v['openssl_mldsa']), ('preferred', 'ed25519', 'openssl', False))
        self.assertIn('older than 3.5', v['setup_again'])
        self.assertEqual(flagged, [self.me])
        self.assertEqual(row['status'], 'needs-action')
        self.assertIn('not checked', row['mechanism'])
        self.assertIn('upgrade it, then set up deploy access again', row['action'])
        r = self.deploy()
        self.assertRegex(r['output'], r'(?m)^storageforge-run-pq: [0-9a-f]{32} unchecked: ')
        self.assertIn('ran', r['output'])

    @unittest.skipUnless(wpq.MLDSA_OPENSSL, 'needs openssl 3.5 or later')
    def test_the_record_follows_what_each_run_said(self):
        self.preferred_host()
        self.openssl = wpq.OPENSSL                       # the host's openssl upgraded to 3.5 or later, no new setup
        r = self.deploy()
        self.assertRegex(r['output'], r'(?m)^storageforge-run-pq: [0-9a-f]{32} verified$')
        v, row, flagged = self.view()
        self.assertEqual((v['signatures'], v['needs'], v['setup_again'], v['openssl_mldsa']), ('ed25519+mldsa87', None, None, True))
        self.assertEqual((row['status'], flagged), ('hybrid', []))
        self.openssl = str(self.stand_in)                # and back to one that cannot
        self.deploy()
        v, row, flagged = self.view()
        self.assertEqual((v['signatures'], row['status'], flagged), ('ed25519', 'needs-action', [self.me]))

    @unittest.skipUnless(wpq.MLDSA_OPENSSL, 'needs openssl 3.5 or later')
    def test_what_the_script_prints_counts_for_nothing(self):
        self.preferred_host()
        fake = 'storageforge-run-pq: ' + 'f' * 32 + ' verified'
        self.deploy(f'echo "{fake}"')                    # a line the script itself prints, under a nonce that is not this run's
        self.assertEqual(self.view()[0]['openssl_mldsa'], False)
        self.set_up_host()                               # a required host: its runner says nothing, and a script line is not read
        self.openssl = wpq.OPENSSL
        self.adopt()
        self.conn.execute('UPDATE pq_verifiers SET mode = :m, mldsa_capable = 0 WHERE host = :h', {'m': 'preferred', 'h': self.me})
        self.deploy(f'echo "{fake}"')
        self.assertEqual(self.view()[0]['openssl_mldsa'], False, 'a required runner reports nothing, so the record is left alone')


class SfnetSticky(wpq.SfnetDirectoryCase):
    """downgrade-12, sig-7, sig-8: the SFNet directory's ML-DSA-87 check is sticky on members and roaming peers, starts out required
    where the controller knows the member's openssl can, a missing openssl is reported and not a crash, and an Ansible run shows the
    note. The real step and pull script in bash, with ssh-keygen, the real openssl and a stand-in from before 3.5."""

    def setUp(self):
        super().setUp()
        self.state = self.tmp / 'state'
        self.bin = self.tmp / 'bin'
        self.bin.mkdir()
        (self.bin / 'wg').write_text('#!/bin/bash\nexit 0\n')
        (self.bin / 'wg').chmod(0o755)
        self.env = {**os.environ, 'SFNET_STATE': str(self.state), 'PATH': f'{self.bin}:{os.environ["PATH"]}'}
        # a PATH with what the pull script needs and no openssl at all, as on a minimal Alpine peer
        self.bare = self.tmp / 'bare'
        self.bare.mkdir()
        for tool in ('bash', 'env', 'python3', 'ssh-keygen', 'curl', 'mktemp', 'rm', 'mkdir', 'cat'):
            (self.bare / tool).symlink_to(shutil.which(tool))
        (self.bare / 'wg').symlink_to(self.bin / 'wg')

    def step(self, *words, env=None):
        import shlex

        from storageforge_index import steps_infra
        script = wpq.STEP_HARNESS + 'APPLY=1\n' + steps_infra.SFNET_DIR_BASH + '\nt_sfnet_directory ' + ' '.join(shlex.quote(w) for w in words) + '\n'
        return subprocess.run(['bash', '-c', script], capture_output=True, text=True, env=env or self.env, timeout=30).stdout

    def words(self, host='nas'):
        from storageforge_index import steps_infra
        return ['present', *steps_infra._sfnet_directory_args(self.conn, {'host': host, 'params': {'state': 'present'}})]

    def fresh(self):
        """The member's copy gone, its marker kept: the next step writes again."""
        for f in ('directory.json', 'seq'):
            (self.state / f).unlink(missing_ok=True)

    @unittest.skipUnless(wpq.MLDSA_OPENSSL, 'needs openssl 3.5 or later')
    def test_a_member_that_checked_once_refuses_what_it_cannot_check(self):
        self.sign(self.client())
        out = self.step(*self.words())
        self.assertIn('directory.json holds the signed directory, seq 1', out)
        self.assertTrue((self.state / 'pq_required').exists(), 'the first ML-DSA check leaves the marker')
        self.fresh()
        wpq.no_mldsa_openssl(self.bin)
        out = self.step(*self.words())
        self.assertIn('this member requires the post-quantum signature', out)
        self.assertFalse((self.state / 'directory.json').exists())
        out = self.step(*self.words()[:6], '', '')         # a plan with no ML-DSA key in it
        self.assertIn('the directory this plan brings has none', out)
        self.assertFalse((self.state / 'directory.json').exists())

    def test_a_member_the_controller_knows_can_check_starts_required(self):
        from storageforge_index import deploy as d
        self.sign(self.client())
        self.assertEqual(self.words()[7], '', 'nothing known about nas: not required')
        d.set_access(self.conn, 'nas', 'ready', '', 'test')
        pqsign.record(self.conn, 'deploy', 'nas', mode='preferred', public='ab' * 32, capable=False)
        self.assertEqual(self.words()[7], '')
        pqsign.checked(self.conn, 'deploy', 'nas', True)
        self.assertEqual(self.words()[7], 'required')
        self.assertEqual(self.words('web')[7], '')
        wpq.no_mldsa_openssl(self.bin)
        out = self.step(*self.words())
        self.assertIn('this member requires the post-quantum signature', out)
        self.assertFalse((self.state / 'directory.json').exists())
        out = self.step(*self.words('web'))
        self.assertIn('the post-quantum signature is not checked on this host', out)
        self.assertIn('directory.json holds the signed directory, seq 1', out)
        self.assertFalse((self.state / 'pq_required').exists(), 'nothing was checked, so nothing is required')

    def test_an_ansible_run_shows_the_note(self):
        from storageforge_index import steps_infra
        self.sign(self.client())
        wpq.no_mldsa_openssl(self.bin)
        task = steps_infra._ansible_sfnet_directory({'type': 'sfnet-directory', 'host': 'web', 'params': {'state': 'present'}}, self.conn)
        p = subprocess.run(['bash', '-c', task['ansible.builtin.shell']['cmd']], capture_output=True, text=True, env=self.env, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('info: openssl here cannot verify ML-DSA-87', p.stdout)
        self.assertIn('the post-quantum signature is not checked', p.stdout)

    def pull(self, path=None, keys=None, **kw):
        from storageforge_index import sfnet
        twin = pqsign.twin_public(self.conn, wpq.deploy.SIGNING_KEY)
        script = sfnet.mirror_pull_script(['http://127.0.0.1:9/x.json'], [self.signer], mldsa_signers=[twin] if keys is None else keys, **kw)
        env = {**self.env, 'PATH': str(path)} if path else self.env
        return subprocess.run([shutil.which('bash'), '-c', script], capture_output=True, text=True, env=env, timeout=60)

    def test_a_peer_without_openssl_says_so_and_takes_the_directory(self):
        self.sign(self.client(), public=True)
        wpq.no_mldsa_openssl(self.bin)
        self.step(*self.words('web'))                     # the copy the peer falls back on
        p = self.pull(self.bare)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('openssl is not installed here', p.stderr)
        self.assertNotIn('Traceback', p.stderr)
        self.assertIn('took the signed directory, seq 1', p.stdout)
        self.assertFalse((self.state / 'pq_required').exists())

    @unittest.skipUnless(wpq.MLDSA_OPENSSL, 'needs openssl 3.5 or later')
    def test_a_peer_that_checked_once_requires_it(self):
        self.sign(self.client(), public=True)
        self.step(*self.words('web'))
        # the member step seeded the copy the pull falls back on, and wrote its own marker: a roaming peer that is not a member has
        # only the one its pull script writes, so the marker the refusals below rest on must come from the pull
        (self.state / 'pq_required').unlink()
        p = self.pull()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue((self.state / 'pq_required').exists(), 'the pull script keeps the marker after its first ML-DSA-87 check')
        p = self.pull(self.bare)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('openssl is not installed here (OpenSSL 3.5 or later verifies ML-DSA-87), and this peer requires', p.stderr)
        wpq.no_mldsa_openssl(self.bin)
        p = self.pull()
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('cannot verify ML-DSA-87 (OpenSSL 3.5 or later can), and this peer requires', p.stderr)
        p = self.pull(keys=[])
        self.assertNotEqual(p.returncode, 0, 'a script with no ML-DSA key pinned is refused once the peer requires one')
        self.assertIn('download it again', p.stderr)

    def test_a_script_made_required_refuses_from_its_first_run(self):
        from storageforge_index import sfnet
        admin = self.client()
        self.sign(admin, public=True)
        wpq.no_mldsa_openssl(self.bin)
        self.step(*self.words('web'))
        p = self.pull(require_pq=True)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('this peer requires the post-quantum signature', p.stderr)
        with self.assertRaisesRegex(sfnet.NetworkError, 'needs the ML-DSA-87 key pinned'):
            sfnet.mirror_pull_script(['http://127.0.0.1:9/x.json'], [self.signer], require_pq=True)
        for query, refused in (('', False), ('&require_pq=1', True)):     # the download route, run as a peer runs what it downloaded
            r = admin.get('/api/sfnet/directory?script=1&url=http://127.0.0.1:9/x.json' + query)
            self.assertEqual(r.status_code, 200)
            p = subprocess.run([shutil.which('bash'), '-c', r.get_data(as_text=True)], capture_output=True, text=True, env=self.env, timeout=60)
            self.assertEqual(p.returncode != 0, refused, p.stderr)


def secplus_recipe() -> list[str]:
    """The command of secplus.EVIDENCE_VERIFY, as words, without the note after it."""
    from storageforge_index import secplus
    return secplus.EVIDENCE_VERIFY.split('   (')[0].split()


if __name__ == '__main__':
    unittest.main()


class SignatureDocs(unittest.TestCase):
    """sig-4: while a fresh install still has a signature that is Ed25519 alone (an agent's batches), the post-quantum signatures
    section does not say every signature is made twice, and it points at the crypto inventory that lists what is not. A lint, like
    the inventory's guard: what it checks is the docs' claim against the inventory's rows."""

    def test_the_section_claims_no_more_than_the_inventory_shows(self):
        import test_wave_pqinventory as winv
        from storageforge_index import cryptoinventory
        fresh = winv.FreshDb('setUp')
        fresh.setUp()
        try:
            rows = cryptoinventory.rows(cryptoinventory.inventory(fresh.conn))
        finally:
            fresh.doCleanups()
        # agent batches are hybrid (fixnoise): their row says so, and an agent whose key is not pinned yet is a needs-action row of its own,
        # so the section may not count batches among what is made twice for every agent, nor leave them out of what may still be Ed25519 alone
        self.assertEqual({r['id']: r['status'] for r in rows}.get('agent-batch-signatures'), 'hybrid')
        doc = (HERE.parent.parent / 'docs' / 'security.md').read_text()
        section = doc[doc.index('### Post-quantum signatures'):]
        section = section[:section.index('\n### ', 4)]
        intro = section.split('\n- ', 1)[0]
        self.assertNotRegex(intro, r'(?i)every signature storageforge makes[^.]*made twice')
        self.assertIn('(#crypto-inventory)', intro)
