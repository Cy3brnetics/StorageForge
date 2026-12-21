"""Tests for storageforge-indexer/release/sign.sh (5.1-no-release-sign-tool): real ssh-keygen and pqsign keygen
with throwaway keys, verifying hybrid Ed25519 + ML-DSA-87 signatures in every namespace, namespace isolation,
Ed25519-only refusal when signers name mldsa87, and toolbox.packaged() reporting release-signed."""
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
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from storageforge_index import pqsign, toolbox

ROOT = Path(__file__).resolve().parents[1]
SIGN_SH = ROOT / 'release' / 'sign.sh'


@unittest.skipUnless(shutil.which('ssh-keygen'), 'needs ssh-keygen')
class ReleaseSignTool(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-relsign-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.ed_key = self.tmp / 'release'
        subprocess.run(['ssh-keygen', '-t', 'ed25519', '-N', '', '-f', str(self.ed_key), '-q'], check=True)
        self.mldsa_key = self.tmp / 'release.mldsa87'
        rc = pqsign.main(['keygen', '--out', str(self.mldsa_key)])
        self.assertEqual(rc, 0)

    def _run_sign(self, *args, check=True):
        env = dict(os.environ, PYTHON=sys.executable)
        return subprocess.run(['sh', str(SIGN_SH), *args], capture_output=True, text=True, env=env, check=check)

    def test_signs_and_verifies_every_artifact_with_both_halves_and_isolates_namespaces(self):
        # Set up fake plugin output, enclave output, and temporary catalog copy
        agent_out = self.tmp / 'plugins'
        (agent_out / 'x86_64').mkdir(parents=True)
        desc = agent_out / 'x86_64' / 'heartbeat.plugin.json'
        desc.write_text(json.dumps({'format': 1, 'name': 'heartbeat', 'version': '0.5.7', 'arch': 'x86_64', 'sha256': 'a' * 64, 'size': 10, 'protocol': 1, 'needs': {}}))

        enclave_out = self.tmp / 'enclave-x86'
        enclave_out.mkdir()
        (enclave_out / 'bzImage').write_bytes(b'kernel')
        sums = enclave_out / 'SHA256SUMS'
        sha = subprocess.run(['sha256sum', 'bzImage'], cwd=enclave_out, capture_output=True, text=True, check=True).stdout
        sums.write_text(sha)

        cat_dir = self.tmp / 'catalog'
        cat_dir.mkdir()
        src_cat = ROOT / 'storageforge_index' / 'catalog'
        for yaml_file in sorted(src_cat.glob('*.yaml'))[:3]:
            shutil.copy2(yaml_file, cat_dir / yaml_file.name)

        img_sig = self.tmp / 'image.sig'
        cat_upd = self.tmp / 'catalog-update.json'
        digest = 'sha256:' + 'b' * 64

        res = self._run_sign(
            str(self.ed_key), str(self.mldsa_key),
            '--print-signers',
            '--agent-out', str(agent_out),
            '--enclave-out', str(enclave_out),
            '--image-digest', digest,
            '--image-sig-out', str(img_sig),
            '--catalog-serial', '42',
            '--catalog-dir', str(cat_dir),
            '--catalog-update', str(cat_upd),
        )

        # Printed signer lines cover both ssh-ed25519 and mldsa87 for all three files
        self.assertIn('storageforge namespaces="storageforge-plugin,storageforge-agent-image" ssh-ed25519 ', res.stdout)
        self.assertIn('storageforge namespaces="storageforge-plugin,storageforge-agent-image" mldsa87 ', res.stdout)
        self.assertIn('storageforge namespaces="storageforge-catalog" mldsa87 ', res.stdout)
        self.assertIn('storageforge namespaces="storageforge-enclave" mldsa87 ', res.stdout)

        # Extract signers files for each target
        def make_signers(ns):
            ed_pub = (self.tmp / 'release.pub').read_text().strip().rsplit(' ', 1)[0]
            ml_pub_line = (self.tmp / 'release.mldsa87.pub').read_text().strip()
            ml_b64 = ml_pub_line.split()[-1]
            p = self.tmp / f'signers-{ns}'
            p.write_text(f'storageforge namespaces="{ns}" {ed_pub}\nstorageforge namespaces="{ns}" mldsa87 {ml_b64}\n')
            return p

        # 1. Plugin signature verifies in storageforge-plugin and fails in storageforge-catalog
        plugin_sig = agent_out / 'x86_64' / 'heartbeat.plugin.sig'
        self.assertIn('BEGIN STORAGEFORGE MLDSA87 SIGNATURE', plugin_sig.read_text())
        s_plugin = make_signers('storageforge-plugin')
        s_cat = make_signers('storageforge-catalog')
        self.assertEqual(pqsign.main(['verify', '--signers', str(s_plugin), '--namespace', 'storageforge-plugin', '--principal', 'storageforge', '--signature', str(plugin_sig), str(desc)]), 0)
        self.assertNotEqual(pqsign.main(['verify', '--signers', str(s_cat), '--namespace', 'storageforge-catalog', '--principal', 'storageforge', '--signature', str(plugin_sig), str(desc)]), 0)

        # 2. Enclave signature verifies in storageforge-enclave
        enclave_sig = enclave_out / 'SHA256SUMS.sig'
        self.assertIn('BEGIN STORAGEFORGE MLDSA87 SIGNATURE', enclave_sig.read_text())
        s_enc = make_signers('storageforge-enclave')
        self.assertEqual(pqsign.main(['verify', '--signers', str(s_enc), '--namespace', 'storageforge-enclave', '--principal', 'storageforge', '--signature', str(enclave_sig), str(sums)]), 0)

        # 3. Image digest signature verifies in storageforge-agent-image
        digest_file = self.tmp / 'digest.txt'
        digest_file.write_text(digest + '\n')
        s_img = make_signers('storageforge-agent-image')
        self.assertEqual(pqsign.main(['verify', '--signers', str(s_img), '--namespace', 'storageforge-agent-image', '--principal', 'storageforge', '--signature', str(img_sig), str(digest_file)]), 0)

        # 4. Catalog manifest + update payload verify, and toolbox.packaged() reports release-signed
        cat_sig = cat_dir / 'catalog.json.sig'
        self.assertIn('BEGIN STORAGEFORGE MLDSA87 SIGNATURE', cat_sig.read_text())
        self.assertEqual(pqsign.main(['verify', '--signers', str(s_cat), '--namespace', 'storageforge-catalog', '--principal', 'storageforge', '--signature', str(cat_sig), str(cat_dir / 'catalog.json')]), 0)
        upd = json.loads(cat_upd.read_text())
        self.assertEqual(len(upd['entries']), 3)
        self.assertEqual(upd['signature'], cat_sig.read_text())

        shutil.copy2(s_cat, cat_dir / 'release_signers')
        with mock.patch.object(toolbox, 'CATALOG_DIR', cat_dir), mock.patch.object(toolbox, 'RELEASE_SIGNERS', cat_dir / 'release_signers'):
            pk = toolbox.packaged()
            self.assertEqual(pk['state'], 'release-signed')
            self.assertEqual(pk['serial'], 42)

    def test_refuses_ed25519_only_when_signers_name_mldsa87(self):
        ml_pub_line = (self.tmp / 'release.mldsa87.pub').read_text().strip()
        signers = self.tmp / 'agent_signers'
        signers.write_text(ml_pub_line + '\n')
        res = self._run_sign(str(self.ed_key), '--agent-signers', str(signers), '--print-signers', check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('mldsa87', res.stderr)

    def test_install_sh_verifies_hybrid_signatures_and_refuses_ed25519_only_when_mldsa_pinned(self):
        install_sh = ROOT / 'agent' / 'signatures' / 'install.sh'
        plugins_dir = self.tmp / 'plugins'
        (plugins_dir / 'x86_64').mkdir(parents=True)
        desc = plugins_dir / 'x86_64' / 'heartbeat.plugin.json'
        desc.write_text('{"name":"heartbeat"}')

        # Sign hybrid
        self._run_sign(str(self.ed_key), str(self.mldsa_key), '--agent-out', str(plugins_dir))
        sig_dir = self.tmp / 'sigs'
        (sig_dir / 'x86_64').mkdir(parents=True)
        shutil.move(str(plugins_dir / 'x86_64' / 'heartbeat.plugin.sig'), str(sig_dir / 'x86_64' / 'heartbeat.plugin.sig'))
        (sig_dir / 'image.sig').write_text('-----BEGIN SSH SIGNATURE-----\nfake\n-----END SSH SIGNATURE-----\n')

        ed_pub = (self.tmp / 'release.pub').read_text().strip().rsplit(' ', 1)[0]
        ml_b64 = (self.tmp / 'release.mldsa87.pub').read_text().strip().split()[-1]
        signers = self.tmp / 'release_signers'
        signers.write_text(f'storageforge namespaces="storageforge-plugin" {ed_pub}\nstorageforge namespaces="storageforge-plugin" mldsa87 {ml_b64}\n')

        env = dict(os.environ, PYTHON=sys.executable, PYTHONPATH=str(ROOT))

        # Empty signers file skips safely
        empty = self.tmp / 'empty_signers'
        empty.write_text('# no keys yet\n')
        subprocess.run(['sh', str(install_sh), 'plugins', str(sig_dir), str(plugins_dir), str(empty)], env=env, check=True)
        self.assertFalse((plugins_dir / 'x86_64' / 'heartbeat.plugin.sig').exists())

        # Valid hybrid signature is verified and copied
        subprocess.run(['sh', str(install_sh), 'plugins', str(sig_dir), str(plugins_dir), str(signers)], env=env, check=True)
        self.assertTrue((plugins_dir / 'x86_64' / 'heartbeat.plugin.sig').is_file())
        self.assertTrue((self.tmp / 'image.sig').is_file())

        # Ed25519-only signature is refused once signers name mldsa87
        ed_only = (sig_dir / 'x86_64' / 'heartbeat.plugin.sig').read_text().split('-----BEGIN STORAGEFORGE MLDSA87 SIGNATURE-----')[0]
        (sig_dir / 'x86_64' / 'heartbeat.plugin.sig').write_text(ed_only)
        res = subprocess.run(['sh', str(install_sh), 'plugins', str(sig_dir), str(plugins_dir), str(signers)], env=env, capture_output=True, text=True)
        self.assertNotEqual(res.returncode, 0)


if __name__ == '__main__':
    unittest.main()
