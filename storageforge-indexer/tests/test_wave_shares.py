"""Wave-2 behavioral tests for the shares work package."""
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_tasks import Fleet

from storageforge_index import secretstore, shares


class SmbNonInteractiveAndCleanup(Fleet):
    def _make_fake_bin(self, tmp: Path, as_host: str) -> Path:
        bindir = tmp / 'bin'
        bindir.mkdir()
        for name, body in (
            ('uname', f'#!/bin/sh\necho {as_host}\n'),
            ('mount.cifs', '#!/bin/sh\nexit 0\n'),
            ('modinfo', '#!/bin/sh\nexit 0\n'),
            ('modprobe', '#!/bin/sh\nexit 0\n'),
            ('mountpoint', '#!/bin/sh\nexit 1\n'),
            ('mount', '#!/bin/sh\nexit 0\n'),
            ('umount', '#!/bin/sh\nexit 0\n'),
            ('systemctl', '#!/bin/sh\nexit 0\n'),
            ('systemd-escape', '#!/bin/sh\necho fake.automount\n'),
        ):
            p = bindir / name
            p.write_text(body)
            p.chmod(0o755)
        return bindir

    def _run_client_script(self, text: str, tmp: Path, extra_env: dict, apply: bool = True) -> subprocess.CompletedProcess:
        bindir = tmp / 'bin'
        if not bindir.exists():
            bindir = self._make_fake_bin(tmp, 'pc')
        env = {
            **os.environ,
            'PATH': f'{bindir}:{os.environ["PATH"]}',
            'SF_FSTAB': str(tmp / 'fstab'),
            'SF_SMB_CRED_DIR': str(tmp / 'creds'),
            'SF_SECRET_DIR': str(tmp / 'secrets'),
            **extra_env,
        }
        harness = text.replace('if ((APPLY)) && [[ $EUID -ne 0 ]]; then echo "--apply needs root: sudo $0 ${ARGS[*]}" >&2; exit 1; fi', 'true').replace('record_managed\n', 'true\n')
        args = ['bash', '-s', '--', '--only', 'clients'] + (['--apply'] if apply else [])
        return subprocess.run(args, input=harness, env=env, capture_output=True, text=True, timeout=60)

    def test_smb_secret_persisted_delivered_and_rotated(self):
        # Vault secret check: missing -> crit, present -> ok
        export = {
            'protocol': 'SMB3', 'name': 'photos', 'path': '/mnt/pool/photos', 'clients': 'alice',
            'mounts': [{'host': 'pc', 'path': '/mnt/photos', 'settings': {'secret': 'smb-cred', 'user': 'alice'}}],
        }
        r1 = shares.validate(self.conn, 'nas', export)
        self.assertTrue(any(x['level'] == 'crit' and 'smb-cred' in x['text'] for x in r1['items']), r1['items'])

        # Insert a vault secret row (username == secretstore.USERNAME)
        self.conn.execute(
            "INSERT INTO device_credentials (cred_uuid, name, username, dek_nonce, wrapped_dek, nonce, ciphertext, created_at) "
            "VALUES ('u1', 'smb-cred', :u, X'00', X'00', X'00', X'00', 1)",
            {'u': secretstore.USERNAME},
        )
        r2 = shares.validate(self.conn, 'nas', export)
        self.assertTrue(any(x['level'] == 'ok' and 'smb-cred' in x['text'] for x in r2['items']), r2['items'])

        saved = shares.save_export(self.db, self.conn, 'nas', export, None, 'test')['export']
        self.assertEqual(saved['mounts'][0]['settings'], {'secret': 'smb-cred', 'user': 'alice'})

        # share_secrets & deploy_items
        c = shares.check(self.conn, 'nas')
        self.assertEqual(shares.share_secrets(self.conn, c), {'pc': [('smb-cred', 'share-smb')]})
        text = shares.script(self.conn, 'nas')
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0)
        self.assertIn('secret=smb-cred', text)
        self.assertIn('user=alice', text)
        items = {i['host']: i for i in shares.deploy_items(self.db, self.conn, 'nas', 'apply', 'test')}
        self.assertIn('--secrets-stdin', items['pc']['args'])
        self.assertNotIn('--secrets-stdin', items['nas']['args'])

        # Run client_mount non-interactively with SF_SECRET_DIR, then rotate the secret and re-run
        tmp = Path(tempfile.mkdtemp(dir=self.tmp))
        (tmp / 'fstab').write_text('# existing\n')
        sec_dir = tmp / 'secrets'
        sec_dir.mkdir()
        (sec_dir / 'smb-cred').write_text('s3cr3t-v1\n')
        mount_target = tmp / 'mnt-photos'

        # Rewrite mount path in design to tmp/mnt-photos so mkdir -p succeeds non-root
        export['mounts'][0]['path'] = str(mount_target)
        shares.save_export(self.db, self.conn, 'nas', export, 0, 'test')
        text = shares.script(self.conn, 'nas')
        # Avoid record_managed writing /var/lib/storageforge as non-root in this unit test harness
        harness = text.replace('record_managed\n', 'true\n')

        res1 = self._run_client_script(harness, tmp, {}, apply=True)
        cred = tmp / 'creds' / 'nas-photos'
        self.assertTrue(cred.exists(), res1.stdout + res1.stderr)
        self.assertEqual(stat.S_IMODE(cred.stat().st_mode), 0o600)
        self.assertEqual(cred.read_text(), 'username=alice\npassword=s3cr3t-v1\n')

        # Rotate secret -> credentials file must be updated even though it already exists
        (sec_dir / 'smb-cred').write_text('s3cr3t-v2\n')
        res2 = self._run_client_script(harness, tmp, {}, apply=True)
        self.assertEqual(cred.read_text(), 'username=alice\npassword=s3cr3t-v2\n', res2.stdout + res2.stderr)
        self.assertEqual(stat.S_IMODE(cred.stat().st_mode), 0o600)

    def test_smb_cred_cleanup_keeps_shared_cred_until_last_mount_gone(self):
        tmp = Path(tempfile.mkdtemp(dir=self.tmp))
        mnt_a = tmp / 'mnt-a'
        mnt_b = tmp / 'mnt-b'
        creds = tmp / 'creds'
        creds.mkdir()
        cred = creds / 'nas-photos'
        cred.write_text('username=alice\npassword=pw\n')
        cred.chmod(0o600)
        fstab = tmp / 'fstab'
        # Suppose host previously had /mnt-a mounted, and design moved it to /mnt-b
        fstab.write_text(
            f'# storageforge share nas:{mnt_a}\n'
            f'//10.0.0.5/photos {mnt_a} cifs credentials={cred},uid=0,gid=0,iocharset=utf8,_netdev,nofail 0 0\n'
        )
        export = {
            'protocol': 'SMB3', 'name': 'photos', 'path': '/mnt/pool/photos', 'clients': 'alice',
            'mounts': [{'host': 'pc', 'path': str(mnt_b)}],
        }
        shares.save_export(self.db, self.conn, 'nas', export, None, 'test')
        text = shares.script(self.conn, 'nas').replace('record_managed\n', 'true\n')

        res = self._run_client_script(text, tmp, {}, apply=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        # mnt_a removed, mnt_b added, shared cred MUST survive!
        self.assertNotIn(str(mnt_a), fstab.read_text())
        self.assertIn(str(mnt_b), fstab.read_text())
        self.assertTrue(cred.exists(), 'shared credentials file was deleted during mount-point move')

        # Now remove the last mount from design -> cred MUST be deleted
        export['mounts'] = []
        shares.save_export(self.db, self.conn, 'nas', export, 0, 'test')
        text2 = shares.script(self.conn, 'nas', prev_clients=['pc']).replace('record_managed\n', 'true\n')
        res2 = self._run_client_script(text2, tmp, {}, apply=True)
        self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
        self.assertNotIn(str(mnt_b), fstab.read_text())
        self.assertFalse(cred.exists(), 'credentials file should be deleted once last mount is gone')


if __name__ == '__main__':
    unittest.main()
