"""Wave-2 behavioral tests for the shares work package."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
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
            "VALUES ('u1', 'smb-cred', :u, :b, :b, :b, :b, 1)",
            {'u': secretstore.USERNAME, 'b': b'\0'},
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


class SftpAndS3Cleanup(Fleet):
    def setUp(self):
        super().setUp()
        self.conn.execute(
            "UPDATE hosts SET host_keys = :k WHERE hostname = 'nas'",
            {'k': '["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBASE64"]'},
        )

    def _harness(self, text: str) -> str:
        return (
            text.replace('if ((APPLY)) && [[ $EUID -ne 0 ]]; then echo "--apply needs root: sudo $0 ${ARGS[*]}" >&2; exit 1; fi', 'true')
                .replace('record_managed\n', 'true\n')
        )

    def test_sftp_server_and_client_cleanup(self):
        key1 = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl backup@pc'
        share = {
            'protocol': 'SFTP', 'name': 'photos', 'path': '/mnt/pool/photos', 'clients': 'backup',
            'mounts': [
                {'host': 'pc', 'path': '/mnt/p1', 'settings': {'user': 'backup', 'key_secret': 'k1', 'public_key': key1}},
                {'host': 'pc', 'path': '/mnt/p2', 'settings': {'user': 'backup', 'key_secret': 'k1', 'public_key': key1}},
            ],
        }
        shares.save_export(self.db, self.conn, 'nas', share, None, 'test')
        text = self._harness(shares.script(self.conn, 'nas'))
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0)

        tmp = Path(tempfile.mkdtemp(dir=self.tmp))
        home_backup = tmp / 'home-backup'
        home_backup.mkdir()
        (home_backup / '.ssh').mkdir()
        ak = home_backup / '.ssh' / 'authorized_keys'
        ak.write_text('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUSEROWNKEY user@laptop\n')
        bindir = tmp / 'bin'
        bindir.mkdir()
        for name, body in (
            ('getent', f'#!/bin/sh\nif [ "$1" = passwd ] && [ "$2" = backup ]; then echo "backup:x:1001:1001::"{home_backup}":/usr/sbin/nologin"; fi\n'),
            ('id', '#!/bin/sh\nif [ "$1" = -g ]; then echo 1001; else echo 1001; fi\n'),
            ('chown', '#!/bin/sh\nexit 0\n'),
            ('systemctl', '#!/bin/sh\nexit 0\n'),
            ('sshd', '#!/bin/sh\nexit 0\n'),
        ):
            p = bindir / name
            p.write_text(body)
            p.chmod(0o755)

        sftp_root = tmp / 'sftp-root'
        sftp_conf = tmp / '50-sf.conf'
        sftp_dir = tmp / 'sftp-client'
        sftp_dir.mkdir()
        # Run sftp_sync_keys directly by sourcing functions from script
        env = {
            **os.environ,
            'PATH': f'{bindir}:{os.environ["PATH"]}',
            'SF_SFTP_ROOT': str(sftp_root),
            'SF_SFTP_CONF': str(sftp_conf),
            'SF_SFTP_DIR': str(sftp_dir),
        }
        # Test server-side sftp_sync_keys: add tagged key, then remove share -> tagged key gone, user's own key preserved
        body_until_run = text.split('echo "${H}shares for $SERVER', 1)[0]
        r1 = subprocess.run(['bash', '-s'], input=body_until_run + '\nAPPLY=1; ME=nas; sftp_sync_keys\n', env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
        ak_text = ak.read_text()
        self.assertIn('sf-sftp:nas:photos', ak_text)
        self.assertIn('user@laptop', ak_text)

        # Now test client cleanup with 2 mounts sharing (nas, backup), then 1 mount, then 0 mounts
        for ext in ('key', 'kex', 'ssh_config'):
            (sftp_dir / f'nas-backup.{ext}').write_text('x')
            (sftp_dir / f'nas-olduser.{ext}').write_text('x')
        (sftp_dir / 'nas.known_hosts').write_text('kh')
        fake_wrapper = tmp / 'sf-kex-ssh'
        fake_wrapper.write_text('#!/bin/sh\n')

        # With backup still mounted, olduser files go, backup + known_hosts + wrapper stay
        r2 = subprocess.run(['bash', '-s'], input=body_until_run + '\nAPPLY=1; ME=pc; cleanup_sftp\n', env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
        for ext in ('key', 'kex', 'ssh_config'):
            self.assertTrue((sftp_dir / f'nas-backup.{ext}').exists())
            self.assertFalse((sftp_dir / f'nas-olduser.{ext}').exists())
        self.assertTrue((sftp_dir / 'nas.known_hosts').exists())

        # Remove the share completely -> server prunes tagged key (keeps user's own), client removes backup files & known_hosts
        shares.remove_export(self.db, self.conn, 'nas', 0)
        text2 = self._harness(shares.script(self.conn, 'nas', prev_clients=['pc']))
        body2 = text2.split('echo "${H}shares for $SERVER', 1)[0]
        r3 = subprocess.run(['bash', '-s'], input=body2 + '\nAPPLY=1; ME=nas; sftp_sync_keys\n', env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r3.returncode, 0, r3.stdout + r3.stderr)
        self.assertNotIn('sf-sftp:nas:photos', ak.read_text())
        self.assertIn('user@laptop', ak.read_text())

        r4 = subprocess.run(['bash', '-s'], input=body2 + '\nAPPLY=1; ME=pc; cleanup_sftp\n', env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r4.returncode, 0, r4.stdout + r4.stderr)
        for ext in ('key', 'kex', 'ssh_config'):
            self.assertFalse((sftp_dir / f'nas-backup.{ext}').exists())
        self.assertFalse((sftp_dir / 'nas.known_hosts').exists())
        self.assertTrue(fake_wrapper.exists())

    def test_s3_client_cleanup_prunes_removed_and_keeps_user_and_serve_configs(self):
        share = {
            'protocol': 'S3', 'name': 'photos', 'path': '/mnt/pool/photos', 'clients': '10.0.0.0/24',
            'settings': {'secret': 'nas-s3'},
            'mounts': [
                {'host': 'pc', 'path': '/mnt/s3a', 'settings': {'secret': 'pc-s3'}},
                {'host': 'pc', 'path': '/mnt/s3b', 'settings': {'secret': 'pc-s3'}},
            ],
        }
        shares.save_export(self.db, self.conn, 'nas', share, None, 'test')
        text = self._harness(shares.script(self.conn, 'nas'))
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0)

        tmp = Path(tempfile.mkdtemp(dir=self.tmp))
        rc_dir = tmp / 'rclone'
        rc_dir.mkdir()
        body_until_run = text.split('echo "${H}shares for $SERVER', 1)[0]
        env = {**os.environ, 'SF_RCLONE_DIR': str(rc_dir)}

        # Ask bash for the two config names
        names_out = subprocess.run(['bash', '-s'], input=body_until_run + '\necho "$(s3_cfg 0)"\necho "$(s3_cfg 1)"\n', env=env, capture_output=True, text=True, timeout=30)
        cfg_a, cfg_b = names_out.stdout.strip().splitlines()
        self.assertTrue(cfg_a.startswith('sfs3-nas-'))
        self.assertTrue(cfg_b.startswith('sfs3-nas-'))
        for n in (cfg_a, cfg_b):
            (rc_dir / f'{n}.conf').write_text('[x]\ntype = s3\n')
            (rc_dir / f'{n}.conf.inputs').write_text('abc\n')
        # Legacy S3 config (matches shape & content -> swept)
        (rc_dir / 'sf-nas-mnt-old-12345.conf').write_text('[sf-nas-mnt-old-12345]\ntype = s3\nprovider = Other\nforce_path_style = true\n')
        (rc_dir / 'sf-nas-mnt-old-12345.conf.inputs').write_text('old\n')
        # User's own remote & rclone serve config -> MUST survive
        (rc_dir / 'sf-nas-x.conf').write_text('[sf-nas-x]\ntype = s3\nprovider = AWS\n')
        (rc_dir / 'sf-serve-nas-12345.conf').write_text('[sf-serve-nas-12345]\ntype = webdav\n')

        # Remove /mnt/s3b from design and run cleanup_s3
        share['mounts'] = [share['mounts'][0]]
        shares.save_export(self.db, self.conn, 'nas', share, 0, 'test')
        text2 = self._harness(shares.script(self.conn, 'nas'))
        body2 = text2.split('echo "${H}shares for $SERVER', 1)[0]
        r = subprocess.run(['bash', '-s'], input=body2 + '\nAPPLY=1; ME=pc; cleanup_s3\n', env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue((rc_dir / f'{cfg_a}.conf').exists())
        self.assertFalse((rc_dir / f'{cfg_b}.conf').exists())
        self.assertFalse((rc_dir / f'{cfg_b}.conf.inputs').exists())
        self.assertFalse((rc_dir / 'sf-nas-mnt-old-12345.conf').exists())
        self.assertTrue((rc_dir / 'sf-nas-x.conf').exists())
        self.assertTrue((rc_dir / 'sf-serve-nas-12345.conf').exists())


class RcloneTlsAndForcePathStyle(Fleet):
    def test_rclone_tls_and_force_path_style_and_sftp_kex(self):
        base = {
            'protocol': 'RCLONE', 'name': 'gdrive', 'path': '/mnt/pool/gdrive-cache', 'clients': '10.0.0.0/24',
            'settings': {
                'backend': 'drive', 'remote_path': 'Backups/nas', 'secret': 'gd-rclone',
                'serve_as': 's3', 'port': 8089, 'access_secret': 'gd-login',
                'tls_cert': '/etc/storageforge/tls/cert.pem', 'tls_key': '/etc/storageforge/tls/key.pem',
                'tls_ca': '/etc/storageforge/tls/ca.pem',
            },
            'mounts': [{'host': 'pc', 'path': '/mnt/gdrive', 'settings': {'secret': 'pc-gd-login'}}],
        }
        r = shares.validate(self.conn, 'nas', base)
        self.assertEqual(r['crit'], 0, r['items'])
        self.assertFalse(any('plain HTTP' in x['text'] for x in r['items']))
        self.assertTrue(any('X25519MLKEM768' in x['text'] for x in r['items']))

        # Half-configured TLS (cert without key) -> crit
        half = {**base, 'settings': {**base['settings'], 'tls_key': ''}}
        r_half = shares.validate(self.conn, 'nas', half)
        self.assertTrue(any(x['level'] == 'crit' and 'certificate' in x['text'] for x in r_half['items']))

        # no_check_certificate -> explicit warn
        insecure = {**base, 'settings': {**base['settings'], 'no_check_certificate': True}}
        r_ins = shares.validate(self.conn, 'nas', insecure)
        self.assertTrue(any(x['level'] == 'warn' and 'no_check_certificate' in x['text'] for x in r_ins['items']))

        shares.save_export(self.db, self.conn, 'nas', base, None, 'test')
        text = shares.script(self.conn, 'nas')
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0)
        self.assertIn('tls_cert=/etc/storageforge/tls/cert.pem', text)
        self.assertIn('tls_key=/etc/storageforge/tls/key.pem', text)
        self.assertIn('tls=1', text)
        self.assertIn('tls_ca=/etc/storageforge/tls/ca.pem', text)
        self.assertIn('--cert \\"$tls_cert\\" --key \\"$tls_key\\"', text)
        self.assertIn('endpoint=$scheme://$SERVER_ADDR:$port,env_auth=false,force_path_style=true', text)

        # sftp serve_as still gets key_exchange and is not marked tls=1
        sftp_share = {**base, 'settings': {**base['settings'], 'serve_as': 'sftp'}}
        shares.save_export(self.db, self.conn, 'nas', sftp_share, 0, 'test')
        text_sftp = shares.script(self.conn, 'nas')
        self.assertIn('kex=strict', text_sftp)
        self.assertIn('tls=0', text_sftp)
        self.assertIn('key_exchange =', text_sftp)


class NvmeGrowAndAuthTls(Fleet):
    def test_nvme_grow_and_chap_and_tls_no_secret_on_argv(self):
        share = {
            'protocol': 'NVME', 'name': 'vault', 'path': '/mnt/pool/vault', 'clients': '10.0.0.0/24',
            'settings': {'size_gb': 50, 'chap_secret': 'nvme-chap', 'tls': True, 'tls_psk_secret': 'nvme-psk'},
            'mounts': [{'host': 'pc', 'path': '/mnt/vault', 'settings': {'format': 'ext4'}}],
        }
        r = shares.validate(self.conn, 'nas', share)
        self.assertEqual(r['crit'], 0, r['items'])
        self.assertFalse(any('no password or encryption' in x['text'] for x in r['items']))
        self.assertTrue(any('dhgroup null' in x['text'] for x in r['items']))
        self.assertTrue(any('TLS 1.3' in x['text'] for x in r['items']))

        # TLS without PSK secret -> crit
        no_psk = {**share, 'settings': {**share['settings'], 'tls_psk_secret': ''}}
        r_nopsk = shares.validate(self.conn, 'nas', no_psk)
        self.assertTrue(any(x['level'] == 'crit' and 'PSK' in x['text'] for x in r_nopsk['items']))

        # Explicit ffdhe group -> classical DH warning
        dh = {**share, 'settings': {**share['settings'], 'chap_dhgroup': 'ffdhe2048'}}
        r_dh = shares.validate(self.conn, 'nas', dh)
        self.assertTrue(any(x['level'] == 'warn' and 'ffdhe2048' in x['text'] for x in r_dh['items']))

        shares.save_export(self.db, self.conn, 'nas', share, None, 'test')
        c = shares.check(self.conn, 'nas')
        self.assertEqual(
            shares.share_secrets(self.conn, c),
            {
                'nas': [('nvme-chap', 'share-nvme'), ('nvme-psk', 'share-nvme')],
                'pc': [('nvme-chap', 'share-nvme'), ('nvme-psk', 'share-nvme')],
            },
        )
        text = shares.script(self.conn, 'nas')
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).returncode, 0)
        # Grow path: grow=1, losetup -c, revalidate_size
        self.assertIn('blk_image "$file" "$size" GB 1', text)
        self.assertIn('losetup -c "$dev"', text)
        self.assertIn('revalidate_size', text)
        # Auth & TLS: configfs dhchap_key from file, nvme connect-all --config, nvme tls-key --import --keyfile, never --dhchap-secret or --keydata
        self.assertIn('chap_secret=nvme-chap', text)
        self.assertIn('chap_dhgroup=null', text)
        self.assertIn('tls=1', text)
        self.assertIn('tls_psk_secret=nvme-psk', text)
        self.assertIn('nvme connect-all --config "$CHAP_CFG"', text)
        self.assertIn('nvme tls-key --import --keyfile "$TLS_PSK_FILE"', text)
        self.assertNotIn('--dhchap-secret', text)
        self.assertNotIn('--keydata', text)


class ShareWizardOptionsAndFieldKinds(Fleet):
    def test_smb_lines_all_19_keys_and_protocols_api(self):
        import test_security as T

        # All 19 smb_lines keys
        smb = {
            'comment': 'Family media', 'browseable': False, 'guest': True,
            'write_list': 'alice', 'read_list': 'bob', 'create_mask': '0664', 'dir_mask': '0775',
            'force_user': 'media', 'force_group': 'media', 'inherit_perms': True, 'inherit_acls': True,
            'hosts_deny': '192.168.1.50', 'encrypt': 'required', 'max_connections': 16,
            'veto': '._* .DS_Store', 'shadow_copy': 'zfs', 'shadow_prefix': 'hourly',
            'recycle': True, 'mac': True,
        }
        lines = shares.smb_lines({'smb': smb})
        joined = '\n'.join(lines)
        for want in (
            'comment = Family media', 'browseable = no', 'guest ok = yes',
            'write list = alice', 'read list = bob', 'create mask = 0664', 'directory mask = 0775',
            'force user = media', 'force group = media', 'inherit permissions = yes', 'inherit acls = yes',
            'hosts deny = 192.168.1.50', 'smb encrypt = required', 'max connections = 16',
            'veto files = /._*/.DS_Store/', 'shadow:snapdir = .zfs/snapshot', 'shadow:format = hourly-%Y-%m-%d_%H%M%S',
            'recycle:repository = .recycle/%U', 'catia fruit streams_xattr',
        ):
            self.assertIn(want, joined)

        # /api/shares/protocols exposes SMB fields & mount_fields
        base = T.Base('run')
        base.setUp()
        self.addCleanup(base.doCleanups)
        r = base.client.get('/api/shares/protocols')
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertIn('smb', data)
        smb_names = {f['name'] for f in data['smb']['fields']}
        self.assertEqual(len(smb_names), 19)
        self.assertIn('browseable', smb_names)
        self.assertEqual([f['name'] for f in data['smb']['mount_fields']], ['secret', 'user'])

    def test_client_options_and_sftp_refusal(self):
        from storageforge_index import netshares
        shares.protocols()
        sftp = netshares.driver('SFTP')
        self.assertEqual(shares.client_options({'options': 'ro,soft', 'idle_min': 15, 'automount': False}),
                         ('ro,soft,x-systemd.idle-timeout=15min', False))
        for bad in ('KexAlgorithms=curve25519-sha256', 'ssh_command=/bin/sh', '-F=/tmp/x'):
            with self.assertRaises(ValueError, msg=bad):
                shares.client_options({'options': bad}, sftp)

    def test_unknown_driver_secret_warns_in_check(self):
        export = {
            'protocol': 'S3', 'name': 'photos', 'path': '/mnt/pool/photos', 'clients': '10.0.0.0/24',
            'settings': {'secret': 'missing-s3-secret'},
            'mounts': [{'host': 'pc', 'path': '/mnt/photos', 'settings': {'secret': 'missing-pc-secret'}}],
        }
        r = shares.validate(self.conn, 'nas', export)
        self.assertTrue(any(x['level'] == 'warn' and 'missing-s3-secret' in x['text'] for x in r['items']), r['items'])
        self.assertTrue(any(x['level'] == 'warn' and 'missing-pc-secret' in x['text'] for x in r['items']), r['items'])


class TopologyProtosAndCliHelp(Fleet):
    def test_topology_export_protos_are_all_deployable_and_aliases_work(self):
        import re as _re
        topo = (Path(shares.__file__).resolve().parent / 'static' / 'topology.js').read_text()
        m = _re.search(r"const EXPORT_PROTOS = \[(.*?)\];", topo)
        self.assertIsNotNone(m)
        protos = _re.findall(r"'([^']+)'", m.group(1))
        self.assertGreaterEqual(len(protos), 10)
        for p in protos:
            self.assertTrue(shares.deployable({'protocol': p}), f'{p} in EXPORT_PROTOS is not deployable')
        # Legacy aliases still resolve
        self.assertEqual(shares.proto({'protocol': 'GlusterFS'}), 'GLUSTER')
        self.assertEqual(shares.proto({'protocol': 'NVMe-oF'}), 'NVME')
        # Unknown protocol in saved design is reported as not deployable rather than silently skipped
        from storageforge_index import blueprint, graph
        bp = blueprint.from_index(self.conn, 'nas')
        bp['exports'] = [{'protocol': 'BOGUSPROTO', 'name': 'x', 'path': '/mnt/pool/photos', 'designed': True}]
        graph.store_blueprint(self.conn, bp)
        c = shares.check(self.conn, 'nas')
        self.assertTrue(any('not deployable' in x['text'] for x in c['items']), c['items'])

    def test_cli_help_and_framing_no_longer_nfs_smb_only(self):
        from storageforge_index import cli
        p = cli.build_parser()
        # Capture top-level help text containing the shares subcommand summary
        help_text = p.format_help()
        shares_line = next((ln for ln in help_text.splitlines() if ln.strip().startswith('shares ')), '')
        self.assertTrue(shares_line, help_text)
        self.assertNotIn('NFS/SMB', shares_line)
        self.assertNotIn('NFS or SMB', shares.designed_hosts.__doc__ or '')


if __name__ == '__main__':
    unittest.main()
