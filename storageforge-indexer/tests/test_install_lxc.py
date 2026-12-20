"""install.sh on a Proxmox VE host: StorageForge into an LXC container of its own (docs/install.md, "On a Proxmox VE host").

Stand-ins for pveversion, pct, pveam, pvesh, pvesm, nft, ip, ifreload, sysctl, modprobe, mountpoint and systemd-detect-virt record
every call. The host's files are under a temporary folder (STORAGEFORGE_PVE_ROOT), the container's under another, and the run
inside the container is recorded, not run. Checked: the container's creation, what is pushed into it and how, that no secret is ever
on a command line, that the run inside cannot make a container of its own, a re-run, --no-lxc, an installation on the host that
stays there, the options refused, the private bridge with its NAT table (and nft -c on it, for real, in a namespace of the test's
own), and the plain question."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import unittest
from pathlib import Path

from test_install_tui import INSTALL, Base, drive

# pct: each call one JSON line in $T/pct-calls. A container is a folder $T/ct/ID (its files under fs/, its state in status), its
# config $PVE_ROOT/etc/pve/lxc/ID.conf. The run of install.sh inside is recorded with the answers and the files it was given.
FAKE_PCT = r'''#!PYTHON
import json, os, shutil, sys
T, R = os.environ['T'], os.environ['STORAGEFORGE_PVE_ROOT']
a = sys.argv[1:]
with open(f'{T}/pct-calls', 'a') as f:
    f.write(json.dumps(a) + '\n')
cmd, vmid = a[0], a[1] if len(a) > 1 else ''
ct = f'{T}/ct/{vmid}'
def fs(p):
    return ct + '/fs' + p
if cmd == 'status':
    if not os.path.isdir(ct):
        sys.exit(f'Configuration file nodes/pve/lxc/{vmid}.conf does not exist')
    print('status: ' + open(ct + '/status').read())
elif cmd == 'create':
    os.makedirs(ct + '/fs')
    open(ct + '/status', 'w').write('stopped')
    os.makedirs(f'{R}/etc/pve/lxc', exist_ok=True)
    open(f'{R}/etc/pve/lxc/{vmid}.conf', 'w').write('arch: amd64\nunprivileged: 1\n')
elif cmd in ('start', 'reboot'):
    open(ct + '/status', 'w').write('running')
elif cmd == 'push':
    src, dst = a[2], a[3]
    os.makedirs(os.path.dirname(fs(dst)), exist_ok=True)
    shutil.copy(src, fs(dst))
    os.chmod(fs(dst), int(a[a.index('--perms') + 1], 8))
elif cmd == 'exec':
    rest = a[a.index('--') + 1:]
    env = {}
    if rest[0] == 'env':
        rest = rest[1:]
        while '=' in rest[0]:
            k, v = rest[0].split('=', 1); env[k] = v; rest = rest[1:]
    if rest[:3] == ['ip', '-4', '-o']:
        print(f'2: eth0    inet {open(T + "/ct-ip").read().strip()}/24 brd 192.0.2.255 scope global eth0')
    elif rest[:2] == ['install', '-d']:
        os.makedirs(fs(rest[-1]), exist_ok=True)
    elif rest[:2] == ['rm', '-f']:
        for p in rest[2:]:
            if os.path.exists(fs(p)):
                os.unlink(fs(p))
    elif rest[0] == 'sh' and rest[1].endswith('/install.sh'):
        inbox = os.path.dirname(fs(rest[1]))
        files = {n: {'text': open(os.path.join(inbox, n)).read(), 'mode': oct(os.stat(os.path.join(inbox, n)).st_mode & 0o777)}
                 for n in sorted(os.listdir(inbox)) if n not in ('install.sh', 'bootstrap.sh', 'repo.bundle')}
        with open(f'{T}/inside', 'a') as f:
            f.write(json.dumps({'args': rest[2:], 'env': env, 'files': files}) + '\n')
        print('(the installer ran inside)')
        sys.exit(int(os.environ.get('INSIDE_RC', '0')))
'''
FAKE_PVEAM = r'''#!/bin/sh
echo "pveam $*" >> "$T/calls"
case $1 in
  list) [ -f "$T/templates" ] && sed 's|^|local:vztmpl/|' "$T/templates" ;;
  update) ;;
  available) printf 'system          debian-12-standard_12.12-1_amd64.tar.zst\nsystem          debian-13-standard_13.1-1_amd64.tar.zst\nsystem          debian-13-standard_13.1-2_amd64.tar.zst\nsystem          debian-13-standard_13.6-1_arm64.tar.zst\nsystem          alpine-3.22-default_20250617_amd64.tar.xz\n' ;;
  download) echo "$3" >> "$T/templates" ;;
esac
'''
FAKE_PVESM = r'''#!/bin/sh
echo "Name             Type     Status           Total            Used       Available        %"
case "$*" in
  *rootdir*) echo "local-lvm     lvmthin     active        68153344         1048576        67104768    1.54%"
             echo "tank        zfspool     active        98153344         1048576        97104768    1.07%" ;;
  *vztmpl*)  echo "local             dir     active        28153344         1048576        27104768    3.72%" ;;
esac
'''
# nft: each call and what came on stdin in $T/nft-calls; a table loaded with -f is in $T/nft/NAME; -c says yes unless $T/nft-no
FAKE_NFT = r'''#!/bin/sh
in=''
case "$*" in *"-f -"*) in=$(cat) ;; esac
printf '%s\n%s\n--\n' "nft $*" "$in" >> "$T/nft-calls"
mkdir -p "$T/nft"
case "$*" in
  "list table "*) set -- $*; [ -e "$T/nft/$4" ] ;;
  "-c -f -") [ ! -e "$T/nft-no" ] ;;
  "-f -") name=$(printf '%s\n' "$in" | sed -n 's/^delete table [a-z]* //p' | head -n 1); : > "$T/nft/$name" ;;
esac
'''
# ip: the default route on vmbr0 with $PUB (203.0.113.7 unless the test says), and the links in $T/links
FAKE_IP = r'''#!/bin/sh
case "$*" in
  "-4 route show default") echo "default via ${GW:-203.0.113.1} dev vmbr0 proto kernel onlink" ;;
  "-4 -o addr show dev vmbr0") echo "2: vmbr0    inet ${PUB:-203.0.113.7}/24 scope global vmbr0\       valid_lft forever preferred_lft forever" ;;
  "-o link show dev "*) grep -qx "$5" "$T/links" ;;
  "-4 route show "*) [ ! -f "$T/routes" ] || cat "$T/routes" ;;
esac
'''
RECORD = '#!/bin/sh\necho "{name} $*" >> "$T/calls"\n'
PASSWORD = 'correct horse battery staple'
TS_KEY = 'tskey-auth-kSecretPart1CNTRL-0123456789abcdefXYZ'


class Pve(Base):
    """Base's local repository, docker and the rest, and the stand-ins of a Proxmox VE host."""

    def setUp(self):
        super().setUp()
        self.root = self.tmp / 'pve'
        for d in ('etc/pve', 'etc/network/interfaces.d', 'etc/systemd/system'):
            (self.root / d).mkdir(parents=True)
        (self.root / 'etc/network/interfaces').write_text('auto lo\niface lo inet loopback\n\nauto vmbr0\niface vmbr0 inet static\n'
                                                         '\taddress 203.0.113.7/24\n\tgateway 203.0.113.1\n\tbridge-ports eno1\n\n'
                                                         'source /etc/network/interfaces.d/*\n')
        (self.tmp / 'links').write_text('vmbr0\n')
        (self.tmp / 'ct-ip').write_text('192.0.2.50\n')
        stubs = {'pct': FAKE_PCT.replace('#!PYTHON', '#!' + sys.executable), 'pveam': FAKE_PVEAM, 'pvesm': FAKE_PVESM, 'nft': FAKE_NFT,
                 'ip': FAKE_IP, 'pveversion': '#!/bin/sh\necho "pve-manager/9.2.0/0123456789abcdef (running kernel: 6.14.8-2-pve)"\n',
                 'pvesh': '#!/bin/sh\necho "pvesh $*" >> "$T/calls"\necho 105\n', 'mountpoint': '#!/bin/sh\nexit 0\n',
                 'systemd-detect-virt': '#!/bin/sh\necho none\nexit 1\n'}
        for name in ('ifreload', 'sysctl', 'modprobe', 'curl'):
            stubs[name] = RECORD.format(name=name)
        for name, body in stubs.items():
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)

    def env(self, **more):
        return super().env(STORAGEFORGE_PVE_ROOT=str(self.root), STORAGEFORGE_UNIT_DIR=str(self.root / 'etc/systemd/system'), **more)

    def pct(self):
        f = self.tmp / 'pct-calls'
        return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []

    def inside(self):
        f = self.tmp / 'inside'
        return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []

    def nft(self):
        f = self.tmp / 'nft-calls'
        return f.read_text() if f.exists() else ''

    def every_command_line(self):
        """every argv a stand-in was given, and what the installer printed"""
        parts = [json.dumps(c) for c in self.pct()]
        for name in ('calls', 'nft-calls'):
            if (self.tmp / name).exists():
                # only the command lines of nft, not what it read on stdin
                parts += [x for x in (self.tmp / name).read_text().splitlines() if name == 'calls' or x.startswith('nft ')]
        return '\n'.join(parts)


@unittest.skipUnless(shutil.which('git') and shutil.which('sh') and os.uname().sysname == 'Linux', 'needs git, sh and Linux')
class IntoAContainer(Pve):
    def test_it_makes_the_container_pushes_itself_in_and_runs_there(self):
        keyfile = self.secret_file('ts-key', TS_KEY)
        got = self.install('--admin-user', 'alice', '--admin-email', 'alice@example.org', '--features', 'moves,backups', '--logo', str(self.logo),
                           '--port', '9443', '--tailscale-authkey-file', str(keyfile), '--branch', 'main', STORAGEFORGE_ADMIN_PASSWORD=PASSWORD)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        calls = self.pct()
        create = next(c for c in calls if c[0] == 'create')
        self.assertEqual(create[:3], ['create', '105', 'local:vztmpl/debian-13-standard_13.1-2_amd64.tar.zst'], 'the newest Debian 13')
        opts = dict(zip(create[3::2], create[4::2]))
        self.assertEqual({k: v for k, v in opts.items() if k != '--description'}, {
            '--hostname': 'storageforge', '--unprivileged': '1', '--features': 'nesting=1,keyctl=1', '--onboot': '1', '--cores': '2',
            '--memory': '4096', '--swap': '512', '--rootfs': 'local-lvm:16', '--net0': 'name=eth0,bridge=vmbr0,ip=dhcp', '--ostype': 'debian',
            '--tags': 'storageforge'})
        self.assertIn('pveam download local debian-13-standard_13.1-2_amd64.tar.zst', self.calls())
        self.assertIn('pvesh get /cluster/nextid', self.calls())
        self.assertIn(['start', '105'], calls)
        # every file pushed is root's and 0600
        pushes = [c for c in calls if c[0] == 'push']
        self.assertEqual(sorted(Path(c[3]).name for c in pushes), ['admin-password', 'answers', 'bootstrap.sh', 'install.sh', 'logo.svg', 'ts-authkey'])
        for c in pushes:
            self.assertEqual(c[4:], ['--perms', '0600', '--user', '0', '--group', '0'], c)
            self.assertTrue(c[3].startswith('/root/.storageforge-install/'), c)
        self.assertIn(['exec', '105', '--', 'sh', '/root/.storageforge-install/bootstrap.sh'], calls)
        # the run inside: the same answers, never a container of its own
        [run] = self.inside()
        args = run['args']
        self.assertEqual(args[:4], ['--non-interactive', '--no-lxc', '--answers', '/root/.storageforge-install/answers'])
        self.assertFalse([a for a in args if a.startswith('--lxc')], 'no --lxc option goes in')
        self.assertEqual(args[4:], ['--branch', 'main', '--port', '9443', '--features', 'backups,moves', '--logo', '/root/.storageforge-install/logo.svg',
                                    '--admin-user', 'alice', '--admin-email', 'alice@example.org'])
        self.assertNotIn('--dir', args, 'the container has its own default, /opt/storageforge')
        files = run['files']
        self.assertEqual(files['answers']['text'].splitlines()[1:], ['admin_password_file=/root/.storageforge-install/admin-password',
                                                                      'tailscale_authkey_file=/root/.storageforge-install/ts-authkey'])
        self.assertEqual(files['admin-password'], {'text': PASSWORD + '\n', 'mode': '0o600'})
        self.assertEqual(files['ts-authkey'], {'text': TS_KEY + '\n', 'mode': '0o600'})
        self.assertEqual(files['logo.svg']['text'], self.logo.read_text())
        # no secret on any command line, nor in what was printed
        said = self.every_command_line() + got.stdout + got.stderr
        self.assertNotIn(PASSWORD, said)
        self.assertNotIn(TS_KEY, said)
        self.assertNotIn('kSecretPart1', said)
        # and none left in the container afterwards
        inbox = self.tmp / 'ct/105/fs/root/.storageforge-install'
        self.assertEqual(sorted(p.name for p in inbox.iterdir()), ['bootstrap.sh', 'install.sh', 'logo.svg'])
        # Tailscale needs /dev/net/tun, which the container is given before it starts
        conf = (self.root / 'etc/pve/lxc/105.conf').read_text()
        self.assertIn('lxc.cgroup2.devices.allow: c 10:200 rwm\nlxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file\n', conf)
        self.assertLess(calls.index(next(c for c in calls if c[0] == 'create')), calls.index(['start', '105']))
        # the kernel's modules, loaded now and at boot
        mods = (self.root / 'etc/modules-load.d/storageforge.conf').read_text().splitlines()
        self.assertIn('wireguard', mods)
        self.assertIn('nf_tables', mods)
        self.assertIn('tun', mods)
        self.assertIn('modprobe wireguard', self.calls())
        record = (self.root / 'etc/storageforge-lxc/storageforge.conf').read_text()
        self.assertIn('id=105\n', record)
        self.assertIn('It runs in the LXC container 105, at 192.0.2.50', got.stdout)
        self.assertIn('pct enter 105', got.stdout)
        self.assertIn('What this run changed on the Proxmox VE host itself', got.stdout)
        self.assertFalse(self.nft(), 'on vmbr0, with no private bridge: no firewall table')
        self.assertNotIn('compose up -d --build', '\n'.join(self.calls()), 'Docker on the host was never used')
        self.assertFalse((self.home / 'storageforge').exists())

    def test_a_rerun_installs_into_the_same_container_and_changes_nothing_on_the_host(self):
        self.assertEqual(self.install().returncode, 0)
        before = (self.root / 'etc/storageforge-lxc/host-changes').read_text()
        (self.tmp / 'pct-calls').unlink()
        (self.tmp / 'calls').unlink()
        got = self.install()
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        calls = self.pct()
        self.assertFalse([c for c in calls if c[0] == 'create'], 'never a second container')
        self.assertNotIn(['start', '105'], calls, 'it was running')
        self.assertFalse([c for c in self.calls() if c.startswith(('pveam download', 'pvesh'))])
        self.assertEqual(len(self.inside()), 2, 'the installer ran inside again: an upgrade there')
        self.assertIn('Installing into the container 105, which this installer made before', got.stdout)
        self.assertIn('Nothing was changed on the Proxmox VE host itself this time.', got.stdout)
        self.assertEqual((self.root / 'etc/storageforge-lxc/host-changes').read_text(), before)

    def test_a_container_gone_since_is_made_again_and_another_guest_is_never_taken(self):
        self.assertEqual(self.install().returncode, 0)
        shutil.rmtree(self.tmp / 'ct/105')
        got = self.install()
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('is gone: making a new one', got.stderr)
        self.assertEqual(len([c for c in self.pct() if c[0] == 'create']), 2)
        (self.tmp / 'ct/120').mkdir(parents=True)
        (self.tmp / 'ct/120/status').write_text('running')
        (self.root / 'etc/storageforge-lxc/storageforge.conf').unlink()
        got = self.install('--lxc-id', '120')
        self.assertEqual(got.returncode, 1)
        self.assertIn('there is a guest 120 already', got.stderr)
        got = self.install('--lxc-id', '130')
        self.assertEqual(got.returncode, 0, got.stderr)
        got = self.install('--lxc-id', '131')
        self.assertEqual(got.returncode, 1)
        self.assertIn('give --lxc-id 130, or nothing', got.stderr)

    def test_the_options_set_the_container(self):
        got = self.install('--lxc-id', '210', '--lxc-storage', 'tank', '--lxc-bridge', 'vmbr0', '--lxc-ip', '192.0.2.60/24', '--lxc-gw', '192.0.2.1',
                           '--lxc-cores', '4', '--lxc-memory', '8192', '--lxc-disk', '32', '--lxc-hostname', 'forge', '--dir', '/srv/sf')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        create = next(c for c in self.pct() if c[0] == 'create')
        opts = dict(zip(create[3::2], create[4::2]))
        self.assertEqual(create[1], '210')
        for k, v in (('--hostname', 'forge'), ('--cores', '4'), ('--memory', '8192'), ('--rootfs', 'tank:32'),
                     ('--net0', 'name=eth0,bridge=vmbr0,ip=192.0.2.60/24,gw=192.0.2.1')):
            self.assertEqual(opts[k], v)
        self.assertNotIn('pvesh get /cluster/nextid', self.calls())
        self.assertEqual(self.inside()[0]['args'][4:], ['--dir', '/srv/sf'])

    def test_no_lxc_installs_on_the_host_as_before(self):
        got = self.install('--no-lxc', '--dir', str(self.dir))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.pct(), [])
        self.assertIn('compose up -d --build', self.calls())
        self.assertTrue((self.dir / '.git').is_dir())

    def test_an_installation_on_the_host_stays_there(self):
        self.assertEqual(self.install('--no-lxc', '--dir', str(self.dir)).returncode, 0)
        got = self.install('--dir', str(self.dir))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('updating it there, not in a container', got.stdout)
        self.assertEqual(self.pct(), [], 'never moved into a container')
        got = self.install('--dir', str(self.dir), '--lxc-memory', '2048')
        self.assertEqual(got.returncode, 1)
        self.assertIn('never moved into a container', got.stderr)
        self.assertEqual(self.pct(), [])

    def test_wrong_options_stop_before_anything_happens(self):
        for args, why in ((('--lxc-id', '99'), '100 to 999999999'), (('--lxc-id', '1e3'), '100 to 999999999'), (('--lxc-id', '0100'), '100 to'),
                          (('--lxc-storage', 'a b'), 'storage is named'), (('--lxc-storage', '../x'), 'storage is named'),
                          (('--lxc-bridge', 'vmbr0;x'), 'bridge is named'), (('--lxc-bridge', 'averyveryverylongname'), 'bridge is named'),
                          (('--lxc-ip', '192.0.2.5'), 'with its prefix'), (('--lxc-ip', '192.0.2.300/24'), 'with its prefix'),
                          (('--lxc-ip', '192.0.2.5/33'), 'with its prefix'), (('--lxc-gw', 'router'), 'gateway is an IPv4'),
                          (('--lxc-gw', '192.0.2.1'), 'goes with --lxc-ip'), (('--lxc-cores', '0'), '1 to 128'),
                          (('--lxc-memory', '256'), '512 to'), (('--lxc-disk', '2'), '4 to'), (('--lxc-hostname', 'Forge'), 'host name'),
                          (('--lxc-hostname', '-x'), 'host name'), (('--lxc-private-net', '8.8.8.1/24'), 'private IPv4'),
                          (('--lxc-private-net', '10.89.0.0/24'), "network's own"), (('--lxc-private-net', '10.89.0.1/8'), 'prefix (16 to 30)'),
                          (('--lxc-private', '--lxc-bridge', 'vmbr0'), 'not both'), (('--lxc-private', '--lxc-ip', '192.0.2.5/24'), 'not on the private'),
                          (('--lxc-private', '--lxc-ip', '10.89.0.1/24'), "bridge's own"), (('--no-lxc', '--lxc-cores', '2'), 'not both'),
                          (('--lxc-nope', 'x'), 'unknown option')):
            got = self.install(*args)
            self.assertEqual(got.returncode, 1, args)
            self.assertIn(why, got.stderr, args)
        self.assertEqual(self.pct(), [])
        self.assertFalse(self.nft())

    def test_the_answers_file_takes_the_same_settings(self):
        answers = self.tmp / 'answers'
        answers.write_text('lxc=yes\nlxc_id=300\nlxc_memory=2048\nlxc_hostname=forge2\n')
        got = self.install('--answers', str(answers), '--non-interactive')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        create = next(c for c in self.pct() if c[0] == 'create')
        self.assertEqual(create[1], '300')
        self.assertIn('forge2', create)
        answers.write_text('lxc_disk=1\n')
        self.assertIn('line 1: the disk is 4 to 65536 GB', self.install('--answers', str(answers)).stderr)

    def test_not_a_proxmox_host(self):
        (self.root / 'etc/pve').rmdir()
        got = self.install('--lxc-memory', '2048')
        self.assertEqual(got.returncode, 1)
        self.assertIn('are for a Proxmox VE host', got.stderr)
        got = self.install('--dir', str(self.dir))
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(self.pct(), [], 'elsewhere it installs as it always has')
        # nor inside a container, which is where the run inside happens
        shutil.rmtree(self.dir)
        (self.root / 'etc/pve').mkdir()
        (self.bin / 'systemd-detect-virt').write_text('#!/bin/sh\necho lxc\nexit 0\n')
        self.assertEqual(self.install('--dir', str(self.dir)).returncode, 0)
        self.assertEqual(self.pct(), [])

    def test_a_stop_inside_says_so_and_takes_the_secrets_away(self):
        got = self.install('--admin-user', 'alice', STORAGEFORGE_ADMIN_PASSWORD=PASSWORD, INSIDE_RC='1')
        self.assertEqual(got.returncode, 1)
        self.assertIn('the installer in the container 105 stopped', got.stderr)
        self.assertFalse((self.tmp / 'ct/105/fs/root/.storageforge-install/admin-password').exists())

    def test_a_local_repository_bundle_goes_in_too(self):
        bundle = self.tmp / 'sf.bundle'
        subprocess.run(['git', '-C', str(self.upstream), 'bundle', 'create', str(bundle), '--all'], check=True, capture_output=True)
        got = self.install(STORAGEFORGE_REPO=str(bundle))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.inside()[0]['env'], {'STORAGEFORGE_REPO': '/root/.storageforge-install/repo.bundle'})
        self.assertTrue((self.tmp / 'ct/105/fs/root/.storageforge-install/repo.bundle').exists())


@unittest.skipUnless(shutil.which('git') and shutil.which('sh') and os.uname().sysname == 'Linux', 'needs git, sh and Linux')
class PrivateBridge(Pve):
    def test_a_private_bridge_with_nat_and_nothing_else_changed(self):
        (self.tmp / 'links').write_text('vmbr0\nvmbr1\n')          # vmbr1 is someone else's: the first free one is vmbr2
        (self.tmp / 'ct-ip').write_text('10.89.0.2\n')
        got = self.install('--lxc-private')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        bridge = (self.root / 'etc/network/interfaces.d/storageforge').read_text()
        self.assertIn('auto vmbr2\niface vmbr2 inet static\n\taddress 10.89.0.1/24\n\tbridge-ports none\n\tbridge-stp off\n\tbridge-fd 0\n', bridge)
        self.assertIn('ifreload -a', self.calls())
        self.assertIn('auto vmbr0\niface vmbr0 inet static\n\taddress 203.0.113.7/24', (self.root / 'etc/network/interfaces').read_text(), 'vmbr0 as it was')
        create = next(c for c in self.pct() if c[0] == 'create')
        self.assertIn('name=eth0,bridge=vmbr2,ip=10.89.0.2/24,gw=10.89.0.1', create)
        table = (self.root / 'etc/storageforge-lxc/lxc.nft').read_text()
        self.assertIn('ip saddr 10.89.0.0/24 oifname "vmbr0" counter masquerade', table)
        self.assertIn('iifname "vmbr0" oifname "vmbr2" counter drop', table)
        nft = self.nft()
        self.assertLess(nft.index('nft -c -f -'), nft.index('nft -f -'), 'checked before it is loaded')
        self.assertIn('net.ipv4.ip_forward = 1', (self.root / 'etc/sysctl.d/90-storageforge-lxc.conf').read_text())
        self.assertIn('sysctl -q -w net.ipv4.ip_forward=1', self.calls())
        unit = (self.root / 'etc/systemd/system/storageforge-lxc-firewall.service').read_text()
        self.assertIn('ExecStart=/usr/local/sbin/storageforge-lxc-firewall', unit)
        self.assertIn('systemctl enable storageforge-lxc-firewall.service', '\n'.join(self.calls()))
        loader = self.root / 'usr/local/sbin/storageforge-lxc-firewall'
        self.assertIn('load ip storageforge_lxc /etc/storageforge-lxc/lxc.nft', loader.read_text())
        self.assertEqual(stat.S_IMODE(loader.stat().st_mode), 0o755)
        self.assertIn('ssh -L 8443:10.89.0.2:8443 root@203.0.113.7', got.stdout)
        changes = got.stdout[got.stdout.index('What this run changed'):]
        for what in ('made the bridge vmbr2', 'NAT for 10.89.0.0/24 out of vmbr0', 'IPv4 forwarding', 'storageforge-lxc-firewall.service',
                     'made the container 105', '/etc/modules-load.d/storageforge.conf'):
            self.assertIn(what, changes)
        # again: the same bridge, nothing reloaded
        (self.tmp / 'calls').unlink()
        (self.tmp / 'nft-calls').unlink()
        got = self.install()
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertNotIn('ifreload -a', self.calls())
        self.assertNotIn('nft -f -', self.nft())
        self.assertIn('Nothing was changed on the Proxmox VE host itself this time.', got.stdout)

    def test_interfaces_without_the_source_line_get_it(self):
        ifs = self.root / 'etc/network/interfaces'
        ifs.write_text(ifs.read_text().replace('source /etc/network/interfaces.d/*\n', ''))
        got = self.install('--lxc-private', '--lxc-private-net', '172.20.5.1/24', '--lxc-ip', '172.20.5.9/24')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertTrue(ifs.read_text().endswith('\nsource /etc/network/interfaces.d/*\n'))
        self.assertIn("added 'source /etc/network/interfaces.d/*'", got.stdout)
        self.assertIn('name=eth0,bridge=vmbr1,ip=172.20.5.9/24,gw=172.20.5.1', next(c for c in self.pct() if c[0] == 'create'))

    def test_a_network_in_use_or_a_table_nft_refuses_stops_it(self):
        (self.tmp / 'routes').write_text('10.89.0.0/24 dev vmbr7 proto kernel scope link src 10.89.0.1\n')
        got = self.install('--lxc-private')
        self.assertEqual(got.returncode, 1)
        self.assertIn('10.89.0.0/24 is in use on this host already (on vmbr7)', got.stderr)
        (self.tmp / 'routes').unlink()
        (self.tmp / 'nft-no').write_text('')
        got = self.install('--lxc-private')
        self.assertEqual(got.returncode, 1)
        self.assertIn('nft refused the table ip storageforge_lxc', got.stderr)
        self.assertNotIn('nft -f -', self.nft())
        self.assertFalse([c for c in self.pct() if c[0] == 'create'], 'no container before its network is right')


def nft_namespace() -> bool:
    """Whether nft can work in a network namespace of this user's own (unshare -rn), which needs no root."""
    if not (shutil.which('nft') and shutil.which('unshare')):
        return False
    return subprocess.run(['unshare', '-rn', 'nft', 'list', 'ruleset'], capture_output=True).returncode == 0


@unittest.skipUnless(nft_namespace() and shutil.which('git'), 'needs nft and unshare -rn')
class NftCheck(Pve):
    def test_the_private_bridge_table_is_one_nft_takes(self):
        self.assertEqual(self.install('--lxc-private').returncode, 0)
        text = (self.root / 'etc/storageforge-lxc/lxc.nft').read_text()
        got = subprocess.run(['unshare', '-rn', 'sh', '-c', '{ echo "table ip storageforge_lxc {}"; echo "delete table ip storageforge_lxc"; cat; } | nft -c -f -'],
                             input=text, capture_output=True, text=True)
        self.assertEqual(got.returncode, 0, got.stderr)
        # and the loader the unit runs at boot loads it, in a namespace standing in for a host after a reboot
        loader = (self.root / 'usr/local/sbin/storageforge-lxc-firewall').read_text().replace('/etc/storageforge-lxc', str(self.root / 'etc/storageforge-lxc'))
        got = subprocess.run(['unshare', '-rn', 'sh', '-c', loader + '\n', 'x'], capture_output=True, text=True)
        self.assertEqual(got.returncode, 0, got.stderr)


@unittest.skipUnless(shutil.which('git') and shutil.which('sh') and shutil.which('stty') and os.uname().sysname == 'Linux', 'needs git, sh, stty and Linux')
class TheQuestion(Pve):
    def test_asked_first_with_the_container_as_the_answer_already_chosen(self):
        steps = [(r'== Proxmox VE ==[\s\S]*1\) Into a new LXC container[\s\S]*Choose 1 to 2 \(Enter for 1\): ', ''),
                 (r'== Branch ==[\s\S]*Choose 1 to 6', ''), (r'== Database ==[\s\S]*Choose 1 to 2', ''), (r'Answer \(Enter for 8443\)', ''),
                 (r'== Network ==[\s\S]*Choose 1 to 2', ''), (r'== Tailscale ==[\s\S]*Choose 1 to 2', ''),
                 (r'== Display name ==[\s\S]*Answer', ''), (r'== Logo ==[\s\S]*Answer', ''),
                 (r'== Sign-in name ==[\s\S]*Answer', ''), (r'== More sign-in names ==[\s\S]*Answer', ''), (r'== First admin ==[\s\S]*Answer', ''),
                 (r'== Automatic updates ==[\s\S]*Choose 1 to 2', ''), (r'press Enter to keep these: ', ''),
                 (r'== Summary ==[\s\S]*Choose 1 to 3', ''), (r'== Answers file ==[\s\S]*Answer', str(self.tmp / 'answers.txt'))]
        code, shown = drive([shutil.which('sh'), str(INSTALL), '--interactive', '--plain'], self.env(TERM='xterm'), steps)
        self.assertEqual(code, 0, shown)
        self.assertNotIn('== Install location ==', shown, 'the location is the container\'s')
        self.assertIn('in a new LXC container on this Proxmox VE host', shown)
        self.assertRegex(shown, r'--non-interactive --dir \S+ .*--lxc\n')
        self.assertIn('lxc=yes', (self.tmp / 'answers.txt').read_text().splitlines())
        self.assertTrue([c for c in self.pct() if c[0] == 'create'])
        self.assertEqual(self.inside()[0]['args'][:2], ['--non-interactive', '--no-lxc'])

    def test_on_the_host_itself_it_goes_on_as_before(self):
        steps = [(r'== Proxmox VE ==[\s\S]*Choose 1 to 2 \(Enter for 1\): ', '2'),
                 (r'== Install location ==[\s\S]*Answer', ''), (r'== Branch ==[\s\S]*Choose 1 to 6', ''), (r'== Database ==[\s\S]*Choose 1 to 2', ''),
                 (r'Answer \(Enter for 8443\)', ''), (r'== Network ==[\s\S]*Choose 1 to 2', ''), (r'== Tailscale ==[\s\S]*Choose 1 to 2', ''),
                 (r'== Display name ==[\s\S]*Answer', ''), (r'== Logo ==[\s\S]*Answer', ''),
                 (r'== Sign-in name ==[\s\S]*Answer', ''), (r'== More sign-in names ==[\s\S]*Answer', ''), (r'== First admin ==[\s\S]*Answer', ''),
                 (r'== Automatic updates ==[\s\S]*Choose 1 to 2', ''), (r'press Enter to keep these: ', ''),
                 (r'== Summary ==[\s\S]*Choose 1 to 3', '3')]
        code, shown = drive([shutil.which('sh'), str(INSTALL), '--interactive', '--plain'], self.env(TERM='xterm'), steps)
        self.assertEqual(code, 1, shown)
        self.assertRegex(shown, r'--features \S+ --no-lxc\n', 'the command to do it again says so')
        self.assertEqual(self.pct(), [])


if __name__ == '__main__':
    unittest.main()
