"""Cloud-init as each writer makes it before templates (design 2026-11-26-cloud-init-templates, CT-01a), kept as golden files.

The files under fixtures/cloudinit-login-only were made by running the Bash of 0.6.9 (the writers' own printf lines) with fixed inputs:
STAMP is pinned, /dev/urandom is a fixed stream, the date is fixed, and the host facts (SSH host keys, fstab, network) are stand-ins.
When the renderer takes the writers over, these runs must keep giving the same bytes. The goldens were made by the scripts, never by
hand; SF_GOLDEN_WRITE=1 writes them again, and only a commit that changes a writer's output on purpose may do that, saying why.

  vm-create    sudo (nopasswd, none) by image (Alpine, Debian) by guest agent (on, off): user-data and meta-data of the seed ISO
  os-install   host keys (same, new) by carried mounts (mount, none) by network (same, fixed, dhcp): the NoCloud folder in the new root
  pve-vm       the qm commands of a cloud-image VM with no template, and the key file they read
  Terraform    main.tf of the eight vm-create steps, and each step's user_data

The old plan: a plan saved before templates, one step of every kind. Each step keeps its plan_hash, so a deploy's "ran" mark holds, and
every step but vm-create and os-install keeps the words of its line in the plan script. vm-create and os-install deliver their seed as
base64 words once the renderer writes it, so their line changes and the goldens above prove the seed bytes instead.
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

try:
    import dbfactory
except ImportError:      # run as tests.test_x from the project folder
    from tests import dbfactory
from storageforge_index import changes, steps_osinstall, steps_vm, wlexport

GOLDEN = Path(__file__).resolve().parent / 'fixtures' / 'cloudinit-login-only'
WRITE = os.environ.get('SF_GOLDEN_WRITE') == '1'
KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop'
STAMP = '20261107-120000'       # what the harness sets
EPOCH = '1795000000'            # what date +%s says
CHANGED = ('vm-create', 'os-install')     # their line in the plan script changes with the renderer; their seed bytes are proven above


def fixed_random() -> bytes:
    """The stand-in for /dev/urandom: every byte value, in a fixed order."""
    return bytes((i * 151 + 7) % 256 for i in range(4000))


def stub(d: Path, name: str, body: str):
    p = d / name
    p.write_text('#!/bin/bash\n' + body + '\n')
    p.chmod(0o755)


def run_line(conn, task: dict) -> str:
    """The step's line in changes.script, which hands its function its words (a word may hold a line break)."""
    text = changes.script(conn, {'name': 'golden', 'tasks': [task]})
    a = text.index('\nrun 1 ') + 1
    return text[a:text.index(changes.CHANGE_TAIL, a)]


def run_words(conn, task: dict) -> list[str]:
    """The words the plan script hands the step's function: after run, number, host, type and title."""
    return shlex.split(run_line(conn, task))[5:]


class Golden(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-ci-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, self.tmp / 'idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)

    def same_dir(self, rel: str, got: dict[str, bytes]):
        """got: file name -> bytes. The golden folder holds exactly these files, with these bytes."""
        d = GOLDEN / rel
        if WRITE:
            if d.exists():
                shutil.rmtree(d)
            d.mkdir(parents=True)
            for name, data in got.items():
                (d / name).write_bytes(data)
            return
        self.assertTrue(d.is_dir(), f'no golden {rel}')
        self.assertEqual(sorted(got), sorted(p.name for p in d.iterdir()), rel)
        for name, data in got.items():
            self.assertEqual(data.decode(), (d / name).read_text(), f'{rel}/{name}')

    def same_file(self, rel: str, got: str):
        p = GOLDEN / rel
        if WRITE:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(got)
            return
        self.assertEqual(got, p.read_text(), rel)

    def bin_dir(self, root: Path) -> Path:
        """Stand-ins every run shares: head reads the fixed stream in place of /dev/urandom, date +%s is fixed."""
        b = root / 'bin'
        b.mkdir(parents=True)
        (root / 'random').write_bytes(fixed_random())
        head, date = shutil.which('head'), shutil.which('date')
        stub(b, 'head', f'if (($#)) && [[ ${{@: -1}} == /dev/urandom ]]; then set -- "${{@:1:$#-1}}" {shlex.quote(str(root / "random"))}; fi\nexec {shlex.quote(head)} "$@"')
        stub(b, 'date', f'[[ $* == +%s ]] && {{ echo {EPOCH}; exit 0; }}\nexec {shlex.quote(date)} "$@"')
        return b


VM_HARNESS = r'''
set -u
ok() { echo "ok: $*"; }; missing() { echo "missing: $*"; }; conflict() { echo "conflict: $*"; PROBLEMS=$((PROBLEMS + 1)); }
info() { echo "info: $*"; }; doing() { echo "doing: $*"; }; PROBLEMS=0; STAMP=@STAMP@
act() { if ((!APPLY)); then missing "would: $*"; return 1; fi; doing "$*"; }
try() { "$@" || { conflict "failed: $*"; return 1; }; }
not_on_pve() { return 0; }
later() { if ((APPLY)); then conflict "$*"; else missing "after the tasks before it: $*"; fi; }
APPLY=1
'''.replace('@STAMP@', STAMP)
VM_CASES = [(image, sudo, agent) for sudo in ('nopasswd', 'none') for image in ('alpine324', 'debian13') for agent in (True, False)]


def vm_case(image, sudo, agent) -> str:
    return f'{image}-{sudo}-{"agent" if agent else "noagent"}'


def vm_task(image, sudo, agent, name='web-01') -> dict:
    return {'type': 'vm-create', 'host': 'kvm', 'params': {'name': name, 'image': image, 'user': 'admin', 'ssh_key': KEY, 'sudo': sudo, 'guest_agent': agent}}


class VmCreateSeed(Golden):
    """t_vm_create against stand-in libvirt tools, as test_vm.Script runs it: the files its xorriso is given."""

    def run_case(self, image, sudo, agent) -> tuple[dict[str, bytes], str]:
        root = self.tmp / vm_case(image, sudo, agent)
        r, fake = self.run_script(root, vm_task(image, sudo, agent), VM_HARNESS)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        files = {p.name: p.read_bytes() for p in sorted((fake / 'seed').iterdir())}
        iso = (fake / 'iso.log').read_text().replace(str(root / 'pool'), '$POOL')
        return files, re.sub(r'/[^ ]*/tmp\.[A-Za-z0-9]+/', '$SEEDDIR/', iso)

    def run_script(self, root: Path, task: dict, harness: str, random: bytes | None = None) -> tuple[subprocess.CompletedProcess, Path]:
        b = self.bin_dir(root)
        if random is not None:
            (root / 'random').write_bytes(random)
        (root / 'tmp').mkdir()
        pool, fake = root / 'pool', root / 'fake'
        pool.mkdir()
        fake.mkdir()
        (root / 'image').write_bytes(b'not really a disk image')
        stub(b, 'virsh', f'''case "$*" in
  *pool-dumpxml*) echo "<pool><target><path>{pool}</path></target></pool>" ;;
  *net-info*) [[ "$*" == *default* ]] ;;
  *dominfo*) exit 1 ;;
  *domiflist*) printf 'Interface Type Source Model MAC\\n---\\nvnet0 network default virtio 52:54:00:aa:bb:cc\\n' ;;
  *domifaddr*) printf 'Name MAC proto Address\\n---\\nvnet0 52:54:00:aa:bb:cc ipv4 192.168.122.50/24\\n' ;;
esac''')
        stub(b, 'virt-install', '[[ $1 == --osinfo && $2 == list ]] && { echo debian13; exit 0; }; :')
        stub(b, 'qemu-img', 'case $1 in info) echo "file format: qcow2" ;; convert) touch "${@: -1}" ;; create) touch "${@: -2:1}" ;; esac')
        stub(b, 'curl', f'''out=; while (($#)); do [[ $1 == -o ]] && out=$2; shift; done
if [[ -n $out ]]; then cp {shlex.quote(str(root / "image"))} "$out"; else echo "$SUM  debian-13-genericcloud-amd64.qcow2"; fi''')
        # every file after -o SEED is a file of the ISO: kept with its name, and the command with the folders masked
        stub(b, 'xorriso', f'''echo "xorriso $*" >>{shlex.quote(str(fake / "iso.log"))}; out=; prev=; files=()
for a; do if [[ $prev == -o ]]; then out=$a; elif [[ -n $out && $a != -* ]]; then files+=("$a"); fi; prev=$a; done
mkdir -p {shlex.quote(str(fake / "seed"))}; for f in "${{files[@]}}"; do cp "$f" {shlex.quote(str(fake / "seed"))}/; done; touch "$out"''')
        import hashlib
        words = run_words(self.conn, task)
        script = harness + steps_vm.bash() + '\nt_vm_create ' + ' '.join(shlex.quote(w) for w in words) + '\nexit $((PROBLEMS > 0))\n'
        r = subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=120,
                           env={**os.environ, 'PATH': f'{b}:{os.environ["PATH"]}', 'TMPDIR': str(root / 'tmp'), 'SUM': hashlib.sha512(b'not really a disk image').hexdigest()})
        return r, fake

    def test_a_seed_it_cannot_fill_is_cleaned_up_before_an_ansible_conflict_exits(self):
        # the Ansible task's conflict exits the shell: the disks this run made and the cloud-init folder are gone before it does
        root = self.tmp / 'short-random'
        task = vm_task('debian13', 'nopasswd', True)
        task['params']['data_disks'] = '5'
        r, _ = self.run_script(root, task, VM_HARNESS.replace('PROBLEMS=$((PROBLEMS + 1)); }', 'exit 1; }', 1), random=b'')
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn('conflict: could not read enough from /dev/urandom', r.stdout)
        self.assertIn('info: removed what this run had made: web-01-root.qcow2 web-01-data1.qcow2', r.stdout)
        self.assertEqual(sorted(p.name for p in (root / 'pool').glob('*.qcow2')), [], 'the disks this run made are removed')
        self.assertEqual(list((root / 'tmp').iterdir()), [], 'the cloud-init folder is removed')

    def test_each_case_writes_the_seed_it_wrote_before_templates(self):
        for case in VM_CASES:
            with self.subTest(vm_case(*case)):
                files, iso = self.run_case(*case)
                self.same_dir(f'vm-create/{vm_case(*case)}', files)
                self.same_file(f'vm-create/{vm_case(*case)}.iso.txt', iso)

    def test_the_alpine_packages_are_joined_with_no_space(self):
        """The trap of the IFS=, join: a hand emitter that writes ", " between the packages would pass every other case."""
        ud = (GOLDEN / 'vm-create' / 'alpine324-nopasswd-agent' / 'user-data').read_text()
        self.assertIn('"packages": ["sudo","qemu-guest-agent"]', ud)
        self.assertRegex(ud, r'"hashed_passwd": "\$6\$[A-Za-z0-9./]{16}\$[A-Za-z0-9./]{86}"')
        self.assertEqual((GOLDEN / 'vm-create' / 'alpine324-nopasswd-agent' / 'meta-data').read_text(), f'instance-id: sf-web-01-{STAMP}\nlocal-hostname: web-01\n')


OS_NETWORK = r'''
# the host facts: what sf_os_network reads from ip and /sys on a real host, here one answer per way
sf_os_network() { case $1 in
  fixed) printf '%s\n' '{"version": 2, "ethernets": {"lan": {"match": {"macaddress": "52:54:00:12:34:56"}, "addresses": ["10.0.4.21/24"], "routes": [{"to": "0.0.0.0/0", "via": "10.0.4.1"}], "nameservers": {"addresses": ["10.0.4.1"], "search": ["lab.example"]}}}}' ;;
  *) printf '%s\n' '{"version": 2, "ethernets": {"lan": {"match": {"macaddress": "52:54:00:12:34:56"}, "dhcp4": true}}}' ;;
esac; }
'''
OS_PRELUDE = ('set -euo pipefail; ok() { echo "ok: $*"; }; conflict() { echo "conflict: $*"; }; info() { echo "info: $*"; }; later() { echo "later: $*"; }\n'
              'act() { echo "changed: $*"; }; try() { "$@"; }; doing() { :; }; missing() { echo "missing: $*"; }\n')
OS_CASES = [(keys, carry, net) for keys in ('same', 'new') for carry in ('mount', 'none') for net in ('same', 'fixed', 'dhcp')]
FSTAB = '''# the old system
UUID=1111-root / ext4 defaults 0 1
UUID=2222-efi /boot/efi vfat umask=0077 0 2
UUID=3333-home /home ext4 defaults,noatime 0 2
LABEL=tank /srv/tank xfs defaults,nofail 0 2
/dev/sdb1 /mnt/by-letter ext4 defaults 0 2
'''


def os_task(keys, carry, net, sudo='nopasswd') -> dict:
    return {'type': 'os-install', 'host': 'nas', 'params': {'name': 'nas-fedora', 'image': 'fedora44', 'disk': '/dev/nvme0n1', 'confirm': '/dev/nvme0n1', 'user': 'gabe',
                                                           'ssh_key': KEY, 'sudo': sudo, 'host_keys': keys, 'carry': carry, 'network': net}}


def seed_part() -> str:
    """The first-boot part of t_os_install, as a function of its own that takes the same words: the head of t_os_install (its
    arguments and locals) and the lines that write the NoCloud folder. The rest of it partitions a disk, which this machine has none of
    to give; the lab installs for real. The seed folder is given, and the SSH host keys are read from a folder of stand-ins."""
    text = steps_osinstall.bash()
    start = text.index('t_os_install() {')
    head = text[start:text.index('\n  sf_os_uefi ||', start)]
    a = text.index('\n  install -d -m 0700 "$seed"\n', start)
    part = text[a:text.index('\n  sync; umount "$m"', a)]
    assert part.count('/etc/ssh/ssh_host_') == 1, 'the host keys are read from one place'
    return head.replace('t_os_install()', 'sf_seed_part()', 1) + '\n  seed=$SF_SEED' + part.replace('/etc/ssh/ssh_host_', '$SF_HOSTKEYS/ssh_host_') + '\n}\n'


class OsInstallSeed(Golden):
    """The NoCloud folder os-install writes into the new root: its files, their bytes and their modes."""

    def run_case(self, task) -> dict[str, bytes]:
        p = task['params']
        root = self.tmp / f'{p["host_keys"]}-{p["carry"]}-{p["network"]}-{p["sudo"]}'
        b = self.bin_dir(root)
        keys = root / 'keys'
        keys.mkdir()
        # what sf_os_json must escape: a quote, a backslash, a tab, and the newline a key file ends in
        for t in ('ed25519', 'rsa'):
            (keys / f'ssh_host_{t}_key').write_text(f'-----BEGIN OPENSSH PRIVATE KEY-----\nstand-in {t} "key" \\ with\ta tab\n-----END OPENSSH PRIVATE KEY-----\n')
            (keys / f'ssh_host_{t}_key.pub').write_text(f'ssh-{t} AAAAstandin root@nas\n')
        (root / 'fstab').write_text(FSTAB)
        seed = root / 'new-root' / 'var' / 'lib' / 'cloud' / 'seed' / 'nocloud'
        words = run_words(self.conn, task)
        script = OS_PRELUDE + steps_osinstall.bash() + OS_NETWORK + seed_part() + 'umask 022\nsf_seed_part ' + ' '.join(shlex.quote(w) for w in words) + '\n'
        r = subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=60,
                           env={**os.environ, 'PATH': f'{b}:{os.environ["PATH"]}', 'SF_FSTAB': str(root / 'fstab'), 'SF_SEED': str(seed), 'SF_HOSTKEYS': str(keys)})
        self.assertEqual((r.returncode, r.stderr), (0, ''), r.stdout)
        files = {f.name: f.read_bytes() for f in sorted(seed.iterdir())}
        files['modes'] = (''.join(f'{oct(f.stat().st_mode & 0o7777)[2:]:0>4} {f.name}\n' for f in [seed, *sorted(seed.iterdir())])).replace(f'0700 {seed.name}', '0700 .').encode()
        return files

    def test_each_case_writes_the_folder_it_wrote_before_templates(self):
        for case in OS_CASES:
            with self.subTest('-'.join(case)):
                self.same_dir('os-install/' + '-'.join(case), self.run_case(os_task(*case)))
        with self.subTest('no sudo'):
            self.same_dir('os-install/same-mount-same-nosudo', self.run_case(os_task('same', 'mount', 'same', sudo='none')))

    def test_the_folder_is_root_only_and_the_login_is_locked(self):
        modes = (GOLDEN / 'os-install' / 'same-mount-same' / 'modes').read_text()
        self.assertIn('0700 .\n', modes)
        self.assertIn('0600 user-data\n', modes)
        ud = (GOLDEN / 'os-install' / 'same-mount-same' / 'user-data').read_text()
        self.assertIn('"lock_passwd": true', ud)
        self.assertIn('"growpart": {"mode": "off"}', ud)
        self.assertEqual((GOLDEN / 'os-install' / 'same-mount-same' / 'meta-data').read_text(), f'instance-id: nas-fedora-{EPOCH}\nlocal-hostname: nas-fedora\n')
        self.assertFalse((GOLDEN / 'os-install' / 'same-mount-dhcp' / 'network-config').exists(), 'dhcp writes no network-config')


def pve_task(key=KEY) -> dict:
    return {'type': 'pve-vm', 'host': 'nas', 'params': {'vmid': '106', 'name': 'app-01', 'source': 'image', 'iso': '', 'image': 'debian13', 'storage': 'local-lvm',
                                                       'user': 'admin', 'ssh_key': key}}


class PveVmLogin(Golden):
    """pve-vm writes no file: Proxmox makes the seed from qm set's options. The qm commands of its Ansible export, with stand-ins."""

    def run_case(self, task) -> tuple[str, str]:
        import yaml

        class Loader(yaml.SafeLoader):
            pass
        Loader.add_constructor('!unsafe', lambda loader, node: loader.construct_scalar(node))
        root = self.tmp / ('key' if task['params']['ssh_key'] else 'nokey')
        b = self.bin_dir(root)
        tmpdir, log, fake = root / 'tmpdir', root / 'qm.log', root / 'fake'
        tmpdir.mkdir()
        fake.mkdir()
        stub(b, 'qm', f'''echo "qm $*" >>{shlex.quote(str(log))}
case $1 in status) exit 2 ;; help) echo "--scsi0 import-from" ;; set) [[ $3 == --sshkeys ]] && cp "$4" {shlex.quote(str(fake / "sshkeys"))} ;; esac; exit 0''')
        stub(b, 'pvesh', 'echo 105')
        import hashlib
        stub(b, 'curl', f'''out=; last=; while (($#)); do [[ $1 == -o ]] && out=$2; last=$1; shift; done
case $last in *SUMS) echo "{hashlib.sha256(b"image").hexdigest()}  debian-13-genericcloud-amd64.qcow2" ;; *) [[ -n $out ]] && printf image >"$out" ;; esac''')
        plan = changes.normalize(changes.prepare(self.conn, {'name': 'golden', 'tasks': [task]}))
        doc = yaml.load(changes.ansible(self.conn, plan), Loader)
        cmd = next(t['ansible.builtin.shell']['cmd'] for play in doc for t in play['tasks'] if 'ansible.builtin.shell' in t and 't_pve_vm' in t['ansible.builtin.shell']['cmd'])
        r = subprocess.run(['bash', '-c', cmd], capture_output=True, text=True, timeout=60, env={**os.environ, 'PATH': f'{b}:{os.environ["PATH"]}', 'TMPDIR': str(tmpdir)})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        qm = re.sub(re.escape(str(tmpdir)) + r'/tmp\.[A-Za-z0-9]+', '$TMP', log.read_text())
        return qm, (fake / 'sshkeys').read_text() if (fake / 'sshkeys').exists() else ''

    def test_the_qm_options_are_the_ones_before_templates(self):
        for name, task in (('key', pve_task()), ('nokey', pve_task(key=''))):
            with self.subTest(name):
                qm, keyfile = self.run_case(task)
                self.same_file(f'pve-vm/{name}.qm.txt', qm)
                self.same_file(f'pve-vm/{name}.sshkeys', keyfile)
        self.assertIn('--ide2 local-lvm:cloudinit --ciuser admin --ipconfig0 ip=dhcp --serial0 socket --vga serial0', (GOLDEN / 'pve-vm' / 'key.qm.txt').read_text())


def tf_user_data(main: str) -> list[tuple[str, str]]:
    """(seed resource, user_data) for each libvirt_cloudinit_disk of main.tf: the HCL string read back (a JSON string, with ${ and %{ doubled)."""
    out = []
    for rid, body in re.findall(r'resource "libvirt_cloudinit_disk" "([^"]+)" \{\n(.*?)\n\}', main, re.S):
        s = re.search(r'^\s*user_data\s*=\s*(".*")\s*$', body, re.M).group(1)
        out.append((rid, json.loads(s).replace('$${', '${').replace('%%{', '%{')))
    return out


EXPORT_KEY = '5f' * 32       # the controller's export key, pinned so the goldens' hashes of nothing stay put


class TerraformLogin(Golden):
    """The Terraform export of the eight vm-create cases: what libvirt_cloudinit_disk gets before templates. Since CT-10a it is
    vm-create's own document, with a hash of nothing made from the controller's key, the plan, the step and the user."""

    def setUp(self):
        super().setUp()
        self.conn.execute("INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES ('cloudinit.export_key', :v, 0, 'test')", {'v': json.dumps(EXPORT_KEY)})

    def main_tf(self) -> str:
        plan = {'name': 'golden', 'tasks': [vm_task(*case, name=vm_case(*case)) for case in VM_CASES]}
        return re.sub(r', generated [^\n]*\.\n', ', generated DATE.\n', wlexport.terraform(plan, conn=self.conn), count=1)

    def test_each_user_data_is_the_seed_vm_create_writes(self):
        """The export's user_data and the seed vm-create writes on the host differ only in the host name and the hash of nothing."""
        hashed = re.compile(r'"hashed_passwd": "(\$6\$[./A-Za-z0-9]{16}\$[./A-Za-z0-9]{86})"')
        for case, (_, ud) in zip(VM_CASES, tf_user_data(self.main_tf()), strict=True):
            with self.subTest(vm_case(*case)):
                seed = (GOLDEN / 'vm-create' / vm_case(*case) / 'user-data').read_text()
                mine = hashed.sub('"hashed_passwd": "H"', ud.replace(f'"hostname": "{vm_case(*case)}"', '"hostname": "web-01"'), count=1)
                self.assertEqual(mine, hashed.sub('"hashed_passwd": "H"', seed, count=1))

    def test_main_tf_and_each_user_data(self):
        main = self.main_tf()
        self.assertIn(', generated DATE.\n', main)
        self.same_file('terraform/main.tf', main)
        seeds = tf_user_data(main)
        self.assertEqual(len(seeds), len(VM_CASES))
        for case, (rid, ud) in zip(VM_CASES, seeds):
            with self.subTest(vm_case(*case)):
                self.assertEqual(rid, 'kvm_' + vm_case(*case).replace('-', '_') + '_seed')
                self.same_file(f'terraform/{vm_case(*case)}.user-data', ud)


# ── the old plan ────────────────────────────────────────────────────
def _old_plan_tasks() -> list[dict]:
    """Only when the goldens are written: one step of every kind, with the values test_platform gives every field, and a few real ones."""
    try:
        import test_platform
    except ImportError:
        from tests import test_platform
    over = {'pve-vm': {'source': 'image', 'iso': '', 'image': 'debian13', 'user': 'admin'}, 'vm-create': {'spec': ''}}
    tasks = [{'type': k, 'host': 'nas', 'params': {**test_platform.sample_params(changes.TYPES[k]), **over.get(k, {})}} for k in sorted(changes.TYPES)]
    tasks += [vm_task('alpine324', 'nopasswd', True), vm_task('debian13', 'none', False), os_task('same', 'mount', 'fixed'), pve_task(),
              {'type': 'pve-vm', 'host': 'nas', 'params': {'vmid': '107', 'name': 'iso-01', 'source': 'iso', 'iso': 'local:iso/debian-13.iso', 'storage': 'local-lvm'}},
              {'type': 'incus', 'host': 'nas', 'params': {'name': 'web', 'image': 'images:debian/13', 'publish': '8080:80'}}]
    return tasks


class OldPlan(Golden):
    """A plan saved before templates: its hash and its steps' words in the plan script stay as they were."""

    def setUp(self):
        super().setUp()
        for host in ('nas', 'pc'):
            self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES (:h, :h, 'scan', '{}')", {'h': host})

    def plan(self) -> dict:
        p = GOLDEN / 'old-plan' / 'plan.json'
        if WRITE:
            body = changes.normalize(changes.prepare(self.conn, {'name': 'old plan', 'tasks': _old_plan_tasks()}))
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(body, indent=1, sort_keys=True) + '\n')
        return json.loads(p.read_text())

    def test_every_step_keeps_its_hash_and_its_words(self):
        plan = self.plan()
        self.assertFalse({t['type'] for t in plan['tasks']} - set(changes.TYPES), 'every kind of step the old plan holds is still there')
        got = {'plan_hash': changes.plan_hash(plan), 'tasks': []}
        for t in plan['tasks']:
            got['tasks'].append({'type': t['type'], 'plan_hash': changes.plan_hash({'tasks': [t]}),
                                 'run': None if t['type'] in CHANGED else run_line(self.conn, t)})
        p = GOLDEN / 'old-plan' / 'expected.json'
        if WRITE:
            p.write_text(json.dumps(got, indent=1) + '\n')
        want = json.loads(p.read_text())
        self.assertEqual(got['plan_hash'], want['plan_hash'])
        for g, w in zip(got['tasks'], want['tasks'], strict=True):
            with self.subTest(g['type']):
                self.assertEqual(g, w)

    def test_saved_again_it_keeps_its_hash(self):
        """A plan is prepared and normalized again whenever it is saved or checked: fields added since (added=True) are empty and do not count."""
        plan = self.plan()
        want = json.loads((GOLDEN / 'old-plan' / 'expected.json').read_text())
        again = changes.normalize(changes.prepare(self.conn, json.loads(json.dumps(plan))))
        self.assertEqual(changes.plan_hash(again), want['plan_hash'])
        pid = changes.save_plan(self.conn, json.loads(json.dumps(plan)), 'tester')
        self.assertEqual(changes.plan_hash(changes.get_plan(self.conn, pid)), want['plan_hash'])


if __name__ == '__main__':
    unittest.main()
