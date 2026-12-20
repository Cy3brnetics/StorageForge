"""The cloud-init renderer (design 2026-11-26-cloud-init-templates, CT-01b): Login only, the four writers as its callers, and the slots.

Login only is what each writer wrote before templates. The renderer writes it once in the controller, with a slot (@@SF:KIND:ARG@@) where
a value exists only on the host when the step runs: the random hash of vm-create's login, the stamp of the instance id, and the host facts
os-install reads (its SSH host keys, its data mounts, its network). Filled as the script fills them, it gives the golden files of
test_cloudinit_goldens byte for byte, and the user-data reaches the step's Bash function as one base64 word, never as Bash text.
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

try:
    import dbfactory
    import test_cloudinit_goldens as g
except ImportError:      # run as tests.test_x from the project folder
    from tests import dbfactory
    from tests import test_cloudinit_goldens as g
from storageforge_index import changes, cloudinit, steps_osinstall, steps_proxmox, steps_vm, wlexport

HASHED = re.compile(r'"hashed_passwd": "(\$6\$[./A-Za-z0-9]{16}\$[./A-Za-z0-9]{86})"')


def golden(rel: str) -> bytes:
    return (g.GOLDEN / rel).read_bytes()


class LoginOnly(unittest.TestCase):
    """render(None, ...) with its slots filled is each golden, byte for byte."""

    def test_vm_create(self):
        for case in g.VM_CASES:
            with self.subTest(g.vm_case(*case)):
                r = cloudinit.render(None, g.vm_task(*case)['params'], 'vm-create')
                ud = golden(f'vm-create/{g.vm_case(*case)}/user-data')
                self.assertEqual(r.slots, ['randhash:admin', 'stamp'])
                self.assertEqual(cloudinit.fill(r.files['user-data'], {'randhash:admin': HASHED.search(ud.decode())[1]}), ud)
                self.assertEqual(cloudinit.fill(r.files['meta-data'], {'stamp': g.STAMP}), golden(f'vm-create/{g.vm_case(*case)}/meta-data'))
                self.assertIsNone(r.files['network-config'])
                self.assertIsNone(r.files['vendor-data'], 'vendor-data is a slot that stays empty')
                self.assertEqual((r.secrets, r.notes, r.qm), ([], [], None))

    def test_the_alpine_packages_are_joined_with_no_space(self):
        r = cloudinit.render(None, g.vm_task('alpine324', 'nopasswd', True)['params'], 'vm-create')
        self.assertIn(b'"packages": ["sudo","qemu-guest-agent"]', r.files['user-data'])
        self.assertIn(b'"hashed_passwd": "@@SF:randhash:admin@@"', r.files['user-data'])

    def test_os_install(self):
        """The host facts are cut out of each golden, since only the host reads them: the rest is the renderer's."""
        cases = [(c, g.os_task(*c)) for c in g.OS_CASES] + [(('same', 'mount', 'same', 'nosudo'), g.os_task('same', 'mount', 'same', sudo='none'))]
        for case, task in cases:
            with self.subTest('-'.join(case)):
                p = task['params']
                d = 'os-install/' + '-'.join(case)
                ud = golden(f'{d}/user-data').decode()
                r = cloudinit.render(None, p, 'os-install')
                keys = re.search(r', "ssh_deletekeys": false, "ssh_keys": \{.*?"\}', ud)
                mounts = re.search(r', "mounts": \[.*\]\]', ud)
                self.assertEqual(bool(keys), p['host_keys'] == 'same')
                self.assertEqual(bool(mounts), p['carry'] == 'mount')
                values = {'os-hostkeys': keys[0] if keys else '', 'os-mounts': mounts[0] if mounts else '', 'stamp': g.EPOCH}
                self.assertEqual(cloudinit.fill(r.files['user-data'], values), ud.encode())
                self.assertEqual(cloudinit.fill(r.files['meta-data'], values), golden(f'{d}/meta-data'))
                if p['network'] == 'dhcp':
                    self.assertIsNone(r.files['network-config'])
                else:
                    net = golden(f'{d}/network-config')
                    self.assertEqual(cloudinit.fill(r.files['network-config'], {'os-network': net.decode().rstrip('\n')}), net)

    def test_pve_native(self):
        for name, task in (('key', g.pve_task()), ('nokey', g.pve_task(key=''))):
            with self.subTest(name):
                r = cloudinit.render(None, task['params'], 'pve-native')
                qm = [line.split()[3:] for line in golden(f'pve-vm/{name}.qm.txt').decode().splitlines() if line.startswith('qm set 106 ')]
                self.assertEqual(r.qm['set'], qm[0])
                self.assertEqual(r.qm['sshkeys'], g.KEY if name == 'key' else None)
                self.assertEqual(golden(f'pve-vm/{name}.sshkeys').decode(), r.qm['sshkeys'] + '\n' if r.qm['sshkeys'] else '')
                self.assertEqual(r.files, {'user-data': None, 'meta-data': None, 'network-config': None, 'vendor-data': None}, 'Proxmox writes its own')

    def test_terraform(self):
        key = bytes.fromhex(g.EXPORT_KEY)
        steps = changes.normalize({'name': 'golden', 'tasks': [g.vm_task(*case, name=g.vm_case(*case)) for case in g.VM_CASES]})['tasks']
        for case, step in zip(g.VM_CASES, steps, strict=True):
            with self.subTest(g.vm_case(*case)):
                r = cloudinit.render(None, step['params'], 'tf-libvirt')
                step = step['id']
                want = golden(f'terraform/{g.vm_case(*case)}.user-data')
                self.assertEqual(cloudinit.fill(r.files['user-data'], {'randhash:admin': cloudinit.export_randhash(key, None, step, 'admin')}), want)

    def test_login_only_has_four_targets(self):
        """Templates render since CT-03 (test_cloudinit_templates); Login only stays the four flavours of the writers before them, and
        Xen Orchestra (CT-09), which takes vm-create's login document as its cloud config."""
        vm = g.vm_task('debian13', 'none', False)['params']
        self.assertEqual(cloudinit.render(None, vm, 'xo').files, {**cloudinit.render(None, vm, 'vm-create').files, 'meta-data': None})
        with self.assertRaises(ValueError):
            cloudinit.render(None, g.vm_task('debian13', 'none', False)['params'], 'incus')

    def test_the_sha256_of_each_file_as_rendered(self):
        import hashlib
        r = cloudinit.render(None, g.vm_task('debian13', 'none', False)['params'], 'vm-create')
        self.assertEqual(r.sha256, {k: hashlib.sha256(v).hexdigest() for k, v in r.files.items() if v is not None})

    def test_a_value_the_field_checks_would_refuse_is_refused_here_too(self):
        """The hand emitter writes JSON by hand: a quote, a backslash or a line break would break out of its string."""
        for bad in ('a"b', 'a\\b', 'a\nb'):
            with self.subTest(bad), self.assertRaises(ValueError):
                cloudinit.render(None, {**g.vm_task('debian13', 'none', False)['params'], 'user': bad}, 'vm-create')


class Fill(unittest.TestCase):
    """The controller's own slot filler: what the script does on the host, for the export and the tests."""

    def test_a_value_with_an_ampersand_and_a_slash_goes_in_as_it_is(self):
        self.assertEqual(cloudinit.fill(b'[@@SF:os-mounts@@]', {'os-mounts': 'a&b/c\\&'}), b'[a&b/c\\&]')

    def test_a_value_is_never_filled_again(self):
        self.assertEqual(cloudinit.fill(b'@@SF:os-mounts@@ @@SF:stamp@@', {'os-mounts': '@@SF:stamp@@', 'stamp': '1'}), b'@@SF:stamp@@ 1')

    def test_a_slot_with_no_value_or_a_value_out_of_its_form_is_refused(self):
        with self.assertRaises(ValueError):
            cloudinit.fill(b'@@SF:b64:x@@', {})
        with self.assertRaises(ValueError):
            cloudinit.fill(b'@@SF:randhash:admin@@', {'randhash:admin': 'not a hash'})
        with self.assertRaises(ValueError):
            cloudinit.fill(b'@@SF:os-mounts@@', {'os-mounts': 'a\nb'})
        with self.assertRaises(ValueError):
            cloudinit.fill(b'@@SF:stamp', {'stamp': '1'})


class Callers(unittest.TestCase):
    """vm-create and os-install take their cloud-init as base64 words through args_of; pve-vm takes none for Login only."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-ci-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, self.tmp / 'idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)

    def test_the_user_data_reaches_the_script_as_one_base64_word(self):
        for task, n, target in ((g.vm_task('alpine324', 'nopasswd', True), len(steps_vm.ARGS), 'vm-create'),
                                (g.os_task('same', 'mount', 'fixed'), len(steps_osinstall.INSTALL_ARGS), 'os-install')):
            with self.subTest(target):
                line = g.run_line(self.conn, task)
                self.assertNotIn('cloud-config', line, 'no cloud-init text in the Bash')
                words = g.run_words(self.conn, task)
                self.assertEqual(len(words), n + 2)
                r = cloudinit.render(None, changes.normalize({'name': 'x', 'tasks': [task]})['tasks'][0]['params'], target)
                for word, f in zip(words[n:], ('user-data', 'network-config')):
                    self.assertRegex(word, r'^[A-Za-z0-9+/]*=*$')
                    self.assertEqual(base64.b64decode(word) if word else None, r.files[f])

    def test_the_ansible_task_carries_the_words_of_the_script(self):
        import yaml

        class Loader(yaml.SafeLoader):
            pass
        Loader.add_constructor('!unsafe', lambda loader, node: loader.construct_scalar(node))
        for task, fn in ((g.vm_task('alpine324', 'nopasswd', True), 't_vm_create'), (g.os_task('same', 'mount', 'fixed'), 't_os_install')):
            with self.subTest(fn):
                plan = changes.normalize(changes.prepare(self.conn, {'name': 'x', 'tasks': [task]}))
                doc = yaml.load(changes.ansible(self.conn, plan), Loader)
                cmd = next(t['ansible.builtin.shell']['cmd'] for play in doc for t in play['tasks'] if 'ansible.builtin.shell' in t and f'\n{fn} ' in t['ansible.builtin.shell']['cmd'])
                call = cmd[cmd.rindex(f'\n{fn} ') + 1:].strip()
                self.assertEqual(shlex.split(call)[1:], g.run_words(self.conn, task))
                self.assertIn('sf_ci_fill() {', cmd, 'the task carries the slot filler it calls')

    def test_pve_vm_takes_no_word_for_login_only(self):
        t = changes.normalize({'name': 'x', 'tasks': [g.pve_task()]})['tasks'][0]
        self.assertEqual(changes.EXTRA['pve-vm']['args_of'](self.conn, t), [])
        self.assertEqual(len(g.run_words(self.conn, g.pve_task())), len(steps_proxmox.VM_ARGS))

    def test_pve_vm_takes_its_qm_options_from_the_renderer(self):
        self.assertIn(cloudinit.pve_native_bash(), steps_proxmox.BASH)
        self.assertIn('try qm set "$vmid" --ide2 "$store:cloudinit" --ciuser "$user" --ipconfig0 ip=dhcp --serial0 socket --vga serial0 >/dev/null || return 1\n',
                      cloudinit.pve_native_bash())

    def test_the_export_takes_its_user_data_from_the_renderer(self):
        self.assertFalse(hasattr(wlexport, '_vm_create_user_data'), 'one emitter, in cloudinit')


SLOT_HARNESS = 'set -u\nconflict() { echo "conflict: $*"; }\n'


class SlotsInBash(unittest.TestCase):
    """sf_ci_put and sf_ci_fill, the Bash every step that delivers rendered files carries: cut at the marker, never ${x//pat/val}."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-ci-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def run_bash(self, body: str, umask: str = '022') -> subprocess.CompletedProcess:
        return subprocess.run(['bash', '-c', SLOT_HARNESS + cloudinit.BASH + f'\numask {umask}\ncd {shlex.quote(str(self.tmp))}\n' + body], capture_output=True, text=True, timeout=30)

    def put(self, data: bytes) -> str:
        return base64.b64encode(data).decode()

    def test_a_value_with_an_ampersand_and_a_slash_goes_in_as_it_is(self):
        encoded = self.put(b'a @@SF:os-mounts@@ b\n')
        r = self.run_bash(f'sf_ci_put f {encoded} && sf_ci_fill f "os-mounts=x&y/z\\\\&" && echo done')
        self.assertEqual(r.stdout, 'done\n', r.stderr)
        self.assertEqual((self.tmp / 'f').read_bytes(), b'a x&y/z\\& b\n')
        self.assertEqual((self.tmp / 'f').stat().st_mode & 0o777, 0o600)

    def test_the_umask_can_be_the_script_own(self):
        r = self.run_bash(f'sf_ci_put f {self.put(b"x")} 022 && echo done')
        self.assertEqual(r.stdout, 'done\n', r.stderr)
        self.assertEqual((self.tmp / 'f').stat().st_mode & 0o777, 0o644)

    def test_each_random_hash_is_its_own_and_in_its_form(self):
        r = self.run_bash(f'sf_ci_put f {self.put(b"@@SF:randhash:a@@ @@SF:randhash:b@@")} && sf_ci_fill f && cat f')
        a, b = r.stdout.split()
        self.assertNotEqual(a, b)
        for h in (a, b):
            self.assertRegex(h, r'^\$6\$[./A-Za-z0-9]{16}\$[./A-Za-z0-9]{86}$')

    def test_a_slot_it_cannot_fill_is_a_conflict_and_the_file_is_left(self):
        for data, args in ((b'x @@SF:b64:tskey@@ y', ''), (b'x @@SF:os-mounts y', '"os-mounts=1"'), (b'x @@SF:os-network@@', '"os-network=a"$\'\\n\'"b"')):
            with self.subTest(data):
                r = self.run_bash(f'sf_ci_put f {self.put(data)} && sf_ci_fill f {args} && echo done || conflict "$sf_ci_why"')
                self.assertIn('conflict: ', r.stdout)
                self.assertNotIn('done', r.stdout)
                self.assertEqual((self.tmp / 'f').read_bytes(), data)

    def test_a_word_that_is_not_base64_is_a_conflict(self):
        r = self.run_bash('sf_ci_put f "a b" && echo done || conflict "$sf_ci_why"')
        self.assertEqual(r.stdout, 'conflict: the cloud-init the controller rendered for this step is not base64: generate the script again\n')
        self.assertFalse((self.tmp / 'f').exists())

    def test_a_failure_returns_to_the_caller_where_conflict_exits(self):
        # an Ansible task's conflict exits the shell: the kit only returns, so the caller removes what its run made before it reports
        for body in ('sf_ci_put f "a b"', f'sf_ci_put f {self.put(b"x @@SF:os-mounts@@")} && sf_ci_fill f'):
            with self.subTest(body):
                r = self.run_bash('conflict() { echo "conflict: $*"; exit 1; }\n' + body + ' || { echo cleaned; conflict "$sf_ci_why"; }')
                self.assertEqual(r.returncode, 1)
                self.assertRegex(r.stdout, r'^cleaned\nconflict: \S')

    def test_the_kit_parses_and_holds_no_literal_marker(self):
        self.assertEqual(subprocess.run(['bash', '-n'], input=cloudinit.BASH, text=True, capture_output=True).stderr, '')
        self.assertNotIn('@', re.sub(r'#.*', '', cloudinit.BASH), 'a placeholder test reads every @ as one left in')


# cloud-init, as a hypervisor has it: --version, schema with -t network-config (23.4 and later), and what it read in $CILOG
FAKE_CLOUD_INIT = r"""#!/bin/bash
case "$*" in
  --version) echo "/usr/bin/cloud-init 24.4-0ubuntu1" ;;
  "schema --help") echo "usage: cloud-init schema [-h] [-t {cloud-config,network-config}] [-c CONFIG_FILE]" ;;
  schema*)
    echo "$*" >>"$CILOG/calls"; f=${*: -1}; t=cloud-config; [[ "$*" == *network-config* ]] && t=network-config
    cp "$f" "$CILOG/$t"; stat -c %a "$f" >"$CILOG/$t.mode"; stat -c %a "$(dirname "$f")" >"$CILOG/$t.dir"
    if [[ -e $CILOG/fail-$t ]]; then printf 'Invalid %s %s\nError: Cloud config schema errors: users.0.name: 1 is not of type string\n' "$t" "$f" >&2; exit 1; fi
    echo "Valid schema $f" ;;
  *) exit 2 ;;
esac
"""
# an older cloud-init: no schema command of its own, devel schema, and no network-config schema
OLD_CLOUD_INIT = r"""#!/bin/bash
case "$*" in
  --version) echo "/usr/bin/cloud-init 22.1-14" ;;
  "devel schema --help") echo "usage: cloud-init devel schema [-h] [-c CONFIG_FILE] [--system] [-d DOCS] [--annotate]" ;;
  "devel schema -c "*) echo "$*" >>"$CILOG/calls"; cp "${*: -1}" "$CILOG/cloud-config"; echo "Valid cloud-config: ${*: -1}" ;;
  *) echo "invalid choice" >&2; exit 2 ;;
esac
"""


class SchemaInBash(unittest.TestCase):
    """sf_ci_schema, the report's look at the rendered files (CT-12's host half): their sha256, and what the host's own cloud-init schema
    says of them, as info lines and never a failure. The files are decoded with their slots as markers, in a folder of their own under
    umask 077 that is removed on every way out."""

    TOOLS = ('bash', 'base64', 'mktemp', 'rm', 'sha256sum', 'awk', 'tr', 'cut', 'timeout', 'cp', 'cat', 'stat', 'grep', 'dirname', 'head')

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-ci-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin, self.log, self.tmpdir = self.tmp / 'bin', self.tmp / 'log', self.tmp / 'tmp'
        for p in (self.bin, self.log, self.tmpdir):
            p.mkdir()
        for t in self.TOOLS:       # a PATH of these alone: no cloud-init but the stand-in, whatever the machine running the tests has
            if shutil.which(t):
                (self.bin / t).symlink_to(shutil.which(t))

    def cloud_init(self, text: str):
        (self.bin / 'cloud-init').write_text(text)
        (self.bin / 'cloud-init').chmod(0o755)

    def run_bash(self, args: str) -> subprocess.CompletedProcess:
        # as a generated script runs it: set -euo pipefail, and a conflict or a missing that ends the run, as an Ansible task's does
        head = ('set -euo pipefail\nconflict() { echo "conflict: $*"; exit 1; }\nmissing() { echo "missing: $*"; exit 1; }\n'
                'info() { echo "info: $*"; }\n')
        return subprocess.run([shutil.which('bash'), '-c', head + cloudinit.BASH + f'\nsf_ci_schema {args}\necho end\n'], capture_output=True, text=True,
                              timeout=60, env={'PATH': str(self.bin), 'TMPDIR': str(self.tmpdir), 'CILOG': str(self.log), 'HOME': str(self.tmp)})

    def words(self, **files) -> str:
        return ' '.join(shlex.quote(f'{k.replace("_", "-")}={cloudinit.word(v)}') for k, v in files.items())

    UD = b'#cloud-config\n{"users": [{"name": "deploy", "hashed_passwd": "@@SF:randhash:deploy@@"}]}\n'
    NET = b'{"version": 2, "ethernets": {"en": {"match": {"name": "en*"}, "dhcp4": true}}}\n'

    def sums(self, **files) -> list:
        return [f'info: {k.replace("_", "-")}: sha256 {hashlib.sha256(v).hexdigest()}, as the controller rendered it, its slots not filled'
                for k, v in files.items()]

    def test_without_cloud_init_the_sums_are_said_and_nothing_fails(self):
        r = self.run_bash(self.words(user_data=self.UD, network_config=self.NET))
        self.assertEqual(r.stdout.splitlines(), self.sums(user_data=self.UD, network_config=self.NET) + [
            'info: this host has no cloud-init to check the files with; the controller checked them', 'end'], r.stderr)
        self.assertEqual(list(self.tmpdir.iterdir()), [], 'the folder is removed')

    def test_the_host_cloud_init_reads_the_files_as_rendered_in_a_folder_of_its_own(self):
        self.cloud_init(FAKE_CLOUD_INIT)
        r = self.run_bash(self.words(user_data=self.UD, network_config=self.NET))
        self.assertEqual(r.stdout.splitlines(), self.sums(user_data=self.UD, network_config=self.NET) + [
            'info: user-data: the cloud-init of this host (24.4-0ubuntu1) reads it without an error',
            'info: network-config: the cloud-init of this host (24.4-0ubuntu1) reads it without an error', 'end'], r.stderr)
        self.assertEqual((self.log / 'cloud-config').read_bytes(), self.UD, 'the slots as their markers: report mode holds no secret')
        self.assertEqual((self.log / 'network-config').read_bytes(), self.NET)
        for t in ('cloud-config', 'network-config'):
            self.assertEqual(((self.log / f'{t}.mode').read_text(), (self.log / f'{t}.dir').read_text()), ('600\n', '700\n'))
        calls = (self.log / 'calls').read_text().splitlines()
        self.assertRegex(calls[0], r'^schema -c \S+/user-data\.c$')
        self.assertRegex(calls[1], r'^schema -t network-config -c \S+/network-config\.c$')
        self.assertEqual(list(self.tmpdir.iterdir()), [])

    def test_what_cloud_init_finds_is_an_info_line_and_never_a_failure(self):
        self.cloud_init(FAKE_CLOUD_INIT)
        (self.log / 'fail-cloud-config').touch()
        r = self.run_bash(self.words(user_data=self.UD))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("info: user-data: the cloud-init of this host (24.4-0ubuntu1) says: Invalid cloud-config user-data; Error: Cloud config "
                      "schema errors: users.0.name: 1 is not of type string. It is this host's cloud-init, not the image's, and may be newer or "
                      "older: the step goes on\n", r.stdout)
        self.assertNotIn(str(self.tmpdir), r.stdout)
        self.assertNotIn('conflict', r.stdout)
        self.assertNotIn('missing', r.stdout)
        self.assertTrue(r.stdout.endswith('end\n'))
        self.assertEqual(list(self.tmpdir.iterdir()), [])

    def test_an_older_cloud_init_checks_the_user_data_with_devel_schema(self):
        self.cloud_init(OLD_CLOUD_INIT)
        r = self.run_bash(self.words(user_data=self.UD, network_config=self.NET))
        self.assertEqual(r.stdout.splitlines()[2:], [
            'info: user-data: the cloud-init of this host (22.1-14) reads it without an error',
            'info: network-config: the cloud-init of this host (22.1-14) checks no network-config; the controller parsed it', 'end'], r.stderr)
        self.assertEqual((self.log / 'calls').read_text().split()[:3], ['devel', 'schema', '-c'])

    def test_the_host_facts_of_an_os_install_are_left_empty_for_the_check(self):
        self.cloud_init(FAKE_CLOUD_INIT)
        body, _ = cloudinit.check({'packages': ['nginx'], 'mounts': [{'device': 'LABEL=media', 'path': '/media/store', 'fs': 'ext4'}]})
        rd = cloudinit.render(body, {**g.os_task('same', 'mount', 'same')['params'], 'values': {}, 'keys': {}}, 'os-install')
        self.assertIn('os-mounts-more', rd.slots)
        r = self.run_bash(self.words(user_data=rd.files['user-data'], network_config=rd.files['network-config'])
                          + ' -- os-hostkeys= os-mounts= os-mounts-more= os-network=')
        self.assertEqual(r.stdout.splitlines(), [f'info: {k}: sha256 {rd.sha256[k]}, as the controller rendered it, its slots not filled' for k in ('user-data', 'network-config')] + [
            'info: user-data: the cloud-init of this host (24.4-0ubuntu1) reads it without an error',
            "info: network-config: this host's own, read when the step runs: not checked here", 'end'], r.stderr)
        doc = yaml.safe_load((self.log / 'cloud-config').read_text())
        self.assertEqual(doc['mounts'], [['LABEL=media', '/media/store', 'ext4', 'defaults,nofail']])
        self.assertNotIn('@@SF:', (self.log / 'cloud-config').read_text())

    def test_an_incus_config_is_read_as_its_two_files(self):
        self.cloud_init(FAKE_CLOUD_INIT)
        body, _ = cloudinit.check({'packages': ['nginx'], 'network': {'mode': 'dhcp'}})
        rd = cloudinit.render(body, {**g.os_task('same', 'mount', 'same')['params'], 'name': 'c1', 'values': {}, 'keys': {}}, 'incus')
        r = self.run_bash(shlex.quote('incus=' + cloudinit.word(cloudinit.incus_config(rd))))
        self.assertEqual(r.stdout.splitlines()[:2], [f'info: {k}: sha256 {rd.sha256[k]}, as the controller rendered it, its slots not filled' for k in ('user-data', 'network-config')], r.stderr)
        self.assertEqual((self.log / 'cloud-config').read_bytes(), rd.files['user-data'])
        self.assertEqual((self.log / 'network-config').read_bytes(), rd.files['network-config'])

    def test_no_word_is_no_file_and_a_word_that_is_not_base64_is_said(self):
        r = self.run_bash(self.words(user_data=self.UD) + " network-config=")
        self.assertEqual(r.stdout.splitlines()[0], self.sums(user_data=self.UD)[0])
        self.assertNotIn('network-config', r.stdout)
        r = self.run_bash("'user-data=not base64!'")
        self.assertEqual(r.stdout, 'info: the cloud-init the controller rendered for this step is not base64: generate the script again\nend\n')


if __name__ == '__main__':
    unittest.main()
