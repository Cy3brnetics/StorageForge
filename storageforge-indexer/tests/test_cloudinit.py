"""The cloud-init renderer (design 2026-11-26-cloud-init-templates, CT-01b): Login only, the four writers as its callers, and the slots.

Login only is what each writer wrote before templates. The renderer writes it once in the controller, with a slot (@@SF:KIND:ARG@@) where
a value exists only on the host when the step runs: the random hash of vm-create's login, the stamp of the instance id, and the host facts
os-install reads (its SSH host keys, its data mounts, its network). Filled as the script fills them, it gives the golden files of
test_cloudinit_goldens byte for byte, and the user-data reaches the step's Bash function as one base64 word, never as Bash text.
"""
import base64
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
        """Templates render since CT-03 (test_cloudinit_templates); Login only stays the four flavours of the writers before them."""
        with self.assertRaises(ValueError):
            cloudinit.render(None, g.vm_task('debian13', 'none', False)['params'], 'xo')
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
        r = self.run_bash(f'sf_ci_put f {self.put(b"a @@SF:os-mounts@@ b\n")} && sf_ci_fill f "os-mounts=x&y/z\\\\&" && echo done')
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


if __name__ == '__main__':
    unittest.main()
