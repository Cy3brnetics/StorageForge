"""A cloud-init template on a vm-create step (design 2026-11-26-cloud-init-templates, CT-05 and CT-12's controller half).

The step names a template in its cloudinit field and gives its parameters' values in cloudinit_values. When the plan is checked or
saved, the pin turns the name into NAME@VERSION:SHA, the hash of that version and of the public half of every vault key it names, so an
edit to the template or a rotated key never changes what an approved plan deploys; the script refuses a name that was never pinned and a
hash that no longer matches. The rendered files reach t_vm_create as base64 words (args_of), the seed ISO of a template is built under
umask 077, the report says what the seed holds and reads libvirt's dynamic_ownership, and the step's check reads the template, its
values and the rendered files, with the cloud-config keys vendored in cloudinit_keys. Runs on PostgreSQL too (dbfactory).
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import json
import re
import shlex
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import yaml

try:
    import test_cloudinit_goldens as g
    import test_vm
except ImportError:      # run as tests.test_x from the project folder
    from tests import test_cloudinit_goldens as g
    from tests import test_vm
from storageforge_index import changes, cloudinit, cloudinit_store as store, steps_vm

KEY = test_vm.KEY
OTHER = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtleWtleWtleWtleQ deploy@laptop'
ROTATED = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHJvdGF0ZWRyb3RhdGVkcm90YXRlZA deploy@laptop'
WEB = {'note': 'web servers', 'packages': ['nginx'], 'timezone': 'UTC',
       'users': [{'name': 'deploy', 'groups': ['adm'], 'ssh_keys': [{'vault_key': 'deploy-key'}]}],
       'params': [{'name': 'address', 'kind': 'cidr', 'required': True}, {'name': 'motd', 'kind': 'text', 'default': 'hello'},
                  {'name': 'conf', 'kind': 'path', 'default': '/etc/motd'}],
       'write_files': [{'path': '{conf}', 'content': '{motd}\n'}],
       'network': {'mode': 'static', 'interfaces': [{'match': 'en*', 'addresses': ['{address}'], 'gateway4': '10.0.4.1'}]}}
VALUES = 'address=10.0.4.21%2F24'


def vault_key(conn, name, pub):
    conn.execute("INSERT INTO ssh_keys (key_uuid, name, key_type, public_key, fingerprint, comment, dek_nonce, wrapped_dek, key_nonce, ciphertext, created_at, origin) "
                 "VALUES (:u, :n, 'ssh-ed25519', :k, :f, '', :b, :b, :b, :b, 1, 'generated')", {'u': 'u-' + name, 'n': name, 'k': pub, 'f': 'SHA256:' + name, 'b': b'x'})


def vm(**p):
    return test_vm.task(**{'cloudinit': 'web-base', 'cloudinit_values': VALUES, **p})


class Base(test_vm.Db):
    def setUp(self):
        super().setUp()
        self.reading()
        vault_key(self.conn, 'deploy-key', OTHER)
        store.save(self.conn, 'web-base', WEB, 'ann')

    def saved(self, *tasks) -> dict:
        self.n = getattr(self, 'n', 0) + 1
        return changes.get_plan(self.conn, changes.save_plan(self.conn, {**test_vm.plan(*tasks), 'name': f'vm test {self.n}'}, 'ann'))

    def pinned(self, *tasks) -> str:
        return self.saved(*tasks)['tasks'][0]['params']['cloudinit']


class Fields(Base):
    def test_the_fields_are_added_and_are_not_spec_fields(self):
        f = {x['name']: x for x in steps_vm.FIELDS}
        self.assertTrue(f['cloudinit']['added'] and f['cloudinit_values']['added'])
        self.assertNotIn('cloudinit', steps_vm.SPEC_FIELDS)
        self.assertNotIn('cloudinit_values', steps_vm.SPEC_FIELDS)
        self.assertNotIn('cloudinit', steps_vm.ARGS, 'the files come by args_of, not as words of ARGS')
        steps_vm.save_spec(self.conn, 'web', {'vcpus': '4', 'cloudinit': 'web-base@1', 'cloudinit_values': VALUES}, 'ann')
        self.assertEqual(steps_vm.spec(self.conn, 'web'), {'vcpus': '4'}, 'a VM spec never carries a template')

    def test_a_step_made_from_a_spec_is_pinned_and_the_pin_runs_after_the_spec(self):
        steps_vm.save_spec(self.conn, 'web', {'vcpus': '4'}, 'ann')
        p = self.saved(vm(spec='web'))['tasks'][0]['params']
        self.assertEqual(p['vcpus'], '4')
        self.assertRegex(p['cloudinit'], r'^web-base@1:[0-9a-f]{64}$')
        self.assertLess(changes.PREPARE.index(steps_vm.expand), changes.PREPARE.index(store.pin_steps))

    def test_values_that_are_refused_by_their_form(self):
        for bad in ('address', 'Address=x', 'a=b c', 'a=b&', 'a=%zz', '&'.join(f'p{i}=1' for i in range(21)), 'a=' + 'x' * 4000):
            with self.assertRaises(ValueError, msg=bad):
                changes.normalize(test_vm.plan(vm(cloudinit_values=bad)))
        for bad in ('web base', 'web@0', 'web@1:abc', '@1', 'web@1:' + 'A' * 64):
            with self.assertRaises(ValueError, msg=bad):
                changes.normalize(test_vm.plan(vm(cloudinit=bad)))

    def test_values_are_percent_encoded_pairs(self):
        self.assertEqual(cloudinit.decode_values('address=10.0.4.21%2F24&motd=hi%20there'), {'address': '10.0.4.21/24', 'motd': 'hi there'})
        self.assertEqual(cloudinit.decode_values(''), {})
        text = cloudinit.encode_values({'motd': 'Zoë & "x" = 1/2', 'address': '10.0.4.21/24'})
        self.assertRegex(text, cloudinit.VALUES_RE)
        self.assertEqual(cloudinit.decode_values(text), {'motd': 'Zoë & "x" = 1/2', 'address': '10.0.4.21/24'})
        with self.assertRaisesRegex(ValueError, 'twice'):
            cloudinit.decode_values('a=1&a=2')


class Pin(Base):
    def test_a_name_is_pinned_to_its_newest_version_and_hash(self):
        got = self.pinned(vm())
        sha = store.pin_sha(cloudinit.canonical(cloudinit.check(WEB)[0]), {'deploy-key': ' '.join(OTHER.split()[:2])})
        self.assertEqual(got, f'web-base@1:{sha}')

    def test_a_version_is_kept_and_its_hash_given_and_a_stale_hash_replaced(self):
        store.save(self.conn, 'web-base', {**WEB, 'packages': ['nginx', 'chrony']}, 'bob')
        self.assertTrue(self.pinned(vm(cloudinit='web-base@1')).startswith('web-base@1:'))
        self.assertTrue(self.pinned(vm()).startswith('web-base@2:'))
        fresh = self.pinned(vm(cloudinit='web-base@1'))
        self.assertEqual(self.pinned(vm(cloudinit='web-base@1:' + '0' * 64)), fresh, 'the hook writes the fresh hash, never another version')
        self.assertEqual(self.pinned(vm(cloudinit='WEB-BASE')), self.pinned(vm()), 'found without regard to case, with its own spelling')

    def test_login_only_is_no_template(self):
        for v in ('', 'login-only', 'Login-Only'):
            p = self.saved(vm(cloudinit=v, cloudinit_values=''))['tasks'][0]['params']
            self.assertEqual(p['cloudinit'], '', v)

    def test_a_plan_without_a_template_keeps_its_hash(self):
        plain = self.saved(test_vm.task())
        self.assertEqual(changes.plan_hash(plain), changes.plan_hash({'tasks': [{**plain['tasks'][0], 'params': {
            k: v for k, v in plain['tasks'][0]['params'].items() if k not in ('cloudinit', 'cloudinit_values')}}]}))
        self.assertNotEqual(changes.plan_hash(self.saved(vm())), changes.plan_hash(plain), 'the pin is hashed into the plan')

    def test_what_the_pin_refuses(self):
        with self.assertRaisesRegex(ValueError, 'task 1: there is no cloud-init template nope'):
            self.saved(vm(cloudinit='nope'))
        with self.assertRaisesRegex(ValueError, 'web-base has no v7'):
            self.saved(vm(cloudinit='web-base@7'))
        with self.assertRaisesRegex(ValueError, 'address is required and empty'):
            self.saved(vm(cloudinit_values=''))
        with self.assertRaisesRegex(ValueError, 'does not declare colour'):
            self.saved(vm(cloudinit_values=VALUES + '&colour=red'))

    def test_a_value_is_checked_again_once_it_is_filled(self):
        """A parameter's kind is only the first check: the filled field is checked as a save checks it, and markers are refused."""
        for values, why in ((VALUES + '&motd=%40%40SF%3Ab64%3Ax%40%40', 'markers'), (VALUES + '&conf=%2Froot%2F.ssh%2Fauthorized_keys', 'the controller keeps that file')):
            with self.subTest(why):
                with self.assertRaisesRegex(ValueError, why):
                    self.saved(vm(cloudinit_values=values))

    def test_a_removed_template_is_no_choice_for_a_new_step_and_a_saved_plan_keeps_it(self):
        pid = changes.save_plan(self.conn, test_vm.plan(vm()), 'ann')
        store.remove(self.conn, 'web-base', 'ann')
        for chosen in ('web-base', 'web-base@1'):
            with self.subTest(chosen), self.assertRaisesRegex(ValueError, 'web-base was removed: it can no longer be chosen for new steps'):
                self.saved(vm(cloudinit=chosen))
        said = []
        store.say_step(self.conn, {'cloudinit': 'web-base@1', 'cloudinit_values': VALUES, 'name': 'web1'}, 'vm-create', lambda lv, t: said.append((lv, t)))
        self.assertIn(('crit', 'web-base was removed: it can no longer be chosen for new steps'), said)
        self.assertFalse([t for _, t in said if 'removed after' in t], 'an unpinned step was not saved before the remove')
        plan = changes.get_plan(self.conn, pid)
        self.assertTrue(self.pinned(vm(cloudinit=plan['tasks'][0]['params']['cloudinit'])).startswith('web-base@1:'), 'a clone of the pinned step keeps it')
        self.assertEqual(changes.save_plan(self.conn, plan, 'ann', pid), pid)
        items = changes.check(self.conn, changes.get_plan(self.conn, pid))['tasks'][0]['items']
        self.assertIn({'level': 'note', 'text': 'web-base was removed after this plan was saved; this plan keeps v1'}, items)
        self.assertIn('t_vm_create', changes.script(self.conn, plan))


class Script(Base):
    def words(self, plan) -> list[str]:
        text = changes.script(self.conn, plan)
        a = text.index('\nrun 1 ') + 1
        return shlex.split(text[a:text.index(changes.CHANGE_TAIL, a)])[5:]

    def test_the_rendered_files_and_the_label_come_as_words(self):
        plan = self.saved(vm())
        words = self.words(plan)
        n = len(steps_vm.ARGS)
        self.assertEqual(len(words), n + 3)
        self.assertEqual(words[n + 2], 'web-base v1, 0.9 KiB')
        p = plan['tasks'][0]['params']
        r = cloudinit.render(store.load(self.conn, 'web-base', 1), {**p, 'values': {'address': '10.0.4.21/24'}, 'keys': {'deploy-key': ' '.join(OTHER.split()[:2])}}, 'vm-create')
        self.assertEqual(base64.b64decode(words[n]), r.files['user-data'])
        self.assertEqual(base64.b64decode(words[n + 1]), r.files['network-config'])
        doc = yaml.safe_load(r.files['user-data'].decode())
        self.assertEqual([u['name'] for u in doc['users']], ['admin', 'deploy'], 'the login first')
        self.assertEqual(doc['users'][1]['ssh_authorized_keys'], [' '.join(OTHER.split()[:2])])
        self.assertEqual(doc['write_files'][0], {'path': '/etc/motd', 'content': 'hello\n', 'owner': 'root:root', 'permissions': '0644'})
        self.assertEqual(yaml.safe_load(r.files['network-config'])['ethernets']['if0']['addresses'], ['10.0.4.21/24'])

    def test_login_only_takes_the_two_words_it_took(self):
        self.assertEqual(len(self.words(self.saved(test_vm.task()))), len(steps_vm.ARGS) + 2)

    def test_a_name_that_was_never_pinned_never_reaches_a_host(self):
        for v in ('web-base', 'web-base@1'):
            with self.subTest(v), self.assertRaisesRegex(ValueError, 'save the plan to pin web-base'):
                changes.script(self.conn, test_vm.plan(vm(cloudinit=v)))
            items = changes.check(self.conn, changes.normalize(test_vm.plan(vm(cloudinit=v))))['tasks'][0]['items']
            self.assertTrue(any(i['level'] == 'crit' and 'save the plan to pin web-base' in i['text'] for i in items), items)

    def test_a_rotated_vault_key_is_refused_until_the_plan_is_saved_again(self):
        pid = changes.save_plan(self.conn, test_vm.plan(vm()), 'ann')
        self.conn.execute("UPDATE ssh_keys SET public_key = :k WHERE name = 'deploy-key'", {'k': ROTATED})
        with self.assertRaisesRegex(ValueError, 'a vault key named by web-base v1 changed since the plan was saved: save the plan again to use it'):
            changes.script(self.conn, changes.get_plan(self.conn, pid))
        items = changes.check(self.conn, changes.get_plan(self.conn, pid))['tasks'][0]['items']
        self.assertTrue(any(i['level'] == 'crit' and 'changed since the plan was saved' in i['text'] for i in items))
        old = changes.get_plan(self.conn, pid)
        changes.save_plan(self.conn, json.loads(json.dumps(old)), 'ann', pid)
        new = changes.get_plan(self.conn, pid)
        self.assertNotEqual(changes.plan_hash(new), changes.plan_hash(old), 'the plan now deploys something else')
        words = self.words(new)
        self.assertIn(' '.join(ROTATED.split()[:2]).encode(), base64.b64decode(words[len(steps_vm.ARGS)]))

    def test_an_unsaved_body_with_a_value_out_of_form_is_refused_by_the_check_and_the_renderer(self):
        pinned = self.pinned(vm())
        for values in (VALUES + '&motd=%40%40SF%3Ab64%3Ax%40%40', VALUES + '&conf=%2Froot%2F.ssh%2Fauthorized_keys'):
            with self.subTest(values):
                body = test_vm.plan(vm(cloudinit=pinned, cloudinit_values=values))
                items = changes.check(self.conn, changes.normalize(body))['tasks'][0]['items']
                self.assertIn('crit', [i['level'] for i in items if 'Parameters' in i['text'] or 'the controller keeps' in i['text']], items)
                with self.assertRaises(ValueError):
                    changes.script(self.conn, body)

    def test_no_template_byte_is_bash_text(self):
        canary = '$(touch${IFS}/tmp/CANARY)`id`"q;x'
        store.save(self.conn, 'hostile', {'write_files': [{'path': '/etc/sf-canary', 'content': canary + "'\n"}], 'runcmd': [['sh', '-c', canary]]}, 'ann')
        plan = self.saved(test_vm.task(cloudinit='hostile'))
        text = changes.script(self.conn, plan)
        self.assertNotIn('CANARY', text)
        self.assertNotIn('sf-canary', text)
        path = Path(self.tmp) / 'c.sh'
        path.write_text(text)
        self.assertEqual(subprocess.run(['bash', '-n', str(path)]).returncode, 0)
        self.assertNotIn('CANARY', changes.ansible(self.conn, plan))

    def test_the_ansible_task_carries_the_words_of_the_script(self):
        class Loader(yaml.SafeLoader):
            pass
        Loader.add_constructor('!unsafe', lambda loader, node: loader.construct_scalar(node))
        plan = self.saved(vm())
        doc = yaml.load(changes.ansible(self.conn, plan), Loader)
        cmd = next(t['ansible.builtin.shell']['cmd'] for play in doc for t in play['tasks'] if 'ansible.builtin.shell' in t)
        call = cmd[cmd.rindex('\nt_vm_create ') + 1:].strip()
        self.assertEqual(shlex.split(call)[1:], self.words(plan))


class Check(Base):
    def items(self, *tasks):
        return [(it['level'], it['text']) for it in changes.check(self.conn, changes.normalize(changes.prepare(self.conn, test_vm.plan(*tasks))))['tasks'][0]['items']]

    def test_what_the_check_says_of_a_good_template(self):
        got = self.items(vm())
        self.assertNotIn('crit', [lv for lv, _ in got], got)
        self.assertIn(('ok', 'first boot from web-base v1: 1 user, 1 package, 1 file, fixed address 10.0.4.21/24'), got)
        self.assertTrue(any(lv == 'ok' and t.startswith('rendered user-data parses, 0.9 KiB; network-config version 2 parses') for lv, t in got), got)
        self.assertIn(('note', 'the login account comes from this step (admin); web-base adds 1 more'), got)
        self.assertIn(('note', 'the files of web-base are written as root on the new VM at first boot'), got)

    def test_a_newer_version_is_a_note(self):
        store.save(self.conn, 'web-base', {**WEB, 'packages': ['nginx', 'chrony']}, 'bob')
        got = self.items(vm(cloudinit='web-base@1'))
        self.assertTrue(any(lv == 'note' and re.fullmatch(r'web-base has a v2 \(saved \d{4}-\d\d-\d\d by bob\): this step keeps v1', t) for lv, t in got), got)

    def test_a_key_the_vendored_list_does_not_know_is_a_warning(self):
        store.save(self.conn, 'odd', {'extra': 'snapp:\n  commands: []\n'}, 'ann')
        got = self.items(test_vm.task(cloudinit='odd'))
        self.assertIn(('warn', 'cloud-init would ignore snapp in the user-data of odd v1 (did you mean snap?): a newer cloud-init than the list the controller holds may know it'), got)
        self.assertNotIn('crit', [lv for lv, _ in got])

    def test_a_vault_key_not_in_the_vault_is_a_crit(self):
        store.save(self.conn, 'gone', {'users': [{'name': 'ops', 'ssh_keys': [{'vault_key': 'nowhere'}]}]}, 'ann')
        got = self.items(test_vm.task(cloudinit='gone'))
        self.assertIn(('crit', 'vault key nowhere, named by gone v1, is not in the vault: add it, or save gone without it'), got)

    def test_the_login_and_a_template_user_of_one_name_is_a_crit(self):
        store.save(self.conn, 'clash', {'users': [{'name': 'ops'}]}, 'ann')
        got = self.items(test_vm.task(cloudinit='clash', user='ops'))
        self.assertTrue(any(lv == 'crit' and 'ops is the login account of this step and a user of the template' in t for lv, t in got), got)

    def test_commands_on_every_boot_and_a_sudo_user_are_noted_and_images_are_warned_of(self):
        store.save(self.conn, 'root', {'bootcmd': [['true']], 'users': [{'name': 'ops', 'sudo': 'nopasswd', 'ssh_keys': [{'pubkey': OTHER}]}],
                                       'locale': 'C.UTF-8', 'network': {'mode': 'dhcp'}}, 'ann')
        got = self.items(test_vm.task(cloudinit='root', image='alpine324'))
        self.assertIn(('note', 'the commands on every boot of root run as root, early, before the network, on every boot of the new VM'), got)
        self.assertIn(('note', 'ops gets sudo without a password: its SSH key is root on the VM'), got)
        self.assertTrue(any(lv == 'warn' and t.startswith('Alpine 3.24: cloud-init may not set the locale or NTP servers') for lv, t in got), got)
        self.assertTrue(any(lv == 'warn' and t.startswith('Alpine 3.24 has no netplan') for lv, t in got), got)
        got = self.items(test_vm.task(cloudinit='root', image='custom', image_url='https://x.example/a.qcow2', image_sha='a' * 64))
        self.assertTrue(any(lv == 'warn' and t.startswith('a custom image: its cloud-init version is unknown') for lv, t in got), got)

    def test_rendered_files_over_the_limit_are_a_crit(self):
        # under 64 KiB as a body, over it once rendered: each command word takes a line of its own in user-data
        big = {'write_files': [{'path': f'/etc/big{i}', 'content': 'x' * 16000} for i in range(3)], 'runcmd': [[f'c{i}'] + ['a'] * 63 for i in range(32)]}
        store.save(self.conn, 'big', big, 'ann')
        got = self.items(test_vm.task(cloudinit='big'))
        self.assertTrue(any(lv == 'crit' and 'over 64 KiB' in t for lv, t in got), got)


class Seed(Base):
    """t_vm_create with a template, against the stand-in tools of the goldens: what the seed holds, its mode, and what the report says."""

    def run_step(self, task, apply=True, qemu_conf=None, cloud_init=None):
        h = g.VmCreateSeed('run_script')
        h.conn = self.conn
        root = Path(self.tmp) / f'run{len(list(Path(self.tmp).glob("run*")))}'
        root.mkdir()
        if cloud_init is not None:     # a stand-in cloud-init on the host, first on the PATH
            made = h.bin_dir
            (root / 'cilog').mkdir()

            def bin_dir(r):
                b = made(r)
                (b / 'cloud-init').write_text(cloud_init.replace('$CILOG', shlex.quote(str(root / 'cilog'))))
                (b / 'cloud-init').chmod(0o755)
                return b
            h.bin_dir = bin_dir
        harness = g.VM_HARNESS.replace('APPLY=1', f'APPLY={int(apply)}') + 'umask 022\n'
        bash = steps_vm.bash
        if qemu_conf is not None:
            (root / 'qemu.conf').write_text(qemu_conf)
            text = steps_vm.bash().replace('/etc/libvirt/qemu.conf', str(root / 'qemu.conf'))
            bash = lambda: text      # noqa: E731
        with mock.patch.object(steps_vm, 'bash', bash):
            r, fake = h.run_script(root, task, harness)
        return r, fake, root

    def test_the_seed_holds_the_rendered_files_and_is_root_only(self):
        plan = self.saved(vm())
        r, fake, root = self.run_step(plan['tasks'][0])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(sorted(p.name for p in (fake / 'seed').iterdir()), ['meta-data', 'network-config', 'user-data'])
        ud = (fake / 'seed' / 'user-data').read_text()
        self.assertNotIn('@@SF:', ud)
        doc = yaml.safe_load(ud)
        self.assertRegex(doc['users'][1]['hashed_passwd'], r'^\$6\$[A-Za-z0-9./]{16}\$[A-Za-z0-9./]{86}$')
        self.assertEqual((root / 'pool' / 'web-copy-seed.iso').stat().st_mode & 0o777, 0o600)
        self.assertIn('info: seed: user-data from the template web-base v1, 0.9 KiB, meta-data and network-config: root\'s alone (0600) on this host', r.stdout)

    def test_login_only_writes_its_seed_with_the_mode_it_had(self):
        r, fake, root = self.run_step(self.saved(test_vm.task())['tasks'][0])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((root / 'pool' / 'web-copy-seed.iso').stat().st_mode & 0o777, 0o644)
        self.assertNotIn('seed: user-data from the template', r.stdout)

    def test_the_report_reads_dynamic_ownership(self):
        task = self.saved(vm())['tasks'][0]
        r, _, _ = self.run_step(task, apply=False, qemu_conf='# a comment\n dynamic_ownership = 0\n')
        self.assertIn('the VM may not read its seed', r.stdout)
        self.assertIn('would: create VM web-copy', r.stdout)
        r, _, _ = self.run_step(task, apply=False, qemu_conf='#dynamic_ownership = 0\n')
        self.assertNotIn('the VM may not read its seed', r.stdout)

    def test_the_report_gives_the_sums_and_the_host_cloud_init_reads_the_files(self):
        """CT-12's host half: in report mode, the sha256 of each rendered file and what the host's cloud-init schema says, as info lines."""
        import hashlib
        import test_cloudinit
        task = self.saved(vm())['tasks'][0]
        words = g.run_words(self.conn, task)
        n = len(words) - 3
        ud, net = base64.b64decode(words[n]), base64.b64decode(words[n + 1])
        r, _, root = self.run_step(task, apply=False, cloud_init=test_cloudinit.FAKE_CLOUD_INIT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f'info: user-data: sha256 {hashlib.sha256(ud).hexdigest()}, as the controller rendered it, its slots not filled\n'
                      f'info: network-config: sha256 {hashlib.sha256(net).hexdigest()}, as the controller rendered it, its slots not filled\n'
                      'info: user-data: the cloud-init of this host (24.4-0ubuntu1) reads it without an error\n'
                      'info: network-config: the cloud-init of this host (24.4-0ubuntu1) reads it without an error\n', r.stdout)
        self.assertLess(r.stdout.index('reads it without an error'), r.stdout.index('would: create VM web-copy'))
        self.assertEqual((root / 'cilog' / 'cloud-config').read_bytes(), ud, 'its slots as markers: report mode holds no secret')

    def test_an_apply_and_a_step_without_a_template_run_no_schema(self):
        import test_cloudinit
        r, _, root = self.run_step(self.saved(vm())['tasks'][0], cloud_init=test_cloudinit.FAKE_CLOUD_INIT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn('sha256', r.stdout)
        self.assertFalse((root / 'cilog' / 'calls').exists())
        r, _, root = self.run_step(self.saved(test_vm.task())['tasks'][0], apply=False, cloud_init=test_cloudinit.FAKE_CLOUD_INIT)
        self.assertNotIn('sha256', r.stdout)
        self.assertFalse((root / 'cilog' / 'calls').exists())


class Export(Base):
    """The Terraform and OpenTofu export carries a step's template (CT-10b): its libvirt_cloudinit_disk holds the user-data and
    network-config the step's script writes, from the same renderer, with the export's hash of nothing for each account, and the seed and
    the domain ignore changes to them, so a new template version never replaces a running VM."""

    def resources(self, plan, conn='self') -> dict:
        from storageforge_index import wlexport
        try:
            import test_workload_export as te
        except ImportError:
            from tests import test_workload_export as te
        text = wlexport.terraform(plan, conn=self.conn if conn == 'self' else conn)
        return {(lab[0], lab[1]): b for kind, lab, b in te.hcl_read(text) if kind == 'resource'}, text

    def test_the_seed_holds_what_the_script_writes(self):
        saved = self.saved(vm())
        res, text = self.resources(saved)
        seed = res[('libvirt_cloudinit_disk', 'kvm_web_copy_seed')]
        ud, net = seed['attrs']['user_data'], seed['attrs']['network_config']
        self.assertNotIn('@@SF:', ud + net)
        mine = yaml.safe_load(ud)
        hashes = {u['name']: u.pop('hashed_passwd') for u in mine['users']}
        self.assertEqual(sorted(hashes), ['admin', 'deploy'])
        for h in hashes.values():
            self.assertRegex(h, r'^\$6\$[./A-Za-z0-9]{16}\$[./A-Za-z0-9]{86}$')
        r, _ = store.render_step(self.conn, saved['tasks'][0]['params'], 'vm-create')
        script = yaml.safe_load(r.files['user-data'])
        for u in script['users']:
            u.pop('hashed_passwd')
        self.assertEqual(mine, script, 'the export and the script give the VM the same document')
        self.assertEqual(net, r.files['network-config'].decode())
        self.assertIn('10.0.4.21/24', net)
        self.assertEqual(seed['attrs']['name'], 'web-copy-seed.iso')
        self.assertEqual([b['attrs'] for k, _, b in seed['blocks'] if k == 'lifecycle'], [{'ignore_changes': [('ref', 'user_data'), ('ref', 'network_config')]}])
        dom = res[('libvirt_domain', 'kvm_web_copy')]
        self.assertEqual([b['attrs'] for k, _, b in dom['blocks'] if k == 'lifecycle'], [{'ignore_changes': [('ref', 'cloudinit')]}])
        self.assertIn('# the cloud-init template web-base v1, rendered as the step renders it', text)
        self.assertNotIn('not exported yet', text)

    def test_two_exports_are_the_same_bytes(self):
        from storageforge_index import wlexport
        saved = self.saved(vm())
        dated = lambda t: re.sub(r', generated [^\n]*\.\n', ', generated DATE.\n', t, count=1)    # noqa: E731
        self.assertEqual(dated(wlexport.terraform(saved, conn=self.conn)), dated(wlexport.terraform(saved, conn=self.conn)))

    def test_a_step_without_a_template_is_as_before(self):
        saved = self.saved(vm())
        plain = {**saved, 'tasks': [{**saved['tasks'][0], 'params': {**saved['tasks'][0]['params'], 'cloudinit': '', 'cloudinit_values': ''}}]}
        res, text = self.resources(plain)
        self.assertNotIn('network_config', res[('libvirt_cloudinit_disk', 'kvm_web_copy_seed')]['attrs'])
        self.assertNotIn('cloud-init template', text)

    def test_a_template_the_export_cannot_render_is_said_and_the_seed_holds_the_login(self):
        saved = self.saved(vm())
        res, text = self.resources(saved, conn=None)
        self.assertIn('# the cloud-init template web-base v1 cannot be exported here: the template web-base is read from the database, and none '
                      'was given. This seed holds only the login', text)
        self.assertEqual([u['name'] for u in yaml.safe_load(res[('libvirt_cloudinit_disk', 'kvm_web_copy_seed')]['attrs']['user_data'])['users']], ['admin'])


class Clone(test_vm.Clone):
    """vm clone --set cloudinit=NAME: host migration's first boot is a vm-create step, so it takes a template from here."""

    def test_clone_takes_a_template(self):
        vault_key(self.conn, 'deploy-key', OTHER)
        store.save(self.conn, 'web-base', WEB, 'ann')
        rc, out = self.cli('clone', 'web-01', '--host', 'kvm', '--key', 'fleet', '--test', '--set', 'cloudinit=web-base', '--set', f'cloudinit_values={VALUES}')
        self.assertEqual(rc, 0, out)
        vm_ = changes.get_plan(self.conn, changes.list_plans(self.conn)[0]['id'])['tasks'][0]['params']
        self.assertRegex(vm_['cloudinit'], r'^web-base@1:[0-9a-f]{64}$')
        self.assertIn('first boot from web-base v1', out)

    # the parent's own tests run in test_vm
    test_the_packages_step_compares_both_lists = test_specs_and_create_from_the_cli = test_clone_picks_the_image_and_points_at_the_clone_command = None


if __name__ == '__main__':
    unittest.main()
