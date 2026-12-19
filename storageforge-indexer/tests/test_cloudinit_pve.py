"""A cloud-init template on a Proxmox VE VM step (design 2026-11-26-cloud-init-templates, CT-06).

A pve-vm step from a cloud image names a template in its cloudinit field, as vm-create does, and its plan's save pins it. With a
storage of the node whose content holds snippets, the rendered user-data (with the login Proxmox's own user-data gives the step's user)
and network-config are written there as snippets, root's alone, and set with qm set --cicustom; the undo removes the snippets the run
wrote. With none, Proxmox's own cloud-init options carry what they can (the login and its key, the first card's addresses and gateway,
DNS, upgrading packages) and the check lists every field left out; cloudinit_strict makes that a crit and a conflict. snippet_storage
chooses the storage. A template that names a vault secret is refused. A step without a template keeps its run line and its qm
commands (the goldens). Runs on PostgreSQL too (dbfactory).
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import hashlib
import os
import shlex
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import yaml

try:
    import test_cloudinit_vmcreate as tv
    import test_workload_steps as tw
except ImportError:      # run as tests.test_x from the project folder
    from tests import test_cloudinit_vmcreate as tv
    from tests import test_workload_steps as tw
from storageforge_index import changes, cloudinit, cloudinit_store as store, secretstore, security, steps_proxmox as px

KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop'
WEB = {'note': 'web servers', 'packages': ['nginx', 'chrony'], 'timezone': 'UTC',
       'users': [{'name': 'deploy', 'groups': ['adm'], 'ssh_keys': [{'vault_key': 'deploy-key'}]}],
       'params': [{'name': 'address', 'kind': 'cidr', 'required': True}],
       'write_files': [{'path': '/etc/motd', 'content': 'hello\n'}],
       'network': {'mode': 'static', 'interfaces': [{'match': 'en*', 'addresses': ['{address}'], 'gateway4': '10.0.4.1',
                                                     'dns': ['10.0.0.53', '10.0.0.54'], 'search': ['lab.example.org']}]}}
VALUES = 'address=10.0.4.21%2F24'
CRYPT = r'^\$6\$[A-Za-z0-9./]{16}\$[A-Za-z0-9./]{86}$'
NODE = {'storages': [{'name': 'local', 'type': 'dir', 'active': True, 'content': ['iso', 'vztmpl', 'backup', 'snippets']},
                     {'name': 'local-lvm', 'type': 'lvmthin', 'active': True, 'content': ['images', 'rootdir']}],
        'isos': [], 'templates': []}
NO_SNIPPETS = {**NODE, 'storages': [{**NODE['storages'][0], 'content': ['iso', 'vztmpl', 'backup']}, NODE['storages'][1]]}


def pve(**p):
    return {'type': 'pve-vm', 'host': 'nas', 'params': {'vmid': '106', 'name': 'app-01', 'source': 'image', 'iso': '', 'image': 'debian13',
                                                       'storage': 'local-lvm', 'user': 'admin', 'ssh_key': KEY, **p}}


def templ(**p):
    return pve(**{'cloudinit': 'web-base', 'cloudinit_values': VALUES, **p})


def plan(*tasks):
    return {'name': 'pve test', 'tasks': list(tasks)}


class Base(tw.Db):
    def setUp(self):
        super().setUp()
        tv.vault_key(self.conn, 'deploy-key', tv.OTHER)
        store.save(self.conn, 'web-base', WEB, 'ann')

    def node(self, node=NODE):
        security._save_measurement(self.conn, 'nas', 'infra', int(time.time()), 'test', {'tools': ['qm', 'pct', 'pvesm'], 'proxmox': [],
                                                                                       'proxmox_node': node})

    def saved(self, *tasks) -> dict:
        self.n = getattr(self, 'n', 0) + 1
        return changes.get_plan(self.conn, changes.save_plan(self.conn, {**plan(*tasks), 'name': f'pve test {self.n}'}, 'ann'))

    def run_line(self, p) -> str:
        text = changes.script(self.conn, p)
        a = text.index('\nrun 1 ') + 1
        return text[a:text.index(changes.CHANGE_TAIL, a)]

    def words(self, p) -> list[str]:
        return shlex.split(self.run_line(p))[5:]

    def items(self, *tasks):
        return [(it['level'], it['text']) for it in changes.check(self.conn, changes.normalize(changes.prepare(self.conn, plan(*tasks))))['tasks'][0]['items']]

    def vm(self, **over):
        return {'name': 'app-01', 'user': 'admin', 'ssh_key': KEY, 'storage': 'local-lvm', 'values': {'address': '10.0.4.21/24'},
                'keys': {'deploy-key': tv.OTHER}, **over}


class Fields(Base):
    def test_the_fields_are_added_and_are_no_words_of_the_function(self):
        f = {x['name']: x for x in changes.TYPES['pve-vm']['fields']}
        for name, kind in (('cloudinit', 'cloudinit'), ('cloudinit_values', 'tvalues'), ('snippet_storage', 'name'), ('cloudinit_strict', 'bool')):
            self.assertTrue(f[name]['added'], name)
            self.assertEqual(f[name]['kind'], kind)
            self.assertNotIn(name, px.VM_ARGS)

    def test_the_save_pins_the_template(self):
        p = self.saved(templ())['tasks'][0]['params']
        self.assertRegex(p['cloudinit'], r'^web-base@1:[0-9a-f]{64}$')

    def test_a_step_without_a_template_keeps_its_hash_and_its_line(self):
        plain = self.saved(pve())
        t = plain['tasks'][0]
        bare = {'tasks': [{**t, 'params': {k: v for k, v in t['params'].items() if k not in ('cloudinit', 'cloudinit_values', 'snippet_storage', 'cloudinit_strict')}}]}
        self.assertEqual(changes.plan_hash(plain), changes.plan_hash(bare))
        self.assertEqual(len(self.words(plain)), len(px.VM_ARGS))
        self.assertEqual(changes.EXTRA['pve-vm']['args_of'](self.conn, t), [])

    def test_a_vm_from_an_iso_takes_no_template(self):
        with self.assertRaisesRegex(ValueError, 'a VM from an ISO takes no cloud-init template'):
            changes.prepare(self.conn, plan(templ(source='iso', iso='local:iso/debian-13.iso', image='')))

    def test_proxmox_is_a_system_a_template_fits_unless_it_names_a_secret(self):
        fit = {x['step']: x for x in store.fits(cloudinit.check(WEB)[0])}
        self.assertEqual(fit['pve-vm']['system'], 'Proxmox VE')
        self.assertTrue(fit['pve-vm']['ok'])
        secret = cloudinit.check({'users': [{'name': 'ops', 'sudo': 'password', 'password_secret': 'ops-pw'}]})[0]
        fit = {x['step']: x for x in store.fits(secret)}
        self.assertFalse(fit['pve-vm']['ok'])
        self.assertIn('vault secret ops-pw', fit['pve-vm']['reason'])


class Render(Base):
    """cloudinit.render for pve-snippet (the snippet files) and pve-native (Proxmox's own options) with a template."""

    def test_the_snippet_holds_the_login_proxmox_gives_its_user_then_the_template(self):
        r = cloudinit.render(cloudinit.check(WEB)[0], self.vm(), 'pve-snippet')
        ud = yaml.safe_load(r.files['user-data'].decode())
        self.assertEqual(ud['user'], 'admin')
        self.assertEqual(ud['ssh_authorized_keys'], [KEY])
        self.assertEqual(ud['chpasswd'], {'expire': False})
        self.assertTrue(ud['manage_etc_hosts'])
        self.assertEqual(ud['users'][0], 'default')
        self.assertEqual([u['name'] for u in ud['users'][1:]], ['deploy'])
        self.assertEqual(ud['packages'], ['nginx', 'chrony'])
        self.assertEqual(ud['hostname'], 'app-01')
        self.assertIsNone(r.files['meta-data'], 'Proxmox makes the meta-data')
        self.assertEqual(yaml.safe_load(r.files['network-config'])['ethernets']['if0']['addresses'], ['10.0.4.21/24'])
        self.assertIn('randhash:deploy', r.slots)

    def test_a_root_login_is_as_proxmox_writes_it(self):
        ud = yaml.safe_load(cloudinit.render(cloudinit.check(WEB)[0], self.vm(user='root'), 'pve-snippet').files['user-data'].decode())
        self.assertIs(ud['disable_root'], False)
        self.assertEqual([u['name'] for u in ud['users']], ['deploy'])

    def test_the_login_must_be_a_user_name_and_not_a_user_of_the_template(self):
        for user, want in (('ad:min', 'is not a user name'), ('deploy', 'is the login account of this step and a user of the template')):
            with self.subTest(user), self.assertRaisesRegex(cloudinit.TemplateError, want):
                cloudinit.render(cloudinit.check(WEB)[0], self.vm(user=user), 'pve-snippet')

    def test_the_native_options_carry_the_login_the_first_card_dns_and_upgrades(self):
        r = cloudinit.render(cloudinit.check(WEB)[0], self.vm(), 'pve-native')
        self.assertEqual(r.files, dict.fromkeys(cloudinit.FILES))
        s = r.qm['set']
        pairs = dict(zip(s[::2], s[1::2]))
        self.assertEqual(pairs['--ide2'], 'local-lvm:cloudinit')
        self.assertEqual(pairs['--ciuser'], 'admin')
        self.assertEqual(pairs['--ipconfig0'], 'ip=10.0.4.21/24,gw=10.0.4.1')
        self.assertEqual(pairs['--nameserver'], '10.0.0.53 10.0.0.54')
        self.assertEqual(pairs['--searchdomain'], 'lab.example.org')
        self.assertEqual(pairs['--ciupgrade'], '0')
        self.assertEqual(r.qm['sshkeys'], KEY)
        self.assertEqual(r.qm['left_out'], ['1 more user (deploy)', 'packages (nginx, chrony)', 'updating the package list', '1 file', 'time zone'])
        self.assertIn(('warn', "Proxmox VE's own cloud-init options cannot carry these fields of the template, which are left out: "
                               '1 more user (deploy), packages (nginx, chrony), updating the package list, 1 file, time zone'), r.notes)

    def test_the_template_editor_reads_the_left_out_list_by_the_key_the_renderer_gives(self):
        r = cloudinit.render(cloudinit.check(WEB)[0], self.vm(), 'pve-native')
        self.assertIn('left_out', r.qm)
        js = (Path(store.__file__).parent / 'static' / 'cloudinitwiz.js').read_text()
        self.assertIn('r.qm.left_out', js, "the qm options tab shows what Proxmox's own options cannot carry")
        self.assertNotIn('r.qm.missing', js)

    def test_dhcp_and_the_image_network_keep_the_login_only_address(self):
        for mode in ('dhcp', 'image'):
            r = cloudinit.render(cloudinit.check({'network': {'mode': mode}, 'package_upgrade': True, 'package_update': False})[0], self.vm(values={}), 'pve-native')
            s = r.qm['set']
            self.assertEqual(dict(zip(s[::2], s[1::2]))['--ipconfig0'], 'ip=dhcp')
            self.assertEqual(dict(zip(s[::2], s[1::2]))['--ciupgrade'], '1')
            self.assertEqual(r.qm['left_out'], [])

    def test_more_cards_and_addresses_are_left_out(self):
        net = {'mode': 'static', 'interfaces': [{'match': 'en*', 'addresses': ['10.0.4.21/24', '10.0.5.21/24', 'fd00::21/64'], 'gateway6': 'fd00::1'},
                                                {'match': 'eth1', 'addresses': ['10.1.0.2/24']}]}
        r = cloudinit.render(cloudinit.check({'network': net, 'package_update': False})[0], self.vm(values={}), 'pve-native')
        s = r.qm['set']
        self.assertEqual(dict(zip(s[::2], s[1::2]))['--ipconfig0'], 'ip=10.0.4.21/24,ip6=fd00::21/64,gw6=fd00::1')
        self.assertEqual(r.qm['left_out'], ['1 more address (10.0.5.21/24)', '1 more card (eth1)'])

    def test_the_qm_word_holds_each_option_on_a_line_and_refuses_what_is_out_of_form(self):
        r = cloudinit.render(cloudinit.check(WEB)[0], self.vm(), 'pve-native')
        lines = cloudinit.pve_qm_word(r).decode().splitlines()
        self.assertIn('--ipconfig0 ip=10.0.4.21/24,gw=10.0.4.1', lines)
        self.assertIn('--nameserver 10.0.0.53 10.0.0.54', lines)
        r.qm['set'] += ['--cicustom', 'user=local:snippets/x']
        with self.assertRaisesRegex(ValueError, 'cicustom'):
            cloudinit.pve_qm_word(r)
        r.qm['set'][-2:] = ['--nameserver', '$(id)']
        with self.assertRaises(ValueError):
            cloudinit.pve_qm_word(r)

    def test_a_secret_is_refused_on_both(self):
        body = cloudinit.check({'users': [{'name': 'ops', 'sudo': 'password', 'password_secret': 'ops-pw'}]})[0]
        for target, why in (('pve-snippet', 'the lab'), ('pve-native', '--cipassword')):
            with self.subTest(target), self.assertRaisesRegex(cloudinit.TemplateError, why):
                cloudinit.render(body, self.vm(), target)


class Script(Base):
    def test_the_words_come_after_the_fifteen(self):
        p = self.saved(templ(snippet_storage='local', cloudinit_strict=True))
        words = self.words(p)
        n = len(px.VM_ARGS)
        self.assertEqual(len(words), n + 6)
        ud, net, qm, snip, strict, label = words[n:]
        params = {**p['tasks'][0]['params'], 'values': {'address': '10.0.4.21/24'}, 'keys': {'deploy-key': ' '.join(tv.OTHER.split()[:2])}}
        body = store.load(self.conn, 'web-base', 1)
        r = cloudinit.render(body, params, 'pve-snippet')
        self.assertEqual(base64.b64decode(ud), r.files['user-data'])
        self.assertEqual(base64.b64decode(net), r.files['network-config'])
        self.assertEqual(base64.b64decode(qm), cloudinit.pve_qm_word(cloudinit.render(body, params, 'pve-native')))
        self.assertEqual((snip, strict), ('local', '1'))
        self.assertTrue(label.startswith('web-base v1, '), label)

    def test_a_name_that_was_never_pinned_never_reaches_a_host(self):
        with self.assertRaisesRegex(ValueError, 'save the plan to pin web-base'):
            changes.script(self.conn, plan(templ()))

    def test_a_template_with_a_secret_is_refused(self):
        store.save(self.conn, 'with-pw', {'users': [{'name': 'ops', 'sudo': 'password', 'password_secret': 'ops-pw'}]}, 'ann')
        body = self.saved(pve(cloudinit='with-pw'))
        with self.assertRaisesRegex(ValueError, 'Proxmox VE refuses secrets in a template'):
            changes.script(self.conn, body)
        self.assertEqual(secretstore.plan_secrets(self.conn, body), {}, 'nothing is released for it')
        self.node()
        items = [(i['level'], i['text']) for i in changes.check(self.conn, body)['tasks'][0]['items']]
        self.assertTrue(any(lv == 'crit' and 'the password of ops is vault secret ops-pw: Proxmox VE refuses secrets in a template' in t for lv, t in items), items)

    def test_no_template_byte_is_bash_text(self):
        canary = '$(touch${IFS}/tmp/CANARY)`id`"q;x'
        store.save(self.conn, 'hostile', {'write_files': [{'path': '/etc/sf-canary', 'content': canary + "'\n"}], 'runcmd': [['sh', '-c', canary]]}, 'ann')
        p = self.saved(pve(cloudinit='hostile'))
        text = changes.script(self.conn, p)
        self.assertNotIn('CANARY', text)
        self.assertNotIn('sf-canary', text)
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True).returncode, 0)
        self.assertNotIn('CANARY', changes.ansible(self.conn, p))

    def ansible_cmd(self, p) -> str:
        class Loader(yaml.SafeLoader):
            pass
        Loader.add_constructor('!unsafe', lambda loader, node: loader.construct_scalar(node))
        doc = yaml.load(changes.ansible(self.conn, p), Loader)
        return next(t['ansible.builtin.shell']['cmd'] for play in doc for t in play['tasks'] if 'ansible.builtin.shell' in t)

    def test_the_ansible_task_carries_the_words_and_the_kit(self):
        p = self.saved(templ())
        cmd = self.ansible_cmd(p)
        call = cmd[cmd.rindex('\nt_pve_vm ') + 1:].strip()
        self.assertEqual(shlex.split(call)[1:], self.words(p))
        for fn in ('t_pve_vm', 'pve_vm_make', 'pve_vm_ci', 'pve_vm_undo', 'sf_vm_fetch', 'sf_ci_put', 'sf_ci_fill', 'sf_ci_randhash'):
            self.assertRegex(cmd, rf'(?m)^{fn}\(\) \{{', fn)
        self.assertEqual(subprocess.run(['bash', '-n'], input=cmd, text=True).returncode, 0)

    def test_the_ansible_task_without_a_template_is_as_before(self):
        p = self.saved(pve())
        cmd = self.ansible_cmd(p)
        self.assertEqual(cmd, px.ANSIBLE_HEAD + px._vm_helpers() + px.BASH + '\nt_pve_vm ' + ' '.join(shlex.quote(w) for w in self.words(p)) + '\n')


    def test_the_largest_template_gives_an_ansible_command_under_120_kib(self):
        """Ansible runs the task as bash -c CMD, one argv string, which the kernel caps at 128 KiB (MAX_ARG_STRLEN)."""
        net = {'mode': 'static', 'interfaces': [{'match': f'eth{i}', 'addresses': [f'10.0.{i}.2/24'], 'gateway4': f'10.0.{i}.1',
                                                 'dns': ['10.0.0.53'] * 3, 'search': ['example.org'] * 6} for i in range(4)]}
        body = {'runcmd': [[f'c{i}'] + ['a'] * 63 for i in range(32)], 'bootcmd': [[f'b{i}'] + ['a'] * 63 for i in range(32)],
                'packages': [f'p{i}' for i in range(200)], 'network': net, 'write_files': []}
        vm = {'name': 'app-01', 'user': 'admin', 'ssh_key': KEY, 'storage': 'local-lvm'}
        size = 16 * 1024
        while True:     # files until the rendered files are as large as the limit allows
            trial = {**body, 'write_files': body['write_files'] + [{'path': f'/etc/f{len(body["write_files"])}', 'content': 'x' * size}]}
            try:
                cloudinit.render(cloudinit.check(trial)[0], vm, 'pve-snippet')
                body = trial
            except ValueError:
                if size < 64:
                    break
                size //= 2
        r = cloudinit.render(cloudinit.check(body)[0], vm, 'pve-snippet')
        self.assertGreater(len(r.files['user-data']) + len(r.files['network-config']), cloudinit.MAX_RENDERED - 256)
        store.save(self.conn, 'largest', body, 'ann')
        cmd = self.ansible_cmd(self.saved(pve(cloudinit='largest')))
        self.assertLess(len(cmd.encode()), 120 * 1024)

    def test_a_preview_renders_both_proxmox_flavours(self):
        r = store.preview(self.conn, name='web-base', target='pve-snippet', values={'address': '10.0.4.21/24'}, vm={'name': 'app-01', 'user': 'admin'})
        self.assertIn('"user": "admin"', r['files']['user-data'])
        self.assertIsNone(r['files']['meta-data'])
        r = store.preview(self.conn, name='web-base', target='pve-native', values={'address': '10.0.4.21/24'}, vm={'name': 'app-01', 'storage': 'local-lvm'})
        self.assertIn('ip=10.0.4.21/24,gw=10.0.4.1', r['qm']['set'])
        self.assertTrue(any(i['level'] == 'warn' and 'left out: 1 more user (deploy)' in i['text'] for i in r['items']), r['items'])


class Check(Base):
    def test_with_a_snippets_storage_the_check_names_the_files(self):
        self.node()
        got = self.items(templ())
        self.assertNotIn('crit', [lv for lv, _ in got], got)
        self.assertIn(('ok', 'first boot from web-base v1: 1 user, 2 packages, 1 file, fixed address 10.0.4.21/24'), got)
        self.assertIn(('ok', 'user-data and network-config of web-base v1 go to local:snippets/sf-106-app-01-user.yaml and sf-106-app-01-net.yaml, '
                             'set as cicustom'), got)
        self.assertIn(('note', 'the login account comes from this step (admin); web-base adds 1 more'), got)
        self.assertTrue(any(lv == 'note' and 'a snippet stays on nas when the VM is removed outside this server' in t for lv, t in got), got)

    def test_snippet_storage_must_hold_snippets(self):
        self.node()
        got = self.items(templ(snippet_storage='local-lvm'))
        self.assertIn(('crit', 'local-lvm does not hold snippets on nas (content images, rootdir): add snippets to its content, or choose local'), got)
        got = self.items(templ(snippet_storage='nope'))
        self.assertIn(('crit', 'nas has no storage nope: local holds snippets'), got)

    def test_without_snippets_the_check_lists_what_is_left_out(self):
        self.node(NO_SNIPPETS)
        got = self.items(templ())
        want = ("no storage on nas holds snippets, so Proxmox's own cloud-init options carry what they can: the login account and its key, the "
                'addresses and gateway of the first card, DNS servers and search domain, and upgrading packages. These fields of web-base v1 cannot '
                'be carried and are left out: 1 more user (deploy), packages (nginx, chrony), updating the package list, 1 file, time zone. To carry '
                "them, add snippets to a storage's content (Datacenter > Storage > local > Content) and measure nas again")
        self.assertIn(('warn', want), got)
        self.assertNotIn('crit', [lv for lv, _ in got], got)
        self.assertIn(('crit', want), self.items(templ(cloudinit_strict=True)))

    def test_without_a_reading_the_script_looks(self):
        security._save_measurement(self.conn, 'nas', 'infra', int(time.time()), 'test', {'tools': ['qm', 'pct'], 'proxmox': []})
        got = self.items(templ())
        self.assertTrue(any(lv == 'note' and 'the storages of nas are not read yet' in t and 'snippets' in t for lv, t in got), got)

    def test_a_step_without_a_template_says_nothing_of_snippets(self):
        self.node(NO_SNIPPETS)
        self.assertFalse([t for _, t in self.items(pve()) if 'snippet' in t])


class Export(Base):
    """pve-vm in the Terraform and OpenTofu export (CT-10b): a proxmox_vm_qemu of the telmate/proxmox provider with the qm set options the
    step's script sets, from the renderer, and with a template its snippets as cicustom. The snippets must be on the node before apply:
    the export holds their text, rendered as the step renders it, and the VM ignores changes to cicustom. Puppet still leaves it out."""

    def export(self, plan, conn='self'):
        from storageforge_index import wlexport
        try:
            import test_workload_export as te
        except ImportError:
            from tests import test_workload_export as te
        text = wlexport.terraform(plan, conn=self.conn if conn == 'self' else conn)
        return te.hcl_read(text), text

    @staticmethod
    def block(body, *path):
        for name in path:
            body = next(b for k, _, b in body['blocks'] if k == name)
        return body['attrs']

    def test_login_only_is_the_qm_set_options_of_the_script(self):
        blocks, text = self.export(self.saved(pve(onboot=True, start=True)))
        providers = next(b for kind, _, b in blocks if kind == 'terraform')['blocks'][0][2]['attrs']
        self.assertEqual(providers['proxmox']['source'], 'telmate/proxmox')
        self.assertEqual(next(b for kind, lab, b in blocks if kind == 'provider' and lab == ['proxmox'])['attrs'], {'pm_api_url': 'https://nas:8006/api2/json'})
        vm = next(b for kind, lab, b in blocks if kind == 'resource' and lab == ['proxmox_vm_qemu', 'nas_app_01'])
        a = vm['attrs']
        self.assertEqual((a['name'], a['target_node'], a['vmid'], a['memory'], a['cores'], a['agent'], a['onboot'], a['vm_state']),
                         ('app-01', 'nas', 106, 2048, 2, 1, True, 'running'))
        self.assertEqual((a['os_type'], a['ciuser'], a['sshkeys'], a['ipconfig0']), ('cloud-init', 'admin', KEY, 'ip=dhcp'))
        self.assertNotIn('cicustom', a)
        self.assertEqual(self.block(vm, 'disks', 'ide', 'ide2', 'cloudinit'), {'storage': 'local-lvm'})
        self.assertEqual(self.block(vm, 'disks', 'scsi', 'scsi0', 'disk'), {'storage': 'local-lvm', 'size': '32G'})
        self.assertEqual(self.block(vm, 'serial'), {'id': 0, 'type': 'socket'})
        self.assertEqual(self.block(vm, 'vga'), {'type': 'serial0'})
        self.assertEqual(self.block(vm, 'network'), {'model': 'virtio', 'bridge': 'vmbr0'})
        self.assertIn('debian-13-genericcloud-amd64.qcow2', text, 'the image it imports is named')
        self.assertNotIn('has no counterpart here', text)
        self.assertNotIn('locals', [kind for kind, _, _ in blocks])

    def test_an_iso_vm_boots_its_iso(self):
        blocks, _ = self.export(self.saved(pve(source='iso', iso='local:iso/debian-13.iso', image='', ssh_key='')))
        vm = next(b for kind, lab, b in blocks if kind == 'resource' and lab[0] == 'proxmox_vm_qemu')
        self.assertEqual(self.block(vm, 'disks', 'ide', 'ide2', 'cdrom'), {'iso': 'local:iso/debian-13.iso'})
        self.assertEqual(vm['attrs']['vm_state'], 'stopped')
        for key in ('ciuser', 'os_type', 'cicustom'):
            self.assertNotIn(key, vm['attrs'])

    def test_a_template_is_its_snippets_as_cicustom(self):
        self.node()
        saved = self.saved(templ())
        blocks, text = self.export(saved)
        vm = next(b for kind, lab, b in blocks if kind == 'resource' and lab == ['proxmox_vm_qemu', 'nas_app_01'])
        self.assertEqual(vm['attrs']['cicustom'], 'user=local:snippets/sf-106-app-01-user.yaml,network=local:snippets/sf-106-app-01-net.yaml')
        self.assertEqual(vm['attrs']['ciuser'], 'admin', 'the options the script sets before cicustom')
        self.assertEqual(self.block(vm, 'lifecycle'), {'ignore_changes': [('ref', 'cicustom')]})
        snippets = next(b for kind, _, b in blocks if kind == 'locals')['attrs']
        ud, net = snippets['nas_app_01_user_data'], snippets['nas_app_01_network_config']
        self.assertNotIn('@@SF:', ud + net)
        r, _ = store.render_step(self.conn, saved['tasks'][0]['params'], 'pve-snippet')
        mine, script = yaml.safe_load(ud), yaml.safe_load(r.files['user-data'])
        self.assertRegex(mine['users'][1].pop('hashed_passwd'), CRYPT)
        script['users'][1].pop('hashed_passwd')
        self.assertEqual(mine, script, 'the export and the script write the same snippet')
        self.assertEqual(net, r.files['network-config'].decode())
        self.assertIn('# the cloud-init template web-base v1, rendered as the step renders it', text)
        self.assertIn('must be on nas before apply: local.nas_app_01_user_data goes to local:snippets/sf-106-app-01-user.yaml and '
                      'local.nas_app_01_network_config to local:snippets/sf-106-app-01-net.yaml', text)
        other = self.export(self.saved(templ(snippet_storage='shared', vmid='')))[1]
        self.assertIn('cicustom = "user=shared:snippets/sf-app-01-user.yaml,network=shared:snippets/sf-app-01-net.yaml"', other)
        self.assertIn("The plan's script names its files sf-VMID-app-01-user.yaml with the VMID it chooses", other)
        self.assertIn("The plan's script writes the same files there itself", text)

    def test_without_a_snippet_storage_the_export_takes_the_one_the_check_names(self):
        self.node({**NO_SNIPPETS, 'storages': NO_SNIPPETS['storages'] + [
            {'name': 'zz-snips', 'type': 'dir', 'active': True, 'content': ['snippets']},
            {'name': 'nfs-snips', 'type': 'nfs', 'active': True, 'content': ['snippets']},
            {'name': 'aa-off', 'type': 'dir', 'active': False, 'content': ['snippets']}]})
        blocks, text = self.export(self.saved(templ()))
        vm = next(b for kind, lab, b in blocks if kind == 'resource' and lab[0] == 'proxmox_vm_qemu')
        self.assertEqual(vm['attrs']['cicustom'], 'user=nfs-snips:snippets/sf-106-app-01-user.yaml,network=nfs-snips:snippets/sf-106-app-01-net.yaml')
        self.assertIn('go to nfs-snips:snippets/sf-106-app-01-user.yaml', ' '.join(t for _, t in self.items(templ())), 'the check names the same')

    def test_with_no_storage_known_to_hold_snippets_cicustom_says_to_choose_one(self):
        for reading in (None, NO_SNIPPETS):
            with self.subTest(reading=bool(reading)):
                if reading:
                    self.node(reading)
                blocks, text = self.export(self.saved(templ()))
                vm = next(b for kind, lab, b in blocks if kind == 'resource' and lab[0] == 'proxmox_vm_qemu')
                self.assertTrue(vm['attrs']['cicustom'].startswith('user=STORAGE:snippets/sf-106-app-01-user.yaml'))
                self.assertNotIn('local:snippets', text)
                self.assertIn('put one whose content holds snippets in place of STORAGE', text)
                self.assertNotIn("The plan's script writes", text)

    def test_puppet_still_leaves_it_out(self):
        from storageforge_index import wlexport
        pp = wlexport.puppet(self.saved(templ()))
        self.assertIn('cloud-init snippets are handled by the Bash or Terraform export', pp)
        self.assertNotIn('nginx', pp)


IMAGE = b'image'


class Bash(Base):
    """t_pve_vm with a template, against stand-in qm, pvesm, pvesh and curl: the snippets, their mode, the cicustom words, the undo."""

    def setUp(self):
        super().setUp()
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.bin, self.snip, self.tmpdir = self.d / 'bin', self.d / 'snippets', self.d / 'tmp'
        for p in (self.bin, self.snip, self.tmpdir):
            p.mkdir()
        self.qm()
        self.pvesm(['local'])
        tw.stub(self.bin, 'pvesh', 'echo 105')
        tw.stub(self.bin, 'curl', f'''out=; last=; while (($#)); do [[ $1 == -o ]] && out=$2; last=$1; shift; done
case $last in *SUMS) echo "{hashlib.sha256(IMAGE).hexdigest()}  debian-13-genericcloud-amd64.qcow2" ;; *) [[ -n $out ]] && printf image >"$out" ;; esac''')
        self.task = self.saved(templ())['tasks'][0]

    def qm(self, fail=''):
        tw.stub(self.bin, 'qm', 'case $1 in status) exit 2 ;; help) echo "--scsi0 import-from" ;; config) echo "name: app-01" ;; esac\n'
                               + (f'[[ "$*" == *{fail}* ]] && exit 1\n' if fail else '') + 'exit 0')

    def pvesm(self, stores):
        rows = ''.join(f'echo "{s} dir active 1 1 1 1%"; ' for s in stores)
        tw.stub(self.bin, 'pvesm', f'''case $1 in
  status) echo "Name Type Status Total Used Available %"; {rows}: ;;
  path) v=$2; [[ $v == local:snippets/* ]] && {{ echo "$SNIP/${{v#local:snippets/}}"; exit 0; }}; exit 1 ;;
esac''')

    def env(self):
        return {**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}', 'LOG': str(self.d / 'log'), 'SNIP': str(self.snip), 'TMPDIR': str(self.tmpdir)}

    def run_fn(self, apply, words):
        script = (tw.HARNESS + f'APPLY={int(apply)}\n' + px._vm_helpers() + px.BASH + cloudinit.BASH + '\nt_pve_vm '
                  + ' '.join(shlex.quote(w) for w in words) + '\nexit $((PROBLEMS > 0))\n')
        return subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, env=self.env())

    def words(self, task=None):
        task = task or self.task
        return changes.words_of(task['params'], px.VM_ARGS) + px._vm_args_of(self.conn, task)

    def log(self):
        return (self.d / 'log').read_text() if (self.d / 'log').exists() else ''

    def test_apply_writes_the_snippets_root_only_and_sets_cicustom(self):
        out = self.run_fn(True, self.words())
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        user, net = self.snip / 'sf-106-app-01-user.yaml', self.snip / 'sf-106-app-01-net.yaml'
        self.assertEqual(user.stat().st_mode & 0o777, 0o600)
        self.assertEqual(net.stat().st_mode & 0o777, 0o600)
        ud = user.read_text()
        self.assertNotIn('@@SF:', ud)
        doc = yaml.safe_load(ud)
        self.assertEqual(doc['user'], 'admin')
        self.assertRegex(doc['users'][1]['hashed_passwd'], CRYPT)
        self.assertEqual(yaml.safe_load(net.read_text())['ethernets']['if0']['addresses'], ['10.0.4.21/24'])
        log = self.log()
        self.assertIn('qm set 106 --ide2 local-lvm:cloudinit --ciuser admin --ipconfig0 ip=dhcp --serial0 socket --vga serial0', log)
        self.assertIn('qm set 106 --cicustom user=local:snippets/sf-106-app-01-user.yaml,network=local:snippets/sf-106-app-01-net.yaml', log)
        self.assertNotIn('deploy', log, 'nothing of the template on a command line')
        self.assertIn('info: cloud-init: user-data and network-config from web-base v1', out.stdout)
        self.assertEqual(list(self.tmpdir.iterdir()), [])

    def test_the_report_says_where_and_makes_nothing(self):
        out = self.run_fn(False, self.words())
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn('go to local:snippets/sf-106-app-01-user.yaml and local:snippets/sf-106-app-01-net.yaml, set as cicustom', out.stdout)
        self.assertIn('would: create VM 106 (app-01)', out.stdout)
        self.assertEqual(list(self.snip.iterdir()), [])
        self.assertNotIn('qm create', self.log())

    def test_the_report_gives_the_sums_and_says_when_the_node_has_no_cloud_init(self):
        """CT-12's host half: a Proxmox node has no cloud-init of its own as a rule, and the report says the controller checked the files."""
        words = self.words()
        ud, net = (base64.b64decode(w) for w in words[len(px.VM_ARGS):len(px.VM_ARGS) + 2])
        tw.stub(self.bin, 'cloud-init', 'exit 127')       # a cloud-init that is not one: no schema command
        out = self.run_fn(False, words)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn(f'info: user-data: sha256 {hashlib.sha256(ud).hexdigest()}, as the controller rendered it, its slots not filled\n'
                      f'info: network-config: sha256 {hashlib.sha256(net).hexdigest()}, as the controller rendered it, its slots not filled\n'
                      'info: the cloud-init of this host (its version unknown) has no schema command to check the files with; the controller checked them\n', out.stdout)
        self.assertIn('would: create VM 106 (app-01)', out.stdout)
        self.assertEqual(list(self.tmpdir.iterdir()), [])

    def test_a_snippet_already_there_is_a_conflict_before_anything_is_made(self):
        (self.snip / 'sf-106-app-01-user.yaml').write_text('someone else\n')
        out = self.run_fn(True, self.words())
        self.assertIn('conflict: local:snippets/sf-106-app-01-user.yaml is already there', out.stdout)
        self.assertNotIn('qm create', self.log())
        self.assertEqual((self.snip / 'sf-106-app-01-user.yaml').read_text(), 'someone else\n')

    def test_a_failure_after_the_snippets_removes_them_with_the_vm(self):
        self.qm(fail='--cicustom')
        out = self.run_fn(True, self.words())
        self.assertNotEqual(out.returncode, 0)
        self.assertIn('qm destroy 106 --purge', self.log())
        self.assertEqual(list(self.snip.iterdir()), [], 'the snippets this run wrote are removed')
        self.assertEqual(list(self.tmpdir.iterdir()), [])

    def test_in_an_ansible_run_a_failure_after_the_snippets_removes_them_with_the_vm(self):
        """An Ansible task's conflict exits: the subshell ends, and t_pve_vm still undoes the VM and the snippets it listed."""
        self.qm(fail='--cicustom')
        cmd = Script.ansible_cmd(self, self.saved(templ()))
        out = subprocess.run(['bash', '-c', cmd], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, env=self.env())
        self.assertNotEqual(out.returncode, 0)
        self.assertIn('qm destroy 106 --purge', self.log())
        self.assertEqual(list(self.snip.iterdir()), [])
        self.assertEqual(list(self.tmpdir.iterdir()), [])

    def test_snippet_storage_that_holds_no_snippets_is_a_conflict(self):
        task = self.saved(templ(snippet_storage='other'))['tasks'][0]
        out = self.run_fn(True, self.words(task))
        self.assertIn('conflict: the storage other holds no snippets on this node', out.stdout)
        self.assertNotIn('qm create', self.log())

    def test_without_snippets_the_native_options_carry_what_they_can(self):
        self.pvesm([])
        out = self.run_fn(True, self.words())
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        log = self.log()
        self.assertIn('qm set 106 --ide2 local-lvm:cloudinit --ciuser admin --ipconfig0 ip=10.0.4.21/24,gw=10.0.4.1 --serial0 socket --vga serial0 '
                      '--nameserver 10.0.0.53 10.0.0.54 --searchdomain lab.example.org --ciupgrade 0', log)
        self.assertIn('qm set 106 --sshkeys ', log)
        self.assertNotIn('--cicustom', log)
        self.assertIn('no storage on this node holds snippets', out.stdout)
        self.assertEqual(list(self.snip.iterdir()), [])

    def test_strict_without_snippets_is_a_conflict_before_anything_is_made(self):
        self.pvesm([])
        task = self.saved(templ(cloudinit_strict=True))['tasks'][0]
        out = self.run_fn(True, self.words(task))
        self.assertIn('conflict: no storage on this node holds snippets, and the step asks for all of web-base v1 or nothing', out.stdout)
        self.assertNotIn('qm create', self.log())

    def test_a_qm_word_out_of_form_is_a_conflict(self):
        self.pvesm([])
        words = self.words()
        words[len(px.VM_ARGS) + 2] = base64.b64encode(b'--cicustom user=local:snippets/x\n').decode()
        out = self.run_fn(True, words)
        self.assertIn('conflict: the Proxmox options the controller rendered for this step are not in their form', out.stdout)
        self.assertNotIn('--cicustom', self.log())


if __name__ == '__main__':
    unittest.main()
