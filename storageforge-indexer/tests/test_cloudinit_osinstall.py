"""A cloud-init template on an os-install step, and vm clone --template (design 2026-11-26-cloud-init-templates, CT-08).

The os-install step names a template in its cloudinit field, as vm-create does, and its plan's save pins it. The template's fields go
into the same NoCloud folder of the new root, beside what the step writes without one: the host's SSH host keys, its carried data
mounts (after the template's own mounts) and its copied network, all read and written on the host. A template with a network of its
own is refused with network same or fixed, since it would replace the copied one. A mount point of the template that the host carries
too is a crit in the check (from the scan's fstab) and a conflict in the script (from the host's own fstab). A template user who is
already an account of the host is a warning. A step without a template writes the seed bytes of the goldens. vm clone takes
--template NAME as the short form of --set cloudinit=NAME. Runs on PostgreSQL too (dbfactory), apart from the CLI's.
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import json
import os
import re
import shlex
import subprocess
import unittest
from pathlib import Path

import yaml

try:
    import test_cloudinit_goldens as g
    import test_cloudinit_vmcreate as tv
    import test_vm
except ImportError:      # run as tests.test_x from the project folder
    from tests import test_cloudinit_goldens as g
    from tests import test_cloudinit_vmcreate as tv
    from tests import test_vm
from storageforge_index import changes, cloudinit, cloudinit_store as store, secretstore, steps_osinstall as so, steps_vm

WEB = {'note': 'web servers', 'packages': ['nginx'],
       'users': [{'name': 'deploy', 'groups': ['adm'], 'ssh_keys': [{'vault_key': 'deploy-key'}]}],
       'params': [{'name': 'media', 'kind': 'path', 'default': '/media/store'}],
       'mounts': [{'device': 'LABEL=media', 'path': '{media}', 'fs': 'ext4'}]}
PUB = ' '.join(tv.OTHER.split()[:2])
ACCOUNTS = 'u\tdeploy\t1001\t1001\t/home/deploy\t/bin/bash\nu\tgabe\t1000\t1000\t/home/gabe\t/bin/bash\n'


def install(**p) -> dict:
    return g.os_task('same', 'mount', 'same') | {'params': {**g.os_task('same', 'mount', 'same')['params'], **p}}


def templ(**p) -> dict:
    return install(**{'cloudinit': 'web-base', **p})


class Base(g.Golden):
    def setUp(self):
        super().setUp()
        inv = {'configs': {'files': {'/etc/fstab': g.FSTAB}}, 'accounts': ACCOUNTS}
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('nas', 'nas', 'scan', :i)", {'i': json.dumps(inv)})
        tv.vault_key(self.conn, 'deploy-key', tv.OTHER)
        store.save(self.conn, 'web-base', WEB, 'ann')

    def saved(self, *tasks) -> dict:
        self.n = getattr(self, 'n', 0) + 1
        return changes.get_plan(self.conn, changes.save_plan(self.conn, {'name': f'os test {self.n}', 'tasks': list(tasks)}, 'ann'))

    def words(self, plan) -> list[str]:
        return g.run_words(self.conn, plan['tasks'][0])

    def items(self, *tasks):
        body = changes.normalize(changes.prepare(self.conn, {'name': 'os test', 'tasks': list(tasks)}))
        return [(it['level'], it['text']) for it in changes.check(self.conn, body)['tasks'][0]['items']]


class Fields(Base):
    def test_the_fields_are_added_and_are_no_words_of_the_function(self):
        f = {x['name']: x for x in changes.TYPES['os-install']['fields']}
        self.assertTrue(f['cloudinit']['added'] and f['cloudinit_values']['added'])
        self.assertEqual((f['cloudinit']['kind'], f['cloudinit_values']['kind']), ('cloudinit', 'tvalues'))
        self.assertNotIn('cloudinit', so.INSTALL_ARGS)
        self.assertNotIn('cloudinit_values', so.INSTALL_ARGS)

    def test_the_save_pins_the_template(self):
        self.assertIn('os-install', store.STEPS)
        p = self.saved(templ())['tasks'][0]['params']
        self.assertRegex(p['cloudinit'], r'^web-base@1:[0-9a-f]{64}$')

    def test_a_step_without_a_template_keeps_its_hash_and_its_two_words(self):
        plain = self.saved(install())
        bare = {'tasks': [{**plain['tasks'][0], 'params': {k: v for k, v in plain['tasks'][0]['params'].items() if k not in ('cloudinit', 'cloudinit_values')}}]}
        self.assertEqual(changes.plan_hash(plain), changes.plan_hash(bare))
        self.assertEqual(len(self.words(plain)), len(so.INSTALL_ARGS) + 2)

    def test_the_os_install_is_a_system_a_template_fits_with_its_secrets(self):
        fit = {x['step']: x for x in store.fits(cloudinit.check(WEB)[0])}
        self.assertEqual(fit['os-install'], {'system': 'OS install', 'step': 'os-install', 'ok': True, 'reason': ''})
        secret = cloudinit.check({'users': [{'name': 'ops', 'sudo': 'password', 'password_secret': 'ops-pw'}]})[0]
        self.assertTrue({x['step']: x for x in store.fits(secret)}['os-install']['ok'], 'the seed is root\'s alone in the new root')

    def test_its_template_secrets_are_handed_to_the_delivery(self):
        store.save(self.conn, 'with-pw', {'users': [{'name': 'ops', 'sudo': 'password', 'password_secret': 'ops-pw'}]}, 'ann')
        t = self.saved(install(cloudinit='with-pw'))['tasks'][0]
        self.assertEqual(changes.SECRETS_OF['os-install'](self.conn, t), [('ops-pw', 'pwhash')])
        self.assertEqual(changes.SECRETS_OF['os-install'](self.conn, self.saved(install())['tasks'][0]), [])


class Script(Base):
    def test_the_rendered_files_the_label_and_the_mount_points_come_as_words(self):
        plan = self.saved(templ())
        words = self.words(plan)
        n = len(so.INSTALL_ARGS)
        self.assertEqual(len(words), n + 5)
        p = plan['tasks'][0]['params']
        r = cloudinit.render(store.load(self.conn, 'web-base', 1), {**p, 'values': {}, 'keys': {'deploy-key': PUB}}, 'os-install')
        self.assertEqual(base64.b64decode(words[n]), r.files['user-data'])
        self.assertEqual(base64.b64decode(words[n + 1]), r.files['network-config'])
        self.assertEqual(r.files['network-config'], b'@@SF:os-network@@\n', 'network same: the copied network, as without a template')
        self.assertRegex(words[n + 2], r'^web-base v1, \d+\.\d KiB$')
        self.assertEqual(words[n + 3], '', 'no vault secret')
        self.assertEqual(base64.b64decode(words[n + 4]), b'/media/store\n', 'the template\'s mount points, for the host to compare')
        self.assertIn('os-mounts-more', r.slots)

    def test_a_name_that_was_never_pinned_never_reaches_a_host(self):
        with self.assertRaisesRegex(ValueError, 'save the plan to pin web-base'):
            changes.script(self.conn, {'name': 'x', 'tasks': [templ()]})

    def test_the_report_looks_at_the_files_with_the_host_facts_left_empty(self):
        """CT-12's host half: before anything is made, report mode sums the files and gives them to the host's cloud-init schema, with
        every slot of the host's own facts left empty (sf_ci_schema is tried in test_cloudinit). The partitioning around it is the lab's."""
        text = so.bash()
        fn = text[text.index('t_os_install() {'):]
        fn = fn[:fn.index('\n}\n')]
        call = '((APPLY)) || sf_ci_schema "user-data=$userdata" "network-config=$netconf" -- os-hostkeys= os-mounts= os-mounts-more= os-network='
        self.assertIn(call, fn)
        self.assertLess(fn.index(call), fn.index('act "install $name on $disk"'))
        documented = set(re.findall(r'^    (os-[a-z-]+) ', cloudinit.__doc__.split('Slots.')[1], re.M))
        self.assertEqual(documented, {'os-hostkeys', 'os-mounts', 'os-mounts-more', 'os-network'})
        self.assertEqual({w.rstrip('=') for w in call.split(' -- ')[1].split()}, documented)

    def test_a_template_network_over_a_copied_one_is_refused(self):
        store.save(self.conn, 'dhcp', {'network': {'mode': 'dhcp'}}, 'ann')
        for net in ('same', 'fixed'):
            with self.subTest(net):
                plan = self.saved(install(cloudinit='dhcp', network=net))
                with self.assertRaisesRegex(ValueError, 'would replace the one copied from this host'):
                    changes.script(self.conn, plan)
        words = self.words(self.saved(install(cloudinit='dhcp', network='dhcp')))
        self.assertIn(b'"dhcp4": true', base64.b64decode(words[len(so.INSTALL_ARGS) + 1]))

    def test_no_template_byte_is_bash_text(self):
        canary = '$(touch${IFS}/tmp/CANARY)`id`"q;x'
        store.save(self.conn, 'hostile', {'write_files': [{'path': '/etc/sf-canary', 'content': canary + "'\n"}], 'runcmd': [['sh', '-c', canary]],
                                          'mounts': [{'device': 'LABEL=x', 'path': '/srv/sf-canary', 'fs': 'ext4'}]}, 'ann')
        plan = self.saved(install(cloudinit='hostile'))
        text = changes.script(self.conn, plan)
        self.assertNotIn('CANARY', text)
        self.assertNotIn('sf-canary', text)
        path = Path(self.tmp) / 'c.sh'
        path.write_text(text)
        self.assertEqual(subprocess.run(['bash', '-n', str(path)]).returncode, 0)
        self.assertNotIn('sf-canary', changes.ansible(self.conn, plan))

    def ansible_cmd(self, plan) -> str:
        class Loader(yaml.SafeLoader):
            pass
        Loader.add_constructor('!unsafe', lambda loader, node: loader.construct_scalar(node))
        doc = yaml.load(changes.ansible(self.conn, plan), Loader)
        return next(t['ansible.builtin.shell']['cmd'] for play in doc for t in play['tasks'] if 'ansible.builtin.shell' in t)

    def test_the_ansible_task_carries_the_words_and_what_t_os_install_calls(self):
        plan = self.saved(templ())
        cmd = self.ansible_cmd(plan)
        self.assertEqual(shlex.split(cmd[cmd.rindex('\nt_os_install ') + 1:].strip())[1:], self.words(plan))
        for fn in ('t_os_install', 'sf_os_mounts', 'sf_os_network', 'sf_vm_image', 'sf_vm_fetch', 'sf_ci_put', 'sf_ci_fill', 'sf_ci_randhash'):
            self.assertRegex(cmd, rf'(?m)^{fn}\(\) \{{', fn)
        self.assertNotRegex(cmd, r'(?m)^t_vm_create\(\) \{', 'with a template the task carries only what t_os_install calls')
        self.assertEqual(subprocess.run(['bash', '-n'], input=cmd, text=True).returncode, 0)

    def test_the_ansible_task_without_a_template_is_as_before(self):
        plan = self.saved(install())
        cmd = self.ansible_cmd(plan)
        self.assertRegex(cmd, r'(?m)^t_vm_create\(\) \{')
        self.assertTrue(cmd.endswith(steps_vm.bash() + so.bash() + '\nt_os_install ' + ' '.join(shlex.quote(w) for w in self.words(plan)) + '\n'))

    def test_the_largest_template_gives_an_ansible_command_under_120_kib(self):
        """Ansible runs the task as bash -c CMD, one argv string, which the kernel caps at 128 KiB (MAX_ARG_STRLEN). The install function
        is larger than vm-create's, so an OS install takes a smaller template (cloudinit.MAX_RENDERED_OS_INSTALL)."""
        body = {'runcmd': [[f'c{i}'] + ['a'] * 63 for i in range(32)], 'bootcmd': [[f'b{i}'] + ['a'] * 63 for i in range(32)],
                'packages': [f'p{i}' for i in range(200)], 'write_files': []}
        vm = {**install()['params'], 'network': 'same'}
        size = 16 * 1024
        while True:     # files until the rendered files are as large as the limit allows
            trial = {**body, 'write_files': body['write_files'] + [{'path': f'/etc/f{len(body["write_files"])}', 'content': 'x' * size}]}
            try:
                cloudinit.render(cloudinit.check(trial)[0], vm, 'os-install')
                body = trial
            except ValueError:
                if size < 64:
                    break
                size //= 2
        r = cloudinit.render(cloudinit.check(body)[0], vm, 'os-install')
        self.assertGreater(len(r.files['user-data']) + len(r.files['network-config']), cloudinit.MAX_RENDERED_OS_INSTALL - 256)
        with self.assertRaisesRegex(ValueError, 'over 56 KiB for an OS install'):
            cloudinit.render(cloudinit.check({**body, 'write_files': body['write_files'] + [{'path': '/etc/more', 'content': 'x' * 512}]})[0], vm, 'os-install')
        store.save(self.conn, 'largest', body, 'ann')
        cmd = self.ansible_cmd(self.saved(install(cloudinit='largest')))
        self.assertLess(len(cmd.encode()), 120 * 1024)


class Check(Base):
    def test_what_the_check_says_of_a_good_template(self):
        got = self.items(templ(carry='none'))
        self.assertNotIn('crit', [lv for lv, _ in got], got)
        self.assertIn(('ok', 'first boot from web-base v1: 1 user, 1 package, 0 files'), got)
        self.assertIn(('note', 'the login account comes from this step (gabe); web-base adds 1 more'), got)

    def test_a_template_network_over_a_copied_one_is_a_crit(self):
        store.save(self.conn, 'dhcp', {'network': {'mode': 'dhcp'}}, 'ann')
        for net in ('same', 'fixed'):
            with self.subTest(net):
                got = self.items(install(cloudinit='dhcp', network=net))
                self.assertTrue(any(lv == 'crit' and 'would replace the one copied from this host' in t and 'choose network dhcp' in t for lv, t in got), got)
        self.assertNotIn('crit', [lv for lv, _ in self.items(install(cloudinit='dhcp', network='dhcp'))])

    def test_a_template_user_the_host_has_is_a_warning(self):
        got = self.items(templ())
        self.assertIn(('warn', 'user deploy is in web-base v1 and already an account of nas (uid 1001): the new system makes its own deploy, '
                               'whose uid may differ, so what deploy owns on the data filesystems carried over may show another owner there'), got)
        got = self.items(templ(carry='none'))
        self.assertIn(('warn', 'user deploy is in web-base v1 and already an account of nas (uid 1001): the new system makes its own deploy, '
                               'whose uid may differ'), got)

    def test_a_mount_point_the_host_carries_is_a_crit(self):
        got = self.items(templ(cloudinit_values='media=%2Fsrv%2Ftank'))
        self.assertTrue(any(lv == 'crit' and '/srv/tank is a mount point of the template and one this step carries from the host' in t for lv, t in got), got)
        self.assertNotIn('crit', [lv for lv, _ in self.items(templ(cloudinit_values='media=%2Fsrv%2Ftank', carry='none'))])
        self.assertNotIn('crit', [lv for lv, _ in self.items(templ())])

    def test_a_step_without_a_template_reads_no_database(self):
        out = []
        so._check_install(None, None, {'name': 'nas'}, {'name': 'x', 'image': 'fedora44', 'user': 'gabe', 'host_keys': 'same'}, lambda lv, t: out.append(lv))
        self.assertEqual(out, ['note', 'note', 'note', 'note'])


class Seed(Base):
    """t_os_install's first-boot part with a template, run as the goldens run it: the NoCloud folder, its files and their modes."""

    def run_seed(self, task, secrets_dir: Path | None = None, fstab: str = g.FSTAB):
        p = task['params']
        root = Path(self.tmp) / f'run{len(list(Path(self.tmp).glob("run*")))}'
        b = self.bin_dir(root)
        keys = root / 'keys'
        keys.mkdir()
        for t in ('ed25519',):
            (keys / f'ssh_host_{t}_key').write_text('-----BEGIN OPENSSH PRIVATE KEY-----\nstand-in\n-----END OPENSSH PRIVATE KEY-----\n')
            (keys / f'ssh_host_{t}_key.pub').write_text(f'ssh-{t} AAAAstandin root@nas\n')
        (root / 'fstab').write_text(fstab)
        seed = root / 'new-root' / 'var' / 'lib' / 'cloud' / 'seed' / 'nocloud'
        words = g.run_words(self.conn, task)
        script = g.OS_PRELUDE + so.bash() + g.OS_NETWORK + g.seed_part() + 'umask 022\nsf_seed_part ' + ' '.join(shlex.quote(w) for w in words) + '\n'
        env = {**os.environ, 'PATH': f'{b}:{os.environ["PATH"]}', 'SF_FSTAB': str(root / 'fstab'), 'SF_SEED': str(seed), 'SF_HOSTKEYS': str(keys)}
        if secrets_dir is not None:
            env['SF_SECRET_DIR'] = str(secrets_dir)
        r = subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=60, env=env)
        # a conflict unmounts the new root, which the harness never mounted: umount and rmdir say so on stderr
        self.assertEqual((r.returncode, r.stderr if 'conflict:' not in r.stdout else ''), (0, ''), r.stdout)
        files = {f.name: f.read_bytes() for f in sorted(seed.iterdir())} if seed.is_dir() else {}
        modes = {f.name: f.stat().st_mode & 0o7777 for f in [seed, *sorted(seed.iterdir())]} if seed.is_dir() else {}
        return r, files, modes

    def test_the_folder_holds_the_template_beside_the_host_facts(self):
        r, files, modes = self.run_seed(self.saved(templ())['tasks'][0])
        self.assertEqual(sorted(files), ['meta-data', 'network-config', 'user-data'])
        self.assertEqual((modes['nocloud'], modes['user-data']), (0o700, 0o600))
        self.assertEqual(files['meta-data'].decode(), f'instance-id: nas-fedora-{g.EPOCH}\nlocal-hostname: nas-fedora\n')
        doc = yaml.safe_load(files['user-data'].decode())
        self.assertEqual([u['name'] for u in doc['users']], ['gabe', 'deploy'], 'the login first')
        self.assertTrue(doc['users'][0]['lock_passwd'], 'the login is locked, as without a template')
        self.assertRegex(doc['users'][1]['hashed_passwd'], r'^\$6\$[A-Za-z0-9./]{16}\$[A-Za-z0-9./]{86}$')
        self.assertEqual(doc['packages'], ['nginx'])
        self.assertEqual(doc['growpart'], {'mode': 'off'})
        self.assertEqual(doc['ssh_keys'], {'ed25519_private': '-----BEGIN OPENSSH PRIVATE KEY-----\nstand-in\n-----END OPENSSH PRIVATE KEY-----\n',
                                           'ed25519_public': 'ssh-ed25519 AAAAstandin root@nas\n'})
        self.assertEqual(doc['mounts'], [['LABEL=media', '/media/store', 'ext4', 'defaults,nofail'],
                                         ['UUID=3333-home', '/home', 'ext4', 'defaults,noatime,nofail', '0', '2'],
                                         ['LABEL=tank', '/srv/tank', 'xfs', 'defaults,nofail', '0', '2']], 'the template\'s mounts, then the carried ones')
        self.assertEqual(files['network-config'], (g.GOLDEN / 'os-install' / 'same-mount-same' / 'network-config').read_bytes(), 'the copied network')

    def test_with_no_data_filesystem_to_carry_the_template_mounts_stand_alone(self):
        _, files, _ = self.run_seed(self.saved(templ())['tasks'][0], fstab='# nothing to carry\nUUID=1111-root / ext4 defaults 0 1\n')
        self.assertEqual(yaml.safe_load(files['user-data'].decode())['mounts'], [['LABEL=media', '/media/store', 'ext4', 'defaults,nofail']])

    def test_a_template_password_is_filled_from_the_vault_secret(self):
        store.save(self.conn, 'with-pw', {'users': [{'name': 'ops', 'sudo': 'password', 'password_secret': 'ops-pw'}]}, 'ann')
        task = self.saved(install(cloudinit='with-pw'))['tasks'][0]
        d = Path(self.tmp) / 'secrets'
        d.mkdir(mode=0o700)
        h = secretstore.sha512_crypt('correct horse')
        (d / '.crypt.ops-pw').write_text(h + '\n')
        r, files, _ = self.run_seed(task, d)
        self.assertEqual(yaml.safe_load(files['user-data'].decode())['users'][1]['hashed_passwd'], h)
        self.assertNotIn(h, r.stdout)
        empty = Path(self.tmp) / 'empty'
        empty.mkdir()
        r, files, _ = self.run_seed(task, empty)
        self.assertIn('conflict: vault secret ops-pw is not on this host', r.stdout)
        self.assertIn('vault send-secret ops-pw --host HOST --step os-install', r.stdout)
        self.assertNotIn('user-data', files)

    def test_a_mount_point_the_host_carries_is_found_on_the_host(self):
        def clash(points: bytes, fstab: str = g.FSTAB) -> str:
            f = Path(self.tmp) / 'fstab-clash'
            f.write_text(fstab)
            r = subprocess.run(['bash', '-c', g.OS_PRELUDE + so.bash() + f'sf_os_ci_clash {shlex.quote(base64.b64encode(points).decode())}\n'],
                               capture_output=True, text=True, timeout=30, env={**os.environ, 'SF_FSTAB': str(f)})
            self.assertEqual(r.stderr, '')
            return r.stdout
        self.assertEqual(clash(b'/srv/tank\n/media/store\n'), '/srv/tank\n')
        self.assertEqual(clash(b'/media/store\n'), '')
        self.assertEqual(clash(b'/srv\n'), '', 'a folder above a carried mount is not the same mount point')
        text = so.bash()
        start = text.index('t_os_install() {')
        self.assertLess(text.index('sf_os_ci_clash', start), text.index('act "install $name on $disk"', start), 'looked at before anything is written')

    def test_login_only_still_writes_the_golden_folder(self):
        _, files, _ = self.run_seed(self.saved(install(network='fixed'))['tasks'][0])
        golden = g.GOLDEN / 'os-install' / 'same-mount-fixed'
        self.assertEqual(files['network-config'], (golden / 'network-config').read_bytes())
        self.assertEqual(files['meta-data'], (golden / 'meta-data').read_bytes())


class Clone(test_vm.Clone):
    """vm clone --template NAME: host migration's first boot is a vm-create step, and --template is the short form of --set cloudinit=."""

    def test_clone_takes_a_template_by_its_short_form(self):
        tv.vault_key(self.conn, 'deploy-key', tv.OTHER)
        store.save(self.conn, 'web-base', tv.WEB, 'ann')
        rc, out = self.cli('clone', 'web-01', '--host', 'kvm', '--key', 'fleet', '--test', '--template', 'web-base', '--set', f'cloudinit_values={tv.VALUES}')
        self.assertEqual(rc, 0, out)
        vm_ = changes.get_plan(self.conn, changes.list_plans(self.conn)[0]['id'])['tasks'][0]['params']
        self.assertRegex(vm_['cloudinit'], r'^web-base@1:[0-9a-f]{64}$')
        self.assertIn('first boot from web-base v1', out)

    def test_a_template_given_twice_two_ways_is_refused(self):
        store.save(self.conn, 'web-base', {'packages': ['htop']}, 'ann')
        rc, out = self.cli('clone', 'web-01', '--host', 'kvm', '--key', 'fleet', '--template', 'web-base', '--set', 'cloudinit=other')
        self.assertEqual(rc, 1, out)
        self.assertIn('--template web-base and --set cloudinit=other name two templates', out)
        self.assertEqual(changes.list_plans(self.conn), [])
        rc, out = self.cli('clone', 'web-01', '--host', 'kvm', '--key', 'fleet', '--template', 'web-base', '--set', 'cloudinit=web-base')
        self.assertEqual(rc, 0, out)

    # the parent's own tests run in test_vm
    test_the_packages_step_compares_both_lists = test_specs_and_create_from_the_cli = test_clone_picks_the_image_and_points_at_the_clone_command = None


if __name__ == '__main__':
    unittest.main()
