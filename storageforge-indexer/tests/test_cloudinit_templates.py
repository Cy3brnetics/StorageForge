"""Cloud-init templates (design 2026-11-26-cloud-init-templates, CT-03): the body and its field checks, the parameters and their values,
the extra block with its refusals, the vendored known keys, and render with a template.

Pure functions: nothing here touches a database or a host, and nothing in the product calls them yet (CT-02 stores templates, CT-05
delivers them). The secrets a template names are tested in test_cloudinit_secrets (CT-04).
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import unittest

import yaml

from storageforge_index import cloudinit as ci
from storageforge_index import cloudinit_extra, cloudinit_keys

KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtleWtleWtleWtleQ me@laptop'
LAPTOP = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGxhcHRvcGxhcHRvcA laptop'
VM = {'name': 'web-01', 'user': 'admin', 'ssh_key': KEY, 'sudo': 'nopasswd', 'image': 'debian13', 'guest_agent': False}
OS = {'name': 'web-01', 'user': 'gabe', 'ssh_key': KEY, 'sudo': 'nopasswd', 'host_keys': 'same', 'carry': 'mount', 'network': 'dhcp'}


def ok(body, **kw):
    b, warns = ci.check(body, **kw)
    return b


def refused(test, body, *words, **kw):
    with test.assertRaises(ci.TemplateError) as e:
        ci.check(body, **kw)
    text = ' | '.join(e.exception.problems)
    for w in words:
        test.assertIn(w, text)
    return text


def ud(r) -> dict:
    head, _, rest = r.files['user-data'].decode().partition('\n')
    assert head == '#cloud-config', head
    return yaml.safe_load(rest)


class Body(unittest.TestCase):
    def test_an_empty_body_is_a_template_with_every_default(self):
        b = ok({})
        self.assertEqual(b['hostname'], '{name}')
        self.assertEqual((b['package_update'], b['package_upgrade'], b['growpart']), (True, False, True))
        self.assertEqual(b['network'], {'mode': 'image', 'interfaces': []})
        self.assertEqual(b['power_state']['mode'], 'none')
        self.assertEqual(b['schema'], 1)
        self.assertEqual(ok(b), b, 'the canonical body reads back as itself')

    def test_an_unknown_field_or_schema_is_refused(self):
        refused(self, {'colour': 'red'}, 'colour is not a field of a template')
        refused(self, {'schema': 2}, 'schema 2')
        refused(self, [], 'object')

    def test_the_canonical_form_sorts_keys(self):
        b = ok({'note': 'x'})
        self.assertEqual(ci.canonical(b), json.dumps(b, sort_keys=True, ensure_ascii=False, separators=(',', ':')))

    def test_limits(self):
        refused(self, {'users': [{'name': f'u{i}'} for i in range(17)]}, 'Users: at most 16')
        refused(self, {'packages': [f'p{i}' for i in range(201)]}, 'at most 200')
        refused(self, {'ntp_servers': [f'n{i}.example' for i in range(9)]}, 'at most 8')
        refused(self, {'write_files': [{'path': f'/f{i}'} for i in range(33)]}, 'at most 32')
        refused(self, {'runcmd': [['true']] * 33}, 'at most 32')
        refused(self, {'runcmd': [['echo'] + ['x'] * 64]}, 'at most 64 words')
        refused(self, {'runcmd': [['echo', 'x' * 1025]]}, 'at most 1024')
        refused(self, {'mounts': [{'device': 'UUID=a', 'path': f'/m{i}'} for i in range(17)]}, 'at most 16')
        refused(self, {'params': [{'name': f'p{i}'} for i in range(17)]}, 'at most 16')
        refused(self, {'note': 'x' * 201}, 'Note: at most 200')
        refused(self, {'write_files': [{'path': '/big', 'content': 'x' * (16 * 1024 + 1)}]}, 'over 16 KiB')
        refused(self, {'users': [{'name': 'a', 'groups': [f'g{i}' for i in range(17)]}]}, 'at most 16')
        refused(self, {'users': [{'name': 'a', 'ssh_keys': [{'pubkey': KEY}] * 9}]}, 'at most 8')

    def test_the_whole_body_is_at_most_64_kib(self):
        files = [{'path': f'/srv/f{i}', 'content': 'x' * 16000} for i in range(5)]
        refused(self, {'write_files': files}, 'over 64 KiB')


class Fields(unittest.TestCase):
    def test_host_name(self):
        self.assertEqual(ok({'hostname': '{name}-app'})['hostname'], '{name}-app')
        for bad in ('root@web-01', '[::1]', 'web_01', '-web', 'a..b'):
            refused(self, {'hostname': bad}, 'Host name')

    def test_a_python_attribute_in_the_host_name_is_refused_and_never_evaluated(self):
        refused(self, {'hostname': '{name.__class__}'}, 'Host name', 'is not a host name')
        refused(self, {'hostname': '{name}.{name.__class__}'}, 'Host name', 'braces')
        refused(self, {'hostname': '{name.__class__.__init__.__globals__}'}, 'Host name')
        refused(self, {'hostname': '{0}'}, 'Host name')

    def test_domain_in_the_host_name_needs_a_default_or_to_be_required(self):
        refused(self, {'hostname': '{name}.{domain}'}, 'needs domain')
        ok({'hostname': '{name}.{domain}', 'params': [{'name': 'domain', 'kind': 'hostname', 'default': 'lab.example'}]})
        ok({'hostname': '{name}.{domain}', 'params': [{'name': 'domain', 'kind': 'hostname', 'required': True}]})

    def test_users(self):
        u = ok({'users': [{'name': 'deploy', 'groups': ['adm', 'adm', 'docker'], 'shell': '/bin/bash', 'sudo': 'nopasswd',
                           'ssh_keys': [{'pubkey': KEY}, {'vault_key': 'laptop'}]}]})['users'][0]
        self.assertEqual(u['groups'], ['adm', 'docker'])
        refused(self, {'users': [{'name': 'deploy'}, {'name': 'deploy'}]}, 'Users: deploy is listed twice')
        refused(self, {'users': [{'name': '1000'}]}, 'not a user name')
        refused(self, {'users': [{'name': 'a', 'groups': ['1000']}]}, 'not a group name')
        refused(self, {'users': [{'name': 'a', 'shell': '/usr/bin/fish'}]}, 'shell')
        refused(self, {'users': [{'name': 'a', 'sudo': 'all'}]}, 'sudo is none, nopasswd or password')
        refused(self, {'users': [{'name': 'a', 'ssh_keys': [{'pubkey': 'not a key'}]}]}, 'not an SSH public key')
        refused(self, {'users': [{'name': 'a', 'ssh_keys': [{'pubkey': KEY, 'vault_key': 'x'}]}]}, 'a vault key by name')
        refused(self, {'users': [{'name': 'a', 'gecos': 'line\nbreak'}]}, 'no line break')

    def test_admin_is_a_warning_at_save(self):
        b, warns = ci.check({'users': [{'name': 'admin'}]})
        self.assertIn('Users: admin is the login account of the VM steps: give this user another name', warns)

    def test_a_vault_key_that_is_not_in_the_vault_is_a_warning_at_save(self):
        body = {'users': [{'name': 'a', 'ssh_keys': [{'vault_key': 'gone'}]}]}
        self.assertEqual(ci.check(body)[1], [], 'without the list of keys nothing is said')
        self.assertTrue(any('vault key gone is not in the vault' in w for w in ci.check(body, vault_keys={'laptop'})[1]))

    def test_packages_time_and_ntp(self):
        refused(self, {'packages': ['nginx; rm -rf /']}, 'not a package name')
        refused(self, {'timezone': 'Europe/Berlin; x'}, 'Time zone')
        refused(self, {'locale': 'en GB'}, 'Locale')
        refused(self, {'ntp_servers': ['root@ntp.example']}, 'NTP servers')
        refused(self, {'package_update': 'yes'}, 'yes or no')
        b = ok({'packages': ['nginx', 'nginx', 'libc6:amd64'], 'timezone': 'Europe/Berlin', 'locale': 'en_GB.UTF-8', 'ntp_servers': ['[::1]']})
        self.assertEqual(b['packages'], ['nginx', 'libc6:amd64'])

    def test_files(self):
        f = ok({'write_files': [{'path': '/etc/motd', 'content': 'hello', 'mode': '644'}]})['write_files'][0]
        self.assertEqual((f['mode'], f['owner']), ('0644', 'root:root'))
        for p in ('/etc/shadow', '/etc/gshadow', '/etc/passwd', '/etc/sudoers', '/root/.ssh/authorized_keys', '/root/.ssh',
                  '/home/gabe/.ssh/authorized_keys', '/home/gabe/.ssh/authorized_keys2', '/var/lib/cloud/seed/x', '/etc/cloud/cloud.cfg.d/x',
                  '/etc/../etc/shadow', '//etc/shadow', '/etc/cloud/'):
            refused(self, {'write_files': [{'path': p}]}, 'the controller keeps that file')
        refused(self, {'write_files': [{'path': 'etc/motd'}]}, 'absolute path')
        refused(self, {'write_files': [{'path': '/a', 'owner': 'root'}]}, 'user:group')
        refused(self, {'write_files': [{'path': '/a', 'mode': '0999'}]}, 'octal')
        refused(self, {'write_files': [{'path': '/a'}, {'path': '/a'}]}, 'written twice')
        refused(self, {'write_files': [{'path': '/a', 'content': 'x\0y'}]}, 'NUL')

    def test_a_sudo_rule_readable_by_everyone_is_a_warning(self):
        b, warns = ci.check({'write_files': [{'path': '/etc/sudoers.d/90-x', 'content': 'x ALL=(ALL) ALL\n'}]})
        self.assertIn('Files, /etc/sudoers.d/90-x: mode 0644 lets everyone read a sudo rule; 0440 is what sudo wants', warns)

    def test_a_command_is_a_list_of_words(self):
        refused(self, {'runcmd': [['true'], 'apt-get install -y nginx']}, 'Commands, first boot, line 2: a command is a list of words, one per box')
        refused(self, {'bootcmd': [['apt-get install -y nginx']]}, 'Commands, every boot, line 1: a command is a list of words, one per box')
        refused(self, {'runcmd': [['echo', 'a\nb']]}, 'one line')
        refused(self, {'runcmd': [['', 'x']]}, 'the first word')
        refused(self, {'runcmd': [[]]}, 'list of words')
        self.assertEqual(ok({'runcmd': [['sh', '-c', 'echo "$HOME" > /x']]})['runcmd'], [['sh', '-c', 'echo "$HOME" > /x']])

    def test_mounts_and_swap(self):
        ok({'mounts': [{'device': 'UUID=abcd', 'path': '/data', 'fs': 'ext4'}], 'swap': {'size': '2G'}})
        refused(self, {'mounts': [{'device': 'UUID=a b', 'path': '/data'}]}, 'not a device')
        refused(self, {'mounts': [{'device': 'UUID=a', 'path': '/data', 'fs': 'reiser'}]}, 'not a filesystem')
        refused(self, {'mounts': [{'device': 'UUID=a', 'path': '/data', 'options': 'a b'}]}, 'mount options')
        refused(self, {'mounts': [{'path': '/data'}]}, 'needs its device')
        refused(self, {'swap': {'size': 'lots'}}, 'not a size')

    def test_network(self):
        b = ok({'network': {'mode': 'static', 'interfaces': [{'match': 'enp*', 'addresses': ['10.0.4.21/24', 'fd00::5/64'], 'gateway4': '10.0.4.1',
                                                                'gateway6': 'fd00::1', 'dns': ['1.1.1.1'], 'search': ['lab.example']}]}})
        self.assertEqual(b['network']['interfaces'][0]['match'], 'enp*')
        refused(self, {'network': {'mode': 'bridge'}}, 'Network')
        refused(self, {'network': {'mode': 'static', 'interfaces': [{'match': 'enp*', 'addresses': ['10.0.4.21']}]}}, 'prefix')
        refused(self, {'network': {'mode': 'static', 'interfaces': [{'match': 'enp*', 'addresses': ['10.0.4.21/24'], 'gateway4': 'fd00::1'}]}}, 'IPv4')
        refused(self, {'network': {'mode': 'static', 'interfaces': [{'match': 'e n', 'addresses': ['10.0.4.21/24']}]}}, 'match a card')
        refused(self, {'network': {'mode': 'static', 'interfaces': [{'match': 'enp*'}]}}, 'at least one address')
        refused(self, {'network': {'mode': 'static', 'interfaces': [{'match': 'en*', 'addresses': ['1.2.3.4/8'], 'dns': ['a', 'b', 'c', 'd']}]}}, 'at most 3')
        refused(self, {'network': {'mode': 'static', 'interfaces': [{'match': f'e{i}', 'addresses': ['1.2.3.4/8']} for i in range(5)]}}, 'at most 4')

    def test_power_state(self):
        self.assertEqual(ok({'power_state': {'mode': 'reboot', 'delay': 5}})['power_state'], {'mode': 'reboot', 'delay': 5, 'message': ''})
        refused(self, {'power_state': {'mode': 'halt'}}, 'When done')
        refused(self, {'power_state': {'mode': 'poweroff', 'delay': -1}}, 'minutes')

    def test_markers_are_refused_anywhere(self):
        for body in ({'note': 'x @@SF:stamp@@'}, {'runcmd': [['echo', '@@SF:b64:tskey@@']]}, {'write_files': [{'path': '/a', 'content': '@@ref x'}]},
                     {'extra': 'final_message: "@@SF:randhash:x@@"\n'}, {'users': [{'name': 'a', 'gecos': '@@ref y'}]}):
            refused(self, body, 'markers')


class Secrets(unittest.TestCase):
    def test_save_takes_a_password_and_a_secret_file_by_their_vault_names(self):
        self.assertEqual(ok({'users': [{'name': 'deploy', 'password_secret': 'web-admin-pw'}]})['users'][0]['password_secret'], 'web-admin-pw')
        self.assertEqual(ok({'write_files': [{'path': '/etc/x', 'content_secret': 'tok'}]})['write_files'][0]['content_secret'], 'tok')

    def test_sudo_with_a_password_needs_the_vault(self):
        refused(self, {'users': [{'name': 'deploy', 'sudo': 'password'}]}, 'password from the vault')


class Params(unittest.TestCase):
    NET = {'mode': 'static', 'interfaces': [{'match': 'enp*', 'addresses': ['{address}'], 'gateway4': '{gw}'}]}

    def test_an_undeclared_parameter_is_refused(self):
        refused(self, {'network': self.NET}, 'Parameters: address is used in Network > enp* but not declared. Declare address as a parameter?')

    def test_kinds_and_defaults(self):
        refused(self, {'params': [{'name': 'Address'}]}, 'not a parameter name')
        refused(self, {'params': [{'name': 'name'}]}, 'the VM\'s name')
        refused(self, {'params': [{'name': 'a'}, {'name': 'a'}]}, 'declared twice')
        refused(self, {'params': [{'name': 'a', 'kind': 'shell'}]}, 'kind')
        refused(self, {'params': [{'name': 'a', 'kind': 'cidr', 'default': '10.0.0.300/24'}]}, 'not a cidr')
        refused(self, {'params': [{'name': 'a', 'kind': 'choice'}]}, 'needs its options')
        refused(self, {'params': [{'name': 'a', 'kind': 'text', 'options': ['x']}]}, 'only a choice')
        ok({'params': [{'name': 'size', 'kind': 'choice', 'options': ['small', 'big'], 'default': 'small'}]})

    def body(self):
        return ok({'network': self.NET, 'params': [{'name': 'address', 'kind': 'cidr', 'required': True}, {'name': 'gw', 'kind': 'ip', 'default': '10.0.4.1'}],
                   'write_files': [{'path': '/etc/sf-{role}', 'content': 'name={name} role={role} shell=${role}\n'}],
                   'runcmd': [['echo', '{role}', '{name}']], 'extra': 'final_message: "{name} {role}"\n',
                   'mounts': [{'device': '{dev}', 'path': '/data'}]} | {'params': [
                       {'name': 'address', 'kind': 'cidr', 'required': True}, {'name': 'gw', 'kind': 'ip', 'default': '10.0.4.1'},
                       {'name': 'role', 'kind': 'label', 'default': 'web'}, {'name': 'dev', 'kind': 'text', 'default': 'UUID=abcd'}]})

    def test_values_fill_the_fields_and_never_a_command_or_the_extra_block(self):
        f = ci.fill_values(self.body(), 'web-01', {'address': '10.0.4.21/24'})
        self.assertEqual(f['network']['interfaces'][0]['addresses'], ['10.0.4.21/24'])
        self.assertEqual(f['network']['interfaces'][0]['gateway4'], '10.0.4.1')
        self.assertEqual(f['write_files'][0]['path'], '/etc/sf-web')
        self.assertEqual(f['write_files'][0]['content'], 'name=web-01 role=web shell=${role}\n', '${word} is a shell variable')
        self.assertEqual(f['runcmd'], [['echo', '{role}', '{name}']])
        self.assertEqual(f['extra'], 'final_message: "{name} {role}"\n')
        r = ci.render(self.body(), dict(VM, values={'address': '10.0.4.21/24'}), 'vm-create')
        d = ud(r)
        self.assertEqual(d['runcmd'], [['echo', '{role}', '{name}']])
        self.assertEqual(d['final_message'], '{name} {role}')

    def test_value_problems(self):
        b = self.body()
        for values, word in (({}, 'address is required and empty'), ({'address': '10.0.4.300/24'}, 'is not a cidr'),
                             ({'address': '10.0.4.2/24', 'colour': 'red'}, 'does not declare colour'),
                             ({'address': '10.0.4.2/24', 'name': 'x'}, 'the VM\'s name')):
            with self.subTest(values), self.assertRaises(ci.TemplateError) as e:
                ci.fill_values(b, 'web-01', values)
            self.assertIn(word, ' | '.join(e.exception.problems))

    def test_a_marker_in_a_text_value_is_a_crit(self):
        b = ok({'write_files': [{'path': '/etc/x', 'content': '{token}'}], 'params': [{'name': 'token', 'kind': 'text'}]})
        with self.assertRaisesRegex(ci.TemplateError, 'markers'):
            ci.fill_values(b, 'web-01', {'token': '@@SF:b64:x@@'})
        with self.assertRaisesRegex(ValueError, 'markers'):
            ci.render(b, dict(VM, values={'token': '@@SF:b64:x@@'}), 'vm-create')

    def test_a_path_value_the_save_would_refuse_is_a_crit(self):
        b = ok({'write_files': [{'path': '{where}', 'content': KEY}], 'params': [{'name': 'where', 'kind': 'path', 'default': '/etc/motd'}]})
        with self.assertRaisesRegex(ci.TemplateError, 'the controller keeps that file'):
            ci.fill_values(b, 'web-01', {'where': '/root/.ssh/authorized_keys'})
        with self.assertRaisesRegex(ValueError, 'the controller keeps that file'):
            ci.render(b, dict(VM, values={'where': '/root/.ssh/authorized_keys'}), 'vm-create')

    def test_a_mount_device_with_a_space_is_a_crit(self):
        b = ok({'mounts': [{'device': '{dev}', 'path': '/data'}], 'params': [{'name': 'dev', 'kind': 'text', 'default': 'UUID=a'}]})
        with self.assertRaisesRegex(ValueError, 'not a device'):
            ci.render(b, dict(VM, values={'dev': 'UUID=a b'}), 'vm-create')

    def test_a_host_name_value_is_checked_after_filling(self):
        b = ok({'hostname': '{name}.{domain}', 'params': [{'name': 'domain', 'kind': 'text', 'default': 'lab.example'}]})
        self.assertEqual(ud(ci.render(b, VM, 'vm-create'))['fqdn'], 'web-01.lab.example')
        with self.assertRaisesRegex(ValueError, 'Host name'):
            ci.render(b, dict(VM, values={'domain': 'a b'}), 'vm-create')


class Extra(unittest.TestCase):
    def load(self, text):
        return cloudinit_extra.load(text)

    def no(self, text, *words):
        with self.assertRaises(cloudinit_extra.ExtraError) as e:
            self.load(text)
        for w in words:
            self.assertIn(w, str(e.exception))
        return str(e.exception)

    def test_a_plain_block_loads_and_an_unknown_key_warns(self):
        doc, warns = self.load('#cloud-config\nsnap:\n  commands:\n    - [install, htop]\nsnapp: 1\n')
        self.assertEqual(doc['snap'], {'commands': [['install', 'htop']]})
        self.assertEqual(warns, ['extra: cloud-init would ignore snapp (did you mean snap?), unless the image has a newer cloud-init that knows it'])
        self.assertEqual(self.load(''), ({}, []))
        self.assertEqual(self.load('# only a comment\n'), ({}, []))

    def test_yaml_attacks_are_refused_with_the_reason(self):
        laughs = 'a: &a ["x","x"]\nb: &b [*a,*a]\nc: &c [*b,*b]\nd: [*c,*c]\n'
        self.no(laughs, 'anchor')
        self.no('a: *x\n', 'alias')
        self.no('final_message: !!python/object:os.system x\n', 'tag')
        self.no('final_message: !!binary aGVsbG8=\n', 'tag')
        self.no('final_message: !!str x\n', 'tag')
        self.no('final_message: !x y\n', 'tag')
        self.no('base: {a: 1}\nfinal_message:\n  <<: {b: 2}\n', 'merge key')
        self.no('final_message: a\nfinal_message: b\n', 'final_message is set twice')
        self.no('yes: 1\n', 'not read as text')
        self.no('1: x\n', 'not read as text')
        self.no('final_message: 1.5\n', 'float')
        self.no('final_message: 2026-11-27\n', 'timestamp')
        deep = 'rsyslog:\n' + ''.join('  ' * i + f'  k{i}:\n' for i in range(17)) + '  ' * 17 + '  v: 1\n'
        self.no(deep, 'deeper than 16')
        self.no('final_message: "' + 'x' * (33 * 1024) + '"\n', 'over 32 KiB')
        self.no('#include\nhttps://example.com/x\n', 'line 1')
        self.no('#!/bin/sh\nrm -rf /\n', 'line 1')
        self.no('#cloud-config-archive\n- type: text/x-shellscript\n', 'line 1')
        self.no('Content-Type: multipart/mixed; boundary="x"\n', 'line 1')
        self.no('## template: jinja\n#cloud-config\n', 'line 1')
        self.no('#cloud-config\nContent-Type: text/plain\n', 'MIME')
        self.no('final_message: "a\x00b"\n', 'NUL')
        self.no('- a\n- b\n', 'mapping')
        self.no('a: [\n', 'not YAML')

    def test_too_many_values(self):
        self.no('rsyslog: [' + ','.join(['1'] * 5001) + ']\n', 'more than 5000')

    def test_each_refusal_has_its_own_message(self):
        self.no('packages: [nginx]\n', 'extra: packages is a field of this template (Packages): put it there')
        self.no('mounts: []\n', '(Disks)')
        self.no('users: []\n', '(Users)')
        for k in ('disable_root', 'ssh_pwauth', 'ssh_deletekeys', 'ssh_keys', 'ssh_genkeytypes', 'chpasswd', 'merge_how', 'merge_type', 'user', 'system_info'):
            self.no(f'{k}: {{}}\n', f'extra: {k} would change the controller\'s login account')
        self.no('phone_home: {url: "http://x/"}\n', 'extra: phone_home makes the VM call an address at first boot', 'nothing on a host calls back')
        self.no('reporting: {}\n', 'extra: reporting makes the VM call')
        self.no('rh_subscription: {password: x}\n', 'rh_subscription.password sets a password')
        self.no('apt: {sources: {a: {token: x}}}\n', 'apt.sources.a.token')
        self.no('ubuntu_pro: {}\n', 'token')
        self.no('landscape: {}\n', 'token')
        for k in ('datasource', 'datasource_list', 'cloud_init_modules', 'cloud_config_modules', 'cloud_final_modules'):
            self.no(f'{k}: x\n', f'extra: {k} changes where cloud-init reads')
        for k in ('ansible', 'puppet', 'chef', 'salt_minion', 'mcollective'):
            self.no(f'{k}: {{}}\n', f'extra: {k} makes the VM pull its configuration')

    def test_a_template_refuses_what_the_block_refuses(self):
        refused(self, {'extra': 'phone_home: {}\n'}, 'phone_home')
        b, warns = ci.check({'extra': 'snapp: 1\n'})
        self.assertTrue(any('did you mean snap' in w for w in warns))


class KnownKeys(unittest.TestCase):
    def test_the_vendored_list_says_where_and_when_it_came_from(self):
        self.assertRegex(cloudinit_keys.FETCHED, r'^\d{4}-\d{2}-\d{2}$')
        self.assertTrue(cloudinit_keys.SOURCES and all(s.startswith('https://') for s in cloudinit_keys.SOURCES))
        for k in ('runcmd', 'write_files', 'snap', 'apt', 'phone_home', 'ca_certs'):
            self.assertIn(k, cloudinit_keys.KEYS)
        self.assertEqual(cloudinit_keys.keys_of({'properties': {'b': {}, 'a': {}}}), ['a', 'b'])

    def test_every_key_a_template_field_writes_is_known(self):
        r = ci.render(ok(FULL), dict(VM, values={'address': '10.0.4.21/24'}, keys={'laptop': LAPTOP}), 'vm-create')
        self.assertEqual([k for k in ud(r) if k not in cloudinit_keys.KEYS], [])


FULL = {'note': 'web', 'hostname': '{name}', 'users': [{'name': 'deploy', 'groups': ['adm'], 'sudo': 'nopasswd', 'ssh_keys': [{'vault_key': 'laptop'}]},
                                                    {'name': 'backup', 'ssh_keys': [{'vault_key': 'laptop'}]}],
        'packages': ['nginx', 'qemu-guest-agent'], 'timezone': 'UTC', 'locale': 'C.UTF-8', 'ntp_servers': ['pool.ntp.org'],
        'write_files': [{'path': '/etc/motd', 'content': 'hello\n'}], 'runcmd': [['systemctl', 'enable', 'nginx']], 'bootcmd': [['true']],
        'mounts': [{'device': 'UUID=abcd', 'path': '/data', 'fs': 'ext4'}], 'swap': {'size': '1G'}, 'power_state': {'mode': 'poweroff', 'delay': 2, 'message': 'done'},
        'network': {'mode': 'static', 'interfaces': [{'match': 'enp*', 'addresses': ['{address}'], 'gateway4': '10.0.4.1', 'dns': ['1.1.1.1']}]},
        'params': [{'name': 'address', 'kind': 'cidr', 'required': True}], 'extra': 'final_message: done\n'}


class Render(unittest.TestCase):
    def vm(self, **kw):
        return dict(VM, keys={'laptop': LAPTOP}) | kw

    def full(self, **kw):
        return self.vm(values={'address': '10.0.4.21/24'}, **kw)

    def test_a_template_renders_cloud_config_the_login_first(self):
        r = ci.render(ok(FULL), self.full(), 'vm-create')
        d = ud(r)
        self.assertEqual([u['name'] for u in d['users']], ['admin', 'deploy', 'backup'])
        self.assertEqual(list(d)[:5], ['hostname', 'manage_etc_hosts', 'ssh_pwauth', 'disable_root', 'users'])
        self.assertEqual(d['users'][1]['groups'], 'adm')
        self.assertEqual(d['users'][1]['ssh_authorized_keys'], [LAPTOP])
        self.assertEqual(d['ntp'], {'enabled': True, 'servers': ['pool.ntp.org']})
        self.assertEqual(d['write_files'], [{'path': '/etc/motd', 'content': 'hello\n', 'owner': 'root:root', 'permissions': '0644'}])
        self.assertEqual(d['power_state'], {'mode': 'poweroff', 'delay': '+2', 'message': 'done'})
        self.assertEqual(d['swap'], {'filename': '/swap.img', 'size': '1G'})
        self.assertEqual(d['growpart'], {'mode': 'auto'})
        self.assertEqual(d['final_message'], 'done')
        self.assertEqual(list(d)[-1], 'final_message', 'the extra block comes last')
        self.assertEqual(r.files['meta-data'], b'instance-id: sf-web-01-@@SF:stamp@@\nlocal-hostname: web-01\n')
        net = yaml.safe_load(r.files['network-config'])
        self.assertEqual(net, {'version': 2, 'ethernets': {'if0': {'match': {'name': 'enp*'}, 'addresses': ['10.0.4.21/24'], 'gateway4': '10.0.4.1',
                                                                    'nameservers': {'addresses': ['1.1.1.1']}}}})
        self.assertIsNone(r.files['vendor-data'])
        self.assertEqual(r.slots, ['randhash:admin', 'randhash:deploy', 'randhash:backup', 'stamp'])
        self.assertEqual(r.secrets, [])

    def test_rendering_is_deterministic(self):
        a, b = ci.render(ok(FULL), self.full(), 'vm-create'), ci.render(ok(FULL), self.full(), 'vm-create')
        self.assertEqual(a.files, b.files)
        self.assertEqual(a.sha256, b.sha256)

    def test_two_users_sharing_one_key_list_render_without_anchors(self):
        r = ci.render(ok(FULL), self.full(), 'vm-create')
        text = r.files['user-data'].decode()
        self.assertNotIn('&', text)
        self.assertNotIn('*id', text)
        d = ud(r)
        self.assertEqual(d['users'][1]['ssh_authorized_keys'], d['users'][2]['ssh_authorized_keys'])

    def test_a_vault_key_the_pin_did_not_give_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'vault key laptop'):
            ci.render(ok(FULL), self.full(keys={}), 'vm-create')

    def test_an_alpine_template_user_with_a_key_only_is_unlocked_with_a_slot(self):
        body = ok({'users': [{'name': 'deploy', 'ssh_keys': [{'pubkey': KEY}]}]})
        for target, vm in (('vm-create', self.vm(image='alpine324')), ('os-install', OS), ('incus', {'name': 'web-01'})):
            with self.subTest(target):
                u = [u for u in ud(ci.render(body, vm, target))['users'] if u['name'] == 'deploy'][0]
                self.assertIs(u['lock_passwd'], False)
                self.assertEqual(u['hashed_passwd'], '@@SF:randhash:deploy@@')

    def test_alpine_gets_sudo_for_a_template_user_with_sudo(self):
        body = ok({'users': [{'name': 'deploy', 'sudo': 'nopasswd'}]})
        self.assertEqual(ud(ci.render(body, self.vm(image='alpine324', sudo='none'), 'vm-create'))['packages'], ['sudo'])
        self.assertNotIn('packages', ud(ci.render(body, self.vm(sudo='none'), 'vm-create')))

    def test_packages_and_runcmd_merge_with_storageforges_own_first(self):
        body = ok({'packages': ['nginx', 'qemu-guest-agent', 'sudo'], 'runcmd': [['sh', '-c', ci.AGENT_START], ['true']]})
        d = ud(ci.render(body, self.vm(image='alpine324', guest_agent=True), 'vm-create'))
        self.assertEqual(d['packages'], ['sudo', 'qemu-guest-agent', 'nginx'])
        self.assertEqual(d['runcmd'], [['sh', '-c', ci.AGENT_START], ['true']])

    def test_the_login_and_a_template_user_of_one_name_is_a_crit(self):
        with self.assertRaisesRegex(ci.TemplateError, 'admin is the login account of this step'):
            ci.render(ok({'users': [{'name': 'admin'}]}), self.vm(), 'vm-create')

    def test_host_name(self):
        d = ud(ci.render(ok({'hostname': '{name}-app'}), self.vm(), 'vm-create'))
        self.assertEqual(d['hostname'], 'web-01-app')
        self.assertNotIn('fqdn', d)
        r = ci.render(ok({'hostname': '{name}-app'}), self.vm(), 'vm-create')
        self.assertIn(b'local-hostname: web-01\n', r.files['meta-data'], 'meta-data keeps the step\'s name')

    def test_os_install_keeps_growpart_off_with_a_note(self):
        r = ci.render(ok({}), OS, 'os-install')
        d = yaml.safe_load(ci.fill(r.files['user-data'], {'os-hostkeys': '', 'os-mounts': ''}).decode().partition('\n')[2])
        self.assertEqual(d['growpart'], {'mode': 'off'})
        self.assertEqual(r.notes, [('note', 'growpart of the template is left off: this system shares its disk')])
        self.assertEqual(ci.render(ok({'growpart': False}), OS, 'os-install').notes, [])
        self.assertEqual(d['users'][0], {'name': 'gabe', 'shell': '/bin/bash', 'lock_passwd': True, 'ssh_authorized_keys': [KEY], 'sudo': ci.SUDO})
        self.assertEqual(d['preserve_hostname'], False)
        self.assertEqual(r.files['meta-data'], b'instance-id: web-01-@@SF:stamp@@\nlocal-hostname: web-01\n')

    def test_os_install_mounts_join_the_carried_ones(self):
        body = ok({'mounts': [{'device': 'UUID=abcd', 'path': '/data', 'fs': 'ext4'}]})
        r = ci.render(body, OS, 'os-install')
        self.assertIn('os-mounts-more', r.slots)
        self.assertNotIn('os-mounts', r.slots, 'the carried mounts go into the template\'s list')

        def doc(more):
            return yaml.safe_load(ci.fill(r.files['user-data'], {'os-hostkeys': '', 'os-mounts-more': more}).decode().partition('\n')[2])
        self.assertEqual(doc('')['mounts'], [['UUID=abcd', '/data', 'ext4', 'defaults,nofail']])
        self.assertEqual(doc(', ["UUID=ef", "/srv", "xfs", "defaults,nofail"]')['mounts'],
                         [['UUID=abcd', '/data', 'ext4', 'defaults,nofail'], ['UUID=ef', '/srv', 'xfs', 'defaults,nofail']])
        # a template with no mounts keeps Login only's slot, which is the whole key or nothing
        r2 = ci.render(ok({}), OS, 'os-install')
        self.assertIn('os-mounts', r2.slots)
        d = yaml.safe_load(ci.fill(r2.files['user-data'], {'os-hostkeys': '', 'os-mounts': ', "mounts": [["UUID=ef", "/srv"]]'}).decode().partition('\n')[2])
        self.assertEqual(d['mounts'], [['UUID=ef', '/srv']])
        # with carry none, no slot
        r3 = ci.render(body, dict(OS, carry='none'), 'os-install')
        self.assertFalse({'os-mounts', 'os-mounts-more'} & set(r3.slots))

    def test_a_mount_point_the_step_carries_too_is_a_crit(self):
        body = ok({'mounts': [{'device': 'UUID=abcd', 'path': '/srv'}]})
        with self.assertRaisesRegex(ci.TemplateError, '/srv is a mount point of the template and one this step carries'):
            ci.render(body, dict(OS, carried_mounts=['/srv']), 'os-install')

    def test_os_install_refuses_a_template_network_over_a_copied_one(self):
        body = ok({'network': {'mode': 'dhcp'}})
        for net in ('same', 'fixed'):
            with self.assertRaisesRegex(ci.TemplateError, 'would replace the one copied from this host'):
                ci.render(body, dict(OS, network=net), 'os-install')
        self.assertIn(b'"dhcp4": true', ci.render(body, OS, 'os-install').files['network-config'])
        self.assertEqual(ci.render(ok({}), dict(OS, network='same'), 'os-install').files['network-config'], b'@@SF:os-network@@\n')
        self.assertIsNone(ci.render(ok({}), OS, 'os-install').files['network-config'])

    def test_incus_has_no_login_part(self):
        r = ci.render(ok({'users': [{'name': 'deploy'}], 'packages': ['htop']}), {'name': 'c1'}, 'incus')
        d = ud(r)
        self.assertEqual([u['name'] for u in d['users']], ['deploy'])
        self.assertNotIn('disable_root', d)
        self.assertIsNone(r.files['meta-data'])

    def test_the_terraform_flavour_is_vm_creates_document(self):
        self.assertEqual(ci.render(ok(FULL), self.full(), 'tf-libvirt').files, ci.render(ok(FULL), self.full(), 'vm-create').files)

    def test_the_truenas_flavour_is_vm_creates_document_without_the_guest_agent(self):
        """Every target renders a template since CT-09: TrueNAS takes vm-create's seed, written on the appliance (steps_truenas.py)."""
        self.assertEqual(ci.LATER, {})
        vm = dict(self.full(), guest_agent=False)
        self.assertEqual(ci.render(ok(FULL), vm, 'truenas').files, ci.render(ok(FULL), vm, 'vm-create').files)

    def test_login_only_is_unchanged(self):
        self.assertEqual(ci.render(None, VM, 'vm-create').files['user-data'][:30], b'#cloud-config\n{"hostname": "we')

    def test_rendered_files_are_at_most_64_kib(self):
        files = [{'path': f'/srv/f{i}', 'content': '{name}' * 266} for i in range(5)]
        body = ok({'write_files': files})
        with self.assertRaisesRegex(ValueError, 'over 64 KiB'):
            ci.render(body, dict(self.vm(), name='a' * 60), 'vm-create')

    def test_characters_yaml_refuses_are_escaped(self):
        """Found by test_props_cloudinit: YAML reads NEL (and LS, PS) inside a quoted string as a line break and folds it to a space."""
        body = ok({'write_files': [{'path': '/x', 'content': 'a\x7fb\x9fc\ufffed\U0001F600\u2028\x85\u2029'}], 'users': [{'name': 'zoe', 'gecos': 'Zoë Ünal'}]})
        d = ud(ci.render(body, self.vm(), 'vm-create'))
        self.assertEqual(d['write_files'][0]['content'], 'a\x7fb\x9fc\ufffed\U0001F600\u2028\x85\u2029')
        self.assertEqual(d['users'][1]['gecos'], 'Zoë Ünal')


if __name__ == '__main__':
    unittest.main()
