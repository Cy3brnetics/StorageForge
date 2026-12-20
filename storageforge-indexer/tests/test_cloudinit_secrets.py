"""Secrets in a cloud-init template (design 2026-11-26-cloud-init-templates, CT-04, a major checkpoint).

A template names a vault secret for a user's password or a file's contents and never holds a value. The renderer writes a slot in its
place (pwhash:NAME, b64:NAME) and says which secrets the files need and how (Rendered.secrets). changes.SECRETS_OF hands them to
secretstore.plan_secrets with their how, and stream() releases each for its host and step: a password is hashed in the controller with
sha512-crypt and only the hash is sent (as .crypt.NAME); a file secret is sent as itself. On the host the slot filler reads them from
/run/storageforge/secrets; a script run on its own finds the cleartext vault send-secret left and hashes it with openssl. Incus, Proxmox
(snippets until the lab shows who reads them, and its own options) and Xen Orchestra refuse a template with a secret; the Terraform
export leaves it out.

Above all, a secret's value is in no plan, script, playbook, export, preview, run output, command line or row of the database: each of
those is searched for a known value here. Runs on PostgreSQL too (dbfactory).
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
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml
from signin import sign_in

try:
    import test_cloudinit_goldens as g
    import test_vm
    from test_secretstore import SECRET, Db as VaultDb
except ImportError:      # run as tests.test_x from the project folder
    from tests import test_cloudinit_goldens as g
    from tests import test_vm
    from tests.test_secretstore import SECRET, Db as VaultDb
from storageforge_index import changes, cloudinit as ci, cloudinit_store as store, secretstore, server, steps_vm, users, vault

KEY = test_vm.KEY
VM = {'name': 'web-01', 'user': 'admin', 'ssh_key': KEY, 'sudo': 'nopasswd', 'image': 'debian13', 'guest_agent': False}
PWD = {'users': [{'name': 'deploy', 'sudo': 'password', 'password_secret': 'web-admin-pw'}]}
FILE = {'write_files': [{'path': '/etc/app/token', 'owner': 'root:root', 'mode': '0644', 'content_secret': 'app-token'}]}
BOTH = {'users': PWD['users'], 'write_files': FILE['write_files']}
CRYPT = r'^\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$'


def ud(r) -> dict:
    return yaml.safe_load(r.files['user-data'].decode())


def crypt_salt(h: str) -> str:
    return h.split('$')[2]


class Sha512Crypt(unittest.TestCase):
    """The controller hashes a password with sha512-crypt: Python has no crypt module from 3.13 and no dependency offers it."""

    # the test vectors of Ulrich Drepper's specification, "Unix crypt using SHA-256 and SHA-512"
    VECTORS = [
        ('$6$saltstring', 'Hello world!',
         '$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1'),
        ('$6$rounds=10000$saltstringsaltstring', 'Hello world!',
         '$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.'),
        ('$6$rounds=5000$toolongsaltstring', 'This is just a test',
         '$6$rounds=5000$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0'),
        ('$6$rounds=1400$anotherlongsaltstring', 'a very much longer text to encrypt.  This one even stretches over morethan one line.',
         '$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wPvMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1'),
        ('$6$rounds=77777$short', 'we have a short salt string but not a short password',
         '$6$rounds=77777$short$WuQyW2YR.hBNpjjRhpYD/ifIw05xdfeEyQoMxIXbkvr0gge1a1x3yRULJ5CCaUeOxFmtlcGZelFl5CxtgfiAc0'),
        ('$6$rounds=123456$asaltof16chars..', 'a short string',
         '$6$rounds=123456$asaltof16chars..$BtCwjqMJGx5hrJhZywWvt0RLE8uZ4oPwcelCjmw2kSYu.Ec6ycULevoBK25fs2xXgMNrCzIMVcgEJAstJeonj1'),
        ('$6$rounds=10$roundstoolow', 'the minimum number is still observed',
         '$6$rounds=1000$roundstoolow$kUMsbe306n21p9R.FRkW3IGn.S9NPN0x50YhH1xhLsPuWGsUSklZt58jaTfF4ZEQpyUNGc0dqbpBYYBaHHrsX.'),
    ]

    def test_the_vectors_of_the_specification(self):
        for setting, key, want in self.VECTORS:
            with self.subTest(setting):
                self.assertEqual(secretstore.sha512_crypt(key, setting=setting), want)

    def test_a_fresh_hash_has_a_salt_of_16_and_the_default_rounds(self):
        a, b = secretstore.sha512_crypt('pw'), secretstore.sha512_crypt('pw')
        self.assertNotEqual(a, b, 'a fresh salt each time')
        for h in (a, b):
            self.assertRegex(h, r'^\$6\$[./A-Za-z0-9]{16}\$[./A-Za-z0-9]{86}$')
            self.assertRegex(h, ci.CRYPT_HASH.pattern, 'the form the slot filler on the host accepts')
            self.assertEqual(secretstore.sha512_crypt('pw', setting=f'$6${crypt_salt(h)}'), h)

    @unittest.skipUnless(shutil.which('openssl'), 'no openssl here')
    def test_openssl_agrees(self):
        for pw in ('Hello world!', 'a:b+c=d@e%f-g_h.i,j', 'ünïcødé ok'):
            with self.subTest(pw):
                got = subprocess.run(['openssl', 'passwd', '-6', '-salt', 'abcdefgh12345678', '-stdin'], input=pw + '\n', text=True,
                                     capture_output=True, check=True).stdout.strip()
                self.assertEqual(secretstore.sha512_crypt(pw, setting='$6$abcdefgh12345678'), got)


class Template(unittest.TestCase):
    def test_a_password_renders_as_its_slot_and_is_listed_with_how(self):
        r = ci.render(ci.check(PWD)[0], VM, 'vm-create')
        u = ud(r)['users'][1]
        self.assertEqual(u['hashed_passwd'], '@@SF:pwhash:web-admin-pw@@')
        self.assertIs(u['lock_passwd'], False)
        self.assertEqual(u['sudo'], 'ALL=(ALL) ALL', 'sudo with the password the vault holds')
        self.assertEqual(r.secrets, [('web-admin-pw', 'pwhash')])
        self.assertIn('pwhash:web-admin-pw', r.slots)

    def test_a_secret_file_renders_as_base64_of_its_slot_with_mode_0600(self):
        r = ci.render(ci.check(FILE)[0], VM, 'vm-create')
        self.assertEqual(ud(r)['write_files'], [{'path': '/etc/app/token', 'content': '@@SF:b64:app-token@@', 'encoding': 'b64', 'owner': 'root:root',
                                                 'permissions': '0600'}])
        self.assertEqual(r.secrets, [('app-token', 'file')])

    def test_one_name_as_password_and_file_is_listed_twice(self):
        body = {'users': [{'name': 'deploy', 'password_secret': 'shared'}], 'write_files': [{'path': '/etc/x', 'content_secret': 'shared'}]}
        self.assertEqual(ci.render(ci.check(body)[0], VM, 'vm-create').secrets, [('shared', 'pwhash'), ('shared', 'file')])

    def test_os_install_takes_them_too(self):
        os_vm = {'name': 'web-01', 'user': 'gabe', 'ssh_key': KEY, 'sudo': 'nopasswd', 'host_keys': 'new', 'carry': 'none', 'network': 'dhcp'}
        r = ci.render(ci.check(BOTH)[0], os_vm, 'os-install')
        self.assertEqual(r.secrets, [('web-admin-pw', 'pwhash'), ('app-token', 'file')])

    def test_names_and_their_limits(self):
        ok = ci.check({'users': [{'name': 'deploy', 'password_secret': 'p' * 64}]})[0]
        self.assertEqual(ok['users'][0]['password_secret'], 'p' * 64)
        with self.assertRaises(ci.TemplateError) as e:
            ci.check({'users': [{'name': 'deploy', 'password_secret': 'p' * 65}]})
        self.assertIn('at most 64', str(e.exception))
        self.assertEqual(ci.check({'write_files': [{'path': '/x', 'content_secret': 'f' * 64}]})[0]['write_files'][0]['content_secret'], 'f' * 64)
        for bad in ({'users': [{'name': 'deploy', 'password_secret': '../x'}]}, {'write_files': [{'path': '/x', 'content_secret': 'a b'}]},
                    {'write_files': [{'path': '/x', 'content_secret': 'f' * 65}]}):
            with self.subTest(bad), self.assertRaisesRegex(ci.TemplateError, 'is not a vault secret name'):
                ci.check(bad)
        with self.assertRaisesRegex(ci.TemplateError, 'its text or a vault secret, not both'):
            ci.check({'write_files': [{'path': '/x', 'content': 'a', 'content_secret': 'tok'}]})

    def test_the_systems_that_refuse_a_secret_say_why(self):
        for target, why in (('incus', 'incus config show'), ('pve-snippet', 'the lab'), ('pve-native', '--cipassword'), ('xo', 'config-drive')):
            for body in (PWD, FILE):
                with self.subTest(target=target, body=body), self.assertRaises(ci.TemplateError) as e:
                    ci.render(ci.check(body)[0], VM, target)
                self.assertIn('refuses', str(e.exception))
                self.assertIn(why, str(e.exception))
        self.assertEqual(ci.secrets_refused(ci.check(PWD)[0], 'incus')[:1], ['the password of deploy is vault secret web-admin-pw'])
        self.assertEqual(ci.secrets_refused(ci.check(PWD)[0], 'vm-create'), [])
        self.assertEqual(ci.secrets_refused(ci.check({})[0], 'incus'), [])

    def test_the_terraform_export_leaves_them_out_and_says_so(self):
        r = ci.render(ci.check(BOTH)[0], VM, 'tf-libvirt')
        doc = ud(r)
        self.assertEqual(doc['users'][1]['hashed_passwd'], '@@SF:randhash:deploy@@', 'a password nobody knows')
        self.assertNotIn('write_files', doc)
        self.assertEqual(r.secrets, [])
        said = ' '.join(t for _, t in r.notes)
        self.assertIn('the password of deploy is vault secret web-admin-pw', said)
        self.assertIn('/etc/app/token', said)

    def test_every_export_leaves_them_out_and_says_so(self):
        """Incus and Proxmox refuse a secret in a step; their Terraform exports leave it out with a note, as libvirt's does (CT-10b)."""
        for target, login in (('tf-incus', None), ('tf-pve', 'admin')):
            with self.subTest(target):
                r = ci.render(ci.check(BOTH)[0], VM, target)
                doc = ud(r)
                self.assertEqual([u if isinstance(u, str) else u['name'] for u in doc['users']], ['default', 'deploy'] if login else ['deploy'])
                self.assertEqual(doc['users'][-1]['hashed_passwd'], '@@SF:randhash:deploy@@', 'a password nobody knows')
                self.assertNotIn('write_files', doc)
                self.assertEqual(r.secrets, [])
                said = ' '.join(t for _, t in r.notes)
                self.assertIn("the password of deploy is vault secret web-admin-pw: the controller's own run sets it, and this export leaves "
                              'the account with a password nobody knows', said)
                self.assertIn('the file /etc/app/token is vault secret app-token', said)
                self.assertNotIn('web-admin-pw', r.files['user-data'].decode())
        self.assertNotIn('tf-incus', ci.TARGETS, 'an export target is not offered as a preview of its own')

    def test_the_python_filler_takes_only_a_hash_in_its_form(self):
        h = secretstore.sha512_crypt('pw')
        self.assertEqual(ci.fill(b'x @@SF:pwhash:p@@', {'pwhash:p': h}), f'x {h}'.encode())
        with self.assertRaisesRegex(ValueError, 'not in its form'):
            ci.fill(b'@@SF:pwhash:p@@', {'pwhash:p': 'pw'})


SLOT_HARNESS = 'set -u\nconflict() { echo "conflict: $*"; }\n'


class SlotsInBash(unittest.TestCase):
    """sf_ci_fill's pwhash and b64 slots, with only the programs it starts on its PATH, each logging its command line."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-ci-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.secrets = self.tmp / 'secrets'
        self.secrets.mkdir(mode=0o700)
        self.log = self.tmp / 'argv.log'

    def path(self, openssl=True) -> str:
        b = self.tmp / ('bin' if openssl else 'bin-no-openssl')
        if not b.exists():
            b.mkdir()
            for name in ('base64', 'head', 'tr', 'cat', 'rm') + (('openssl',) if openssl else ()):
                real = shutil.which(name)
                (b / name).write_text(f'#!{shutil.which("bash")}\nprintf "%s\\n" "{name} $*" >>{shlex.quote(str(self.log))}\nexec {real} "$@"\n')
                (b / name).chmod(0o755)
        return str(b)

    def run_bash(self, body: str, openssl=True) -> subprocess.CompletedProcess:
        return subprocess.run([shutil.which('bash'), '-c', SLOT_HARNESS + ci.BASH + f'\numask 022\ncd {shlex.quote(str(self.tmp))}\n' + body],
                              capture_output=True, text=True, timeout=30, env={'PATH': self.path(openssl), 'SF_SECRET_DIR': str(self.secrets)})

    def put(self, data: bytes) -> str:
        return base64.b64encode(data).decode()

    def fill(self, data: bytes, openssl=True) -> subprocess.CompletedProcess:
        return self.run_bash(f'sf_ci_put f {self.put(data)} && sf_ci_fill f && echo done || conflict "$sf_ci_why"', openssl)

    def test_a_hash_from_the_controller_and_a_file_as_it_is_stored(self):
        h = secretstore.sha512_crypt('pw')
        (self.secrets / '.crypt.web-pw').write_text(h + '\n')
        (self.secrets / 'tok').write_text('x&y/z\\& tok=\n')          # as payload() delivers it: the value and a newline
        r = self.fill(b'a @@SF:pwhash:web-pw@@ b @@SF:b64:tok@@ c\n')
        self.assertEqual(r.stdout, 'done\n', r.stderr)
        self.assertEqual((self.tmp / 'f').read_text(), f'a {h} b {self.put(b"x&y/z" + chr(92).encode() + b"& tok=")} c\n',
                         'the delivery newline is stripped, an & and a / go in as they are')
        self.assertEqual((self.tmp / 'f').stat().st_mode & 0o777, 0o600)
        argv = self.log.read_text()
        self.assertNotIn('tok=', argv)
        self.assertNotIn(h, argv)

    def test_the_cleartext_send_secret_leaves_is_hashed_with_openssl(self):
        if not shutil.which('openssl'):
            self.skipTest('no openssl here')
        (self.secrets / 'web-pw').write_text('a password\n')
        r = self.fill(b'@@SF:pwhash:web-pw@@')
        self.assertEqual(r.stdout, 'done\n', r.stderr)
        h = (self.tmp / 'f').read_text()
        self.assertRegex(h, CRYPT)
        self.assertEqual(secretstore.sha512_crypt('a password', setting=f'$6${crypt_salt(h)}'), h)
        argv = self.log.read_text()
        self.assertIn('openssl passwd -6 -stdin', argv)
        self.assertNotIn('a password', argv, 'from the file on its stdin, never the command line')

    def test_the_controller_hash_comes_first(self):
        h = secretstore.sha512_crypt('pw')
        (self.secrets / 'web-pw').write_text('something else\n')
        (self.secrets / '.crypt.web-pw').write_text(h + '\n')
        os.utime(self.secrets / 'web-pw', (1_000_000, 1_000_000))
        self.assertEqual(self.fill(b'@@SF:pwhash:web-pw@@').stdout, 'done\n')
        self.assertEqual((self.tmp / 'f').read_text(), h, 'an apply sent the hash after the cleartext: the hash is used')

    def test_a_cleartext_sent_after_the_hash_wins(self):
        """An apply left .crypt.web-pw in /run; then the secret was rotated and vault send-secret wrote web-pw. A script run on its own
        must hash the new value, not fill the seed with the hash of the old one."""
        if not shutil.which('openssl'):
            self.skipTest('no openssl here')
        (self.secrets / '.crypt.web-pw').write_text(secretstore.sha512_crypt('old') + '\n')
        os.utime(self.secrets / '.crypt.web-pw', (1_000_000, 1_000_000))
        (self.secrets / 'web-pw').write_text('new\n')
        r = self.fill(b'@@SF:pwhash:web-pw@@')
        self.assertEqual(r.stdout, 'done\n', r.stderr)
        h = (self.tmp / 'f').read_text()
        self.assertEqual(secretstore.sha512_crypt('new', setting=f'$6${crypt_salt(h)}'), h)
        self.assertIn('openssl passwd -6 -stdin', self.log.read_text())

    def test_no_openssl_and_no_hash_is_a_conflict(self):
        (self.secrets / 'web-pw').write_text('a password\n')
        r = self.fill(b'x @@SF:pwhash:web-pw@@', openssl=False)
        self.assertIn('conflict: ', r.stdout)
        self.assertIn('no openssl', r.stdout)
        self.assertEqual((self.tmp / 'f').read_bytes(), b'x @@SF:pwhash:web-pw@@', 'nothing written')

    def test_a_secret_not_on_this_host_names_vault_send_secret(self):
        for data in (b'@@SF:pwhash:gone@@', b'@@SF:b64:gone@@'):
            with self.subTest(data):
                r = self.fill(data)
                self.assertIn('conflict: vault secret gone is not on this host', r.stdout)
                self.assertIn('vault send-secret gone', r.stdout)

    def test_a_fresh_script_ignores_the_legacy_hash_filename(self):
        (self.secrets / 'web-pw.crypt').write_text(secretstore.sha512_crypt('old') + '\n')
        result = self.fill(b'hashed_passwd: @@SF:pwhash:web-pw@@\n')
        self.assertIn('vault secret web-pw is not on this host', result.stdout)

    def test_multiline_secret_keeps_its_bytes_except_the_delivery_newline(self):
        value = b'first\nsecond\n'
        (self.secrets / 'token').write_bytes(value + b'\n')
        result = self.fill(b'@@SF:b64:token@@')
        self.assertEqual(result.stdout, 'done\n', result.stderr)
        self.assertEqual(base64.b64decode((self.tmp / 'f').read_bytes()), value)

    def test_a_legacy_secret_with_nul_leaves_the_template_unfilled(self):
        (self.secrets / 'token').write_bytes(b'left\0right\n')
        data = b'content: @@SF:b64:token@@\n'
        result = self.fill(data)
        self.assertIn('contains a NUL character', result.stdout)
        self.assertEqual((self.tmp / 'f').read_bytes(), data)

    def test_a_hash_out_of_its_form_is_refused(self):
        (self.secrets / '.crypt.p').write_text('not a hash\n')
        r = self.fill(b'@@SF:pwhash:p@@')
        self.assertIn('not in its form', r.stdout)

    def test_a_name_that_would_leave_the_folder_is_refused(self):
        r = self.fill(b'@@SF:b64:..x@@')
        self.assertIn('conflict: ', r.stdout)
        self.assertNotIn('done', r.stdout)

    def test_the_kit_parses_and_holds_no_literal_marker(self):
        self.assertEqual(subprocess.run(['bash', '-n'], input=ci.BASH, text=True, capture_output=True).stderr, '')
        self.assertNotIn('@', re.sub(r'#.*', '', ci.BASH))


class Base(VaultDb):
    """A vault with a password and a file secret, a libvirt host with a reading, and a template that names both."""

    def setUp(self):
        super().setUp()
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('kvm', 'kvm', 'scan', '{}')")
        test_vm.Db.reading(self)
        _, self.pw = secretstore.make(self.v, self.conn, 'web-admin-pw', 'password', 24, {'steps': ['vm-create'], 'hosts': ['kvm']})
        _, self.tok = secretstore.make(self.v, self.conn, 'app-token', 'token', 40, {'steps': ['vm-create'], 'hosts': ['kvm']})
        store.save(self.conn, 'web-base', BOTH, 'ann')

    def saved(self, *tasks):
        self.n = getattr(self, 'n', 0) + 1
        return changes.get_plan(self.conn, changes.save_plan(self.conn, {'name': f'vm {self.n}', 'tasks': list(tasks)}, 'ann'))

    def items(self, plan, mode):
        with mock.patch('storageforge_index.receiving.items', return_value=([], [])):
            return changes.deploy_items(self.db, self.conn, plan, mode, 'ann')

    def payload(self, plan) -> dict:
        data = b''.join(self.items(plan, 'apply')[0]['data']).decode()
        lines = data.split('\n')
        self.assertEqual((lines[0], lines[-2]), ('SF-SECRETS 1', 'END'))
        return {n: base64.b64decode(b).decode() for n, b in (line.split(' ', 1) for line in lines[1:-2])}


class Delivery(Base):
    def test_plan_secrets_lists_a_template_secret_with_how(self):
        plan = self.saved(test_vm.task(cloudinit='web-base'), {'type': 'tailscale', 'host': 'kvm', 'params': {'secret': 'ts-key', 'state': 'present'}})
        self.assertEqual(secretstore.plan_secrets(self.conn, plan),
                         {'kvm': [('web-admin-pw', 'vm-create', 'pwhash'), ('app-token', 'vm-create', 'file'), ('ts-key', 'tailscale', 'file')]})
        self.assertEqual(secretstore.plan_secrets(self.conn, self.saved(test_vm.task())), {}, 'Login only needs none')

    def test_a_password_is_sent_as_its_hash_only_and_a_file_as_itself(self):
        plan = self.saved(test_vm.task(cloudinit='web-base'))
        self.assertNotIn('data', self.items(plan, 'report')[0], 'a report carries none')
        got = self.payload(plan)
        self.assertEqual(sorted(got), ['.crypt.web-admin-pw', 'app-token'], 'the cleartext of a password is never sent')
        self.assertEqual(got['app-token'], self.tok + '\n')
        h = got['.crypt.web-admin-pw'].rstrip('\n')
        self.assertRegex(h, CRYPT)
        self.assertEqual(secretstore.sha512_crypt(self.pw, setting=f'$6${crypt_salt(h)}'), h)
        self.assertNotIn(self.pw, json.dumps(got))
        went = {d['name']: d['delivered'][0] for d in secretstore.listing(self.conn) if d['delivered']}
        self.assertEqual((went['web-admin-pw']['how'], went['web-admin-pw']['step']), ('plan-hash', 'vm-create'))
        self.assertEqual(went['app-token']['how'], 'plan')

    def test_one_name_used_as_password_and_file_is_sent_both_ways(self):
        store.save(self.conn, 'shared', {'users': [{'name': 'deploy', 'password_secret': 'app-token'}],
                                         'write_files': [{'path': '/etc/x', 'content_secret': 'app-token'}]}, 'ann')
        got = self.payload(self.saved(test_vm.task(cloudinit='shared')))
        self.assertEqual(sorted(got), ['.crypt.app-token', 'app-token'])

    def test_hash_and_raw_secret_keep_distinct_names_through_delivery(self):
        name = 'p' * 64
        raw_name = 'web-admin-pw.crypt'
        self.v.store_credential(name, 'secret', self.pw, made={'origin': 'given'})
        self.v.store_credential(raw_name, 'secret', self.tok, made={'origin': 'given'})
        wants = [('web-admin-pw', 'vm-create', 'pwhash'), (raw_name, 'vm-create', 'file'), (name, 'vm-create', 'pwhash')]
        for order, entries in enumerate((wants, wants[::-1])):
            d = Path(self.tmp) / f'delivery-{order}'
            data = b''.join(secretstore.stream(self.db, 'kvm', entries))
            run = subprocess.run(['bash', '-c', g.VM_HARNESS + 'SECRETS_STDIN=1\n' + secretstore.BASH],
                                 input=data, capture_output=True, timeout=30, env={**os.environ, 'SF_SECRET_DIR': str(d)})
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual((d / raw_name).read_text(), self.tok + '\n')
            for hash_name in ('web-admin-pw', name):
                self.assertRegex((d / ('.crypt.' + hash_name)).read_text().strip(), CRYPT)

    def test_a_secret_its_policy_does_not_release_is_refused_in_the_run(self):
        self.v.store_credential('web-admin-pw', 'secret', self.pw, policy={'steps': ['vm-create'], 'hosts': ['elsewhere']}, made={'origin': 'given'})
        data = b''.join(self.items(self.saved(test_vm.task(cloudinit='web-base')), 'apply')[0]['data']).decode()
        self.assertIn('REFUSED web-admin-pw its policy does not name this host or step', data)
        self.assertNotIn('.crypt.web-admin-pw', data)

    def test_shares_still_hand_stream_two_words(self):
        data = b''.join(secretstore.stream(self.db, 'kvm', [('app-token', 'vm-create')])).decode()
        self.assertIn('app-token ', data)


class Check(Base):
    def items_of(self, task):
        return [(i['level'], i['text']) for i in changes.check(self.conn, changes.normalize(changes.prepare(self.conn, {'name': 'c', 'tasks': [task]})))['tasks'][0]['items']]

    def test_the_check_says_what_an_apply_releases(self):
        got = self.items_of(test_vm.task(cloudinit='web-base'))
        said = ' | '.join(t for _, t in got)
        self.assertIn("at deploy: vault secret web-admin-pw for deploy's password, released for kvm and step vm-create, and sent as its hash only", said)
        self.assertIn('at deploy: vault secret app-token for the file /etc/app/token (mode 0600), released for kvm and step vm-create', said)
        self.assertIn('vault send-secret', said)
        self.assertNotIn('crit', [lv for lv, _ in got], got)

    def test_a_secret_not_in_the_vault_is_a_crit(self):
        secretstore.remove(self.conn, 'app-token')
        got = self.items_of(test_vm.task(cloudinit='web-base'))
        self.assertTrue(any(lv == 'crit' and 'vault secret app-token' in t and 'not in the vault' in t for lv, t in got), got)


class Seed(Base):
    """t_vm_create with a template that names secrets, against the goldens' stand-in tools, with the secrets delivered as an apply
    delivers them (sf_secrets_in reading the payload) or as vault send-secret leaves them."""

    def run_step(self, task, secrets_dir: Path, harness_extra: str = ''):
        h = g.VmCreateSeed('run_script')
        h.conn = self.conn
        root = Path(self.tmp) / f'run{len(list(Path(self.tmp).glob("run*")))}'
        root.mkdir()
        with mock.patch.dict(os.environ, {'SF_SECRET_DIR': str(secrets_dir)}):
            r, fake = h.run_script(root, task, g.VM_HARNESS + 'umask 022\n' + harness_extra)
        return r, fake, root

    def deliver(self, plan) -> Path:
        """What sf_secrets_in writes from the payload of an apply."""
        d = Path(self.tmp) / 'secrets'
        data = b''.join(self.items(plan, 'apply')[0]['data'])
        r = subprocess.run(['bash', '-c', g.VM_HARNESS + 'SECRETS_STDIN=1\n' + secretstore.BASH], input=data, capture_output=True, timeout=60,
                           env={**os.environ, 'SF_SECRET_DIR': str(d)})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(p.name for p in d.iterdir()), ['.crypt.web-admin-pw', 'app-token'])
        return d

    def check_seed(self, fake: Path, pw: str):
        doc = yaml.safe_load((fake / 'seed' / 'user-data').read_text())
        h = doc['users'][1]['hashed_passwd']
        self.assertRegex(h, CRYPT)
        self.assertEqual(secretstore.sha512_crypt(pw, setting=f'$6${crypt_salt(h)}'), h)
        f = doc['write_files'][0]
        self.assertEqual((f['encoding'], f['permissions']), ('b64', '0600'))
        self.assertEqual(base64.b64decode(f['content']).decode(), self.tok, 'byte for byte the stored value, without the delivery newline')
        return h

    def test_an_apply_writes_the_hash_and_the_file_into_a_root_only_seed(self):
        plan = self.saved(test_vm.task(cloudinit='web-base'))
        d = self.deliver(plan)
        r, fake, root = self.run_step(plan['tasks'][0], d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        h = self.check_seed(fake, self.pw)
        self.assertEqual((root / 'pool' / 'web-copy-seed.iso').stat().st_mode & 0o777, 0o600)
        self.assertIn('info: the seed takes vault secrets web-admin-pw (a password, as its hash) and app-token (a file)', r.stdout)
        for seen in (r.stdout, r.stderr):
            for value in (self.pw, self.tok, h):
                self.assertNotIn(value, seen)

    def test_a_script_on_its_own_hashes_what_vault_send_secret_left(self):
        if not shutil.which('openssl'):
            self.skipTest('no openssl here')
        plan = self.saved(test_vm.task(cloudinit='web-base'))
        d = Path(self.tmp) / 'sent'
        d.mkdir(mode=0o700)
        (d / 'web-admin-pw').write_text(self.pw + '\n')      # what vault send-secret writes: the cleartext, never .crypt.NAME
        (d / 'app-token').write_text(self.tok + '\n')
        r, fake, _ = self.run_step(plan['tasks'][0], d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.check_seed(fake, self.pw)

    def test_a_secret_that_is_not_on_the_host_is_a_conflict_and_nothing_is_left(self):
        plan = self.saved(test_vm.task(cloudinit='web-base'))
        d = Path(self.tmp) / 'empty'
        d.mkdir()
        r, fake, root = self.run_step(plan['tasks'][0], d)
        self.assertIn('conflict: vault secret web-admin-pw is not on this host', r.stdout)
        self.assertFalse((fake / 'seed').exists())
        self.assertEqual(sorted(p.name for p in (root / 'pool').glob('*.qcow2')), [])
        self.assertEqual(list((root / 'tmp').iterdir()), [], 'the cloud-init folder is removed')


class NowhereElse(Base):
    """The known values are searched for in every place the design names: the plan, the script, the Ansible playbook, the Terraform
    export, the preview, the CLI's render, the run's output and the database (audit_log, deploy_runs and every other table)."""

    def test_no_value_reaches_a_plan_script_export_preview_log_or_row(self):
        plan = self.saved(test_vm.task(cloudinit='web-base'))
        places = {'plan': json.dumps(plan), 'script': changes.script(self.conn, plan), 'ansible': changes.ansible(self.conn, plan)}
        from storageforge_index import wlexport
        places['terraform'] = wlexport.terraform(plan, conn=self.conn)
        places['preview'] = json.dumps(store.preview(self.conn, name='web-base', target='vm-create', vm={'name': 'web-01', 'ssh_key': KEY}))
        users.create(self.conn, 'root', 'a long enough password', 'admin')
        web = server.create_app(server.App(self.db), 's' * 48).test_client()
        sign_in(web, 'root')
        r = web.post('/api/cloudinit/render', json={'name': 'web-base', 'target': 'vm-create', 'vm': {'name': 'web-01'}})
        self.assertEqual(r.status_code, 200, r.json)
        self.assertIn('@@SF:pwhash:web-admin-pw@@', r.json['files']['user-data'], 'the preview names the secret')
        places['preview api'] = r.get_data(as_text=True)
        places['api save'] = web.put('/api/cloudinit/templates/web-base', json={'template': BOTH}).get_data(as_text=True)
        data = b''.join(self.items(plan, 'apply')[0]['data'])
        d = Path(self.tmp) / 'secrets'
        run = subprocess.run(['bash', '-c', g.VM_HARNESS + 'SECRETS_STDIN=1\n' + secretstore.BASH], input=data, capture_output=True, timeout=60,
                             env={**os.environ, 'SF_SECRET_DIR': str(d)})
        h = (d / '.crypt.web-admin-pw').read_text().strip()
        places['run output'] = run.stdout.decode() + run.stderr.decode()
        seed = Seed.run_step(self, plan['tasks'][0], d)[0]
        places['step output'] = seed.stdout + seed.stderr          # what deploy.run keeps as deploy_runs.output
        self.assertIn('ok: web-copy is running', seed.stdout)
        for where, text in places.items():
            for name, value in (('password', self.pw), ('file', self.tok), ('hash', h)):
                with self.subTest(where=where, secret=name):
                    self.assertNotIn(value, text)
                    self.assertNotIn(base64.b64encode(value.encode()).decode(), text)
        for name, value in (('password', self.pw), ('file', self.tok), ('hash', h)):
            self.assertEqual(self.everywhere(value), [], name)

    def test_each_export_names_the_secrets_it_leaves_out(self):
        """The Terraform export of a libvirt, an Incus and a Proxmox step with this template: each says what it leaves out, by name."""
        from storageforge_index import wlexport
        plan = self.saved(test_vm.task(cloudinit='web-base'),
                          {'type': 'incus', 'host': 'kvm', 'params': {'name': 'c1', 'image': 'images:debian/13/cloud', 'cloudinit': 'web-base'}},
                          {'type': 'pve-vm', 'host': 'kvm', 'params': {'vmid': '106', 'name': 'app-01', 'source': 'image', 'image': 'debian13',
                                                                       'storage': 'local-lvm', 'ssh_key': KEY, 'cloudinit': 'web-base'}})
        text = wlexport.terraform(plan, conn=self.conn)
        note = ("# the password of deploy is vault secret web-admin-pw: the controller's own run sets it, and this export leaves the account with a "
                'password nobody knows')
        self.assertEqual(text.count(note), 3, text)
        self.assertEqual(text.count("# the file /etc/app/token is vault secret app-token: the controller's own run writes it, and this export leaves "
                                    'the file out'), 3)
        for value in (self.pw, self.tok):
            self.assertNotIn(value, text)
            self.assertNotIn(base64.b64encode(value.encode()).decode(), text)
        self.assertNotIn('@@SF:', text)


if __name__ == '__main__':
    unittest.main()
