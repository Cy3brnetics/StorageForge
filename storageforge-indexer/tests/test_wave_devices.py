"""Network devices and alerts, end to end: SNMP in the image and over v3 with chosen protocols, device credentials through the
routes, the page and the CLI, the PagerDuty test, and Quadlets that are not containers."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from storageforge_index import alerts, cli, netdevice, permissions, secretstore, security, server, users, vault, wlread, workloads
from storageforge_index.db import Database
from test_security import PW, Base
from signin import sign_in

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / 'storageforge_index' / 'static'

# A stand-in for snmpwalk: it writes the argv it was given, one argument a line, then a blank line, and answers the system walk.
SNMPWALK = r"""#!/bin/bash
for a in "$@"; do printf '%s\n' "$a"; done >>"$SNMP_LOG"
echo >>"$SNMP_LOG"
case "${@: -1}" in
  1.3.6.1.2.1.1) printf '%s\n' '.1.3.6.1.2.1.1.1.0 = STRING: "ProCurve Switch"' '.1.3.6.1.2.1.1.5.0 = STRING: "sw-core"' ;;
  1.3.6.1.2.1.2.2.1) printf '%s\n' '.1.3.6.1.2.1.2.2.1.2.1 = STRING: "eth1"' '.1.3.6.1.2.1.2.2.1.8.1 = INTEGER: up(1)' ;;
esac
exit 0
"""


# A small DOM, enough for manage.js's device views, and the page's own sfNode taken from kernel.js. The script under test runs as the
# browser runs it; only the network (api), the clock and the permission check (can) are stand-ins. It prints what the steps saw as JSON.
PAGE_HARNESS = r"""
const fs = require('fs'), vm = require('vm');
const [kernelPath, pagePath, held, steps] = process.argv.slice(2);
class Node_ {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.attrs = {}; this.style = {}; this.listeners = {}; this.dataset = {}; this.className = ''; this._text = ''; this._value = undefined; }
  get value() {
    if (this._value !== undefined) return this._value;
    if (this.tagName === 'SELECT') { const o = this.children.find((c) => c.tagName === 'OPTION'); return o ? o.value : ''; }
    return this.attrs.value !== undefined ? this.attrs.value : '';
  }
  set value(v) { this._value = String(v); }
  append(...kids) { for (const k of kids) this.children.push(typeof k === 'string' ? Object.assign(new Node_('#text'), { _text: k }) : k); }
  replaceChildren(...kids) { this.children = []; this._text = ''; this.append(...kids); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] ?? null; }
  addEventListener(t, f) { (this.listeners[t] ||= []).push(f); }
  fire(t) { return Promise.all((this.listeners[t] || []).map((f) => f({ type: t, target: this, stopPropagation() {}, preventDefault() {} }))); }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(''); }
  set textContent(v) { this.children = []; this._text = String(v); }
  all() { return [this, ...this.children.flatMap((c) => c.all())]; }
}
const sent = [];
const answers = { '/api/devices/credentials': { credentials: [{ name: 'sw', username: 'admin', created_at: 1700000000, rotated_at: null, policy: null }] },
                  '/api/devices': { devices: [], platforms: { routeros: 'MikroTik RouterOS', snmp: 'SNMP (read-only)' }, warnings: [], snmp: { auth: ['MD5', 'SHA', 'SHA-256'], priv: ['DES', 'AES', 'AES-256'] } } };
const can_ = new Set(held.split(',').filter(Boolean));
const ctx = {
  console, document: { createElement: (t) => new Node_(t) }, addEventListener() {},
  api: (path, opts) => {
    if (path === '/api/me') return new Promise(() => {});          // the page's start() waits here for good
    sent.push({ path, method: opts.method || 'GET', body: opts.body ? JSON.parse(opts.body) : null });
    return Promise.resolve({ json: async () => answers[path] || { ok: true, name: 'x' } });
  },
  can: (p) => can_.has(p), sfOnClick: (b, fn) => { b.addEventListener('click', fn); return b; }, sfUnsaved() {}, fmtTime: (t) => `at ${t}`,
  confirmDialog: async () => true, $: () => new Node_('div'), setMe() {},
};
vm.createContext(ctx);
const kernel = fs.readFileSync(kernelPath, 'utf8');
const start = kernel.indexOf('function sfNode(');
vm.runInContext(kernel.slice(start, kernel.indexOf('\n}\n', start) + 3) + '\nfunction el(t, a = {}, ...k) { return sfNode(t, a, ...k); }', ctx);
vm.runInContext(fs.readFileSync(pagePath, 'utf8'), ctx, { filename: 'manage.js' });
const views = [];
ctx.setView = (v) => views.push(v);
const byText = (root, tag, t) => root.all().filter((n) => n.tagName === tag && n.textContent === t);
const byLabel = (root, l) => root.all().find((n) => n.attrs['aria-label'] === l);
(async () => {
  const out = {};
  for (const step of steps.split(',')) {
    if (step === 'card') {
      const card = ctx.credentialsCard(answers['/api/devices/credentials'].credentials);
      out.card = { text: card.textContent, remove: byText(card, 'BUTTON', 'Remove').length, save: byText(card, 'BUTTON', 'Save credential').length };
      if (out.card.save) {
        byLabel(card, 'Credential name').value = 'sw-v3'; byLabel(card, 'Username').value = 'snmpuser';
        byLabel(card, 'Password').value = 'auth-pass'; byLabel(card, 'Enable or priv password').value = 'priv-pass';
        await byText(card, 'BUTTON', 'Save credential')[0].fire('click');
        await byText(card, 'BUTTON', 'Remove')[0].fire('click');
      }
    }
    if (step === 'form') {
      vm.runInContext(`MG.platforms = ${JSON.stringify(answers['/api/devices'].platforms)};`, ctx);     // MG is a const of the page, not a global property
      const form = ctx.addForm(['sw'], answers['/api/devices'].snmp);
      const auth = byLabel(form, 'SNMPv3 auth'), priv = byLabel(form, 'SNMPv3 privacy'), platform = byLabel(form, 'System');
      out.form = { auth: auth.children.map((o) => o.value), priv: priv.children.map((o) => o.value), shownFirst: form.all().filter((n) => n.tagName === 'LABEL' && n.style.display === 'none').length };
      platform.value = 'snmp'; await platform.fire('change');
      out.form.hiddenOnSnmp = form.all().filter((n) => n.tagName === 'LABEL' && n.style.display === 'none').length;
      byLabel(form, 'Name').value = 'sw-core'; byLabel(form, 'Address').value = '10.0.0.2'; byLabel(form, 'Stored credential').value = 'sw-v3';
      auth.value = 'SHA-256'; priv.value = 'AES-256';
      await byText(form, 'BUTTON', 'Add')[0].fire('click');
    }
    if (step === 'view') {
      const box = new Node_('div');
      await ctx.viewDevices(box);
      out.view = { text: box.textContent, buttons: box.all().filter((n) => n.tagName === 'BUTTON').map((n) => n.textContent) };
    }
  }
  out.sent = sent; out.views = views;
  process.stdout.write(JSON.stringify(out));
})().catch((e) => { console.error(e.stack); process.exit(1); });
"""


def run_page(held, steps):
    """Runs manage.js under PAGE_HARNESS as an account holding HELD (permission names) and returns what the steps saw."""
    node = shutil.which('node')
    if not node:
        raise unittest.SkipTest('node is not installed')
    with tempfile.TemporaryDirectory() as tmp:
        js = Path(tmp) / 'harness.js'
        js.write_text(PAGE_HARNESS)
        got = subprocess.run([node, str(js), str(STATIC / 'kernel.js'), str(STATIC / 'manage.js'), ','.join(held), ','.join(steps)],
                             capture_output=True, text=True, timeout=30, check=False)
    if got.returncode:
        raise AssertionError(got.stderr)
    return json.loads(got.stdout)


class SnmpInTheImage(unittest.TestCase):
    """1.9-docker-snmpwalk: the runtime image installs snmpwalk before the package manager goes, and the build fails without it."""

    def stage(self, name):
        text = (ROOT / 'Dockerfile').read_text()
        start = re.search(rf'^FROM \S+ AS {name}$', text, re.M)
        self.assertIsNotNone(start, name)
        end = re.search(r'^FROM ', text[start.end():], re.M)
        return text[start.end():start.end() + end.start() if end else len(text)]

    def test_snmpwalk_is_installed_and_checked_in_the_runtime_stage(self):
        runtime = self.stage('runtime')
        install = re.search(r'^RUN apk add (.*?)(?<!\\)\n(?=\S)', runtime, re.M | re.S).group(1)
        before_del = install[:install.index('apk del')]
        self.assertIn('cmd:snmpwalk', before_del.split())
        self.assertIn('RUN ["/usr/bin/snmpwalk", "-V"]', runtime.splitlines())
        # snmp.py finds it by name, on the PATH the image sets
        path = re.search(r'ENV PATH=(\S+)', runtime).group(1).split(':')
        self.assertIn('/usr/bin', path)
        from storageforge_index import snmp
        with mock.patch.object(snmp.shutil, 'which', return_value=None):
            with self.assertRaisesRegex(ValueError, 'snmpwalk is not installed'):
                snmp.collect('10.0.0.2', secret={'password': 'c'})

    def test_the_docs_say_where_snmpwalk_comes_from(self):
        doc = (ROOT.parent / 'docs' / 'network-devices.md').read_text()
        self.assertIn('which the Docker image ships', doc)
        self.assertIn('`snmpwalk is not installed on this server`', doc)


class VaultBase(Base):
    """Signed in as admin1, with an unlocked vault, as tests.test_routers.Api is."""

    def setUp(self):
        super().setUp()
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': 'a devices test secret, thrown away with its database'})
        env.start()
        self.addCleanup(env.stop)
        vault.Vault(self.db, self.conn, vault.secret_from_env()).init()

    def other_kinds(self):
        """A plan step's secret and an API token: they share device_credentials with device logins."""
        with vault.Vault(self.db, self.conn).unlock() as v:
            secretstore.put_given(v, self.conn, 'ts-key', 'tskey-auth-123456', {'steps': ['tailscale']})
            v.store_credential('api-proxmox-pve', 'root@pam!sf', 'api-token-value', policy={'platforms': ['proxmox:pve']}, made={'origin': 'given'})
        self.conn.execute("""INSERT INTO platform_connections (kind, name, base_url, token_id, secret_name, created_by, created_at)
                             VALUES ('proxmox', 'pve', 'https://pve:8006', 'root@pam!sf', 'api-proxmox-pve', 'gabe', 1)""")


class SnmpV3Protocols(VaultBase):
    """1.9-snmpv3-credentials: the device says which SNMPv3 protocols it is read with, and snmpwalk gets them."""

    def setUp(self):
        super().setUp()
        (self.bin / 'snmpwalk').write_text(SNMPWALK)
        (self.bin / 'snmpwalk').chmod(0o755)
        self.log = self.tmp / 'snmp.log'
        env = mock.patch.dict(os.environ, {'PATH': f'{self.bin}:{os.environ["PATH"]}', 'SNMP_LOG': str(self.log)})
        env.start()
        self.addCleanup(env.stop)

    def walks(self) -> list[list[str]]:
        return [c.split('\n') for c in self.log.read_text().strip('\n').split('\n\n')]

    def add(self, **body):
        return self.client.post('/api/devices', json={'name': 'sw-core', 'platform': 'snmp', 'address': '10.0.0.2', **body})

    def test_a_v3_device_is_read_with_the_protocols_it_names(self):
        self.assertEqual(self.client.post('/api/devices/credentials', json={'name': 'sw-v3', 'username': 'snmpuser', 'password': 'auth-pass-1', 'enable': 'priv-pass-1'}).status_code, 200)
        got = self.add(credential='sw-v3', snmp_auth='SHA-256', snmp_priv='AES-256')
        self.assertEqual(got.status_code, 200, got.get_data(as_text=True))
        self.assertEqual((got.get_json()['snmp_auth'], got.get_json()['snmp_priv']), ('SHA-256', 'AES-256'))
        read = self.client.post('/api/devices/sw-core/read', json={})
        self.assertEqual(read.status_code, 200, read.get_data(as_text=True))
        self.assertEqual(read.get_json()['identity'], 'sw-core')
        argv = self.walks()[0]
        self.assertEqual(argv[argv.index('-v3') + 1:argv.index('-v3') + 3], ['-u', 'snmpuser'])
        self.assertEqual(argv[argv.index('-a') + 1], 'SHA-256')
        self.assertEqual(argv[argv.index('-x') + 1], 'AES-256')
        self.assertEqual((argv[argv.index('-A') + 1], argv[argv.index('-X') + 1], argv[argv.index('-l') + 1]), ('auth-pass-1', 'priv-pass-1', 'authPriv'))
        self.assertIsNone(netdevice.get(self.conn, 'sw-core')['last_error'])

    def test_without_protocols_a_v3_device_keeps_sha_and_aes(self):
        with vault.Vault(self.db, self.conn).unlock() as v:
            v.store_credential('sw-v3', 'snmpuser', 'auth-pass-1')
        self.assertEqual(self.add(credential='sw-v3').status_code, 200)
        self.assertEqual(self.client.post('/api/devices/sw-core/read', json={}).status_code, 200)
        argv = self.walks()[0]
        self.assertEqual((argv[argv.index('-a') + 1], argv[argv.index('-l') + 1]), ('SHA', 'authNoPriv'))
        self.assertNotIn('-x', argv)

    def test_a_blank_user_is_a_v2c_community_and_read_as_makes_it_v3(self):
        with vault.Vault(self.db, self.conn).unlock() as v:
            v.store_credential('sw-ro', None, 'my-community')
        self.assertEqual(self.add(credential='sw-ro').status_code, 200)
        self.client.post('/api/devices/sw-core/read', json={})
        argv = self.walks()[0]
        self.assertEqual(argv[0:3], ['-v2c', '-c', 'my-community'])
        # the device's own Read as names the v3 user, as it names the SSH login of any other device
        self.log.unlink()
        self.assertEqual(self.add(credential='sw-ro', username='monitor', snmp_auth='MD5').status_code, 200)
        self.client.post('/api/devices/sw-core/read', json={})
        argv = self.walks()[0]
        self.assertEqual((argv[argv.index('-u') + 1], argv[argv.index('-a') + 1], argv[argv.index('-A') + 1]), ('monitor', 'MD5', 'my-community'))

    def test_protocols_are_checked(self):
        for body, why in (({'snmp_auth': 'SHA1'}, 'SNMPv3 auth is one of'), ({'snmp_priv': 'AES-512'}, 'SNMPv3 privacy is one of'),
                          ({'snmp_auth': 'SHA -X x'}, 'SNMPv3 auth is one of')):
            got = self.add(**body)
            self.assertEqual(got.status_code, 400, body)
            self.assertIn(why, got.get_json()['error'])
        got = self.client.post('/api/devices', json={'name': 'gw', 'platform': 'routeros', 'address': '10.0.0.1', 'snmp_auth': 'SHA'})
        self.assertEqual(got.status_code, 400)
        self.assertIn('read over SNMP', got.get_json()['error'])
        self.assertEqual(self.client.get('/api/devices').get_json()['snmp'], {'auth': list(netdevice.SNMP_AUTH), 'priv': list(netdevice.SNMP_PRIV)})
        self.assertFalse(self.log.exists())


class DeviceCredentialRoutes(VaultBase):
    """1.9-device-credentials-ui, server half: the list holds device logins only, and a device may not name another kind."""

    def test_the_list_holds_device_credentials_only(self):
        self.other_kinds()
        self.assertEqual(self.client.post('/api/devices/credentials', json={'name': 'sw', 'username': 'admin', 'password': 'hunter2'}).status_code, 200)
        listed = self.client.get('/api/devices/credentials').get_json()['credentials']
        self.assertEqual([c['name'] for c in listed], ['sw'])
        self.assertTrue(listed[0]['created_at'])

    def test_a_device_may_not_name_a_step_secret_or_an_api_token(self):
        self.other_kinds()
        for name in ('ts-key', 'api-proxmox-pve'):
            got = self.client.post('/api/devices', json={'name': 'gw', 'platform': 'routeros', 'address': '10.0.0.1', 'credential': name})
            self.assertEqual(got.status_code, 400, name)
            self.assertIn('not a device credential', got.get_json()['error'])
        self.assertFalse(netdevice.list_devices(self.conn))
        # a device credential, and a name not stored yet, are taken as before
        with vault.Vault(self.db, self.conn).unlock() as v:
            v.store_credential('sw', 'admin', 'hunter2')
        self.assertEqual(netdevice.add(self.conn, {'name': 'gw', 'platform': 'routeros', 'address': '10.0.0.1', 'credential': 'sw'}, 'a')['credential'], 'sw')
        self.assertEqual(netdevice.add(self.conn, {'name': 'gw2', 'platform': 'routeros', 'address': '10.0.0.2', 'credential': 'later'}, 'a')['credential'], 'later')

    def test_an_operator_manages_device_credentials_and_keys_manage_alone_does_not(self):
        self.assertEqual(permissions.required('POST', '/api/devices/credentials'), 'devices.manage')
        self.assertEqual(permissions.required('DELETE', '/api/devices/credentials/sw'), 'devices.manage')
        self.assertEqual(permissions.required('GET', '/api/devices/credentials'), 'devices.view')
        users.create(self.conn, 'op1', PW, 'operator')
        self.login('op1')
        self.assertEqual(self.client.post('/api/devices/credentials', json={'name': 'sw', 'username': 'admin', 'password': 'hunter2'}).status_code, 200)
        self.assertEqual([c['name'] for c in self.client.get('/api/devices/credentials').get_json()['credentials']], ['sw'])
        self.assertTrue(self.client.delete('/api/devices/credentials/sw').get_json()['ok'])
        self.assertFalse(permissions.allows(frozenset({'keys.manage', 'devices.view'}), 'POST', '/api/devices/credentials'))


class DeviceCredentialsPage(unittest.TestCase):
    """1.9-device-credentials-ui and 1.9-snmpv3-credentials, the page: manage.js run under node with a small DOM."""

    def test_devices_manage_gets_the_controls_and_they_send_what_the_routes_take(self):
        got = run_page({'devices.view', 'devices.manage'}, ['card'])
        self.assertEqual((got['card']['remove'], got['card']['save']), (1, 1))
        self.assertIn('at 1700000000', got['card']['text'])          # when it was stored: the list has no enable flag to show
        self.assertNotIn('—', got['card']['text'])
        self.assertEqual(got['sent'], [
            {'path': '/api/devices/credentials', 'method': 'POST', 'body': {'name': 'sw-v3', 'username': 'snmpuser', 'password': 'auth-pass', 'enable': 'priv-pass'}},
            {'path': '/api/devices/credentials/sw', 'method': 'DELETE', 'body': None}])
        self.assertEqual(got['views'], ['devices', 'devices'])

    def test_keys_manage_without_devices_manage_gets_no_controls(self):
        got = run_page({'devices.view', 'keys.manage', 'keys.view'}, ['card'])
        self.assertEqual((got['card']['remove'], got['card']['save']), (0, 0))
        self.assertEqual(got['sent'], [])

    def test_a_viewer_sees_the_list_and_no_form(self):
        got = run_page({'devices.view'}, ['view'])
        self.assertEqual([s['path'] for s in got['sent']], ['/api/devices', '/api/devices/credentials'])
        self.assertIn('Stored device credentials (1)', got['view']['text'])
        self.assertNotIn('Add a device', got['view']['text'])
        self.assertEqual(got['view']['buttons'], [])

    def test_the_add_form_offers_snmp_protocols_for_snmp_only_and_sends_them(self):
        got = run_page({'devices.view', 'devices.manage'}, ['form'])
        self.assertEqual(got['form']['auth'], ['', 'MD5', 'SHA', 'SHA-256'])
        self.assertEqual(got['form']['priv'], ['', 'DES', 'AES', 'AES-256'])
        self.assertEqual((got['form']['shownFirst'], got['form']['hiddenOnSnmp']), (2, 0))
        body = got['sent'][0]['body']
        self.assertEqual((got['sent'][0]['path'], body['platform'], body['credential'], body['snmp_auth'], body['snmp_priv']),
                         ('/api/devices', 'snmp', 'sw-v3', 'SHA-256', 'AES-256'))


class DeviceCredentialCli(VaultBase):
    """1.9-device-credentials-cli: vault credential-add, credential-list and credential-remove, as the routes store, list and remove."""

    def run_cli(self, *argv, stdin=''):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch('sys.stdin', io.StringIO(stdin)):
            rc = cli.main(['--db', self.db.url, 'vault', *argv])
        return rc, out.getvalue(), err.getvalue()

    def audits(self, action):
        return self.conn.all('SELECT outcome FROM audit_log WHERE action = :a ORDER BY 1', {'a': action})

    def test_a_credential_is_stored_from_stdin_and_never_printed(self):
        rc, out, err = self.run_cli('credential-add', 'sw-v3', '--username', 'snmpuser', '--enable', stdin='auth-pass-77\npriv-pass-77\n')
        self.assertEqual(rc, 0, err)
        for secret in ('auth-pass-77', 'priv-pass-77'):
            self.assertNotIn(secret, out + err)
        with vault.Vault(self.db, self.conn).unlock() as v:
            self.assertEqual(v.credential('sw-v3', platform='snmp'), {'username': 'snmpuser', 'password': 'auth-pass-77', 'enable': 'priv-pass-77'})
        self.assertEqual(secretstore.held_as(self.conn, 'sw-v3'), 'device')
        self.assertEqual(self.audits('device.credential'), [('ok',)])
        # a community has no user and one line; again under the same name replaces the password
        self.assertEqual(self.run_cli('credential-add', 'sw-ro', stdin='my-community\n')[0], 0)
        self.assertEqual(self.run_cli('credential-add', 'sw-ro', stdin='new-community\n')[0], 0)
        with vault.Vault(self.db, self.conn).unlock() as v:
            self.assertEqual(v.credential('sw-ro'), {'username': None, 'password': 'new-community', 'enable': None})
        # and the route lists what the CLI stored
        self.assertEqual([c['name'] for c in self.client.get('/api/devices/credentials').get_json()['credentials']], ['sw-ro', 'sw-v3'])

    def test_what_is_refused(self):
        self.other_kinds()
        for argv, stdin, rc_, why in ((('credential-add', 'ts-key', '--username', 'admin'), 'hunter2\n', 1, 'ts-key is a secret for plan steps'),
                                      (('credential-add', 'api-proxmox-pve'), 'hunter2\n', 1, 'api-proxmox-pve is the token of an API connection'),
                                      (('credential-add', '.bad'), 'hunter2\n', 2, 'a credential name is'),
                                      (('credential-add', 'sw'), '\n', 2, 'give the password'),
                                      (('credential-add', 'sw', '--enable'), 'only-one-line\n', 2, 'and the enable')):
            rc, out, err = self.run_cli(*argv, stdin=stdin)
            self.assertEqual(rc, rc_, argv)
            self.assertIn(why, err)
            self.assertNotIn('hunter2', out + err)
        with vault.Vault(self.db, self.conn).unlock() as v:
            self.assertEqual(v.credential('ts-key', step='tailscale')['password'], 'tskey-auth-123456')
            self.assertEqual(v.credential('api-proxmox-pve', platform='proxmox:pve')['password'], 'api-token-value')
        self.assertFalse(self.conn.scalar("SELECT COUNT(*) FROM device_credentials WHERE name = 'sw'"))
        # a device credential does not become a step's secret by the user name that marks one
        self.assertEqual(self.run_cli('credential-add', 'sw', '--username', 'admin', stdin='hunter2\n')[0], 0)
        rc, out, err = self.run_cli('credential-add', 'sw', '--username', 'secret', stdin='hunter3\n')
        self.assertEqual(rc, 1)
        self.assertEqual(secretstore.held_as(self.conn, 'sw'), 'device')

    def test_the_list_holds_device_credentials_only_and_remove_leaves_other_kinds(self):
        self.other_kinds()
        self.run_cli('credential-add', 'sw', '--username', 'admin', stdin='hunter2\n')
        rc, out, err = self.run_cli('credential-list')
        self.assertEqual(rc, 0, err)
        self.assertEqual([line.split()[:2] for line in out.splitlines()], [['sw', 'admin']])
        self.assertNotIn('hunter2', out)
        for name, what in (('ts-key', 'a secret for plan steps'), ('api-proxmox-pve', 'the token of an API connection')):
            rc, out, err = self.run_cli('credential-remove', name)
            self.assertEqual(rc, 1)
            self.assertIn(f'{name} is {what}', err)
        self.assertEqual(self.conn.scalar("SELECT COUNT(*) FROM device_credentials WHERE name IN ('ts-key', 'api-proxmox-pve')"), 2)
        self.assertEqual(self.run_cli('credential-remove', 'sw')[0], 0)
        self.assertEqual(self.run_cli('credential-remove', 'sw')[0], 1)
        self.assertIsNone(secretstore.held_as(self.conn, 'sw'))
        self.assertEqual(self.audits('device.credential.remove'), [('failed',), ('failed',), ('failed',), ('ok',)])


class PagerDutyTest(Base):
    """1.10-pagerduty-test: the Deploy tab's Send a test reaches PagerDuty, and resolves what it triggered under the same key."""

    KEY = 'rk1234567890abcdef1234567890'

    def setUp(self):
        super().setUp()
        self.posts = []
        self.fail = set()

        def post(url, data, headers):
            body = json.loads(data)
            self.posts.append((url, body))
            if body.get('event_action') in self.fail:
                raise alerts.urllib.error.HTTPError(url, 503, 'busy', {}, None)
        p = mock.patch.object(alerts, '_post', post)
        p.start()
        self.addCleanup(p.stop)
        got = self.client.put('/api/deploy/settings', json={'alerts': {'pagerduty': {'routing_key': self.KEY}}})
        self.assertEqual(got.status_code, 200, got.get_data(as_text=True))

    def test_the_test_button_triggers_and_resolves(self):
        got = self.client.post('/api/deploy/settings/test', json={})
        self.assertEqual(got.status_code, 200, got.get_data(as_text=True))
        self.assertEqual(got.get_json()['sent'], ['pagerduty: sent', 'pagerduty: test incident resolved at once'])
        (u1, trigger), (u2, resolve) = self.posts
        self.assertEqual({u1, u2}, {alerts.PAGERDUTY_URL})
        self.assertEqual((trigger['event_action'], trigger['routing_key'], trigger['payload']['severity'], trigger['payload']['summary']),
                         ('trigger', self.KEY, 'info', 'Test alert'))
        self.assertEqual(resolve, {'routing_key': self.KEY, 'event_action': 'resolve', 'dedup_key': trigger['dedup_key']})
        self.assertEqual(trigger['dedup_key'], 'storageforge-test')

    def test_a_resolve_that_fails_says_the_incident_is_open(self):
        self.fail = {'resolve'}
        sent = self.client.post('/api/deploy/settings/test', json={}).get_json()['sent']
        self.assertEqual(sent[0], 'pagerduty: sent')
        self.assertIn('the test incident is still open', sent[1])
        self.assertIn('HTTP 503', sent[1])

    def test_a_trigger_that_fails_sends_no_resolve(self):
        self.fail = {'trigger'}
        sent = self.client.post('/api/deploy/settings/test', json={}).get_json()['sent']
        self.assertEqual(sent, ['pagerduty: the server answered HTTP 503'])
        self.assertEqual([b['event_action'] for _, b in self.posts], ['trigger'])

    def test_other_ok_alerts_still_stay_off_pagerduty(self):
        cfg = alerts.settings(self.conn, reveal=True)['alerts']
        self.assertEqual(alerts.send(cfg, 'Resolved: disk', 'Resolved: disk', 'ok', {'state': 'resolved', 'key': 'disk:nas'}), ['no channel is set up'])
        self.assertEqual(alerts.send(cfg, 'disk', 'full', 'crit', {'state': 'open'}), ['pagerduty: sent'])
        self.assertEqual([b['event_action'] for _, b in self.posts], ['trigger'])


QUADLET_FILES = {
    'web.pod': '[Pod]\nPodName=webpod\nPublishPort=8080:80\n',
    'app.container': '[Container]\nImage=docker.io/library/nginx:1.27\nPod=web.pod\nEnvironment=TOKEN=hunter2\n',
    'db.container': '[Container]\nImage=docker.io/library/postgres:17\nPod=web.pod\nContainerName=pg\n',
    'solo.container': '[Container]\nImage=docker.io/library/redis:7\n',
    'site.kube': '[Kube]\nYaml=/home/alice/.config/containers/systemd/site.yaml\n',
    'idle.kube': '[Kube]\nYaml=idle.yaml\n',
    'data.volume': '[Volume]\nVolumeName=pgdata\n',
    'lan.network': '[Network]\n',
    'base.image': '[Image]\nImage=docker.io/library/alpine:3.21\n',
    'tool.build': '[Build]\nImageTag=localhost/tool\n',
}


def podman(name, unit, state='running'):
    """A rootless Podman container as the reading records one, with the label Podman gives a container a Quadlet unit runs."""
    return {'id': name, 'name': name, 'image': 'x', 'state': state, 'labels': {'PODMAN_SYSTEMD_UNIT': unit}, 'mounts': [], 'ports': [], 'networks': []}


class QuadletWorkloads(unittest.TestCase):
    """1.8-non-container-quadlets: pods and kube units are workloads, containers name their pod, and volumes, networks, images and
    builds are listed on their host. The unit files are read by the reading's own shell function."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        d = self.tmp / 'systemd'
        d.mkdir()
        for name, body in QUADLET_FILES.items():
            (d / name).write_text(body)
        body = wlread.BODY.split('sec quadlet\n')[1].split('for d in /etc')[0]
        out = subprocess.run(['bash', '-c', body + f'\nqfiles alice {d}'], capture_output=True, text=True, check=True).stdout
        self.assertNotIn('hunter2', out)
        self.units = wlread.quadlets(out.splitlines())
        self.containers = [podman('webpod-infra', 'web-pod.service'), podman('app', 'app.service'), podman('site-nginx', 'site.service'),
                           podman('site-redis', 'site.service', 'exited'), podman('loose', 'other.service')]

    def tied(self):
        ws = [workloads._container('h', 'podman', c, [], [], user='alice') for c in self.containers]
        infra = wlread.with_quadlets(ws, 'h', self.units)
        return {w['name']: w for w in ws}, infra

    def test_pods_and_kube_units_are_workloads_tied_to_their_containers(self):
        by, infra = self.tied()
        pod = by['webpod']
        self.assertEqual((pod['kind'], pod['state'], pod['unit'], pod['user'], pod['members']), ('pod', 'running', 'web-pod.service', 'alice', ['app', 'pg', 'webpod-infra']))
        self.assertEqual((by['app']['pod'], by['app']['unit'], by['app']['quadlet']), ('webpod', 'app.service', str(self.tmp / 'systemd' / 'app.container')))
        self.assertEqual((by['pg']['state'], by['pg']['pod']), ('defined', 'webpod'))          # its unit has no container running, and it still names its pod
        self.assertEqual(by['webpod-infra']['pod'], 'webpod')
        self.assertIsNone(by['systemd-solo']['pod'])
        site = by['site.kube']
        self.assertEqual((site['kind'], site['state'], site['members'], site['yaml']), ('kube', 'running', ['site-nginx', 'site-redis'], '/home/alice/.config/containers/systemd/site.yaml'))
        self.assertEqual((by['site-redis']['kube'], by['site-redis']['unit']), ('site.kube', 'site.service'))
        idle = by['idle.kube']
        self.assertEqual((idle['state'], idle['members']), ('defined', []))
        self.assertIn('idle.service has no container running', idle['findings'][0])
        self.assertNotIn('quadlet', by['loose'])
        self.assertEqual(sorted((q['kind'], q['name'], q['unit']) for q in infra), [
            ('build', 'tool', 'tool-build.service'), ('image', 'docker.io/library/alpine:3.21', 'base-image.service'),
            ('network', 'systemd-lan', 'lan-network.service'), ('volume', 'pgdata', 'data-volume.service')])
        self.assertEqual({q['user'] for q in infra}, {'alice'})

    def test_a_stopped_pod_is_stopped_and_another_users_units_tie_nothing(self):
        self.containers = [podman('webpod-infra', 'web-pod.service', 'exited'), podman('app', 'app.service', 'exited')]
        by, _ = self.tied()
        self.assertEqual(by['webpod']['state'], 'stopped')
        ws = [workloads._container('h', 'podman', c, [], [], user='bob') for c in self.containers]
        wlread.with_quadlets(ws, 'h', self.units)
        # bob's containers are not alice's pod's: alice's two container units are listed as defined, each naming the pod
        self.assertEqual({w['name']: w['state'] for w in ws if w.get('pod')}, {'pg': 'defined', 'systemd-app': 'defined'})
        self.assertEqual(next(w for w in ws if w['name'] == 'webpod')['state'], 'defined')

    def test_the_listing_route_carries_them_and_the_page_shows_them_read_only(self):
        db = Database(f'sqlite:///{self.tmp}/idx.db')
        conn = db.connect()
        self.addCleanup(conn.close)
        db.migrate(conn)
        users.create(conn, 'root', PW, 'admin')
        conn.execute("INSERT INTO hosts (hostname, ssh_host) VALUES ('h', 'h')")
        security._save_measurement(conn, 'h', 'infra', 1, 'measure', {'quadlets': self.units, 'podman_rootless': [{'user': 'alice', 'containers': self.containers}], 'tools': ['podman']})
        c = server.create_app(server.App(db), 's' * 48).test_client()
        self.assertEqual(sign_in(c, 'root').status_code, 200)
        listing = c.get('/api/workloads?host=h').get_json()
        by = {w['name']: w for w in listing['workloads']}
        self.assertEqual((by['webpod']['kind'], by['site.kube']['kind'], by['app']['pod']), ('pod', 'kube', 'webpod'))
        self.assertEqual(sorted(q['kind'] for q in listing['hosts'][0]['quadlet_infra']), ['build', 'image', 'network', 'volume'])
        got = run_workloads_page(listing, ['wl:h:podman:webpod', 'wl:h:podman:app', 'host:h'])
        pod, app, host = got
        self.assertEqual(pod['buttons'], [])
        self.assertIn('A Podman pod that its Quadlet unit web-pod.service runs as alice', pod['text'])
        self.assertNotIn('rootless container', pod['text'])
        self.assertIn('Containersapppgwebpod-infra', pod['text'])
        self.assertIn('Podwebpod', app['text'])
        self.assertIn('Unitapp.service', app['text'])
        self.assertIn('Quadlet volumespgdata (data-volume.service, alice)', host['text'])
        self.assertIn('Quadlet networkssystemd-lan (lan-network.service, alice)', host['text'])


# workloads.js under node, as manage.js runs above: the tree is built from a real listing, and the panel of each node named is drawn.
WORKLOADS_HARNESS = r"""
const fs = require('fs'), vm = require('vm');
const [kernelPath, pagePath, listingPath, ids] = process.argv.slice(2);
""" + PAGE_HARNESS.split('const sent = [];')[0].split("const [kernelPath, pagePath, held, steps] = process.argv.slice(2);")[1] + r"""
const panel = new Node_('div');
const ctx = {
  console, document: { createElement: (t) => new Node_(t) }, window: { addEventListener() {} }, location: { hash: '' }, addEventListener() {},
  getJSON: () => new Promise(() => {}), can: (p) => p !== 'nothing', notify() {}, fmtAgo: (t) => `ago ${t}`, setMe() {},
  $: (sel) => (sel === '#wl-panel' ? panel : new Node_('div')),
  text: (tag, s, cls) => { const e = new Node_(tag); e.textContent = s; if (cls) e.className = cls; return e; },
  button: (label, fn, cls) => { const b = new Node_('button'); b.textContent = label; b.className = cls || ''; b.addEventListener('click', fn); return b; },
};
vm.createContext(ctx);
const kernel = fs.readFileSync(kernelPath, 'utf8');
const start = kernel.indexOf('function sfNode(');
vm.runInContext(kernel.slice(start, kernel.indexOf('\n}\n', start) + 3) + '\nfunction el(t, a = {}, ...k) { return sfNode(t, a, ...k); }', ctx);
vm.runInContext(fs.readFileSync(pagePath, 'utf8'), ctx, { filename: 'workloads.js' });
const listing = JSON.parse(fs.readFileSync(listingPath, 'utf8'));
vm.runInContext(`WL.listing = ${JSON.stringify(listing)}; WL.listing.hosts = WL.listing.hosts.map((h) => ({ ...h, name: h.name ?? h.host })); WL.root = wlTree(WL.listing); WL.index = wlIndex(WL.root);`, ctx);
const out = [];
for (const id of ids.split(',')) {
  vm.runInContext(`WL.sel = ${JSON.stringify(id)}; wlPanel();`, ctx);
  out.push({ id, text: panel.textContent, buttons: panel.all().filter((n) => n.tagName === 'BUTTON').map((n) => n.textContent) });
}
process.stdout.write(JSON.stringify(out));
"""


def run_workloads_page(listing, ids):
    node = shutil.which('node')
    if not node:
        raise unittest.SkipTest('node is not installed')
    with tempfile.TemporaryDirectory() as tmp:
        js, data = Path(tmp) / 'harness.js', Path(tmp) / 'listing.json'
        js.write_text(WORKLOADS_HARNESS)
        data.write_text(json.dumps(listing))
        got = subprocess.run([node, str(js), str(STATIC / 'kernel.js'), str(STATIC / 'workloads.js'), str(data), ','.join(ids)],
                             capture_output=True, text=True, timeout=30, check=False)
    if got.returncode:
        raise AssertionError(got.stderr)
    return json.loads(got.stdout)


if __name__ == '__main__':
    unittest.main()
