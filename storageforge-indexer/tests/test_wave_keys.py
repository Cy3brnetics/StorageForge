"""Keys and secrets, finished end to end (re-audit package `keys`): the SSH CA page, the secret store's page, its rotation and policy,
Nebula certificate expiry, the rotation manual, and the SFNet signed directory.

The pages are driven for real without a browser: node loads kernel.js, ui.js and the page's own script against a small DOM, and every
request the page makes goes through Flask's test client to the real routes, so a body the page builds is the body the route takes."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import json
import os
import select
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
from storageforge_index import deploy, secretstore, server, users, vault
from signin import sign_in

NODE = shutil.which('node')
STATIC = Path(__file__).resolve().parent.parent / 'storageforge_index' / 'static'
SECRET = 's' * 48
PW = 'a long enough password'

# A DOM with what the pages use: elements, text, events that bubble, forms that submit, dialogs that open and close, and a selector
# engine for tag, #id, .class and [attr] with descendants. Requests leave through sfCodedFetch, as the kernel's one way out, and come
# back from Python on stdin as {id, status, body}.
HARNESS = r"""
'use strict';
const vm = require('vm');
const fs = require('fs');
const readline = require('readline');
class Ev { constructor(type, init = {}) { this.type = type; this.defaultPrevented = false; this.bubbles = true; Object.assign(this, init); }
  preventDefault() { this.defaultPrevented = true; } stopPropagation() { this.bubbles = false; } }
class Txt { constructor(s) { this.nodeType = 3; this.data = String(s); this.parentNode = null; }
  get textContent() { return this.data; } set textContent(v) { this.data = String(v); }
  remove() { if (this.parentNode) this.parentNode._drop(this); } get isConnected() { return !!this.parentNode && this.parentNode.isConnected; } }
const PROPS = ['id', 'type', 'value', 'placeholder', 'required', 'min', 'max', 'name', 'checked', 'rows', 'pattern', 'autocomplete',
               'inputmode', 'title', 'href', 'step', 'multiple', 'selected', 'readOnly', 'dateTime', 'open', 'maxLength', 'spellcheck'];
class El {
  constructor(tag) {
    this.nodeType = 1; this.tagName = tag.toUpperCase(); this.localName = tag.toLowerCase(); this.childNodes = []; this.parentNode = null;
    this.attrs = {}; this._l = {}; this.style = {}; this.dataset = {}; this.className = ''; this.hidden = false; this.disabled = false;
    for (const p of PROPS) if (!(p in this)) this[p] = ['type', 'id', 'placeholder', 'name', 'title'].includes(p) ? '' : ['checked', 'selected', 'required', 'multiple', 'readOnly', 'open'].includes(p) ? false : undefined;
    this._value = undefined;
    if (this.localName === 'input') this.type = 'text';
  }
  get value() { if (this.localName === 'select') { const o = this.options; const s = o.find((x) => x.selected) || o[0]; return this._value ?? (s ? s.value : ''); } return this._value ?? ''; }
  set value(v) { this._value = String(v); if (this.localName === 'select') for (const o of this.options) o.selected = o.value === this._value; }
  get options() { return this.querySelectorAll('option'); }
  get children() { return this.childNodes.filter((n) => n.nodeType === 1); }
  get firstChild() { return this.childNodes[0] || null; }
  get textContent() { return this.childNodes.map((n) => n.textContent).join(''); }
  set textContent(v) { this.replaceChildren(String(v)); }
  get innerText() { return this.textContent; }
  get classList() { const el = this; const list = () => el.className.split(/\s+/).filter(Boolean);
    return { add: (...c) => { el.className = [...new Set([...list(), ...c])].join(' '); }, remove: (...c) => { el.className = list().filter((x) => !c.includes(x)).join(' '); },
      contains: (c) => list().includes(c), toggle: (c, on) => { const has = list().includes(c); if (on ?? !has) el.classList.add(c); else el.classList.remove(c); } }; }
  get isConnected() { let n = this; while (n.parentNode) n = n.parentNode; return n === document.documentElement; }
  _adopt(k) { if (typeof k === 'string' || typeof k === 'number') k = new Txt(k); if (k.parentNode) k.parentNode._drop(k); k.parentNode = this; return k; }
  _drop(k) { const i = this.childNodes.indexOf(k); if (i >= 0) this.childNodes.splice(i, 1); k.parentNode = null; }
  append(...kids) { for (const k of kids) if (k != null) this.childNodes.push(this._adopt(k)); }
  appendChild(k) { this.append(k); return k; }
  prepend(...kids) { this.childNodes.unshift(...kids.filter((k) => k != null).map((k) => this._adopt(k))); }
  replaceChildren(...kids) { for (const k of [...this.childNodes]) this._drop(k); this.append(...kids); }
  remove() { if (this.parentNode) this.parentNode._drop(this); }
  setAttribute(k, v) { this.attrs[k] = String(v); if (k === 'open') this.open = true; if (k === 'id') this.id = String(v); }
  getAttribute(k) { return k === 'id' ? (this.id || null) : k in this.attrs ? this.attrs[k] : null; }
  hasAttribute(k) { return this.getAttribute(k) !== null; }
  removeAttribute(k) { delete this.attrs[k]; if (k === 'open') this.open = false; }
  addEventListener(t, fn) { (this._l[t] = this._l[t] || []).push(fn); }
  removeEventListener(t, fn) { this._l[t] = (this._l[t] || []).filter((f) => f !== fn); }
  dispatchEvent(ev) { if (!ev.target) ev.target = this; ev.currentTarget = this; for (const fn of [...(this._l[ev.type] || [])]) fn.call(this, ev);
    if (ev.bubbles && this.parentNode && this.parentNode.dispatchEvent) this.parentNode.dispatchEvent(ev); return !ev.defaultPrevented; }
  click() { if (this.disabled) return; const ev = new Ev('click'); this.dispatchEvent(ev);
    if (!ev.defaultPrevented && this.localName === 'button' && (this.type || 'submit') === 'submit') { const f = this.closest('form'); if (f) f.requestSubmit(); }
    if (this.localName === 'input' && this.type === 'checkbox') { this.checked = !this.checked; this.dispatchEvent(new Ev('change')); } }
  requestSubmit() { const ev = new Ev('submit'); this.dispatchEvent(ev); if (!ev.defaultPrevented && this.attrs.method === 'dialog') { const d = this.closest('dialog'); if (d) d.close(); } }
  reset() { for (const e of this.querySelectorAll('input, textarea, select')) { if (e.type === 'checkbox') e.checked = false; else e._value = undefined; } }
  focus() { document.activeElement = this; } blur() {} select() {} scrollIntoView() {}
  showModal() { this.open = true; this.attrs.open = ''; } show() { this.showModal(); }
  close() { if (!this.open) return; this.open = false; delete this.attrs.open; this.dispatchEvent(Object.assign(new Ev('close'), { bubbles: false })); }
  closest(sel) { let n = this; while (n && n.nodeType === 1) { if (n.matches(sel)) return n; n = n.parentNode; } return null; }
  matches(sel) { return sel.split(',').some((g) => matchChain(this, g.trim().split(/\s+/))); }
  querySelectorAll(sel) { const out = []; const walk = (n) => { for (const k of n.childNodes) if (k.nodeType === 1) { if (k.matches(sel)) out.push(k); walk(k); } }; walk(this); return out; }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  getBoundingClientRect() { return { top: 0, left: 0, width: 0, height: 0 }; }
}
function matchOne(el, c) {
  const re = /([#.]?[\w-]+|\[[^\]]+\])/g; let m;
  while ((m = re.exec(c))) {
    const t = m[1];
    if (t[0] === '#') { if (el.id !== t.slice(1)) return false; }
    else if (t[0] === '.') { if (!el.className.split(/\s+/).includes(t.slice(1))) return false; }
    else if (t[0] === '[') { const [k, v] = t.slice(1, -1).split('='); const have = k === 'open' ? (el.open ? '' : null) : el.getAttribute(k) ?? (el[k] != null && el[k] !== false && el[k] !== '' ? String(el[k]) : null);
      if (have === null || (v !== undefined && have !== v.replace(/^["']|["']$/g, ''))) return false; }
    else if (el.localName !== t.toLowerCase()) return false;
  }
  return true;
}
function matchChain(el, parts) {
  if (!matchOne(el, parts[parts.length - 1])) return false;
  let rest = parts.slice(0, -1), n = el.parentNode;
  while (rest.length && n && n.nodeType === 1) { if (matchOne(n, rest[rest.length - 1])) rest = rest.slice(0, -1); n = n.parentNode; }
  return !rest.length;
}
const html = new El('html'); const body = new El('body'); html.append(body);
globalThis.document = { documentElement: html, body, activeElement: body, createElement: (t) => new El(t), createTextNode: (s) => new Txt(s),
  querySelector: (s) => html.querySelector(s), querySelectorAll: (s) => html.querySelectorAll(s), getElementById: (id) => html.querySelector('#' + id),
  addEventListener() {}, removeEventListener() {} };
globalThis.window = globalThis;
globalThis.addEventListener = () => {};
globalThis.location = { href: 'http://sf.test/admin', pathname: '/admin', search: '', hash: '', origin: 'http://sf.test', assign() {}, replace() {} };
globalThis.history = { pushState() {}, replaceState() {} };
globalThis.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
const store = new Map();
globalThis.localStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) };
globalThis.sessionStorage = globalThis.localStorage;
globalThis.CLIPBOARD = [];
Object.defineProperty(globalThis, 'navigator', { value: { clipboard: { writeText: async (s) => { CLIPBOARD.push(s); } }, userAgent: 'node' }, configurable: true });
globalThis.getSelection = () => ({ selectAllChildren() {} });
globalThis.requestAnimationFrame = (f) => setTimeout(f, 0);
globalThis.sfSignedOut = Object.assign(() => {}, { gone: false });
// the bridge to Python
let seq = 0; const waiting = new Map();
const say = (o) => process.stdout.write(JSON.stringify(o) + '\n');
readline.createInterface({ input: process.stdin }).on('line', (line) => { const r = JSON.parse(line); const ok = waiting.get(r.id); waiting.delete(r.id); ok(r); });
globalThis.REQUESTS = [];
globalThis.BRIDGE = (path, init = {}) => new Promise((ok) => { const id = ++seq; waiting.set(id, ok);
  const req = { id, path, method: (init.method || 'GET').toUpperCase(), body: init.body ?? null }; REQUESTS.push(req); say({ req }); })
  .then((r) => new Response(r.status === 204 ? null : r.body, { status: r.status, headers: { 'Content-Type': r.ctype || 'application/json' } }));
globalThis.fetch = (path, init) => BRIDGE(String(path), init);       // what the kernel sends before the line below takes over
globalThis.done = (result) => { say({ done: result === undefined ? null : result }); process.exit(0); };
const fail = (err) => { say({ error: String(err && err.stack || err) }); process.exit(1); };
process.on('unhandledRejection', fail); process.on('uncaughtException', fail);
// helpers for the test's own script
globalThis.sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
globalThis.until = async (fn, what = 'a condition', ms = 5000) => { const end = Date.now() + ms; for (;;) { const v = fn(); if (v) return v; if (Date.now() > end) throw new Error('timed out waiting for ' + what + '\n' + body.textContent.slice(0, 3000)); await sleep(5); } };
globalThis.byText = (sel, t, root = document) => (root.querySelectorAll ? root : document).querySelectorAll(sel).find((e) => e.textContent.includes(t)) || null;
globalThis.openDialog = () => document.querySelectorAll('dialog').find((d) => d.open) || null;
globalThis.field = (root, label) => { const l = root.querySelectorAll('label').find((x) => x.textContent.includes(label)); if (!l) throw new Error('no field ' + label); return l.querySelector('input, textarea, select'); };
const files = JSON.parse(process.argv[2]);
for (const f of files) vm.runInThisContext(fs.readFileSync(f, 'utf8'), { filename: f });
vm.runInThisContext('sfCodedFetch = (path, init) => BRIDGE(path, init);', { filename: 'bridge' });
for (const [name, fn] of Object.entries({ showTab: () => {}, loadKeys: async () => {}, loadChanges: () => {} })) if (typeof globalThis[name] === 'undefined') globalThis[name] = fn;
vm.runInThisContext('(async () => {\n' + fs.readFileSync(process.argv[3], 'utf8') + '\n})().catch((e) => { throw e; });', { filename: 'test-script' });
"""


@unittest.skipUnless(NODE, 'needs node')
class PageCase(unittest.TestCase):
    """A database with two hosts and an unlocked vault, an admin signed in through the test client, and a way to run a page's script."""
    PAGES = ('kernel.js', 'ui.js')

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': SECRET, 'XDG_RUNTIME_DIR': str(self.tmp), 'STORAGEFORGE_RUNTIME_DIR': str(self.tmp)})
        env.start()
        self.addCleanup(env.stop)
        for name in ('STORAGEFORGE_ENCLAVE', 'STORAGEFORGE_VAULT_SECRET_FILE'):
            os.environ.pop(name, None)
        self.db = dbfactory.make(self, self.tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        vault.Vault(self.db, self.conn, SECRET.encode()).init()
        self.v = vault.Vault(self.db, self.conn).unlock()
        self.addCleanup(self.v.close)
        for host in ('web', 'nas'):
            self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES (:h, :h, 'scan', '{}')", {'h': host})
        self.app = server.create_app(server.App(self.db), 's' * 48)

    def client(self, role='admin'):
        users.create(self.conn, role, PW, role)
        c = self.app.test_client()
        self.assertEqual(sign_in(c, role).status_code, 200)
        return c

    def page(self, client, script: str, files=(), timeout=30):
        """Runs script (the body of an async function) after the page's files, answering its requests from client. Returns
        (what the script passed to done(), the requests the page made, each with the reply it got)."""
        harness, test = self.tmp / 'harness.js', self.tmp / 'script.js'
        harness.write_text(HARNESS)
        test.write_text(script)
        paths = [str(STATIC / f) for f in (*self.PAGES, *files)]
        p = subprocess.Popen([NODE, str(harness), json.dumps(paths), str(test)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        def close():
            if p.poll() is None:
                p.kill()
            p.wait()
            for f in (p.stdin, p.stdout, p.stderr):
                try:
                    f.close()
                except BrokenPipeError:     # node ended with a reply still buffered for it
                    pass
        self.addCleanup(close)
        seen, end, buf = [], time.monotonic() + timeout, b''
        while True:
            ready, _, _ = select.select([p.stdout], [], [], max(0.0, end - time.monotonic()))
            if not ready:
                p.kill()
                self.fail(f'the page did not finish: {p.stderr.read().decode()[-2000:]}')
            chunk = os.read(p.stdout.fileno(), 65536)
            if not chunk:
                p.wait()
                self.fail(f'node ended without an answer: {p.stderr.read().decode()[-3000:]}')
            buf += chunk
            while b'\n' in buf:
                line, buf = buf.split(b'\n', 1)
                msg = json.loads(line)
                if 'error' in msg:
                    p.wait()
                    self.fail(f'the page failed: {msg["error"]}')
                if 'done' in msg:
                    p.wait(timeout=10)
                    return msg['done'], seen
                req = msg['req']
                res = client.open(req['path'], method=req['method'], data=req['body'], content_type='application/json' if req['body'] is not None else None)
                body = res.get_data(as_text=True)
                seen.append({**req, 'json': json.loads(req['body']) if req['body'] else None, 'status': res.status_code, 'reply': body})
                try:
                    p.stdin.write((json.dumps({'id': req['id'], 'status': res.status_code, 'body': body, 'ctype': res.content_type}) + '\n').encode())
                    p.stdin.flush()
                except BrokenPipeError:
                    pass        # the page said done() without waiting for this reply and node ended: its done line is read next

    def sent(self, seen, method, path):
        """The JSON bodies the page sent to one route."""
        return [s['json'] for s in seen if s['method'] == method and s['path'].split('?')[0] == path]


def ed25519_line(comment='you@laptop') -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    pub = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    return f'{pub} {comment}'


def read_cert(line: str):
    from cryptography.hazmat.primitives import serialization
    cert = serialization.load_ssh_public_identity(line.encode())
    cert.verify_cert_signature()
    return cert


ADMIN_PAGE = r"""
for (const id of ['sshcabox', 'sshcamsg', 'secretbox', 'secretmsg', 'secretonce']) document.body.append(Object.assign(document.createElement('div'), { id }));
setMe(await sfMe());
"""


class SshCaPage(PageCase):
    """4.2: Keys, SSH certificates. The page makes the CA, shows the @cert-authority line, stages trust with the accounts and the
    rollback timer chosen, and issues a user certificate for a pasted key, each through the real routes."""

    def test_make_the_ca_see_known_hosts_stage_trust_and_issue_a_user_certificate(self):
        from storageforge_index import sshcerts
        admin = self.client()
        key = ed25519_line()
        script = ADMIN_PAGE + r"""
await loadSshCa();
byText('#sshcabox button', 'Make the SSH CA').click();
await until(() => document.querySelector('#sshcabox code.known-hosts'), 'the known_hosts line');
const knownHosts = document.querySelector('#sshcabox code.known-hosts').textContent;
// trust on nas, for two accounts, with a 15 minute timer
const nas = document.querySelectorAll('#sshcabox li').find((li) => li.firstChild.textContent === 'nas');
byText('button', 'Stage trust', nas).click();
let dlg = await until(openDialog, 'the trust dialog');
field(dlg, 'Accounts a certificate may log in as').value = 'root, backup';
field(dlg, 'Roll back after minutes').value = '15';
dlg.querySelector('button[type=submit]').click();
await until(() => /staged in plan #\d+/.test(document.querySelector('#sshcamsg').textContent), 'the staged plan');
const staged = document.querySelector('#sshcamsg').textContent;
// a bad rollback is refused in the dialog and nothing is sent
const web = document.querySelectorAll('#sshcabox li').find((li) => li.firstChild.textContent === 'web');
byText('button', 'Stage trust', web).click();
dlg = await until(openDialog, 'the second trust dialog');
field(dlg, 'Roll back after minutes').value = '500';
dlg.querySelector('button[type=submit]').click();
const refused = dlg.querySelector('.sf-err').textContent;
field(dlg, 'Roll back after minutes').value = '';
field(dlg, 'Accounts a certificate may log in as').value = 'deploy';
dlg.querySelector('button[type=submit]').click();
await until(() => !openDialog(), 'the dialog to close');
await until(() => REQUESTS.filter((r) => r.path === '/api/keys/ssh-ca/plan').length === 2, 'the second plan');
await sleep(20);
// a user certificate for a pasted key
const form = byText('#sshcabox details', 'Issue a user SSH certificate');
field(form, 'User SSH public key').value = KEY;
field(form, 'Host').value = 'nas';
field(form, 'Accounts on that host').value = 'alice, bob';
field(form, 'Valid for').value = '2';
form.querySelector('button[type=submit]').click();
await until(() => document.querySelector('#sshcabox pre.user-cert') && !document.querySelector('#sshcabox pre.user-cert').hidden, 'the certificate');
done({ knownHosts, staged, refused, cert: document.querySelector('#sshcabox pre.user-cert').textContent, msg: document.querySelector('#sshcamsg').textContent,
       listed: document.querySelector('#sshcabox').textContent.includes('alice@nas, bob@nas') });
""".replace('KEY', json.dumps(key))
        got, seen = self.page(admin, script, ('sshcaview.js',))
        ca = sshcerts.ca_public(self.conn)
        self.assertEqual(got['knownHosts'], f'@cert-authority * {ca}')
        self.assertIn('1 step staged in plan', got['staged'])
        self.assertIn('1 to 120 minutes', got['refused'])
        plans = self.sent(seen, 'POST', '/api/keys/ssh-ca/plan')
        self.assertEqual(plans, [{'kind': 'trust', 'hosts': ['nas'], 'host_cert': False, 'users': 'root,backup', 'rollback': 15},
                                 {'kind': 'trust', 'hosts': ['web'], 'host_cert': False, 'users': 'deploy', 'rollback': ''}])
        tasks = [json.loads(r[0]) for r in self.conn.all("SELECT body_json FROM change_plans WHERE name LIKE 'Trust the SSH CA%' ORDER BY plan_id")]
        params = [(t['tasks'][0]['host'], t['tasks'][0]['params']['users'], t['tasks'][0]['params']['rollback']) for t in tasks]
        self.assertEqual(params, [('nas', 'root,backup', '15'), ('web', 'deploy', '')])
        body = self.sent(seen, 'POST', '/api/keys/ssh-ca/user-certificate')
        self.assertEqual(body, [{'public_key': key, 'host': 'nas', 'users': ['alice', 'bob'], 'seconds': 7200}])
        cert = read_cert(got['cert'])
        self.assertEqual(cert.valid_principals, [b'alice@nas', b'bob@nas'])
        self.assertAlmostEqual(cert.valid_before - time.time(), 7200, delta=30)          # valid_after is a minute early, for clocks that are behind
        self.assertEqual(cert.extensions, {b'permit-pty': b''})
        from cryptography.hazmat.primitives import serialization
        self.assertEqual(' '.join(key.split()[:2]), cert.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode())
        self.assertIn('alice@nas, bob@nas', got['msg'])
        self.assertTrue(got['listed'], 'the new certificate is in the list drawn again')
        row = self.conn.one("SELECT kind, purpose, host, principals FROM ssh_certificates WHERE purpose = 'user'")
        self.assertEqual(row, {'kind': 'user', 'purpose': 'user', 'host': 'nas', 'principals': 'alice@nas,bob@nas'})
        audit = [json.loads(r[0]) for r in self.conn.all("SELECT detail_json FROM audit_log WHERE action = 'sshca.issue'")]
        self.assertEqual(audit[0]['principals'], ['alice@nas', 'bob@nas'])


class SshCaUserCertificateRoute(PageCase):
    """4.2: POST /api/keys/ssh-ca/user-certificate takes the body the page builds, and refuses what would open more than one host."""

    def setUp(self):
        super().setUp()
        from storageforge_index import sshcerts
        sshcerts.ensure_ca(self.v)

    def test_the_page_body_and_its_refusals(self):
        admin, key = self.client(), ed25519_line()
        ok = admin.post('/api/keys/ssh-ca/user-certificate', json={'public_key': key, 'host': 'web', 'users': ['root'], 'seconds': 3600})
        self.assertEqual(ok.status_code, 201, ok.get_json())
        self.assertEqual(ok.get_json()['principals'], ['root@web'])
        self.assertEqual(read_cert(ok.get_json()['certificate']).valid_principals, [b'root@web'])
        for body, code in (({'host': '*'}, 404), ({'host': 'ghost'}, 404), ({'users': []}, 400), ({'users': ['Bad Name!']}, 400),
                           ({'seconds': 60}, 400), ({'seconds': 8 * 86400}, 400), ({'seconds': '3600'}, 400),
                           ({'public_key': 'ssh-ed25519 notbase64!'}, 400), ({'public_key': '-----BEGIN OPENSSH PRIVATE KEY-----'}, 400),
                           ({'public_key': ok.get_json()['certificate']}, 400)):
            r = admin.post('/api/keys/ssh-ca/user-certificate', json={'public_key': key, 'host': 'web', 'users': ['root'], 'seconds': 3600, **body})
            self.assertEqual(r.status_code, code, (body, r.get_json()))
        self.assertEqual(self.conn.scalar("SELECT COUNT(*) FROM ssh_certificates WHERE purpose = 'user'"), 1)
        viewer = self.client('viewer')
        self.assertEqual(viewer.post('/api/keys/ssh-ca/user-certificate', json={'public_key': key, 'host': 'web', 'users': ['root'], 'seconds': 3600}).status_code, 403)
        # the vault-key form still works, and now says its principal as a list too
        self.v.generate_key('ops')
        vk = admin.post('/api/keys/ssh-ca/user-certificate', json={'key_name': 'ops', 'user': 'alice', 'host': 'nas'})
        self.assertEqual((vk.status_code, vk.get_json()['principals']), (201, ['alice@nas']))


class FakeHosts:
    """deploy.run as storageforge-run does it once the signature is checked: bash runs the script with its arguments and the rest of
    stdin, against a folder standing in for /run/storageforge/secrets on each host (as test_secretstore.Rotate does)."""

    def fake_hosts(self, *names):
        self.dirs = {h: self.tmp / 'hosts' / h for h in names}
        for d in self.dirs.values():
            d.mkdir(parents=True)
        self.runs, self.outputs, self.fail_on = [], [], set()
        for name, fn in (('ready', lambda conn, h: True), ('canonical', lambda conn, h: h), ('run', self.fake_run)):
            p = mock.patch.object(deploy, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def fake_run(self, db, host, script, args=(), *, kind, ref=None, mode='report', actor=None, data=None, timeout=1800, **kw):
        stdin = b''.join(data) if data and not isinstance(data, bytes) else (data or b'')
        self.runs.append((host, list(args), stdin))
        if (host, args[1] if len(args) > 1 else '') in self.fail_on:
            return {'status': 'failed', 'output': 'ssh: connect to host refused\n', 'run_id': len(self.runs)}
        p = subprocess.run(['bash', '-c', script, 'storageforge-run', *args], input=stdin, capture_output=True, timeout=30,
                           env={**os.environ, 'SF_SECRET_DIR': str(self.dirs[host]), 'SF_ROOT': str(self.dirs[host])})
        out = (p.stdout + p.stderr).decode()
        self.outputs.append(out)
        return {'status': 'ok' if p.returncode == 0 else 'failed', 'output': out, 'run_id': len(self.runs)}


SECRETS_PAGE = ADMIN_PAGE + r"""
await loadSecrets();
const rowOf = (name) => document.querySelectorAll('#secretbox li').find((li) => li.firstChild.textContent === name);
"""


class GivenSecretWeb(FakeHosts, PageCase):
    """4.3: a secret a person gives is stored from the page, one line or several, and rotated from it with its lines kept."""

    def test_the_route_stores_one_line_and_several_and_answers_without_the_value(self):
        admin = self.client()
        one = admin.post('/api/keys/secrets', json={'name': 'tskey', 'value': 'tskey-auth-abc123', 'hosts': 'web'})
        self.assertEqual(one.status_code, 201, one.get_json())
        self.assertNotIn('tskey-auth-abc123', one.get_data(as_text=True))
        self.assertNotIn('value', one.get_json())
        self.assertEqual((one.get_json()['secret']['origin'], one.get_json()['secret']['kind'], one.get_json()['secret']['policy']['hosts']), ('given', None, ['web']))
        two = admin.post('/api/keys/secrets', json={'name': 'gdrive', 'value': 'client_id = a\r\ntoken = {"x": 1}\n'})
        self.assertEqual(two.status_code, 201, two.get_json())
        self.assertNotIn('client_id', two.get_data(as_text=True))
        self.assertEqual((two.get_json()['secret']['origin'], two.get_json()['secret']['kind']), ('given', 'lines'))
        self.assertEqual(self.v.credential('tskey', host='web')['password'], 'tskey-auth-abc123')
        self.assertEqual(self.v.credential('gdrive')['password'], 'client_id = a\ntoken = {"x": 1}')
        self.assertEqual(admin.post('/api/keys/secrets', json={'name': 'nul', 'value': 'a\0b'}).status_code, 400)
        actions = [r[0] for r in self.conn.all("SELECT action FROM audit_log WHERE action LIKE 'secret.%' ORDER BY audit_id")]
        self.assertEqual(actions, ['secret.add', 'secret.add'])

    def test_a_secret_given_with_lines_is_rotated_with_them_and_refuses_one_line(self):
        self.fake_hosts('web')
        admin = self.client()
        self.assertEqual(admin.post('/api/keys/secrets', json={'name': 'gd', 'value': 'client_id = old\ntoken = old'}).status_code, 201)
        secretstore.delivered(self.conn, 'gd', 'web', 'rclone-mount', 'plan')
        (self.dirs['web'] / 'gd').write_text('client_id = old\ntoken = old\n')
        flat = admin.post('/api/keys/secrets/gd/rotate', json={'value': 'client_id = new token = new'})
        self.assertEqual(flat.status_code, 400)
        self.assertIn('several lines', flat.get_json()['error'])
        self.assertEqual(self.runs, [], 'nothing was sent')
        got = admin.post('/api/keys/secrets/gd/rotate', json={'value': 'client_id = new\ntoken = new', 'lines': True})
        self.assertEqual(got.status_code, 200, got.get_json())
        self.assertNotIn('token = new', got.get_data(as_text=True))
        self.assertEqual(self.v.credential('gd')['password'], 'client_id = new\ntoken = new')
        self.assertEqual((self.dirs['web'] / 'gd').read_text(), 'client_id = new\ntoken = new\n')
        self.assertEqual(secretstore.meta(self.conn, 'gd')['kind'], 'lines')
        # said to be one line now: taken, and the next rotation takes one line without being told
        self.assertEqual(admin.post('/api/keys/secrets/gd/rotate', json={'value': 'single', 'lines': False}).status_code, 400)
        self.assertEqual(admin.post('/api/keys/secrets/gd/rotate', json={'value': 'single', 'lines': True}).status_code, 200)
        self.assertEqual((self.dirs['web'] / 'gd').read_text(), 'single\n')

    def test_the_page_stores_and_rotates_several_lines_unflattened(self):
        self.fake_hosts('web')
        admin = self.client()
        script = SECRETS_PAGE + r"""
const form = byText('#secretbox details', 'Make or store a secret');
field(form, 'Name').value = 'gd';
field(form, 'Or supply your own value').value = 'client_id = old\ntoken = old';
form.querySelector('button[type=submit]').click();
await until(() => rowOf('gd'), 'the stored secret');
const listed = rowOf('gd').textContent;
done({ listed, once: document.querySelector('#secretonce').hidden });
"""
        got, seen = self.page(admin, script, ('secretsview.js',))
        self.assertIn('given by a person, several lines', got['listed'])
        self.assertTrue(got['once'], 'a given value is not shown back')
        self.assertEqual(self.sent(seen, 'POST', '/api/keys/secrets')[0]['value'], 'client_id = old\ntoken = old')
        self.assertEqual(self.v.credential('gd')['password'], 'client_id = old\ntoken = old')
        secretstore.delivered(self.conn, 'gd', 'web', 'rclone-mount', 'plan')
        (self.dirs['web'] / 'gd').write_text('client_id = old\ntoken = old\n')
        script = SECRETS_PAGE + r"""
byText('button', 'Rotate', rowOf('gd')).click();
const dlg = await until(openDialog, 'the rotate dialog');
const box = field(dlg, 'New secret value');
const ticked = field(dlg, 'several lines').checked;
box.value = 'client_id = new\ntoken = new\n';
dlg.querySelector('button[type=submit]').click();
await until(() => /Rotated/.test(document.querySelector('#secretmsg').textContent), 'the rotation');
done({ tag: box.localName, ticked, msg: document.querySelector('#secretmsg').textContent });
"""
        got, seen = self.page(admin, script, ('secretsview.js',))
        self.assertEqual((got['tag'], got['ticked']), ('textarea', True))
        self.assertEqual(self.sent(seen, 'POST', '/api/keys/secrets/gd/rotate'), [{'value': 'client_id = new\ntoken = new', 'lines': True}])
        self.assertIn('Rotated on 1 host', got['msg'])
        self.assertEqual(self.v.credential('gd')['password'], 'client_id = new\ntoken = new')
        self.assertEqual((self.dirs['web'] / 'gd').read_text(), 'client_id = new\ntoken = new\n')


class SecretPolicy(PageCase):
    """4.3: a stored secret's policy is changed or taken off from the web, as `vault secret-policy` does: released once under the old
    policy and sealed again under the new, keeping how and when it was made."""

    def test_set_policy_keeps_how_it_was_made_and_the_new_policy_binds(self):
        row, value = secretstore.make(self.v, self.conn, 'grafana', 'password', 20, {'steps': ['secret-file'], 'hosts': ['web'], 'platforms': [], 'sensitive': False})
        self.conn.execute("UPDATE device_credentials SET value_rotated_at = 1700000000 WHERE name = 'grafana'")
        before = secretstore.meta(self.conn, 'grafana')
        secretstore.set_policy(self.v, self.conn, 'grafana', {'steps': [], 'hosts': ['nas'], 'platforms': [], 'sensitive': False})
        after = secretstore.meta(self.conn, 'grafana')
        for k in ('origin', 'kind', 'length', 'created_at', 'value_rotated_at'):
            self.assertEqual(after[k], before[k], k)
        self.assertEqual(after['policy']['hosts'], ['nas'])
        self.assertEqual(self.v.credential('grafana', host='nas')['password'], value)
        with self.assertRaises(vault.NotReleased):
            self.v.credential('grafana', host='web', step='secret-file')
        secretstore.set_policy(self.v, self.conn, 'grafana', None)
        self.assertIsNone(secretstore.meta(self.conn, 'grafana')['policy'])
        self.assertEqual(self.v.credential('grafana', host='web')['password'], value)
        with self.assertRaises(LookupError):
            secretstore.set_policy(self.v, self.conn, 'ghost', None)

    def test_the_route_sets_and_clears_it_and_refuses_what_is_not_a_secret(self):
        _, value = secretstore.make(self.v, self.conn, 'tok', 'token')
        admin = self.client()
        r = admin.put('/api/keys/secrets/tok/policy', json={'hosts': 'web', 'steps': 'tailscale', 'sensitive': True})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertNotIn(value, r.get_data(as_text=True))
        listed = {s['name']: s for s in admin.get('/api/keys/secrets').get_json()['secrets']}
        self.assertEqual(listed['tok']['policy'], {'steps': ['tailscale'], 'hosts': ['web'], 'platforms': [], 'sensitive': True})
        with self.assertRaises(vault.NotReleased):
            self.v.credential('tok', host='nas', step='tailscale')
        self.assertEqual(admin.put('/api/keys/secrets/tok/policy', json={}).status_code, 400, 'naming nothing is not taking it off')
        self.assertEqual(admin.put('/api/keys/secrets/tok/policy', json={'none': True}).status_code, 200)
        self.assertIsNone(secretstore.meta(self.conn, 'tok')['policy'])
        self.assertEqual(self.v.credential('tok', host='nas')['password'], value)
        self.assertEqual(admin.put('/api/keys/secrets/ghost/policy', json={'none': True}).status_code, 404)
        self.v.store_credential('switch', 'admin', 'device-password')                 # a network device's login, not a step's secret
        self.assertEqual(admin.put('/api/keys/secrets/switch/policy', json={'none': True}).status_code, 404)
        audit = [(r[0], json.loads(r[1])) for r in self.conn.all("SELECT outcome, detail_json FROM audit_log WHERE action = 'secret.policy' ORDER BY audit_id")]
        self.assertEqual([(o, d['name'], d['policy']) for o, d in audit],
                         [('ok', 'tok', {'steps': ['tailscale'], 'hosts': ['web'], 'platforms': [], 'sensitive': True}), ('ok', 'tok', None)])
        viewer = self.client('viewer')
        self.assertEqual(viewer.put('/api/keys/secrets/tok/policy', json={'none': True}).status_code, 403)

    def test_the_page_edits_the_policy_prefilled_and_takes_it_off(self):
        secretstore.make(self.v, self.conn, 'grafana', 'password', 20, {'steps': ['secret-file'], 'hosts': [], 'platforms': [], 'sensitive': False})
        admin = self.client()
        script = SECRETS_PAGE + r"""
byText('button', 'Policy', rowOf('grafana')).click();
let dlg = await until(openDialog, 'the policy dialog');
const prefilled = field(dlg, 'Only for these steps').value;
field(dlg, 'Only for these hosts').value = 'web nas';
dlg.querySelector('button[type=submit]').click();
await until(() => /released only as its policy says/.test(document.querySelector('#secretmsg').textContent), 'the saved policy');
await until(() => rowOf('grafana').textContent.includes('hosts nas, web'), 'the list drawn again (sorted, as the vault keeps a policy)');
byText('button', 'Policy', rowOf('grafana')).click();
dlg = await until(openDialog, 'the policy dialog again');
const hostsAgain = field(dlg, 'Only for these hosts').value;
field(dlg, 'Only for these steps').value = '';
field(dlg, 'Only for these hosts').value = '';
dlg.querySelector('button[type=submit]').click();
await until(() => /has no policy now/.test(document.querySelector('#secretmsg').textContent), 'the policy taken off');
done({ prefilled, hostsAgain });
"""
        got, seen = self.page(admin, script, ('secretsview.js',))
        self.assertEqual((got['prefilled'], got['hostsAgain']), ('secret-file', 'nas web'))
        bodies = self.sent(seen, 'PUT', '/api/keys/secrets/grafana/policy')
        self.assertEqual(bodies, [{'steps': 'secret-file', 'hosts': 'web nas', 'platforms': '', 'sensitive': False}, {'none': True}])
        self.assertIsNone(secretstore.meta(self.conn, 'grafana')['policy'])


class SendSecret(FakeHosts, PageCase):
    """4.3: a stored secret sent to one host from the web, through a signed run with the host's deploy key, as vault send-secret does
    over the operator's own ssh."""

    def setUp(self):
        super().setUp()
        self.fake_hosts('web', 'nas')
        _, self.value = secretstore.make(self.v, self.conn, 'app', 'token', 32, {'steps': ['secret-file'], 'hosts': ['web'], 'platforms': [], 'sensitive': False})

    def test_sent_on_stdin_written_private_and_recorded_for_the_next_rotation(self):
        got = secretstore.send(self.db, self.conn, self.v, 'app', 'web', 'gabe', 'secret-file')
        self.assertTrue(got['sent'], self.outputs)
        f = self.dirs['web'] / 'app'
        self.assertEqual(f.read_text(), self.value + '\n')
        self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
        self.assertEqual(sorted(p.name for p in self.dirs['web'].iterdir()), ['app'], 'no part file left')
        host, args, stdin = self.runs[0]
        self.assertEqual((host, args), ('web', ['app', 'send']))
        self.assertNotIn(self.value, ' '.join(args))
        self.assertIn(base64.b64encode((self.value + '\n').encode()), stdin)
        self.assertNotIn(self.value, ''.join(self.outputs))
        self.assertEqual(self.conn.all("SELECT host, step, how FROM secret_deliveries WHERE name = 'app'"), [('web', 'secret-file', 'send-secret')])
        self.assertEqual([h['host'] for h in secretstore.rotate_plan(self.conn, 'app')['hosts']], ['web'])
        # its policy names web and secret-file: another host or step is refused before anything runs
        for host, step in (('nas', 'secret-file'), ('web', 'tailscale')):
            with self.assertRaises(vault.NotReleased):
                secretstore.send(self.db, self.conn, self.v, 'app', host, 'gabe', step)
        self.assertEqual(len(self.runs), 1)
        with mock.patch.object(deploy, 'ready', lambda conn, h: False), self.assertRaises(secretstore.SecretError):
            secretstore.send(self.db, self.conn, self.v, 'app', 'web', 'gabe', 'secret-file')
        for bad, exc in ((('ghost', 'secret-file'), LookupError), (('web', 'Bad Step'), secretstore.SecretError)):
            with self.assertRaises(exc):
                secretstore.send(self.db, self.conn, self.v, 'app', *bad[:1], 'gabe', bad[1])
        self.assertEqual(len(self.runs), 1)

    def test_the_route_and_who_may_use_it(self):
        admin = self.client()
        r = admin.post('/api/keys/secrets/app/send', json={'host': 'web', 'step': 'secret-file'})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertNotIn(self.value, r.get_data(as_text=True))
        self.assertEqual((self.dirs['web'] / 'app').read_text(), self.value + '\n')
        refused = admin.post('/api/keys/secrets/app/send', json={'host': 'nas', 'step': 'secret-file'})
        self.assertEqual(refused.status_code, 400)
        self.assertIn('not sent', refused.get_json()['error'])
        self.assertFalse((self.dirs['nas'] / 'app').exists())
        self.assertEqual(admin.post('/api/keys/secrets/ghost/send', json={'host': 'web'}).status_code, 404)
        self.assertEqual(admin.post('/api/keys/secrets/app/send', json={'host': 'ghost'}).status_code, 404)
        self.fail_on.add(('web', 'send'))
        self.assertEqual(admin.post('/api/keys/secrets/app/send', json={'host': 'web', 'step': 'secret-file'}).status_code, 409)
        audit = [(r[0], r[1]) for r in self.conn.all("SELECT outcome, target_host FROM audit_log WHERE action = 'secret.send' ORDER BY audit_id")]
        self.assertEqual(audit, [('ok', 'web'), ('failed', 'nas'), ('failed', 'web')])
        self.assertEqual(self.client('viewer').post('/api/keys/secrets/app/send', json={'host': 'web'}).status_code, 403)
        users.create(self.conn, 'keykeeper', PW, 'admin')
        self.conn.execute("UPDATE users SET role = 'operator' WHERE username = 'keykeeper'")          # deploys, but not keys.manage
        op = self.app.test_client()
        self.assertEqual(sign_in(op, 'keykeeper').status_code, 200)
        self.assertEqual(op.post('/api/keys/secrets/app/send', json={'host': 'web'}).status_code, 403)

    def test_the_page_sends_it_with_the_host_its_policy_names(self):
        admin = self.client()
        script = SECRETS_PAGE + r"""
byText('button', 'Send to host', rowOf('app')).click();
const dlg = await until(openDialog, 'the send dialog');
const host = field(dlg, 'Host').value, step = field(dlg, 'The step that will read it').value;
dlg.querySelector('button[type=submit]').click();
await until(() => /is in \/run\/storageforge\/secrets on web/.test(document.querySelector('#secretmsg').textContent), 'the send');
await until(() => rowOf('app').textContent.includes('on web'), 'the delivery listed');
done({ host, step });
"""
        got, seen = self.page(admin, script, ('secretsview.js',))
        self.assertEqual(got, {'host': 'web', 'step': 'secret-file'})
        self.assertEqual(self.sent(seen, 'POST', '/api/keys/secrets/app/send'), [{'host': 'web', 'step': 'secret-file'}])
        self.assertEqual((self.dirs['web'] / 'app').read_text(), self.value + '\n')

    def test_the_command_sends_it_on_ssh_stdin_with_the_same_kind_of_write(self):
        import contextlib
        import io
        from storageforge_index import cli
        bin_dir, log, got = self.tmp / 'bin', self.tmp / 'ssh-argv', self.tmp / 'ssh-stdin'
        bin_dir.mkdir()
        # -Q kex as a current OpenSSH answers it: the key exchange policy asks before it connects (pqpolicy)
        (bin_dir / 'ssh').write_text(f'#!/bin/bash\n[[ $* == "-Q kex" ]] && {{ echo mlkem768x25519-sha256; exit 0; }}\nprintf "%s\\n" "$@" >{log}\ncat >{got}\n')
        (bin_dir / 'ssh').chmod(0o755)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {'PATH': f'{bin_dir}:{os.environ["PATH"]}'}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(['--db', self.db.url, 'vault', 'send-secret', 'app', '--host', 'web', '--step', 'secret-file'])
        self.assertEqual(rc, 0, err.getvalue())
        self.assertEqual(got.read_text(), self.value + '\n')
        argv = log.read_text().splitlines()
        self.assertEqual(argv[-1], secretstore.ssh_write_command('app'))
        self.assertNotIn(self.value, log.read_text())
        self.assertEqual(self.conn.all("SELECT host, how FROM secret_deliveries WHERE name = 'app'"), [('web', 'send-secret')])
        with self.assertRaises(secretstore.SecretError):
            secretstore.ssh_write_command("x'; rm -rf /; '")


STEP_HARNESS = r"""
set -u
ok() { echo "ok: $*"; }; missing() { echo "missing: $*"; }; conflict() { echo "conflict: $*"; PROBLEMS=$((PROBLEMS + 1)); }
info() { echo "info: $*"; }; doing() { echo "doing: $*"; }; durable() { :; }
act() { if ((APPLY)); then echo "doing: $*"; return 0; else echo "would: $*"; return 1; fi; }
try() { "$@" || { conflict "failed: $*"; return 1; }; }
PROBLEMS=0
"""


class SecretFileRotation(FakeHosts, PageCase):
    """4.3: a rotation replaces the file a secret-file step copied the secret to, with that file's owner and mode, beside the copy
    under /run, and only once every host has the new value; the apply that wrote the file is what records where it is."""

    def setUp(self):
        import getpass
        import grp
        super().setUp()
        self.fake_hosts('web', 'nas', 'zz')
        self.me, self.group = getpass.getuser(), grp.getgrgid(os.getgid()).gr_name
        _, self.old = secretstore.make(self.v, self.conn, 'app', 'token', 32)
        self.etc = self.tmp / 'etc-app'
        self.etc.mkdir()
        self.target = self.etc / 'db-password'

    def apply(self, host, state='present', target=None):
        """A plan with a secret-file step applied on host: its stdin made by deploy_items, run in bash with the step, as storageforge-run would."""
        from storageforge_index import changes
        target = target or self.target
        plan = {'name': 'app', 'tasks': [{'host': host, 'type': 'secret-file', 'params': {'secret': 'app', 'path': str(target), 'owner': self.me, 'mode': '0640', 'state': state}}]}
        with mock.patch('storageforge_index.receiving.items', return_value=([], [])):
            item = changes.deploy_items(self.db, self.conn, plan, 'apply', 'gabe')[0]
        from storageforge_index import steps_secretfile
        data = b''.join(item['data']) if item.get('data') else b''
        call = f'\nt_secret_file app {target} {self.me} "" 0640 {state}\n'
        p = subprocess.run(['bash', '-c', STEP_HARNESS + 'APPLY=1; SECRETS_STDIN=1\n' + secretstore.BASH + steps_secretfile.BASH + call], input=data,
                           capture_output=True, timeout=60, env={**os.environ, 'SF_SECRET_DIR': str(self.dirs[host])})
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout.decode()

    def test_the_apply_records_the_file_and_the_rotation_replaces_it_with_its_owner_and_mode(self):
        out = self.apply('web')
        self.assertIn(f'ok: {self.target} holds the secret app', out)
        self.assertEqual(self.target.read_text(), self.old + '\n')
        self.assertEqual(secretstore.files_of(self.conn, 'app'), {'web': [{'path': str(self.target), 'owner': self.me, 'group': '', 'mode': '0640'}]})
        plan = secretstore.rotate_plan(self.conn, 'app')
        self.assertEqual([(h['host'], [f['path'] for f in h['files']]) for h in plan['hosts']], [('web', [str(self.target)])])
        got = secretstore.rotate(self.db, self.conn, self.v, 'app', 'gabe')
        self.assertTrue(got['rotated'], got)
        new = got['value']
        self.assertEqual(self.target.read_text(), new + '\n')
        self.assertEqual((self.dirs['web'] / 'app').read_text(), new + '\n')
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o640)
        self.assertEqual(sorted(p.name for p in self.etc.iterdir()), ['db-password'], 'no .sf-next left')
        self.assertEqual(got['results'][0]['files'], [str(self.target)])
        stage_args = next(a for h, a, _ in self.runs if a[1] == 'stage')
        self.assertEqual(stage_args, ['app', 'stage', '', str(self.target), self.me, '', '0640'])
        self.assertNotIn(new, ' '.join(' '.join(a) for _, a, _ in self.runs))
        self.assertNotIn(new, ''.join(self.outputs))
        again = self.apply('web')                                     # the next apply finds the file as it should be: nothing to do
        self.assertIn(f'ok: {self.target} holds the secret app ({self.me}:{self.group}, mode 0640)', again)

    def test_a_host_that_does_not_take_it_leaves_every_file_as_it_was(self):
        self.apply('web')
        secretstore.delivered(self.conn, 'app', 'zz', 'tailscale', 'plan')          # after web: web has staged its file when zz fails
        (self.dirs['zz'] / 'app').write_text(self.old + '\n')
        self.fail_on.add(('zz', 'stage'))
        got = secretstore.rotate(self.db, self.conn, self.v, 'app', 'gabe')
        self.assertFalse(got['rotated'])
        self.assertEqual(self.target.read_text(), self.old + '\n')
        self.assertEqual(sorted(p.name for p in self.etc.iterdir()), ['db-password'], 'the staged file was discarded')
        discard = [a for h, a, _ in self.runs if a[1] == 'discard']
        self.assertEqual(discard, [['app', 'discard', '', str(self.target), self.me, '', '0640']])

    def test_a_file_that_is_gone_is_said_and_not_made_and_a_removing_step_forgets_it(self):
        self.apply('web')
        self.target.unlink()
        got = secretstore.rotate(self.db, self.conn, self.v, 'app', 'gabe')
        self.assertTrue(got['rotated'], got)
        self.assertEqual(got['results'][0].get('gone'), [str(self.target)])
        self.assertFalse(self.target.exists())
        self.assertEqual((self.dirs['web'] / 'app').read_text(), got['value'] + '\n')
        self.apply('web', 'absent')
        self.assertEqual(secretstore.files_of(self.conn, 'app'), {})
        self.assertEqual(secretstore.rotate_plan(self.conn, 'app')['hosts'][0]['files'], [])

    def test_a_host_whose_run_copy_is_gone_still_has_its_file_replaced(self):
        self.apply('web')
        (self.dirs['web'] / 'app').unlink()                             # a reboot emptied /run; the file the service reads is still there
        got = secretstore.rotate(self.db, self.conn, self.v, 'app', 'gabe')
        self.assertTrue(got['rotated'], got)
        self.assertEqual(self.target.read_text(), got['value'] + '\n')
        self.assertFalse((self.dirs['web'] / 'app').exists(), 'nothing is put back under /run that was not there')
        secretstore.remove(self.conn, 'app')
        self.assertEqual(secretstore.files_of(self.conn, 'app'), {})

    def test_the_script_checks_its_file_words(self):
        script = self.tmp / 'rotate.sh'
        script.write_text(secretstore.ROTATE_SCRIPT)
        self.assertEqual(subprocess.run(['bash', '-n', str(script)]).returncode, 0)
        data = secretstore.payload([('app', 'v')])
        (self.dirs['web'] / 'app').write_text('old\n')
        p = subprocess.run(['bash', str(script), 'app', 'stage', '', 'relative/path', self.me, '', '0640', str(self.target), 'Bad User', '', '0640'],
                           input=data, capture_output=True, env={**os.environ, 'SF_SECRET_DIR': str(self.dirs['web'])})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.decode().count('SF-FILE skipped'), 2)
        self.assertFalse(any(self.etc.iterdir()))


class NebulaExpiry(PageCase):
    """4.2: Nebula certificate expiry is judged by the certificate each name runs on now. A routine reissue no longer leaves the old,
    expired certificate raising a critical alert for good, and revoking a name clears every certificate it had."""

    def host_key(self):
        from storageforge_index import nebulaca
        return nebulaca._pem(nebulaca.PUBLIC_BANNER, os.urandom(32))

    def problems(self):
        from storageforge_index import alerts
        return {k: v[4] for k, v in alerts.nebula_cert_problems(self.conn).items() if ':nas' in k or ':pi' in k}

    def test_reissue_supersedes_revoke_clears_and_old_records_are_judged_by_the_newest(self):
        from storageforge_index import alerts, overlaykeys
        t0 = int(time.time())
        overlaykeys.ca_create(self.conn, self.v, 'home', 'admin', days=365, networks=['10.9.0.0/24'], now=t0 - 10 * 86400)
        overlaykeys.issue(self.conn, self.v, 'home', 'admin', name='nas', address='10.9.0.2/24', public_pem=self.host_key(), days=1, now=t0 - 3 * 86400)
        self.assertEqual(self.problems(), {'nebula-cert-expired:home:nas': 'crit'})
        overlaykeys.issue(self.conn, self.v, 'home', 'admin', name='nas', address='10.9.0.2/24', public_pem=self.host_key())
        self.assertEqual(self.problems(), {}, 'the reissue replaced the expired one')
        issued = overlaykeys.cas(self.conn)['home']['issued']
        self.assertEqual([bool(i.get('superseded')) for i in issued], [True, False])
        listed = self.client().get('/api/keys/nebula').get_json()['cas'][0]['issued']
        self.assertTrue(listed[0]['superseded'])
        # revoking the name revokes both, and lists only the one that still ran
        fps = overlaykeys.revoke(self.conn, 'home', 'nas', 'admin')
        self.assertEqual(fps, [issued[1]['fingerprint']])
        self.assertTrue(all(i['revoked'] for i in overlaykeys.cas(self.conn)['home']['issued']))
        self.assertEqual(overlaykeys.blocklist(self.conn, 'home'), [issued[1]['fingerprint']])
        self.assertEqual(self.problems(), {})
        overlaykeys.issue(self.conn, self.v, 'home', 'admin', name='nas', address='10.9.0.2/24', public_pem=self.host_key(), days=10)
        self.assertEqual(self.problems(), {'nebula-cert-ending:home:nas': 'warn'}, 'the new one is watched')

    def test_records_written_before_superseded_existed(self):
        from storageforge_index import alerts, overlaykeys
        t0 = int(time.time())
        rec = lambda name, at, end, revoked=None: {'name': name, 'address': '10.9.0.2/24', 'groups': [], 'fingerprint': os.urandom(8).hex(), 'not_after': end, 'at': at, 'revoked': revoked}
        alerts.set_setting(self.conn, overlaykeys.SETTING, {'home': {'key': 'k', 'certificate': '', 'fingerprint': 'a' * 64, 'networks': [], 'not_after': t0 + 400 * 86400,
                           'made': t0 - 400 * 86400, 'issued': [rec('nas', t0 - 100 * 86400, t0 - 5), rec('nas', t0 - 86400, t0 + 300 * 86400),
                                                                 rec('pi', t0 - 100 * 86400, t0 - 5), rec('pi', t0 - 86400, t0 + 300 * 86400, revoked=t0 - 60)]}}, 'admin')
        self.assertEqual(self.problems(), {}, 'nas runs on its newer one; pi\'s newest was revoked')

    def test_a_record_that_ended_long_ago_goes_at_the_next_issue(self):
        from storageforge_index import overlaykeys
        t0 = int(time.time())
        overlaykeys.ca_create(self.conn, self.v, 'home', 'admin', days=365, now=t0 - 200 * 86400)
        overlaykeys.issue(self.conn, self.v, 'home', 'admin', name='pi', address='10.9.0.7/24', public_pem=self.host_key(), days=1, now=t0 - 150 * 86400)
        overlaykeys.issue(self.conn, self.v, 'home', 'admin', name='nas', address='10.9.0.2/24', public_pem=self.host_key(), days=30)
        self.assertEqual([i['name'] for i in overlaykeys.cas(self.conn)['home']['issued']], ['nas'])


class RotationManual(PageCase):
    """4.6: the rotation manual says what can be done today, and a rotation never calls a key StorageForge depends on unneeded."""

    def vault_commands(self):
        import argparse
        from storageforge_index import cli
        sub = lambda p: next(a for a in p._actions if isinstance(a, argparse._SubParsersAction))
        return set(sub(sub(cli.build_parser()).choices['vault']).choices)

    def test_managed_keys_are_left_alone_and_never_called_unneeded(self):
        from storageforge_index import deploy, overlaykeys, rotation, sfagent, sshcerts
        self.conn.execute('DELETE FROM hosts')            # no host to look up by name: the keys are all that is asked about
        sfagent.ensure_keys(self.v)
        for name in (sfagent.SIGNING_KEY, sfagent.LOGIN_KEY, deploy.SIGNING_KEY):
            if self.conn.scalar('SELECT 1 FROM ssh_keys WHERE name = :n', {'n': name}) is None:
                self.v.generate_key(name)
        sshcerts.ensure_ca(self.v)
        overlaykeys.ca_create(self.conn, self.v, 'home', 'admin', days=30)
        self.v.generate_key('spare')                                     # a key of the person's own that nothing uses
        plan = rotation.plan(self.db, self.conn)
        marked = {k['key']: k['managed'] for k in plan['keys']}
        self.assertEqual(marked, {sfagent.SIGNING_KEY: 'agent keys', sfagent.LOGIN_KEY: 'agent keys', deploy.SIGNING_KEY: 'deploy signing key',
                                  sshcerts.CA_KEY: 'SSH CA key', 'nebula-ca-home': 'Nebula CA keys', 'spare': None})
        manual = {m['what'] for m in plan['manual']}
        self.assertTrue(set(v for v in marked.values() if v) <= manual, 'each managed key has its manual entry')
        got = rotation.apply(self.db, self.conn, 'admin')
        steps = {r['key']: ' '.join(r['steps']) for r in got['results']}
        for name, entry in marked.items():
            if entry:
                self.assertNotIn('delete it', steps[name])
                self.assertIn('not to be deleted', steps[name])
                self.assertIn(entry, steps[name])
            else:
                self.assertIn('delete it if it is not needed', steps[name])
        self.assertEqual({k['name'] for k in self.v.list_keys()}, set(marked), 'nothing was rotated or removed')

    def test_every_command_and_page_the_manual_names_exists(self):
        import re
        from storageforge_index import rotation
        commands = self.vault_commands()
        named = [c for _, how in rotation.MANUAL for c in re.findall(r'(?:\bor|\brun|storageforge-index) vault ([a-z][a-z-]+)', how)]
        self.assertTrue(named)
        self.assertEqual([c for c in named if c not in commands], [])
        pages = {'agent keys': ('agentview.js', ('Remove', 'Install', 'Enroll again')), 'SSH CA key': ('sshcaview.js', ('Make the SSH CA', 'Stage trust')),
                 'Nebula CA keys': ('sshcaview.js', ('Rotate CA',)), 'deploy signing key': ('deployaccess.js', ('Set up',))}
        for what, how in rotation.MANUAL:
            self.assertNotIn('rotated from Admin', how)
            if what in pages:
                js = (STATIC / pages[what][0]).read_text()
                for label in pages[what][1]:
                    self.assertIn(label, how, what)
                    self.assertIn(f"'{label}", js.replace('`', "'"), f'{what}: the page has no {label} control')


if __name__ == '__main__':
    unittest.main()


class SfnetDirectoryCase(PageCase):
    """A StorageForge network of web and nas, each with its key read, and the deploy signing key that signs the directory."""

    def setUp(self):
        super().setUp()
        from storageforge_index import sfnetwork
        from test_sfnet import key
        sfnetwork.create(self.conn, 'admin', topology='mesh')
        for i, (h, ip) in enumerate((('web', '10.42.0.10'), ('nas', '10.42.0.20')), 1):
            sfnetwork.join(self.conn, h, 'admin', endpoint=ip)
            self.conn.execute("INSERT INTO security_measurements (host, kind, measured_at, via, data_json) VALUES (:h, 'infra', :t, 'controller', :d)",
                              {'h': h, 't': int(time.time()), 'd': json.dumps({'access': {'wireguard': [{'name': 'sf0', 'public_key': key(i), 'listen_port': 51903, 'peers': []}]}})})
        sfnetwork.observe(self.conn)
        self.signer, _ = deploy.ensure_keys(self.v)

    def sign(self, client, **body):
        r = client.post('/api/sfnet/directory', json=body)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()


class SfnetDirectoryRoutes(SfnetDirectoryCase):
    """2.8: the page knows a signed directory by the key the record keeps (signer_public), the pull script downloads for it, a roaming
    peer can fetch a published directory without a session, and the members can be given a copy by a plan."""

    def test_the_record_names_its_signer_and_the_pull_script_downloads(self):
        admin = self.client()
        self.assertEqual(admin.get('/api/sfnet/directory?script=1').status_code, 400, 'nothing signed yet')
        rec = self.sign(admin, ttl=5)
        self.assertEqual(rec['directory']['expires'] - rec['directory']['issued'], 3600, 'a ttl under an hour is taken as an hour')
        self.assertAlmostEqual(self.sign(admin, ttl=10 ** 9)['directory']['expires'] - int(time.time()), 720 * 3600, delta=30)
        self.assertEqual(admin.post('/api/sfnet/directory', json={'ttl': 'soon'}).status_code, 400)
        got = admin.get('/api/sfnet/directory').get_json()
        self.assertEqual(got['signer_public'], self.signer)
        self.assertNotIn('public_key', got)
        r = admin.get('/api/sfnet/directory?script=1')
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        script = r.get_data(as_text=True)
        self.assertIn(f'sfnet {self.signer}', script)
        self.assertIn('http://localhost/sfnet/directory.json', script)
        self.assertIn('"file://$STATE/directory.json"', script)
        self.assertEqual(subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True).returncode, 0)
        mirrored = admin.get('/api/sfnet/directory?script=1&mirror=https://nas.example/sfnet/directory.json').get_data(as_text=True)
        self.assertIn('http://localhost/sfnet/directory.json https://nas.example/sfnet/directory.json', mirrored)
        self.assertEqual(admin.get('/api/sfnet/directory?script=1&mirror=$(reboot)').status_code, 400)
        self.assertEqual(self.client('viewer').get('/api/sfnet/directory?script=1').status_code, 403)

    def test_a_directory_is_public_only_when_it_was_signed_to_be(self):
        from storageforge_index import sfnet
        admin = self.client()
        anyone = self.app.test_client()
        self.assertEqual(anyone.get('/sfnet/directory.json').status_code, 404)
        self.sign(admin)
        self.assertEqual(anyone.get('/sfnet/directory.json').status_code, 404, 'signed, but not to be published')
        rec = self.sign(admin, public=True)
        r = anyone.get('/sfnet/directory.json')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers['Cache-Control'], 'no-cache')
        got = r.get_json()
        self.assertEqual(set(got), {'directory_json', 'signature', 'namespace'})
        self.assertEqual(sfnet.verify_directory(got['directory_json'], got['signature'], [self.signer])['seq'], rec['directory']['seq'])
        self.sign(admin, public='yes')
        self.assertEqual(anyone.get('/sfnet/directory.json').status_code, 404, 'only true publishes it')
        audit = [json.loads(r[0]) for r in self.conn.all("SELECT detail_json FROM audit_log WHERE action = 'sfnet.directory.sign' ORDER BY audit_id")]
        self.assertEqual([a['public'] for a in audit], [False, True, False])

    def test_the_members_are_given_a_copy_by_a_plan(self):
        admin = self.client()
        self.assertEqual(admin.post('/api/sfnet/directory/plan', json={}).status_code, 400, 'nothing to give yet')
        self.sign(admin)
        got = admin.post('/api/sfnet/directory/plan', json={}).get_json()
        self.assertEqual((got['tasks'], got['hosts']), (2, ['nas', 'web']))
        body = json.loads(self.conn.scalar('SELECT body_json FROM change_plans WHERE plan_id = :p', {'p': got['plan_id']}))
        self.assertEqual([(t['type'], t['host'], t['params']) for t in body['tasks']],
                         [('sfnet-directory', 'nas', {'state': 'present'}), ('sfnet-directory', 'web', {'state': 'present'})])
        self.assertEqual(self.client('viewer').post('/api/sfnet/directory/plan', json={}).status_code, 403)


class SfnetDirectoryOnAHost(SfnetDirectoryCase):
    """2.8: the sfnet-directory step writes the signed directory where a roaming peer's pull script falls back on it, and the pull
    script takes it from there when no mirror answers, checks it with ssh-keygen, and sets the WireGuard endpoints it lists."""

    def setUp(self):
        super().setUp()
        self.state = self.tmp / 'state'
        self.bin = self.tmp / 'bin'
        self.bin.mkdir()
        self.wg_log = self.tmp / 'wg.log'
        (self.bin / 'wg').write_text(f'#!/bin/bash\necho "$*" >> {self.wg_log}\n')
        (self.bin / 'wg').chmod(0o755)
        self.env = {**os.environ, 'SFNET_STATE': str(self.state), 'PATH': f'{self.bin}:{os.environ["PATH"]}'}

    def step(self, *words):
        import shlex
        from storageforge_index import steps_infra
        script = STEP_HARNESS + 'APPLY=1\n' + steps_infra.SFNET_DIR_BASH + '\nt_sfnet_directory ' + ' '.join(shlex.quote(w) for w in words) + '\n'
        return subprocess.run(['bash', '-c', script], capture_output=True, text=True, env=self.env, timeout=30).stdout

    def words(self):
        from storageforge_index import steps_infra
        return ['present', *steps_infra._sfnet_directory_args(self.conn, {'params': {'state': 'present'}})]

    def pull(self):
        from storageforge_index import sfnet
        from storageforge_index import pqsign
        # with the twin pinned, as the download gives it: the step on this host checked ML-DSA-87, so the folder now requires it (fixsig)
        twin = pqsign.twin_public(self.conn, deploy.SIGNING_KEY)
        script = sfnet.mirror_pull_script(['http://127.0.0.1:9/sfnet/directory.json'], [self.signer], mldsa_signers=[twin] if twin else [])
        return subprocess.run(['bash', '-c', script], capture_output=True, text=True, env=self.env, timeout=60)

    def test_the_step_writes_the_copy_and_the_pull_script_takes_it(self):
        from storageforge_index import sfnet
        admin = self.client()
        self.assertIn('conflict: there is no signed SFNet directory yet', self.step(*self.words()))
        rec = self.sign(admin)
        first = self.words()
        out = self.step(*first)
        self.assertIn('directory.json holds the signed directory, seq 1', out)
        held = json.loads((self.state / 'directory.json').read_text())
        self.assertEqual(sfnet.verify_directory(held['directory_json'], held['signature'], [self.signer])['seq'], 1)
        self.assertEqual(oct((self.state / 'directory.json').stat().st_mode & 0o777), '0o644')
        self.assertIn('ok: holds the signed directory, seq 1', self.step(*first))
        # a newer one replaces it, an older one never does
        self.sign(admin)
        self.assertIn('seq 2', self.step(*self.words()))
        self.assertIn('holds a newer signed directory (seq 2)', self.step(*first))
        # one signed by another key is refused before anything is written
        before = (self.state / 'directory.json').read_text()
        forged = first[:4] + [' '.join(ed25519_line().split()[:2]), '3'] + first[6:]     # the twin kept: this member checked ML-DSA-87 once and requires it now
        self.assertIn('does not verify with the controller signing key', self.step(*forged))
        self.assertEqual((self.state / 'directory.json').read_text(), before)
        # the pull script: no mirror answers, so it reads the copy the step wrote
        ran = self.pull()
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertIn('took the signed directory, seq 2', ran.stdout)
        peers = {p['public_key']: p['endpoint'] for p in rec['directory']['peers']}
        self.assertEqual(sorted(self.wg_log.read_text().split('\n')[:-1]), sorted(f'set sf0 peer {k} endpoint {e}' for k, e in peers.items()))
        self.assertEqual((self.state / 'seq').read_text().strip(), '2')
        # a copy changed on the host is refused, and no endpoint is set from it
        self.wg_log.unlink()
        held = json.loads((self.state / 'directory.json').read_text())
        held['directory_json'] = held['directory_json'].replace('10.42.0.20', '10.42.0.99')
        (self.state / 'directory.json').write_text(json.dumps(held))
        ran = self.pull()
        self.assertEqual(ran.returncode, 1)
        self.assertIn('no mirror gave a signed directory', ran.stderr)
        self.assertFalse(self.wg_log.exists())
        self.assertIn('ok: removed the copy', self.step('absent'))
        self.assertFalse((self.state / 'directory.json').exists())


class SfnetDirectoryPage(SfnetDirectoryCase):
    """2.8: the page shows a signed directory as signed, says whether it is published, signs with Publish ticked, and saves the plan
    that gives the members a copy."""

    def test_sign_publish_and_give_the_members_a_copy(self):
        admin = self.client()
        script = ADMIN_PAGE + r"""
globalThis.loadInfra = async () => {};
const draw = async () => { document.body.replaceChildren(sfnDirectory(await getJSON('/api/sfnet/directory').catch(() => null), true)); };
await draw();
const before = document.querySelector('#sfn-directory-state').textContent;
const offered = !!byText('button', 'Give the members a copy');
byText('button', 'Sign directory').click();
const dlg = await until(openDialog, 'the sign dialog');
field(dlg, 'Validity in hours').value = '48';
field(dlg, 'Publish it').checked = true;
dlg.querySelector('button[type=submit]').click();
await until(() => REQUESTS.some((r) => r.path === '/api/sfnet/directory' && r.method === 'POST'), 'the signing');
await sleep(20);
await draw();
const after = document.querySelector('#sfn-directory-state').textContent;
const published = document.querySelector('#sfn-directory-public').textContent;
const scriptOffered = !!byText('button', 'Download roaming-peer pull script');
byText('button', 'Give the members a copy').click();
await until(() => /Saved/.test(document.querySelector('#sfn-directory-out').textContent), 'the saved plan');
done({ before, offered, after, published, scriptOffered, out: document.querySelector('#sfn-directory-out').textContent });
"""
        got, seen = self.page(admin, script, ('sfnetview.js',))
        self.assertIn('No signed directory yet', got['before'])
        self.assertFalse(got['offered'], 'nothing to give before it is signed')
        self.assertEqual(self.sent(seen, 'POST', '/api/sfnet/directory'), [{'ttl': 48 * 3600, 'public': True}])
        self.assertIn('Signed directory seq 1 · 2 peers', got['after'])
        self.assertIn('Published', got['published'])
        self.assertTrue(got['scriptOffered'])
        self.assertIn('with 2 steps', got['out'])
        self.assertEqual(self.app.test_client().get('/sfnet/directory.json').status_code, 200)


class SfnetDirectoryStep(SfnetDirectoryCase):
    """2.8: the sfnet-directory step is checked, written into the plan's script with the record of the day, and exported to Ansible."""

    def test_check_script_and_ansible(self):
        from storageforge_index import changes
        plan = {'name': 'p', 'tasks': [{'type': 'sfnet-directory', 'host': 'nas', 'params': {'state': 'present'}}]}
        said = json.dumps(changes.check(self.conn, plan))
        self.assertIn('there is no signed SFNet directory yet', said)
        self.sign(self.client())
        said = json.dumps(changes.check(self.conn, plan))
        self.assertNotIn('no signed SFNet directory', said)
        self.assertIn('now seq 1', said)
        script = changes.script(self.conn, plan)
        self.assertIn("run 1 nas sfnet-directory 'SFNet signed directory' present ", script)
        self.assertIn(self.signer.split()[1], script)
        self.assertEqual(subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True).returncode, 0)
        exported = changes.ansible(self.conn, plan)
        self.assertIn('t_sfnet_directory present ', exported)
