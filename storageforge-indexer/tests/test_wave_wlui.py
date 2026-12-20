"""Wave-2 wlui behavioral tests:
- 3.3-wl-capture-adopt-drift: shared wlcapture.js on /workloads and Infra, saved captures list, Forget, drift, pod/kube guard
- 3.3-wl-vm-snapshots: libvirt VM snapshot table (with null created), Revert/Delete, shared vmcopy.js copy dialog
- 3.3-wl-libvirt-net-pool: libvirt networks & pools on /workloads runtime panel (with null pool sizes) and WW_KINDS.libvirt
- 3.3-wl-stack-remove: StorageForge-managed stack guard in workloads.js and check_managed_remove crit check in steps_workloads.py
- 3.3-infra-lxc-proxmox-actions: shared wlactions.js in infGuest for LXC and Proxmox (with API/SSH path labelling and guards)
- 3.3-placement: stale-closure fix across wizard redraws, plus container bind-mount sources and database image detection
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from storageforge_index import changes, server, users
from storageforge_index.db import Database
from signin import sign_in

STATIC = Path(server.__file__).parent / 'static'
PW = 'a very secure password for tests'


DOM_PRELUDE = r"""
const fs = require('fs'), vm = require('vm');
class Text_ {
  constructor(t) { this.nodeType = 3; this.data = String(t); this.parentNode = null; }
  get textContent() { return this.data; }
  set textContent(v) { this.data = String(v); }
}
class Node_ {
  constructor(tag) {
    this.nodeType = 1;
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.attrs = {};
    this.listeners = {};
    this.parentNode = null;
    this.dataset = {};
    this.style = {};
    this.className = '';
    this.value = '';
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
    this.open = false;
    this.options = [];
    this.tabIndex = 0;
  }
  get isConnected() {
    let p = this;
    while (p) { if (p._isRoot) return true; p = p.parentNode; }
    return false;
  }
  get firstChild() { return this.children[0] || null; }
  get textContent() { return this.children.map((c) => c.textContent).join(''); }
  set textContent(v) { this.children = [new Text_(v)]; this.children[0].parentNode = this; }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
    if (k === 'class') this.className = String(v);
    if (k === 'value') this.value = String(v);
    if (k === 'disabled') this.disabled = true;
    if (k === 'hidden') this.hidden = true;
    if (k.startsWith('data-')) this.dataset[k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = String(v);
  }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  append(...kids) {
    for (const k of kids) {
      if (k == null || k === false) continue;
      const n = (k && k.nodeType) ? k : new Text_(k);
      if (n.parentNode) {
        const i = n.parentNode.children.indexOf(n);
        if (i >= 0) n.parentNode.children.splice(i, 1);
      }
      n.parentNode = this;
      this.children.push(n);
      if (this.tagName === 'SELECT' && n.tagName === 'OPTION') {
        this.options.push(n);
        if (this.options.length === 1 && !this.value) this.value = n.value;
      }
    }
  }
  replaceChildren(...kids) {
    for (const c of this.children) c.parentNode = null;
    this.children = [];
    if (this.tagName === 'SELECT') this.options = [];
    this.append(...kids);
  }
  remove() {
    if (this.parentNode) {
      const i = this.parentNode.children.indexOf(this);
      if (i >= 0) this.parentNode.children.splice(i, 1);
      this.parentNode = null;
    }
  }
  addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); }
  dispatchEvent(ev) {
    const e = typeof ev === 'string' ? { type: ev, target: this, preventDefault() {} } : ev;
    if (e.type === 'change' && typeof this.onchange === 'function') this.onchange(e);
    if (e.type === 'input' && typeof this.oninput === 'function') this.oninput(e);
    if (e.type === 'click' && typeof this.onclick === 'function') this.onclick(e);
    for (const fn of [...(this.listeners[e.type] || [])]) fn(e);
  }
  click() { this.dispatchEvent('click'); }
  focus() {}
  scrollIntoView() {}
  showModal() { this.open = true; this.attrs.open = ''; }
  close() { this.open = false; delete this.attrs.open; this.dispatchEvent('close'); }
  all(pred = () => true, out = []) {
    for (const c of this.children) {
      if (c.nodeType === 1) { if (pred(c)) out.push(c); c.all(pred, out); }
    }
    return out;
  }
  querySelector(sel) {
    if (sel === 'input, select') return this.all((n) => n.tagName === 'INPUT' || n.tagName === 'SELECT')[0] || null;
    if (sel === 'button') return this.all((n) => n.tagName === 'BUTTON')[0] || null;
    if (sel === 'select') return this.all((n) => n.tagName === 'SELECT')[0] || null;
    if (sel.startsWith('.')) {
      const cls = sel.slice(1);
      return this.all((n) => (n.className || '').split(/\s+/).includes(cls))[0] || null;
    }
    return this.all((n) => n.tagName === sel.toUpperCase())[0] || null;
  }
  querySelectorAll(sel) {
    if (sel === '[role=treeitem]') return this.all((n) => n.attrs.role === 'treeitem');
    return this.all((n) => n.tagName === sel.toUpperCase());
  }
}
function Option_(label, value = label) {
  const o = new Node_('option');
  o.textContent = label;
  o.value = value;
  return o;
}
function flush() { return new Promise((r) => setImmediate(r)); }
async function settle(n = 8) { for (let i = 0; i < n; i++) await flush(); }
"""


def run_node_js(files: list[str], body: str, env_data: dict | None = None):
    node = shutil.which('node')
    if not node:
        raise unittest.SkipTest('node is not installed')
    script = DOM_PRELUDE + r"""
const cfg = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const root = new Node_('body'); root._isRoot = true;
const byId = new Map();
const mkId = (id) => { const n = new Node_('div'); n.attrs.id = id; root.append(n); byId.set(id, n); return n; };
for (const id of ['wl-root', 'wl-panel', 'wl-nodes', 'wl-edges', 'wl-count', 'wl-q', 'wl-canvas', 'wl-world', 'wl-pct', 'summary', 'infrabox']) mkId(id);
const calls = { get: [], post: [], api: [], actions: [], openTask: [], notify: [], download: [] };
let perms = new Set(cfg.perms || ['workloads.view', 'plans.view', 'plans.edit']);
const seqs = new Map();
const ctx = {
  console, setTimeout, clearTimeout, URLSearchParams, Map, Set, Array, Object, Number, String, Boolean, Math, Date, RegExp, JSON, Promise,
  Node: Node_, Option: Option_,
  document: {
    body: root,
    createElement: (t) => new Node_(t),
    createElementNS: (_ns, t) => new Node_(t),
    createTextNode: (t) => new Text_(t),
    querySelector: (s) => (s.startsWith('#') ? byId.get(s.slice(1)) || null : root.querySelector(s)),
  },
  window: { addEventListener() {} },
  location: { hash: '', href: '', replace() {} },
  CSS: { escape: (s) => s },
  addEventListener() {},
  $: (s) => (s.startsWith('#') ? byId.get(s.slice(1)) || null : root.querySelector(s)),
  text: (tag, s, cls) => { const e = new Node_(tag); e.textContent = s; if (cls) e.className = cls; return e; },
  button: (label, fn, cls) => { const b = new Node_('button'); b.textContent = label; b.className = cls || ''; b.addEventListener('click', fn); return b; },
  can: (p) => perms.has(p),
  setPerms: (xs) => { perms = new Set(xs); },
  setMe() {},
  notify: (msg, level) => calls.notify.push({ msg, level }),
  download: (url, name) => calls.download.push({ url, name }),
  confirmDialog: async () => true,
  latest: (k) => { const n = (seqs.get(k) || 0) + 1; seqs.set(k, n); return () => seqs.get(k) === n; },
  fmtAgo: (t) => `ago:${t}`,
  fmtTime: (t) => `time:${t}`,
  sfFormatHash: (parts, q = {}) => '#/' + parts.join('/') + (Object.keys(q).length ? '?' + new URLSearchParams(q) : ''),
  sfParseHash: () => ({ parts: [], q: new URLSearchParams() }),
  sfReplaceHash() {},
  showTab() {},
  openTask: (type, host, params) => calls.openTask.push({ type, host, params }),
  getJSON: async (url) => {
    if (url === '/api/me') return new Promise(() => {});
    calls.get.push(url);
    for (const [pat, val] of Object.entries(cfg.get || {})) {
      if (url === pat || url.startsWith(pat)) return JSON.parse(JSON.stringify(val));
    }
    throw new Error('unexpected GET ' + url);
  },
  postJSON: async (url, data) => {
    calls.post.push({ url, data });
    for (const [pat, val] of Object.entries(cfg.post || {})) {
      if (url === pat || url.startsWith(pat)) return { json: async () => JSON.parse(JSON.stringify(val)) };
    }
    throw new Error('unexpected POST ' + url);
  },
  api: async (url, opts) => {
    calls.api.push({ url, opts });
    return { ok: true, json: async () => ({}) };
  },
  calls, cfg, root, byId, settle, flush,
};
vm.createContext(ctx);
const kernel = fs.readFileSync(cfg.kernel, 'utf8');
const sNode = kernel.indexOf('function sfNode(');
const sBytes = kernel.indexOf('function fmtBytes(');
vm.runInContext(
  kernel.slice(sNode, kernel.indexOf('\n}\n', sNode) + 3) + '\n' +
  kernel.slice(sBytes, kernel.indexOf('\n}\n', sBytes) + 3) + '\n' +
  'function el(t, a = {}, ...k) { return sfNode(t, a, ...k); }\n',
  ctx,
);
for (const f of cfg.files) {
  vm.runInContext(fs.readFileSync(f, 'utf8'), ctx, { filename: f });
}
(async () => {
  const result = await vm.runInContext(`(async () => {\nif (typeof WL !== 'undefined' && !WL.cv) WL.cv = { fit() {}, zoomBy() {}, centerOn() {}, view: { x: 0, y: 0, k: 1 } };\n${cfg.body}\n})()`, ctx);
  process.stdout.write(JSON.stringify(result));
})().catch((err) => { console.error(err.stack || String(err)); process.exit(1); });
"""
    with tempfile.TemporaryDirectory() as tmp:
        js = Path(tmp) / 'harness.js'
        cfg_file = Path(tmp) / 'cfg.json'
        js.write_text(script)
        cfg = dict(env_data or {})
        cfg['kernel'] = str(STATIC / 'kernel.js')
        cfg['files'] = [str(STATIC / f) for f in files]
        cfg['body'] = body
        cfg_file.write_text(json.dumps(cfg))
        got = subprocess.run([node, str(js), str(cfg_file)], capture_output=True, text=True, timeout=30, check=False)
    if got.returncode:
        raise AssertionError(f'node failed:\n{got.stderr}\n{got.stdout}')
    return json.loads(got.stdout)


class StaticAllowlistAndPages(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Database(f'sqlite:///{self.tmp.name}/idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        users.create(self.conn, 'root', PW, 'admin')
        self.web = server.create_app(server.App(self.db), 's' * 48)

    def test_shared_modules_are_loaded_and_served(self):
        c = self.web.test_client()
        self.assertEqual(sign_in(c, 'root').status_code, 200)
        wl_html = c.get('/workloads').data.decode()
        idx_html = (STATIC / 'index.html').read_text()
        for mod in ('wlcapture.js', 'vmcopy.js', 'wlactions.js'):
            self.assertEqual(c.get('/' + mod).status_code, 200, mod)
            self.assertIn(f'/{mod}', wl_html)
            self.assertLess(wl_html.index(f'/{mod}'), wl_html.index('/workloads.js'))
            self.assertIn(f'/{mod}', idx_html)
            self.assertLess(idx_html.index(f'/{mod}'), idx_html.index('/infraview.js'))


class StackRemoveCheck(unittest.TestCase):
    """3.3-wl-stack-remove: check_managed_remove says crit when a docker/podman stack lacks StorageForge labels."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Database(f'sqlite:///{self.tmp.name}/idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        now = int(time.time())
        self.conn.execute(
            f"INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json, last_scanned_at) "
            f"VALUES ('dock', 'dock', 'scan', '{{}}', {self.db.ts(':t')})",
            {'t': now},
        )
        self.hid = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'dock'")
        self.now = now

    def seed_containers(self, containers, engine='docker'):
        self.conn.execute('DELETE FROM docker_hosts WHERE host_id = :h', {'h': self.hid})
        self.conn.execute(
            "INSERT INTO docker_hosts (host_id, engine, access, root_dir, containers_json, volumes_json, compose_json, scan_id, updated_at) "
            "VALUES (:h, :e, 'direct', '/var/lib/docker', :c, '[]', '[]', NULL, :t)",
            {'h': self.hid, 'e': engine, 'c': json.dumps(containers), 't': self.now},
        )

    def check_remove(self, name, runtime='docker'):
        plan = {'name': 'rm', 'tasks': [{'type': 'managed-workload-remove', 'host': 'dock',
                                         'params': {'runtime': runtime, 'name': name, 'confirm': name}}]}
        return [(it['level'], it['text']) for it in changes.check(self.conn, changes.normalize(plan))['tasks'][0]['items']]

    def test_unlabelled_stack_is_crit(self):
        self.seed_containers([
            {'id': 'a', 'name': 'legacy-web-1', 'image': 'nginx:1.27', 'state': 'running',
             'labels': {'com.docker.compose.project': 'legacy'}, 'mounts': []},
        ])
        got = self.check_remove('legacy')
        crits = [t for lvl, t in got if lvl == 'crit']
        self.assertTrue(any('not managed by the controller' in t for t in crits), got)

    def test_partially_labelled_stack_is_crit(self):
        self.seed_containers([
            {'id': 'a', 'name': 'mix-db-1', 'image': 'postgres:16', 'state': 'running',
             'labels': {'com.docker.compose.project': 'mix', 'storageforge.managed': 'true', 'storageforge.stack': 'mix'}, 'mounts': []},
            {'id': 'b', 'name': 'mix-web-1', 'image': 'nginx:1.27', 'state': 'running',
             'labels': {'com.docker.compose.project': 'mix'}, 'mounts': []},
        ])
        got = self.check_remove('mix')
        crits = [t for lvl, t in got if lvl == 'crit']
        self.assertTrue(any('not managed by the controller' in t for t in crits), got)

    def test_storageforge_labelled_stack_says_only_warn(self):
        self.seed_containers([
            {'id': 'a', 'name': 'wiki-db-1', 'image': 'postgres:16', 'state': 'running',
             'labels': {'com.docker.compose.project': 'wiki', 'storageforge.managed': 'true', 'storageforge.stack': 'wiki'}, 'mounts': []},
            {'id': 'b', 'name': 'wiki-web-1', 'image': 'nginx:1.27', 'state': 'running',
             'labels': {'com.docker.compose.project': 'wiki', 'storageforge.managed': 'true', 'storageforge.stack': 'wiki'}, 'mounts': []},
        ])
        got = self.check_remove('wiki')
        self.assertFalse([t for lvl, t in got if lvl == 'crit'], got)
        self.assertTrue(any(lvl == 'warn' for lvl, _ in got), got)


class WaveWluiJS(unittest.TestCase):
    def test_capture_adopt_drift_and_forget_on_workloads(self):
        listing = {
            'hosts': [{'host': 'dock', 'runtimes': ['docker'], 'containers_read_at': 100}],
            'workloads': [
                {'host': 'dock', 'runtime': 'docker', 'kind': 'container', 'name': 'web', 'state': 'running',
                 'image': 'nginx:1.27', 'capture': {'id': 7, 'format': 'compose', 'state': 'ok',
                                                    'drift': [{'field': 'image', 'captured': 'nginx:1.26', 'now': 'nginx:1.27'}]}},
                {'host': 'dock', 'runtime': 'podman', 'kind': 'pod', 'name': 'webpod', 'state': 'running', 'unit': 'web-pod.service'},
            ],
        }
        caps = {'captures': [{'id': 7, 'host': 'dock', 'runtime': 'docker', 'name': 'web', 'format': 'compose',
                              'captured_at': 100, 'state': 'ok', 'drift': []}]}
        res = run_node_js(
            ['wlcapture.js', 'wlactions.js', 'workloads.js'],
            r"""
            wlLoad(cfg.listing);
            WL.sel = 'wl:dock:docker:web'; wlPanel();
            const panel = $('#wl-panel');
            const driftText = panel.textContent;
            const prevBtn = panel.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Preview capture')[0];
            prevBtn.click();
            await settle();
            const preText = panel.all((n) => n.tagName === 'PRE').map((n) => n.textContent);
            const adoptBtn = panel.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Replace saved capture')[0];
            adoptBtn.click();
            await settle();

            // pod/kube must get no capture controls
            WL.sel = 'wl:dock:podman:webpod'; wlPanel();
            const podCapBtns = panel.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Preview capture').length;

            // host panel saved captures + Forget
            WL.sel = 'host:dock'; wlPanel();
            const det = panel.all((n) => n.tagName === 'DETAILS')[0];
            det.open = true;
            det.dispatchEvent('toggle');
            await settle();
            const hostCapText = det.textContent;
            const forgetBtn = det.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Forget')[0];
            forgetBtn.click();
            await settle();
            return { driftText, preText, podCapBtns, hostCapText, calls };
            """,
            {
                'listing': listing,
                'get': {
                    '/api/workloads/capture?': {'definition': 'services:\n  web:\n    image: nginx:1.27\n'},
                    '/api/workloads/captures?host=dock': caps,
                    '/api/workloads': listing,
                },
                'post': {'/api/workloads/captures': {'id': 7}},
            },
        )
        self.assertIn('1 changed field', res['driftText'])
        self.assertIn('services:\n  web:', res['preText'][0])
        self.assertEqual(res['podCapBtns'], 0)
        self.assertTrue(any(p['url'] == '/api/workloads/captures' for p in res['calls']['post']))
        self.assertIn('Matches the index', res['hostCapText'])
        self.assertTrue(any(a['url'] == '/api/workloads/captures/7' and a['opts']['method'] == 'DELETE' for a in res['calls']['api']))

    def test_vm_snapshots_null_created_and_copy_dialog(self):
        listing = {
            'hosts': [{'host': 'kvm1', 'runtimes': ['libvirt'], 'measured_at': 100}],
            'workloads': [
                {'host': 'kvm1', 'runtime': 'libvirt', 'kind': 'vm', 'name': 'db-vm', 'state': 'running',
                 'snapshots': [
                     {'name': 'snap-a', 'location': 'external', 'state': 'disk-snapshot', 'created': None, 'current': False},
                     {'name': 'snap-b', 'location': 'internal', 'state': 'running', 'created': 1700000000, 'current': True},
                 ]},
            ],
        }
        lv = {'hosts': [
            {'host': 'kvm1', 'networks': [], 'pools': [{'name': 'default', 'type': 'dir', 'path': '/var/lib/libvirt/images'}]},
            {'host': 'kvm2', 'networks': [], 'pools': [{'name': 'vms', 'type': 'dir', 'path': '/srv/vms'}]},
        ]}
        copy_prev = {
            'plan': {'tasks': [{'type': 'vm-send', 'host': 'kvm1', 'params': {}}, {'type': 'vm-define', 'host': 'kvm2', 'params': {}}]},
            'check': {'tasks': [{'title': 'Send disks of db-vm', 'items': [{'level': 'ok', 'text': 'ready'}]},
                                {'title': 'Define db-vm', 'items': [{'level': 'ok', 'text': 'ready'}]}]},
        }
        res = run_node_js(
            ['vmcopy.js', 'wlactions.js', 'workloads.js'],
            r"""
            WL.onAction = (step) => calls.actions.push(step);
            wlLoad(cfg.listing);
            WL.sel = 'wl:kvm1:libvirt:db-vm'; wlPanel();
            const panel = $('#wl-panel');
            const panelText = panel.textContent;
            const revertBtns = panel.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Revert…');
            const delBtns = panel.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Delete…');
            revertBtns[0].click();  // newest first: snap-b
            delBtns[1].click();     // snap-a (external -> disk_only true)
            const copyBtn = panel.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Copy to another host…')[0];
            copyBtn.click();
            await settle();
            const dlg = root.all((n) => n.tagName === 'DIALOG')[0];
            const previewBtn = dlg.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Preview')[0];
            previewBtn.click();
            await settle();
            const dlgText = dlg.textContent;
            // without plans.edit, Revert/Delete/Copy are hidden
            setPerms(['workloads.view']);
            wlPanel();
            const roCopy = panel.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Copy to another host…').length;
            const roRev = panel.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Revert…').length;
            return { panelText, dlgText, actions: calls.actions, post: calls.post, roCopy, roRev };
            """,
            {'listing': listing, 'get': {'/api/workloads/libvirt': lv}, 'post': {'/api/vm/copy/preview': copy_prev}},
        )
        self.assertIn('Snapshots (2)', res['panelText'])
        self.assertIn('snap-b (current)', res['panelText'])
        self.assertIn('snap-a', res['panelText'])
        self.assertNotIn('null', res['panelText'])
        self.assertEqual(res['actions'][0], {'type': 'vm-revert', 'host': 'kvm1', 'params': {'name': 'db-vm', 'snapshot': 'snap-b'}})
        self.assertEqual(res['actions'][1], {'type': 'vm-snapshot', 'host': 'kvm1', 'params': {'name': 'db-vm', 'snapshot': 'snap-a', 'action': 'delete', 'disk_only': True}})
        self.assertTrue(any(p['url'] == '/api/vm/copy/preview' for p in res['post']))
        self.assertIn('Send disks of db-vm', res['dlgText'])
        self.assertIn('Define db-vm', res['dlgText'])
        self.assertEqual((res['roCopy'], res['roRev']), (0, 0))

    def test_libvirt_networks_and_pools_on_workloads_and_wizard_kinds(self):
        listing = {
            'hosts': [{'host': 'kvm1', 'runtimes': ['libvirt'], 'measured_at': 100}],
            'workloads': [],
        }
        lv = {'hosts': [{'host': 'kvm1',
                         'networks': [{'name': 'default', 'mode': 'nat', 'address': '192.168.122.1', 'netmask': '255.255.255.0', 'dhcp': '192.168.122.2-192.168.122.254', 'active': True, 'autostart': True}],
                         'pools': [{'name': 'default', 'type': 'dir', 'path': '/var/lib/libvirt/images', 'active': True, 'autostart': True, 'capacity': None, 'available': 60 * 2**30},
                                   {'name': 'unknown-sz', 'type': 'dir', 'path': '/srv/unk', 'active': True, 'autostart': False, 'capacity': None, 'available': None}]}]}
        res = run_node_js(
            ['vmcopy.js', 'wlactions.js', 'workloads.js', 'workloadwiz.js'],
            r"""
            WL.onAction = (step) => calls.actions.push(step);
            wlLoad(cfg.listing);
            WL.sel = 'rt:kvm1:libvirt'; wlPanel();
            await settle();
            const panel = $('#wl-panel');
            const text = panel.textContent;
            const rmBtns = panel.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Remove…');
            rmBtns[0].click();  // network
            rmBtns[1].click();  // pool
            const kinds = WW_KINDS.libvirt;
            return { text, actions: calls.actions, kinds };
            """,
            {'listing': listing, 'get': {'/api/workloads/libvirt?host=kvm1': lv}},
        )
        self.assertIn('libvirt-network', res['kinds'])
        self.assertIn('libvirt-pool', res['kinds'])
        self.assertIn('192.168.122.1/24', res['text'])
        self.assertIn('60.00 GiB of —', res['text'])
        self.assertNotIn('NaN', res['text'])
        self.assertEqual(res['actions'][0], {'type': 'libvirt-network', 'host': 'kvm1', 'params': {'name': 'default', 'state': 'absent'}})
        self.assertEqual(res['actions'][1], {'type': 'libvirt-pool', 'host': 'kvm1', 'params': {'name': 'default', 'state': 'absent'}})

    def test_stack_remove_button_only_for_storageforge_managed_stacks(self):
        listing = {
            'hosts': [{'host': 'dock', 'runtimes': ['docker'], 'containers_read_at': 100}],
            'workloads': [
                {'host': 'dock', 'runtime': 'docker', 'kind': 'container', 'name': 'wiki-web-1', 'state': 'running', 'stack': 'wiki',
                 'managed': {'by': 'StorageForge', 'level': 'ok', 'how': 'label'}},
                {'host': 'dock', 'runtime': 'docker', 'kind': 'container', 'name': 'ext-app-1', 'state': 'running', 'stack': 'ext',
                 'managed': {'by': 'Portainer', 'level': 'warn', 'how': 'label'}},
            ],
        }
        res = run_node_js(
            ['wlactions.js', 'workloads.js'],
            r"""
            wlLoad(cfg.listing);
            WL.sel = 'stack:dock:docker:wiki'; wlPanel();
            const sfBtns = $('#wl-panel').all((n) => n.tagName === 'BUTTON').map((n) => n.textContent);
            WL.sel = 'stack:dock:docker:ext'; wlPanel();
            const extBtns = $('#wl-panel').all((n) => n.tagName === 'BUTTON').map((n) => n.textContent);
            const extText = $('#wl-panel').textContent;
            return { sfBtns, extBtns, extText };
            """,
            {'listing': listing},
        )
        self.assertIn('Remove stack…', res['sfBtns'])
        self.assertNotIn('Remove stack…', res['extBtns'])
        self.assertIn('Not made from here', res['extText'])

    def test_infra_guest_lxc_and_proxmox_actions_and_guards(self):
        res = run_node_js(
            ['wlcapture.js', 'vmcopy.js', 'wlactions.js', 'infraview.js'],
            r"""
            const panel = $('#wl-panel');
            // 1. Plain LXC
            infGuest(panel, 'h1', { host: 'h1', runtime: 'lxc', kind: 'container', name: 'dns', state: 'running' });
            const lxcBtns = panel.all((n) => n.tagName === 'BUTTON').map((n) => n.textContent);
            panel.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Start')[0].click();
            panel.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Remove…')[0].click();

            // 2. Proxmox CT without API connection
            infGuest(panel, 'pve1', { host: 'pve1', runtime: 'proxmox', kind: 'instance', vmid: 200, name: 'ct200', state: 'stopped' });
            const pveBtns = panel.all((n) => n.tagName === 'BUTTON').map((n) => n.textContent);
            panel.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Snapshot')[0].click();
            panel.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Remove…')[0].click();

            // 3. Proxmox VM WITH active API connection -> both paths clearly labelled
            infGuest(panel, 'pve1', { host: 'pve1', runtime: 'proxmox', kind: 'vm', vmid: 101, name: 'web', state: 'running',
              api: { connection: 'pve-api', platform: 'pve', actions: ['power', 'snapshot'] } });
            const bothText = panel.textContent;
            const bothBtns = panel.all((n) => n.tagName === 'BUTTON').map((n) => n.textContent);

            // 4. Guards: API-only, rootless podman, defined Quadlet, Quadlet pod
            infGuest(panel, 'h1', { host: 'h1', runtime: 'proxmox', kind: 'vm', vmid: 102, name: 'api-only', source: 'api', state: 'running' });
            const apiOnlyBtns = panel.all((n) => n.tagName === 'BUTTON').map((n) => n.textContent);
            infGuest(panel, 'h1', { host: 'h1', runtime: 'podman', kind: 'pod', name: 'mypod', unit: 'mypod.service', state: 'running' });
            const podBtns = panel.all((n) => n.tagName === 'BUTTON').map((n) => n.textContent);
            return { lxcBtns, pveBtns, bothText, bothBtns, apiOnlyBtns, podBtns, openTask: calls.openTask };
            """,
            {},
        )
        for label in ('Start', 'Stop', 'Restart', 'Force off', 'Snapshot', 'Remove…'):
            self.assertIn(label, res['lxcBtns'])
        for label in ('Start', 'Shut down', 'Stop', 'Reboot', 'Snapshot', 'Remove…'):
            self.assertIn(label, res['pveBtns'])
        self.assertEqual(res['openTask'][0], {'type': 'workload-action', 'host': 'h1', 'params': {'runtime': 'lxc', 'name': 'dns', 'action': 'start'}})
        self.assertEqual(res['openTask'][1], {'type': 'managed-workload-remove', 'host': 'h1', 'params': {'runtime': 'lxc', 'name': 'dns'}})
        self.assertEqual(res['openTask'][2], {'type': 'pve-action', 'host': 'pve1', 'params': {'kind': 'lxc', 'vmid': '200', 'name': 'ct200', 'action': 'snapshot'}})
        self.assertEqual(res['openTask'][3], {'type': 'pve-remove', 'host': 'pve1', 'params': {'kind': 'lxc', 'vmid': '200', 'name': 'ct200'}})
        self.assertIn('Platform API', res['bothText'])
        self.assertIn('Host SSH actions (on pve1)', res['bothText'])
        self.assertIn('Power…', res['bothBtns'])
        self.assertIn('Shut down', res['bothBtns'])
        self.assertEqual(res['apiOnlyBtns'], ['Close'])
        self.assertEqual(res['podBtns'], ['Close'])

    def test_placement_survives_redraw_and_checks_container_binds_as_database(self):
        types = {
            'types': {
                'stack': {
                    'label': 'Deploy a Compose stack',
                    'fields': [
                        {'name': 'runtime', 'kind': 'choice', 'label': 'Runtime', 'options': ['docker'], 'required': True},
                        {'name': 'name', 'kind': 'name', 'label': 'Name', 'required': True},
                        {'name': 'dir', 'kind': 'path', 'label': 'Folder', 'required': False},
                    ],
                },
                'container': {
                    'label': 'Run a container',
                    'fields': [
                        {'name': 'runtime', 'kind': 'choice', 'label': 'Runtime', 'options': ['docker'], 'required': True},
                        {'name': 'name', 'kind': 'name', 'label': 'Name', 'required': True},
                        {'name': 'image', 'kind': 'image', 'label': 'Image', 'required': True},
                        {'name': 'binds', 'kind': 'binds', 'label': 'Folders to mount', 'required': False},
                    ],
                },
            },
        }
        listing = {'hosts': [{'host': 'dock', 'runtimes': ['docker'], 'containers_read_at': 100}], 'workloads': []}
        res = run_node_js(
            ['wlactions.js', 'workloads.js', 'stepfields.js', 'workloadwiz.js'],
            r"""
            wlLoad(cfg.listing);
            // Part 1: stack wizard — force Fill-in redraw, then edit folder and verify advice appears
            wizOpen({ host: 'dock', runtime: 'docker' });
            await settle();
            let dlg = root.all((n) => n.tagName === 'DIALOG')[0];
            const stackRadio = dlg.all((n) => n.tagName === 'LABEL' && n.attrs['data-kind'] === 'stack')[0].all((n) => n.tagName === 'INPUT')[0];
            stackRadio.checked = true; stackRadio.dispatchEvent('change');
            dlg.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Next')[0].click();
            await settle();
            // Click Next with required Name empty to trigger the 'Fill in:' redraw
            dlg.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Next')[0].click();
            await settle();
            const fillInText = dlg.textContent;
            // Now type /tank/apps in the dir input and dispatch change
            const inputs = dlg.all((n) => n.tagName === 'INPUT');
            const dirInput = inputs[1];
            dirInput.value = '/tank/apps';
            dirInput.dispatchEvent('change');
            await settle();
            const stackAdviceText = dlg.textContent;
            dlg.close();

            // Part 2: container wizard — image postgres:16 + binds /tank/pg:/var/lib/postgresql/data:Z -> use=database
            wizOpen({ host: 'dock', runtime: 'docker' });
            await settle();
            dlg = root.all((n) => n.tagName === 'DIALOG')[0];
            const ctrRadio = dlg.all((n) => n.tagName === 'LABEL' && n.attrs['data-kind'] === 'container')[0].all((n) => n.tagName === 'INPUT')[0];
            ctrRadio.checked = true; ctrRadio.dispatchEvent('change');
            dlg.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Next')[0].click();
            await settle();
            // Fill Name on Where page, go to Settings page
            const nameIn = dlg.all((n) => n.tagName === 'INPUT')[0];
            nameIn.value = 'pg';
            dlg.all((n) => n.tagName === 'BUTTON' && n.textContent === 'Next')[0].click();
            await settle();
            const settingsInputs = dlg.all((n) => n.tagName === 'INPUT');
            const imgIn = settingsInputs[0], bindsIn = settingsInputs[1];
            imgIn.value = 'postgres:16';
            bindsIn.value = '/tank/pg:/var/lib/postgresql/data:Z';
            bindsIn.dispatchEvent('change');
            await settle();
            const dbAdviceText = dlg.textContent;
            return { fillInText, stackAdviceText, dbAdviceText, gets: calls.get };
            """,
            {
                'listing': listing,
                'get': {
                    '/api/changes/types': types,
                    '/api/workloads/placement?host=dock&path=%2Ftank%2Fapps&use=data': {
                        'advice': [{'level': 'ok', 'text': 'fast pool /tank/apps fits app data'}],
                    },
                    '/api/workloads/placement?host=dock&path=%2Ftank%2Fpg&use=database': {
                        'advice': [{'level': 'warn', 'text': 'keep databases off the bulk pool'}],
                    },
                },
            },
        )
        self.assertIn('Fill in: Name.', res['fillInText'])
        self.assertIn('fast pool /tank/apps fits app data', res['stackAdviceText'])
        self.assertIn('/api/workloads/placement?host=dock&path=%2Ftank%2Fapps&use=data', res['gets'])
        self.assertIn('/api/workloads/placement?host=dock&path=%2Ftank%2Fpg&use=database', res['gets'])
        self.assertIn('keep databases off the bulk pool', res['dbAdviceText'])


if __name__ == '__main__':
    unittest.main()
