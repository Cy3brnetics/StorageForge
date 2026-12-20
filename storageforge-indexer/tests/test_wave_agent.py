"""The agent's lifecycle from the Keys page and the command line, what its records show, and what the controller makes of the health and
network plugins (docs/agent.md).

What is real: agentview.js, run by node against a small DOM made here (elements, events, a modal dialog) with the server's answers played
from a table, so each test clicks the page's own buttons and looks at the requests it sent and what it showed; the database on SQLite and
PostgreSQL; the routes through Flask's test client with real accounts and the password window; the command line's own main(); the audit
chain. What stands in: anything that would reach a host (sfagent.install, lifecycle, remove, agentguard.check)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
import test_agent_trust as trust
from storageforge_index import agentaction, agentguard, agentnetwork, agentplugins, agentwatch, cli, deploy, sfagent, traffic, users, vault
from signin import sign_in

STATIC = Path(__file__).resolve().parent.parent / 'storageforge_index' / 'static'

# The page's surroundings: the kernel's helpers the script calls, over a DOM just big enough for it. Requests are answered from ROUTES
# ("METHOD /path" → {status, body} or a list of them, taken in turn), and everything the page did is printed as JSON at the end.
HARNESS = r'''
'use strict';
const vm = require('vm');
const fs = require('fs');
class Text { constructor(t) { this.nodeType = 3; this.data = String(t); this.parent = null; } get textContent() { return this.data; } }
class El {
  constructor(tag) {
    this.nodeType = 1; this.tagName = tag.toUpperCase(); this.children = []; this.attrs = {}; this.listeners = {}; this.parent = null;
    this.className = ''; this.hidden = false; this.value = ''; this.checked = false; this.type = ''; this.disabled = false; this.open = false;
    this.id = ''; this.href = ''; this.download = ''; this.required = false; this.method = ''; this.title = ''; this.dateTime = '';
  }
  append(...kids) { for (const k of kids) { const n = (k && k.nodeType) ? k : new Text(k); if (n.parent) n.parent.children.splice(n.parent.children.indexOf(n), 1); n.parent = this; this.children.push(n); } }
  replaceChildren(...kids) { for (const c of this.children) c.parent = null; this.children = []; this.append(...kids); }
  remove() { if (this.parent) { this.parent.children.splice(this.parent.children.indexOf(this), 1); this.parent = null; } }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(t, fn) { (this.listeners[t] = this.listeners[t] || []).push(fn); }
  dispatch(t, ev = {}) { const e = { type: t, target: this, preventDefault() {}, ...ev }; return (this.listeners[t] || []).map((fn) => fn(e)); }
  get textContent() { return this.children.map((c) => c.textContent).join(''); }
  set textContent(t) { this.replaceChildren(String(t)); }
  get isConnected() { let n = this; while (n.parent) n = n.parent; return n === document.body; }
  focus() {} select() {} click() { this.dispatch('click'); }
  showModal() { this.open = true; }
  close() { if (!this.open) return; this.open = false; this.dispatch('close'); }
  all(pred, out = []) { for (const c of this.children) if (c.nodeType === 1) { if (pred(c)) out.push(c); c.all(pred, out); } return out; }
  querySelectorAll(sel) { const m = /^(\w+)(?:\[type=(\w+)\])?$/.exec(sel); return this.all((e) => e.tagName === m[1].toUpperCase() && (!m[2] || e.type === m[2])); }
}
const body = new El('body');
const document = { body, activeElement: null, createElement: (t) => new El(t), getElementById: (id) => body.all((e) => e.id === id)[0] || null };
const S = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const out = { requests: [], notes: [], confirms: [] };
const routes = {};
for (const [k, v] of Object.entries(S.routes)) routes[k] = Array.isArray(v) ? v.slice() : [v];
const ctx = {
  document, console, JSON, Promise, Math, Object, Array, String, Number, Date, Error, URL, Blob: class {}, encodeURIComponent,
  setTimeout: (fn, ms) => setTimeout(fn, Math.min(ms, 5)),
  SF_AGENT_POLL_MS: 1, sfSeq: 0,
  Option: function Option(label, value) { const o = new El('option'); o.append(label); o.value = value; return o; },
  can: (p) => S.perms.includes(p),
  notify: (msg, kind = 'info') => out.notes.push({ msg: String(msg), kind }),
  confirmDialog: async (o) => { out.confirms.push(o.title); return S.confirm !== false; },
  fmtTime: (ts) => (ts == null || ts === '' ? '' : new Date(ts * 1000).toISOString().slice(0, 16).replace('T', ' ')),
  download: () => {},
  api: async (path, opts = {}) => {
    const method = opts.method || 'GET';
    out.requests.push({ method, path, body: opts.body ? JSON.parse(opts.body) : null });
    const queue = routes[`${method} ${path.split('?')[0]}`];
    if (!queue) throw new Error(`no route ${method} ${path}`);
    const r = queue.length > 1 ? queue.shift() : queue[0];
    if ((r.status || 200) >= 400) throw new Error(r.body.error);
    return { ok: true, status: r.status || 200, json: async () => r.body };
  },
};
ctx.window = ctx;
vm.createContext(ctx);
vm.runInContext(`
function sfNode(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === false || v == null) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on') && typeof v === 'function') e.addEventListener(k.slice(2), v);
    else if (k in e) e[k] = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) e.append(kid);
  return e;
}
function sfOnClick(b, handler) { b.addEventListener('click', (ev) => handler(ev)); return b; }
function button(label, fn, cls = 'btn') { const b = sfNode('button', { class: cls }, label); b.type = 'button'; return sfOnClick(b, fn); }
function timeEl(ts) { return sfNode('time', {}, fmtTime(ts)); }
function sfModal(content) { const d = sfNode('dialog', {}); d.append(content); document.body.append(d); d.addEventListener('close', () => d.remove()); d.showModal(); return d; }
const getJSON = async (p, o) => (await api(p, o)).json();
const postJSON = (p, b, o = {}) => api(p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b), ...o });
`, ctx);
vm.runInContext(fs.readFileSync(process.argv[3], 'utf8'), ctx, { filename: 'agentview.js' });
const box = new El('div'); box.id = 'agentbox'; body.append(box);
const settle = () => new Promise((r) => setTimeout(r, 30));
const T = {
  box, body, out, settle,
  buttons: (root = box) => root.all((e) => e.tagName === 'BUTTON').map((b) => b.textContent),
  // the controls under the line of one host: everything between its line and the next host's
  hostButtons(host) {
    const kids = box.children; const at = kids.findIndex((k) => k.tagName === 'P' && k.children[0] && k.children[0].textContent === host);
    const rest = kids.slice(at + 1); const end = rest.findIndex((k) => k.tagName === 'P' && k.children[0] && k.children[0].tagName === 'B');
    return (end < 0 ? rest : rest.slice(0, end)).flatMap((k) => k.all((e) => e.tagName === 'BUTTON'));
  },
  async click(el) { el.dispatch('click'); await settle(); },          // not awaited: a handler may wait on a dialog
  dialog: () => body.all((e) => e.tagName === 'DIALOG' && e.open)[0],
  async submit(form) { form.dispatch('submit'); await settle(); },
};
(async () => {
  const step = vm.runInContext('(src) => new Function("T", "return (async () => {" + src + "})();")', ctx)(S.script);
  try { out.result = await step(T); } catch (err) { out.error = String(err && err.stack || err); }
  out.text = box.textContent;
  process.stdout.write(JSON.stringify(out));
})();
'''


def run_page(case, script, routes, perms=('keys.view', 'keys.manage', 'hosts.view', 'deploy.view'), confirm=True):
    """agentview.js under node with ROUTES answering its requests; `script` is the body of an async function of T (above)."""
    if not shutil.which('node'):
        case.skipTest('needs node')
    tmp = Path(tempfile.mkdtemp())
    case.addCleanup(shutil.rmtree, tmp, True)
    (tmp / 'harness.js').write_text(HARNESS)
    (tmp / 'scenario.json').write_text(json.dumps({'routes': routes, 'perms': list(perms), 'confirm': confirm, 'script': script}))
    p = subprocess.run(['node', str(tmp / 'harness.js'), str(tmp / 'scenario.json'), str(STATIC / 'agentview.js')],
                       capture_output=True, text=True, timeout=60, env={**os.environ, 'TZ': 'UTC'})
    case.assertEqual(p.returncode, 0, p.stderr)
    got = json.loads(p.stdout)
    case.assertNotIn('error', got, got.get('error'))
    return got


def agent(host, state, mode='ssh', **more):
    return {'host': host, 'state': state, 'mode': mode, 'enabled': state != 'off', 'plugins': [], 'fingerprint': 'SHA256:x' if state in ('running', 'stopped', 'failed') else None} | more


def listing(*agents):
    return {'body': {'agents': list(agents), 'plugins': []}}


class PageLifecycle(unittest.TestCase):
    """Keys → Agents: which lifecycle controls each state offers, and what each sends and shows."""

    def test_install_is_offered_where_start_install_takes_it_and_wiped_only_to_an_admin(self):
        hosts = [agent(h, s) for h, s in (('a', 'on'), ('b', 'needs-podman'), ('c', 'failed'), ('d', 'removed'), ('e', 'wiped'), ('f', 'running'),
                                          ('g', 'stopped'))] + [agent('m', 'on', mode='monitoring')]
        script = "await loadAgents(); return Object.fromEntries(%s.map((h) => [h, T.hostButtons(h).map((b) => b.textContent)]));" % json.dumps([h['host'] for h in hosts])
        got = run_page(self, script, {'GET /api/agents': listing(*hosts)})['result']
        for h in 'abcd':
            self.assertIn('Install', got[h], h)
            self.assertIn('Switch off', got[h], h)
        self.assertNotIn('Enroll again', got['e'], 'a wiped host takes agent.privilege')
        self.assertFalse({'Install', 'Switch off'} & set(got['f'] + got['g'] + got['m']))
        self.assertNotIn('Remove', got['d'], 'a removed agent is removed already')
        # Set up again, in place, for an enrolled agent (sfagent.setup_again): first, as these have no ML-DSA-87 key pinned
        self.assertEqual(got['f'], ['Set up again', 'Restart', 'Stop', 'Status', 'Check', 'Remove', 'Load recent records'])
        self.assertEqual(got['g'], ['Set up again', 'Start', 'Status', 'Check', 'Remove', 'Load recent records'])
        self.assertIn('Status', got['c'], 'a failed host can be asked how it is')
        admin = run_page(self, script, {'GET /api/agents': listing(*hosts)}, perms=('keys.view', 'keys.manage', 'agent.privilege'))['result']
        self.assertIn('Enroll again', admin['e'])
        viewer = run_page(self, script, {'GET /api/agents': listing(*hosts)}, perms=('keys.view',))['result']
        self.assertEqual(viewer['a'], [], 'reading the list changes nothing')

    def test_install_asks_its_two_questions_posts_them_and_follows_the_job_to_its_end(self):
        script = r'''
          await loadAgents();
          await T.click(T.hostButtons('nas').find((b) => b.textContent === 'Install'));
          const dlg = T.dialog();
          const boxes = dlg.querySelectorAll('input[type=checkbox]');
          const preset = boxes.map((b) => b.checked);
          boxes[1].checked = true;
          await T.submit(dlg.querySelectorAll('form')[0]);
          for (let i = 0; i < 50 && !T.out.notes.some((n) => n.msg.includes('install finished')); i++) await T.settle();
          return { preset, open: !!T.dialog() };
        '''
        routes = {'GET /api/agents': [listing(agent('nas', 'needs-podman', detail='no runtime')), listing(agent('nas', 'on')),
                                      listing(agent('nas', 'on')), listing(agent('nas', 'running'))],
                  'POST /api/agents/nas/install': {'status': 202, 'body': {'host': 'nas', 'group_id': 'g' * 32}}}
        got = run_page(self, script, routes)
        self.assertEqual(got['result'], {'preset': [True, False], 'open': False}, 'Podman is offered already where the host has no runtime')
        posted = [r for r in got['requests'] if r['method'] == 'POST']
        self.assertEqual(posted, [{'method': 'POST', 'path': '/api/agents/nas/install', 'body': {'install_podman': True, 'accept_new_key': True}}])
        notes = [n['msg'] for n in got['notes']]
        self.assertIn(f'nas: install started (job group {"g" * 32}).', notes)
        self.assertNotIn('installed', ' '.join(notes))
        self.assertTrue(any(n.startswith('nas: install finished: running') for n in notes), notes)

    def test_an_install_that_stops_says_why_and_a_cancelled_one_sends_nothing(self):
        script = r'''
          await loadAgents();
          await T.click(T.hostButtons('nas').find((b) => b.textContent === 'Install'));
          T.dialog().all((e) => e.tagName === 'BUTTON' && e.textContent === 'Cancel')[0].click();
          await T.settle();
          await T.click(T.hostButtons('nas').find((b) => b.textContent === 'Install'));
          await T.submit(T.dialog().querySelectorAll('form')[0]);
          for (let i = 0; i < 50 && T.out.notes.length < 2; i++) await T.settle();
        '''
        routes = {'GET /api/agents': [listing(agent('nas', 'on')), listing(agent('nas', 'on')), listing(agent('nas', 'needs-podman', detail='This host has no container runtime.'))],
                  'POST /api/agents/nas/install': {'status': 202, 'body': {'host': 'nas', 'group_id': 'h' * 32}}}
        got = run_page(self, script, routes)
        self.assertEqual([r['body'] for r in got['requests'] if r['method'] == 'POST'], [{'install_podman': False, 'accept_new_key': False}])
        self.assertEqual(got['notes'][-1], {'msg': 'nas: install stopped: needs-podman. This host has no container runtime.', 'kind': 'error'})
        self.assertIn('nas · needs-podman · beside SSH · This host has no container runtime.', got['text'], 'the reason stays on the host\'s line')

    def test_switching_off_and_on_sends_the_switch(self):
        script = r'''
          await loadAgents();
          await T.click(T.hostButtons('nas').find((b) => b.textContent === 'Switch off'));
          await T.click(T.box.all((e) => e.tagName === 'BUTTON' && e.textContent === 'Switch on')[0]);
        '''
        routes = {'GET /api/agents': [listing(agent('nas', 'on')), listing(agent('nas', 'off'))],
                  'PUT /api/agents/nas': [{'body': agent('nas', 'off')}, {'body': agent('nas', 'on')}]}
        got = run_page(self, script, routes)
        puts = [r['body'] for r in got['requests'] if r['method'] == 'PUT']
        self.assertEqual(puts, [{'enabled': False}, {'enabled': True}])
        self.assertEqual([n['msg'] for n in got['notes']][:2], ['nas: agent switched off.', 'nas: agent switched on. Install it from its line under Agents.'])

    def test_status_and_check_say_what_the_host_answered(self):
        script = r'''
          await loadAgents();
          await T.click(T.hostButtons('nas').find((b) => b.textContent === 'Status'));
          const afterStatus = T.box.textContent;
          await T.click(T.hostButtons('nas').find((b) => b.textContent === 'Check'));
          return afterStatus;
        '''
        routes = {'GET /api/agents': listing(agent('nas', 'running')),
                  'POST /api/agents/nas/status': {'body': {'host': 'nas', 'state': 'running', 'running': True, 'key_matches': False, 'enrolled_there': True}},
                  'POST /api/agents/nas/check': {'body': {'host': 'nas', 'checked': True, 'clean': False, 'findings': ['the image is not the pinned one'], 'wiped': {'host': 'nas'}}}}
        got = run_page(self, script, routes)
        self.assertEqual(got['notes'][0], {'msg': 'nas: status: running, its key does NOT match the pinned one.', 'kind': 'error'})
        self.assertIn('its key does NOT match the pinned one', got['result'])
        self.assertEqual(got['notes'][1], {'msg': 'nas: check: 1 finding(s); the agent was wiped.', 'kind': 'error'})
        self.assertNotIn('done', ' '.join(n['msg'] for n in got['notes']))
        # the check's findings stay under the host's line, not only in a toast; the list was loaded again after it
        self.assertEqual(sum(1 for r in got['requests'] if r['path'] == '/api/agents'), 2)
        routes['POST /api/agents/nas/check'] = {'body': {'host': 'nas', 'checked': False, 'why': 'ssh: connection refused'}}
        got = run_page(self, "await loadAgents(); await T.click(T.hostButtons('nas').find((b) => b.textContent === 'Check'));", routes)
        self.assertEqual(got['notes'][0], {'msg': 'nas: not checked: ssh: connection refused', 'kind': 'error'})

    def test_the_check_findings_are_listed_under_the_host(self):
        script = r'''
          await loadAgents();
          await T.click(T.hostButtons('nas').find((b) => b.textContent === 'Check'));
          return T.hostButtons('nas')[0].parent.parent.textContent;      // the list was drawn again: the answer stays under the line
        '''
        routes = {'GET /api/agents': listing(agent('nas', 'stopped')),
                  'POST /api/agents/nas/check': {'body': {'host': 'nas', 'checked': True, 'clean': False, 'findings': ['a b', 'c d'], 'wiped': None}}}
        got = run_page(self, script, routes)
        self.assertIn('Findings', got['result'])
        self.assertIn('a b', got['result'])
        self.assertIn('c d', got['result'])

    def test_remove_shows_the_problems_the_host_left(self):
        script = "await loadAgents(); await T.click(T.hostButtons('nas').find((b) => b.textContent === 'Remove'));"
        routes = {'GET /api/agents': listing(agent('nas', 'running')), 'DELETE /api/agents/nas': {'body': {'host': 'nas', 'state': 'removed', 'problems': ['podman rm failed']}}}
        got = run_page(self, script, routes)
        self.assertEqual(got['notes'], [{'msg': 'nas: removed here, with problems on the host: podman rm failed', 'kind': 'error'}])
        routes['DELETE /api/agents/nas'] = {'body': {'host': 'nas', 'state': 'removed', 'problems': []}}
        self.assertEqual(run_page(self, script, routes)['notes'], [{'msg': 'nas: agent removed.', 'kind': 'info'}])
        got = run_page(self, script, routes, confirm=False)
        self.assertFalse([r for r in got['requests'] if r['method'] == 'DELETE'], 'nothing is removed without the confirmation')


class PageRecords(unittest.TestCase):
    """Agent records: the receiver's count, disks, files, the watcher, inventory, health, share clients and console sessions."""

    def test_records_show_every_part_of_the_answer(self):
        data = {'host': 'nas', 'label': 'reported by agent', 'records': [], 'actions': [{'at': 1795000000, 'action': 'freeze-share', 'outcome': 'held', 'target': '/srv/a', 'detail': 'no witness'}],
                'peer': {'heard': True, 'last_seen': 1795000000, 'batches': 9, 'records': 40, 'gaps': 2, 'lost': 0, 'repeats': 1, 'malformed': 0, 'over_quota': 3, 'version': '0.6.11'},
                'disks': [{'dev': 'sda', 'at': 1795000000, 'health': {'smart': 'warn', 'model': 'WD Red', 'temp': 41}, 'ioerr': 7, 'scan': {'smart': 'ok'}}],
                'files': [{'at': 1795000000, 'action': 'write', 'path': '/srv/a/x.doc', 'process': 'smbd', 'user': 'ann', 'hand_edit': False}],
                'files_state': {'watching': {'at': 1, 'filesystems': [{'target': '/srv'}], 'refused': [{'target': '/mnt/nfs', 'why': 'a network filesystem'}], 'error': None}},
                'inventory': {'at': 1, 'received_at': 1795000000, 'sections': ['lsblk', 'mounts'], 'compared': {'differs': ['mounts: /data']}},
                'health': {'at': 1795000000, 'reading': {'load': [0.5, 0.4, 0.3], 'memory': {'MemTotal': 1000, 'MemAvailable': 250}, 'cpu_busy_pct': 12.5, 'uptime': 172800},
                           'problems': ['md array md0 on nas is degraded: reported by agent: raid1 running with a member missing']},
                'shares': {'at': 1795000000, 'clients': [{'protocol': 'smb', 'client': '10.0.0.7', 'connections': 2, 'first_seen': 1795000000}]},
                'console_grants': [{'grant': 'g', 'user': 'ops', 'opened_by': 'ann', 'opened_at': 1795000000, 'closed_at': 1795000300, 'detail': 'session ended'}]}
        script = "await loadAgents(); await T.click(T.hostButtons('nas').find((b) => b.textContent === 'Load recent records'));"
        got = run_page(self, script, {'GET /api/agents': listing(agent('nas', 'running')), 'GET /api/agents/nas/records': {'body': data}})
        text = got['text']
        for want in ('Last heard 2026-11-18 11:06', 'gaps 2', 'over quota 3', 'version 0.6.11',             # the receiver's count
                     'sda', 'WD Red', 'warn', '41 °C', '7',                                             # the disk table
                     '/srv/a/x.doc', 'smbd as ann',                                                     # recent file events
                     'Watching /srv', 'Refused: /mnt/nfs (a network filesystem)',                       # the watcher
                     '2 section(s): lsblk, mounts', 'differs from the SSH scan: mounts: /data',          # inventory
                     'load 0.5 0.4 0.3', 'memory 75% used', 'CPU 12.5% busy', 'up 2 day(s)', 'md array md0 on nas is degraded',   # health
                     '10.0.0.7',                                                                        # share clients
                     'Console sessions', 'ann as ops', 'session ended',                                # console grants
                     'freeze-share · held · /srv/a · no witness'):
            self.assertIn(want, text)
        self.assertNotIn('peer seen never', text)

    def test_a_peer_never_heard_says_so(self):
        data = {'host': 'nas', 'label': 'reported by agent', 'records': [], 'actions': [], 'peer': {'fingerprint': 'f', 'heard': False}, 'disks': [], 'files': [],
                'files_state': {}, 'inventory': None, 'health': None, 'shares': None, 'console_grants': []}
        script = "await loadAgents(); await T.click(T.hostButtons('nas').find((b) => b.textContent === 'Load recent records'));"
        got = run_page(self, script, {'GET /api/agents': listing(agent('nas', 'running')), 'GET /api/agents/nas/records': {'body': data}})
        self.assertIn('The receiver has not heard from this agent.', got['text'])
        self.assertIn('No records received.', got['text'])


class Routes(trust.Base):
    def setUp(self):
        super().setUp()
        vault.Vault(self.db, self.conn, trust.SECRET).init()
        users.create(self.conn, 'root', trust.PW, 'admin')
        users.create(self.conn, 'viewer', trust.PW, 'viewer')
        users.save_role(self.conn, 'keykeeper', 'keys, not privilege', ['keys.view', 'keys.manage', 'hosts.view'], 'test', True)
        users.create(self.conn, 'keeper', trust.PW, 'keykeeper')
        from storageforge_index import server
        self.web = server.create_app(server.App(self.db), 's' * 48)

    def client(self, name):
        c = self.web.test_client()
        self.assertEqual(sign_in(c, name).status_code, 200)
        return c

    def ready(self, state='on', wiped=False):
        sfagent.switch(self.conn, 'nas', True, 'test')
        self.conn.execute('UPDATE agents SET state = :s, wiped_at = :w WHERE host = :h', {'s': state, 'w': 1 if wiped else None, 'h': 'nas'})
        deploy.set_access(self.conn, 'nas', 'ready', '', 'test')
        for f in ('agent_image', 'image_signature', 'agentctl_program'):
            p = mock.patch.object(sfagent, f, return_value=b'\x7fELF STORAGEFORGE-MLDSA87-V1' if f == 'agentctl_program' else 'x')   # a program of this release
            p.start()
            self.addCleanup(p.stop)

    def test_install_on_a_host_switched_on_starts_the_job(self):
        self.ready()
        with mock.patch.object(sfagent, 'install', return_value={'host': 'nas', 'state': 'running'}) as install:
            r = self.client('keeper').post('/api/agents/nas/install', json={'install_podman': True})
            self.assertEqual(r.status_code, 202, r.get_json())
            self.assertRegex(r.get_json()['group_id'], '^[0-9a-f]{32}$')
            for _ in range(100):
                if install.called:
                    break
                time.sleep(0.02)
        self.assertEqual(install.call_args.kwargs['install_podman'], True)
        self.assertEqual(install.call_args.kwargs['accept_new_key'], False)

    def test_a_wiped_host_takes_an_admin_and_an_enrolled_one_is_refused_at_once(self):
        self.ready('wiped', wiped=True)
        with mock.patch.object(sfagent, 'start_install', return_value='g' * 32) as start:
            r = self.client('keeper').post('/api/agents/nas/install', json={})
            self.assertEqual((r.status_code, r.get_json()['code']), (403, 'privilege'))
            self.assertEqual(self.client('root').post('/api/agents/nas/install', json={}).status_code, 202)
            self.assertEqual(start.call_count, 1)
            self.conn.execute("UPDATE agents SET state = 'running', wiped_at = NULL")
            r = self.client('root').post('/api/agents/nas/install', json={})
            self.assertEqual(r.status_code, 409)
            self.assertIn('enrolled already', r.get_json()['error'])
        self.assertEqual(self.conn.all("SELECT outcome FROM audit_log WHERE action = 'agent.install'"), [('denied',)])

    def test_records_carry_health_share_clients_and_console_sessions(self):
        fp = self.enroll()
        self.peer(fp, last_seen=1795000000)
        now = int(time.time())
        with self.conn.tx():
            agentwatch.take_health(self.conn, 'nas', {'load': [1.0, 0.5, 0.25], 'md': [{'name': 'md0', 'state': 'active', 'level': 'raid1', 'degraded': True}],
                                                      'ssh': {'process': True, 'listening': [22], 'read': True}}, now)
            agentnetwork.take_shares(self.conn, 'nas', {'clients': [{'protocol': 'nfs', 'client': '10.0.0.9', 'connections': 1}]}, now)
        self.conn.execute("""INSERT INTO agent_console_grants (grant_id, host, user_name, fingerprint, opened_by, opened_at, expires_at, closed_at, close_detail)
                             VALUES ('g1', 'nas', 'ops', 'SHA256:k', 'root', 10, 310, 20, 'session ended')""")
        got = self.client('viewer').get('/api/agents/nas/records').get_json()
        self.assertEqual(got['peer']['last_seen'], 1795000000)
        self.assertEqual(got['health']['reading']['load'], [1.0, 0.5, 0.25])
        self.assertEqual(got['health']['label'], 'reported by agent')
        self.assertIn('md array md0 on nas is degraded', got['health']['problems'][0])
        self.assertEqual([(c['protocol'], c['client']) for c in got['shares']['clients']], [('nfs', '10.0.0.9')])
        self.assertEqual([(g['grant'], g['user'], g['opened_by'], g['detail']) for g in got['console_grants']], [('g1', 'ops', 'root', 'session ended')])


class Commands(trust.Base):
    """`storageforge-index agent ...`: the same functions as the routes, the same refusals, in the audit log."""

    def setUp(self):
        super().setUp()
        vault.Vault(self.db, self.conn, trust.SECRET).init()
        if dbfactory.PG:
            self.skipTest('drives a SQLite file through --db')
        self.args = ['--db', str(self.tmp / 'index.db')]
        p = mock.patch.object(cli, 'AGENT_WAIT_SECS', 0.02)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch('storageforge_index.sfnetwork.carry')
        p.start()
        self.addCleanup(p.stop)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(self.args + ['agent', *argv])
        return code, out.getvalue(), err.getvalue()

    def audit(self):
        return [tuple(r) for r in self.conn.all("SELECT action, outcome FROM audit_log WHERE action LIKE 'agent.%' ORDER BY audit_id")]

    def releases(self):
        deploy.set_access(self.conn, 'nas', 'ready', '', 'test')
        for f in ('agent_image', 'image_signature', 'agentctl_program'):
            p = mock.patch.object(sfagent, f, return_value=b'\x7fELF STORAGEFORGE-MLDSA87-V1' if f == 'agentctl_program' else 'x')   # a program of this release
            p.start()
            self.addCleanup(p.stop)

    def test_on_status_install_and_off(self):
        self.assertEqual(self.run_cli('on', 'nas')[0], 0)
        self.assertEqual(sfagent.get(self.conn, 'nas')['state'], 'on')
        code, _out, err = self.run_cli('install', 'nas')
        self.assertEqual(code, 2)
        self.assertIn('no deploy access yet', err)
        self.releases()

        def install(db, host, actor, install_podman=False, accept_new_key=False, group_id=None):
            c = db.connect()
            try:
                sfagent._save(c, host, actor, state='running' if install_podman else 'needs-podman', detail='' if install_podman else 'no runtime')
            finally:
                c.close()
            return {'host': host}
        with mock.patch.object(sfagent, 'install', side_effect=install) as called:
            code, out, err = self.run_cli('install', 'nas')
            self.assertEqual((code, out.strip()), (1, 'nas: needs-podman: no runtime'))
            self.assertIn('install started (job group', err)
            code, out, _err = self.run_cli('install', 'nas', '--install-podman')
            self.assertEqual((code, out.strip()), (0, 'nas: running'))
        self.assertEqual([c.kwargs['install_podman'] for c in called.call_args_list], [False, True])
        status = {'host': 'nas', 'state': 'running', 'running': True, 'key_matches': False, 'enrolled_there': True}
        with mock.patch.object(sfagent, 'lifecycle', return_value=status) as lifecycle:
            code, out, _err = self.run_cli('status', 'nas')
        self.assertEqual(code, 1, 'a key that does not match is not a healthy agent')
        self.assertIn('KEY DOES NOT MATCH', out)
        self.assertEqual(lifecycle.call_args.args[1:3], ('nas', 'status'))
        code, _out, err = self.run_cli('off', 'nas')
        self.assertEqual(code, 2)
        self.assertIn('remove it before switching the agent off', err)
        self.assertEqual(self.audit(), [('agent.switch', 'ok'), ('agent.status', 'ok')])

    def test_a_wiped_host_takes_after_wipe(self):
        self.releases()
        sfagent.switch(self.conn, 'nas', True, 'test')
        self.conn.execute("UPDATE agents SET state = 'wiped', wiped_at = 5")
        with mock.patch.object(sfagent, 'start_install', return_value='a' * 32) as start:
            code, _out, err = self.run_cli('install', 'nas')
            self.assertEqual(code, 2)
            self.assertIn('--after-wipe', err)
            start.assert_not_called()
            self.assertEqual(self.audit(), [('agent.install', 'denied')])
            self.run_cli('install', 'nas', '--after-wipe')
            self.assertEqual(start.call_count, 1)

    def test_check_and_remove_report_what_happened(self):
        with mock.patch.object(agentguard, 'check', return_value={'host': 'nas', 'checked': True, 'clean': False, 'findings': ['strange mount'], 'wiped': {'x': 1}}):
            code, out, _err = self.run_cli('check', 'nas')
        self.assertEqual(code, 1)
        self.assertIn('1 finding(s); the agent was wiped', out)
        self.assertIn('strange mount', out)
        with mock.patch.object(sfagent, 'remove', return_value={'host': 'nas', 'state': 'removed', 'problems': ['podman rm failed']}):
            code, out, _err = self.run_cli('remove', 'nas')
        self.assertEqual(code, 1)
        self.assertIn('podman rm failed', out)
        with mock.patch.object(sfagent, 'lifecycle', side_effect=sfagent.AgentError('nas has no agent enrolled')):
            code, _out, err = self.run_cli('stop', 'nas')
        self.assertEqual(code, 2)
        self.assertEqual(self.audit()[-1], ('agent.stop', 'failed'))
        self.assertEqual(self.audit()[0], ('agent.check', 'ok'))
        code, out, _err = self.run_cli('list')
        self.assertEqual(code, 0)
        self.assertIn('nas', out)


class HealthReadings(trust.Base):
    """The health plugin's readings, taken into the newest reading per host, and the notifications made of it."""

    def record(self, plugin, kind, body, at=None):
        self.conn.execute("DELETE FROM agent_deliveries WHERE host = 'nas'")
        self.conn.execute("""INSERT INTO agent_deliveries (host, fingerprint, counter, manifest, signature, plugins_json, updated_at)
                             VALUES ('nas', 'SHA256:nas', 1, :m, 'sig', '[]', 0)""", {'m': json.dumps({'plugins': [{'name': plugin}]})})
        self.conn.execute("""INSERT INTO agent_records (host, fingerprint, counter, seq, plugin, kind, received_at, body_json)
                             VALUES ('nas', 'SHA256:nas', 1, 1, :p, :k, :t, :b)""", {'p': plugin, 'k': kind, 't': int(at or time.time()), 'b': json.dumps(body)})

    def test_a_degraded_array_a_pool_not_online_and_memory_pressure_are_notifications(self):
        self.enroll()
        self.conn.execute("UPDATE hosts SET inventory_json = :i WHERE hostname = 'nas'",
                          {'i': json.dumps({'zpool_status': '  pool: tank\n state: ONLINE\n  scan: none\n'})})
        self.record('health', 'health', {'load': [3.0, 2.0, 1.0], 'memory': {'MemTotal': 8 << 30, 'MemAvailable': 100 << 20},
                                         'pressure': {'cpu': 1.0, 'memory': 31.5, 'io': 0.0},
                                         'md': [{'name': 'md0', 'state': 'active', 'level': 'raid1', 'degraded': True, 'action': 'recovery', 'progress_pct': 12.5}],
                                         'zfs': [{'pool': 'tank', 'state': 'DEGRADED'}, {'pool': 'cold', 'state': 'ONLINE'}],
                                         'ssh': {'process': True, 'listening': [22], 'read': True}, 'uptime': 99})
        self.assertEqual(agentplugins.take(self.db), {'health': 1})
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM agent_records WHERE plugin = 'health'"), 0, 'taken, then deleted')
        got = agentwatch.problems(self.conn)
        md = got['agent-md-degraded:nas:md0']
        self.assertEqual((md[0], md[4]), ('agent-md-degraded', 'crit'))
        self.assertIn('reported by agent', md[3])
        self.assertIn('recovery at 12.5%', md[3])
        zfs = got['agent-zfs:nas:tank']
        self.assertEqual(zfs[2], 'ZFS pool tank on nas is DEGRADED')
        self.assertIn('the SSH scan last read it ONLINE: the two disagree', zfs[3])
        self.assertNotIn('agent-zfs:nas:cold', got)
        self.assertIn('tasks waited for memory 31.5%', got['agent-memory:nas'][3])
        self.assertNotIn('agent-ssh-down:nas', got, 'the SSH part kept from the reading says SSH is up')
        view = agentwatch.health(self.conn, 'nas')
        self.assertEqual((view['label'], view['reading']['load'], view['reading']['uptime']), ('reported by agent', [3.0, 2.0, 1.0], 99))
        self.assertEqual(len(view['problems']), 3)

    def test_ssh_down_still_works_once_readings_are_taken(self):
        self.enroll()
        self.record('health', 'health', {'ssh': {'process': True, 'listening': [22], 'read': True}})
        self.record('health', 'ssh', {'process': False, 'listening': [80], 'read': True})
        agentplugins.take(self.db)
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM agent_records'), 0)
        self.assertIn('nothing listens on port 22, and no sshd process runs', agentwatch.problems(self.conn)['agent-ssh-down:nas'][3])
        # an old reading says nothing about now: neither the SSH part nor the rest
        later = time.time() + agentwatch.HEALTH_FRESH_SECS + 5
        self.assertNotIn('agent-ssh-down:nas', agentwatch.problems(self.conn, later))

    def test_an_older_reading_does_not_replace_a_newer_one_and_bad_fields_are_dropped(self):
        now = int(time.time())
        with self.conn.tx():
            agentwatch.take_health(self.conn, 'nas', {'load': [1, 1, 1], 'zfs': [{'pool': 'tank', 'state': 'online'}]}, now)
            self.assertEqual(agentwatch.take_health(self.conn, 'nas', {'load': [9, 9, 9]}, now - 60), 0)
            agentwatch.take_health(self.conn, 'nas', {'load': ['x', 1, 1], 'memory': {'MemTotal': -1}, 'md': 'no', 'zfs': [{'pool': 'tank', 'state': 'online'}]}, now + 1)
        r = agentwatch.health(self.conn, 'nas', now + 1)['reading']
        self.assertEqual((r['load'], r['memory'], r['md'], r['zfs']), (None, {}, [], [{'pool': 'tank', 'state': 'ONLINE'}]))


class NetworkReadings(trust.Base):
    """The network plugin's traffic into traffic_samples, and its share clients into the host's own reading."""

    def record(self, kind, body, at):
        self.conn.execute("DELETE FROM agent_deliveries WHERE host = 'nas'")
        self.conn.execute("""INSERT INTO agent_deliveries (host, fingerprint, counter, manifest, signature, plugins_json, updated_at)
                             VALUES ('nas', 'SHA256:nas', 1, :m, 'sig', '[]', 0)""", {'m': json.dumps({'plugins': [{'name': 'network'}]})})
        self.conn.execute("""INSERT INTO agent_records (host, fingerprint, counter, seq, plugin, kind, received_at, body_json)
                             VALUES ('nas', 'SHA256:nas', 1, 1, 'network', :k, :t, :b)""", {'k': kind, 't': at, 'b': json.dumps(body)})

    def counters(self, n):
        return {'rx_bytes': 1000 * n, 'rx_packets': n, 'rx_errors': 0, 'rx_dropped': n, 'tx_bytes': 500 * n, 'tx_packets': n, 'tx_errors': 2, 'tx_dropped': 0}

    def test_traffic_goes_into_the_samples_while_traffic_monitoring_is_on(self):
        self.record('traffic', {'interfaces': [{'name': 'eth0', 'counters': self.counters(1)}]}, 1000)
        agentplugins.take(self.db)
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM traffic_samples'), 0, 'off until someone turns it on')
        traffic.set_enabled(self.conn, True, 'test')
        self.record('traffic', {'interfaces': [{'name': 'eth0', 'counters': self.counters(2)}, {'name': 'bad name\n', 'counters': self.counters(1)},
                                               {'name': 'eth1', 'counters': {'rx_bytes': 'x'}}]}, int(time.time()))
        self.record('traffic', {'interfaces': [{'name': 'eth0', 'counters': self.counters(2)}]}, int(time.time()))
        self.assertEqual(agentplugins.take(self.db), {'network': 2})
        rows = self.conn.all('SELECT host, iface, rx_bytes, tx_bytes, rx_drop, tx_drop, rx_error, tx_error FROM traffic_samples')
        self.assertEqual([tuple(r) for r in rows], [('nas', 'eth0', 2000, 1000, 2, 0, 0, 2)], 'one row per host, interface and moment')

    def test_share_clients_are_kept_and_a_new_one_is_a_notification(self):
        self.enroll()
        now = int(time.time())
        self.record('shares', {'clients': [{'protocol': 'smb', 'client': '10.0.0.7', 'connections': 2}], 'came': [], 'went': []}, now - 20)
        agentplugins.take(self.db)
        self.assertEqual(agentnetwork.problems(self.conn), {}, 'the clients there at the first reading are not news')
        self.record('shares', {'clients': [{'protocol': 'smb', 'client': '10.0.0.7', 'connections': 1}, {'protocol': 'nfs', 'client': '10.0.0.8', 'connections': 1},
                                           {'protocol': 'ftp', 'client': '10.0.0.9'}, {'protocol': 'nfs', 'client': 'not an address'}]}, now - 10)
        agentplugins.take(self.db)
        view = agentnetwork.view(self.conn, 'nas')
        self.assertEqual([(c['protocol'], c['client'], c['first_seen']) for c in view['clients']], [('smb', '10.0.0.7', now - 20), ('nfs', '10.0.0.8', now - 10)])
        got = agentwatch.problems(self.conn)
        self.assertEqual(list(k for k in got if k.startswith('agent-share-client')), ['agent-share-client:nas:nfs:10.0.0.8'])
        self.assertIn('reported by agent', got['agent-share-client:nas:nfs:10.0.0.8'][3])
        self.assertNotIn('agent-share-client:nas:nfs:10.0.0.8', agentwatch.problems(self.conn, now + agentnetwork.NEW_SECS + 1))
        # it leaves and comes back: not new any more
        self.record('shares', {'clients': []}, now - 5)
        self.record('shares', {'clients': [{'protocol': 'nfs', 'client': '10.0.0.8', 'connections': 1}]}, now)
        agentplugins.take(self.db)
        self.assertEqual(agentnetwork.view(self.conn, 'nas')['clients'][0]['first_seen'], now - 10)



def brake_answer(step, status='ok', detail='done'):
    return {'ok': status == 'ok', 'steps': [{'step': step, 'status': status, 'detail': detail}], 'output': ''}


class WiderActions(trust.Base):
    """The two wider actions an agent's report may ask for, carried out by the brake once an independent witness agrees."""

    def setUp(self):
        super().setUp()
        for name, nfs in (('files1', '/srv/a 10.0.0.0/24(rw)\n/srv/b *(ro)\n'), ('files2', '/export 10.0.0.0/24(rw)\n'), ('quiet', '')):
            self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port, inventory_json) VALUES (:h, :h, 22, :i)", {'h': name, 'i': json.dumps({'nfs': nfs})})
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port) VALUES ('win-client', '10.0.0.55', 22)")
        self.conn.execute("""INSERT INTO agents (host, enabled, state, public_key, fingerprint, counter, updated_at, updated_by)
                             VALUES ('win-client', 1, 'running', 'ssh-ed25519 AAAA', 'SHA256:win', 1, 0, 'test')""")
        self.conn.execute("""INSERT INTO agent_deliveries (host, fingerprint, counter, manifest, signature, plugins_json, updated_at)
                             VALUES ('win-client', 'SHA256:win', 1, :m, 'sig', '[]', 0)""",
                          {'m': json.dumps({'plugins': [{'name': 'tripwire'}, {'name': 'files'}]})})

    def tripwire(self, at):
        self.conn.execute("""INSERT INTO agent_records (host, fingerprint, counter, seq, plugin, kind, received_at, body_json)
                             VALUES ('win-client', 'SHA256:win', 1, 1, 'tripwire', 'shadow_copy', :t, :b)""",
                          {'t': at, 'b': json.dumps({'command': 'vssadmin delete shadows /all', 'client': '10.0.0.99'})})

    def sentinel_saw(self, host, target, at):
        self.conn.execute("""INSERT INTO security_events (uuid, host, kind, severity, summary, detail, occurred_at, received_at, via)
                             VALUES (:u, :h, 'canary_tripped', 'crit', 'decoy touched', :d, :t, :t, 'sentinel')""", {'u': f'{host}-{at}', 'h': host, 'd': f'by {target}', 't': at})

    def test_an_agreed_drop_reaches_every_share_host_once(self):
        now = int(time.time())
        self.sentinel_saw('files1', '10.0.0.55', now)
        self.tripwire(now)
        with mock.patch('storageforge_index.security.brake', return_value=brake_answer('quarantine')) as brake:
            self.assertEqual(agentplugins.take(self.db, now), {'tripwire': 1})
        self.assertEqual(sorted(c.args[2]['host'] for c in brake.call_args_list), ['files1', 'files2'], 'every share host, not the host without shares')
        body = brake.call_args.args[2]
        self.assertEqual((body['client_ip'], body['actions'], body['mode']), ('10.0.0.55', ['quarantine'], 'apply'), 'the pinned address, never the one the report named')
        act = agentaction.recent(self.conn, 'win-client')[0]
        self.assertEqual((act['action'], act['target'], act['outcome']), ('shadow-copy-tripwire', '10.0.0.55', 'done'))

    def test_a_drop_that_did_not_hold_on_one_host_is_failed_and_says_where(self):
        now = int(time.time())
        self.sentinel_saw('files2', '10.0.0.55', now)
        self.tripwire(now)

        def brake(db, conn, body, actor):
            return brake_answer('quarantine', 'ok') if body['host'] == 'files1' else brake_answer('quarantine', 'skipped', '10.0.0.55 is on the exempt list')
        with mock.patch('storageforge_index.security.brake', side_effect=brake):
            agentplugins.take(self.db, now)
        act = agentaction.recent(self.conn, 'win-client')[0]
        self.assertEqual(act['outcome'], 'failed')
        self.assertIn('dropped on files1; not on: files2: quarantine skipped: 10.0.0.55 is on the exempt list', act['detail'])

    def test_without_a_witness_the_drop_is_held_and_nothing_runs(self):
        now = int(time.time())
        self.tripwire(now)
        with mock.patch('storageforge_index.security.brake') as brake:
            agentplugins.take(self.db, now)
        brake.assert_not_called()
        self.assertEqual(agentaction.recent(self.conn, 'win-client')[0]['outcome'], 'held')

    def burst(self, host, under, n=45, at=None):
        at = at or int(time.time())
        minute = at // 60 * 60
        self.conn.execute("""INSERT INTO agents (host, enabled, state, public_key, fingerprint, counter, updated_at, updated_by)
                             VALUES (:h, 1, 'running', 'ssh-ed25519 AAAA', :f, 1, 0, 'test')""", {'h': host, 'f': 'SHA256:' + host})
        self.conn.execute("""INSERT INTO agent_deliveries (host, fingerprint, counter, manifest, signature, plugins_json, updated_at)
                             VALUES (:h, :f, 1, :m, 'sig', '[]', 0)""",
                          {'h': host, 'f': 'SHA256:' + host, 'm': json.dumps({'plugins': [{'name': 'files'}]})})
        body = {'changes': [{'at': minute + i % 50, 'path': f'{under}/doc{i}.docx.locked', 'action': 'write', 'pid': 7, 'process': 'evil', 'uid': 1000, 'user': 'ann'}
                           for i in range(n)]}
        self.conn.execute("""INSERT INTO agent_records (host, fingerprint, counter, seq, plugin, kind, received_at, body_json)
                             VALUES (:h, :f, 1, 1, 'files', 'changes', :t, :b)""", {'h': host, 'f': 'SHA256:' + host, 't': at, 'b': json.dumps(body)})
        return at

    def test_a_burst_under_a_share_with_a_decoy_witness_freezes_that_share_once(self):
        now = int(time.time())
        self.conn.execute("""INSERT INTO security_canaries (host, path, sha256, size, deployed_at, status, verified_at, tripped_at)
                             VALUES ('files1', '/srv/a/.sf-decoy.docx', 'x', 1, 1, 'tripped', 1, :t)""", {'t': now})
        self.burst('files1', '/srv/a', at=now)
        with mock.patch('storageforge_index.security.brake', return_value=brake_answer('freeze', 'ok', '/srv is read-only')) as brake:
            agentplugins.take(self.db, now)
            self.assertEqual(brake.call_count, 1)
            body = brake.call_args.args[2]
            self.assertEqual((body['host'], body['path'], body['actions']), ('files1', '/srv/a', ['freeze']))
            act = agentaction.recent(self.conn, 'files1')[0]
            self.assertEqual((act['action'], act['target'], act['outcome'], act['named']['process']), ('freeze-share', '/srv/a', 'done', 'evil'))
            # the burst goes on: the next reading asks nothing again
            self.conn.execute("""INSERT INTO agent_records (host, fingerprint, counter, seq, plugin, kind, received_at, body_json)
                                 VALUES ('files1', 'SHA256:files1', 1, 2, 'files', 'changes', :t, '{"changes": []}')""", {'t': now + 5})
            agentplugins.take(self.db, now + 5)
            self.assertEqual(brake.call_count, 1)

    def test_a_burst_without_a_witness_is_held_and_one_outside_every_share_asks_nothing(self):
        now = int(time.time())
        self.burst('files2', '/export/projects', at=now)
        self.burst('files1', '/home/ann', at=now)
        with mock.patch('storageforge_index.security.brake') as brake:
            agentplugins.take(self.db, now)
        brake.assert_not_called()
        self.assertEqual([(a['target'], a['outcome']) for a in agentaction.recent(self.conn, 'files2')], [('/export', 'held')])
        self.assertEqual(agentaction.recent(self.conn, 'files1'), [])

    def test_a_freeze_with_no_performer_is_failed_not_done(self):
        now = int(time.time())
        witness = [agentaction.Witness('decoy', 'files1', '/srv/a', now)]
        self.assertEqual(agentaction.freeze_share(self.conn, 'files1', None, '/srv/a', witnesses=witness, now=now)['outcome'], 'failed')
        self.assertIn('was not touched', agentaction.recent(self.conn, 'files1')[0]['detail'])



class WindowsLeftovers(unittest.TestCase):
    """The Windows path nobody can reach while agentmonitor.NO_WINDOWS stands, made safe for the day it is lifted."""

    def test_no_linux_program_stands_in_for_the_windows_one(self):
        from storageforge_index import agentmonitor
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / 'x86_64').mkdir()
        (tmp / 'x86_64' / 'storageforge-agentctl').write_bytes(b'\x7fELF' + b'\0' * 64)      # the Linux program, which used to be handed out
        for env in ({}, {'STORAGEFORGE_AGENT_DIR': ''}, {'STORAGEFORGE_AGENT_DIR': str(tmp)}):
            with mock.patch.dict(os.environ, env), self.assertRaisesRegex(agentmonitor.MonitoringError, 'no storageforge-agentctl.exe for x86_64'):
                agentmonitor._windows_agentctl('x86_64')
        (tmp / 'x86_64' / 'storageforge-agentctl.exe').write_bytes(b'\x7fELF')
        with mock.patch.dict(os.environ, {'STORAGEFORGE_AGENT_DIR': str(tmp)}):
            with self.assertRaisesRegex(agentmonitor.MonitoringError, 'not a Windows executable'):
                agentmonitor._windows_agentctl('x86_64')
            with self.assertRaisesRegex(agentmonitor.MonitoringError, 'x86_64 and arm64'):
                agentmonitor._windows_agentctl('../x86_64')
            (tmp / 'x86_64' / 'storageforge-agentctl.exe').write_bytes(b'MZ' + b'\0' * 62)
            self.assertTrue(agentmonitor._windows_agentctl('x86_64').startswith(b'MZ'))

    def test_the_windows_script_pins_the_signer_as_the_agent_reads_it_and_keeps_other_admin_keys(self):
        import base64
        import re
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from storageforge_index import agentmonitor
        pub = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode() + ' a comment'
        script = agentmonitor.windows_setup_script(pub, pub, 'ab' * 32, 10)
        line = re.search(r"^\$SignerLine = '([^']*)'$", script, re.M).group(1)
        self.assertEqual(line, sfagent.signers_line(pub))
        # agent/src/sig.rs Signers::parse: name, namespaces="..." of lowercase words, ssh-ed25519, a key of 32 bytes
        name, namespaces, kind, key = line.split(' ')
        listed = re.fullmatch(r'namespaces="([^"]*)"', namespaces).group(1).split(',')
        self.assertTrue(name and all(re.fullmatch(r'[a-z0-9-]+', n) for n in listed))
        self.assertEqual((kind, listed), ('ssh-ed25519', [sfagent.NS_REQUEST, sfagent.NS_MANIFEST]))
        blob = base64.b64decode(key)
        self.assertEqual((blob[4:15], len(blob)), (b'ssh-ed25519', 51))
        auth = [x for x in script.splitlines() if ('administrators_authorized_keys' in x or '$AuthFile' in x) and not x.lstrip().startswith(('#', 'icacls'))]
        self.assertFalse([x for x in auth if 'Set-Content' in x], 'every other administrator\'s key stays')
        self.assertTrue(any('-notcontains $AuthLine' in x and 'Add-Content' in x for x in auth))


if __name__ == '__main__':
    unittest.main()
