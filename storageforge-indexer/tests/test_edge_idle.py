"""The edge controller's page signs out after a spell without input (Forgejo #21). Every request through the proxy's forward-auth
counts as use at Authelia, the page's status poll too, so Authelia's inactivity limit never ran out while the page was open. Now:
polls stop after a few minutes without input, the page warns a minute before its idle limit and then ends the session at Authelia
and drops what it holds; Authelia's "remember me", which lasts a month and skips the inactivity limit, is off there. The exit
portals offer it (the owner's decision, 2026-12-21): a remembered visitor session lasts a month. The idle limit is a
setting (5 to 30 minutes, 15) the page is told in /api/whoami."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from storageforge_edge import authelia, exit as edgeexit, store

from edgefake import Edge
from test_edge_authelia import PASSWORD, run_cli

STATIC = Path(__file__).resolve().parent.parent / 'storageforge_edge' / 'static'


class TheSessionLimits(unittest.TestCase):
    def test_the_controller_sign_in_lasts_8_hours_30_minutes_idle_and_cannot_be_remembered(self):
        s = authelia.config('edge.example.net', 443, {'edge-admins': 'admin'})['session']
        self.assertEqual((s['expiration'], s['inactivity'], s['remember_me']), ('8h', '30m', -1))

    def test_an_exit_portal_can_be_remembered_for_a_month(self):
        login = {'cookie_domain': 'example.net', 'portal': 'auth.example.net'}
        s = edgeexit.signin_config(login, {'default_policy': 'deny', 'rules': []}, Path('/c'), Path('/k'))['session']
        self.assertEqual((s['expiration'], s['inactivity'], s['remember_me']), ('8h', '1h', '1M'))
        self.assertEqual(edgeexit.SIGNIN_REMEMBER, '1M')


class TheSetting(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)

    def test_default_range_and_what_the_page_is_told(self):
        with self.e.ctl.connect() as conn:
            self.assertEqual(authelia.idle_minutes(conn), 15)
            for bad in (4, 31, 0, -1, True, '10'):
                with self.assertRaises(authelia.AutheliaError, msg=bad):
                    authelia.set_idle_minutes(conn, bad)
            authelia.set_idle_minutes(conn, 20)
            self.assertEqual(authelia.idle_minutes(conn), 20)
            store.set_setting(conn, authelia.IDLE_SETTING, '900')        # written by hand: still held to the range
            self.assertEqual(authelia.idle_minutes(conn), 30)
            store.set_setting(conn, authelia.IDLE_SETTING, 'soon')
            self.assertEqual(authelia.idle_minutes(conn), 15)
            authelia.set_idle_minutes(conn, 10)
        me = self.e.browser('alice', 'viewer').get('/api/whoami').get_json()
        self.assertEqual((me['idle_minutes'], me['sign_out'], me['sign_out_api']), (10, '/authelia/logout', '/authelia/api/logout'))
        self.assertEqual(self.e.browser('alice', 'viewer').get('/api/settings').get_json()['idle_minutes'], 10)


class TheCommand(unittest.TestCase):
    def test_show_set_and_refuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = ('--data', str(Path(tmp) / 'data'))
            self.assertEqual(run_cli(*d, 'init', '--domain', 'edge.example.net', '--admin', 'alice', '--password-stdin', stdin=PASSWORD + '\n')[0], 0)
            code, out, _ = run_cli(*d, 'authelia', 'idle')
            self.assertEqual(code, 0)
            self.assertIn('after 15 minutes', out)
            code, out, _ = run_cli(*d, 'authelia', 'idle', '--minutes', '25')
            self.assertEqual(code, 0)
            self.assertIn('after 25 minutes', out)
            self.assertEqual(run_cli(*d, 'authelia', 'idle', '--minutes', '45')[0], 1)
            self.assertIn('after 25 minutes', run_cli(*d, 'authelia', 'idle')[1])
            self.assertEqual(run_cli(*d, 'audit', 'verify')[0], 0, 'the change is in the audit chain, and the chain holds')


# Shell.idle, run by node with a clock the test turns and a localStorage two "tabs" share.
IDLE_SCRIPT = r'''
const shared = {};
globalThis.localStorage = { getItem: (k) => (k in shared ? shared[k] : null), setItem: (k, v) => { shared[k] = String(v); } };
const listeners = {};
globalThis.document = { visibilityState: 'visible', querySelector: () => null, querySelectorAll: () => [],
  addEventListener: (t, fn) => { (listeners[t] = listeners[t] || []).push(fn); } };
const { Shell } = require(process.argv[2]);
let t = 1000000;
Shell.idle.now = () => t;
Shell.idle.last = t;
const seen = [];
const hooks = { warn: (s) => seen.push('warn ' + s), clear: () => seen.push('clear'), out: (why) => seen.push('out ' + why) };
const out = {};
const MIN = 60000;

Shell.idle.start(15, hooks);
out.listens = ['pointermove', 'keydown', 'pointerdown', 'visibilitychange'].every((k) => (listeners[k] || []).length);
t += 4 * MIN; out.at4 = [Shell.idle.check(), Shell.idle.pollPaused()];
t += 1 * MIN; out.at5 = [Shell.idle.check(), Shell.idle.pollPaused()];       // polls stop: nobody is there
t += 9 * MIN + 1000; out.at14 = Shell.idle.check();                        // the last minute: the warning
listeners.pointermove[0]();                                               // a move ends it
out.moved = [seen.slice(), Shell.idle.pollPaused()];
seen.length = 0;
t += 14 * MIN + 30000; out.warned = [Shell.idle.check(), seen.slice()];
seen.length = 0;
t += 31000; out.ended = [Shell.idle.check(), seen.slice()];
out.after = Shell.idle.check();                                            // stopped: once only

// a laptop that slept through it: signed out at the first tick after waking, with no warning first
seen.length = 0;
Shell.idle.start(15, hooks);
t += 3 * 60 * MIN;
out.woke = [Shell.idle.check(), seen.slice()];

// input in another tab of the page keeps this one signed in, and its sign-out ends this one, without a second logout
seen.length = 0;
Shell.idle.start(15, hooks);
t += 14 * MIN;
shared[Shell.idle.KEY] = String(t);                                         // the other tab saw input just now
out.other = Shell.idle.check();
shared[Shell.idle.KEY] = String(t + 365 * 24 * 60 * MIN);                    // a time ahead of the clock is not believed
t += 15 * MIN; out.ahead = Shell.idle.check();
seen.length = 0;
Shell.idle.start(15, hooks);
t += 1000; Shell.idle.signedOut.call(null);
t += 1000; out.elsewhere = [Shell.idle.check(), seen.slice()];
console.log(JSON.stringify(out));
'''

# edge.js's idle sign-out, against a stand-in for the DOM: the logout at Authelia, the other tabs told, the page emptied.
PAGE_SCRIPT = r'''
const els = {};
const calls = [];
function fake(sel) {
  if (!els[sel]) els[sel] = { sel, hidden: false, textContent: '', className: '', value: '', href: '', dataset: {}, children: [1],
    attrs: {}, style: {}, elements: new Proxy({}, { get: () => ({ value: '' }) }), classList: { toggle() {} },
    addEventListener() {}, setAttribute(k, v) { this.attrs[k] = v; }, removeAttribute(k) { delete this.attrs[k]; },
    replaceChildren(...kids) { this.children = kids; }, append() {}, focus() {}, close() {}, querySelector: (s) => fake(s) };
  return els[sel];
}
const shared = {};
globalThis.localStorage = { getItem: (k) => (k in shared ? shared[k] : null), setItem: (k, v) => { shared[k] = String(v); } };
globalThis.document = { title: 'x', querySelector: (s) => fake(s), querySelectorAll: () => [], createElement: () => fake('x' + Math.random()) };
globalThis.location = { hash: '#tab=plans', pathname: '/', reload() {} };
globalThis.history = { replaceState(_s, _t, url) { calls.push('route ' + url); } };
globalThis.Node = function () {};
globalThis.fetch = async (path, opts = {}) => {
  calls.push((opts.method || 'GET') + ' ' + path);
  const body = path === '/api/whoami' ? { username: 'alice', role: 'admin', permissions: ['view'], sign_out: '/authelia/logout',
    sign_out_api: '/authelia/api/logout', idle_minutes: 20 } : {};
  return { type: 'basic', ok: true, status: 200, json: async () => body };
};
const page = require(process.argv[2]);
setTimeout(async () => {
  calls.length = 0;
  page.Shell.idle.ms = 20 * 60000;
  await page.idleSignOut('idle');
  let refused = false;
  try { await page.api('GET', '/api/status'); } catch (e) { refused = e.status === 401; }
  const told = !!shared[page.Shell.idle.OUT];
  console.log(JSON.stringify({ calls, refused, told, title: els['#signintitle'].textContent, msg: els['#signinmsg'].textContent,
    signin: els['#signin'].hidden, app: [els['#app'].hidden, els['#app'].children.length], doc: document.title }));
}, 50);
'''


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class ThePage(unittest.TestCase):
    def run_node(self, script, source):
        with tempfile.TemporaryDirectory() as tmp:
            js = Path(tmp) / 'page.js'
            js.write_text(source)
            runner = Path(tmp) / 'run.js'
            runner.write_text(script)
            out = subprocess.run(['node', str(runner), str(js)], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout.strip().splitlines()[-1])

    def test_the_idle_clock(self):
        seen = self.run_node(IDLE_SCRIPT, (STATIC / 'shell.js').read_text() + '\nmodule.exports = { Shell };\n')
        self.assertTrue(seen['listens'])
        self.assertEqual(seen['at4'], ['ok', False])
        self.assertEqual(seen['at5'], ['ok', True], 'polls stop after 5 minutes without input')
        self.assertEqual(seen['at14'], 'warn')
        self.assertEqual(seen['moved'], [['warn 59', 'clear'], False], 'input ends the warning and starts the polls again')
        self.assertEqual(seen['warned'], ['warn', ['warn 30']])
        self.assertEqual(seen['ended'], ['out', ['clear', 'out idle']], 'the warning goes, then the sign-out')
        self.assertEqual(seen['after'], 'off')
        self.assertEqual(seen['woke'], ['out', ['out idle']])
        self.assertEqual(seen['other'], 'ok')
        self.assertEqual(seen['ahead'], 'out')
        self.assertEqual(seen['elsewhere'], ['out', ['out elsewhere']])

    def test_the_sign_out_ends_the_session_and_empties_the_page(self):
        source = ((STATIC / 'shell.js').read_text() + '\n' + (STATIC / 'edge.js').read_text()
                  + '\nmodule.exports = { Shell, idleSignOut, api };\n')
        seen = self.run_node(PAGE_SCRIPT, source)
        self.assertEqual(seen['calls'], ['POST /authelia/api/logout', 'route /'], 'one logout, and nothing asked of the controller after it')
        self.assertTrue(seen['refused'])
        self.assertTrue(seen['told'], 'the other tabs are told')
        self.assertEqual((seen['title'], seen['doc']), ('Signed out', 'Signed out'))
        self.assertIn('after 20 minutes without input', seen['msg'])
        self.assertFalse(seen['signin'])
        self.assertEqual(seen['app'], [True, 0], 'the page holds nothing any more')

    def test_the_warning_is_in_the_markup(self):
        html = (STATIC / 'edge.html').read_text()
        self.assertIn('id="idlewarn"', html)
        self.assertIn('id="idlestay"', html)


if __name__ == '__main__':
    unittest.main()
