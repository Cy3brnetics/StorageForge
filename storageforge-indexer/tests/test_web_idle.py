"""The web UI's idle sign-out (#45): a session no person used for users.idle_minutes is ended by the server, here and at the sign-in
service; only a page load and POST /api/session/alive count as use, never a poll; the minutes are an admin's setting; tokens are not
sessions and are not touched. The page's own clock (session.js) is run under node at the end."""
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

from storageforge_index import authelia, filesindex, server, users
from storageforge_index.db import Database
from signin import COOKIE_VALUE, fake_authelia, sign_in

PW = 'a long enough password'
SESSION_JS = Path(server.__file__).parent / 'static' / 'session.js'


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Database(f'sqlite:///{self.tmp.name}/idx.db')
        conn = self.db.connect()
        self.db.migrate(conn)
        users.create(conn, 'alice', PW, 'admin')
        users.create(conn, 'vera', PW, 'viewer')
        conn.close()
        self.web = server.create_app(server.App(self.db), 's' * 48)
        self.logouts = []

        def send(method, url, headers, body):          # the fake sign-in service, which also records its sign-outs
            if url.endswith('/api/logout'):
                self.logouts.append(headers.get('Cookie'))
                return 200, {'status': 'OK'}, [f'{authelia.COOKIE}=; Path=/; Max-Age=0']
            return fake_authelia(method, url, headers, body)
        self.send = send

    def client(self, who='alice', **kw):
        c = self.web.test_client()
        self.assertEqual(sign_in(c, who, **kw).status_code, 200)
        self.web.config['SF_AUTHELIA_SEND'] = self.send
        return c

    def q(self, sql, params=None):
        conn = self.db.connect()
        try:
            return conn.all(sql, params or {})
        finally:
            conn.close()

    def seen(self) -> int:
        rows = self.q('SELECT last_seen_at FROM web_sessions WHERE idle_ended_at IS NULL')
        self.assertEqual(len(rows), 1)
        return rows[0][0]

    def age(self, minutes: float):
        """Makes the open session's last use `minutes` ago."""
        conn = self.db.connect()
        try:
            conn.execute('UPDATE web_sessions SET last_seen_at = :t WHERE idle_ended_at IS NULL', {'t': int(time.time() - minutes * 60)})
        finally:
            conn.close()

    def audit(self, action):
        return [json.loads(r[0] or '{}') for r in self.q('SELECT detail_json FROM audit_log WHERE action = :a ORDER BY audit_id', {'a': action})]


class IdleExpiry(Base):
    def test_an_idle_session_is_ended_here_and_at_the_sign_in_service(self):
        c = self.client()
        self.assertEqual(c.get('/api/me').status_code, 200)
        self.age(31)
        r = c.get('/api/me')
        self.assertEqual(r.status_code, 401)
        self.assertEqual((r.get_json()['idle'], r.get_json()['signout']), (True, server.SIGN_OUT))
        self.assertIn('30 minutes', r.get_json()['error'])
        self.assertEqual(self.logouts, [f'{authelia.COOKIE}={COOKIE_VALUE}'], 'the server signs out at the sign-in service itself')
        self.assertIn(f'{authelia.COOKIE}=; Path=/; Max-Age=0', r.headers.getlist('Set-Cookie'), 'its answer goes to the browser')
        self.assertEqual(self.audit('web.idle_signout'), [{'idle_minutes': 30, 'by': 'server', 'sign_in_service': 'signed out'}])
        self.assertEqual(self.q('SELECT count(*) FROM web_sessions WHERE idle_ended_at IS NOT NULL')[0][0], 1)

    def test_the_same_sign_in_stays_refused_even_when_the_sign_in_service_was_not_reached(self):
        c = self.client()
        self.web.config['SF_AUTHELIA_SEND'] = lambda *a: (0, {}, [])        # the sign-in service out of reach
        self.age(31)
        self.assertEqual(c.get('/api/me').status_code, 401)
        self.assertEqual(self.audit('web.idle_signout')[0]['sign_in_service'], 'not reached')
        # the browser still holds the sign-in service's cookie: every request with it is refused, a page goes to the sign-out
        for _ in range(2):
            r = c.get('/api/hosts')
            self.assertEqual((r.status_code, r.get_json().get('idle')), (401, True))
        page = c.get('/', headers={'Accept': 'text/html'})
        self.assertEqual(page.status_code, 302)
        self.assertTrue(page.headers['Location'].startswith(server.SIGN_OUT + '?rd='), page.headers['Location'])
        self.assertEqual(self.q('SELECT count(*) FROM web_sessions WHERE idle_ended_at IS NULL')[0][0], 0, 'no new session was made')

    def test_signing_in_again_gives_a_new_session(self):
        c = self.client()
        self.age(31)
        self.assertEqual(c.get('/api/me').status_code, 401)
        c.set_cookie(authelia.COOKIE, 'a-new-sign-in')        # the sign-in service gives a new cookie at each sign-in
        self.assertEqual(c.get('/api/me').status_code, 200)
        self.assertEqual(len(self.audit('web.login')), 2)

    def test_a_sign_in_that_ended_at_the_sign_in_service_is_not_signed_out_again(self):
        """A laptop asleep past the sign-in service's own limit: the person signs in again there, and the old session here, long
        unused, is not read as idle for the new sign-in."""
        c = self.client()
        self.age(120)
        c.set_cookie(authelia.COOKIE, 'a-new-sign-in')
        self.assertEqual(c.get('/api/me').status_code, 200)
        self.assertEqual((self.logouts, self.audit('web.idle_signout')), ([], []))

    def test_the_page_running_out_first_ends_it_the_same_way(self):
        c = self.client()
        r = c.post('/api/logout', json={'idle': True})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.audit('web.idle_signout'), [{'idle_minutes': 30, 'by': 'page', 'sign_in_service': 'signed out'}])
        self.assertEqual(self.logouts, [f'{authelia.COOKIE}={COOKIE_VALUE}'])
        c.set_cookie(authelia.COOKIE, COOKIE_VALUE)           # a browser that kept the sign-in service's cookie all the same
        self.assertEqual(c.get('/api/me').get_json().get('idle'), True, 'that sign-in is refused from then on')

    def test_a_plain_sign_out_is_unchanged(self):
        c = self.client()
        self.assertEqual(c.post('/api/logout').get_json()['signout'], server.SIGN_OUT)
        self.assertEqual((self.q('SELECT count(*) FROM web_sessions')[0][0], self.logouts), (0, []))
        self.assertEqual(c.get('/api/me').status_code, 200, 'the sign-in service still vouches: a new session (it signs out at SIGN_OUT)')

    def test_a_confirmation_that_renews_the_sign_in_cookie_keeps_the_session(self):
        c = self.client()

        def renewing(method, url, headers, body):
            got = fake_authelia(method, url, headers, body)
            return (got[0], got[1], [f'{authelia.COOKIE}=renewed; Path=/; HttpOnly; Secure; SameSite=Strict']) if got[0] == 200 else got
        self.web.config['SF_AUTHELIA_SEND'] = renewing
        sid = self.q('SELECT sid_hash FROM web_sessions')[0][0]
        self.assertEqual(c.post('/api/reauth', json={'method': 'totp', 'code': '246810'}).status_code, 200)
        c.set_cookie(authelia.COOKIE, 'renewed')
        me = c.get('/api/me').get_json()
        self.assertIsNotNone(me['confirmed_until'], 'the same session: its confirmation holds')
        self.assertEqual(self.q('SELECT sid_hash, auth_hash FROM web_sessions'), [(sid, users.auth_hash('renewed'))])


class WhatCounts(Base):
    def test_polls_do_not_extend_a_session(self):
        c = self.client()
        self.age(20)
        before = self.seen()
        for path in ('/api/me', '/api/security/posture', '/api/notifications/summary', '/api/hosts', '/api/jobs', '/api/version'):
            c.get(path)
        c.get('/session.js', headers={'Sec-Fetch-Mode': 'no-cors'})
        c.post('/api/version/check')
        self.assertEqual(self.seen(), before)
        self.age(31)
        self.assertEqual(c.get('/api/security/posture').status_code, 401)

    def test_input_on_the_page_extends_it(self):
        c = self.client()
        self.age(29)
        r = c.post('/api/session/alive')
        self.assertEqual(r.status_code, 200)
        self.assertAlmostEqual(self.seen(), time.time(), delta=2)
        self.assertAlmostEqual(r.get_json()['idle_ends'], time.time() + 30 * 60, delta=2)
        self.age(29)
        self.assertEqual(c.post('/api/session/alive').status_code, 200, 'twice in a row, each counts')
        self.assertAlmostEqual(self.seen(), time.time(), delta=2)

    def test_opening_a_page_extends_it(self):
        c = self.client()
        for headers in ({'Sec-Fetch-Mode': 'navigate', 'Accept': 'text/html'}, {'Accept': 'text/html,application/xhtml+xml'}):
            self.age(29)
            self.assertEqual(c.get('/', headers=headers).status_code, 200)
            self.assertAlmostEqual(self.seen(), time.time(), delta=2)

    def test_is_use(self):
        yes = [('POST', '/api/session/alive', {}), ('GET', '/', {'Sec-Fetch-Mode': 'navigate'}), ('GET', '/planner', {'Accept': 'text/html'})]
        no = [('GET', '/api/me', {}), ('GET', '/api/session/alive', {}), ('GET', '/app.js', {'Sec-Fetch-Mode': 'no-cors'}),
              ('GET', '/api/hosts', {'Sec-Fetch-Mode': 'navigate'}), ('POST', '/api/version/check', {}), ('GET', '/', {'Sec-Fetch-Mode': 'cors', 'Accept': 'text/html'})]
        for m, p, h in yes:
            self.assertTrue(server.is_use(m, p, h), (m, p))
        for m, p, h in no:
            self.assertFalse(server.is_use(m, p, h), (m, p))

    def test_me_says_when_it_ends(self):
        me = self.client().get('/api/me').get_json()
        self.assertEqual(me['idle_minutes'], 30)
        self.assertAlmostEqual(me['idle_ends'], time.time() + 30 * 60, delta=2)

    def test_a_session_from_before_the_upgrade_counts_from_its_start(self):
        c = self.client()
        conn = self.db.connect()
        conn.execute('UPDATE web_sessions SET last_seen_at = NULL, created_at = :t', {'t': int(time.time()) - 31 * 60})
        conn.close()
        self.assertEqual(c.get('/api/me').status_code, 401)


class Setting(Base):
    def test_default_range_and_change(self):
        c = self.client()
        self.assertEqual(c.get('/api/settings/session').get_json(), {'idle_minutes': 30, 'default': 30, 'range': [5, 480]})
        for bad in (4, 481, '10', True, None, 7.5):
            r = c.put('/api/settings/session', json={'idle_minutes': bad})
            self.assertEqual(r.status_code, 400, bad)
        r = c.put('/api/settings/session', json={'idle_minutes': 10})
        self.assertEqual((r.status_code, r.get_json()['idle_minutes']), (200, 10))
        self.assertEqual(self.audit('settings.session')[-1], {'idle_minutes': 10, 'was': 30})
        self.assertEqual(len([a for a in self.audit('settings.session') if 'why' in a]), 6, 'refusals are audited too')
        self.assertEqual(c.get('/api/me').get_json()['idle_minutes'], 10)
        self.age(11)
        self.assertEqual(c.get('/api/me').get_json()['error'], 'signed out after 10 minutes without use')

    def test_changing_it_asks_for_a_fresh_second_factor(self):
        c = self.client()
        with c.session_transaction() as s:
            s['auth_at'] = 0
        r = c.put('/api/settings/session', json={'idle_minutes': 10})
        self.assertEqual((r.status_code, r.get_json().get('reauth')), (403, True))
        self.assertEqual(c.get('/api/settings/session').get_json()['idle_minutes'], 30)

    def test_only_settings_managers(self):
        c = self.client('vera')
        self.assertEqual(c.get('/api/settings/session').status_code, 403)
        self.assertEqual(c.put('/api/settings/session', json={'idle_minutes': 10}).status_code, 403)
        self.assertEqual(c.post('/api/session/alive').status_code, 200, 'anyone signed in says they are here')
        self.assertEqual(c.get('/api/me').get_json()['idle_minutes'], 30)

    def test_a_stored_value_out_of_range_is_held_to_it(self):
        conn = self.db.connect()
        try:
            for raw, want in (('2', 5), ('9999', 480), ('"x"', 30), ('45', 45)):
                conn.execute('DELETE FROM settings WHERE key = :k', {'k': users.IDLE_SETTING})
                conn.execute('INSERT INTO settings (key, value_json, updated_at) VALUES (:k, :v, 0)', {'k': users.IDLE_SETTING, 'v': raw})
                self.assertEqual(users.idle_minutes(conn), want, raw)
        finally:
            conn.close()


class Tokens(Base):
    def test_a_token_is_not_a_session_and_is_not_signed_out(self):
        conn = self.db.connect()
        token, _ = filesindex.issue(conn, 'sf files', ['*'], ['/'], 30, 'admin')
        users.set_idle_minutes(conn, 5, 'test')
        conn.close()
        bare = self.web.test_client()
        bearer = {'Authorization': f'Bearer {token}', 'X-SF-Files-User': 'alice'}
        self.assertEqual(bare.get('/api/files-index/v1/hosts', headers=bearer).status_code, 200)
        self.assertEqual(self.q('SELECT count(*) FROM web_sessions')[0][0], 0, 'a token makes no web session')
        c = self.client()
        self.age(6)
        self.assertEqual(c.get('/api/me').status_code, 401)            # the browser's session is gone ...
        self.assertEqual(bare.get('/api/files-index/v1/hosts', headers=bearer).status_code, 200)    # ... the token still works
        self.assertEqual(bare.post('/api/jobs/report', json={}, headers={'Authorization': 'Bearer nope'}).get_json(),
                         {'error': 'unknown job token'}, 'a job report answers as before')


NODE_SCRIPT = r"""
const fs = require('fs'), vm = require('vm');
const store = new Map(), fetched = [], listeners = {}, globalListeners = {};
let clock = 1_000_000_000_000, replaced = null, stays = 0;
const el = () => ({ id: '', className: '', hidden: true, textContent: '', children: [], attrs: {}, setAttribute(k, v) { this.attrs[k] = v; },
  append(...c) { this.children.push(...c); }, addEventListener(t, f) { this['on' + t] = f; }, focus() {},
  querySelector(sel) { const id = sel.slice(1); const walk = (n) => n.id === id ? n : (n.children || []).map(walk).find(Boolean); return walk(this); } });
const body = el();
const ctx = {
  console, JSON, Math, Number, String, Date: { now: () => clock }, Promise, encodeURIComponent,
  localStorage: { getItem: (k) => store.has(k) ? store.get(k) : null, setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) },
  sessionStorage: { removeItem() {} },
  document: { hidden: false, body: { ...body, replaceChildren() {}, append: (n) => body.children.push(n) }, createElement: el,
              addEventListener: (t, f) => { (listeners[t] ||= []).push(f); } },
  addEventListener: (t, f) => { (globalListeners[t] ||= []).push(f); },
  location: { href: 'https://sf.example/manage', replace: (u) => { replaced = u; }, reload: () => { replaced = 'reload'; } },
  window: { stop() {} },
  setInterval: () => 1, clearInterval() {}, setTimeout: () => 1, clearTimeout() {},
  fetch: async (url, init = {}) => {
    fetched.push([init.method || 'GET', url, init.body || null]);
    if (url === '/api/session/alive') stays++;
    const me = { idle_minutes: 30, signout: '/authelia/logout', session_ends: null };
    return { ok: true, status: 200, json: async () => (url === '/api/me' ? me : { ok: true }) };
  },
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8') + '\nglobalThis.I = sfIdle;', ctx);
const I = ctx.I, MIN = 60000, out = {};
const input = (t = 'pointermove') => (listeners[t] || []).forEach((f) => f());
const tick = () => new Promise((r) => setImmediate(r));
(async () => {
  await tick(); await tick();
  out.started = [I.ms, I.check()];
  clock += 10 * MIN; input(); await tick();
  out.inputStays = stays;                                    // input after 30 s: one POST /api/session/alive
  input('keydown'); clock += 2000; input(); await tick();
  out.burst = stays;                                         // more input within 30 s: no more
  clock += 27 * MIN; out.beforeWarn = I.check();
  clock += 1.5 * MIN; out.warn = [I.check(), I.box && I.box.hidden, I.box.querySelector('#sf-idlewarn-text').textContent];
  I.box.querySelector('#sf-idlewarn-stay').onclick(); await tick();
  out.afterStay = [stays, I.check(), I.box.hidden];          // the button posts, and the warning goes
  // another tab's input, through localStorage, keeps this one going
  clock += 29 * MIN; store.set('sf.idle.last', String(clock)); out.otherTab = I.check();
  // a time ahead of the clock is not believed
  store.set('sf.idle.last', String(clock + 999 * MIN)); clock += 31 * MIN;
  out.slept = I.check(); await tick(); await tick();
  out.signedOut = [replaced, fetched.filter(([m, u]) => u === '/api/logout').map(([, , b]) => b)];
  out.outFlag = Number(store.get('sf.idle.out')) === clock;
  console.log(JSON.stringify(out));
})();
"""

NODE_OTHER_TAB = r"""
const fs = require('fs'), vm = require('vm');
const store = new Map([['sf.idle.out', '0']]);
let clock = 2_000_000_000_000, replaced = null; const fetched = [];
const ctx = {
  console, JSON, Math, Number, String, Date: { now: () => clock }, Promise, encodeURIComponent,
  localStorage: { getItem: (k) => store.has(k) ? store.get(k) : null, setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) },
  sessionStorage: { removeItem() {} },
  document: { hidden: false, body: { replaceChildren() {}, append() {} }, createElement: () => ({}), addEventListener() {} },
  addEventListener() {}, location: { href: 'https://sf.example/', replace: (u) => { replaced = u; }, reload() {} }, window: { stop() {} },
  setInterval: () => 1, clearInterval() {}, setTimeout: () => 1, clearTimeout() {},
  fetch: async (url, init = {}) => { fetched.push(url); return { ok: true, status: 200, json: async () => ({ idle_minutes: 15, signout: '/authelia/logout' }) }; },
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8') + '\nglobalThis.I = sfIdle;', ctx);
(async () => {
  await new Promise((r) => setImmediate(r)); await new Promise((r) => setImmediate(r));
  clock += 60000; store.set('sf.idle.out', String(clock));        // another tab ran out and signed out
  const state = ctx.I.check();
  console.log(JSON.stringify({ state, replaced, logout: fetched.includes('/api/logout') }));
})();
"""


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class PageClock(unittest.TestCase):
    def run_node(self, script):
        r = subprocess.run(['node', '-e', script, str(SESSION_JS)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout.strip().splitlines()[-1])

    def test_input_warning_stay_tabs_and_sign_out(self):
        got = self.run_node(NODE_SCRIPT)
        self.assertEqual(got['started'], [30 * 60000, 'ok'])
        self.assertEqual((got['inputStays'], got['burst']), (1, 1))
        self.assertEqual(got['beforeWarn'], 'ok')
        self.assertEqual(got['warn'][:2], ['warn', False])
        self.assertIn('signing out in 1:28', got['warn'][2])      # 40 min after the start, less 38 min 32 s
        self.assertEqual(got['afterStay'], [2, 'ok', True])
        self.assertEqual(got['otherTab'], 'ok')
        self.assertEqual(got['slept'], 'out', 'a laptop that slept past the time signs out on waking')
        self.assertEqual(got['signedOut'], ['/authelia/logout?rd=https%3A%2F%2Fsf.example%2Fmanage', ['{"idle":true}']])
        self.assertTrue(got['outFlag'], 'the other tabs are told')

    def test_a_sign_out_in_another_tab_empties_this_one(self):
        got = self.run_node(NODE_OTHER_TAB)
        self.assertEqual(got, {'state': 'out', 'replaced': '/authelia/logout?rd=https%3A%2F%2Fsf.example%2F', 'logout': False})


if __name__ == '__main__':
    unittest.main()
