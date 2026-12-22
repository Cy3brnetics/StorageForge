"""UI phase 5, "Polish and scale", in a real browser: the Ctrl+K palette, per-user preferences, the first-run checklist, colour never alone and
the tablet header. Needs Playwright and its Chromium, which CI installs; without them this skips and says so. The set-up is a small copy of
test_browser_smoke.py's (that file's class carries its whole suite, so subclassing it would run every test of it again)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import tempfile
import threading
import unittest

from storageforge_index import server, users
from storageforge_index.db import Database
from signin import sign_in_page

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
PW = 'a long enough password'


def serve(with_host):
    from werkzeug.serving import make_server
    tmp = tempfile.TemporaryDirectory()
    db = Database(f'sqlite:///{tmp.name}/idx.db')
    conn = db.connect()
    db.migrate(conn)
    users.create(conn, 'admin', PW, 'admin')
    users.create(conn, 'viewer', PW, 'viewer')
    if with_host:
        conn.execute(f"""INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json, last_scanned_at)
                         VALUES ('nas', 'nas', 'scan', '{{}}', {db.ts(':t')})""", {'t': 1600000000})
    conn.close()
    http = make_server('127.0.0.1', 0, server.create_app(server.App(db), 's' * 48), threaded=True)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    return tmp, http, f'http://127.0.0.1:{http.server_port}'


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class BrowserPolish(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.empty_tmp, cls.empty_http, cls.empty = serve(False)
        cls.full_tmp, cls.full_http, cls.full = serve(True)
        cls.pw = sync_playwright().start()
        cls.browser = cls.pw.chromium.launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.pw.stop()
        for http, tmp in ((cls.empty_http, cls.empty_tmp), (cls.full_http, cls.full_tmp)):
            http.shutdown()
            tmp.cleanup()

    def open(self, base, user='admin', size=None):
        self.page = self.browser.new_page(**({'viewport': size} if size else {}))
        self.addCleanup(self.page.close)
        self.errors = []
        self.page.on('pageerror', lambda e: self.errors.append(e.stack or str(e)))      # the stack names the line when CI catches one
        self.login(base, user)
        return self.page

    def login(self, base, user):
        sign_in_page(self.page, base, user)
        self.page.wait_for_selector('.tabs button', state='attached')
        self.page.wait_for_load_state('load')
        self.page.wait_for_selector('#host option[value="nas"], #firstrun:not([hidden]), .tnote:not([hidden])', state='attached')

    def palette(self):
        self.page.keyboard.press('Control+k')
        self.page.wait_for_selector('dialog.sf-palette[open] input[role=combobox]')

    def labels(self):
        return self.page.eval_on_selector_all('dialog.sf-palette [role=option] .sf-pal-label', 'els => els.map(e => e.textContent)')

    # ── Ctrl+K ───────────────────────────────────────────────────────────────────────────────────────────────────────
    def test_the_palette_filters_runs_and_gives_focus_back(self):
        page = self.open(self.full)
        # Hold the graph response while navigating. A slow scan must not swallow the first history entry.
        pending = []
        page.route('**/api/graph', lambda route: pending.append(route))
        with page.expect_request('**/api/graph'):
            page.reload()
        page.wait_for_selector('#lock:has-text("Sign out ")')
        page.focus('#q')
        self.palette()                                                       # Ctrl+K works from inside a text field
        self.assertEqual(page.get_attribute('dialog.sf-palette input', 'aria-expanded'), 'true')
        self.assertTrue(page.eval_on_selector('dialog.sf-palette input', 'e => e === document.activeElement'))
        self.assertGreater(len(self.labels()), 10)
        page.keyboard.type('sched')
        self.assertEqual(self.labels()[0], 'Go to Schedule')                 # a plain substring, case folded
        self.assertEqual(page.get_attribute('dialog.sf-palette [role=option][aria-selected=true]', 'id'), page.get_attribute('dialog.sf-palette input', 'aria-activedescendant'))
        page.keyboard.press('Enter')
        page.wait_for_selector('.tabs button[data-tab="deploy"][aria-selected="true"]')
        page.wait_for_selector('#deploy-sub-schedule[aria-pressed="true"]')
        self.assertIn('sub=schedule', page.evaluate('location.hash'))      # the router's own form, so Back returns
        pending.pop().continue_()
        page.go_back()
        page.wait_for_selector('.tabs button[data-tab="deploy"][aria-selected="false"]')
        self.assertEqual(self.errors, [])

    def test_the_palette_moves_with_arrows_and_closes_with_escape_to_where_focus_was(self):
        page = self.open(self.full)
        page.wait_for_selector('#lock:has-text("Sign out ")')
        page.focus('#host')
        self.palette()
        first = self.labels()
        page.keyboard.press('ArrowDown')
        self.assertEqual(page.eval_on_selector_all('dialog.sf-palette [role=option]', 'els => els.findIndex(e => e.getAttribute("aria-selected") === "true")'), 1)
        page.keyboard.press('ArrowUp')
        page.keyboard.press('ArrowUp')                                       # from the top it wraps to the bottom
        self.assertEqual(page.eval_on_selector_all('dialog.sf-palette [role=option]', 'els => els.findIndex(e => e.getAttribute("aria-selected") === "true")'), len(first) - 1)
        page.keyboard.type('zzzz-no-such-thing')
        self.assertEqual(self.labels(), [])
        self.assertIn('Nothing matches', page.inner_text('dialog.sf-palette [role=status]'))
        page.keyboard.press('Escape')
        page.wait_for_selector('dialog.sf-palette', state='detached')
        self.assertEqual(page.evaluate('document.activeElement.id'), 'host')
        self.palette()
        page.keyboard.press('Control+k')                                     # the same key closes it again
        page.wait_for_selector('dialog.sf-palette', state='detached')

    def test_the_palette_lists_the_registered_shortcuts_and_the_help_shows_it(self):
        page = self.open(self.full)
        page.wait_for_selector('#lock:has-text("Sign out ")')
        got = {s['id']: s for s in page.evaluate('sfShortcuts()')}
        self.assertIn('palette', got)
        self.assertIn('shortcut-help', got)
        self.assertTrue(got['palette']['label'] and got['palette']['key'] == 'k' and got['palette']['mods'] == 'mod')
        self.palette()
        page.keyboard.type('panel')
        self.assertIn('Show or hide the panel', self.labels())
        self.assertNotIn('Open the command palette', self.labels())          # it is the palette
        page.keyboard.press('Escape')
        page.wait_for_selector('dialog.sf-palette', state='detached')
        page.evaluate('document.activeElement.blur()')
        page.keyboard.press('Shift+?')
        page.wait_for_selector('dialog.sf-dialog[open] .sf-keys-list')
        text = page.inner_text('.sf-keys-list')
        self.assertIn('Ctrl+K', text)
        self.assertIn('Open the command palette', text)

    def test_the_palette_runs_a_shortcut_where_focus_was(self):
        page = self.open(self.full)
        page.wait_for_selector('#lock:has-text("Sign out ")')
        before = page.evaluate("document.querySelector('#panel').classList.contains('collapsed')")
        self.palette()
        page.keyboard.type('show or hide the panel')
        page.keyboard.press('Enter')
        page.wait_for_selector('dialog.sf-palette', state='detached')
        page.wait_for_timeout(150)
        self.assertNotEqual(page.evaluate("document.querySelector('#panel').classList.contains('collapsed')"), before)

    def test_the_palette_offers_only_what_the_account_may_use(self):
        page = self.open(self.full)
        page.wait_for_selector('#lock:has-text("Sign out ")')
        self.palette()
        admin = self.labels()
        for want in ('Go to Host logs', 'Go to Admin & vault', 'Go to Security', 'Go to Network Map', 'Preferences', 'Go to Planner'):
            self.assertIn(want, admin)
        page.keyboard.press('Escape')
        page.close()
        page = self.open(self.full, user='viewer')
        page.wait_for_selector('#lock:has-text("Sign out ")')
        self.palette()
        viewer = self.labels()
        self.assertIn('Go to Schedule', viewer)
        self.assertNotIn('Go to Host logs', viewer)                               # hostlogs.view is not in the viewer role
        self.assertLess(len(viewer), len(admin))

    def test_the_palette_sets_every_label_as_text(self):
        page = self.open(self.full)
        page.wait_for_selector('#lock:has-text("Sign out ")')
        page.evaluate("""() => sfPaletteSource(() => [{ label: '<img src=x onerror=window.__pwned=1>', hint: '<b>x</b>', run() {} }])""")
        self.palette()
        page.keyboard.type('img')
        self.assertEqual(self.labels(), ['<img src=x onerror=window.__pwned=1>'])
        self.assertEqual(page.evaluate('document.querySelectorAll("dialog.sf-palette img, dialog.sf-palette b").length'), 0)
        self.assertIsNone(page.evaluate('window.__pwned || null'))

    # ── preferences ──────────────────────────────────────────────────────────────────────────────────────────────────
    def test_preferences_apply_at_once_are_kept_per_account_and_come_back_on_reload(self):
        page = self.open(self.full)
        page.wait_for_selector('#lock:has-text("Sign out ")')
        self.assertIsNone(page.evaluate('document.documentElement.dataset.theme || null'))
        page.click('#prefs')
        page.wait_for_selector('dialog.sf-prefs[open] fieldset')
        page.check('dialog.sf-prefs input[name="pref-theme"][value="dark"]')
        page.check('dialog.sf-prefs input[name="pref-density"][value="compact"]')
        page.check('dialog.sf-prefs input[name="pref-motion"][value="reduce"]')
        root = lambda: {k: v for k, v in page.evaluate('({...document.documentElement.dataset})').items() if k != 'routeReady'}      # the router's marker is not a preference
        self.assertEqual(root(), {'theme': 'dark', 'density': 'compact', 'motion': 'reduce'})
        self.assertEqual(page.evaluate("getComputedStyle(document.body).fontSize"), '13px')
        self.assertLess(page.evaluate("parseFloat(getComputedStyle(document.querySelector('dialog.sf-prefs')).transitionDuration)"), 0.001)   # nothing animates a person who asked for none
        kept = page.evaluate("JSON.parse(localStorage.getItem('sf.prefs.admin'))")
        self.assertEqual(kept, {'user': 'admin', 'value': {'theme': 'dark', 'density': 'compact', 'motion': 'reduce'}})
        page.keyboard.press('Escape')
        page.wait_for_selector('dialog.sf-prefs', state='detached')
        page.reload()
        page.wait_for_selector('.tabs button')
        self.assertEqual(root(), {'theme': 'dark', 'density': 'compact', 'motion': 'reduce'})
        # another account on the same browser starts from the defaults, and does not inherit these
        page.click('#lock')
        page.wait_for_url(self.full + '/authelia/logout*')                  # the sign-in service's sign-out
        self.login(self.full, 'viewer')
        page.wait_for_selector('#lock:has-text("Sign out ")')
        self.assertEqual(root(), {})
        self.assertIsNone(page.evaluate("localStorage.getItem('sf.prefs.viewer')"))
        self.assertEqual(self.errors, [])

    def test_a_request_still_open_at_sign_out_does_not_run_on_the_emptied_page(self):
        # signing out empties the page before the sign-out page loads: a load that ends in that moment (the navigation aborts it) has nothing to draw on
        page = self.open(self.full)
        page.wait_for_selector('#lock:has-text("Sign out ")')
        held = []
        page.route('**/api/dupes*', lambda route: held.append(route))
        page.evaluate('void loadDupes()')
        for _ in range(100):
            if held:
                break
            page.wait_for_timeout(50)
        self.assertTrue(held)
        page.evaluate('sfSignedOut.gone = true; document.body.replaceChildren()')     # sfSignedOut's first half, held before it navigates
        held[0].abort()
        page.wait_for_timeout(300)
        self.assertEqual(self.errors, [])

    def test_an_answer_whose_body_is_still_being_read_at_sign_out_does_not_run_on_the_emptied_page(self):
        # the answer's headers came before sign-out, its body after: what reads the body must not draw either (found on GitHub CI)
        page = self.open(self.full)
        page.wait_for_selector('#lock:has-text("Sign out ")')
        page.evaluate("""() => {
            const read = Response.prototype.json;
            Response.prototype.json = function () { sfEmptyPage(); return read.call(this); };
        }""")
        page.evaluate('void loadDupes()')
        page.wait_for_timeout(500)
        self.assertEqual(self.errors, [])

    def test_signing_out_at_any_answer_of_the_first_load_leaves_no_script_error(self):
        # GitHub CI's slower runners signed out while a render put off for 50 ms was due (topology.js renderTopoSoon). Rather than
        # hope to hit that moment, sign out at each of the first twenty answers the page reads, so every such moment is tried.
        init = """(() => {
          const at = Number(sessionStorage.getItem('sf.test.signout_at') || 0); let n = 0;
          if (!at || location.pathname !== '/') return;
          for (const how of ['json', 'text']) {
            const read = Response.prototype[how];
            Response.prototype[how] = function () {
              n += 1;
              if (n === at && typeof sfEmptyPage === 'function') sfEmptyPage();
              return read.call(this);
            };
          }
        })();"""
        found = {}
        for at in range(1, 21):
            page = self.browser.new_page()
            self.addCleanup(page.close)
            errors = []
            page.on('pageerror', lambda e: errors.append(e.stack or str(e)))
            page.add_init_script(init)
            sign_in_page(page, self.full, 'admin', path='/healthz')
            page.evaluate(f"sessionStorage.setItem('sf.test.signout_at', '{at}')")
            page.goto(self.full + '/', wait_until='commit')                   # an emptied page stops loading, so it may never say it has loaded
            page.wait_for_timeout(800)
            for e in errors:
                found.setdefault(e, []).append(at)
            page.close()
        self.assertEqual(found, {}, 'script errors after signing out at these answers')

    def test_signing_out_before_every_script_has_run_leaves_no_script_error(self):
        # the session check answers as soon as session.js has run, which on a slow machine is before the last scripts have: they found
        # no page to set up (checks.js, copiesview.js, filemap.js and others, found on GitHub CI). The page after it is slow to come here.
        page = self.browser.new_page()
        self.addCleanup(page.close)
        errors, late, visits = [], [], []
        page.on('pageerror', lambda e: errors.append(e.stack or str(e)))
        sign_in_page(page, self.full, 'admin', path='/healthz')
        page.route(self.full + '/', lambda route: route.continue_() if not visits.append(route) and len(visits) == 1 else None)
        page.route('**/checks.js', lambda route: late.append(route))
        page.route('**/api/me', lambda route: route.fulfill(status=401, json={'error': 'Sign in required'}))
        page.goto(self.full + '/', wait_until='commit')
        for _ in range(200):
            if late and len(visits) == 2:
                break
            page.wait_for_timeout(50)
        self.assertEqual((len(late), len(visits)), (1, 2))                      # a script still on its way, and the page left for the next one
        late[0].continue_()
        page.wait_for_timeout(1000)
        self.assertEqual(errors, [])

    def test_a_script_that_did_not_arrive_loads_the_page_again(self):
        # as Chromium does to what it is loading when the network changes: the page came up with tabs that did nothing
        for lost in ('infraview.js', 'i18n.js'):
            with self.subTest(lost):
                page = self.browser.new_page()
                self.addCleanup(page.close)
                asked = []
                page.route(f'**/{lost}', lambda route: route.continue_() if asked.append(1) or len(asked) > 1 else route.abort('connectionaborted'))
                sign_in_page(page, self.full, 'admin')
                page.wait_for_selector('html[data-route-ready]', state='attached')
                self.assertGreaterEqual(len(asked), 2)          # more when the network of this machine really changed meanwhile
                self.assertEqual(page.locator('#sf-partsmissing').count(), 0)
                self.assertIsNone(page.evaluate("sessionStorage.getItem('sf.parts.tries')"), 'a page that came whole starts the count again')
                page.click('#tabbtn-infra')
                page.wait_for_selector('#infrabox .seg button')

    def test_a_script_that_never_arrives_is_said_and_not_tried_for_ever(self):
        page = self.browser.new_page()
        self.addCleanup(page.close)
        asked = []
        sign_in_page(page, self.full, 'admin', path='/healthz')
        page.route('**/infraview.js', lambda route: asked.append(1) or route.abort('connectionaborted'))
        page.goto(self.full + '/', wait_until='commit')
        page.wait_for_selector('#sf-partsmissing', timeout=20000)
        self.assertIn('Part of this page did not load', page.inner_text('#sf-partsmissing'))
        page.wait_for_timeout(2500)
        self.assertEqual(len(asked), 4, 'the page and three more tries')
        page.unroute('**/infraview.js')
        page.click('#sf-partsmissing button')
        page.wait_for_selector('#sf-partsmissing', state='detached')
        page.wait_for_selector('html[data-route-ready]', state='attached')
        page.click('#tabbtn-infra')
        page.wait_for_selector('#infrabox .seg button')

    def test_the_theme_really_changes_the_colours_both_ways(self):
        page = self.open(self.full)
        page.wait_for_selector('#lock:has-text("Sign out ")')
        colour = lambda: page.evaluate("getComputedStyle(document.body).backgroundColor")
        page.evaluate("sfPrefsApply({ theme: 'dark', density: 'comfortable', motion: 'system' })")
        dark = colour()
        page.evaluate("sfPrefsApply({ theme: 'light', density: 'comfortable', motion: 'system' })")
        light = colour()
        self.assertNotEqual(dark, light)
        self.assertEqual(light, 'rgb(238, 241, 245)')
        self.assertEqual(dark, 'rgb(13, 16, 23)')

    def test_preferences_open_from_the_palette_and_reset(self):
        page = self.open(self.full)
        page.wait_for_selector('#lock:has-text("Sign out ")')
        self.palette()
        page.keyboard.type('preferences')
        page.keyboard.press('Enter')
        page.wait_for_selector('dialog.sf-prefs[open]')
        page.check('dialog.sf-prefs input[name="pref-theme"][value="light"]')
        page.click('dialog.sf-prefs button:has-text("Reset")')
        self.assertIsNone(page.evaluate('document.documentElement.dataset.theme || null'))
        self.assertIsNone(page.evaluate("localStorage.getItem('sf.prefs.admin')"))       # all defaults: nothing is kept

    def test_the_planner_has_preferences_in_its_user_menu(self):
        page = self.open(self.full)
        page.goto(self.full + '/manage')
        page.wait_for_selector('.sf-user button:has-text("Preferences")')
        page.click('.sf-user button:has-text("Preferences")')
        page.wait_for_selector('dialog.sf-prefs[open]')

    # ── the first-run checklist ──────────────────────────────────────────────────────────────────────────────────────
    def test_an_empty_install_shows_the_checklist_with_real_links_into_panels(self):
        page = self.open(self.empty)
        page.wait_for_selector('#firstrun:not([hidden])')
        links = page.eval_on_selector_all('#firstrun a', 'els => els.map(a => [a.textContent, a.getAttribute("href")])')
        self.assertEqual(links, [['Enrol a host', '/admin#/connections'], ['Run the first scan', '#/topo/jobs'], ['Set up a backup alert', '#/topo/deploy']])
        self.assertEqual(page.eval_on_selector_all('#firstrun .frstate', 'els => els.map(e => e.textContent)'), ['To do'] * 3)
        page.click('#firstrun a:has-text("Set up a backup alert")')
        page.wait_for_selector('.tabs button[data-tab="deploy"][aria-selected="true"]')
        self.assertIn('/topo/deploy', page.evaluate('location.hash'))
        page.click('#firstrun a:has-text("Enrol a host")')
        page.wait_for_url('**/admin#/connections')
        page.wait_for_selector('#ad-sec-connections:not([hidden])')
        self.assertEqual(self.errors, [])

    def test_the_checklist_stays_gone_once_dismissed_for_that_account_only(self):
        page = self.open(self.empty)
        page.wait_for_selector('#firstrun:not([hidden])')
        page.click('#firstrun button:has-text("Dismiss")')
        self.assertTrue(page.is_hidden('#firstrun'))
        page.reload()
        page.wait_for_selector('.tabs button')
        page.wait_for_selector('.tnote:not([hidden])')
        page.wait_for_timeout(400)
        self.assertTrue(page.is_hidden('#firstrun'))
        page.click('#lock')
        page.wait_for_url(self.empty + '/authelia/logout*')
        self.login(self.empty, 'viewer')
        page.wait_for_selector('#firstrun:not([hidden])')                    # the viewer never dismissed it

    def test_a_step_that_can_be_seen_to_be_done_says_so_and_a_finished_list_goes(self):
        page = self.open(self.empty)
        page.wait_for_selector('#firstrun:not([hidden])')
        shown = page.evaluate("""() => { const card = document.querySelector('#firstrun');
          return [sfFirstRun(card, { user: 'x', steps: [{ label: 'a', detail: 'd', href: '#/topo/keys', done: true }, { label: 'b', detail: 'd', href: '#/topo/jobs', done: false }] }),
                  [...card.querySelectorAll('.frstate')].map((e) => e.textContent),
                  sfFirstRun(card, { user: 'x', steps: [{ label: 'a', detail: 'd', href: '#/topo/keys', done: true }] }), card.hidden]; }""")
        self.assertEqual(shown, [True, ['✓ Done', 'To do'], False, True])

    def test_a_install_with_hosts_has_no_checklist(self):
        page = self.open(self.full)
        page.wait_for_selector('#host option[value="nas"]', state='attached')
        page.wait_for_timeout(400)
        self.assertTrue(page.is_hidden('#firstrun'))

    # ── colour never alone ───────────────────────────────────────────────────────────────────────────────────────────
    def test_each_health_dot_has_a_shape_of_its_own(self):
        page = self.open(self.full)
        page.wait_for_selector('.legend .dot', state='attached')
        looks = page.evaluate("""() => Object.fromEntries(['protected', 'local-only', 'broken', 'unknown'].map((h) => {
          const e = document.querySelector(`.legend .dot.${h}`), cs = getComputedStyle(e);
          return [h, cs.clipPath + '|' + cs.boxShadow.replace(/rgb\\([^)]*\\)/g, 'c') + '|' + cs.borderRadius]; }))""")
        self.assertEqual(len(set(looks.values())), 4, looks)                  # four states, four different looks without the colour

    # ── a tablet ─────────────────────────────────────────────────────────────────────────────────────────────────────
    def overflow(self, bar='.bar'):
        return self.page.evaluate("""(sel) => {
          const bar = document.querySelector(sel), iw = document.documentElement.clientWidth;
          const out = [...bar.querySelectorAll('*')].filter((e) => e.getClientRects().length && e.getBoundingClientRect().right > iw + 0.5).map((e) => e.id || e.className || e.tagName);
          return { page: document.documentElement.scrollWidth - iw, bar: bar.scrollWidth - bar.clientWidth, out };
        }""", bar)

    def test_sidebar_remembers_folds_and_reveals_deep_links(self):
        page = self.open(self.full)
        branch = page.locator('.tabs .sf-branch').nth(1)
        branch.press('ArrowLeft')
        self.assertTrue(page.is_hidden('#tabbtn-deploy'))
        page.reload()
        page.wait_for_selector('.tabs .sf-branch[aria-expanded=false]')
        self.assertTrue(page.is_hidden('#tabbtn-deploy'))
        page.goto(self.full + '/admin')
        page.wait_for_selector('.sf-group.sf-branch')
        page.goto(self.full + '/#tab=deploy')
        page.wait_for_selector('#tabbtn-deploy[aria-selected=true]')
        self.assertEqual(branch.get_attribute('aria-expanded'), 'true')
        branch.press('ArrowRight')
        self.assertTrue(page.evaluate("document.activeElement.matches('.tabs button')"))
        self.assertEqual(self.errors, [])

    def test_phone_menu_and_tool_modes(self):
        page = self.open(self.full, size={'width': 390, 'height': 844})
        page.wait_for_selector('#lock', state='attached')
        self.assertTrue(page.is_hidden('.tabs'))
        page.click('#hmore')
        page.keyboard.press('Escape')
        page.wait_for_selector('.sf-sheet', state='detached')
        self.assertTrue(page.evaluate("document.activeElement.id === 'hmore'"))
        page.click('#hmore')
        page.click('.sf-modes [data-tools="advanced"]')
        page.click('#tabbtn-deploy')
        page.wait_for_selector('.sf-sheet', state='detached')
        self.assertEqual(page.get_attribute('#tabbtn-deploy', 'aria-selected'), 'true')
        page.reload()
        page.wait_for_selector('.sf-extra-actions')
        page.click('#hmore')
        page.click('.sf-modes [data-tools="simple"]')
        page.keyboard.press('Escape')
        page.wait_for_selector('.sf-extra-toggle')
        self.assertTrue(page.is_hidden('.sf-extra-actions'))
        page.click('.sf-extra-toggle')
        self.assertTrue(page.is_visible('.sf-extra-actions'))

    def test_the_header_does_not_overflow_on_a_tablet_in_any_view(self):
        for width in (700, 820, 1000):
            page = self.open(self.full, size={'width': width, 'height': 1180})
            page.wait_for_selector('#lock', state='attached')
            for mode in ('topo', 'graph', 'tasks'):
                page.click(f'#viewmode button[data-mode="{mode}"]')
                page.wait_for_timeout(150)
                self.assertEqual(self.overflow(), {'page': 0, 'bar': 0, 'out': []}, (width, mode))
            self.assertTrue(page.is_visible('#hmore'))
            self.assertTrue(page.is_hidden('#toplanner'))                    # Planner, Manage, Session and Preferences are behind More
            page.click('#hmore')
            self.assertEqual(page.get_attribute('#hmore', 'aria-expanded'), 'true')
            self.assertTrue(page.is_visible('#toplanner') and page.is_visible('#prefs'))
            self.assertEqual(self.overflow(), {'page': 0, 'bar': 0, 'out': []}, (width, 'More open'))
            for view, ready in (('map', '.mpbar'), ('scan', '.nscan-head')):           # these two are on the Network page now, each with a bar of its own
                page.goto(f'{self.full}/manage#/{view}')
                page.wait_for_selector(ready)
                page.wait_for_timeout(150)
                self.assertEqual(self.overflow(ready), {'page': 0, 'bar': 0, 'out': []}, (width, view))
            page.close()

    def test_the_header_keeps_its_controls_in_view_on_a_wide_screen(self):
        page = self.open(self.full, size={'width': 1280, 'height': 800})
        page.wait_for_selector('#lock', state='attached')
        self.assertTrue(page.is_hidden('#hmore'))
        self.assertTrue(page.is_visible('#toplanner') and page.is_visible('#prefs') and page.is_visible('#cmdk'))
        self.assertEqual(self.overflow(), {'page': 0, 'bar': 0, 'out': []})

    def test_the_header_with_a_security_chip_does_not_overflow_at_820(self):
        page = self.open(self.full, size={'width': 820, 'height': 1180})
        page.wait_for_selector('#lock', state='attached')
        page.evaluate("""() => { const c = document.querySelector('#threatbanner'); c.hidden = false; c.className = 'threat sec-warning';
          c.replaceChildren(Object.assign(document.createElement('b'), { textContent: 'Security: needs a look' }), Object.assign(document.createElement('span'), { className: 'threat-detail', textContent: 'x'.repeat(300) })); }""")
        self.assertEqual(self.overflow(), {'page': 0, 'bar': 0, 'out': []})


if __name__ == '__main__':
    unittest.main()
