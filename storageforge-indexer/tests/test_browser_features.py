"""Admin → Features in a real browser: an admin turns Moves off (Backup jobs, which needs it, goes with it, and the page says so), reviews
and confirms; the Moves tab, its sidebar link and its palette entry are gone and its API says it is turned off; then it is turned on
again and all of it is back. Under the page's own CSP, with no page error. Without Playwright it skips and says so."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import tempfile
import threading
import unittest

from storageforge_index import features, server, users
from storageforge_index.db import Database
from signin import sign_in_page

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

PW = 'a long enough password'


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class BrowserFeatures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from werkzeug.serving import make_server
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = Database(f'sqlite:///{cls.tmp.name}/idx.db')
        conn = cls.db.connect()
        cls.db.migrate(conn)
        users.create(conn, 'admin', PW, 'admin')
        conn.close()
        cls.http = make_server('127.0.0.1', 0, server.create_app(server.App(cls.db), 's' * 48), threaded=True)
        threading.Thread(target=cls.http.serve_forever, daemon=True).start()
        cls.base = f'http://127.0.0.1:{cls.http.server_port}'
        cls.pw = sync_playwright().start()
        cls.browser = cls.pw.chromium.launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.pw.stop()
        cls.http.shutdown()
        cls.tmp.cleanup()

    def setUp(self):
        self.page = self.browser.new_page()
        self.addCleanup(self.page.close)
        self.page.set_default_timeout(30000)
        self.errors = []
        self.page.on('pageerror', lambda e: self.errors.append(e.stack or str(e)))
        self.page.on('console', lambda m: self.errors.append(m.text) if 'Content Security Policy' in m.text else None)
        sign_in_page(self.page, self.base, 'admin')
        self.page.wait_for_url(self.base + '/**')
        self.page.wait_for_selector('.tabs button')

    def off(self):
        conn = self.db.connect()
        try:
            return features.off(conn)
        finally:
            conn.close()

    def switch(self, label, *, also=None):
        """Admin → Features: flip one switch (by its label), review, confirm; the page loads again."""
        page = self.page
        page.goto(self.base + '/admin#/features')
        page.wait_for_selector('#ad-features input[type=checkbox]')
        page.get_by_label(label, exact=False).first.click()
        if also:
            page.wait_for_selector(f'#ad-features [role=status] >> text={also}')
        page.click('#ft-review')
        page.wait_for_selector('#ft-review-head')
        self.assertTrue(page.evaluate("document.activeElement.id === 'ft-review-head'"), 'the review takes the focus, for a screen reader')
        with page.expect_navigation():
            page.click('#ft-confirm')
        page.wait_for_load_state('load')

    def test_turning_moves_off_hides_it_everywhere_and_on_again_brings_it_back(self):
        page = self.page
        page.goto(self.base + '/datacenter')
        page.wait_for_selector('#sf-pages a[href="/#/topo/moves"]')

        self.switch('Moves', also='Backup jobs is turned off too')
        self.assertEqual(self.off(), {'moves', 'backups'})
        self.assertEqual(page.evaluate('document.documentElement.dataset.off'), 'backups moves')

        page.goto(self.base + '/')
        page.wait_for_selector('.tabs button[data-tab="details"]')
        page.wait_for_function("() => document.querySelector('#sf-pages a') !== null")
        self.assertFalse(page.is_visible('#tabbtn-moves'), 'the Moves tab is hidden')
        page.goto(self.base + '/datacenter')
        page.wait_for_selector('#sf-pages a[href="/datacenter"]')
        self.assertEqual(page.locator('#sf-pages a[href="/#/topo/moves"]').count(), 0, 'no sidebar link')
        page.keyboard.press('Control+k')
        page.wait_for_selector('dialog[open] input')
        page.keyboard.type('Moves')
        self.assertEqual(page.locator('dialog[open] li:has-text("Go to Moves"), dialog[open] [role=option]:has-text("Go to Moves")').count(), 0,
                         'nor a palette entry')
        page.keyboard.press('Escape')
        got = page.evaluate("fetch('/api/moves').then(async (r) => [r.status, (await r.json()).turned_off])")
        self.assertEqual(got, [409, True])

        self.switch('Moves')
        self.switch('Backup jobs')
        self.assertEqual(self.off(), set())
        self.assertIsNone(page.evaluate('document.documentElement.dataset.off ?? null'))
        page.goto(self.base + '/')
        page.wait_for_selector('#tabbtn-moves', state='visible')
        page.goto(self.base + '/datacenter')
        page.wait_for_selector('#sf-pages a[href="/#/topo/moves"]')
        self.assertEqual(self.errors, [])


if __name__ == '__main__':
    unittest.main()
