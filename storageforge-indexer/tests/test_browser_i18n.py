"""The language layer in a real browser (docs/translating.md): English unchanged and <html lang> set, the browser's language followed when
a catalog has it, the switcher's choice kept and applied to the markup and the shared chrome. Needs playwright and its chromium.

The pseudo-locale en-XA stands in for a translation: it is written from English by tools/i18n.py, so it covers every extracted key."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import tempfile
import threading
import unittest

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

from storageforge_index import server, users
from storageforge_index.db import Database
from signin import sign_in_page

PW = 'correct horse battery staple'
SHOTS = os.environ.get('SF_I18N_SHOTS')          # a folder: where the proof screenshots go when asked


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class BrowserI18n(unittest.TestCase):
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

    def open(self, locale='en-US', storage=None):
        ctx = self.browser.new_context(locale=locale, viewport={'width': 1400, 'height': 900})
        self.addCleanup(ctx.close)
        if storage:
            ctx.add_init_script('; '.join(f'localStorage.setItem({k!r}, {v!r})' for k, v in storage.items()))
        page = ctx.new_page()
        page.set_default_timeout(30000)
        errors = []
        page.on('pageerror', lambda e: errors.append(e.stack or str(e)))
        page.on('console', lambda m: errors.append(m.text) if 'Content Security Policy' in m.text else None)
        sign_in_page(page, self.base, 'admin')
        page.wait_for_url(self.base + '/**')
        page.wait_for_selector('#sf-lang')
        page.wait_for_selector('html[data-route-ready]', state='attached')
        self.addCleanup(lambda: self.assertEqual(errors, []))
        return page

    def test_english_is_the_markup_as_written_with_its_lang(self):
        page = self.open()
        self.assertEqual(page.get_attribute('html', 'lang'), 'en')
        self.assertEqual(page.inner_text('#tabbtn-details .lbl'), 'Details')
        self.assertEqual(page.get_attribute('#q', 'placeholder'), 'Search files: *.cr2, IMG_2019*, report.pdf  ( / )')
        self.assertEqual(page.inner_text('#prefs'), 'Preferences')
        self.assertEqual(page.eval_on_selector_all('#sf-lang option', 'os => os.map(o => o.value)'), ['en'], 'the pseudo-locale is for developers only')
        if SHOTS:
            page.screenshot(path=os.path.join(SHOTS, 'ui-en-switcher.png'))

    def test_a_language_without_a_catalog_falls_back_to_english(self):
        page = self.open(locale='de-DE')
        self.assertEqual(page.get_attribute('html', 'lang'), 'en')
        self.assertEqual(page.inner_text('#tabbtn-details .lbl'), 'Details')

    def test_the_switcher_choice_is_kept_and_translates_markup_and_chrome(self):
        page = self.open(storage={'sf.lang.dev': '1'})
        self.assertEqual(page.eval_on_selector_all('#sf-lang option', 'os => os.map(o => o.value)'), ['en', 'en-XA'])
        with page.expect_navigation():
            page.select_option('#sf-lang', 'en-XA')
        page.wait_for_selector('#sf-lang')
        page.wait_for_selector('html[data-route-ready]', state='attached')
        self.assertEqual(page.get_attribute('html', 'lang'), 'en-XA')
        self.assertTrue(page.inner_text('#tabbtn-details .lbl').startswith('[Dé'), page.inner_text('#tabbtn-details .lbl'))
        self.assertTrue(page.get_attribute('#tabbtn-details', 'aria-label').startswith('[Dé'))
        self.assertTrue(page.inner_text('#prefs').startswith('[Pr'), 'the shared chrome is translated by t()')
        self.assertEqual(page.evaluate("localStorage.getItem('sf.lang')"), 'en-XA')
        if SHOTS:
            page.screenshot(path=os.path.join(SHOTS, 'ui-pseudo-locale.png'))


if __name__ == '__main__':
    unittest.main()
