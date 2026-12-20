"""The Datacenter page in a real browser (datacenter.html, datacenterview.js): a populated estate, the empty state, a narrow window, the sortable
hardware table, setting a location from the keyboard, the landing-page preference and the command palette. Needs playwright and its chromium.

SF_DC_SHOTS=<folder> saves screenshots of the page there (the proof of the change)."""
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
from test_capacity_once import fleet
from test_datacenter import seed
from signin import sign_in_page

PW = 'correct horse battery staple'
SHOTS = os.environ.get('SF_DC_SHOTS')


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class BrowserDatacenter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from werkzeug.serving import make_server
        cls.tmp = tempfile.TemporaryDirectory()
        cls.servers, cls.base = [], {}
        for name in ('full', 'empty', 'netfs'):
            db = Database(f'sqlite:///{cls.tmp.name}/{name}.db')
            conn = db.connect()
            db.migrate(conn)
            users.create(conn, 'admin', PW, 'admin')
            users.create(conn, 'viewer', PW, 'viewer')
            if name == 'full':
                seed(db, conn)
            elif name == 'netfs':
                fleet(db, conn, rpi01=False)
            conn.close()
            http = make_server('127.0.0.1', 0, server.create_app(server.App(db), 's' * 48), threaded=True)
            threading.Thread(target=http.serve_forever, daemon=True).start()
            cls.servers.append(http)
            cls.base[name] = f'http://127.0.0.1:{http.server_port}'
        cls.pw = sync_playwright().start()
        cls.browser = cls.pw.chromium.launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.pw.stop()
        for http in cls.servers:
            http.shutdown()
        cls.tmp.cleanup()

    def open(self, which='full', user='admin', width=1400, height=900, path='/datacenter', storage=None):
        ctx = self.browser.new_context(viewport={'width': width, 'height': height})
        self.addCleanup(ctx.close)
        if storage:
            ctx.add_init_script('; '.join(f'localStorage.setItem({k!r}, {v!r})' for k, v in storage.items()))
        page = ctx.new_page()
        page.set_default_timeout(30000)
        errors = []
        page.on('pageerror', lambda e: errors.append(e.stack or str(e)))
        page.on('console', lambda m: errors.append(m.text) if 'Content Security Policy' in m.text else None)
        base = self.base[which]
        sign_in_page(page, base, user, path)
        page.wait_for_url(base + '/**')
        page.wait_for_selector('html[data-route-ready]', state='attached')
        self.addCleanup(lambda: self.assertEqual(errors, []))
        return page

    def ready(self, page):
        page.wait_for_function("document.querySelectorAll('.win-body [aria-busy=\"true\"]').length === 0")

    def shot(self, page, name):
        if SHOTS:
            page.screenshot(path=os.path.join(SHOTS, name), full_page=True)

    def test_a_populated_estate_shows_every_section(self):
        page = self.open()
        self.ready(page)
        fleet = page.inner_text('#dc-fleet')
        for word in ('HOSTS', 'OFFLINE', 'STALE SCAN', 'POOLS', 'DISKS', 'OPEN ALERTS'):
            self.assertIn(word, fleet.upper())
        self.assertIn('1 degraded or failed', fleet)
        self.assertIn('PROTECTED (3-2-1)', page.inner_text('#dc-storage').upper())
        self.assertIn('Fastest growing', page.inner_text('#dc-storage'))
        self.assertIn('WDC WD40EFRX', page.inner_text('#dc-hw'))
        self.assertIn('1 with warnings', page.inner_text('#dc-hw'))
        loc = page.inner_text('#dc-loc')
        self.assertIn('HOME · BASEMENT', loc.upper())
        self.assertIn('rack R1 · U12', loc)
        self.assertIn('Spare disk on the shelf.', loc)
        self.assertIn('NO LOCATION SET', loc.upper())
        self.assertNotIn('null', loc)
        self.assertIn('Nothing is running.', page.inner_text('#dc-jobs'))
        self.assertIn('No errors in the collected host logs.', page.inner_text('#dc-logs'))
        self.assertEqual(page.get_attribute('#sf-pages a[aria-current="page"]', 'href'), '/datacenter')
        self.shot(page, 'datacenter-populated.png')

    def test_a_disk_mounted_three_times_from_a_server_not_scanned_is_one_row(self):
        page = self.open('netfs')
        self.ready(page)
        storage = page.inner_text('#dc-storage')
        self.assertIn('across 4 filesystems', storage)
        largest = page.inner_text('#dc-storage table:has(caption:text-is("Largest")) tbody')
        self.assertEqual(largest.count('/mnt/ssd-shared'), 1)
        self.assertIn('rpi01 (not scanned) · via rpi02', largest)
        self.assertIn('also mounted at /mnt/net/rpi01-storage, /mnt/ssd-shared', largest)
        self.assertEqual(page.locator('#dc-storage table:has(caption:text-is("Largest")) tbody tr').count(), 4)
        hw = page.inner_text('#dc-hw')
        self.assertIn('4 mounts from elsewhere, not counted here:', hw)
        self.assertIn('from data01 (not scanned)', hw)
        self.shot(page, 'datacenter-netfs.png')

    def test_the_hardware_table_sorts_from_the_keyboard_and_says_how(self):
        page = self.open()
        self.ready(page)
        first = lambda: page.inner_text('#dc-hw tbody tr:first-child th').split('\n')[0]
        self.assertEqual(first(), 'gone')
        self.assertEqual(page.get_attribute('#dc-hw th:has(button[data-sort="host"])', 'aria-sort'), 'ascending')
        page.focus('#dc-hw button[data-sort="disk_count"]')
        page.keyboard.press('Enter')
        page.wait_for_selector('#dc-hw th[aria-sort="ascending"] button[data-sort="disk_count"]')
        page.keyboard.press('Enter')                                            # focus stayed on the header: press again to reverse
        page.wait_for_selector('#dc-hw th[aria-sort="descending"] button[data-sort="disk_count"]')
        self.assertEqual(first(), 'nas-01')
        self.assertEqual(page.get_attribute('#dc-hw th:has(button[data-sort="host"])', 'aria-sort'), 'none')

    def test_setting_a_location_from_its_dialog(self):
        page = self.open()
        self.ready(page)
        page.click('#dc-loc li:has(b:text-is("old-box")) button.dc-edit')
        page.wait_for_selector('dialog[open] form.dc-form')
        self.assertEqual(page.evaluate('document.activeElement.name'), 'site', 'focus goes into the dialog')
        page.fill('dialog input[name=site]', 'Home')
        page.fill('dialog input[name=room]', 'Garage')
        page.fill('dialog input[name=rack_u]', '120')
        page.press('dialog input[name=rack_u]', 'Enter')
        self.assertTrue(page.evaluate("document.querySelector('dialog input[name=rack_u]').validity.rangeOverflow"), 'the browser holds a unit over 99')
        self.assertTrue(page.is_visible('dialog form.dc-form'))
        page.fill('dialog input[name=rack_u]', '4')
        page.fill('dialog textarea[name=note]', 'Loud fans')
        page.click('dialog button[type=submit]')
        page.wait_for_selector('dialog', state='detached')
        page.wait_for_selector('#dc-loc section[aria-label="Home · Garage"]')
        self.assertIn('Loud fans', page.inner_text('#dc-loc section[aria-label="Home · Garage"]'))

    def test_a_viewer_sees_locations_but_no_edit_button(self):
        page = self.open(user='viewer')
        self.ready(page)
        self.assertEqual(page.locator('#dc-loc button.dc-edit').count(), 0)
        self.assertIn('takes the map.edit permission', page.inner_text('#dc-loc'))
        self.assertIn('Your account cannot see this.', page.inner_text('#dc-logs'), 'a viewer may not read host logs')

    def test_an_empty_index_says_what_to_do(self):
        page = self.open('empty')
        self.ready(page)
        self.assertIn('No host has been scanned yet', page.inner_text('#dc-fleet'))
        self.assertIn('No capacity readings yet', page.inner_text('#dc-storage'))
        self.assertIn('No hosts yet.', page.inner_text('#dc-hw'))
        self.shot(page, 'datacenter-empty.png')

    def test_a_narrow_window_scrolls_no_sideways(self):
        page = self.open(width=420, height=900)
        self.ready(page)
        self.assertLessEqual(page.evaluate('document.documentElement.scrollWidth'), 421)
        self.shot(page, 'datacenter-narrow.png')

    def test_the_landing_preference_and_the_palette(self):
        page = self.open(path='/', storage={'sf.prefs.who': 'admin', 'sf.prefs.admin': '{"user":"admin","value":{"landing":"datacenter"}}'})
        page.wait_for_url(self.base['full'] + '/datacenter')
        self.ready(page)
        page.click('#sf-pages a[href="/"]')                                      # the map is still one click away
        page.wait_for_selector('.tabs button')
        self.assertTrue(page.url.startswith(self.base['full'] + '/'))
        self.assertNotIn('/datacenter', page.url)
        page.wait_for_selector('#sf-tls')                                         # /api/me has answered: the palette knows the account's pages
        page.keyboard.press('Control+k')
        page.wait_for_selector('dialog.sf-palette[open]')
        page.wait_for_selector('dialog.sf-palette .sf-pal-opt')
        self.assertIn('Go to Datacenter', page.inner_text('dialog.sf-palette .sf-pal-list'))
        page.keyboard.press('Escape')
        page.click('#prefs')
        page.wait_for_selector('dialog.sf-prefs[open] input[name="pref-landing"][value="datacenter"]:checked')
        page.check('dialog.sf-prefs input[name="pref-landing"][value="map"]')
        self.assertIsNone(page.evaluate("localStorage.getItem('sf.prefs.admin')"), 'back to the default: nothing kept')


if __name__ == '__main__':
    unittest.main()
