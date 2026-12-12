"""Removing old shares from a host's own config in the shares manager and the share wizard, in a real browser (oldshares.py,
test_oldshares.py). Needs Playwright and its Chromium; without them this skips and says so."""
import json
import re
import tempfile
import threading
import unittest

from storageforge_index import graph, server, users
from storageforge_index.db import Database

from test_oldshares import INVENTORY

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
PW = 'a long enough password'


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class BrowserOldShares(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from werkzeug.serving import make_server
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = Database(f'sqlite:///{cls.tmp.name}/idx.db')
        conn = cls.db.connect()
        cls.db.migrate(conn)
        users.create(conn, 'admin', PW, 'admin')
        conn.execute(f"""INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json, last_scanned_at)
                         VALUES ('nas', 'nas', 'scan', :i, {cls.db.ts(':t')})""", {'i': json.dumps(INVENTORY), 't': 1600000000})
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
        c = self.db.connect()
        c.execute("DELETE FROM host_design_sections WHERE hostname = 'nas'")       # each test starts with no saved design
        c.close()
        self.page = self.browser.new_page()
        self.addCleanup(self.page.close)
        self.errors = []
        self.page.on('pageerror', lambda e: self.errors.append(e.stack or str(e)))
        self.page.goto(self.base + '/login')
        self.page.fill('input[type=text], input[name=username], #username', 'admin')
        self.page.fill('input[type=password]', PW)
        self.page.press('input[type=password]', 'Enter')
        self.page.wait_for_url(self.base + '/**')
        self.page.wait_for_selector('html[data-route-ready]', state='attached')
        self.page.click('#viewmode button[data-mode="topo"]')
        self.page.wait_for_function("typeof T !== 'undefined' && T.docs.get('nas') && T.docs.get('nas').bp && T.docs.get('nas').bp.exports.length > 3")

    def removals(self):
        c = self.db.connect()
        try:
            return (graph.stored_blueprint(c, 'nas') or {}).get('share_removals') or []
        finally:
            c.close()

    def row(self, name):
        return self.page.locator('.smrow', has=self.page.locator('b.mono', has_text=re.compile(f'^{re.escape(name)}$')))

    def open_manager(self):
        self.page.evaluate('openSharesManager()')
        self.page.wait_for_selector('.smdlg .smrow')
        self.page.wait_for_function("SM.old.has('nas')")

    def test_remove_an_old_share_say_who_breaks_then_keep_it(self):
        self.open_manager()
        z = self.row('/tank/z').locator('button:has-text("Remove…")')
        self.assertTrue(z.is_disabled())
        self.assertIn('sharenfs', z.get_attribute('title'))              # disabled, and why
        self.row('/srv/old').locator('button:has-text("Remove…")').click()
        dlg = self.page.locator('dialog.sf-dialog[open]')
        dlg.wait_for()
        body = dlg.inner_text()
        self.assertIn('Remove NFS /srv/old from nas?', body)
        self.assertIn('No client the controller knows of mounts it.', body)
        self.assertIn('from /etc/exports: /srv/old 10.0.0.0/24(rw,sync) \\ ⏎ 10.0.0.9(ro).', body)
        self.assertIn('takes effect when nas’s shares are deployed', body)
        self.assertNotIn('StorageForge', body)
        self.assertEqual(dlg.locator('input[type=checkbox]').count(), 3)  # each client, and deploy now
        dlg.get_by_label('Remove for 10.0.0.0/24').uncheck()
        dlg.locator('button[type=submit]').click()
        self.page.wait_for_selector('.smrow .pill:has-text("removing")')
        [r] = self.removals()
        self.assertEqual((r['path'], r['clients']), ('/srv/old', ['10.0.0.9']))
        self.row('/srv/old').locator('button:has-text("Keep it")').click()
        self.row('/srv/old').locator('button:has-text("Remove…")').wait_for()
        self.assertEqual(self.removals(), [])
        self.assertEqual(self.errors, [])

    def test_several_at_once(self):
        self.open_manager()
        self.row('/srv/old').get_by_label('Select').check()
        self.row('Old').get_by_label('Select').check()
        self.page.click('.smdlg button:has-text("Remove selected (2)…")')
        dlg = self.page.locator('dialog.sf-dialog[open]')
        dlg.wait_for()
        self.assertIn('Remove 2 old shares from nas?', dlg.inner_text())
        self.assertEqual(dlg.locator('input[type=checkbox]').count(), 1)   # no client choice for several
        dlg.locator('button[type=submit]').click()
        self.page.locator('.smrow .pill', has_text=re.compile('^removing$')).nth(1).wait_for()
        self.assertEqual(sorted(r['name'] for r in self.removals()), ['/srv/old', 'Old'])
        self.assertTrue(self.page.locator('.smdlg button:has-text("Deploy (report first)…")').count())    # something to deploy now
        self.assertEqual(self.errors, [])

    def test_the_wizard_offers_it_instead_of_taking_over(self):
        self.page.evaluate("""() => { const d = T.docs.get('nas'); const i = d.bp.exports.findIndex((e) => e.name === 'Old');
                                       openShareWizard({ host: 'nas', index: i, share: d.bp.exports[i], takeover: true }); }""")
        b = self.page.locator('.swdlg button:has-text("Remove it from the host instead…")')
        b.click()
        dlg = self.page.locator('dialog.sf-dialog[open]')
        dlg.wait_for()
        self.assertIn('Remove SMB Old from nas?', dlg.inner_text())
        dlg.locator('button[type=submit]').click()
        self.page.wait_for_selector('dialog.swdlg', state='detached')
        self.assertEqual([r['name'] for r in self.removals()], ['Old'])
        self.assertEqual(self.errors, [])


if __name__ == '__main__':
    unittest.main()
