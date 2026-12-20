"""Removing old shares from a host's own config in the shares manager and the share wizard, in a real browser (oldshares.py,
test_oldshares.py). Needs Playwright and its Chromium; without them this skips and says so."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import time
import re
import tempfile
import threading
import unittest

from storageforge_index import graph, server, users
from storageforge_index.db import Database

from test_oldshares import INVENTORY

# an earlier install's shares, in the controller's own file only (the owner's rpi01docker, 2026-12-15)
PI = {'nfs': '/mnt/ssd/backups\t10.42.0.0/24(rw,sync,wdelay,root_squash)\n', 'smb': '',
      'configs': {'files': {'/etc/exports': '# taken over by StorageForge 20261117-000208: /mnt/ssd/backups 10.42.0.0/24(rw)\n',
                            '/etc/exports.d/storageforge.exports': '# StorageForge NFS exports for pi.\n"/mnt/ssd/backups" 10.42.0.0/24(rw,sync,no_subtree_check)\n'},
                  'unreadable': []}}
from signin import sign_in_page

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
        conn.execute(f"""INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json, last_scanned_at)
                         VALUES ('pi', 'pi', 'scan', :i, {cls.db.ts(':t')})""", {'i': json.dumps(PI), 't': 1600000000})
        conn.execute(f"INSERT INTO deploy_access (host, state, updated_at) VALUES ('nas', 'ready', {cls.db.ts(':t')})", {'t': 1600000000})  # pi has none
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
        c.execute("DELETE FROM host_design_sections WHERE hostname IN ('nas', 'pi')")   # each test starts with no saved design
        c.close()
        self.page = self.browser.new_page()
        self.addCleanup(self.page.close)
        self.errors = []
        self.page.on('pageerror', lambda e: self.errors.append(e.stack or str(e)))
        sign_in_page(self.page, self.base, 'admin')
        self.page.wait_for_url(self.base + '/**')
        self.page.wait_for_selector('html[data-route-ready]', state='attached')
        self.page.click('#viewmode button[data-mode="topo"]')
        self.until("typeof T !== 'undefined' && T.docs.get('nas') && T.docs.get('nas').bp && T.docs.get('nas').bp.exports.length > 3")

    def until(self, js, timeout=15):
        """page.wait_for_function polls with eval, which the app's CSP refuses once the first try is false: poll from here."""
        end = time.monotonic() + timeout
        while not self.page.evaluate(js):
            if time.monotonic() > end:
                self.fail(f'not true within {timeout}s: {js}')
            time.sleep(0.05)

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
        self.until("SM.old.has('nas') && ![...document.querySelectorAll('.smdlg button')].some((b) => b.title === 'Checking whether it can be removed…')")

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
        self.page.wait_for_selector('.smdlg button:has-text("Deploy (report first)…")')    # something to deploy now
        self.assertEqual(self.errors, [])

    def test_an_earlier_installs_share_in_the_controllers_own_file(self):
        self.until("T.docs.get('pi') && T.docs.get('pi').bp && T.docs.get('pi').bp.exports.length")
        self.open_manager()
        self.until("SM.old.has('pi')")
        b = self.row('/mnt/ssd/backups').locator('button:has-text("Remove…")')
        self.assertFalse(b.is_disabled(), b.get_attribute('title'))
        b.click()
        dlg = self.page.locator('dialog.sf-dialog[open]')
        dlg.wait_for()
        body = dlg.inner_text()
        self.assertIn('from /etc/exports.d/storageforge.exports, the controller’s own file from an earlier setup: the deploy writes it again without it', body)
        self.assertNotIn('refuses a file', body)
        dlg.locator('button[type=submit]').click()
        self.page.wait_for_selector('.smrow .pill:has-text("removing")')
        self.assertIn('writes /etc/exports.d/storageforge.exports again without it', self.row('/mnt/ssd/backups').inner_text())
        c = self.db.connect()
        try:
            [r] = graph.stored_blueprint(c, 'pi')['share_removals']
        finally:
            c.close()
        self.assertEqual((r['path'], r['edits']), ('/mnt/ssd/backups', []))
        self.assertEqual(self.errors, [])

    def test_remove_a_taken_over_share_in_one_step(self):
        c = self.db.connect()
        try:
            from storageforge_index import shares
            shares.save_export(self.db, c, 'nas', {'protocol': 'NFSv4.2', 'path': '/srv/old', 'rules': [{'clients': '*', 'options': 'ro'}]},
                               None, 'test', {'protocol': 'NFS', 'name': '/srv/old', 'path': '/srv/old'}, takeover=True)
        finally:
            c.close()
        self.page.reload()
        self.page.wait_for_selector('html[data-route-ready]', state='attached')
        self.page.click('#viewmode button[data-mode="topo"]')
        self.until("typeof T !== 'undefined' && T.docs.get('nas') && T.docs.get('nas').bp && T.docs.get('nas').bp.exports.some((e) => e.takeover)")
        self.open_manager()
        row = self.row('old')         # the design's name for it
        self.assertEqual(row.locator('.pill').inner_text(), 'taking over')       # not "deployed": nothing was deployed yet
        row.locator('button:has-text("Remove")').click()
        dlg = self.page.locator('dialog.sf-dialog[open]')
        dlg.wait_for()
        self.assertIn('that deploy takes it off the host', dlg.inner_text())
        self.assertNotIn('no deploy access', dlg.inner_text())
        dlg.locator('button.danger, button[type=submit]').last.click()
        self.page.wait_for_selector('.smrow .pill:has-text("removing")')          # one Remove: out of the design and queued off the host
        self.assertEqual([r['path'] for r in self.removals()], ['/srv/old'])
        self.assertTrue(self.page.locator('.smdlg button:has-text("Deploy (report first)…")').first.is_enabled())
        self.assertEqual(self.errors, [])

    def test_a_host_without_deploy_access_says_so_and_offers_to_set_it_up(self):
        self.until("T.docs.get('pi') && T.docs.get('pi').bp && T.docs.get('pi').bp.exports.length")
        self.open_manager()
        self.until("SM.old.has('pi') && !!SM.access")
        head = self.page.locator('.smdlg section', has=self.page.locator('h3', has_text=re.compile('^pi$')))
        self.assertEqual(head.locator('.pill:has-text("no deploy access")').count(), 1)
        self.assertEqual(self.page.locator('.smdlg section', has=self.page.locator('h3', has_text=re.compile('^nas$'))).locator('.pill:has-text("no deploy access")').count(), 0)
        self.row('/mnt/ssd/backups').locator('button:has-text("Remove…")').click()
        dlg = self.page.locator('dialog.sf-dialog[open]')
        dlg.wait_for()
        self.assertIn('pi has no deploy access yet: set it up first', dlg.inner_text())
        self.assertEqual(dlg.locator('input[type=checkbox]').count(), 0)          # no "deploy now" it could not do
        dlg.locator('button[type=submit]').click()
        self.page.wait_for_selector('.smrow .pill:has-text("removing")')
        deploy = head.locator('button:has-text("Deploy (report first)…")')
        self.assertTrue(deploy.is_disabled())
        self.assertIn('no deploy access', deploy.get_attribute('title'))
        head.locator('button:has-text("Set up deploy access…")').click()
        self.page.wait_for_selector('.smdlg', state='detached')
        self.page.wait_for_selector('#dpsetup form')
        self.assertEqual(self.errors, [])

    def test_the_wizard_waits_for_the_check_before_offering_it(self):
        held = []
        self.page.route('**/api/shares/old?host=nas', lambda route: held.append(route))          # held until the test has seen the button disabled
        self.page.evaluate("""() => { SM.old.delete('nas'); const d = T.docs.get('nas'); const i = d.bp.exports.findIndex((e) => e.path === '/tank/z');
                                       openShareWizard({ host: 'nas', index: i, share: d.bp.exports[i], takeover: true }); }""")
        b = self.page.locator('.swdlg button:has-text("Remove it from the host instead…")')
        b.wait_for()
        self.assertTrue(b.is_disabled())
        self.assertEqual(b.get_attribute('title'), 'Checking whether it can be removed…')
        while not held:
            self.page.wait_for_timeout(50)
        held[0].continue_()
        self.until("SM.old.has('nas')")
        self.until("""() => { const b = [...document.querySelectorAll('.swdlg button')].find((x) => x.textContent.includes('Remove it from the host'));
                                              return b && /sharenfs/.test(b.title); }""")
        self.assertTrue(self.page.locator('.swdlg button:has-text("Remove it from the host instead…")').is_disabled())
        self.assertEqual(self.page.locator('.sf-toast, .toast.error').count(), 0)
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
