"""Admin Connections, in a real browser against a real TLS platform on 127.0.0.1 (apifake.py): the guide comes first, then the
token, then the certificate; a cancelled certificate dialog sends nothing and does not redraw the page; a test reads the token back; the
token is never on the page after it is sent; the connection is removed."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import threading
import unittest
from unittest import mock

try:
    from test_apiconn import TOKEN, TOKEN_ID, Base
    from test_apipve import pve_routes
except ImportError:      # run as tests.test_x from the project folder
    from tests.test_apiconn import TOKEN, TOKEN_ID, Base
    from tests.test_apipve import pve_routes
from storageforge_index import access, apiconn, deploy, server, users
from signin import sign_in_page

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

PW = 'a long enough password'


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class BrowserPlatforms(Base):
    def signed_in_browser(self):
        from werkzeug.serving import make_server
        users.create(self.conn, 'admin', PW, 'admin')
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('pve-lab', 'pve-lab', 'scan', '{}')")
        http = make_server('127.0.0.1', 0, server.create_app(server.App(self.db), 's' * 48), threaded=True)
        threading.Thread(target=http.serve_forever, daemon=True).start()
        self.addCleanup(http.shutdown)
        pw = sync_playwright().start()
        self.addCleanup(pw.stop)
        browser = pw.chromium.launch()
        self.addCleanup(browser.close)
        page, errors = browser.new_page(), []
        page.on('pageerror', lambda e: errors.append(e.stack or str(e)))
        base = f'http://127.0.0.1:{http.server_port}'
        sign_in_page(page, base, 'admin')
        page.wait_for_url(base + '/**')
        page.wait_for_selector('html[data-route-ready]', state='attached')
        return page, base, errors

    def test_guide_then_token_then_certificate(self):
        self.fake.routes.update(pve_routes())
        page, base, errors = self.signed_in_browser()
        page.goto(base + '/admin#/keys')
        page.fill('#genname', 'fixture')
        page.click('#genform button[type=submit]')
        page.wait_for_selector('#keys li:has-text("fixture")')
        page.click('#adnav button[data-sec=connections]')
        self.assertEqual(page.url, base + '/admin#/connections')
        page.click('#bindadd summary')
        page.select_option('#bindkey', 'fixture')
        page.fill('#bindhost', 'pve-lab')
        page.fill('#binduser', 'scan')
        page.click('#bindform button[type=submit]')
        page.wait_for_selector('#bindings li:has-text("scan@pve-lab:22")')
        page.click('#ad-deploy-hosts li:has-text("pve-lab") button:has-text("Set up access")')
        page.wait_for_selector('#ad-deploy-setup form')
        page.click('#ad-deploy-setup button:has-text("Cancel")')
        page.wait_for_selector('#ad-deploy-setup form', state='detached')
        page.wait_for_selector('#platformbox li:has-text("No platform connections yet.")')
        page.click('#platadd summary')
        self.assertTrue(page.is_hidden('#plattokenform'), 'the token is not asked for before the guide is shown')
        page.select_option('#platkind', 'pve')
        page.click('#platadd button:has-text("Show what the token needs")')
        page.wait_for_selector('#platformguide')
        guide = page.inner_text('#platformguide')
        self.assertIn('PVEAuditor', guide)
        self.assertIn('pveum user token add storageforge@pve storageforge -privsep 1', guide)
        self.assertIn('not lab-tested', guide)
        page.fill('#platname', 'lab')
        page.fill('#platurl', self.fake.url)
        page.fill('#plattokenid', TOKEN_ID)
        page.fill('#plattoken', TOKEN)
        page.click('#plattokenform button[type=submit]')
        page.wait_for_selector('dialog[open]')
        self.assertIn(self.fake.fingerprint, page.inner_text('dialog[open]'))
        page.click('dialog[open] button:has-text("Cancel")')
        page.wait_for_selector('#platformbox li[data-platform="lab"]:has-text("certificate not accepted yet")')
        self.assertEqual(self.fake.requests, [], 'nothing was sent before the certificate was accepted')
        self.assertNotIn(TOKEN, page.content())
        # a cancelled dialog changes nothing on the page: the same list element stays, and nothing is sent
        page.evaluate("window.sfMark = document.querySelector('#platformlist')")
        page.click('#platformbox li[data-platform="lab"] button:has-text("Accept the certificate")')
        page.wait_for_selector('dialog[open]')
        page.click('dialog[open] button:has-text("Cancel")')
        page.wait_for_selector('dialog[open]', state='detached')
        self.assertTrue(page.evaluate("window.sfMark === document.querySelector('#platformlist') && document.body.contains(window.sfMark)"))
        self.assertIsNone(apiconn.by_name(self.conn, 'lab')['cert_sha256'])
        page.click('#platformbox li[data-platform="lab"] button:has-text("Accept the certificate")')
        page.click('dialog[open] button[type=submit]')
        page.wait_for_selector('#platformbox li[data-platform="lab"]:has-text("not read yet")')
        page.click('#platformbox li[data-platform="lab"] button:has-text("Test")')
        page.wait_for_selector('#platformbox li[data-platform="lab"]:has-text("exactly what the guide asks")')
        self.assertIn('Read ', page.inner_text('#platformmsg'))
        self.assertTrue(self.fake.requests and all(r['method'] == 'GET' for r in self.fake.requests))
        self.assertNotIn(TOKEN, page.content())
        page.click('#platformbox li[data-platform="lab"] button:has-text("Remove")')
        page.fill('dialog[open] input[type=text]', 'lab')
        page.click('dialog[open] button[type=submit]')
        page.wait_for_selector('#platformbox li:has-text("No platform connections yet.")')
        self.assertEqual(apiconn.listing(self.conn), [])
        self.assertEqual(errors, [])

    def test_failed_deploy_setup_can_be_removed_through_connections(self):
        page, base, errors = self.signed_in_browser()
        self.v.generate_key('scan-key')
        self.v.bind('scan-key', 'pve-lab', 'scan', 22, actions='scan')
        page.goto(base + '/admin#/connections')
        row = page.locator('#ad-deploy-hosts li').filter(has_text='pve-lab')
        form = page.locator('#ad-deploy-setup form')
        sudo_result = {'output': 'fixture sudo completed', 'port': 22}
        with mock.patch.object(access, 'sudo_run', return_value=sudo_result) as sudo, \
                mock.patch.object(deploy, 'run', return_value={'status': 'failed', 'output': 'fixture probe failed'}):
            row.get_by_role('button', name='Set up access').click()
            form.locator('button[type=submit]').click()
            row.get_by_text('setup failed', exact=True).wait_for()
            binding = page.locator('#bindings li').filter(has_text=deploy.DEPLOY_KEY)
            binding.get_by_text('Managed under Signed deploy access').wait_for()
            self.assertEqual(binding.get_by_role('button', name='Unbind').count(), 0)
            scan = page.locator('#bindings li').filter(has_text='scan-key')
            self.assertTrue(scan.get_by_role('button', name='Unbind').is_visible())
            row.get_by_role('button', name='Retry setup').click()
            self.assertTrue(form.get_by_text('Set up deploy access on pve-lab', exact=True).is_visible())

            page.goto(base + '/#/topo/deploy?sub=hosts')
            deploy_row = page.locator('#deploybox li').filter(has_text='setup failed').filter(has_text='pve-lab')
            deploy_row.wait_for()
            self.assertTrue(deploy_row.get_by_role('button', name='Retry setup').is_visible())
            self.assertTrue(deploy_row.get_by_role('button', name='Remove access').is_visible())
            deploy_row.get_by_text('pve-lab', exact=True).click(button='right')
            self.assertTrue(page.get_by_role('menuitem', name='Retry setup').is_visible())
            page.get_by_role('menuitem', name='Remove access').click()
            page.locator('#dpsetup form').get_by_text('Remove deploy access from pve-lab', exact=True).wait_for()

            page.goto(base + '/admin#/connections')
            row.get_by_role('button', name='Remove access').click()
            form.locator('button[type=submit]').click()
            row.get_by_text('removed', exact=True).wait_for()
            binding.wait_for(state='detached')
            self.assertTrue(scan.get_by_role('button', name='Unbind').is_visible())
            self.assertEqual(sudo.call_count, 2)
            self.assertEqual(sudo.call_args.args[3]('admin'), deploy.remove_script())
        self.assertEqual(deploy.access(self.conn)[0]['state'], 'removed')
        self.assertEqual(errors, [])


if __name__ == '__main__':
    unittest.main()
