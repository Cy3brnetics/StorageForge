"""The edge deploy wizard in a real browser (the SF Edge design, phase 7): Infrastructure, Edge, Set up… walks the six steps,
Placement (its page on 127.0.0.1 there, not the internet; this controller's host), Exits (a host that cannot be one is greyed with
why), Sites, Domains (an exit as a domain's nameserver), First resource and Review, and saves the plans in the order to apply them; nothing is run.
The page names no product."""
import re
import threading
import unittest

try:
    from test_edge_deploy import Base
except ImportError:      # run as tests.test_x from the project folder
    from tests.test_edge_deploy import Base
from storageforge_index import changes, server, users

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

PW = 'a long enough password'
PRODUCT = re.compile(r'storage\s*-?\s*forge|sf\s*-?\s*edge|sf\s*-?\s*proxy|sfedge', re.I)


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class Wizard(Base):
    def signed_in(self):
        from werkzeug.serving import make_server
        users.create(self.conn, 'admin', PW, 'admin')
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
        page.goto(base + '/login')
        page.fill('input[type=text], input[name=username], #username', 'admin')
        page.fill('input[type=password]', PW)
        page.press('input[type=password]', 'Enter')
        page.wait_for_url(base + '/**')
        page.wait_for_selector('html[data-route-ready]', state='attached')
        return page, errors

    def test_five_steps_to_one_saved_plan(self):
        page, errors = self.signed_in()
        page.click('#tabbtn-infra')
        page.click('#infrabox .seg button:has-text("Edge")')
        page.wait_for_selector('#infrabox :text("No edge controller is connected.")')
        page.click('#infrabox button:has-text("Set up…")')
        dlg = page.locator('dialog.ewdlg')
        dlg.wait_for()
        # 1 Placement: each choice says what it means
        self.assertIn('the management survives the loss of every site', dlg.inner_text())
        page.click('dialog.ewdlg button:has-text("Next")')
        self.assertIn('Pick the host', page.inner_text('#ewmsg'))
        page.select_option('dialog.ewdlg select[aria-label="The edge controller\'s host"]', 'exit1')
        page.fill('dialog.ewdlg input[placeholder="edge.example.net"]', 'edge.example.net')
        # its page: exit1 has no LAN address, so 127.0.0.1 there; never the internet unless ticked; this controller runs on nas
        self.assertIn('Empty: 127.0.0.1', dlg.inner_text())
        self.assertFalse(page.is_checked('dialog.ewdlg label:has-text("I want my management page on the internet") input'))
        page.select_option('dialog.ewdlg select[aria-label="The host this controller runs on"]', 'nas')
        page.click('dialog.ewdlg button:has-text("Next")')
        # 2 Exits: only candidates can be picked; the rest say why
        page.wait_for_selector('dialog.ewdlg [aria-label="Exits"]')
        self.assertTrue(page.is_disabled('dialog.ewdlg input[type=checkbox][value="nas"]'))
        self.assertIn('no public IPv4 address on it', page.inner_text('#ewwhy-nas'))
        self.assertIn('tcp/443 is in use', page.inner_text('#ewwhy-web'))
        self.assertFalse(page.is_disabled('dialog.ewdlg input[type=checkbox][value="exit1"]'))
        page.check('dialog.ewdlg input[type=checkbox][value="exit1"]')
        self.assertIn('Proxmox VE', dlg.inner_text())
        page.click('dialog.ewdlg button:has-text("Next")')
        # 3 Sites, with an allow list; a host without Docker is offered the Toolbox's install
        page.check('dialog.ewdlg input[type=checkbox][value="nas"]')
        self.assertIn('Docker install runs first', dlg.inner_text())
        page.fill('dialog.ewdlg input[placeholder="192.168.1.10:443"]', '192.168.1.10:443')
        page.click('dialog.ewdlg button:has-text("Next")')
        # 4 Domains: one whose nameserver is exit1; a provider's is added on the edge controller's page, its token never in a plan here
        self.assertIn('never passes through a plan here', dlg.inner_text())
        page.click('dialog.ewdlg button:has-text("Add a domain")')
        page.fill('dialog.ewdlg input[placeholder="example.org"]', 'example.org')
        page.click('dialog.ewdlg button:has-text("Next")')
        self.assertIn('nameservers', page.inner_text('#ewmsg'))
        page.check('dialog.ewdlg input[aria-label="Nameserver exit1"]')
        self.assertIn('as ns1.example.org', dlg.inner_text())
        self.assertIn('registries ask for two', dlg.inner_text())
        page.click('dialog.ewdlg button:has-text("Next")')
        # 5 First resource
        page.check('dialog.ewdlg label:has-text("Publish a first resource") input')
        page.fill('dialog.ewdlg input[placeholder="files"]', 'files')
        page.fill('dialog.ewdlg input[placeholder="files.example.org"]', 'files.example.org')
        page.select_option('dialog.ewdlg select[aria-label="Site"]', 'nas')
        page.fill('dialog.ewdlg input[placeholder="192.168.1.10"]', '192.168.1.10')
        page.fill('dialog.ewdlg input[placeholder="443"]', '443')
        page.select_option('dialog.ewdlg select[aria-label="Rule"]', 'public')
        page.click('dialog.ewdlg button:has-text("Next")')
        # 6 Review, then one saved plan
        self.assertIn('exit1, https://edge.example.net:8470', dlg.inner_text())
        self.assertIn('example.org (external): nameservers ns1.example.org (exit1)', dlg.inner_text())
        page.click('dialog.ewdlg button:has-text("Save the plan")')
        page.wait_for_selector('#ewsaved :text("Saved 4 plans")')
        # in the order to apply them: the edge controller, this controller's tunnel to it, the rest, and the follow-up
        for i, name in enumerate(('Edge: set up the edge controller', 'Edge: this controller\'s tunnel to it', 'Edge: set up'), 1):
            self.assertIn(f'{i}. {name}', dlg.inner_text())
        text = dlg.inner_text()
        self.assertEqual(PRODUCT.findall(text), [], text)
        self.assertEqual(PRODUCT.findall(page.inner_text('#infrabox')), [])
        first = self.conn.scalar("SELECT plan_id FROM change_plans WHERE name = 'Edge: set up the edge controller'")
        self.assertEqual([t['type'] for t in changes.get_plan(self.conn, first)['tasks']], ['edge-controller', 'edge-exit', 'edge-admin-device'])
        ctl = changes.get_plan(self.conn, first)['tasks'][0]['params']
        self.assertEqual((ctl['bind'], ctl['public_ok']), ('127.0.0.1', False))
        pid = self.conn.scalar("SELECT plan_id FROM change_plans WHERE name = 'Edge: set up'")
        self.assertIsNotNone(pid)
        types = [t['type'] for t in changes.get_plan(self.conn, pid)['tasks']]
        self.assertIn('edge-site', types)
        self.assertEqual(types[-1], 'edge-configure')
        conf = changes.get_plan(self.conn, pid)['tasks'][-1]['params']
        self.assertEqual(conf['domains'], 'example.org:external:exits:exit1')
        exit_task = next(t for t in changes.get_plan(self.conn, first)['tasks'] if t['type'] == 'edge-exit')
        self.assertEqual(exit_task['params']['dns'], 'yes', 'the nameserver exit publishes 53')
        self.assertEqual(errors, [])
