"""The edge deploy wizard in a real browser (the SF Edge design, phase 7): Infrastructure, Edge, Set up… walks the seven steps,
Placement (its page on 127.0.0.1 there, not the internet; this controller's host, asked there and then because exit1 has no LAN
address), Your sign-in (the edge controller's first admin, its password checked and never shown back), Exits (a host that cannot be
one is greyed with why; a host with two public addresses picks the one its exit is reached at; every public address and what it is
for), Sites, Domains (an exit as a domain's nameserver), First resource and Review, and saves the plans in the order to apply them;
nothing is run. Then the Finish setup list: the plans with their state, the registrar's records with the exit's real address, the
page and the command that reads the second factor's code; on the Edge tab too. The page names no product (a command a person types
keeps its program's name, as test_white_label allows)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import re
import threading
import unittest
from unittest import mock

try:
    import test_edge_deploy as td
except ImportError:      # run as tests.test_x from the project folder
    from tests import test_edge_deploy as td
Base = td.Base
try:
    from signin import sign_in_page
except ImportError:
    from tests.signin import sign_in_page
from storageforge_index import changes, edgeconnection, server, users, vault

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

PW = 'a long enough password'
PRODUCT = re.compile(r'storage\s*-?\s*forge|sf\s*-?\s*edge|sf\s*-?\s*proxy|sfedge', re.I)
ADMIN_PW = 'correct horse battery staple 9'
MULTI = ('81.169.145.20', '81.169.145.21')
V6 = '2a01:238:4200::7'
# a host with two public IPv4 addresses and an IPv6 one: its exit picks the address it is reached at
MULTI_HOST = {'multi': ('Debian GNU/Linux 13 (trixie)', [td.nic('eth0', *MULTI, V6)], [], True, False)}
# the text a person reads, without the commands they type (a program's name is an identifier, not the product's name)
READ = """(sel) => { const n = document.querySelector(sel).cloneNode(true); n.querySelectorAll('.ewcmd').forEach((c) => c.remove()); return n.innerText; }"""


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class Wizard(Base):
    def setUp(self):
        p = mock.patch.dict(td.HOSTS, MULTI_HOST)
        p.start()
        self.addCleanup(p.stop)
        super().setUp()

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
        sign_in_page(page, base, 'admin')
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
        self.assertIn('the management survives the loss of every site', dlg.inner_text().lower())
        page.click('dialog.ewdlg button:has-text("Next")')
        self.assertIn('Pick the host', page.inner_text('#ewmsg'))
        page.select_option('dialog.ewdlg select[aria-label="The edge controller\'s host"]', 'exit1')
        page.fill('dialog.ewdlg input[placeholder="edge.example.net"]', 'edge.example.net')
        # its page: exit1 has no LAN address, so 127.0.0.1 there; never the internet unless ticked; this controller runs on nas
        self.assertIn('Empty: 127.0.0.1', dlg.inner_text())
        self.assertFalse(page.is_checked('dialog.ewdlg label:has-text("I want my management page on the internet") input'))
        # this controller's host is needed (exit1 has no LAN address): said at once, and Next stops until it is named, and not exit1 itself
        self.assertIn('Say which host this controller runs on', dlg.inner_text())
        page.click('dialog.ewdlg button:has-text("Next")')
        self.assertIn('Say which host this controller runs on', page.inner_text('#ewmsg'))
        page.select_option('dialog.ewdlg select[aria-label="The host this controller runs on"]', 'exit1')
        self.assertIn('publish the page on that host', dlg.inner_text())
        page.click('dialog.ewdlg button:has-text("Next")')
        self.assertIn('publish the page on that host', page.inner_text('#ewmsg'))
        page.select_option('dialog.ewdlg select[aria-label="The host this controller runs on"]', 'nas')
        self.assertIn('nas reaches the page over the edge network', dlg.inner_text())
        page.click('dialog.ewdlg button:has-text("Next")')
        # 2 Your sign-in: a name as the sign-in service takes it, a password of 12 or more typed twice
        page.wait_for_selector('dialog.ewdlg input[aria-label="The first admin\'s name"]')
        page.click('dialog.ewdlg button:has-text("Next")')
        self.assertIn('Give the first admin a name', page.inner_text('#ewmsg'))
        page.fill('dialog.ewdlg input[aria-label="The first admin\'s name"]', 'Alice')
        self.assertEqual(page.input_value('dialog.ewdlg input[aria-label="The first admin\'s name"]'), 'alice')
        page.fill('dialog.ewdlg input[aria-label="The first admin\'s email"]', 'alice@example')
        page.fill('dialog.ewdlg input[aria-label="The first admin\'s password"]', 'too short')
        page.click('dialog.ewdlg button:has-text("Next")')
        self.assertIn('The email is an address', page.inner_text('#ewmsg'))
        page.fill('dialog.ewdlg input[aria-label="The first admin\'s email"]', 'alice@example.org')
        page.click('dialog.ewdlg button:has-text("Next")')
        self.assertIn('12 characters or more', page.inner_text('#ewmsg'))
        page.fill('dialog.ewdlg input[aria-label="The first admin\'s password"]', ADMIN_PW)
        page.fill('dialog.ewdlg input[aria-label="The first admin\'s password again"]', ADMIN_PW + 'x')
        self.assertIn('not the same', page.inner_text('#ewpwsay'))
        page.click('dialog.ewdlg button:has-text("Next")')
        self.assertIn('not the same', page.inner_text('#ewmsg'))
        page.fill('dialog.ewdlg input[aria-label="The first admin\'s password again"]', ADMIN_PW)
        self.assertIn('the two are the same', page.inner_text('#ewpwsay'))
        self.assertIn('alice (alice@example.org), password typed', page.inner_text('#ewside'))
        self.assertNotIn(ADMIN_PW, page.content(), 'the password is in no attribute and no text of the page')
        page.click('dialog.ewdlg button:has-text("Next")')
        # 3 Exits: only candidates can be picked; the rest say why
        page.wait_for_selector('dialog.ewdlg [aria-label="Exits"]')
        self.assertTrue(page.is_disabled('dialog.ewdlg input[type=checkbox][value="nas"]'))
        self.assertIn('no public IPv4 address on it', page.inner_text('#ewwhy-nas'))
        self.assertIn('tcp/443 is in use', page.inner_text('#ewwhy-web'))
        self.assertFalse(page.is_disabled('dialog.ewdlg input[type=checkbox][value="exit1"]'))
        page.check('dialog.ewdlg input[type=checkbox][value="exit1"]')
        self.assertIn('Proxmox VE', dlg.inner_text())
        # a host with two public addresses: its exit is reached at the one picked (the first unless another is); IPv6 is listed only
        self.assertEqual(page.locator('dialog.ewdlg [aria-label="Public address of exit exit1"]').count(), 0, 'one address: nothing to pick')
        page.check('dialog.ewdlg input[type=checkbox][value="multi"]')
        picker = 'dialog.ewdlg [aria-label="Public address of exit multi"]'
        self.assertTrue(page.is_checked(f'{picker} input[value="{MULTI[0]}"]'))
        page.check(f'{picker} input[value="{MULTI[1]}"]')
        self.assertTrue(page.is_checked(f'{picker} input[value="{MULTI[1]}"]'))
        self.assertIn(f'IPv6 {V6}: listed only', dlg.inner_text())
        # every public address found, and what it is for now
        panel = {r[0]: r for r in page.eval_on_selector_all('dialog.ewdlg .ewaddrtable tbody tr', 'rs => rs.map(r => [...r.cells].map(c => c.innerText))')}
        self.assertIn('Used by exit multi', panel[MULTI[1]][3])
        self.assertIn('Free', panel[MULTI[0]][3])
        self.assertIn('Used by exit exit1', panel[td.PUBLIC][3])
        self.assertIn('tcp/443 is in use', panel['81.169.145.9'][3])
        self.assertIn('Proxmox VE', panel[td.PVE_PUBLIC][3])
        self.assertEqual(panel[V6][2], 'IPv6')
        # the Proxmox VE host's address is picked among its own, not typed
        self.assertEqual(page.eval_on_selector('dialog.ewdlg select[aria-label="Public address of pve"]', 's => [...s.options].map(o => o.value)'), [td.PVE_PUBLIC])
        self.assertIn(f'multi at {MULTI[1]}', page.inner_text('#ewside'))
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
        self.assertIn('as ns1.example.org and ns2.example.org', dlg.inner_text())
        self.assertIn('no redundancy', dlg.inner_text())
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
        # 7 Review, then the saved plans; the first admin by name and email, never the password
        self.assertIn('exit1, https://edge.example.net:8470', dlg.inner_text())
        self.assertIn('example.org (external): nameservers ns1.example.org (exit1), ns2.example.org (exit1)', dlg.inner_text())
        self.assertIn('alice (alice@example.org)', dlg.inner_text())
        page.click('dialog.ewdlg button:has-text("Save the plan")')
        page.wait_for_selector('#ewsaved :text("Saved 4 plans")')
        # Finish setup: in the order to apply them, the edge controller, this controller's tunnel to it, the rest, and the follow-up, each
        # not applied yet with Open in Changes; the registrar's records with exit1's real address
        page.wait_for_selector('#ewfinish [data-item="registrar"]')
        for i, name in enumerate(('Edge: set up the edge controller', 'Edge: this controller\'s tunnel to it', 'Edge: set up',
                                  'Edge: the rest, once the exits have joined'), 1):
            self.assertIn(f'{i}. {name}', dlg.inner_text())
        plans = page.locator('#ewfinish [data-item="plans"] .ewplan')
        self.assertEqual(plans.count(), 3)
        self.assertIn('not applied', plans.first.inner_text())
        self.assertEqual(page.locator('#ewfinish [data-item="plans"] button:has-text("Open in Changes")').count(), 3)
        self.assertEqual(page.locator('#ewfinish button:has-text("Apply")').count(), 0, 'plans are applied in Changes only')
        records = page.eval_on_selector_all('#ewfinish [data-item="registrar"] .ewrec input', 'xs => xs.map(x => x.value)')
        self.assertIn('example.org. NS ns1.example.org.', records)
        self.assertIn(f'ns1.example.org. A {td.PUBLIC}', records)
        self.assertIn('example.org. NS ns2.example.org.', records)
        self.assertIn(f'ns2.example.org. A {td.PUBLIC}', records, 'one exit is ns2 as well, as the edge controller serves it')
        self.assertIn('no redundancy', page.inner_text('#ewfinish [data-item="registrar"]'))
        page_item = page.inner_text('#ewfinish [data-item="page"]')
        self.assertIn('alice', page_item)
        self.assertIn('authelia codes', page.inner_text('#ewfinish [data-item="page"] .ewcmd'))
        self.assertNotIn(ADMIN_PW, page.content())
        text = page.evaluate(READ, 'dialog.ewdlg')
        self.assertEqual(PRODUCT.findall(text), [], text)
        # each button says what it acts on; nothing is marked done while it waits on a plan; the follow-up waits for the exits
        self.assertEqual(page.locator('#ewfinish button[aria-label="Open plan 1, Edge: set up the edge controller, in Changes"]').count(), 1)
        self.assertEqual(page.locator(f'#ewfinish button[aria-label="Copy Glue of ns1.example.org"]').count(), 1)
        self.assertEqual(page.locator('#ewfinish [data-item="page"] button:has-text("Mark done")').count(), 0, 'the page waits on its plan')
        self.assertEqual(page.locator('#ewfinish [data-item="registrar"] button[aria-label^="Mark done: "]').count(), 1)
        self.assertIn('Waiting', page.inner_text('#ewfinish [data-item="followup"] .ewitemhead'))
        # it follows the plans by itself while it is on screen: the first one applied shows as done on the next ask, with nothing clicked;
        # the control that had the focus keeps it through the redraw
        page.focus('#ewfinish button[aria-label="Copy Glue of ns1.example.org"]')
        first = self.conn.scalar("SELECT plan_id FROM change_plans WHERE name = 'Edge: set up the edge controller'")
        changes.mark_ran(self.conn, first, 'admin')
        page.wait_for_selector('#ewfinish [data-item="plans"] .ewplan:first-child .ewst.done', timeout=12000)
        self.assertEqual(page.evaluate("document.activeElement.getAttribute('aria-label')"), 'Copy Glue of ns1.example.org')
        # the Edge tab under the wizard is drawn again when it closes: the same list, until it is all done
        page.click('dialog.ewdlg button:has-text("Close")')
        page.wait_for_selector('#infrabox #ewfinishtab [data-item="registrar"]')
        self.assertEqual(page.eval_on_selector_all('dialog.ewdlg input[type=password]', 'xs => xs.filter(x => x.value).length'), 0)
        self.assertIn('1. Edge: set up the edge controller', page.inner_text('#ewfinishtab'))
        self.assertIn('Next: Edge: this controller\'s tunnel to it', page.inner_text('#ewfinishtab'))
        self.assertEqual(PRODUCT.findall(page.evaluate(READ, '#infrabox')), [])
        # the password went to the vault for the edge controller's step, and nowhere else
        with vault.Vault(self.db, self.conn).unlock() as v:
            self.assertEqual(v.credential(edgeconnection.ADMIN_SECRET, host='exit1', step='edge-controller')['password'], ADMIN_PW)
        self.assertEqual([t['type'] for t in changes.get_plan(self.conn, first)['tasks']], ['edge-controller', 'edge-exit', 'edge-admin-device'])
        ctl = changes.get_plan(self.conn, first)['tasks'][0]['params']
        self.assertEqual((ctl['bind'], ctl['public_ok']), ('127.0.0.1', False))
        self.assertEqual((ctl['admin_user'], ctl['admin_email'], ctl['admin_secret']), ('alice', 'alice@example.org', edgeconnection.ADMIN_SECRET))
        self.assertNotIn(ADMIN_PW, str(changes.get_plan(self.conn, first)))
        pid = self.conn.scalar("SELECT plan_id FROM change_plans WHERE name = 'Edge: set up'")
        self.assertIsNotNone(pid)
        types = [t['type'] for t in changes.get_plan(self.conn, pid)['tasks']]
        self.assertIn('edge-site', types)
        self.assertEqual(types[-1], 'edge-configure')
        conf = changes.get_plan(self.conn, pid)['tasks'][-1]['params']
        self.assertIn(f'multi={MULTI[1]}', conf['endpoints'].split(), 'the address picked is the one the plans name')
        self.assertEqual(conf['domains'], 'example.org:external:exits:exit1')
        exit_task = next(t for t in changes.get_plan(self.conn, first)['tasks'] if t['type'] == 'edge-exit')
        self.assertEqual(exit_task['params']['dns'], 'yes', 'the nameserver exit publishes 53')
        self.assertEqual(errors, [])
