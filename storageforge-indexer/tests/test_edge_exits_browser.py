"""Several exits in a real browser: a resource's exits picked with their roles and its records pinned, planned and applied; the
Exits view with each exit's health, its role per resource and its traffic, an exit drained and undrained; the settings of the
records that follow the exits. Every change goes through a plan and the second factor; the page names no product."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import re
import threading
import unittest

from storageforge_edge import resourceexits

from test_edge_domains_browser import PRODUCT, as_signed_in, sync_playwright
from test_edge_sites import SiteCase


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class ExitsPage(SiteCase):
    def setUp(self):
        super().setUp()
        from werkzeug.serving import make_server
        self.e.authelia.codes |= {f'{n:06d}' for n in range(100000, 100020)}
        self.codes = iter(sorted(self.e.authelia.codes - {'authelia-totp'}))
        self.plan('resource-exit', name='files', exit='exit1')
        http = make_server('127.0.0.1', 0, as_signed_in(self.e.app), threaded=True)
        threading.Thread(target=http.serve_forever, daemon=True).start()
        self.addCleanup(http.shutdown)
        self.base = f'http://127.0.0.1:{http.server_port}'
        pw = sync_playwright().start()
        self.addCleanup(pw.stop)
        browser = pw.chromium.launch()
        self.addCleanup(browser.close)
        self.page, self.errors = browser.new_page(), []
        self.page.on('pageerror', lambda e: self.errors.append(e.stack or str(e)))
        self.page.on('dialog', lambda d: d.dismiss())
        # The page opens in simple mode; these tests drive advanced controls, so the browser remembers advanced.
        self.page.add_init_script("try{localStorage.setItem('ui.mode','advanced')}catch(e){}")

    def reviewed(self, expect: str) -> str:
        page = self.page
        page.wait_for_function("(t) => (!document.querySelector('#review').hidden && document.querySelector('#reviewtitle').textContent.includes(t))"
                               " || !document.querySelector('#banner').hidden", arg=expect)
        self.assertTrue(page.is_hidden('#banner'), page.inner_text('#banner'))
        return page.inner_text('#reviewtitle')

    def apply(self):
        page = self.page
        page.wait_for_selector('#review:not([hidden]) #applyform:not([hidden])')
        page.fill('#applycode', next(self.codes))
        page.click('#applyform button[type=submit]')
        page.wait_for_selector('#applymsg.good')
        page.click('#reviewclose')

    def roles(self):
        with self.e.ctl.connect() as conn:
            return [(x['exit'], x['role']) for x in resourceexits.exits_of(conn, 'files')], \
                conn.execute("SELECT dns_pinned FROM edge_resources WHERE name = 'files'").fetchone()[0]

    def test_a_resource_on_two_exits_with_roles_and_a_pin_then_an_exit_drained(self):
        page = self.page
        page.goto(self.base + '/#tab=resources')
        page.wait_for_selector('#resources tbody tr')
        self.assertIn('exit1 (active', page.inner_text('#resources tbody tr'))
        page.click('#resources button:has-text("Exits…")')
        page.wait_for_selector('#exiteditor:not([hidden])')
        self.assertEqual(page.input_value('select[data-exit=exit1]'), 'active')
        self.assertEqual(page.input_value('select[data-exit=exit2]'), '', 'not on it yet')
        page.select_option('select[data-exit=exit2]', 'standby')
        page.check('#exitpin')
        page.click('#exitplan')
        self.assertIn('files', self.reviewed('files is served from'))
        review = page.inner_text('#review')
        self.assertIn('exit2: standby', review)
        self.assertIn('pinned', review)
        self.apply()
        self.assertEqual(self.roles(), ([('exit1', 'active'), ('exit2', 'standby')], 1))
        # both active, unpinned
        page.click('button[data-tab=resources]')
        page.wait_for_selector('#resources tbody tr:has-text("exit2")')
        page.click('#resources button:has-text("Exits…")')
        page.wait_for_selector('#exiteditor:not([hidden])')
        self.assertTrue(page.is_checked('#exitpin'))
        page.select_option('select[data-exit=exit2]', 'active')
        page.uncheck('#exitpin')
        page.click('#exitplan')
        self.reviewed('#6 files is served from exit1, exit2')
        self.apply()
        self.assertEqual(self.roles(), ([('exit1', 'active'), ('exit2', 'active')], 0))
        # the Exits view: health, roles, traffic, nameserver; exit2 drained and undrained
        page.click('button[data-tab=exits]')
        page.wait_for_selector('#exits tbody tr')
        self.assertEqual(page.title(), 'Exits')
        rows = page.inner_text('#exits tbody')
        self.assertIn('exit1', rows)
        self.assertIn('files: active', rows)
        self.assertIn('requests', rows)
        self.assertEqual(page.input_value('#failoverform input[name=ttl]'), '60')
        page.click('#exits tbody tr:has-text("exit2") button:has-text("Drain…")')
        self.assertIn('drain exit exit2', self.reviewed('drain exit exit2'))
        self.apply()
        self.assertEqual(self.roles()[0], [('exit1', 'active'), ('exit2', 'drain')])
        page.click('button[data-tab=exits]')
        page.wait_for_selector('#exits tbody tr:has-text("exit2") button:has-text("Undrain…")')
        self.assertIn('drained', page.inner_text('#exits tbody tr:has-text("exit2")'))
        page.click('#exits tbody tr:has-text("exit2") button:has-text("Undrain…")')
        self.reviewed('undrain exit exit2')
        self.apply()
        self.assertEqual(self.roles()[0], [('exit1', 'active'), ('exit2', 'active')])
        # the settings of the records that follow the exits
        page.eval_on_selector('#failoverform input[name=ttl]', "i => { i.value = ''; }")
        page.click('button[data-tab=exits]')
        page.wait_for_function("() => document.querySelector('#failoverform input[name=ttl]').value === '60'")
        page.fill('#failoverform input[name=ttl]', '120')
        page.click('#failoverform button.pri')
        self.reviewed('follow the exits')
        self.apply()
        with self.e.ctl.connect() as conn:
            from storageforge_edge import exithealth
            self.assertEqual(exithealth.settings(conn)['ttl'], 120)
        for tab in ('resources', 'exits'):
            page.click(f'button[data-tab={tab}]')
            page.wait_for_selector(f'#tab-{tab}:not([hidden]) tbody tr')
            self.assertNotRegex(page.inner_text('body'), PRODUCT, tab)
        self.assertEqual(self.errors, [])

    def test_the_api_behind_the_view(self):
        self.plan('resource-exit', name='files', exits=['exit1', {'exit': 'exit2', 'role': 'standby'}])
        b = self.e.browser('alice', 'viewer')
        v = json.loads(b.get('/api/exits').get_data(as_text=True))
        self.assertEqual([x['name'] for x in v['exits']], ['exit1', 'exit2'])
        self.assertEqual(v['exits'][1]['resources'][0]['role'], 'standby')
        self.assertEqual(v['settings']['ttl'], 60)
        r = json.loads(b.get('/api/resources').get_data(as_text=True))['resources'][0]
        self.assertEqual([(x['exit'], x['role']) for x in r['exit_list']], [('exit1', 'active'), ('exit2', 'standby')])
        self.assertFalse(re.search(PRODUCT, json.dumps(v)))


if __name__ == '__main__':
    unittest.main()
