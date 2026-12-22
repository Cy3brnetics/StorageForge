"""The page's frame in a real browser: the sidebar tree in simple and advanced mode, its groups that fold, the menu sheet on a
phone (opened by the menu button, closed by the backdrop, Esc or a pick), the account menu, Back and Forward between pages, and the
pages an account may not open. Nothing opens a dialog and nothing throws."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import re
import threading
import unittest
from pathlib import Path

from test_edge_domains_browser import PRODUCT, sync_playwright
from test_edge_sites import SiteCase

STATIC = Path(__file__).resolve().parent.parent / 'storageforge_edge' / 'static'
# the owner's order: exits, sites and devices, then domains, then resources, then the logs and bans, then the rest
TABS = ['nodes', 'plans', 'exits', 'sites', 'devices', 'setup', 'network', 'relays', 'tokens', 'domains', 'resources', 'workers',
        'monitor', 'visitors', 'audit', 'policy', 'lists', 'settings', 'crypto']
SIMPLE = ['nodes', 'plans', 'exits', 'sites', 'devices', 'setup', 'domains', 'resources', 'monitor', 'visitors', 'policy', 'settings']


class TheMarkup(unittest.TestCase):
    def test_every_page_has_one_nav_item_and_a_section(self):
        html = (STATIC / 'edge.html').read_text()
        found = re.findall(r'data-tab="([a-z]+)"', html)
        self.assertEqual(sorted(found), sorted(TABS), 'each data-tab exactly once')
        for tab in TABS:
            self.assertIn(f'<section id="tab-{tab}" class="tab-body"', html)
        adv = re.findall(r'data-tab="([a-z]+)" class="tab adv"', html)
        self.assertEqual(sorted(set(TABS) - set(adv)), sorted(SIMPLE))
        self.assertLess(html.index('src="/shell.js"'), html.index('src="/edge.js"'), 'the shell loads first')


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class TheFrame(SiteCase):
    def setUp(self):
        super().setUp()
        from werkzeug.serving import make_server
        self.groups = 'edge-admins'

        def app(environ, start_response):             # what the proxy adds, with the groups the portal says at each request
            environ.update({'HTTP_REMOTE_USER': 'alice', 'HTTP_REMOTE_GROUPS': self.groups, 'HTTP_REMOTE_NAME': 'Alice',
                            'HTTP_REMOTE_EMAIL': 'alice@example.net', 'HTTP_COOKIE': 'edge_session=good-session', 'wsgi.url_scheme': 'https'})
            return self.e.app(environ, start_response)
        http = make_server('127.0.0.1', 0, app, threaded=True)
        threading.Thread(target=http.serve_forever, daemon=True).start()
        self.addCleanup(http.shutdown)
        self.base = f'http://127.0.0.1:{http.server_port}'
        pw = sync_playwright().start()
        self.addCleanup(pw.stop)
        self.browser = pw.chromium.launch()
        self.addCleanup(self.browser.close)
        self.errors, self.dialogs = [], []

    def open(self, url='/', **kw):
        page = self.browser.new_page(**kw)
        page.on('pageerror', lambda e: self.errors.append(e.stack or str(e)))
        page.on('dialog', lambda d: (self.dialogs.append(d.message), d.dismiss()))
        page.goto(self.base + url)
        page.wait_for_selector('#app:not([hidden])')
        return page

    def visible_tabs(self, page):
        return page.eval_on_selector_all('#tabs .tab', 'els => els.filter(e => e.getClientRects().length).map(e => e.dataset.tab)')

    def test_simple_by_default_advanced_on_the_switch_and_the_groups_fold(self):
        page = self.open()
        self.assertEqual(page.title(), 'Overview')
        self.assertEqual(page.inner_text('#pagetitle'), 'Overview')
        self.assertEqual(self.visible_tabs(page), SIMPLE)
        self.assertTrue(page.is_visible('#modenote'), 'once, after the upgrade')
        page.click('#modeswitch button[data-mode=advanced]')
        self.assertEqual(self.visible_tabs(page), TABS)
        self.assertEqual(page.get_attribute('#modeswitch button[data-mode=advanced]', 'aria-pressed'), 'true')
        self.assertEqual(page.evaluate("localStorage.getItem('ui.mode')"), 'advanced')
        # a folded group hides its items, and opening one of its pages unfolds it again
        page.click('.navgroup[data-group=hosts] .navhead')
        self.assertFalse(page.is_visible('button[data-tab=exits]'))
        self.assertEqual(page.get_attribute('.navgroup[data-group=hosts] .navhead', 'aria-expanded'), 'false')
        page.goto(self.base + '/#tab=exits')
        page.wait_for_selector('#tab-exits:not([hidden])')
        self.assertTrue(page.is_visible('button[data-tab=exits]'))
        self.assertEqual(page.get_attribute('button[data-tab=exits]', 'aria-current'), 'page')
        self.assertEqual(page.title(), 'Exits')
        # back in simple mode an advanced page still opens by its link, with its item shown and a note
        page.click('#modeswitch button[data-mode=simple]')
        page.goto(self.base + '/#tab=relays')
        page.wait_for_selector('#tab-relays:not([hidden])')
        self.assertTrue(page.is_visible('#advnote'))
        self.assertTrue(page.is_visible('button[data-tab=relays]'))
        self.assertFalse(page.is_visible('button[data-tab=tokens]'))
        page.click('#advshow')
        self.assertTrue(page.is_visible('button[data-tab=tokens]'))
        self.assertFalse(page.is_visible('#advnote'))
        self.assertEqual((self.errors, self.dialogs), ([], []))

    def test_simple_service_review_queue_and_return(self):
        self.add_site()
        page = self.open()
        page.click('#tab-nodes [data-publish]')
        page.fill('#editor input[name=subdomain]', 'photos')
        page.select_option('#editor select[name=domain]', '')
        page.fill('#editor input[name=other]', 'example.org')
        page.fill('#editor input[name=target]', '192.168.1.20:8096')
        page.click('#editor button.pri')
        page.wait_for_selector('#review[open]')
        self.assertTrue(page.url.endswith('#tab=resources'))
        self.assertIn('photos', page.inner_text('#reviewtitle'))
        page.click('#reviewclose')
        page.wait_for_selector('#traycount:text("1")')
        page.click('#traybtn')
        page.click('#pending button:has-text("photos")')
        page.click('#discard')
        page.wait_for_selector('#applymsg:has-text("discarded")')
        page.click('#reviewclose')
        page.wait_for_selector('#traycount', state='hidden')
        page.click('#resources summary')
        page.click('#resources button:has-text("Tune")')
        page.select_option('#editor select >> nth=0', 'http')
        page.click('#editor button.pri')
        page.wait_for_selector('#review[open]')
        self.assertIn('http', page.inner_text('#diff'))
        self.assertEqual((self.errors, self.dialogs), ([], []))

    def test_phone_service_profile_is_optional_and_resets(self):
        page = self.open('/#tab=resources', viewport={'width': 390, 'height': 844})
        page.evaluate("Shell.mode.set('advanced')")
        page.click('summary:has-text("step by step")')
        page.fill('#resourceform input[name=name]', 'photos')
        page.fill('#resourceform input[name=domain]', 'photos.example.org')
        page.select_option('#resourceform select[name=protocol]', 'tcp')
        self.assertTrue(page.is_hidden('#resourceform select[name=profile]'))
        page.select_option('#resourceform select[name=protocol]', 'http')
        page.select_option('#resourceform select[name=profile]', 'groups')
        page.fill('#resourceform input[name=profilegroups]', 'staff')
        page.click('#resourceform button.pri')
        page.wait_for_selector('#review[open]')
        self.assertIn('staff', page.inner_text('#diff'))
        self.assertIn('authelia', page.inner_text('#diff'))
        page.click('#reviewclose')
        self.assertEqual(page.input_value('#resourceform select[name=profile]'), '')
        self.assertEqual(self.errors, [])

    def test_web_profiles_and_certificate_setup(self):
        self.plan('resource-exit', name='files', exit='exit1')
        page = self.open('/#tab=resources')
        page.click('#resources button:has-text("Rules")')
        page.select_option('#webprofile select', 'authenticated')
        page.click('#webprofile button')
        page.wait_for_selector('#review[open]')
        self.assertIn('authelia', page.inner_text('#diff'))
        page.click('#reviewclose')
        page.click('#webstatus button:has-text("Set up Let")')
        page.fill('#editor input[type=email]', 'ops@example.org')
        page.click('#editor button.pri')
        page.wait_for_selector('#review[open]')
        self.assertIn('ops@example.org', page.inner_text('#diff'))
        page.click('#reviewclose')
        page.click('#webstatus button:has-text("Set up portal")')
        page.fill('#editor input', 'auth.example.org')
        page.click('#editor button.pri')
        page.wait_for_selector('#review[open]')
        self.assertIn('auth.example.org', page.inner_text('#diff'))
        self.assertEqual((self.errors, self.dialogs), ([], []))

    def test_pin_profile_and_policy_tab(self):
        self.plan('site-add', name='home', allowed=['192.168.1.10:443'])
        self.plan('resource-exit', name='files', exit='exit1')
        page = self.open('/#tab=resources')
        page.click('#tab-resources [data-publish]')
        page.fill('#editor input[name=subdomain]', 'secret')
        page.select_option('#editor select[name=domain]', '')
        page.fill('#editor input[name=other]', 'example.org')
        page.fill('#editor input[name=target]', '192.168.1.10:443')
        page.select_option('#editor select[name=access]', 'pin')
        page.fill('#editor input[name=pin]', '482910')
        page.click('#editor button.pri')
        page.wait_for_selector('#review[open]')
        page.click('#exact summary')
        diff = page.inner_text('#diff')
        self.assertIn('pin', diff)
        self.assertNotIn('482910', diff, 'plaintext PIN must never appear in plan diff')
        page.click('#reviewclose')
        page.click('#tabs button[data-tab=policy]')
        page.wait_for_selector('#tab-policy:not([hidden])')
        self.assertEqual(page.inner_text('#pagetitle'), 'Policy & defaults')
        page.click('#masteredit')
        page.wait_for_selector('#policyeditor:not([hidden])')
        page.fill('#policyruleform input[name=country]', 'KP')
        page.click('#policyruleform button:has-text("Put it in the draft")')
        page.click('#policyplan')
        page.wait_for_selector('#review[open]')
        self.assertIn('country=KP', page.inner_text('#diff'))
        page.click('#reviewclose')
        page.click('#policyexits button:has-text("Permissions")')
        page.select_option('#editor select >> nth=0', 'allowlist')
        page.fill('#editor input >> nth=0', 'home')
        page.click('#editor button.pri')
        page.wait_for_selector('#review[open]')
        self.assertIn('allowlist', page.inner_text('#diff'))
        self.assertEqual(PRODUCT.findall(page.content()), [])
        self.assertEqual((self.errors, self.dialogs), ([], []))

    def test_simple_phone_draft_survives_switch_to_advanced(self):
        page = self.open('/#tab=domains', viewport={'width': 390, 'height': 844})
        self.assertTrue(page.is_hidden('#dnskeys'))
        page.click('#tab-domains [data-add=domainform]')
        page.fill('#domainform input[name=name]', 'example.org')
        page.keyboard.press('Escape')
        page.click('#menubtn')
        page.click('#modeswitch [data-mode=advanced]')
        page.keyboard.press('Escape')
        self.assertTrue(page.is_visible('#dnskeys'))
        self.assertEqual(page.input_value('#domainform input[name=name]'), 'example.org')
        self.assertTrue(page.evaluate('document.documentElement.scrollWidth <= innerWidth'))
        self.assertEqual(self.errors, [])

    def test_back_and_forward_move_between_pages(self):
        page = self.open('/#tab=resources')
        page.wait_for_selector('#tab-resources:not([hidden])')
        page.click('button[data-tab=exits]')
        page.wait_for_selector('#tab-exits:not([hidden])')
        self.assertTrue(page.url.endswith('#tab=exits'))
        page.click('button[data-tab=domains]')
        page.wait_for_selector('#tab-domains:not([hidden])')
        page.go_back()
        page.wait_for_selector('#tab-exits:not([hidden])')
        self.assertEqual(page.inner_text('#pagetitle'), 'Exits')
        page.go_back()
        page.wait_for_selector('#tab-resources:not([hidden])')
        page.go_forward()
        page.wait_for_selector('#tab-exits:not([hidden])')
        self.assertEqual(page.get_attribute('button[data-tab=exits]', 'aria-current'), 'page')
        self.assertEqual(self.errors, [])

    def test_the_menu_sheet_on_a_phone(self):
        page = self.open('/#tab=resources', viewport={'width': 390, 'height': 844})
        self.assertTrue(page.is_visible('#menubtn'))
        self.assertFalse(page.is_visible('button[data-tab=exits]'), 'the sidebar is off-canvas')
        page.click('#menubtn')
        page.wait_for_selector('#navscrim:not([hidden])')
        self.assertEqual(page.get_attribute('#menubtn', 'aria-expanded'), 'true')
        page.wait_for_function("() => document.querySelector('#tabs').contains(document.activeElement)")
        page.click('button[data-tab=exits]')
        page.wait_for_selector('#tab-exits:not([hidden])')
        self.assertTrue(page.is_hidden('#navscrim'), 'a pick closes it')
        page.click('#menubtn')
        page.wait_for_selector('#navscrim:not([hidden])')
        page.keyboard.press('Escape')
        page.wait_for_selector('#navscrim', state='hidden')
        self.assertEqual(page.evaluate('document.activeElement.id'), 'menubtn')
        page.click('#menubtn')
        page.wait_for_selector('#navscrim:not([hidden])')
        page.mouse.click(370, 400)
        page.wait_for_selector('#navscrim', state='hidden')
        self.assertLessEqual(page.evaluate('document.documentElement.scrollWidth'), 390)
        self.assertEqual(self.errors, [])

    def test_the_account_menu_theme_and_sign_out(self):
        page = self.open()
        self.assertTrue(page.is_hidden('#accountmenu'))
        page.click('#accountbtn')
        self.assertTrue(page.is_visible('#accountmenu'))
        self.assertIn('Admin', page.inner_text('#whorole'))
        self.assertEqual(page.get_attribute('#signout', 'href'), '/authelia/logout')
        page.click('#accountmenu button[data-theme-choice=dark]')
        self.assertEqual(page.get_attribute('html', 'data-theme'), 'dark')
        page.click('#accountmenu button[data-theme-choice=system]')
        self.assertIsNone(page.get_attribute('html', 'data-theme'))
        page.keyboard.press('Escape')
        self.assertTrue(page.is_hidden('#accountmenu'))
        self.assertNotRegex(page.inner_text('body'), PRODUCT)
        self.assertEqual(self.errors, [])

    def test_a_viewer_cannot_open_add_a_host_and_sees_no_forms_it_may_not_use(self):
        self.groups = 'edge-viewers'
        page = self.open('/#tab=setup')
        page.wait_for_selector('#tab-nodes:not([hidden])')
        self.assertTrue(page.url.endswith('#tab=nodes'), 'adding a host needs change')
        self.assertFalse(page.is_visible('button[data-tab=setup]'))
        self.assertIn('Viewer', page.inner_text('#whorole'))
        page.goto(self.base + '/#tab=devices')
        page.wait_for_selector('#tab-devices:not([hidden])')
        for sel in ('#deviceform', '#dnsform'):
            self.assertTrue(page.is_hidden(sel), sel)
        self.assertEqual(self.errors, [])

    def test_an_account_with_no_role_is_told_so(self):
        self.groups = 'somebody-else'
        page = self.browser.new_page()
        page.on('pageerror', lambda e: self.errors.append(e.stack or str(e)))
        page.goto(self.base + '/')
        page.wait_for_selector('#signin:not([hidden])')
        self.assertEqual(page.inner_text('#signintitle'), 'No access')
        self.assertIn('Your account has no role here', page.inner_text('#signinmsg'))
        self.assertEqual(self.errors, [])


if __name__ == '__main__':
    unittest.main()
