"""The Domains page in a real browser (edge-dns): a domain added and applied, the zone editor's draft planned and applied, a
managed record labelled, drift shown and waiting for a choice, a key for the PowerDNS-compatible API shown once, and the zone file
exported. Every change goes through a plan and the second factor; the page names no product."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import re
import threading
import unittest

from edgefake import Edge

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

PRODUCT = re.compile(r'storage\s*-?\s*forge|sf\s*-?\s*edge|sf\s*-?\s*proxy|sfedge', re.I)


def as_signed_in(app):
    """What the proxy in front of the page adds: the identity headers from the sign-in, and its session cookie."""
    def wrapped(environ, start_response):
        environ.update({'HTTP_REMOTE_USER': 'alice', 'HTTP_REMOTE_GROUPS': 'edge-admins', 'HTTP_REMOTE_NAME': 'Alice',
                        'HTTP_REMOTE_EMAIL': 'alice@example.net', 'HTTP_COOKIE': 'edge_session=good-session', 'wsgi.url_scheme': 'https'})
        return app(environ, start_response)
    return wrapped


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class DomainsPage(unittest.TestCase):
    def setUp(self):
        from werkzeug.serving import make_server
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.e.authelia.codes |= {f'{n:06d}' for n in range(100000, 100020)}
        self.codes = iter(sorted(self.e.authelia.codes))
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
        if page.is_hidden('#shown'):
            page.click('#reviewclose')

    def test_a_domain_its_records_drift_a_key_and_the_export(self):
        page = self.page
        page.goto(self.base + '/#tab=domains')
        page.wait_for_selector('#tab-domains:not([hidden]) #domainform')
        self.assertEqual(page.title(), 'Domains')
        # an external domain kept by hand: the provider and exits fields are not shown
        page.fill('#domainform input[name=name]', 'example.org')
        page.select_option('#domainform select[name=hosting]', 'manual')
        self.assertTrue(page.is_hidden('#domainform input[name=exits]'))
        self.assertTrue(page.is_hidden('#provfields'))
        page.select_option('#domainform select[name=hosting]', 'provider')
        self.assertTrue(page.is_visible('#provfields input[name=opt_url]'), 'PowerDNS asks for its API\'s address')
        page.select_option('#domainform select[name=provider]', 'desec')
        self.assertTrue(page.is_visible('#provfields input[name=sec_token]'), 'deSEC asks for a token')
        self.assertIn('stand-in', page.inner_text('#provfields'))
        self.assertEqual(page.get_attribute('#provfields input[name=sec_token]', 'type'), 'password')
        self.assertTrue(page.is_hidden('#domainform select[name=dnssec_algorithm]'), 'a provider signs with its own')
        page.select_option('#domainform select[name=hosting]', 'exits')
        self.assertTrue(page.is_visible('#domainform select[name=dnssec_algorithm]'))
        self.assertEqual(page.input_value('#domainform select[name=dnssec_algorithm]'), '13')
        self.assertEqual(page.locator('#domainform select[name=dnssec_algorithm] option').all_inner_texts(),
                         ['ECDSA P-256, algorithm 13 (the default)', 'ECDSA P-384, algorithm 14', 'Ed25519, algorithm 15'])
        page.select_option('#domainform select[name=hosting]', 'manual')
        page.check('#domainform input[name=wildcard]')
        page.click('#domainform button.pri')
        self.assertIn('add external domain example.org', self.reviewed('add external domain example.org'))
        self.apply()
        # the zone editor: a record put in the draft, planned whole, applied
        page.click('button[data-tab=domains]')
        page.click('#domains button:has-text("Records…")')
        page.wait_for_selector('#zone:not([hidden])')
        self.assertIn('export the zone file', page.inner_text('#zonefacts'))
        page.fill('#recordform input[name=name]', 'www')
        page.select_option('#recordform select[name=type]', 'A')
        page.fill('#recordform textarea[name=values]', '203.0.113.7\n203.0.113.8')
        page.click('#recordform button')
        self.assertIn('set: www A', page.inner_text('#recorddraft'))
        page.click('#recordplan')
        self.assertIn('records of example.org: 1 set', self.reviewed('records of example.org: 1 set'))
        self.assertIn('+   values', page.inner_text('#diff'))
        self.apply()
        # a record the controller made for a resource is labelled, and drift found where the DNS lives waits for a choice
        with self.e.ctl.connect() as conn:
            conn.execute("INSERT INTO edge_records (zone, name, type, ttl, values_json, managed, pinned, updated_at, updated_by) "
                         "VALUES ('example.org', 'files', 'A', 300, '[\"203.0.113.7\"]', 'resource:files', 0, 0, 'controller')")
            conn.execute("UPDATE edge_domains SET drift_json = ? WHERE name = 'example.org'",
                         (json.dumps([{'name': 'mail', 'type': 'MX', 'want': None, 'have': {'ttl': 3600, 'values': ['10 mx.example.net.']}}]),))
            conn.commit()
        page.click('button[data-tab=domains]')
        page.wait_for_selector('#domains :text("1 changed there")')
        self.assertEqual(page.inner_text('#dnsbadge'), '1')
        page.click('#domains button:has-text("Records…")')
        page.wait_for_selector('#zonedrift:not([hidden])')
        self.assertIn('10 mx.example.net.', page.inner_text('#driftrows'))
        self.assertIn('the controller: resource files', page.inner_text('#records'))
        self.assertIn('Override…', page.inner_text('#records'))
        page.click('#driftadopt')
        self.assertIn('adopt the drift of example.org', self.reviewed('adopt the drift of example.org'))
        page.click('#discard')
        page.click('#reviewclose')
        # a key for Proxmox or an ACME client: scoped, shown once, then only listed
        page.click('button[data-tab=domains]')
        page.wait_for_selector('#pdnsurl:text("/api/v1")')
        page.fill('#dnskeyform input[name=name]', 'acme')
        page.fill('#dnskeyform input[name=names]', '_acme-challenge.*')
        page.fill('#dnskeyform input[name=types]', 'txt')
        page.click('#dnskeyform button.pri')
        self.reviewed('add DNS API key acme')
        self.assertIn('example.org: _acme-challenge.* (TXT)', page.inner_text('#diff'))
        self.apply()
        key = page.inner_text('#shownvalue').strip()
        self.assertGreater(len(key), 30)
        self.assertIn('X-API-Key', page.inner_text('#shownhelp'))
        page.keyboard.press('Escape')
        self.assertTrue(page.is_visible('#shown'))
        page.click('#reviewclose')
        self.assertEqual(page.text_content('#shownvalue'), '')
        page.click('button[data-tab=domains]')
        page.wait_for_selector('#dnskeys :text("acme")')
        self.assertNotIn(key, page.inner_text('#tab-domains'), 'the key is shown once, never listed')
        # the export: a zone file with the records
        href = page.get_attribute('#zoneexport', 'href')
        self.assertEqual(href, '/api/domains/example.org/export')
        text = page.evaluate('async (h) => (await fetch(h)).text()', href)
        self.assertRegex(text, r'www\s+3600\s+IN\s+A\s+203\.0\.113\.7')
        self.assertNotIn('files', text, 'a managed record whose resource is not there is dropped when the controller next settles')
        with self.e.ctl.connect() as conn:
            actions = [r[0] for r in conn.execute('SELECT action FROM edge_audit ORDER BY audit_id')]
        for a in ('domain-add', 'records-set', 'dnskey-add'):
            self.assertIn(a, actions)
        self.assertEqual(PRODUCT.findall(page.inner_text('body')), [])
        self.assertEqual(self.errors, [])


if __name__ == '__main__':
    unittest.main()
