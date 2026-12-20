"""The Setup page (Admin → Setup, setupview.js) in a real browser, under the page's own CSP and with no script error: the web authority
step (its names, fingerprint, downloads and QR code, a reissue request, the SSH authority made with one click), people invited in bulk
(links to copy, a QR code, a printable sheet of them all, take back, a new link), servers in bulk against stand-in hosts (the key table,
pasted fingerprints that refuse a key with the API's reason and offer no confirm for it, one result row per server with Retry, a saved
authority plan shown as a plan and never as trusted), the first admin sent to Setup until they put it away, and no product name in the
page's words. The SSH side is stood in for as test_hostbatch does (hostkeys.offered, keyinstall.install_public_key, key_login_works).

BrowserTrustsTheAuthority: a page served over TLS with a leaf the web authority signed (webca.py) loads in Chromium with no certificate
error once the authority is a trust root in a fresh NSS database (certutil), and not before; a certificate the same key signs for a name
outside its constraints, or under one of its names, is refused. python's cryptography refuses the authority's leading-dot excluded
subtrees as malformed; this is the proof that a browser takes them. Without Playwright or certutil it skips and says so."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import datetime
import http.server
import json
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from storageforge_index import authelia, hostbatch, hostkeys, invites, keyinstall, server, users, vault, webca
from storageforge_index.db import Database
from signin import sign_in_page
from test_hostbatch import FakeHosts, key_for

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

PW = 'a long enough password'
SECRET = b'correct horse battery staple, but longer than 32'
STATIC = Path(server.__file__).with_name('static')
PRODUCT = re.compile(r'storage\s*forge|sf\s*files|sfnet', re.I)


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class BrowserSetup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from werkzeug.serving import make_server
        cls.tmp = Path(tempfile.mkdtemp(prefix='sfsetupui-'))
        cls.where = cls.tmp / 'authelia'
        cls.where.mkdir()
        authelia.empty_users(cls.where)
        cls.req = cls.tmp / 'tlsreq'
        (cls.req / 'public').mkdir(parents=True)
        (cls.req / 'requests').mkdir()
        cls.ca, _key = webca.make_authority(['sf.test'], ['192.0.2.7'], 'Lab web')
        (cls.req / 'public' / 'ca.crt').write_bytes(cls.ca)
        (cls.req / 'public' / 'state.json').write_text(json.dumps({
            'mode': 'authority', 'ca_fingerprint': webca.fingerprint(cls.ca), 'leaf_fingerprint': None, 'names': ['sf.test'],
            'addresses': ['192.0.2.7'], 'uncovered': [], 'leaf_not_after': None, 'error': None, 'last_request': None}))
        cls.patches = [mock.patch.dict(os.environ, {'STORAGEFORGE_AUTHELIA_DIR': str(cls.where), 'STORAGEFORGE_DATA_DIR': str(cls.tmp / 'data'),
                                                    'STORAGEFORGE_TLSREQ_DIR': str(cls.req), 'STORAGEFORGE_VAULT_SECRET': SECRET.decode()})]
        cls.patches[0].start()
        for k in ('STORAGEFORGE_AUTH_DOMAIN', 'STORAGEFORGE_AUTH_DOMAINS', 'STORAGEFORGE_TS_DOMAIN'):
            os.environ.pop(k, None)
        cls.db = Database(f'sqlite:///{cls.tmp}/idx.db')
        conn = cls.db.connect()
        cls.db.migrate(conn)
        vault.Vault(cls.db, conn, SECRET).init()
        users.create(conn, 'admin', PW, 'admin')
        conn.close()
        cls.core = server.App(cls.db)
        cls.fake = FakeHosts()
        cls.queued = []

        def trust(db, core, batch, rows, actor, wait=None):      # the plan is test_hostbatch's: here only what the page shows of it
            with hostbatch._batches_lock:
                batch['plan_ids'].append(7)
            hostbatch._set(rows, ca_trusted='planned', plan_id=7)
        cls.patches += [mock.patch.object(cls.core, 'enqueue', side_effect=lambda h, a: cls.queued.append(h) or len(cls.queued)),
                        mock.patch.object(hostkeys, 'offered', cls.fake.offered),
                        mock.patch.object(keyinstall, 'install_public_key', cls.fake.install),
                        mock.patch.object(keyinstall, 'key_login_works', cls.fake.works),
                        mock.patch.object(hostbatch, 'trust', trust)]
        for p in cls.patches[1:]:
            p.start()
        cls.http = make_server('127.0.0.1', 0, server.create_app(cls.core, 's' * 48), threaded=True)
        threading.Thread(target=cls.http.serve_forever, daemon=True).start()
        cls.base = f'http://127.0.0.1:{cls.http.server_port}'
        cls.pw = sync_playwright().start()
        cls.browser = cls.pw.chromium.launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.pw.stop()
        cls.http.shutdown()
        for p in reversed(cls.patches):
            p.stop()
        shutil.rmtree(cls.tmp, True)

    def setUp(self):
        self.context = self.browser.new_context(accept_downloads=True)
        self.addCleanup(self.context.close)
        self.page = self.context.new_page()
        self.page.set_default_timeout(30000)
        self.errors = []
        self.page.on('pageerror', lambda e: self.errors.append(e.stack or str(e)))
        self.page.on('console', lambda m: self.errors.append(m.text) if 'Content Security Policy' in m.text else None)

    def setup_page(self):
        sign_in_page(self.page, self.base, 'admin', path='/admin#/setup')
        self.page.wait_for_selector('#ad-sec-setup:not([hidden]) #setup-progress')
        return self.page

    def test_authority_step_shows_fingerprint_and_downloads(self):
        page = self.setup_page()
        page.wait_for_selector('#setup-ca-fp:not(:empty)')
        self.assertEqual(page.text_content('#setup-ca-fp'), webca.fingerprint(self.ca))
        self.assertIn('sf.test', page.text_content('#setup-ca-names'))
        self.assertIn('192.0.2.7', page.text_content('#setup-ca-names'))
        self.assertIn('done', page.get_attribute('#setup-progress [data-step="authority"]', 'class'))
        hrefs = page.eval_on_selector_all('#setup-ca-downloads a', 'as => as.map((a) => a.getAttribute("href"))')
        self.assertEqual(hrefs, ['/ca.cer', '/ca.mobileconfig', '/ca.crt', '/ca.crt'])
        with page.expect_download() as got:
            page.click('#setup-ca-downloads a[href="/ca.cer"]')
        der = x509.load_pem_x509_certificate(self.ca).public_bytes(serialization.Encoding.DER)
        self.assertEqual(Path(got.value.path()).read_bytes(), der)
        self.assertTrue(page.get_attribute('#setup-ca-qr', 'src').startswith('data:image/svg+xml'))
        # a person meeting the portal's code prompt finds their code page from here, and from the account menu on every page
        self.assertGreaterEqual(page.locator('#ad-sec-setup a[href="/account/code"]').count(), 1)
        self.assertEqual(page.get_attribute('#sf-account #mycode', 'href'), '/account/code')

        page.click('#setup-ca-reissue')
        page.wait_for_selector('#setup-ca-msg.st-ok')
        asked = [json.loads(p.read_text()) for p in (self.req / 'requests').glob('*.json')]
        self.assertIn({'kind': 'reissue', 'by': 'admin'}, asked)

        page.click('#setup-sshca-create')
        page.wait_for_selector('#setup-sshca-fp:not(:empty)')
        self.assertTrue(page.text_content('#setup-sshca-fp').startswith('SHA256:'))
        self.assertEqual(page.locator('#setup-sshca-create').count(), 0, 'made: nothing more to create')
        self.assertEqual(self.errors, [])

    def test_people_step_creates_and_lists_invites(self):
        page = self.setup_page()
        self.context.grant_permissions(['clipboard-read', 'clipboard-write'], origin=self.base)
        page.fill('#setup-people-text', 'ana, ana@example.org, viewer\nben, , operator\nbad name,,viewer')
        page.select_option('#setup-people-days', '3')
        page.click('#setup-people-create')
        page.wait_for_selector('#setup-people-table tr[data-user="ben"] .setup-copy')
        errors = page.locator('#setup-people-errors li')
        self.assertEqual(errors.count(), 1)
        self.assertIn('3', errors.first.text_content())
        self.assertIn('bad name', errors.first.text_content())
        for name in ('ana', 'ben'):
            self.assertIn('invited', page.text_content(f'#setup-people-table tr[data-user="{name}"]'))

        page.click('#setup-people-table tr[data-user="ana"] .setup-copy')
        link = page.evaluate('navigator.clipboard.readText()')
        self.assertRegex(link, r'^https://127\.0\.0\.1:\d+/invite/[A-Za-z0-9_-]{43}#ca=[0-9a-f]{64}$')
        invite = self.context.new_page()            # the invite page's factor step links the person's own code page
        invite.goto(self.base + '/invite/' + link.rsplit('/', 1)[1])
        self.assertEqual(invite.locator('#step-factor a[href="/account/code"]').count(), 1)
        invite.close()

        page.click('#setup-people-table tr[data-user="ana"] .setup-qr')
        page.wait_for_selector('dialog[open] img[src^="data:image/svg+xml"]')
        page.keyboard.press('Escape')

        with page.expect_popup() as popped:
            page.click('#setup-people-print')
        sheet = popped.value
        sheet.wait_for_selector('img[src^="data:image/svg+xml"]')
        self.assertEqual(sheet.locator('img[src^="data:image/svg+xml"]').count(), 2)
        self.assertIn(link, sheet.text_content('body'))
        self.assertIn('ben', sheet.text_content('body'))
        sheet.close()

        page.click('#setup-people-table tr[data-user="ben"] .setup-revoke')
        page.click('dialog[open] button[type=submit]')
        page.wait_for_selector('#setup-people-table tr[data-user="ben"]:has-text("revoked")')
        self.assertNotIn('ben', [u['username'] for u in authelia.list_users(self.where)])

        page.click('#setup-people-table tr[data-user="ana"] .setup-renew')
        page.wait_for_function("""(old) => { const r = document.querySelector('#setup-people-table tr[data-user="ana"]');
                                             return r && r.dataset.link && r.dataset.link !== old; }""", arg=link)
        page.click('#setup-people-table tr[data-user="ana"] .setup-copy')
        self.assertNotEqual(page.evaluate('navigator.clipboard.readText()'), link, 'a new link, the old one stops working')
        self.assertIn('done', page.get_attribute('#setup-progress [data-step="people"]', 'class'))
        self.assertEqual(self.errors, [])

    def test_the_invite_page_checks_the_fingerprint_its_link_carries(self):
        conn = self.db.connect()
        try:
            token = invites.create(conn, self.where, [{'username': 'fpcheck', 'email': '', 'role': 'viewer'}], 'test',
                                   audit=lambda a, d: None)[0]['token']
        finally:
            conn.close()
        fp = webca.fingerprint(self.ca)
        page = self.page

        page.goto(f'{self.base}/invite/{token}#ca={fp.replace(":", "").lower()}')
        page.wait_for_selector('#step-trust:not([hidden])')
        self.assertEqual(page.text_content('#ca-fp'), fp)
        self.assertTrue(page.is_visible('#ca-fp-link'), 'the person is told to check it against what their device shows')
        self.assertFalse(page.is_visible('#ca-mismatch'))
        self.assertTrue(page.is_enabled('#trust-next'))

        other = webca.fingerprint(webca.make_authority(['sf.test'], [], 'Someone else')[0])
        page.goto('about:blank')                            # a fresh load: only the fragment differs
        page.goto(f'{self.base}/invite/{token}#ca={other.replace(":", "")}')
        page.wait_for_selector('#ca-mismatch:not([hidden])')
        self.assertEqual(page.text_content('#ca-fp'), other, 'the link\'s fingerprint is the one to check against')
        self.assertFalse(page.is_visible('#trust-downloads'), 'nothing to install from a server that is not the one named')
        self.assertFalse(page.is_enabled('#trust-next'))
        self.assertEqual(page.text_content('#ca-mismatch').strip(), json.loads((STATIC / 'locales' / 'en.json').read_text())['invite.mismatch'])

        page.goto('about:blank')
        page.goto(f'{self.base}/invite/{token}')          # a link made before links carried it: nothing extra
        page.wait_for_selector('#step-trust:not([hidden])')
        self.assertEqual(page.text_content('#ca-fp'), fp)
        self.assertTrue(page.is_visible('#ca-fp-page'))
        self.assertFalse(page.is_visible('#ca-fp-link'))
        self.assertFalse(page.is_visible('#ca-mismatch'))
        self.assertTrue(page.is_visible('#trust-downloads'))
        self.assertEqual(self.errors, [])

    def test_servers_step_table_and_results(self):
        page = self.setup_page()
        self.fake.changed.add('web4')                 # presents another key at connect time than the one confirmed
        page.fill('#setup-servers-text', 'web1 web2\ndown1, web3\nweb4')
        page.click('#setup-servers-fpbox summary')
        page.fill('#setup-servers-fps', '\n'.join([f'web1 256 {key_for("web1")["fingerprint"]} root@web1 (ED25519)',
                                                   f'web2 256 {key_for("not-web2")["fingerprint"]} root@web2 (ED25519)',
                                                   f'web4 256 {key_for("web4")["fingerprint"]} root@web4 (ED25519)']))
        page.click('#setup-servers-fetch')
        page.wait_for_selector('#setup-servers-keys tr[data-host="web4"]')
        box = lambda h: f'#setup-servers-keys tr[data-host="{h}"] input[type=checkbox]'
        self.assertTrue(page.is_checked(box('web1')), 'a key the pasted list names is ticked')
        self.assertEqual(page.locator(box('web2')).count(), 0, 'no confirm for a key the list contradicts')
        self.assertEqual(page.locator(box('web3')).count(), 0, 'nor for one it does not name')
        self.assertIn(hostbatch.REFUSED['no'], page.text_content('#setup-servers-keys tr[data-host="web2"]'))
        self.assertIn(hostbatch.REFUSED['unlisted'], page.text_content('#setup-servers-keys tr[data-host="web3"]'))
        self.assertIn('no SSH server answered', page.text_content('#setup-servers-keys tr[data-host="down1"]'))
        self.assertEqual(page.locator(box('down1')).count(), 0)

        page.fill('#setup-pw', 'host password')
        self.assertTrue(page.is_checked('#setup-opt-scan'))
        self.assertTrue(page.is_checked('#setup-opt-trust_ca'))
        page.click('#setup-servers-connect')
        page.wait_for_selector('#setup-servers-results[data-state="done"]')
        web1 = page.text_content('#setup-servers-results tr[data-host="web1"]')
        self.assertIn('plan saved, deploy it from Changes', web1)
        self.assertNotIn('trusted', web1.replace('plan saved, deploy it from Changes', ''))
        self.assertEqual(page.get_attribute('#setup-servers-results tr[data-host="web1"] a.setup-changes', 'href'), '/#/topo/changes')
        self.assertEqual(page.locator('#setup-servers-results tr[data-host="web1"] .setup-retry').count(), 0)
        web4 = page.text_content('#setup-servers-results tr[data-host="web4"]')
        self.assertIn('another key', web4)
        self.assertNotIn('plan saved', web4)
        self.assertEqual(sorted(self.fake.installed), ['web1'], 'only the confirmed host that kept its key')

        self.fake.changed.discard('web4')
        page.click('#setup-servers-results tr[data-host="web4"] .setup-retry')
        page.fill('dialog[open] input[type=password]', 'host password')
        page.click('dialog[open] button[type=submit]')
        page.wait_for_selector('#setup-servers-results tr[data-host="web4"]:has-text("plan saved, deploy it from Changes")')
        self.assertEqual(sorted(self.fake.installed), ['web1', 'web4'])
        self.assertNotIn('host password', page.content(), 'the password is not left in the page')
        self.assertEqual(self.errors, [])

    def test_first_admin_lands_on_setup(self):
        page = self.page
        sign_in_page(page, self.base, 'admin', path='/')
        page.wait_for_url('**/admin#/setup')
        page.wait_for_selector('#setup-dismiss')
        page.click('#setup-dismiss')
        page.wait_for_selector('#setup-dismiss[data-dismissed="true"]')

        later = self.browser.new_context().new_page()    # a later sign-in, another browser: stays where it was asked to go
        self.addCleanup(later.context.close)
        sign_in_page(later, self.base, 'admin', path='/')
        later.wait_for_selector('.tabs button')
        self.assertNotIn('/admin', self.landed(later))

        page.click('#setup-dismiss')                     # taken back: it opens at sign-in again
        page.wait_for_selector('#setup-dismiss[data-dismissed="false"]')
        again = self.browser.new_context().new_page()
        self.addCleanup(again.context.close)
        sign_in_page(again, self.base, 'admin', path='/')
        again.wait_for_url('**/admin#/setup')
        self.assertEqual(self.errors, [])

    def landed(self, page):
        """The main page once its Setup check ran: where it is then."""
        page.wait_for_selector('body[data-setup-checked]', state='attached')
        page.wait_for_timeout(300)                   # a redirect, had there been one, starts right after the mark
        return page.url

    def test_a_person_who_is_not_an_admin_is_not_sent_to_setup(self):
        conn = self.db.connect()
        try:
            users.create(conn, 'vic', PW, 'viewer')
        finally:
            conn.close()
        page = self.browser.new_context().new_page()
        self.addCleanup(page.context.close)
        sign_in_page(page, self.base, 'vic', path='/')
        self.assertNotIn('/admin', self.landed(page))

    def test_an_admin_whose_setup_is_finished_is_not_sent_to_setup(self):
        conn = self.db.connect()
        try:
            conn.execute(f"INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json, last_scanned_at) "
                         f"VALUES ('fin-1', '192.0.2.50', 22, 'scan', '{{}}', {self.db.ts(':t')})", {'t': int(time.time())})
            invites.create(conn, self.where, [{'username': 'fin', 'email': '', 'role': 'viewer'}], 'test', audit=lambda a, d: None)
        finally:
            conn.close()

        def undo():
            c = self.db.connect()
            try:
                c.execute("DELETE FROM hosts WHERE hostname = 'fin-1'")
                invites.revoke(c, 'fin', 'test', where=self.where, audit=lambda a, d: None)
            finally:
                c.close()
        self.addCleanup(undo)
        page = self.browser.new_context().new_page()
        self.addCleanup(page.context.close)
        sign_in_page(page, self.base, 'admin', path='/')
        self.assertEqual(page.evaluate("fetch('/api/setup/state').then((r) => r.json()).then((s) => [s.finished, s.dismissed])"), [True, False])
        self.assertNotIn('/admin', self.landed(page))

    def test_no_product_name_in_strings(self):
        words = json.loads((STATIC / 'locales' / 'en.json').read_text(encoding='utf-8'))
        mine = {k: v for k, v in words.items() if k.startswith(('setup.', 'chrome.mycode', 'invite.factor.later'))}
        self.assertGreater(len(mine), 30, 'the Setup page speaks through the catalog')
        self.assertEqual({k: v for k, v in mine.items() if PRODUCT.search(v)}, {})
        code = re.sub(r'/\*.*?\*/|//[^\n]*', '', (STATIC / 'setupview.js').read_text(encoding='utf-8'), flags=re.S)
        self.assertIsNone(PRODUCT.search(code))


# ── a browser trusts the authority ──────────────────────────────────
NAME = 'sf.setupwiz.test'


class _Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'<!doctype html><title>ok</title><p id="ok">served</p>'
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _leaf_outside(ca_pem: bytes, ca_key_pem: bytes, name: str) -> tuple[bytes, bytes]:
    """A certificate the authority's key signs for a name webca.sign_leaf would refuse: what a stolen key could try."""
    ca = x509.load_pem_x509_certificate(ca_pem)
    ca_key = serialization.load_pem_private_key(ca_key_pem, None)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])).issuer_name(ca.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


@unittest.skipUnless(sync_playwright and shutil.which('certutil'), 'needs playwright and certutil (NSS tools) to make a trust root for Chromium')
class BrowserTrustsTheAuthority(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix='sfcatrust-'))
        cls.ca, cls.ca_key = webca.make_authority([NAME], [], 'Lab web')
        (cls.tmp / 'ca.pem').write_bytes(cls.ca)
        cls.servers = []
        leaf, key = webca.sign_leaf(cls.ca, cls.ca_key, [NAME], [])
        cls.port = cls.serve('leaf', leaf, key)
        cls.outside = cls.serve('outside', *_leaf_outside(cls.ca, cls.ca_key, 'other.example'))
        cls.below = cls.serve('below', *_leaf_outside(cls.ca, cls.ca_key, f'www.{NAME}'))
        cls.control = cls.serve('control', *_leaf_outside(cls.ca, cls.ca_key, NAME))      # the same builder, for the name it covers
        cls.pw = sync_playwright().start()

    @classmethod
    def serve(cls, label, cert: bytes, key: bytes) -> int:
        (cls.tmp / f'{label}.pem').write_bytes(cert)
        (cls.tmp / f'{label}.key').write_bytes(key)
        httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Page)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cls.tmp / f'{label}.pem', cls.tmp / f'{label}.key')
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        cls.servers.append(httpd)
        return httpd.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.pw.stop()
        for s in cls.servers:
            s.shutdown()
        shutil.rmtree(cls.tmp, True)

    def chromium(self, trusted: bool):
        """Chromium with a HOME of its own: its NSS database ($HOME/.pki/nssdb) empty, or with the authority as a trust root for web
        servers. The names resolve to this machine (--host-resolver-rules), so the certificate is checked for the name it was made for."""
        home = Path(tempfile.mkdtemp(prefix='home-', dir=self.tmp))
        db = home / '.pki' / 'nssdb'
        db.mkdir(parents=True)
        subprocess.run(['certutil', '-N', '-d', f'sql:{db}', '--empty-password'], check=True, capture_output=True)
        if trusted:
            subprocess.run(['certutil', '-A', '-d', f'sql:{db}', '-n', 'web authority', '-t', 'C,,', '-i', str(self.tmp / 'ca.pem')],
                           check=True, capture_output=True)
        rules = f'MAP {NAME} 127.0.0.1, MAP www.{NAME} 127.0.0.1, MAP other.example 127.0.0.1'
        browser = self.pw.chromium.launch(args=[f'--host-resolver-rules={rules}'], env={**os.environ, 'HOME': str(home)})
        self.addCleanup(browser.close)
        return browser.new_page()

    def load(self, page, url) -> str:
        try:
            r = page.goto(url)
        except Exception as exc:
            return str(exc).splitlines()[0]
        return f'{r.status} {page.text_content("#ok")}'

    def test_the_page_loads_with_no_certificate_error_once_the_authority_is_trusted(self):
        url = f'https://{NAME}:{self.port}/'
        self.assertIn('ERR_CERT_AUTHORITY_INVALID', self.load(self.chromium(trusted=False), url), 'not trusted before it is installed')
        page = self.chromium(trusted=True)
        self.assertEqual(self.load(page, url), '200 served')

    def test_the_same_key_vouches_for_nothing_else(self):
        """Refused for its name alone: the certificate made the same way for the name the authority covers loads, the one for a name
        outside it and the one under it do not. Chromium's verifier reports a name-constraint violation as ERR_CERT_INVALID (its
        CERT_STATUS_INVALID: the chain is found and built, a constraint fails), not as an unknown authority, which a chain it cannot build
        would give."""
        page = self.chromium(trusted=True)
        self.assertEqual(self.load(page, f'https://{NAME}:{self.control}/'), '200 served', 'the control: the builder makes a good certificate')
        for host, port in (('other.example', self.outside), (f'www.{NAME}', self.below)):
            with self.subTest(host=host):
                got = self.load(page, f'https://{host}:{port}/')
                self.assertRegex(got, r'net::ERR_CERT_INVALID\b', f'{host}: {got}')

if __name__ == '__main__':
    unittest.main()
