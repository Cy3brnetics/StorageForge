"""White-label (the owner's decision of 2026-12-12): what a browser can see of the edge controller, its proxy and its sign-in portal
names no product, and shows the operator's name and logo only when they are set; with none, no brand slot at all."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from storageforge_edge import brand

from edgefake import Edge

ROOT = Path(__file__).resolve().parent.parent
PRODUCT = re.compile(r'storage\s*-?\s*forge|sf\s*-?\s*edge|sf\s*-?\s*proxy|sfedge', re.I)
SEEN = [ROOT / 'storageforge_edge' / 'static', ROOT / 'docker' / 'edge' / 'errors', ROOT / 'docker' / 'edge' / 'nginx.conf']


def hits(text: str) -> list[str]:
    return [m.group(0) for m in PRODUCT.finditer(text)]


class NoProductName(unittest.TestCase):
    def test_the_page_the_proxy_and_its_error_pages_name_no_product(self):
        files = [f for p in SEEN for f in ([p] if p.is_file() else sorted(p.rglob('*'))) if f.is_file()]
        self.assertGreater(len(files), 6)
        for f in files:
            self.assertEqual(hits(f.read_text()), [], f.relative_to(ROOT))
        self.assertTrue(hits('StorageForge SF-Edge sfproxy'), 'the pattern finds them')

    def test_nor_does_anything_the_controller_serves_or_the_sign_in_service_is_given(self):
        e = Edge()
        self.addCleanup(e.close)
        b = e.browser('alice', 'admin')
        # with nodes on the edge network, so its page and the plans, audit and crypto inventory that name it have something to say
        e.join('exit1', 'exit')
        e.join('exit2', 'exit')
        e.join('site1', 'site')
        b.post('/api/plans', {'kind': 'exit-endpoint', 'params': {'name': 'exit1', 'endpoint': '203.0.113.7'}})
        # and a site with a target, for the Sites page (phase 3)
        from storageforge_edge import plans
        with e.ctl.connect() as conn:
            for kind, params in (('resource-add', {'name': 'files', 'domain': 'files.example.org'}), ('resource-exit', {'name': 'files', 'exits': ['exit1', {'exit': 'exit2', 'role': 'standby'}]}),
                                 ('site-add', {'name': 'site1', 'allowed': ['192.168.1.10:443']}),
                                 ('target-add', {'resource': 'files', 'site': 'site1', 'address': '192.168.1.10', 'port': 443})):
                plans.apply(e.ctl, conn, plans.make(e.ctl, conn, kind, params, 'authelia:alice', ('change',))['id'], 'authelia:alice', ('change',))
        b.post('/api/plans', {'kind': 'site-add', 'params': {'name': 'site2', 'allowed': '10.0.0.5:22'}})
        # domains (edge-dns): one kept by hand, one internal, records, a key for the PowerDNS-compatible API, and plans waiting
        with e.ctl.connect() as conn:
            for kind, params, perm in (('domain-add', {'name': 'example.org', 'hosting': 'manual', 'wildcard': True}, 'settings'),
                                       ('domain-add', {'name': 'home.example.org', 'kind': 'internal'}, 'settings'),
                                       ('records-set', {'zone': 'example.org', 'set': [{'name': 'www', 'type': 'A', 'values': ['203.0.113.7']}]}, 'change'),
                                       ('dnskey-add', {'name': 'pve', 'scopes': [{'zone': 'example.org', 'names': ['*.vm'], 'types': ['A']}]}, 'settings')):
                plans.apply(e.ctl, conn, plans.make(e.ctl, conn, kind, params, 'authelia:alice', (perm,))['id'], 'authelia:alice', (perm,))
        b.post('/api/plans', {'kind': 'domain-add', 'params': {'name': 'example.net', 'hosting': 'manual'}})
        # several exits: a drain waiting, and health that moved the records (the Exits page, the audit and the alerts)
        b.post('/api/plans', {'kind': 'exit-drain', 'params': {'exit': 'exit2', 'drain': True}})
        from storageforge_edge import exithealth
        exithealth.tick(e.ctl, 1_900_000_000)
        exithealth.tick(e.ctl, 1_900_000_100)
        with e.ctl.connect() as conn:
            from storageforge_edge import monitor
            self.assertTrue({'exit-unhealthy', 'exits-all-down'} <= {a['kind'] for a in monitor.listing(conn)}, 'their texts are checked too')
        # phase 5: an alert open (a node that never pulled), for the Monitoring page, and what it sends
        from storageforge_edge import monitor
        sent = []
        with e.ctl.connect() as conn:
            plans.apply(e.ctl, conn, plans.make(e.ctl, conn, 'alerts-set', {'webhook': 'https://hooks.example.net/x'}, 'authelia:alice',
                                                ('settings',))['id'], 'authelia:alice', ('settings',))
            monitor.sync(e.ctl, conn, send=lambda *a: sent.append(a))
        self.assertTrue(sent)
        self.assertEqual(hits(json.dumps(sent)), [], 'an alert names no product')
        for path in ('/', '/edge.js', '/shell.js', '/edge.css', '/shell.css', '/licences', '/brand.json', '/api/settings', '/api/whoami', '/nope', '/api/net', '/api/net/paths',
                     '/api/crypto', '/api/plans', '/api/audit', '/api/overview', '/api/sites', '/api/resources', '/api/tokens',
                     '/api/monitor', '/api/monitor/files', '/api/visitors', '/api/alerts', '/worldmap.json', '/api/domains',
                     '/api/domains/example.org', '/api/domains/example.org/export', '/api/domains/home.example.org', '/api/exits'):
            resp = b.get(path)
            self.assertEqual(hits(resp.get_data(as_text=True)), [], path)
            self.assertEqual(hits(' '.join(f'{k}: {v}' for k, v in resp.headers.items())), [], path)
        for f in e.ctl.authelia_dir.rglob('*'):
            if f.is_file() and f.suffix in ('.yml', ''):
                self.assertEqual(hits(f.read_text(errors='replace')), [], f.name)
        cert = e.ctl.tls_dir / 'tls.crt'
        out = subprocess.run(['openssl', 'x509', '-noout', '-subject', '-in', str(cert)], capture_output=True, text=True)
        if out.returncode == 0:
            self.assertEqual(hits(out.stdout), [], out.stdout)


class TwoStates(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.b = self.e.browser('alice', 'admin')

    def test_with_nothing_set_there_is_no_name_no_logo_and_a_transparent_portal(self):
        self.assertEqual(self.b.get('/brand.json').get_json(), {'display_name': '', 'logo': False, 'favicon': False})
        self.assertEqual(self.b.get('/brand/logo').status_code, 404)
        page = self.b.get('/').get_data(as_text=True)
        self.assertIn('<title>Overview</title>', page)
        self.assertRegex(page, r'<div id="brand" class="brand" hidden>')
        fav = self.b.get('/favicon.ico').data
        self.assertTrue(fav.startswith(brand.ICO_MAGIC))
        assets = self.e.ctl.authelia_dir / 'assets'
        self.assertEqual((assets / 'logo.png').read_bytes(), brand.transparent_png(1))
        self.assertTrue((assets / 'favicon.ico').read_bytes().startswith(brand.ICO_MAGIC))
        self.assertIn('issuer: edge.example.net', (self.e.ctl.authelia_dir / 'configuration.yml').read_text())

    def test_once_set_the_name_and_logo_are_served(self):
        logo = brand.transparent_png(8)
        with self.e.ctl.connect() as conn:
            brand.set_(conn, 'Acme Gate', logo, None)
            self.e.ctl.after_brand(conn)
        self.assertEqual(self.b.get('/brand.json').get_json(), {'display_name': 'Acme Gate', 'logo': True, 'favicon': False})
        self.assertEqual(self.b.get('/brand/logo').data, logo)
        self.assertEqual((self.e.ctl.authelia_dir / 'assets' / 'logo.png').read_bytes(), logo)
        cfg = (self.e.ctl.authelia_dir / 'configuration.yml').read_text()
        self.assertIn('issuer: Acme Gate', cfg)
        self.assertIn('display_name: Acme Gate', cfg)

    def test_bad_images_and_names_are_refused(self):
        for args in (('x' * 61, None, None), ('a\nb', None, None), (None, b'GIF89a', None), (None, None, b'\x00' * 10),
                     (None, b'\x89PNG\r\n\x1a\n' + b'\x00' * brand.MAX_IMAGE, None)):
            with self.e.ctl.connect() as conn, self.assertRaises(brand.BrandError, msg=args):
                brand.set_(conn, *args)


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class ThePageInBothStates(unittest.TestCase):
    """edge.js run by node against a stand-in for the DOM: the brand slot, the logo and the tab title, with and without a brand."""

    SCRIPT = r'''
const els = {};
function fake(sel) {
  if (!els[sel]) els[sel] = { sel, hidden: sel === '#brand', textContent: '', className: '', value: '', href: '', dataset: {}, children: [],
    attrs: {}, style: {}, elements: new Proxy({}, { get: () => ({ value: '' }) }), classList: { toggle() {} },
    addEventListener() {}, setAttribute(k, v) { this.attrs[k] = v; }, removeAttribute(k) { delete this.attrs[k]; },
    replaceChildren() {}, append() {}, focus() {}, querySelector: (s) => fake(s), get src() { return this.attrs.src || ''; },
    set src(v) { this.attrs.src = v; } };
  return els[sel];
}
globalThis.document = { title: 'Nodes', querySelector: (s) => fake(s), querySelectorAll: () => [], createElement: () => fake('x' + Math.random()) };
globalThis.location = { hash: '', reload() {} };
globalThis.history = { replaceState() {} };
globalThis.Node = function () {};
const answers = JSON.parse(process.argv[2]);
globalThis.fetch = async (path) => {
  const key = Object.keys(answers).find((k) => path.startsWith(k));
  const body = key ? answers[key] : {};
  return { type: 'basic', ok: true, status: 200, json: async () => body };
};
require(process.argv[3]);
setTimeout(() => console.log(JSON.stringify({ title: document.title, slot: els['#brand'].hidden, name: els['#brandname'].textContent,
  nameHidden: els['#brandname'].hidden, logoHidden: els['#brandlogo'].hidden, logoSrc: els['#brandlogo'].src,
  bare: typeof window === 'undefined' && typeof localStorage === 'undefined' && typeof matchMedia === 'undefined' })), 50);
'''

    def run_page(self, brand_json):
        answers = {'/brand.json': brand_json, '/api/whoami': {'username': 'alice', 'role': 'admin', 'permissions': ['view'], 'sign_out': '/x'},
                   '/api/overview': {'nodes': [], 'bundles': [], 'audit': {'ok': True, 'entries': 1}, 'fingerprint': 'ab' * 32,
                                     'resources': 0, 'plans_waiting': 0}}
        with tempfile.TemporaryDirectory() as tmp:
            js = Path(tmp) / 'page.js'
            static = ROOT / 'storageforge_edge' / 'static'
            shell = static / 'shell.js'
            js.write_text((shell.read_text() + '\n' if shell.exists() else '') + (static / 'edge.js').read_text())
            runner = Path(tmp) / 'run.js'
            runner.write_text(self.SCRIPT)
            out = subprocess.run(['node', str(runner), json.dumps(answers), str(js)], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout.strip().splitlines()[-1])

    def test_the_page_boots_with_no_window_and_no_local_storage(self):
        # shell.js and edge.js must guard every browser-only global: node has no window, localStorage or matchMedia.
        seen = self.run_page({'display_name': '', 'logo': False, 'favicon': False})
        self.assertTrue(seen['bare'])
        self.assertEqual(seen['title'], 'Overview')

    def test_no_brand_no_slot_and_the_title_is_the_page_name(self):
        seen = self.run_page({'display_name': '', 'logo': False, 'favicon': False})
        self.assertEqual(seen['title'], 'Overview')
        self.assertTrue(seen['slot'])
        self.assertTrue(seen['logoHidden'])
        self.assertEqual(seen['logoSrc'], '')

    def test_a_brand_fills_the_slot_and_the_title(self):
        seen = self.run_page({'display_name': 'Acme Gate', 'logo': True, 'favicon': False})
        self.assertEqual(seen['title'], 'Overview · Acme Gate')
        self.assertFalse(seen['slot'])
        self.assertEqual((seen['name'], seen['nameHidden'], seen['logoHidden']), ('Acme Gate', False, False))
        self.assertTrue(seen['logoSrc'].startswith('/brand/logo'))
        logo_only = self.run_page({'display_name': '', 'logo': True, 'favicon': False})
        self.assertEqual((logo_only['title'], logo_only['slot'], logo_only['nameHidden']), ('Overview', False, True))


if __name__ == '__main__':
    unittest.main()
