"""White label (decided 2026-12-12): once installed, the web UI carries no product name. An admin may give the install a display name, a
logo and a favicon (branding.py), and every page shows those; with no name set there is no placeholder and no brand slot at all.

The scan below reads every file the browser is sent (static/, the string catalogs) for the product name, outside the few places a person
does not read it as a name: comments, and compound identifiers such as a CLI or program name, a path, an env var or a file name. Each
other exception is listed with its reason in EXCEPTIONS."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

from storageforge_index import branding, permissions, server, users
from storageforge_index.db import Database
from signin import sign_in

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / 'storageforge_index' / 'static'
PW = 'a long enough password'
VENDORED = {'xterm.js', 'addon-fit.js', 'xterm.css', 'xterm-LICENSE.txt'}     # third-party code, shipped as its authors wrote it

# The product name, case-insensitive, as a word of its own. A compound joined by - _ . / @ ! : (storageforge-index, STORAGEFORGE_UPDATE_URL,
# /run/storageforge/, storageforge_index, storageforge@pve!storageforge, storageforge/v1) is an identifier a person types or a machine
# reads, not a name shown to them: the CLI, program, account, path and env names keep the product's name by the owner's decision.
JOIN = r'[-_./@!:\w]'
WORD = re.compile(rf'(?<!{JOIN})storageforge(?!{JOIN})', re.I)
# A capitalised StorageForge is the name as prose, even next to punctuation ("StorageForge's", "StorageForge.").
PROSE = re.compile(r'StorageForge(?![-_/@!\w]|\.[a-z])')
# The edge's names (SF Edge, alias SFProxy) are product names too, as words of their own: sfedge-like identifiers stay.
EDGE = re.compile(rf'(?<!{JOIN})sf[ -]?(?:edge|proxy)(?!{JOIN})', re.I)

# (file, the exact text around it, why it stays). Each must still be found, so a stale entry fails too.
EXCEPTIONS = (
    ('workloads.js', "w.managed.by === 'StorageForge'", 'compares a value the server sends (wlmanaged.py MANAGER), never shown'),
    ('toolboxview.js', "st.install.managed_by === 'storageforge'", 'compares a value the server sends (toolbox installs), never shown'),
)


def strip_comments(text: str, kind: str) -> str:
    """The text with its comments blanked out (newlines kept, so line numbers hold). Strings, template literals and regex literals are
    kept as they are, so a // inside a URL is not a comment."""
    if kind == 'html':
        return re.sub(r'<!--.*?-->', lambda m: re.sub(r'[^\n]', ' ', m[0]), text, flags=re.S)
    if kind == 'json':
        return text
    out, i, n = [], 0, len(text)
    prev = ''                                     # the last character of code, to tell a regex literal from a division
    while i < n:
        c, nxt = text[i], text[i + 1] if i + 1 < n else ''
        if c == '/' and nxt == '*':
            j = text.find('*/', i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r'[^\n]', ' ', text[i:j]))
            i = j
            continue
        if kind == 'js' and c == '/' and nxt == '/':
            j = text.find('\n', i)
            j = n if j < 0 else j
            out.append(' ' * (j - i))
            i = j
            continue
        if c in '\'"`' or (kind == 'js' and c == '/' and (not prev or prev in '(,=:[!&|?{};+-*%<>~^')):
            j = i + 1
            while j < n and text[j] != c:
                if text[j] == '\\':
                    j += 1
                elif c != '`' and text[j] == '\n':
                    break
                j += 1
            out.append(text[i:j + 1])
            prev = c
            i = j + 1
            continue
        out.append(c)
        if not c.isspace():
            prev = c
        i += 1
    return ''.join(out)


def scanned_files():
    for p in sorted(STATIC.rglob('*')):
        if p.is_file() and p.name not in VENDORED and p.suffix in ('.js', '.html', '.css', '.json', '.svg', '.txt', '.webmanifest'):
            yield p


def kind_of(p: Path) -> str:
    return {'.html': 'html', '.svg': 'html', '.json': 'json', '.css': 'css'}.get(p.suffix, 'js')


def findings():
    """(file, line, text) for every place the product name shows outside a comment or an identifier, and the exceptions that were used."""
    found, used = [], set()
    for p in scanned_files():
        raw = p.read_text(encoding='utf-8')
        code = strip_comments(raw, kind_of(p))
        for lineno, line in enumerate(code.splitlines(), 1):
            for rx in (WORD, PROSE, EDGE):
                for m in rx.finditer(line):
                    hit = [e for e in EXCEPTIONS if e[0] == p.name and e[1] in line]
                    if hit:
                        used.update(e[1] for e in hit)
                        continue
                    found.append((p.relative_to(STATIC).as_posix(), lineno, line.strip()[:160]))
    return sorted(set(found)), used


class StaticHasNoProductName(unittest.TestCase):
    def test_no_product_name_in_what_the_browser_is_sent(self):
        found, _ = findings()
        self.assertEqual(found, [], 'the UI is white label: say "this server", "the controller", "the storage network" or "the app"')

    def test_every_exception_is_still_needed(self):
        _, used = findings()
        self.assertEqual({e[1] for e in EXCEPTIONS} - used, set(), 'this exception matches nothing now: take it out')

    def test_the_catalogs_have_no_product_name(self):
        for p in (STATIC / 'locales').glob('*.json'):
            for key, value in json.loads(p.read_text(encoding='utf-8')).items():
                self.assertNotRegex(json.dumps(value), re.compile('storageforge', re.I), f'{p.name}: {key}')

    def test_the_scanner_sees_what_it_should(self):
        """Otherwise the scan could pass by seeing nothing."""
        js = "// StorageForge here is a comment\nconst a = 'Made by StorageForge.'; /* StorageForge */ run('storageforge-index scan');\n" \
             "const u = 'https://x/y'; const b = \"StorageForge's own\"; const r = /a\\/b/; const c = `in ${x} StorageForge`;"
        code = strip_comments(js, 'js')
        hits = [m[0] for line in code.splitlines() for rx in (WORD, PROSE) for m in rx.finditer(line)]
        self.assertEqual(len(hits), 5, hits)                 # three prose uses (one only by PROSE); not the comments or the CLI name
        self.assertEqual(strip_comments('<p>x</p><!-- StorageForge -->', 'html').count('StorageForge'), 0)
        for ident in ('storageforge-index', 'STORAGEFORGE_UPDATE_URL', '/run/storageforge/x', 'storageforge_index', 'storageforge/v1',
                      'storageforge@pve!storageforge', '.storageforge-trash'):
            self.assertIsNone(WORD.search(ident), ident)
            self.assertIsNone(PROSE.search(ident), ident)
        for prose in ('About StorageForge', 'StorageForge.', 'StorageForge\'s file', 'Search · StorageForge', 'StorageForge: down'):
            self.assertTrue(WORD.search(prose) or PROSE.search(prose), prose)
        for prose in ('for SF Edge only', 'SF-Edge', 'the SFProxy page', 'sf edge'):
            self.assertTrue(EDGE.search(prose), prose)
        for ident in ('sfedge0', 'storageforge-edgeexit', '/api/edge', 'sf-edge-site', 'edge.connection'):
            self.assertIsNone(EDGE.search(ident), ident)

    def test_the_favicon_is_a_plain_shape(self):
        svg = (STATIC / 'favicon.svg').read_text(encoding='utf-8')
        self.assertEqual(re.findall(r'<(\w+)', svg), ['svg', 'rect'], 'a neutral icon: one plain shape, no product mark')


def png(w=16, h=16) -> bytes:
    import struct
    import zlib
    ihdr = struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)
    chunk = lambda t, d: struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d))     # noqa: E731
    return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr) + chunk(b'IDAT', zlib.compress(b'\x00' * (w * 3 + 1) * h)) + chunk(b'IEND', b'')


def b64(data: bytes | str) -> str:
    return base64.b64encode(data.encode() if isinstance(data, str) else data).decode()


EVIL = ('<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 10 10" onload="alert(1)">'
        '<script>alert(2)</script><style>@import url(https://x/y.css)</style>'
        '<foreignObject><div xmlns="http://www.w3.org/1999/xhtml">hi</div></foreignObject>'
        '<a href="javascript:alert(3)"><rect width="5" height="5"/></a>'
        '<image href="https://x/track.png"/><use xlink:href="https://x/sprite.svg#a"/><use href="#ok"/>'
        '<rect id="ok" width="10" height="10" fill="url(https://x/p)" stroke="url(#g)" style="fill:red" onclick="x()"/>'
        '<set attributeName="href" to="javascript:alert(4)"/><animate attributeName="x"/>'
        '<linearGradient id="g"><stop offset="0" stop-color="#fff"/></linearGradient>'
        '<circle cx="5" cy="5" r="2" fill="#123"/></svg>')


class SvgAndPng(unittest.TestCase):
    def test_an_svg_keeps_its_shapes_and_loses_everything_that_could_act(self):
        out = branding.sanitize_svg(EVIL.encode()).decode()
        for bad in ('script', 'alert', 'onload', 'onclick', 'style', 'foreignObject', 'javascript', 'https://', '<a ', '<image', '<set', '<animate', 'import'):
            self.assertNotIn(bad, out, bad)
        for good in ('<circle', 'r="2"', 'fill="#123"', 'stroke="url(#g)"', 'href="#ok"', '<linearGradient', 'stop-color="#fff"', 'viewBox="0 0 10 10"'):
            self.assertIn(good, out, good)
        self.assertEqual(out.count('<use'), 2)                 # both kept, the one that pointed outside without its link
        self.assertNotIn('fill="url(', out)

    def test_entities_and_doctypes_are_refused(self):
        bomb = '<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY a "aaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]><svg xmlns="http://www.w3.org/2000/svg">&b;</svg>'
        with self.assertRaisesRegex(ValueError, 'DOCTYPE'):
            branding.sanitize_svg(bomb.encode())
        with self.assertRaisesRegex(ValueError, 'not an SVG'):
            branding.sanitize_svg(b'<html xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script></html>')
        with self.assertRaisesRegex(ValueError, 'could not be read'):
            branding.sanitize_svg(b'<svg xmlns="http://www.w3.org/2000/svg"><g></svg>')

    def test_images_are_checked_and_size_limited(self):
        self.assertEqual(branding.png_size(png(20, 10)), (20, 10))
        got = branding.clean_image('logo', {'type': 'image/png', 'data': b64(png())})
        self.assertEqual(base64.b64decode(got['data']), png())
        with self.assertRaisesRegex(ValueError, 'not a PNG'):
            branding.clean_image('logo', {'type': 'image/png', 'data': b64('<svg/>')})
        with self.assertRaisesRegex(ValueError, 'SVG or PNG'):
            branding.clean_image('logo', {'type': 'text/html', 'data': b64('<p>')})
        with self.assertRaisesRegex(ValueError, 'at most 64 KiB'):
            branding.clean_image('favicon', {'type': 'image/png', 'data': b64(png() + b'\0' * (64 << 10))})
        with self.assertRaisesRegex(ValueError, 'at most 4096'):
            branding.png_size(png(5000, 1))
        with self.assertRaisesRegex(ValueError, 'base64'):
            branding.clean_image('logo', {'type': 'image/png', 'data': '***'})

    def test_names(self):
        self.assertEqual(branding.clean_name('  Acme   Lab '), 'Acme Lab')
        self.assertIsNone(branding.clean_name('   '))
        with self.assertRaisesRegex(ValueError, '64'):
            branding.clean_name('x' * 65)


PAGES = ('/', '/planner', '/manage', '/security', '/logs', '/datacenter', '/workloads', '/admin', '/search', '/console?host=x')
TITLES = {'/': 'Topology', '/planner': 'Planner', '/manage': 'Network', '/security': 'Security Center', '/logs': 'Host Logs',
          '/datacenter': 'Datacenter', '/workloads': 'Workloads', '/admin': 'Admin &amp; Vault', '/search': 'Search', '/console?host=x': 'Console',
          '/login': 'Break-glass sign-in'}


class Branding(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Database(f'sqlite:///{self.tmp.name}/idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        users.create(self.conn, 'root', PW, 'admin')
        self.web = server.create_app(server.App(self.db), 's' * 48)
        # the one page of its own a browser sees before signing in: break-glass (the sign-in itself is the sign-in service's portal)
        self.bg = server.create_app(server.App(self.db), 'b' * 48, breakglass_mode=True)

    def client(self, name='root', role=None):
        if role:
            users.create(self.conn, name, PW, role)
        c = self.web.test_client()
        self.assertEqual(sign_in(c, name).status_code, 200)
        return c

    def title(self, html: str) -> str:
        return re.search(r'<title[^>]*>(.*?)</title>', html, re.S)[1]

    def test_with_no_name_there_is_no_brand_and_the_title_is_the_page(self):
        anon, c = self.web.test_client(), self.client()
        for path in ('/login',):
            html = self.bg.test_client().get(path).get_data(as_text=True)
            self.assertEqual(self.title(html), TITLES[path])
            self.assertNotIn('class="brand"', html)
            self.assertNotIn('sf:brand', html)
            self.assertNotIn('sf-brand', html)
            self.assertNotRegex(html, re.compile('storageforge', re.I))
            self.assertIn('href="/favicon.svg"', html)
        for path in PAGES:
            r = c.get(path)
            self.assertEqual(r.status_code, 200, path)
            html = r.get_data(as_text=True)
            self.assertEqual(self.title(html), TITLES[path], path)
            self.assertNotIn('name="sf-brand', html, path)
            self.assertEqual(r.headers['Cache-Control'], 'no-store')
        self.assertEqual(anon.get('/api/branding').get_json(), {'name': None, 'logo': None, 'favicon': None, 'logo_type': None, 'favicon_type': None})

    def test_a_name_logo_and_icon_show_everywhere(self):
        c = self.client()
        r = c.put('/api/settings/branding', json={'name': 'Acme <Lab>', 'logo': {'type': 'image/svg+xml', 'data': b64(EVIL)},
                                                  'favicon': {'type': 'image/png', 'data': b64(png())}})
        self.assertEqual(r.status_code, 200, r.get_json())
        pub = r.get_json()
        self.assertEqual(pub['name'], 'Acme <Lab>')
        self.assertRegex(pub['logo'], r'^/branding/logo\?v=[0-9a-f]{16}$')
        anon = self.web.test_client()
        self.assertEqual(anon.get('/api/branding').get_json(), pub)            # the sign-in page may read it, and only this
        login = self.bg.test_client().get('/login').get_data(as_text=True)
        self.assertEqual(self.title(login), 'Break-glass sign-in · Acme &lt;Lab&gt;')
        self.assertIn(f'<div class="brand"><img class="brand-logo" src="{pub["logo"]}" alt=""><b>Acme &lt;Lab&gt;</b></div>', login)
        self.assertIn(f'<link rel="icon" href="{pub["favicon"]}" type="image/png">', login)
        for path in PAGES:
            html = c.get(path).get_data(as_text=True)
            self.assertEqual(self.title(html), f'{TITLES[path]} · Acme &lt;Lab&gt;', path)
            self.assertIn('<meta name="sf-brand" content="Acme &lt;Lab&gt;">', html)
            self.assertIn(f'<meta name="sf-brand-logo" content="{pub["logo"]}">', html)
        # the logo as served: cleaned, typed, and inert even opened on its own
        logo = anon.get(pub['logo'])
        self.assertEqual(logo.status_code, 200)
        self.assertEqual(logo.mimetype, 'image/svg+xml')
        self.assertNotIn(b'script', logo.data)
        self.assertIn('sandbox', logo.headers['Content-Security-Policy'])
        self.assertIn("default-src 'none'", logo.headers['Content-Security-Policy'])
        self.assertEqual(logo.headers['X-Content-Type-Options'], 'nosniff')
        self.assertEqual(anon.get('/branding/favicon').data, png())
        # cleared again: the name, the logo and the icon are gone, and so is the slot
        self.assertEqual(c.put('/api/settings/branding', json={'name': '', 'logo': None, 'favicon': None}).status_code, 200)
        html = self.bg.test_client().get('/login').get_data(as_text=True)
        self.assertEqual(self.title(html), 'Break-glass sign-in')
        self.assertNotIn('class="brand"', html)
        self.assertEqual(anon.get('/branding/logo').status_code, 404)

    def test_a_field_left_out_is_kept(self):
        c = self.client()
        c.put('/api/settings/branding', json={'name': 'Lab', 'logo': {'type': 'image/png', 'data': b64(png())}})
        self.assertEqual(c.put('/api/settings/branding', json={'name': 'Lab 2'}).get_json()['name'], 'Lab 2')
        self.assertIsNotNone(branding.get(self.conn)['logo'])
        self.assertEqual(c.put('/api/settings/branding', json={'colour': 'red'}).status_code, 400)

    def test_only_settings_managers_change_it_and_every_change_is_audited(self):
        self.assertEqual(permissions.required('PUT', '/api/settings/branding'), 'settings.manage')
        self.assertIsNone(permissions.required('GET', '/api/branding'))
        self.assertIsNone(permissions.required('GET', '/api/licences'))
        for role in ('search', 'viewer', 'operator'):
            r = self.client(f'u_{role}', role).put('/api/settings/branding', json={'name': 'Mine'})
            self.assertEqual(r.status_code, 403, role)
        self.assertEqual(self.web.test_client().put('/api/settings/branding', json={'name': 'Mine'}).status_code, 401)
        self.assertIsNone(branding.name(self.conn))
        c = self.client()
        self.assertEqual(c.put('/api/settings/branding', json={'name': 'x' * 65}).status_code, 400)
        self.assertEqual(c.put('/api/settings/branding', json={'name': 'Lab'}).status_code, 200)
        rows = self.conn.all("SELECT action, outcome FROM audit_log WHERE action = 'settings.branding' ORDER BY audit_id")
        self.assertEqual([tuple(r) for r in rows], [('settings.branding', 'denied'), ('settings.branding', 'ok')])

    def test_a_logo_may_be_larger_than_other_bodies_but_not_without_limit(self):
        c = self.client()
        big = {'type': 'image/png', 'data': b64(png() + b'\0' * (200 << 10))}
        self.assertEqual(c.put('/api/settings/branding', json={'logo': big}).status_code, 200)
        huge = {'type': 'image/png', 'data': 'A' * (branding.MAX_BODY + 10)}
        self.assertEqual(c.put('/api/settings/branding', json={'logo': huge}).status_code, 413)
        self.assertEqual(c.put('/api/planner/offsite', data='x' * 8000, content_type='application/json').status_code, 413)   # others keep 4 KiB

    def test_alerts_carry_the_name_and_no_product_name(self):
        from unittest import mock

        from storageforge_index import alerts
        sent = []
        with mock.patch.object(alerts, '_post', lambda url, data, h: sent.append((url, data, h))):
            cfg = {'webhook': {'url': 'https://hooks.example/x'}, 'sms': {'url': 'https://sms.example/x', 'to_number': '+1'},
                   'pagerduty': {'routing_key': 'k'}}
            alerts.send(cfg, 'Disk failing', 'sdb', 'crit', {'ref': 'nas'}, 'Acme Lab')
            alerts.send(cfg, 'Disk failing', 'sdb', 'crit', {'ref': 'nas'})
        bodies = [json.loads(d) for _u, d, _h in sent]
        self.assertEqual(bodies[0]['payload']['summary'], 'Disk failing · Acme Lab')
        self.assertEqual(bodies[0]['payload']['source'], 'Acme Lab')
        self.assertEqual(bodies[1]['title'], 'Disk failing · Acme Lab')
        self.assertEqual(bodies[3]['payload']['summary'], 'Disk failing')
        self.assertEqual(bodies[5]['from'], 'Alerts')
        for b in bodies[3:]:
            self.assertNotIn('StorageForge', json.dumps(b))

    def test_the_licences_are_shown_without_the_product_name(self):
        c = self.client('v', 'viewer')
        got = c.get('/api/licences').get_json()
        self.assertIn('Apache License', got['licence'])
        self.assertIn('Version 2.0', got['licence'])
        self.assertIn('xterm.js', got['third_party'])
        self.assertNotRegex(got['third_party'], re.compile('storageforge', re.I))
        self.assertNotRegex(got['licence'], re.compile('storageforge', re.I))
        self.assertEqual(self.web.test_client().get('/api/licences').status_code, 401)

    def test_the_sign_in_portal_carries_no_product_name(self):
        """The portal is Authelia's: its logo and icon are the operator's (test_authelia.Portal), its configuration names no product, and
        its text and web app manifest come through the app with Authelia's name taken out (authelia.portal_text), since Authelia refuses
        a translation of its own that leaves the name out. The proxy must send them there."""
        import os
        from unittest import mock
        from storageforge_index import authelia, identity
        where = Path(self.tmp.name) / 'authelia'
        with mock.patch.dict(os.environ, {'STORAGEFORGE_AUTHELIA_DIR': str(where)}):
            os.environ.pop('STORAGEFORGE_AUTHELIA_TLS_DIR', None)
            authelia.write(where, 'lab.example.org', 8443, identity.DEFAULT_GROUPS)
            import yaml
            cfg = yaml.safe_load((where / 'configuration.yml').read_text())
            self.assertNotRegex(json.dumps(cfg), re.compile('storageforge', re.I))
            # what an authenticator app and a browser's security-key prompt show (the portal's path, /authelia/, is a path, as JOIN has it)
            self.assertEqual((cfg['totp']['issuer'], cfg['webauthn']['display_name']), ('lab.example.org', 'lab.example.org'))
            nginx = re.sub(r'#[^\n]*', '', (ROOT / 'docker' / 'nginx-signin.conf').read_text())     # the sign-in servers' locations
            self.assertRegex(nginx, r'location ~ \^/authelia/locales/[^{]+\{\s*set \$app http://storageforge:8080/sign-in/locales/')
            self.assertRegex(nginx, r'location = /authelia/manifest.json \{\s*set \$app http://storageforge:8080/sign-in/manifest.json;')
            authelia._portal_cache.clear()
            self.addCleanup(authelia._portal_cache.clear)
            self.web.config['SF_AUTHELIA_SEND'] = lambda *a: (200, {'Powered by {{authelia}}': 'Powered by {{authelia}}',
                                                                    'Login - {{authelia}}': 'Login - {{authelia}}', 'x': 'Authelia'}, [])
            c = self.web.test_client()
            for path in ('/sign-in/locales/en/portal.json', '/sign-in/manifest.json'):
                r = c.get(path)
                self.assertEqual(r.status_code, 200, path)
                shown = json.dumps(list(r.get_json().values()))
                self.assertNotRegex(shown, re.compile('authelia|storageforge', re.I), path)

    def test_the_packaged_notices_are_the_repository_s(self):
        """The package carries its own copy, since an installed wheel or image has no repository around it: keep them the same."""
        repo = ROOT.parent
        for name in ('LICENSE', 'THIRD_PARTY_NOTICES.md'):
            self.assertEqual((branding.NOTICES / name).read_text(encoding='utf-8'), (repo / name).read_text(encoding='utf-8'),
                             f'copy {name} into storageforge_index/notices/')
