"""Post-quantum networking (the pqnet package of the post-quantum wave): the proxy's TLS 1.3 with hybrid ML-KEM groups, proved
with the real openssl against the groups and suites parsed out of the configurations; which group a session and a host's report
used, believed only from the proxy; and WireGuard preshared keys for SFNet pairs, the controller's link and device peers, run
against stand-in wg, with the key looked for everywhere it must not be."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import json
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from signin import PROXY, sign_in, confirm

try:
    import dbfactory
    import test_sfcontroller
    import test_toolbox
except ImportError:      # run as tests.test_x from the project folder
    from tests import dbfactory, test_sfcontroller, test_toolbox
from storageforge_index import alerts, authelia, changes, inframeasure, pqtls, secretstore, security, server, sfcontroller, sfnet, sfnetwork, steps_infra, tbadapters, users, vault

ROOT = Path(__file__).resolve().parent.parent
DOCKER = ROOT / 'docker'
STATIC = ROOT / 'storageforge_index' / 'static'
SCRATCH = Path(os.environ.get('SF_TEST_SCRATCH') or tempfile.gettempdir())
PW = 'correct horse battery staple 9'
SECRET = 's' * 48


def free_port() -> int:
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def nginx_tls(name: str) -> dict:
    """The TLS directives of one proxy configuration, its include followed: the groups, the TLS 1.3 suites and the protocols."""
    text, seen = (DOCKER / name).read_text(), {name}
    while True:                     # every include, each once (nginx-http.conf includes the hops to the app and to the sign-in service)
        # /run/secrets/proxy_auth.conf, the line that sends the proxy's secret, is made at deploy (init-volumes.sh) and holds no TLS
        more = [i.strip() for i in re.findall(r'^\s*include\s+([^;]+);', text, re.M) if i.strip() not in seen and not i.strip().startswith('/run/')]
        if not more:
            break
        for inc in dict.fromkeys(more):
            seen.add(inc)
            text += '\n' + (DOCKER / inc).read_text()
    text = re.sub(r'#[^\n]*', '', text)
    text = re.sub(r'\bproxy_ssl_\w+[^;]*;', '', text)   # the proxy's own TLS client, to the sign-in service: not what it offers browsers

    def one(pattern):
        found = re.findall(pattern, text)
        if len(found) != 1:
            raise AssertionError(f'{name}: {pattern} is set {len(found)} times')
        return found[0].split()
    return {'groups': one(r'ssl_ecdh_curve\s+([^;]+);')[0], 'suites': one(r'ssl_conf_command\s+Ciphersuites\s+([^;]+);')[0],
            'protocols': one(r'ssl_protocols\s+([^;]+);'), 'ciphers': re.findall(r'\bssl_ciphers\s', text),
            'headers': dict(re.findall(r'proxy_set_header\s+(X-SF-TLS-[A-Za-z]+)\s+(\S+);', text))}


@unittest.skipUnless(shutil.which('openssl'), 'needs openssl')
class ProxyTls(unittest.TestCase):
    """openssl s_server with exactly the groups, suites and protocols of each configuration, and openssl s_client offering one
    group or one protocol at a time: what nginx would agree to, with the OpenSSL the strings were written for."""

    @classmethod
    def setUpClass(cls):
        version = subprocess.run(['openssl', 'version'], capture_output=True, text=True).stdout
        m = re.match(r'OpenSSL (\d+)\.(\d+)', version)
        if not m or (int(m[1]), int(m[2])) < (3, 5):
            raise unittest.SkipTest(f'needs OpenSSL 3.5 or later for the hybrid groups, not {version.strip()}')
        cls.dir = Path(tempfile.mkdtemp(prefix='pqnet-tls-'))
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
                        '-subj', '/CN=proxy-test', '-keyout', str(cls.dir / 'key.pem'), '-out', str(cls.dir / 'cert.pem')],
                       check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def serve(self, conf: dict) -> int:
        port = free_port()
        flags = {'TLSv1.3': '-tls1_3', 'TLSv1.2': '-tls1_2'}
        self.assertEqual(conf['protocols'], ['TLSv1.3'], 'TLS 1.3 only: TLS 1.2 cannot carry a hybrid group')
        p = subprocess.Popen(['openssl', 's_server', '-accept', f'127.0.0.1:{port}', '-cert', str(self.dir / 'cert.pem'), '-key', str(self.dir / 'key.pem'),
                              *[flags[x] for x in conf['protocols']], '-groups', conf['groups'], '-ciphersuites', conf['suites'], '-quiet'],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(lambda: (p.kill(), p.wait(), p.stderr.close()))
        for _ in range(100):
            if p.poll() is not None:
                self.fail(f'openssl s_server refused the configuration: {p.stderr.read().decode()}')
            try:
                socket.create_connection(('127.0.0.1', port), timeout=0.2).close()
                return port
            except OSError:
                time.sleep(0.05)
        self.fail('openssl s_server did not start')

    @staticmethod
    def negotiated(out: str) -> str | None:
        """The group s_client says it agreed on: a hybrid one by that name, a classical one as the peer's temporary key."""
        m = re.search(r'Negotiated TLS1\.3 group: (\S+)', out) or re.search(r'Peer Temp Key: (?:ECDH, )?([A-Za-z0-9]+),', out)
        return m[1] if m else None

    def connect(self, port: int, *args) -> tuple[int, str]:
        r = subprocess.run(['openssl', 's_client', '-connect', f'127.0.0.1:{port}', '-brief', *args], input='', capture_output=True, text=True, timeout=20)
        return r.returncode, r.stdout + r.stderr

    def test_the_default_prefers_hybrid_groups_and_keeps_classical_ones_for_old_and_fips_curl(self):
        conf = nginx_tls('nginx.conf')
        self.assertEqual([t.split(':') for t in conf['groups'].split('/')],
                         [['X25519MLKEM768', 'SecP384r1MLKEM1024', 'SecP256r1MLKEM768'], ['X25519', 'secp384r1', 'secp256r1']])
        port = self.serve(conf)
        for group, want in (('X25519MLKEM768', 'X25519MLKEM768'), ('SecP384r1MLKEM1024', 'SecP384r1MLKEM1024'),
                            ('SecP256r1MLKEM768', 'SecP256r1MLKEM768'), ('X25519', 'X25519'), ('secp384r1', 'secp384r1'),
                            ('secp256r1', 'prime256v1')):
            rc, out = self.connect(port, '-groups', group)
            self.assertEqual(rc, 0, out)
            self.assertEqual(self.negotiated(out), want, out)
            self.assertEqual(pqtls.describe(want, 'TLSv1.3')['kind'], 'post-quantum' if 'MLKEM' in group else 'classical', 'and recorded as such')
        # as browsers, Go and OpenSSL 3.5 clients offer them: the hybrid group first, X25519 after it
        rc, out = self.connect(port, '-groups', 'X25519MLKEM768:X25519')
        self.assertEqual(self.negotiated(out), 'X25519MLKEM768', 'a client offering both gets the hybrid one')
        # a FIPS-mode client (RHEL's FIPS policy): NIST curves and finite-field groups, no X25519 and no hybrid
        rc, out = self.connect(port, '-groups', 'secp256r1:secp384r1:secp521r1:ffdhe2048')
        self.assertEqual((rc, self.negotiated(out)), (0, 'prime256v1'), out)

    def test_a_client_that_can_do_a_hybrid_but_sent_an_x25519_share_is_asked_again_and_gets_the_hybrid(self):
        port = self.serve(nginx_tls('nginx.conf'))
        for groups in ('*X25519:X25519MLKEM768', 'X25519:X25519MLKEM768', '*X25519:*X25519MLKEM768'):
            rc, out = self.connect(port, '-groups', groups, '-msg')
            self.assertEqual(rc, 0, out)
            self.assertEqual(self.negotiated(out), 'X25519MLKEM768', f'{groups}: {out}')
        rc, out = self.connect(port, '-groups', '*X25519:X25519MLKEM768', '-msg')
        self.assertEqual(len(re.findall(r'<<< TLS 1\.3, Handshake \[length [0-9a-f]+\], ServerHello', out)), 2,
                         'the first ServerHello is the HelloRetryRequest that asks for the hybrid share')

    def test_pq_only_refuses_a_client_without_a_hybrid_group(self):
        conf = nginx_tls('nginx-pq-only.conf')
        self.assertEqual(conf['groups'].split(':'), ['X25519MLKEM768', 'SecP384r1MLKEM1024', 'SecP256r1MLKEM768'])
        port = self.serve(conf)
        rc, out = self.connect(port, '-groups', 'X25519MLKEM768')
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.negotiated(out), 'X25519MLKEM768', out)
        for classical in ('X25519', 'secp384r1', 'secp256r1', 'X25519:secp384r1:secp256r1'):
            rc, out = self.connect(port, '-groups', classical)
            self.assertNotEqual(rc, 0, out)
            self.assertIn('handshake failure', out)

    def test_both_refuse_tls_1_2_and_suites_of_128_bits(self):
        for name in ('nginx.conf', 'nginx-pq-only.conf'):
            conf = nginx_tls(name)
            self.assertEqual(conf['ciphers'], [], f'{name}: no TLS 1.2 cipher list is left')
            port = self.serve(conf)
            rc, out = self.connect(port, '-tls1_2')
            self.assertNotEqual(rc, 0, out)
            rc, out = self.connect(port, '-ciphersuites', 'TLS_AES_128_GCM_SHA256')
            self.assertNotEqual(rc, 0, f'{name}: AES-128-GCM is refused: {out}')
            for suite in ('TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256'):
                rc, out = self.connect(port, '-ciphersuites', suite)
                self.assertEqual(rc, 0, out)
                self.assertIn(f'Ciphersuite: {suite}', out)

    def test_the_proxy_overwrites_the_tls_headers_with_what_it_negotiated(self):
        for name in ('nginx.conf', 'nginx-pq-only.conf'):
            self.assertEqual(nginx_tls(name)['headers'], {'X-SF-TLS-Group': '$sf_tls_group', 'X-SF-TLS-Protocol': '$ssl_protocol'})

    @unittest.skipUnless(shutil.which('nginx'), 'nginx is not installed here: the Dockerfile\'s proxy-check stage runs nginx -t')
    def test_nginx_takes_both_configurations(self):
        work = self.dir / 'nginx'
        work.mkdir(exist_ok=True)
        # /tmp/ first: the certificate and the folder may be under it themselves
        http = (DOCKER / 'nginx-http.conf').read_text().replace('/tmp/', f'{work}/')
        http = http.replace('/run/secrets/tls_cert', str(self.dir / 'cert.pem')).replace('/run/secrets/tls_key', str(self.dir / 'key.pem'))
        # the lines the init-secrets service writes at each deploy (init-volumes.sh): the proxy's secret and the sign-in names
        (work / 'proxy_auth.conf').write_text('proxy_set_header X-SF-Proxy-Auth "proxy-test";\n')
        tail = 'sf.tail1234.ts.net'
        for name, line in authelia.proxy_names([('sf.check.test', 8443), ('other.check.test', 8443), (tail, 443)], tail).items():
            (work / name).write_text(line)
        (work / 'nginx-http.conf').write_text(http.replace('/run/secrets/', f'{work}/'))
        for name in ('nginx-app-hop.conf', 'nginx-shared.conf', 'nginx-signin.conf'):
            (work / name).write_text((DOCKER / name).read_text().replace('/run/secrets/', f'{work}/'))
        (work / 'nginx-authelia-hop.conf').write_text((DOCKER / 'nginx-authelia-hop.conf').read_text().replace('/run/authelia-tls/authelia.crt', str(self.dir / 'cert.pem')))
        for name in ('nginx.conf', 'nginx-pq-only.conf'):
            (work / name).write_text((DOCKER / name).read_text().replace('/tmp/', f'{work}/'))
            r = subprocess.run(['nginx', '-e', '/dev/stderr', '-t', '-c', str(work / name)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)


class GroupNames(unittest.TestCase):
    def test_names_and_code_points_both_read(self):
        for printed, want, kind in (('0x11ec', 'X25519MLKEM768', 'post-quantum'), ('0x11EB', 'SecP256r1MLKEM768', 'post-quantum'),
                                    ('0x11ed', 'SecP384r1MLKEM1024', 'post-quantum'), ('0x0202', 'MLKEM1024', 'post-quantum'),
                                    ('0x0200', 'MLKEM512', 'post-quantum'), ('X25519MLKEM768', 'X25519MLKEM768', 'post-quantum'),
                                    ('x25519', 'X25519', 'classical'), ('prime256v1', 'prime256v1', 'classical'), ('secp384r1', 'secp384r1', 'classical'),
                                    ('ffdhe2048', 'ffdhe2048', 'classical'), ('brandnew', 'brandnew', 'unknown')):
            got = pqtls.describe(printed, 'TLSv1.3')
            self.assertEqual((got['group'], got['kind']), (want, kind), printed)
        self.assertEqual(pqtls.describe('0x11ec', 'TLSv1.3')['text'], 'TLSv1.3, X25519MLKEM768 (post-quantum)')

    def test_what_is_not_a_group_or_a_protocol_is_dropped(self):
        for bad in ('<script>', 'X25519; drop', 'a' * 41, '', None, 'X25519\nX-Evil: 1'):
            self.assertIsNone(pqtls.describe(bad, 'TLSv1.3')['group'], bad)
        self.assertIsNone(pqtls.describe('X25519', 'TLSv9 <b>')['protocol'])
        self.assertEqual(pqtls.describe('', '')['kind'], 'unknown')


class VisibleBase(unittest.TestCase):
    """The group reaches the app only from the proxy: a direct client's header is ignored, and so is the proxy's when another proxy
    stands in front of it (it then saw the hop between the two, not the client)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='pqnet-vis-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, self.tmp / 'idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        users.create(self.conn, 'alice', PW, 'admin')

    def app(self, hops=1, proxy='127.0.0.2', tls_headers=True, auth_trusted=None):
        return server.create_app(server.App(self.db), SECRET, secure_cookies=False, proxy_hops=hops, proxy_host=proxy, proxy_tls_headers=tls_headers,
                                 auth_trusted=auth_trusted)

    def login(self, web, peer, group='0x11ec', protocol='TLSv1.3', groups='admins'):
        """Signed in as the proxy says (Remote-User and Remote-Groups, on every request of this client), over the TLS it says."""
        client = web.test_client()
        client.environ_base.update(HTTP_REMOTE_USER='alice', HTTP_REMOTE_GROUPS=groups, **PROXY)      # and the proxy's secret
        r = client.get('/api/me', environ_base={'REMOTE_ADDR': peer},
                       headers={'X-SF-TLS-Group': group, 'X-SF-TLS-Protocol': protocol, 'X-Forwarded-For': '203.0.113.7'})
        tail = vault.AuditLog(self.db, self.conn, None).tail(1)
        return client, r, (tail[0] if tail else None)

    def me(self, client, peer, group='0x11ec'):
        r = client.get('/api/me', environ_base={'REMOTE_ADDR': peer},
                       headers={'X-SF-TLS-Group': group, 'X-SF-TLS-Protocol': 'TLSv1.3', 'X-Forwarded-For': '203.0.113.7'})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()['tls']


class Visible(VisibleBase):
    def test_sign_in_through_the_proxy_records_the_group(self):
        client, r, last = self.login(self.app(), '127.0.0.2')
        self.assertEqual(r.status_code, 200)
        self.assertEqual((last['action'], last['detail']['tls']), ('web.login', 'signed in over TLSv1.3, X25519MLKEM768 (post-quantum)'))
        self.assertEqual(self.me(client, '127.0.0.2'), {'group': 'X25519MLKEM768', 'protocol': 'TLSv1.3', 'kind': 'post-quantum',
                                                        'text': 'TLSv1.3, X25519MLKEM768 (post-quantum)'})
        self.assertEqual(self.me(client, '127.0.0.2', 'X25519')['kind'], 'classical', 'each request says its own connection')
        client, r, last = self.login(self.app(), '127.0.0.2', group='x25519')
        self.assertEqual(last['detail']['tls'], 'signed in over TLSv1.3, X25519 (classical: no post-quantum key exchange)')

    def test_a_spoofed_header_from_a_direct_client_is_ignored(self):
        """A direct client gets nowhere with identity headers, so it never comes to its TLS headers either."""
        client, r, last = self.login(self.app(), '10.0.0.9')
        self.assertEqual(r.status_code, 403)
        self.assertIsNone(last, 'nothing was signed in')

    def test_without_a_proxy_or_behind_a_second_one_nothing_is_believed(self):
        for web, peer in ((self.app(hops=0, proxy=''), '127.0.0.1'), (self.app(hops=2), '127.0.0.2')):
            client, r, last = self.login(web, peer)
            self.assertEqual(r.status_code, 200)
            self.assertEqual(last['detail']['tls'], 'signed in over not known (not through the proxy)')
            self.assertEqual(self.me(client, peer)['kind'], 'unknown')

    def test_a_host_report_records_the_group_its_curl_used(self):
        import hashlib
        token = 'r' * 40
        alerts.set_setting(self.conn, 'security.host:nas', {'token_sha': hashlib.sha256(token.encode()).hexdigest(), 'host': 'nas'}, 'test')
        web = self.app()

        def report(peer, group):
            return web.test_client().post('/api/security/report', json={'lines': []}, environ_base={'REMOTE_ADDR': peer},
                                          headers={'Authorization': f'Bearer {token}', 'X-SF-TLS-Group': group, 'X-SF-TLS-Protocol': 'TLSv1.3'})
        self.assertEqual(report('127.0.0.2', 'X25519').status_code, 200)
        self.assertEqual([(h['host'], h['group'], h['protocol'], h['kind'], h['endpoint']) for h in pqtls.hosts(self.conn)],
                         [('nas', 'X25519', 'TLSv1.3', 'classical', 'security')])
        self.assertEqual([h['host'] for h in pqtls.classical_hosts(self.conn)], ['nas'])
        self.assertEqual(report('10.0.0.9', '0x11ec').status_code, 200)
        self.assertEqual(pqtls.hosts(self.conn)[0]['group'], 'X25519', 'a direct post claims nothing')
        self.assertEqual(report('127.0.0.2', '0x11ec').status_code, 200)
        self.assertEqual((pqtls.hosts(self.conn)[0]['group'], pqtls.classical_hosts(self.conn)), ('X25519MLKEM768', []))
        self.assertEqual(web.test_client().post('/api/security/report', json={'lines': []}, environ_base={'REMOTE_ADDR': '127.0.0.2'},
                                                headers={'Authorization': 'Bearer wrong', 'X-SF-TLS-Group': 'X25519'}).status_code, 401)
        self.assertEqual(len(pqtls.hosts(self.conn)), 1, 'a refused report records nothing')

    def test_a_scheduler_report_records_its_host(self):
        from storageforge_index import scheduler
        with mock.patch.object(scheduler, 'schedule_for_token', return_value={'schedule_id': 5, 'host': 'pi'}), \
                mock.patch.object(scheduler, 'ingest_report', return_value={}):
            r = self.app().test_client().post('/api/scheduler/report', json={'schedule_id': 5}, environ_base={'REMOTE_ADDR': '127.0.0.2'},
                                              headers={'Authorization': 'Bearer ' + 't' * 20, 'X-SF-TLS-Group': '0x11eb', 'X-SF-TLS-Protocol': 'TLSv1.3'})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual([(h['host'], h['group'], h['endpoint']) for h in pqtls.hosts(self.conn)], [('pi', 'SecP256r1MLKEM768', 'scheduler')])


BADGE_HARNESS = r"""
const fs = require('fs');
const [files, expr] = [JSON.parse(process.argv[2]), process.argv[3]];
const made = [];
const el = (tag) => { const e = { tag, attrs: {}, kids: [], className: '', title: '', setAttribute(k, v) { this.attrs[k] = v; },
                                  append(...k) { this.kids.push(...k); }, addEventListener() {} }; made.push(e); return e; };
const document = { createElement: el, querySelector: () => null, getElementById: () => null, addEventListener() {}, documentElement: {} };
const stub = new Proxy(function () {}, { get: (t, k) => (k === Symbol.toPrimitive ? () => '' : stub), apply: () => stub });
const sandbox = new Proxy({ document, window: { addEventListener() {} }, addEventListener() {}, setInterval() {}, setTimeout() {}, made, localStorage: { getItem: () => null }, sessionStorage: { getItem: () => null } }, {
  has: (t, k) => typeof k === 'string',
  get: (t, k) => (k === Symbol.unscopables ? undefined : k in t ? t[k] : k in globalThis ? globalThis[k] : stub),
  set: (t, k, v) => { t[k] = v; return true; },
});
const src = files.map((f) => fs.readFileSync(f, 'utf8')).join('\n;\n');
const run = new Function('sandbox', `with (sandbox) { ${src}\n; return (${expr}); }`);
process.stdout.write(JSON.stringify(run(sandbox)));
"""


@unittest.skipUnless(shutil.which('node'), 'needs node (CI has it)')
class Badge(unittest.TestCase):
    """The badge of the account area, run as the browser runs chrome.js (after the catalogs and i18n.js), with the DOM stood in for."""

    def js(self, expr):
        with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False) as f:
            f.write(BADGE_HARNESS)
        self.addCleanup(os.unlink, f.name)
        r = subprocess.run(['node', f.name, json.dumps([str(STATIC / n) for n in ('locales.js', 'i18n.js', 'kernel.js', 'chrome.js')]), expr],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_each_kind_says_itself_in_words(self):
        pq = pqtls.describe('0x11ec', 'TLSv1.3')
        got = self.js(f'(() => {{ const b = sfTlsBadge({json.dumps(pq)}); return {{ cls: b.className, kids: b.kids, title: b.title, role: b.attrs.role }}; }})()')
        self.assertEqual((got['cls'], got['kids'], got['role']), ('sf-tls tls-pq', ['Post-quantum connection'], 'status'))
        self.assertTrue(got['title'].startswith('TLSv1.3, X25519MLKEM768 (post-quantum). '), got['title'])
        classical = self.js(f'sfTlsBadgeInfo({json.dumps(pqtls.describe("X25519", "TLSv1.3"))})')
        self.assertEqual((classical['cls'], classical['label']), ('tls-classical', 'Classical key exchange'))
        self.assertIn('newer browser', classical['title'])
        for given in ('null', '{}', '{"kind": "nonsense", "text": "<b>x</b>"}', json.dumps(pqtls.UNKNOWN)):
            got = self.js(f'sfTlsBadgeInfo({given})')
            self.assertEqual((got['cls'], got['label']), ('tls-unknown', 'Key exchange not known'), given)

    def test_the_text_goes_in_as_text(self):
        got = self.js('(() => { const b = sfTlsBadge({ kind: "classical", text: "<img src=x onerror=alert(1)>" }); return { kids: b.kids, html: b.innerHTML || null }; })()')
        self.assertEqual(got, {'kids': ['Classical key exchange'], 'html': None})



# ── WireGuard preshared keys ─────────────────────────────────────────
def key(n: int) -> str:
    return base64.b64encode(bytes([n]) * 32).decode()


HOSTS = (('ctl', '10.42.0.2'), ('nas', '10.42.0.10'), ('pi', '10.42.0.20'))
ADDR = {1: '10.203.0.1/32', 2: '10.203.0.2/32', 3: '10.203.0.3/32'}
VSECRET = 'v' * 48
PRELUDE = ('ok() { echo "ok: $*"; }; conflict() { echo "conflict: $*"; }; info() { echo "info: $*"; }; act() { if ((!APPLY)); then echo "would: $*"; return 1; fi; echo "changed: $*"; }; '
           'try() { "$@" || { echo "failed: $*"; return 1; }; }; durable() { :; }\n')


def store(conn, host, wireguard):
    conn.execute("DELETE FROM security_measurements WHERE host = :h AND kind = 'infra'", {'h': host})
    conn.execute("INSERT INTO security_measurements (host, kind, measured_at, via, data_json) VALUES (:h, 'infra', :t, 'controller', :d)",
                 {'h': host, 't': int(time.time()), 'd': json.dumps({'access': {'wireguard': wireguard}})})


class PskBase(unittest.TestCase):
    """ctl (key 1), nas (key 2) and pi (key 3), every peer in place and no preshared key yet; a vault to make them in."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='pqnet-psk-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, self.tmp / 'idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': VSECRET})
        env.start()
        self.addCleanup(env.stop)
        for name in ('STORAGEFORGE_ENCLAVE', 'STORAGEFORGE_VAULT_SECRET_FILE'):
            os.environ.pop(name, None)
        vault.Vault(self.db, self.conn, VSECRET.encode()).init()
        for name, address in HOSTS:
            self.conn.execute('INSERT INTO hosts (hostname, ip_address, ssh_host) VALUES (:h, :a, :a)', {'h': name, 'a': address})
        sfnetwork.create(self.conn, 'gabe')
        for i, (host, _) in enumerate(HOSTS, 1):
            sfnetwork.join(self.conn, host, 'gabe')
            self.read(host, i, {})
        sfnetwork.observe(self.conn)
        self.settled()
        self.plans = 0

    def open_vault(self):
        return vault.Vault(self.db, self.conn).unlock()

    def read(self, host, own, peers, psk=None):
        """psk: {peer key number: whether the reading shows a preshared key on it}; peers it does not name have no word."""
        iface = {'name': 'sf0', 'public_key': key(own), 'listen_port': 51903,
                 'peers': [{'public_key': key(k), 'allowed_ips': a, **({'psk': psk[k]} if psk and k in psk else {})} for k, a in peers.items()]}
        store(self.conn, host, [iface])

    def settled(self, psk=None):
        self.read('ctl', 1, {2: [ADDR[2]], 3: [ADDR[3]]}, psk)
        self.read('nas', 2, {1: [ADDR[1]], 3: [ADDR[3]]}, psk)
        self.read('pi', 3, {1: [ADDR[1]], 2: [ADDR[2]]}, psk)

    def plan(self):
        self.plans += 1
        with mock.patch.object(sfnetwork, 'now_text', return_value=f'plan {self.plans}'):
            made = sfnetwork.plan(self.conn, 'gabe', self.open_vault)
        return changes.get_plan(self.conn, made['plan_id']) if made['plan_id'] else None

    def value(self, name, host, step='wg-peer'):
        with self.open_vault() as v:
            return v.credential(name, host=host, step=step)['password']

    def delivered_everywhere(self):
        """As an apply does: each host given the keys its steps name (secretstore.stream records them), each wg-peer step saying
        wg took its key (the line sfnetwork.record_installs keeps), and readings that show them."""
        for host, peers in sfnetwork._psk_of(self.conn).items():
            for name in peers.values():
                secretstore.delivered(self.conn, name, host, 'wg-peer', 'plan')
                sfnetwork.record_installs(self.db, host, [name], f'storageforge-psk-set {name}\n')
        self.settled(psk={1: True, 2: True, 3: True})

    def pairs(self):
        return {tuple(p['hosts']): p for p in sfnetwork.psk_pairs(self.conn)}

    def everything_a_test_can_read(self, plan=None) -> str:
        """Every place the key must never be: plans and their scripts, settings (the network, the directory), status, the
        audit log, deploy output, the notifications."""
        out = [json.dumps(r) for r in self.conn.all('SELECT * FROM change_plans')]
        out += [json.dumps(r, default=str) for r in self.conn.all('SELECT key, value_json FROM settings')]
        out += [json.dumps(r, default=str) for r in self.conn.all('SELECT * FROM audit_log')]
        out += [json.dumps(sfnetwork.status(self.conn), default=str), json.dumps(sfnet.directory_payload(sfnetwork.load(self.conn)))]
        out += [json.dumps(sfnetwork.problems(self.conn), default=str), json.dumps(sfnetwork.tasks(self.conn))]
        if plan:
            out.append(changes.script(self.conn, plan))
        return '\n'.join(out)


class SfnetPsk(PskBase):
    def test_a_plan_gives_each_pair_one_key_in_the_vault_and_names_it_only(self):
        self.assertEqual({k: p['secret'] for k, p in self.pairs().items()}, {('ctl', 'nas'): None, ('ctl', 'pi'): None, ('nas', 'pi'): None})
        self.assertEqual(len(sfnetwork.pairs_without_psk(self.conn)), 3)
        self.assertIn('sfnet-psk', sfnetwork.problems(self.conn))
        with self.assertRaisesRegex(sfnet.NetworkError, 'vault'):
            sfnetwork.plan(self.conn, 'gabe')                    # never a plan with a peer that has no preshared key
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM change_plans'), 0)
        plan = self.plan()
        steps = [(t['host'], t['params']['pubkey'], t['params']['psk']) for t in plan['tasks']]
        self.assertEqual(len(steps), 6, 'every peer entry at both ends, though each was in place: none had its key')
        names = {sfnet.pair_key(*p): sfnetwork.psk_secret_name(sfnet.pair_key(*p), 1) for p in (('ctl', 'nas'), ('ctl', 'pi'), ('nas', 'pi'))}
        self.assertEqual(sorted(steps), sorted([('ctl', key(2), names['ctl\nnas']), ('nas', key(1), names['ctl\nnas']), ('ctl', key(3), names['ctl\npi']),
                                                ('pi', key(1), names['ctl\npi']), ('nas', key(3), names['nas\npi']), ('pi', key(2), names['nas\npi'])]))
        values = {}
        for pair, name in names.items():
            a, b = pair.split('\n')
            meta = secretstore.meta(self.conn, name)
            self.assertEqual((meta['kind'], meta['origin'], meta['policy']['hosts'], meta['policy']['steps']), ('wireguard-psk', 'generated', [a, b], ['sfnet-link', 'wg-peer']))
            values[pair] = self.value(name, a)
            self.assertEqual(self.value(name, b), values[pair], 'both ends are given the same key')
            self.assertEqual(len(base64.b64decode(values[pair], validate=True)), 32)
            third = next(h for h, _ in HOSTS if h not in (a, b))
            with self.assertRaises(vault.NotReleased):
                self.value(name, third)                          # a host of another pair is never given it
            with self.assertRaises(vault.NotReleased):
                self.value(name, a, step='tailscale')
        self.assertEqual(len(set(values.values())), 3, 'one key per pair')
        seen = self.everything_a_test_can_read(plan)
        for v in values.values():
            self.assertNotIn(v, seen)
        self.assertEqual(secretstore.plan_secrets(self.conn, plan), {'ctl': [(names['ctl\nnas'], 'wg-peer', 'file'), (names['ctl\npi'], 'wg-peer', 'file')],
                                                                     'nas': [(names['ctl\nnas'], 'wg-peer', 'file'), (names['nas\npi'], 'wg-peer', 'file')],
                                                                     'pi': [(names['ctl\npi'], 'wg-peer', 'file'), (names['nas\npi'], 'wg-peer', 'file')]},
                         'the apply sends each host the keys of its own pairs, on the runner\'s stdin')
        chk = changes.check(self.conn, changes.normalize({'name': 'x', 'tasks': plan['tasks']}))
        self.assertEqual(chk['crit'], 0, chk)

    def test_once_given_and_read_back_nothing_more_is_planned(self):
        self.plan()
        self.assertIsNotNone(self.plan(), 'nothing was delivered: the steps stay')
        self.delivered_everywhere()
        self.assertIsNone(self.plan())
        self.assertEqual((sfnetwork.pairs_without_psk(self.conn), [k for k in sfnetwork.problems(self.conn)]), ([], []))
        self.settled(psk={1: True, 2: True, 3: False})
        self.assertEqual(sorted((t['host'], t['params']['pubkey']) for t in self.plan()['tasks']), [('ctl', key(3)), ('nas', key(3))],
                         'a peer whose reading shows no key gets it again, and only that one')
        self.assertEqual(sorted(tuple(p['hosts']) for p in sfnetwork.pairs_without_psk(self.conn)), [('ctl', 'pi'), ('nas', 'pi')])

    def test_a_rotation_stages_both_ends_with_new_keys(self):
        self.plan()
        self.delivered_everywhere()
        old = {k: p['secret'] for k, p in self.pairs().items()}
        old_value = self.value(old['ctl', 'nas'], 'ctl')
        sfnetwork.rotate(self.conn, 'nas', 'gabe')
        plan = self.plan()
        peer_steps = sorted((t['host'], t['params']['pubkey'], t['params']['psk']) for t in plan['tasks'] if t['type'] == 'wg-peer')
        new = {k: p['secret'] for k, p in self.pairs().items()}
        self.assertEqual((new['ctl', 'nas'][-2:], new['nas', 'pi'][-2:], new['ctl', 'pi']), ('-2', '-2', old['ctl', 'pi']), 'only the pairs of nas get new keys')
        self.assertEqual(peer_steps, sorted([('ctl', key(2), new['ctl', 'nas']), ('nas', key(1), new['ctl', 'nas']), ('nas', key(3), new['nas', 'pi']), ('pi', key(2), new['nas', 'pi'])]),
                         'both ends of each, though the readings show a key there: it is the old one')
        self.assertIn(('nas', 'wg-rotate'), [(t['host'], t['type']) for t in plan['tasks']])
        self.assertIsNone(secretstore.meta(self.conn, old['ctl', 'nas']), 'the old key is gone from the vault')
        self.assertNotEqual(self.value(new['ctl', 'nas'], 'ctl'), old_value)
        self.assertEqual(sorted(tuple(p['hosts']) for p in sfnetwork.pairs_without_psk(self.conn)), [('ctl', 'nas'), ('nas', 'pi')])

    def test_new_keys_on_request_through_the_route(self):
        self.plan()
        self.delivered_everywhere()
        users.create(self.conn, 'admin', PW, 'admin')
        users.create(self.conn, 'viewer', PW, 'viewer')
        app = server.create_app(server.App(self.db), SECRET)
        admin, viewer = app.test_client(), app.test_client()
        for client, name in ((admin, 'admin'), (viewer, 'viewer')):
            self.assertEqual(sign_in(client, name).status_code, 200)
        self.assertEqual(viewer.post('/api/sfnet/psk', json={}).status_code, 403)
        with admin.session_transaction() as sess:
            sess['auth_at'] = 0
        self.assertEqual(admin.post('/api/sfnet/psk', json={}).status_code, 403, 'a fresh password first')
        self.assertEqual(confirm(admin).status_code, 200)
        self.assertEqual(admin.post('/api/sfnet/psk', json={'host': 'nobody'}).status_code, 400)
        got = admin.post('/api/sfnet/psk', json={'host': 'PI'}).get_json()
        self.assertEqual(sorted(got['pairs']), [['ctl', 'pi'], ['nas', 'pi']])
        self.assertEqual(viewer.get('/api/sfnet').get_json()['psk']['renew'], ['ctl\npi', 'nas\npi'])
        planned = admin.post('/api/sfnet/plan', json={}).get_json()
        tasks = changes.get_plan(self.conn, planned['plan_id'])['tasks']
        self.assertEqual(sorted((t['host'], t['params']['pubkey']) for t in tasks), [('ctl', key(3)), ('nas', key(3)), ('pi', key(1)), ('pi', key(2))])
        self.assertEqual(len(admin.post('/api/sfnet/psk', json={}).get_json()['pairs']), 3, 'or every pair')
        status = viewer.get('/api/sfnet').get_json()
        self.assertEqual({tuple(p['hosts']): p['ok'] for p in status['psk']['pairs']}, {('ctl', 'nas'): True, ('ctl', 'pi'): False, ('nas', 'pi'): False})
        actions = [r[0] for r in self.conn.all("SELECT action FROM audit_log WHERE action LIKE 'sfnet.%' ORDER BY audit_id")]
        self.assertEqual(actions, ['sfnet.psk.renew', 'sfnet.plan', 'sfnet.psk.renew'])

    def test_a_pair_that_is_no_more_loses_its_key(self):
        self.plan()
        name = self.pairs()['nas', 'pi']['secret']
        sfnetwork.leave(self.conn, 'pi', 'gabe')
        self.plan()
        self.assertEqual(sorted(self.pairs()), [('ctl', 'nas')])
        self.assertIsNone(secretstore.meta(self.conn, name))

    def test_a_step_naming_a_key_the_vault_does_not_hold_is_refused_by_the_check(self):
        task = {'type': 'wg-peer', 'host': 'nas', 'params': {'iface': 'sf0', 'pubkey': key(1), 'allowed': ADDR[1], 'psk': 'sfnet-psk-nothing-1'}}
        chk = changes.check(self.conn, changes.normalize({'name': 'x', 'tasks': [task]}))
        self.assertTrue(any(i['level'] == 'crit' and 'no secret named sfnet-psk-nothing-1' in i['text'] for i in chk['tasks'][0]['items']), chk)
        with self.assertRaises(ValueError):
            changes.normalize({'name': 'x', 'tasks': [{**task, 'params': {**task['params'], 'psk': '../etc/shadow'}}]})


WG_STANDIN = r"""#!/bin/bash
# what t_wg_peer asks wg, kept in files under $T: peers (key TAB allowed), psks (key TAB key or (none)), said (each set), and for each
# preshared-key file wg is handed: its content, its mode and its folder's mode
case "$1 $3" in
  "show public-key") echo own;;
  "show peers") cut -f1 "$T/peers";;
  "show allowed-ips") cat "$T/peers";;
  "show preshared-keys") cat "$T/psks";;
  *) if [ "$1" = set ]; then
       printf '%s\n' "$*" >> "$T/said"
       prev=
       for a in "$@"; do
         if [ "$prev" = preshared-key ]; then cat "$a" >> "$T/got"; stat -c '%a' "$a" >> "$T/modes"; stat -c '%a' "$(dirname "$a")" >> "$T/modes"; dirname "$a" >> "$T/dirs"; fi
         prev=$a
       done
     fi;;
esac
"""
WGQUICK_STANDIN = r"""#!/bin/bash
# wg-quick save as the real one writes it: the PostUp hooks as it parsed them (each line cut at its first '#', the spaces around the
# value taken off) written back as "PostUp = value", then what wg showconf prints, private and preshared keys with it
[ "$1" = save ] || exit 0
c=$SF_WG_DIR/$2.conf
{ echo "[Interface]"; grep '^PostUp' "$c" | sed -e 's/#.*//' -e 's/^PostUp[[:space:]]*=[[:space:]]*/PostUp = /' -e 's/[[:space:]]*$//'
  echo "PrivateKey = PRIVATE-KEY-IN-THE-CONF"; echo; echo "[Peer]"; echo "PublicKey = PEER"; echo "PresharedKey = $(tail -n 1 "$T/got")"; } > "$c.new" && mv "$c.new" "$c"
"""


def wg_quick_hooks(conf: str, iface: str) -> list[str]:
    """The PostUp hooks of a wg-quick configuration as wg-quick reads them, written from its rule and not from its source: everything
    from the first '#' on a line is a comment, the rest is Key = Value with the spaces around each taken off, and %i in a hook is
    the interface's name."""
    hooks = []
    for raw in conf.splitlines():
        line = raw.split('#', 1)[0]
        if '=' in line:
            k, v = line.split('=', 1)
            if k.strip() == 'PostUp':
                hooks.append(v.strip().replace('%i', iface))
    return hooks


def wg_quick_up(conf: str, iface: str, env: dict) -> subprocess.CompletedProcess:
    """The hooks run as wg-quick up runs them: each in a subshell under set -e -o pipefail, the first that fails ending the run."""
    return subprocess.run(['bash', '-c', 'set -e -o pipefail; for h in "$@"; do (eval "$h"); done', 'wg-quick', *wg_quick_hooks(conf, iface)],
                          capture_output=True, text=True, env=env)


def wg_psk_bash() -> str:
    """t_wg_peer and the functions it calls for the PostUp line, as the plan script carries them."""
    return changes.bash_fn(steps_infra.BASH, 'wg_psk_hook', 'wg_psk_program', 'wg_route_sweep', 't_wg_peer')


class PskStepBase(PskBase):
    """The wg-peer step as an apply runs it: the key released by secretstore.stream onto the runner's stdin, written by the plan
    script's sf_secrets_in, and handed to a stand-in wg through a file."""

    def setUp(self):
        super().setUp()
        self.t = self.tmp / 'host'
        (self.t / 'bin').mkdir(parents=True)
        (self.t / 'etc').mkdir(mode=0o700)
        (self.t / 'sbin').mkdir()
        self.program = self.t / 'sbin' / 'storageforge-wg-psk'
        for name, body in (('wg', WG_STANDIN), ('wg-quick', WGQUICK_STANDIN)):
            (self.t / 'bin' / name).write_text(body)
            (self.t / 'bin' / name).chmod(0o755)
        (self.t / 'peers').write_text(f'{key(1)}\t{ADDR[1]}\n')
        (self.t / 'psks').write_text(f'{key(1)}\t(none)\n')
        self.plan_ = self.plan()
        self.task = next(t for t in self.plan_['tasks'] if t['host'] == 'nas' and t['params']['pubkey'] == key(1))
        self.name = self.task['params']['psk']
        self.psk = self.value(self.name, 'nas')

    def apply(self, task=None, apply=True, deliver=True, extra=''):
        task = task or self.task
        data = b''.join(secretstore.stream(self.db, 'nas', [(self.name, 'wg-peer')])) if deliver else b''
        body = wg_psk_bash()
        # the words the plan script hands the function: its ARGS, then the preshared key's name when the step has one (args_of)
        words = [str(task['params'].get(a) or '') for a in changes.ARGS['wg-peer']] + changes.EXTRA['wg-peer']['args_of'](self.conn, task)
        call = ' '.join(shlex.quote(w) for w in words)
        script = PRELUDE + secretstore.BASH + body + extra + f'\nt_wg_peer {call}\n'
        self.assertEqual(subprocess.run(['bash', '-n'], input=script, text=True, capture_output=True).stderr, '')
        ran = subprocess.run(['bash', '-c', script], input=data, capture_output=True,
                             env={**os.environ, 'PATH': f'{self.t / "bin"}:{os.environ["PATH"]}', 'T': str(self.t), 'APPLY': str(int(apply)), 'SECRETS_STDIN': '1',
                                  'SF_SECRET_DIR': str(self.t / 'secrets'), 'SF_WG_DIR': str(self.t / 'etc'), 'TMPDIR': str(self.t),
                                  'SF_WG_PSK_PROGRAM': str(self.program)})
        return ran.stdout.decode() + ran.stderr.decode()

    def said(self):
        f = self.t / 'said'
        return f.read_text().splitlines() if f.exists() else []



class PskStep(PskStepBase):
    def test_the_plan_script_names_the_key_and_a_step_without_one_keeps_its_words(self):
        def words(task):
            text = changes.script(self.conn, {'name': 'p', 'tasks': [task]})
            line = next(x for x in text.splitlines() if x.startswith('run 1 '))
            return shlex.split(line)[5:]
        self.assertEqual(words(self.task)[-1], self.name)
        self.assertEqual(len(words(self.task)), 7)
        bare = {**self.task, 'params': {k: v for k, v in self.task['params'].items() if k != 'psk'}}
        self.assertEqual(len(words(bare)), 6, 'a step saved before preshared keys hands the function the words it always did')
        self.assertEqual(changes.plan_hash({'tasks': [bare]}), changes.plan_hash({'tasks': [{**bare, 'params': {**bare['params'], 'psk': ''}}]}))
        exported = json.dumps(changes.ansible(self.conn, {'name': 'p', 'tasks': [self.task]}))
        self.assertIn(self.name, exported)
        self.assertNotIn(self.psk, exported + '\n'.join(words(self.task)))

    def test_the_key_reaches_wg_through_a_private_file_and_nowhere_else(self):
        out = self.apply()
        self.assertIn(f'changed: peer on sf0 allowed {ADDR[1]}, called at 10.42.0.2:51903, with the preshared key {self.name}', out)
        self.assertEqual((self.t / 'got').read_text().strip(), self.psk, 'wg read the pair key from the file it was handed')
        self.assertEqual((self.t / 'modes').read_text().split(), ['600', '700'], 'a file of mode 600 in a folder of mode 700')
        self.assertFalse(Path((self.t / 'dirs').read_text().strip()).exists(), 'and the folder is gone once wg has read it')
        self.assertEqual(len(self.said()), 1)
        self.assertNotIn(self.psk, '\n'.join(self.said()), 'never on a command line')
        self.assertNotIn(self.psk, out, 'never in what the run prints')
        self.assertEqual(self.conn.all('SELECT name, host, step FROM secret_deliveries'), [(self.name, 'nas', 'wg-peer')])
        self.assertNotIn(self.psk, self.everything_a_test_can_read(self.plan_))

    def test_the_key_is_kept_for_restarts_as_the_private_key_is(self):
        (self.t / 'etc' / 'sf0.storageforge').write_text('')
        (self.t / 'etc' / 'sf0.conf').write_text('[Interface]\nAddress = 10.203.0.2/20\nPostUp = wg set %i private-key /etc/wireguard/sf0.key\n')
        self.apply()
        kept = self.t / 'etc' / 'sf0.psk' / key(1).replace('/', '_').replace('+', '-')
        self.assertEqual(kept.read_text().strip(), self.psk)
        self.assertEqual((stat.S_IMODE(kept.stat().st_mode), stat.S_IMODE(kept.parent.stat().st_mode)), (0o600, 0o700))
        conf = (self.t / 'etc' / 'sf0.conf').read_text()
        self.assertNotIn(self.psk, conf, 'wg-quick save wrote it into the configuration, and the step took it out again')
        self.assertNotIn('PresharedKey', conf)
        self.assertNotIn('PRIVATE-KEY-IN-THE-CONF', conf)
        self.assertNotIn('#', conf, 'wg-quick cuts every line at its first #')
        post = [line for line in conf.splitlines() if 'storageforge-wg-psk' in line or '.psk' in line]
        self.assertEqual(post, [f'PostUp = {self.program} %i {self.t / "etc"}'], conf)
        self.assertEqual(stat.S_IMODE(self.program.stat().st_mode), 0o755)
        # the configuration as wg-quick up reads and runs it: the kept key goes to its peer, and no peer is added
        env = {**os.environ, 'PATH': f'{self.t / "bin"}:{os.environ["PATH"]}', 'T': str(self.t)}
        (self.t / 'peers').write_text(f'{key(1)}\t{ADDR[1]}\n')
        (self.t / 'got').unlink()
        r = wg_quick_up(conf, 'sf0', env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.t / 'got').read_text().strip(), self.psk)
        self.assertEqual([s for s in self.said() if 'preshared-key' in s][-1], f'set sf0 peer {key(1)} preshared-key {kept}')
        (self.t / 'peers').write_text('')
        before = len(self.said())
        self.assertEqual(wg_quick_up(conf, 'sf0', env).returncode, 0)
        self.assertEqual(len([s for s in self.said()[before:] if 'preshared-key' in s]), 0, 'a peer that is not there is not made again by its kept key')
        (self.t / 'peers').write_text(f'{key(1)}\t{ADDR[1]}\n')
        (self.t / 'psks').write_text(f'{key(1)}\t{key(99)}\n')
        self.apply()                    # a second save, through wg-quick's parse, keeps the one PostUp line whole
        again = (self.t / 'etc' / 'sf0.conf').read_text()
        self.assertEqual([line for line in again.splitlines() if 'storageforge-wg-psk' in line], post)
        before = len(self.said())
        self.assertEqual(wg_quick_up(again, 'sf0', env).returncode, 0)
        self.assertEqual([s for s in self.said()[before:] if 'preshared-key' in s], [f'set sf0 peer {key(1)} preshared-key {kept}'])
        real = shutil.which('wg-quick', path=os.defpath)
        if real and os.geteuid() == 0:      # the real one, where it is installed and may run (it asks for root): it reads the file
            r = subprocess.run([real, 'strip', str(self.t / 'etc' / 'sf0.conf')], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
        revoke = {**self.task, 'params': {**self.task['params'], 'state': 'absent'}}
        (self.t / 'peers').write_text(f'{key(1)}\t{ADDR[1]}\n')
        self.apply(revoke, deliver=False)
        self.assertFalse(kept.exists(), 'a revoked peer takes its kept key with it')

    def test_a_peer_holding_the_key_is_left_alone_and_one_holding_another_gets_it(self):
        (self.t / 'psks').write_text(f'{key(1)}\t{self.psk}\n')
        out = self.apply()
        self.assertIn('ok: that peer is on sf0 with 10.203.0.1/32 and its preshared key', out)
        self.assertEqual(self.said(), [])
        (self.t / 'psks').write_text(f'{key(1)}\t{key(99)}\n')
        self.apply()
        self.assertEqual((self.t / 'got').read_text().strip(), self.psk, 'an old key is replaced')

    def test_a_report_reads_no_key_and_an_apply_without_one_sets_nothing(self):
        out = self.apply(apply=False, deliver=False)
        self.assertIn('would: peer on sf0', out)
        self.assertEqual(self.said(), [])
        out = self.apply(deliver=False)
        self.assertIn(f'conflict: the preshared key {self.name} was not delivered here', out)
        self.assertEqual(self.said(), [], 'never the peer without its key')
        (self.t / 'secrets').mkdir(mode=0o700, exist_ok=True)
        (self.t / 'secrets' / self.name).write_text('not a key\n')
        out = self.apply(deliver=False)
        self.assertIn('is not a WireGuard key: nothing is set', out)
        self.assertEqual(self.said(), [])


class PskReading(PskBase):
    def test_a_scan_reads_set_or_not_set_and_never_the_key(self):
        t = self.tmp / 'scan'
        t.mkdir()
        psk = key(77)
        (t / 'wg').write_text(f"""#!/bin/bash
case "$1 $2 $3" in
  "show interfaces ") echo sf0;;
  "show sf0 public-key") echo {key(2)};;
  "show sf0 listen-port") echo 51903;;
  "show sf0 allowed-ips") printf '%s\\t%s\\n' {key(1)} {ADDR[1]} {key(3)} {ADDR[3]};;
  "show sf0 preshared-keys") printf '%s\\t%s\\n' {key(1)} {psk} {key(3)} '(none)';;
esac
""")
        (t / 'wg').chmod(0o755)
        section = re.search(r'^sec wireguard\n(.*?)^sec ', inframeasure.BODY, re.M | re.S)[1]
        script = 'try() { timeout 30 "$@" 2>/dev/null || :; }; has() { command -v "$1" >/dev/null; }\n' + section
        r = subprocess.run(['bash', '-c', script], capture_output=True, text=True, env={**os.environ, 'PATH': f'{t}:{os.environ["PATH"]}', 'SF_WG_DIR': str(t)})
        self.assertNotIn(psk, r.stdout + r.stderr, 'the key goes no further than the scan\'s own awk')
        self.assertIn(f'k\tsf0\t{key(1)}\t1', r.stdout.splitlines())
        parsed = inframeasure.parse_wireguard(r.stdout.splitlines() + [f'k\tsf0\t{key(3)}\t{psk}'])
        self.assertEqual({p['public_key']: p.get('psk') for p in parsed[0]['peers']}, {key(1): True, key(3): False}, 'anything but 0 or 1 is dropped')
        store(self.conn, 'nas', parsed)
        self.assertEqual(sfnetwork.status(self.conn)['members'][1]['psk'], {'ctl': True, 'pi': False})
        got = sfnet.confirm(sfnetwork.load(self.conn), sfnetwork.seen(self.conn, sfnetwork.load(self.conn)))
        self.assertEqual((got['nas']['psk'], got['ctl']['psk']), ({'ctl': True, 'pi': False}, {'nas': None, 'pi': None}))



LINK_WG = r"""#!/usr/bin/env python3
# The wg the link asks, kept in $T: up (the interface is there), pub, port, peers.json {key: [allowed, psk or "(none)"]}, said
# (each wg set, as typed) and, for each preshared-key file it is handed, the key, the file's mode and the folder's.
import json, os, stat, sys
T = os.environ['T']; a = sys.argv[1:]
def load(): return json.load(open(f'{T}/peers.json')) if os.path.exists(f'{T}/peers.json') else {}
def save(p): json.dump(p, open(f'{T}/peers.json', 'w'))
def f(n, d=''): return open(f'{T}/{n}').read().strip() if os.path.exists(f'{T}/{n}') else d
if a[0] == 'genkey': print('K' * 43 + '=')
elif a[0] == 'pubkey': sys.stdin.read(); print(os.environ['LINKPUB'])
elif a[0] == 'show':
    if not os.path.exists(f'{T}/up'): sys.exit(1)
    p = load(); what = a[2]
    if what == 'public-key': print(f('pub', '(none)'))
    elif what == 'listen-port': print(f('port', '0'))
    elif what == 'peers': [print(k) for k in p]
    elif what == 'allowed-ips': [print(f'{k}\t{v[0] or "(none)"}') for k, v in p.items()]
    elif what == 'preshared-keys': [print(f'{k}\t{v[1]}') for k, v in p.items()]
elif a[0] == 'set':
    open(f'{T}/said', 'a').write(' '.join(a) + '\n')
    if a[2] == 'private-key': open(f'{T}/pub', 'w').write(os.environ['LINKPUB'])
    elif a[2] == 'listen-port': open(f'{T}/port', 'w').write(a[3])
    elif a[2] == 'peer':
        p = load(); k = a[3]
        if a[4:] == ['remove']: p.pop(k, None)
        else:
            o = dict(zip(a[4::2], a[5::2])); e = p.get(k, ['', '(none)'])
            e[0] = o.get('allowed-ips', e[0]).replace(',', ' ')
            if 'preshared-key' in o:
                path = o['preshared-key']; e[1] = open(path).read().strip()
                open(f'{T}/modes', 'a').write(f"{stat.S_IMODE(os.stat(path).st_mode):o} {stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode):o} {os.path.dirname(path)}\n")
            p[k] = e
        save(p)
"""
LINK_IP = r"""#!/bin/bash
# ip as the link uses it: the interface is the file $T/up, its address $T/addr
case "$*" in
  "link add sf0 type wireguard") : > "$T/up";;
  "link show dev sf0") [ -e "$T/up" ];;
  "link set sf0 up") :;;
  "-o -4 addr show dev sf0") [ -s "$T/addr" ] && echo "5: sf0    inet $(cat "$T/addr") scope global sf0";;
  "addr flush dev sf0") : > "$T/addr";;
  "addr add "*" dev sf0") echo "$3" > "$T/addr";;
  *) exit 1;;
esac
"""


NAME = sfcontroller.NAME


class LinkPsk(test_sfcontroller.Base):
    """The controller's end: the keys written beside the want file for the link's group, and the link program handing them to a
    stand-in wg through a private file, reporting set or not set and never the key."""

    def setUp(self):
        super().setUp()
        self.t = self.tmp / 'link'
        (self.t / 'bin').mkdir(parents=True)
        for name, body in (('wg', LINK_WG), ('ip', LINK_IP)):
            (self.t / 'bin' / name).write_text(body)
            (self.t / 'bin' / name).chmod(0o755)
        self.program = self.tmp / 'storageforge-sfnet-link'
        self.program.write_text(sfcontroller.LINK)
        sfnetwork.create(self.conn, 'gabe')
        for i, (host, _) in enumerate(self.HOSTS, 2):
            sfnetwork.join(self.conn, host, 'gabe')
            store(self.conn, host, [{'name': 'sf0', 'public_key': key(i), 'listen_port': 51903, 'peers': []}])
        sfnetwork.join_controller(self.conn, 'gabe')
        self.said(f'i\tsf0\t{key(1)}\t51903')

    def link(self):
        r = subprocess.run(['bash', str(self.program), 'once'], capture_output=True, text=True,
                           env={**os.environ, 'PATH': f'{self.t / "bin"}:{os.environ["PATH"]}', 'T': str(self.t), 'LINKPUB': key(1), 'TMPDIR': str(self.t),
                                'SF_WG_DIR': str(self.tmp / 'keys'), 'SF_WG_WANT': str(self.want), 'SF_WG_STATE': str(self.state)})
        return r.returncode, r.stdout + r.stderr

    def test_the_link_sets_each_peer_with_the_key_of_its_pair(self):
        self.assertEqual(sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault)['peers'], 2)
        names = {h: sfnetwork.psk_secret_name(sfnet.pair_key(NAME, h), 1) for h in ('nas', 'pi')}
        values = {h: self.value(names[h], h) for h in names}
        folder = self.want / 'sf0.psk.d'
        self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o750)
        self.assertEqual(sorted(p.name for p in folder.iterdir()), sorted(names.values()), 'one file per key, by name, and nothing else')
        for h, n in names.items():
            self.assertEqual(((folder / n).read_text(), stat.S_IMODE((folder / n).stat().st_mode)), (values[h] + '\n', 0o640))
        self.assertNotIn(values['nas'], (self.want / 'sf0.want').read_text())
        code, out = self.link()
        self.assertEqual(code, 0, out)
        peers = json.loads((self.t / 'peers.json').read_text())
        self.assertEqual({k: v[1] for k, v in peers.items()}, {key(2): values['nas'], key(3): values['pi']})
        modes = (self.t / 'modes').read_text().splitlines()
        self.assertEqual([m.split()[:2] for m in modes], [['600', '700']] * 2)
        self.assertFalse(any(Path(m.split()[2]).exists() for m in modes), 'the private copies are gone')
        said = (self.t / 'said').read_text()
        report = (self.state / 'sf0.state').read_text()
        for v in values.values():
            self.assertNotIn(v, said + out + report)
        self.assertIn(f'k\tsf0\t{key(2)}\t1\t{names["nas"]}', [line.rpartition('\t')[0] for line in report.splitlines()],
                      'the report says a key is set, and its name and when, nothing more')
        got = sfnetwork.status(self.conn)
        self.assertEqual(self.row(NAME)['psk'], {'nas': True, 'pi': True})
        self.assertNotIn(values['nas'], json.dumps(got, default=str))
        before = said
        self.assertEqual(self.link()[0], 0)
        self.assertEqual((self.t / 'said').read_text(), before, 'set once: a second pass changes nothing')
        # a rotation of the pair: the new key is written, the old file goes, and the link sets the new one
        sfnetwork.renew_psk(self.conn, 'gabe', 'nas')
        sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault)
        new = sfnetwork.psk_secret_name(sfnet.pair_key(NAME, 'nas'), 2)
        self.assertEqual(sorted(p.name for p in folder.iterdir()), sorted([new, names['pi']]))
        self.assertEqual(self.link()[0], 0)
        self.assertEqual(json.loads((self.t / 'peers.json').read_text())[key(2)][1], self.value(new, 'nas'))

    def value(self, name, host):
        with self.open_vault() as v:
            return v.credential(name, host=host, step='wg-peer')['password']

    def test_a_key_the_link_cannot_read_stops_it_and_no_peer_is_set_without_one(self):
        sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault)
        folder = self.want / 'sf0.psk.d'
        first = sorted(folder.iterdir())[0]
        first.write_text('not a key\n')
        code, out = self.link()
        self.assertEqual(code, 1)
        self.assertIn('x\ta preshared key the controller named cannot be read here', (self.state / 'sf0.state').read_text())
        peers = json.loads((self.t / 'peers.json').read_text()) if (self.t / 'peers.json').exists() else {}
        self.assertTrue(all(v[1] != '(none)' for v in peers.values()), f'never a peer without its key: {peers}')
        first.unlink()
        first.symlink_to(sorted(folder.iterdir())[0])
        self.assertEqual(self.link()[0], 1, 'nor one read through a link')

    def test_a_folder_that_is_a_link_gets_no_key(self):
        target = self.tmp / 'elsewhere'
        target.mkdir()
        (self.want / 'sf0.psk.d').symlink_to(target)
        with self.assertRaisesRegex(sfnet.NetworkError, 'not a folder'):
            sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault)
        self.assertEqual(list(target.iterdir()), [])



# ── a preshared key for a peer added in the Toolbox's WireGuard peer manager ──
class DevicePsk(test_toolbox.Base):
    """The peer manager's "Add a peer" is where a phone or a router is given a peer on a host, and is where the key is offered: made by
    default, none only when someone says so (WinBox's New WireGuard Peer, for devices and hosts, is test_wave_fixnet.WinBoxPsk)."""
    PEER = 'B' * 43 + '='

    def setUp(self):
        super().setUp()
        self.host('box', 'apt', ['wg'])
        self.read([])
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': VSECRET})
        env.start()
        self.addCleanup(env.stop)
        vault.Vault(self.db, self.conn, VSECRET.encode()).init()
        users.create(self.conn, 'admin', PW, 'admin')
        users.create(self.conn, 'op', PW, 'operator')
        self.web = server.create_app(server.App(self.db), SECRET)

    def read(self, peers):
        security._save_measurement(self.conn, 'box', 'infra', int(time.time()), 'measure',
                                   {'tools': ['wg'], 'access': {'wireguard': [{'name': 'wg0', 'public_key': 'A' * 43 + '=', 'listen_port': 51820, 'peers': peers}]}})

    def client(self, who='admin', fresh=True):
        c = self.web.test_client()
        self.assertEqual(sign_in(c, who).status_code, 200)
        if not fresh:
            with c.session_transaction() as sess:
                sess['auth_at'] = 0
        return c

    def add(self, c, **more):
        return c.post('/api/toolbox/box/wireguard/actions/add-peer', json={'values': {'iface': 'wg0', 'pubkey': self.PEER, 'allowed': '10.8.0.2/32', **more}})

    def test_a_generated_key_is_in_the_vault_for_this_host_and_shown_once(self):
        field = next(f for a in self.client('op').get('/api/toolbox/box/wireguard/actions').get_json()['actions'] if a['id'] == 'add-peer'
                     for f in a['fields'] if f['name'] == 'psk')
        self.assertEqual((field['options'], field.get('required')), (['none', 'generate'], None))
        self.assertEqual(self.add(self.client('op'), psk='generate').status_code, 403, 'making a vault secret takes keys.manage')
        self.assertTrue(self.add(self.client('admin', fresh=False), psk='generate').get_json().get('reauth'), 'and a fresh password')
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM change_plans'), 0)
        r = self.add(self.client(), psk='generate')
        self.assertEqual(r.status_code, 201, r.get_json())
        self.assertEqual(r.headers['Cache-Control'], 'no-store')
        got = r.get_json()
        name, value = got['psk']['name'], got['psk']['value']
        self.assertEqual(got['psk']['line'], f'PresharedKey = {value}')
        self.assertEqual(len(base64.b64decode(value, validate=True)), 32)
        self.assertEqual(name, tbadapters.wg_psk_name('box', 'wg0', self.PEER, 1))
        self.assertEqual(got['tasks'][0]['params']['psk'], name)
        meta = secretstore.meta(self.conn, name)
        self.assertEqual((meta['kind'], meta['policy']['hosts'], meta['policy']['steps']), ('wireguard-psk', ['box'], ['wg-peer']))
        with vault.Vault(self.db, self.conn).unlock() as v:
            self.assertEqual(v.credential(name, host='box', step='wg-peer')['password'], value)
            with self.assertRaises(vault.NotReleased):
                v.credential(name, host='nas', step='wg-peer')
        plan = changes.get_plan(self.conn, got['plan_id'])
        self.assertEqual(secretstore.plan_secrets(self.conn, plan), {'box': [(name, 'wg-peer', 'file')]}, 'the apply sends it to the host')
        self.assertEqual(changes.check(self.conn, changes.normalize({'name': 'x', 'tasks': plan['tasks']}))['crit'], 0)
        c = self.client('op')
        seen = [json.dumps(r, default=str) for r in self.conn.all('SELECT * FROM change_plans')]
        seen += [json.dumps(r, default=str) for r in self.conn.all('SELECT * FROM audit_log')]
        seen += [changes.script(self.conn, plan), c.get('/api/toolbox/box/wireguard/actions').get_data(as_text=True), c.get('/api/toolbox/installs').get_data(as_text=True)]
        self.assertNotIn(value, '\n'.join(seen))
        self.assertIn(name, '\n'.join(seen))
        # added again: a new key under a new name, and the old one is gone
        again = self.add(self.client(), psk='generate').get_json()['psk']
        self.assertEqual(again['name'], tbadapters.wg_psk_name('box', 'wg0', self.PEER, 2))
        self.assertNotEqual(again['value'], value)
        self.assertIsNone(secretstore.meta(self.conn, name))

    def test_a_key_is_made_by_default_and_none_is_a_choice_the_plan_warns_about(self):
        # (fixnet, downgrade-8: the default was none, and a peer without a key was staged in silence)
        c = self.client('op')
        self.assertEqual(self.add(c).status_code, 403, 'left empty, the field is generate, which makes a vault secret: keys.manage')
        self.assertEqual(self.add(c, psk='').status_code, 403)
        r = self.add(self.client())
        self.assertEqual(r.status_code, 201, r.get_json())
        self.assertEqual(r.get_json()['tasks'][0]['params']['psk'], r.get_json()['psk']['name'])
        made = secretstore.listing(self.conn)
        r = self.add(c, psk='none')
        self.assertEqual(r.status_code, 201, r.get_json())
        self.assertEqual((r.get_json()['tasks'][0]['params']['psk'], 'psk' in r.get_json()), ('', False))
        check = changes.check(self.conn, changes.get_plan(self.conn, r.get_json()['plan_id']))
        self.assertTrue(any("handshake is X25519 alone" in i['text'] and i['level'] == 'warn' for t in check['tasks'] for i in t['items']), check)
        self.assertEqual(self.add(c, psk='mine').status_code, 400)
        self.assertEqual(self.add(c, psk='none', psk_secret='someone-elses').get_json()['tasks'][0]['params']['psk'], '', 'a name only stage_action gives')
        self.assertEqual(secretstore.listing(self.conn), made, 'none makes nothing')

    def test_a_locked_vault_saves_no_plan_and_makes_no_key(self):
        os.environ.pop('STORAGEFORGE_VAULT_SECRET')
        r = self.add(self.client(), psk='generate')
        self.assertEqual(r.status_code, 400)
        self.assertIn('vault', r.get_json()['error'])
        self.assertEqual((self.conn.scalar('SELECT count(*) FROM change_plans'), secretstore.listing(self.conn)), (0, []))

    def test_the_peer_template_says_where_the_key_goes_and_never_has_it(self):
        self.read([{'public_key': self.PEER, 'allowed_ips': ['10.8.0.2/32'], 'psk': True}, {'public_key': 'C' * 43 + '=', 'allowed_ips': ['10.8.0.3/32'], 'psk': False}])
        reading = inframeasure.reading(self.conn, 'box')
        peers = tbadapters.ADAPTERS['wireguard'].status(reading, {'host': 'box'}, None)['peers']
        configs = {p['public_key']: p['config'] for p in peers}
        self.assertIn('PresharedKey = <the preshared key shown when this peer was added>', configs[self.PEER])
        self.assertNotIn('PresharedKey', configs['C' * 43 + '='])


try:
    import test_wave_keys
except ImportError:
    from tests import test_wave_keys


class SfnetPskPage(test_wave_keys.SfnetDirectoryCase):
    """The network page's preshared key panel, run as the browser runs sfnetview.js against the real routes: each pair and whether
    its ends hold the key, the request for new keys, and never the key itself."""

    def test_the_panel_shows_each_pair_asks_for_new_keys_and_never_holds_a_key(self):
        admin = self.client()
        script = r"""
globalThis.loadInfra = async () => {};
// infTable asks whether a cell is a DOM node: the harness's elements and text nodes are
globalThis.Node ??= class { static [Symbol.hasInstance](x) { return !!x && typeof x === 'object' && 'nodeType' in x; } };
const draw = async () => { document.body.replaceChildren(sfnPsk(await getJSON('/api/sfnet'), true)); return document.querySelector('#sfn-psk').textContent; };
const before = await draw();
done({ before });
"""
        got, _ = self.page(admin, script, ('infraview.js', 'sfnetview.js'))
        self.assertIn('Preshared keys', got['before'])
        self.assertIn('nas and web', got['before'])
        self.assertIn('none yet: the next plan makes it', got['before'])
        plan = admin.post('/api/sfnet/plan', json={})
        self.assertEqual(plan.status_code, 200, plan.get_data(as_text=True))
        name = sfnetwork._psk_state(self.conn)['pairs']['nas\nweb']['secret']
        with vault.Vault(self.db, self.conn).unlock() as v:
            value = v.credential(name, host='nas', step='wg-peer')['password']
        self.assertEqual(len(base64.b64decode(value)), 32)
        script = r"""
globalThis.loadInfra = async () => {};
// infTable asks whether a cell is a DOM node: the harness's elements and text nodes are
globalThis.Node ??= class { static [Symbol.hasInstance](x) { return !!x && typeof x === 'object' && 'nodeType' in x; } };
const draw = async () => { document.body.replaceChildren(sfnPsk(await getJSON('/api/sfnet'), true)); return document.querySelector('#sfn-psk').textContent; };
const made = await draw();
byText('button', 'New preshared keys').click();
const dlg = await until(openDialog, 'the confirmation');
const asked = dlg.textContent;
dlg.querySelector('button[type=submit]').click();
await until(() => REQUESTS.some((r) => r.path === '/api/sfnet/psk' && r.method === 'POST'), 'the request for new keys');
await sleep(20);
const after = await draw();
done({ made, asked, after });
"""
        got, seen = self.page(admin, script, ('infraview.js', 'sfnetview.js'))
        self.assertIn('made ', got['made'])
        self.assertIn('nas: not seen yet', got['made'], 'no reading has shown the peer, or its key, on either end')
        self.assertNotIn('holds it', got['made'])
        self.assertIn('old keys are removed from the vault', got['asked'])
        self.assertEqual(self.sent(seen, 'POST', '/api/sfnet/psk'), [{}])
        self.assertEqual([s['status'] for s in seen if s['path'] == '/api/sfnet/psk'], [200])
        self.assertIn('a new key at the next plan', got['after'])
        self.assertEqual(sfnetwork._psk_state(self.conn)['renew'], ['nas\nweb'])
        for s in seen:
            self.assertNotIn(value, s['reply'], s['path'])


if __name__ == '__main__':
    unittest.main()
