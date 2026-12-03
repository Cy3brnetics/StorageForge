"""Post-quantum networking (the pqnet package of the post-quantum wave): the proxy's TLS 1.3 with hybrid ML-KEM groups, proved
with the real openssl against the groups and suites parsed out of the configurations; which group a session and a host's report
used, believed only from the proxy; and WireGuard preshared keys for SFNet pairs, the controller's link and device peers, run
against stand-in wg, with the key looked for everywhere it must not be."""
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

try:
    import dbfactory
except ImportError:      # run as tests.test_x from the project folder
    from tests import dbfactory
from storageforge_index import alerts, pqtls, server, users, vault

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
    text = (DOCKER / name).read_text()
    for inc in re.findall(r'^\s*include\s+([^;]+);', text, re.M):
        text += '\n' + (DOCKER / inc.strip()).read_text()
    text = re.sub(r'#[^\n]*', '', text)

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
        m = re.search(r'Negotiated TLS1\.3 group: (\S+)', out) or re.search(r'Peer Temp Key: ([A-Za-z0-9]+),', out)
        return m[1] if m else None

    def connect(self, port: int, *args) -> tuple[int, str]:
        r = subprocess.run(['openssl', 's_client', '-connect', f'127.0.0.1:{port}', '-brief', *args], input='', capture_output=True, text=True, timeout=20)
        return r.returncode, r.stdout + r.stderr

    def test_the_default_prefers_hybrid_groups_and_keeps_x25519_for_old_curl(self):
        conf = nginx_tls('nginx.conf')
        self.assertEqual(conf['groups'].split(':'), ['X25519MLKEM768', 'SecP384r1MLKEM1024', 'SecP256r1MLKEM768', 'X25519'])
        port = self.serve(conf)
        for group in ('X25519MLKEM768', 'SecP384r1MLKEM1024', 'SecP256r1MLKEM768', 'X25519'):
            rc, out = self.connect(port, '-groups', group)
            self.assertEqual(rc, 0, out)
            self.assertEqual(self.negotiated(out), group, out)
        # as browsers, Go and OpenSSL 3.5 clients offer them: the hybrid group first, X25519 after it
        rc, out = self.connect(port, '-groups', 'X25519MLKEM768:X25519')
        self.assertEqual(self.negotiated(out), 'X25519MLKEM768', 'a client offering both gets the hybrid one')
        self.assertNotEqual(self.connect(port, '-groups', 'secp256r1')[0], 0, 'a classical NIST curve alone is not offered')

    def test_pq_only_refuses_a_client_without_a_hybrid_group(self):
        conf = nginx_tls('nginx-pq-only.conf')
        self.assertEqual(conf['groups'].split(':'), ['X25519MLKEM768', 'SecP384r1MLKEM1024', 'SecP256r1MLKEM768'])
        port = self.serve(conf)
        rc, out = self.connect(port, '-groups', 'X25519MLKEM768')
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.negotiated(out), 'X25519MLKEM768', out)
        rc, out = self.connect(port, '-groups', 'X25519')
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
            self.assertEqual(nginx_tls(name)['headers'], {'X-SF-TLS-Group': '$ssl_curve', 'X-SF-TLS-Protocol': '$ssl_protocol'})

    @unittest.skipUnless(shutil.which('nginx'), 'nginx is not installed here: the Dockerfile\'s proxy-check stage runs nginx -t')
    def test_nginx_takes_both_configurations(self):
        work = self.dir / 'nginx'
        work.mkdir(exist_ok=True)
        http = (DOCKER / 'nginx-http.conf').read_text().replace('/run/secrets/tls_cert', str(self.dir / 'cert.pem')).replace('/run/secrets/tls_key', str(self.dir / 'key.pem'))
        (work / 'nginx-http.conf').write_text(http.replace('/tmp/', f'{work}/'))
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


class Visible(unittest.TestCase):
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

    def app(self, hops=1, proxy='127.0.0.2'):
        return server.create_app(server.App(self.db), SECRET, secure_cookies=False, proxy_hops=hops, proxy_host=proxy)

    def login(self, web, peer, group='0x11ec', protocol='TLSv1.3', password=PW):
        client = web.test_client()
        r = client.post('/api/login', json={'username': 'alice', 'password': password}, environ_base={'REMOTE_ADDR': peer},
                        headers={'X-SF-TLS-Group': group, 'X-SF-TLS-Protocol': protocol, 'X-Forwarded-For': '203.0.113.7'})
        last = vault.AuditLog(self.db, self.conn, None).tail(1)[0]
        return client, r, last

    def me(self, client, peer, group='0x11ec'):
        r = client.get('/api/me', environ_base={'REMOTE_ADDR': peer},
                       headers={'X-SF-TLS-Group': group, 'X-SF-TLS-Protocol': 'TLSv1.3', 'X-Forwarded-For': '203.0.113.7'})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()['tls']

    def test_sign_in_through_the_proxy_records_the_group(self):
        client, r, last = self.login(self.app(), '127.0.0.2')
        self.assertEqual(r.status_code, 200)
        self.assertEqual((last['action'], last['detail']['tls']), ('web.login', 'signed in over TLSv1.3, X25519MLKEM768 (post-quantum)'))
        self.assertEqual(self.me(client, '127.0.0.2'), {'group': 'X25519MLKEM768', 'protocol': 'TLSv1.3', 'kind': 'post-quantum',
                                                        'text': 'TLSv1.3, X25519MLKEM768 (post-quantum)'})
        self.assertEqual(self.me(client, '127.0.0.2', 'X25519')['kind'], 'classical', 'each request says its own connection')
        client, r, last = self.login(self.app(), '127.0.0.2', group='x25519')
        self.assertEqual(last['detail']['tls'], 'signed in over TLSv1.3, X25519 (classical: no post-quantum key exchange)')
        _, r, last = self.login(self.app(), '127.0.0.2', password='wrong password!!')
        self.assertEqual((r.status_code, last['outcome'], last['detail']['tls']), (401, 'denied', 'TLSv1.3, X25519MLKEM768 (post-quantum)'))

    def test_a_spoofed_header_from_a_direct_client_is_ignored(self):
        client, r, last = self.login(self.app(), '10.0.0.9')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(last['detail']['tls'], 'signed in over not known (not through the proxy)')
        self.assertEqual(self.me(client, '10.0.0.9')['kind'], 'unknown')
        self.assertEqual(self.me(client, '10.0.0.9')['group'], None)

    def test_without_a_proxy_or_behind_a_second_one_nothing_is_believed(self):
        for web in (self.app(hops=0, proxy=''), self.app(hops=2)):
            client, r, last = self.login(web, '127.0.0.2')
            self.assertEqual(r.status_code, 200)
            self.assertEqual(last['detail']['tls'], 'signed in over not known (not through the proxy)')
            self.assertEqual(self.me(client, '127.0.0.2')['kind'], 'unknown')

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
const document = { createElement: el, querySelector: () => null, getElementById: () => null, addEventListener() {} };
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
    """The badge of the account area, run as the browser runs chrome.js, with the DOM stood in for."""

    def js(self, expr):
        with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False) as f:
            f.write(BADGE_HARNESS)
        self.addCleanup(os.unlink, f.name)
        r = subprocess.run(['node', f.name, json.dumps([str(STATIC / 'kernel.js'), str(STATIC / 'chrome.js')]), expr],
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


if __name__ == '__main__':
    unittest.main()
