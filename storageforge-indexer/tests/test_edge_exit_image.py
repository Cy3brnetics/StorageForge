"""The exit's image, run by the real Docker, on a network made for the test and removed after it:

    RulesInNginx    access rules compiled for a resource and served by the image's nginx, asked by clients at addresses of their own:
                    the first rule that matches decides, no rule matching is deny, a close is no answer at all; the WAF blocks; a
                    target that is down is passed over; no log holds a request body; with GeoIP databases, rules by country and
                    network decide, and an address the databases do not know is denied by a deny
    SignInPicks     the exit's nginx and its Authelia together: people signed in with two factors get what the rule nginx picked gives
                    them, however the request is written (a query string, dots, a #), and with lists that hold countries or nothing
    AutheliaTakes   the access_control the controller writes for an exit, read by the pinned Authelia's validate-config
    Pebble          acme.sh in the image getting a certificate from Pebble (Let's Encrypt's test authority) over HTTP-01 through
                    the exit's own nginx

The image is the caller's, built before:

    docker build --target edgeexit -t edgeexit-test:1 .
    STORAGEFORGE_TEST_EDGEEXIT_IMAGE=edgeexit-test:1 python -m unittest test_edge_exit_image
"""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from storageforge_edge import compile_nginx as cn
from storageforge_edge import exit as ex
from storageforge_edge import samplemmdb, tls

IMAGE = os.environ.get('STORAGEFORGE_TEST_EDGEEXIT_IMAGE')
AUTHELIA_IMAGE = 'docker.io/authelia/authelia:4.39.28@sha256:bd97cff4fcbf715b5ff1f9ae286afbe6033afce385302520b0368122d43a6f54'
PEBBLE_IMAGE = 'ghcr.io/letsencrypt/pebble:2.10.3@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef'
PY = '/opt/venv/bin/python'

# a target that answers 200 to anything, saying which target it is, what it was asked, and who the exit said signed in
TARGET = r'''
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def answer(self):
        n = int(self.headers.get('Content-Length') or 0)
        self.rfile.read(n)
        body = f'target {sys.argv[1]} {self.command} {self.path} user={self.headers.get("Remote-User", "")} groups={self.headers.get("Remote-Groups", "")}'.encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    do_GET = do_POST = do_HEAD = answer
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(('0.0.0.0', 8080), H).serve_forever()
'''

# a client: curl for each request, its status (000 when the exit closed the connection with no answer)
CLIENT = r'''
import json, subprocess, sys
out = []
for host, method, path, body in json.loads(sys.argv[1]):
    argv = ['curl', '-sk', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '10', '-X', method,
            '--resolve', f'{host}:443:{sys.argv[2]}', f'https://{host}{path}']
    if body:
        argv += ['--data', body]
    out.append(subprocess.run(argv, capture_output=True, text=True).stdout or '000')
print(json.dumps(out))
'''

# the exit's nginx from a set in /set, as the exit runs it, without the firewall (that needs NET_ADMIN and is tested in test_edge_exit)
SERVE = r'''
import pathlib, subprocess, sys
from storageforge_edge import exit as e
state = pathlib.Path('/var/lib/storageforge-edge-exit')
files = e.read_set(pathlib.Path('/set'))
for db in pathlib.Path('/set/geoip').glob('*.mmdb'):
    e._write(state / 'geoip' / db.name, db.read_bytes(), 0o600)
e.put_live(files, state)
e.AuditSink()
sys.exit(subprocess.call(['/usr/bin/nginx', '-e', 'stderr', '-c', str(e.live_conf() / 'nginx.conf'), '-g', 'daemon off;']))
'''


def docker(*args, check=True, timeout=180, input=None):
    got = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout, input=input)
    if check and got.returncode != 0:
        raise AssertionError(f'docker {" ".join(args)}: {got.stdout}{got.stderr}')
    return got


class DockerCase(unittest.TestCase):
    """A network of the test's own (internal: nothing on it reaches out) with a free /24, and every container removed after."""

    def setUp(self):
        self.tag = secrets.token_hex(4)
        self.net, self.containers = f'sfe-exit-test-{self.tag}', []
        for _ in range(20):
            third = secrets.randbelow(200) + 20
            self.prefix = f'172.30.{third}'
            if docker('network', 'create', '--internal', '--subnet', f'{self.prefix}.0/24', self.net, check=False).returncode == 0:
                break
        else:
            self.skipTest('no free /24 for a test network')
        self.addCleanup(self.clean)
        self.tmp = Path(tempfile.mkdtemp(prefix='sfe-exit-image-'))
        os.chmod(self.tmp, 0o755)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def clean(self):
        if self.containers:
            docker('rm', '-f', '-v', *self.containers, check=False)
        docker('network', 'rm', self.net, check=False)

    def run_container(self, name, ip, *args):
        """args: docker run's options, then the image and its command."""
        full = f'{self.net}-{name}'
        self.containers.append(full)
        docker('run', '-d', '--name', full, '--network', self.net, '--ip', f'{self.prefix}.{ip}', *args)
        return full

    def ask(self, ip, requests, exit_ip):
        name = f'{self.net}-client{ip}'
        got = docker('run', '--rm', '--name', name, '--network', self.net, '--ip', f'{self.prefix}.{ip}', '--entrypoint', PY, IMAGE,
                     '-c', CLIENT, json.dumps(requests), f'{self.prefix}.{exit_ip}', timeout=300)
        return json.loads(got.stdout.strip().splitlines()[-1])

    def wait_for(self, what, test, seconds=60):
        end = time.time() + seconds
        while time.time() < end:
            if test():
                return
            time.sleep(0.5)
        self.fail(f'{what} did not happen in {seconds} s')


class ServedCase(DockerCase):
    SERVE = SERVE

    def serve(self, files: dict, databases: dict | None = None) -> str:
        folder = self.tmp / 'set' / 'exit'
        for rel, text in files.items():
            ex._write(folder / rel, text, 0o644)
        for name, data in (databases or {}).items():
            ex._write(self.tmp / 'set' / 'geoip' / name, data, 0o644)
        for d in [self.tmp / 'set', *[p for p in (self.tmp / 'set').rglob('*') if p.is_dir()]]:
            os.chmod(d, 0o755)
        name = self.run_container('exit', 2, '--read-only', '--tmpfs', '/tmp', '--tmpfs', '/run/storageforge-edge-exit:mode=0711',
                                  '--tmpfs', '/var/lib/storageforge-edge-exit:mode=0700', '--tmpfs', '/etc/storageforge-edge',
                                  '--tmpfs', '/var/log/storageforge-edge-exit:mode=0755', '-v', f'{self.tmp / "set"}:/set:ro',
                                  '-e', 'STORAGEFORGE_EDGE_EXIT_GEOIP=off', '--entrypoint', PY, IMAGE, '-c', self.SERVE)
        self.wait_for('the exit\'s nginx listening',
                      lambda: docker('exec', name, 'sh', '-c', 'test -s /run/storageforge-edge-exit/nginx.pid', check=False).returncode == 0
                      or docker('inspect', '-f', '{{.State.Running}}', name, check=False).stdout.strip() == 'false')
        state = docker('inspect', '-f', '{{.State.Running}}', name).stdout.strip()
        if state != 'true':
            self.fail('the exit stopped: ' + docker('logs', name, check=False).stderr[-3000:])
        return name

    def logs(self, name):
        return docker('exec', name, 'sh', '-c', 'cat /var/log/storageforge-edge-exit/*', check=False).stdout


@unittest.skipUnless(shutil.which('docker') and IMAGE, 'needs docker and STORAGEFORGE_TEST_EDGEEXIT_IMAGE')
class RulesInNginx(ServedCase):
    def test_first_match_default_deny_close_waf_and_failover(self):
        P = self.prefix
        c1, c2, c3, c4, c5 = (f'{P}.{n}' for n in (21, 22, 23, 24, 25))
        self.run_container('t1', 10, '--read-only', '--entrypoint', PY, IMAGE, '-c', TARGET, 't1')
        rules = [{'action': 'deny', 'match': {'source': [c3]}, 'close': True},
                 {'action': 'allow-no-login', 'match': {'source': ['any'], 'path_exact': '/health', 'methods': ['GET', 'HEAD']}},
                 {'action': 'deny', 'match': {'source': [c2], 'path': '/private'}},
                 {'action': 'allow', 'match': {'source': [c1, c2]}},
                 {'action': 'allow', 'match': {'source': [c4], 'path_regex': '^/api/', 'hosts': ['web.example.test']}}]
        # two targets: one is there, the other (.11) never answers, so nginx passes over it (max_fails)
        web = {'name': 'web', 'domain': 'web.example.test', 'protocol': 'http', 'waf_mode': 'block', 'paranoia': 1, 'login': 'none',
               'balance': 'round_robin', 'rules': rules,
               'targets': [{'address': f'{P}.10', 'port': 8080, 'site': 'a'}, {'address': f'{P}.11', 'port': 8080, 'site': 'b'}]}
        closed = {'name': 'closed', 'domain': 'closed.example.test', 'protocol': 'http', 'rules': [],
                  'targets': [{'address': f'{P}.10', 'port': 8080, 'site': 'a'}]}
        now = int(time.time())
        files = {'nginx.conf': cn.main_conf(), **cn.common_files(), **cn.error_pages(''),
                 'http/web.conf': cn.http_conf(web, {}, now), 'modsec/web.conf': cn.modsec_conf(web, now),
                 'http/closed.conf': cn.http_conf(closed, {}, now), 'modsec/closed.conf': cn.modsec_conf(closed, now),
                 'certs.json': json.dumps({'domains': [{'domain': 'web.example.test'}, {'domain': 'closed.example.test'}]})}
        exit_ = self.serve(files)
        W = 'web.example.test'
        table = {  # client: [(host, method, path, body), expected]
            21: [((W, 'GET', '/', ''), '200'), ((W, 'GET', '/private/x', ''), '200'), ((W, 'GET', '/health', ''), '200'),
                 ((W, 'GET', '/a', ''), '200'), ((W, 'GET', '/b', ''), '200'), ((W, 'GET', '/c', ''), '200'),
                 (('closed.example.test', 'GET', '/', ''), '403'), (('other.example.test', 'GET', '/', ''), '000'),
                 ((W, 'GET', '/?q=<script>alert(1)</script>', ''), '403'),
                 ((W, 'GET', '/?file=../../../../etc/passwd', ''), '403'),
                 ((W, 'POST', '/form', 'note=BODY-SECRET-7f3a9&comment=hello'), '200'),
                 ((W, 'POST', '/form', 'note=BODY-SECRET-7f3a9&q=<script>alert(1)</script>'), '403')],
            22: [((W, 'GET', '/', ''), '200'), ((W, 'GET', '/private/x', ''), '403'), ((W, 'GET', '/health', ''), '200')],
            23: [((W, 'GET', '/', ''), '000'), ((W, 'GET', '/health', ''), '000')],
            24: [((W, 'GET', '/', ''), '403'), ((W, 'GET', '/api/x', ''), '200'), ((W, 'GET', '/health', ''), '200'),
                 ((W, 'POST', '/health', 'x=1'), '403')],
            25: [((W, 'GET', '/', ''), '403'), ((W, 'GET', '/health', ''), '200'), ((W, 'HEAD', '/health', ''), '200')],
        }
        for ip, rows in table.items():
            got = self.ask(ip, [list(r) for r, _ in rows], 2)
            self.assertEqual(list(zip([r for r, _ in rows], got)), list(zip([r for r, _ in rows], [w for _, w in rows])), f'client .{ip}')
        logs = self.logs(exit_)
        self.assertNotIn('BODY-SECRET-7f3a9', logs, 'no request body in any log')
        access = docker('exec', exit_, 'sh', '-c', 'cat /var/log/storageforge-edge-exit/access.*').stdout
        self.assertNotIn('<script', access, 'no query string in the access logs')
        self.assertNotIn('passwd', access)
        self.assertNotIn('/.sfe-error/', access, 'the path asked for, not the error page\'s')
        audit = [json.loads(l) for l in docker('exec', exit_, 'cat', '/var/log/storageforge-edge-exit/modsec_audit.json').stdout.splitlines()]
        self.assertEqual(len(audit), 3, 'one entry per request a rule matched, none for what nginx refused itself')
        self.assertEqual({r['ruleId'] for r in audit[0]['rules']} >= {'941100', '949110'}, True, audit[0])
        self.assertIn('930120', {r['ruleId'] for r in audit[1]['rules']})
        self.assertEqual([(a['path'], a['status'], a['blocked']) for a in audit], [('/', 403, True), ('/', 403, True), ('/form', 403, True)])
        for matched in ('<script', 'alert(', 'passwd', 'BODY-SECRET'):
            self.assertNotIn(matched, json.dumps(audit), 'what a rule matched is never kept')
        lines = [json.loads(l) for l in docker('exec', exit_, 'cat', '/var/log/storageforge-edge-exit/access.json').stdout.splitlines() if l]
        verdicts = {(l['client'].rsplit('.', 1)[1], l['path'], l['status']): (l['verdict'], l['rule']) for l in lines}
        self.assertEqual(verdicts[('22', '/private/x', 403)], ('deny', '3'))
        self.assertEqual(verdicts[('25', '/', 403)], ('deny', 'default'))
        self.assertEqual(verdicts[('24', '/api/x', 200)], ('allow', '5'))
        self.assertEqual({l['group'] for l in lines if l['tls']} - set(tls.HYBRIDS), set(), 'curl here speaks a hybrid group (which one is its OpenSSL\'s choice)')

    def test_rules_by_country_and_network_with_the_databases(self):
        P = self.prefix
        self.run_container('t1', 10, '--read-only', '--entrypoint', PY, IMAGE, '-c', TARGET, 't1')
        anyone = {'action': 'allow', 'match': {'source': ['any']}}
        rules = {'nocountry': [{'action': 'deny', 'match': {'country': ['RU']}}, anyone],
                 'noasn': [{'action': 'deny', 'match': {'asn': [64512]}}, anyone],
                 'nosource': [{'action': 'deny', 'match': {'source': ['@blocked']}}, anyone],
                 'onlyde': [{'action': 'allow', 'match': {'source': ['@home']}}]}
        lists, now = {'blocked': ['country:RU'], 'home': ['country:DE']}, int(time.time())
        files = {'nginx.conf': cn.main_conf(), **cn.common_files(), **cn.error_pages(''),
                 'certs.json': json.dumps({'domains': [{'domain': f'{n}.example.test'} for n in rules]})}
        for name, rows in rules.items():
            res = {'name': name, 'domain': f'{name}.example.test', 'protocol': 'http', 'waf_mode': 'block', 'paranoia': 1, 'login': 'none',
                   'rules': rows, 'targets': [{'address': f'{P}.10', 'port': 8080, 'site': 'a'}]}
            files[f'http/{name}.conf'], files[f'modsec/{name}.conf'] = cn.http_conf(res, lists, now), cn.modsec_conf(res, now)
        files['stream/tcp.conf'] = cn.stream_conf({'name': 'tcp', 'protocol': 'tcp', 'port': 2222, 'rules': rules['nocountry'],
                                                   'targets': [{'address': f'{P}.10', 'port': 8080, 'site': 'a'}]}, lists)
        exit_ = self.serve(files, {'country.mmdb': samplemmdb.country({f'{P}.21/32': 'DE', f'{P}.22/32': 'RU'}),
                                   'asn.mmdb': samplemmdb.asn({f'{P}.21/32': (64500, 'Sample One'), f'{P}.22/32': (64512, 'Sample Two')})})
        # .23 is in neither database
        want = {21: ['200', '200', '200', '200'], 22: ['403', '403', '403', '403'], 23: ['403', '403', '403', '403']}
        for ip, codes in want.items():
            self.assertEqual(self.ask(ip, [[f'{n}.example.test', 'GET', '/', ''] for n in rules], 2), codes, f'{list(rules)} from .{ip}')
        for ip, answers in ((21, True), (22, False), (23, False)):
            got = docker('run', '--rm', '--name', f'{self.net}-tcp{ip}', '--network', self.net, '--ip', f'{P}.{ip}', '--entrypoint', 'curl', IMAGE,
                         '-s', '--max-time', '10', f'http://{P}.2:2222/', check=False).stdout
            self.assertEqual(got.startswith('target t1'), answers, f'TCP from .{ip}: {got!r}')
        for log in ('access.json', 'stream.json'):
            lines = [json.loads(l) for l in docker('exec', exit_, 'cat', f'/var/log/storageforge-edge-exit/{log}').stdout.splitlines() if l]
            self.assertEqual({(l['client'].rsplit('.', 1)[1], l['country'], l['asn'], l['asn_org']) for l in lines},
                             {('21', 'DE', '64500', 'Sample One'), ('22', 'RU', '64512', 'Sample Two'), ('23', '', '', '')}, log)


# the exit's Authelia, as the exit runs it, with the test's users in place of the ones a controller seals
SIGNIN = """
import pathlib
from storageforge_edge import exit as e
e.signin_users = lambda *a, **k: pathlib.Path('/set/users.yml').read_bytes()
""" + SERVE.replace("e.AuditSink()", "e.AuditSink()\nsignin = e.Signin(state)\nprint(signin.sync(files), flush=True)")

# people at a raw client (no browser or curl sends a # or keeps /../): each signs in at the portal, then asks; [status, body or Location]
PEOPLE = r'''
import base64, hashlib, hmac, http.client, http.cookies, json, socket, ssl, struct, sys, time
ip, people = sys.argv[1], json.loads(sys.argv[2])
ctx = ssl._create_unverified_context()
def ask(host, method, target, jar, body=None):
    c = http.client.HTTPSConnection(host, timeout=20, context=ctx)
    c.sock = ctx.wrap_socket(socket.create_connection((ip, 443), 20), server_hostname=host)
    data = json.dumps(body).encode() if body else b''
    c.putrequest(method, target)
    for k, v in {'Content-Type': 'application/json', 'Content-Length': str(len(data)), 'Accept': 'text/html', 'Origin': f'https://{host}',
                 **({'Cookie': '; '.join(f'{k}={v}' for k, v in jar.items())} if jar else {})}.items():
        c.putheader(k, v)
    c.endheaders(data)
    r = c.getresponse()
    for h in r.headers.get_all('Set-Cookie') or []:
        for m in http.cookies.SimpleCookie(h).values():
            jar[m.key] = m.value
    return [r.status, r.headers.get('Location') or r.read()[:300].decode(errors='replace')]
def totp(secret):
    h = hmac.new(base64.b32decode(secret + '=' * (-len(secret) % 8)), struct.pack('>Q', int(time.time()) // 30), hashlib.sha1).digest()
    o = h[-1] & 15
    return '%06d' % ((struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000)
out = {}
for who, (password, secret, targets) in people.items():
    jar = {}
    if secret:
        for path, body in (('/api/firstfactor', {'username': who, 'password': password, 'keepMeLoggedIn': False}),
                           ('/api/secondfactor/totp', {'token': totp(secret)})):
            got = ask('auth.example.test', 'POST', path, jar, body)
            if got[0] != 200:
                sys.exit(f'{who} {path}: {got}')
    out[who] = [ask('web.example.test', 'GET', t, jar) for t in targets]
print(json.dumps(out))
'''


@unittest.skipUnless(shutil.which('docker') and IMAGE, 'needs docker and STORAGEFORGE_TEST_EDGEEXIT_IMAGE')
class SignInPicks(ServedCase):
    SERVE = SIGNIN

    def test_people_get_what_the_rule_nginx_picked_gives_them(self):
        from storageforge_edge import authelia
        def group(name, source='any', **match):
            return {'action': 'require-group', 'match': {'source': [source], **match}, 'groups': [name]}
        lists = {'eu': ['country:DE'], 'empty': []}
        portal = {'portal': 'auth.example.test', 'cookie_domain': 'example.test'}
        now = int(time.time())
        self.run_container('t1', 10, '--read-only', '--entrypoint', PY, IMAGE, '-c', TARGET, 't1')
        # the WAF only looks (detect): what is refused here is refused by the rules
        web = {'name': 'web', 'domain': 'web.example.test', 'protocol': 'http', 'waf_mode': 'detect', 'detect_until': now + 86400,
               'login': 'authelia', 'rate_limit': '500r/s', 'signin': portal, 'targets': [{'address': f'{self.prefix}.10', 'port': 8080, 'site': 'a'}],
               'rules': [group('admins', path_regex='^/admin(/|$)'), group('staff', path_regex=r'\.(css|js)$'), group('admins', path='/secret'),
                         group('staff', path='/pub/', path_regex=r'\.txt$'), group('admins', path='/pub/'),
                         group('staff', '@eu', path='/geo'), group('admins', path='/geo'),
                         group('staff', '@empty', path='/none'), group('admins', path='/none'),
                         {'action': 'allow', 'match': {'source': ['any']}}]}
        files = {'nginx.conf': cn.main_conf(), **cn.common_files(), **cn.error_pages(''),
                 'http/web.conf': cn.http_conf(web, lists, now), 'modsec/web.conf': cn.modsec_conf(web, now),
                 'http/_signin.conf': cn.portal_conf(portal, [web], lists), 'modsec/_signin.conf': cn.portal_modsec_conf(portal, now),
                 'authelia/access_control.yml': cn.authelia_yaml(cn.authelia_access_control([web])),
                 'authelia/login.json': json.dumps({**portal, 'name': '', 'logo': '', 'favicon': '', 'users': None}),
                 'certs.json': json.dumps({'domains': [{'domain': 'web.example.test'}, {'domain': 'auth.example.test'}]})}
        password = 'a long enough password'
        groups = {'alice': 'admins', 'bob': 'staff'}
        (self.tmp / 'set').mkdir()
        (self.tmp / 'set' / 'users.yml').write_text(json.dumps({'users': {
            who: {'displayname': who, 'email': f'{who}@example.test', 'password': authelia.hash_password(password), 'groups': [g]}
            for who, g in groups.items()}}))
        exit_ = self.serve(files)
        secrets_ = {}

        def ready(who):
            got = docker('exec', exit_, 'storageforge-edge-exit', 'login', 'totp', who, check=False)
            if 'secret=' in got.stdout:
                secrets_[who] = got.stdout.split('secret=')[1].split('&')[0].split("'")[0].strip()
            return who in secrets_
        self.wait_for('Authelia answering', lambda: docker('exec', exit_, PY, '-c', "import socket; socket.create_connection(('127.0.0.1', 9091), 2)",
                                                            check=False).returncode == 0)
        for who in groups:
            self.wait_for(f'a TOTP secret for {who}', lambda: ready(who))
        staff = cn._ask_key([['group:staff']])
        table = {   # what is asked: who gets it
            '/admin': 'alice', '/admin?x': 'alice', '/admin/': 'alice', '/admin/.': 'alice', '/admin/x#/../../public': 'alice',
            '/secret': 'alice', '/secret/x?y=.css': 'alice', f'/secret/x?sfe-rule={staff}': 'alice', '/secret/x?sfe-rule=any': 'alice',
            '/secret/x#/../../a.css': 'alice', '/site.css': 'bob', '/site.css?v=1': 'bob',
            '/pub/a': 'alice', '/pub/a?b=.txt': 'alice', '/pub/a.txt': 'bob', '/geo': 'alice', '/none': 'alice',
            '/': 'both', '/public?a=1&b=2': 'both'}
        targets = list(table)
        got = docker('run', '--rm', '--name', f'{self.net}-people', '--network', self.net, '--ip', f'{self.prefix}.21', '--entrypoint', PY, IMAGE,
                     '-c', PEOPLE, f'{self.prefix}.2', json.dumps({
                         **{who: [password, secrets_[who], targets] for who in groups}, 'nobody': ['', '', targets]}), check=False)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr + docker('logs', exit_, check=False).stdout[-3000:])
        got = json.loads(got.stdout.strip().splitlines()[-1])
        for who in groups:
            self.assertEqual({t: s for t, (s, _) in zip(targets, got[who])}, {t: 200 if w in (who, 'both') else 403 for t, w in table.items()}, who)
            for t, (status, body) in zip(targets, got[who]):
                if status == 200:
                    self.assertTrue(body.startswith(f'target t1 GET {t} user='), f'the target is sent what was asked: {body}')
        # nobody signed in: to the portal, which sends them back to what they asked, with nothing of the exit's in it
        for t, (status, where) in zip(targets, got['nobody']):
            self.assertEqual(status, 302, t)
            self.assertEqual(parse_qs(urlsplit(where).query)['rd'], [f'https://web.example.test{t}'.replace('#', '%23')])


@unittest.skipUnless(shutil.which('docker'), 'needs docker')
class AutheliaTakes(unittest.TestCase):
    def test_the_pinned_authelia_takes_the_exit_access_control(self):
        import yaml
        from test_edge_authelia import PASSWORD, run_cli
        from storageforge_edge import authelia
        if docker('image', 'inspect', AUTHELIA_IMAGE, check=False).returncode != 0:
            self.skipTest('the pinned Authelia image is not here (test_edge_authelia pulls it)')
        res = [{'name': 'web', 'domain': 'web.example.test', 'protocol': 'https', 'login': 'authelia',
                'rules': [{'action': 'allow-no-login', 'match': {'source': ['any'], 'path_exact': '/health'}},
                          {'action': 'allow', 'match': {'source': ['@office'], 'path': '/api/', 'methods': ['GET', 'POST']}},
                          {'action': 'require-group', 'match': {'source': ['any'], 'path_regex': '^/admin(/|$)'}, 'groups': ['admins']},
                          {'action': 'allow', 'match': {'source': ['any'], 'users': ['alice'], 'groups': ['staff']}}]},
               {'name': 'none', 'domain': 'none.example.test', 'protocol': 'http', 'rules': []}]
        ac = cn.authelia_access_control(res)
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / 'data'
            code, _, err = run_cli('--data', str(data), 'init', '--domain', 'edge.example.test', '--port', '8470', '--admin', 'alice',
                                   '--password-stdin', stdin=PASSWORD + '\n')
            self.assertEqual(code, 0, err)
            conf_path = data / 'authelia' / 'configuration.yml'
            conf = yaml.safe_load(conf_path.read_text())
            conf['access_control'] = ac
            conf['session']['cookies'].append({'domain': 'example.test', 'authelia_url': 'https://auth.example.test',
                                               'default_redirection_url': 'https://web.example.test/'})
            conf_path.write_text(yaml.safe_dump(conf))
            env = [a for k, v in authelia.env_for_container().items() for a in ('-e', f'{k}={v}')]
            out = docker('run', '--rm', '--network', 'none', '--user', f'{os.getuid()}:{os.getgid()}', '-v', f'{data / "authelia"}:/config:ro',
                         '-v', f'{data}:/tls:ro', *env, '--entrypoint', 'authelia', AUTHELIA_IMAGE, 'validate-config', '--config',
                         '/config/configuration.yml', check=False)
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            self.assertIn('Configuration parsed and loaded successfully without errors', out.stdout + out.stderr)


@unittest.skipUnless(shutil.which('docker') and IMAGE, 'needs docker and STORAGEFORGE_TEST_EDGEEXIT_IMAGE')
class Pebble(DockerCase):
    """Pebble on the test's network, resolving the resource's name to the exit; the exit's acme.sh asks it for a certificate and
    proves the name over HTTP-01 through its own nginx, as it does with Let's Encrypt."""

    def test_a_certificate_is_issued_through_the_exit_and_replaces_the_placeholder(self):
        P = self.prefix
        if docker('image', 'inspect', PEBBLE_IMAGE, check=False).returncode != 0 and \
                docker('pull', PEBBLE_IMAGE, check=False, timeout=600).returncode != 0:
            self.skipTest('the pinned Pebble image cannot be pulled here')
        pebble = f'{self.net}-pebble'
        self.containers.append(pebble)
        # Pebble's challenge requests go to the exit's address for every name; no waiting between challenge and validation
        conf = self.tmp / 'pebble.json'
        conf.write_text(json.dumps({'pebble': {'listenAddress': '0.0.0.0:14000', 'managementListenAddress': '0.0.0.0:15000',
                                               'certificate': '/test/certs/localhost/cert.pem', 'privateKey': '/test/certs/localhost/key.pem',
                                               'httpPort': 80, 'tlsPort': 443, 'ocspResponderURL': '', 'externalAccountBindingRequired': False}}))
        conf.chmod(0o644)
        docker('run', '-d', '--name', pebble, '--network', self.net, '--ip', f'{P}.5', '--network-alias', 'pebble', '-e', 'PEBBLE_VA_NOSLEEP=1',
               '-e', 'PEBBLE_WFE_NONCEREJECT=0', '--add-host', f'web.example.test:{P}.2', '-v', f'{conf}:/pebble.json:ro', PEBBLE_IMAGE,
               '-config', '/pebble.json')
        res = {'name': 'web', 'domain': 'web.example.test', 'protocol': 'http', 'rules': [], 'targets': []}
        now = int(time.time())
        files = {'nginx.conf': cn.main_conf(), **cn.common_files(), **cn.error_pages(''),
                 'http/web.conf': cn.http_conf(res, {}, now), 'modsec/web.conf': cn.modsec_conf(res, now),
                 'certs.json': json.dumps({'directory': 'https://pebble:14000/dir', 'domains': [{'domain': 'web.example.test', 'role': 'exit'}]})}
        folder = self.tmp / 'set' / 'exit'
        for rel, text in files.items():
            ex._write(folder / rel, text, 0o644)
        for d in [self.tmp / 'set', folder, *[p for p in folder.rglob('*') if p.is_dir()]]:
            os.chmod(d, 0o755)
        exit_ = f'{self.net}-exit'
        self.containers.append(exit_)
        docker('run', '-d', '--name', exit_, '--network', self.net, '--ip', f'{P}.2', '--read-only', '--tmpfs', '/tmp',
               '--tmpfs', '/run/storageforge-edge-exit:mode=0711', '--tmpfs', '/var/lib/storageforge-edge-exit:mode=0700',
               '--tmpfs', '/etc/storageforge-edge', '--tmpfs', '/var/log/storageforge-edge-exit:mode=0755', '-v', f'{self.tmp / "set"}:/set:ro',
               '-e', 'STORAGEFORGE_EDGE_EXIT_GEOIP=off', '--entrypoint', PY, IMAGE, '-c', SERVE)
        self.wait_for('the exit and Pebble', lambda: docker('exec', exit_, 'curl', '-sk', '-o', '/dev/null', f'https://{P}.5:14000/dir',
                                                            check=False).returncode == 0, 60)
        # Pebble's own test CA signs its API's certificate; the exit trusts it for this test only (STORAGEFORGE_EDGE_EXIT_ACME_CA_BUNDLE)
        ca = docker('exec', pebble, 'cat', '/test/certs/pebble.minica.pem', check=False)
        if ca.returncode != 0:
            ca = docker('cp', f'{pebble}:/test/certs/pebble.minica.pem', str(self.tmp / 'minica.pem'), check=False)
            ca_text = (self.tmp / 'minica.pem').read_text() if (self.tmp / 'minica.pem').exists() else ''
        else:
            ca_text = ca.stdout
        self.assertIn('BEGIN CERTIFICATE', ca_text)
        docker('exec', '-i', exit_, 'sh', '-c', 'cat > /tmp/minica.pem', input=ca_text)
        script = (
            'import pathlib, json; from storageforge_edge import exit as e\n'
            'state = pathlib.Path("/var/lib/storageforge-edge-exit")\n'
            'files = e.read_set(pathlib.Path("/set"))\n'
            'cfg = json.loads(files["certs.json"])\n'
            'print(e.cert_info(state, "web.example.test")["state"])\n'
            'ok, said = e.issue(state, "web.example.test", cfg)\n'
            'print(ok, said.splitlines()[0]); print(e.cert_info(state, "web.example.test"))\n')
        out = docker('exec', '-e', 'STORAGEFORGE_EDGE_EXIT_ACME_CA_BUNDLE=/tmp/minica.pem', exit_, PY, '-c', script, check=False, timeout=300)
        said = out.stdout + out.stderr
        self.assertIn('self-signed, waiting for the authority', said)
        self.assertIn('True a certificate for web.example.test is in place', said,
                      said + docker('logs', '--tail', '15', pebble, check=False).stdout)
        self.assertIn("'state': 'issued'", said)
        self.assertIn('Pebble', said)
        issuer = lambda: docker('exec', exit_, 'sh', '-c', 'echo | openssl s_client -connect 127.0.0.1:443 -servername web.example.test '  # noqa: E731
                                '2>/dev/null | openssl x509 -noout -issuer', check=False).stdout
        self.wait_for('nginx serving the new certificate (a reload is not instant)', lambda: 'Pebble' in issuer(), 20)
        served = issuer()
        self.assertIn('Pebble', served, 'nginx serves the new certificate after its reload')


if __name__ == '__main__':
    unittest.main()
