"""SF Edge end to end, by the real Docker on a network made for the test (internal: nothing on it reaches out), all of it removed
after: the edge controller; a tiny HTTP target; a site connector beside it; an exit; two clients at addresses of their own.

A resource is published with a rule that allows the first client's address. Its requests go client → exit (TLS, the WAF) → the edge
network's WireGuard → the site connector → the target, and come back; the other client is dropped by the exit's firewall, and once a
public health path is added (so the exit's port is open to everyone), it gets a 403 everywhere else. The WAF blocks an XSS and a path
traversal, and no log on the exit holds a request's body.

Then phase 5: the exit's logs reach the controller, counted per resource and per visitor with nothing of a query string. And phase 6:
the exit gets a sign-in portal, a person in the group a rule asks for and one who is not; not signed in is a redirect to the portal,
signed in (password and TOTP, through the portal's own API) reaches the target with the identity the exit set, the other person gets
403, and a Remote-User a visitor sends never reaches the target.

And phase 6a, remote devices: a device is added with "make it for me"; a WireGuard client container (the exit's image, for its
wireguard-tools, with NET_ADMIN) brings up the .conf it was shown, resolves app.edge.internal through the exit's DNS and reaches the
private resource through exit → site → target; what it sends to an "internet" container through the tunnel is dropped and counted;
once the device is revoked, the next bundle takes its peer off and it reaches nothing.

SeveralExits: two exits and one site, a resource on both, and the hidden primary (the pinned PowerDNS image, which must be here:
docker pull it first). A device on exit1 reaches a private resource only exit2 serves; exit2 stopped leaves the primary's answer
within the hysteresis window and comes back once started. ManagementOverTheEdgeNetwork: the controller at home behind a router.

The three images are the caller's, built before:

    docker build --target edge -t edge-test:1 . && docker build --target edgesite -t edgesite-test:1 . \\
      && docker build --target edgeexit -t edgeexit-test:1 .
    STORAGEFORGE_TEST_EDGE_IMAGE=edge-test:1 STORAGEFORGE_TEST_EDGESITE_IMAGE=edgesite-test:1 \\
      STORAGEFORGE_TEST_EDGEEXIT_IMAGE=edgeexit-test:1 python -m unittest test_edge_exit_smoke

Needs WireGuard and nf_tables in the Docker host's kernel."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import json
import subprocess
import os
import re
import secrets
import shutil
import time
import unittest

from storageforge_edge import tls

from test_edge_exit_image import CLIENT, PY, TARGET, docker

# a browser in a few lines: requests to a host at the exit's address with its SNI, a cookie jar, and TOTP codes from a secret
LOGIN = r'''
import base64, hashlib, hmac, http.client, json, socket, ssl, struct, sys, time
steps, ip = json.loads(sys.argv[1]), sys.argv[2]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
jar = {}
def totp(secret):
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    h = hmac.new(key, struct.pack('>Q', int(time.time()) // 30), hashlib.sha1).digest()
    o = h[-1] & 15
    return '%06d' % ((struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000)
out = []
for who, host, method, path, body, headers in steps:
    if isinstance(body, dict) and body.get('totp'):
        body = {'token': totp(body['totp'])}
    conn = http.client.HTTPSConnection(host, 443, timeout=15)
    conn.sock = ctx.wrap_socket(socket.create_connection((ip, 443), timeout=15), server_hostname=host)
    h = dict(headers)
    if jar.get(who):
        h['Cookie'] = jar[who]
    data = None
    if body is not None:
        data = json.dumps(body).encode(); h['Content-Type'] = 'application/json'
    conn.request(method, path, body=data, headers=h)
    r = conn.getresponse()
    text = r.read().decode('utf-8', 'replace')
    for k, v in r.getheaders():
        if k.lower() == 'set-cookie' and v.startswith('auth_session='):
            jar[who] = v.split(';', 1)[0]
    out.append([r.status, r.getheader('Location') or '', text[:300]])
print(json.dumps(out))
'''

EDGE = os.environ.get('STORAGEFORGE_TEST_EDGE_IMAGE')
SITE = os.environ.get('STORAGEFORGE_TEST_EDGESITE_IMAGE')
EXIT = os.environ.get('STORAGEFORGE_TEST_EDGEEXIT_IMAGE')
# a phone in a few lines: the .conf it was shown brought up by hand (wg setconf, ip), then a DNS question to the tunnel's DNS, and HTTP
DEVICE = r'''
import json, socket, struct, subprocess, sys, time
conf, steps = sys.argv[1], json.loads(sys.argv[2])
def sh(*a, check=True):
    p = subprocess.run(list(a), capture_output=True, text=True)
    if check and p.returncode:
        raise SystemExit(f'{a}: {p.stdout}{p.stderr}')
    return p
lines = conf.splitlines()
addr = next(l.split('=', 1)[1].strip() for l in lines if l.startswith('Address'))
dns = next(l.split('=', 1)[1].split(',')[0].strip() for l in lines if l.startswith('DNS'))
allowed = [a.strip() for l in lines if l.startswith('AllowedIPs') for a in l.split('=', 1)[1].split(',')]
extra = [s for s in steps if s[0] == 'route']
wg = [l for l in lines if not l.startswith(('Address', 'DNS', '#'))]
wg = [l + (', ' + ', '.join(e[1] for e in extra) if l.startswith('AllowedIPs') and extra else '') for l in wg]
open('/tmp/wg.conf', 'w').write('\n'.join(wg) + '\n')
if not sh('ip', 'link', 'show', 'wg0', check=False).returncode == 0:
    sh('ip', 'link', 'add', 'wg0', 'type', 'wireguard')
sh('wg', 'setconf', 'wg0', '/tmp/wg.conf')
sh('ip', 'address', 'replace', addr, 'dev', 'wg0')
sh('ip', 'link', 'set', 'wg0', 'up')
for a in allowed + [e[1] for e in extra]:
    sh('ip', 'route', 'replace', a, 'dev', 'wg0')
def resolve(name):
    q = struct.pack('!6H', 7, 0x0100, 1, 0, 0, 0) + b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\0\0\1\0\1'
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    for _ in range(5):
        try:
            s.sendto(q, (dns, 53)); r = s.recv(512)
            return socket.inet_ntoa(r[-4:]) if struct.unpack('!H', r[6:8])[0] else 'NXDOMAIN'
        except OSError:
            time.sleep(1)
    return 'no answer'
out = []
for step in steps:
    if step[0] == 'resolve':
        out.append(resolve(step[1]))
    elif step[0] == 'get':
        host, ip = step[1], step[2]
        r = sh('curl', '-s', '-o', '/dev/stderr', '-w', '%{http_code}', '--max-time', '8', '--resolve', f'{host}:80:{ip}', f'http://{host}/', check=False)
        out.append([r.stdout or '000', r.stderr[:200]])
print(json.dumps(out))
'''

HARDEN = ('--read-only', '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN', '--cap-add', 'SETUID', '--cap-add', 'SETGID',
          '--security-opt', 'no-new-privileges:true')


@unittest.skipUnless(shutil.which('docker') and EDGE and SITE and EXIT,
                     'needs docker and STORAGEFORGE_TEST_EDGE_IMAGE, STORAGEFORGE_TEST_EDGESITE_IMAGE and STORAGEFORGE_TEST_EDGEEXIT_IMAGE')
class Smoke(unittest.TestCase):
    def setUp(self):
        tag = secrets.token_hex(4)
        self.net = f'sfe-smoke-{tag}'
        self.names = {k: f'{self.net}-{k}' for k in ('ctl', 'target', 'site', 'exit', 'internet', 'device')}
        self.inet = f'{self.net}-inet'
        self.volumes = [f'{self.net}-{v}' for v in ('site-state', 'site-root', 'exit-state', 'exit-root', 'exit-logs')]
        for _ in range(20):
            self.p = f'172.30.{secrets.randbelow(200) + 20}'
            if docker('network', 'create', '--internal', '--subnet', f'{self.p}.0/24', self.net, check=False).returncode == 0:
                break
        else:
            self.skipTest('no free /24 for a test network')
        self.addCleanup(self.clean)

    def clean(self):
        docker('rm', '-f', '-v', *self.names.values(), check=False)
        docker('network', 'rm', self.net, check=False)
        docker('network', 'rm', self.inet, check=False)
        docker('volume', 'rm', *self.volumes, check=False)

    def edge(self, *args):
        return docker('exec', self.names['ctl'], 'storageforge-edge', *args).stdout

    def plan(self, kind, **params):
        sets = [a for k, v in params.items() for a in ('--set', f'{k}={json.dumps(v) if not isinstance(v, str) else v}')]
        return self.edge('plan', 'new', kind, *sets, '--apply')

    def wait(self, what, test, seconds=120):
        end = time.time() + seconds
        while time.time() < end:
            if test():
                return
            time.sleep(1)
        logs = {k: docker('logs', '--tail', '25', self.names[k], check=False) for k in ('exit', 'site')}
        self.fail(f'{what} did not happen in {seconds} s\n' + '\n'.join(f'--- {k}\n{v.stdout}{v.stderr}' for k, v in logs.items())
                  + '\nnodes: ' + docker('exec', self.names['ctl'], 'storageforge-edge', 'nodes', 'list', '--json', check=False).stdout)

    def applied(self, *names):
        nodes = {n['name']: n for n in json.loads(self.edge('nodes', 'list', '--json'))}
        return all(n in nodes and nodes[n]['applied_serial'] and nodes[n]['applied_serial'] == nodes[n]['bundle_serial'] for n in names)

    def ask(self, ip, requests):
        got = docker('run', '--rm', '--network', self.net, '--ip', f'{self.p}.{ip}', '--entrypoint', PY, EXIT, '-c', CLIENT,
                     json.dumps(requests), f'{self.p}.2', timeout=300)
        return json.loads(got.stdout.strip().splitlines()[-1])

    def test_published_allowed_denied_blocked_and_no_body_logged(self):
        P, n = self.p, self.names
        W = 'web.example.test'
        docker('run', '-d', '--name', n['ctl'], '--network', self.net, '--ip', f'{P}.3', '--network-alias', 'edge.example.test', '--read-only',
               '--tmpfs', '/tmp', '--tmpfs', '/var/lib/storageforge-edge:uid=10003,gid=10003,mode=0700',
               '--tmpfs', '/tls:uid=10003,gid=10003,mode=0700', '--tmpfs', '/authelia:uid=10003,gid=10003,mode=0700',
               '-e', 'STORAGEFORGE_EDGE_DOMAIN=edge.example.test', '-e', 'STORAGEFORGE_EDGE_TLS_DIR=/tls', '-e', 'STORAGEFORGE_EDGE_AUTHELIA_DIR=/authelia', EDGE)
        self.wait('the controller answering', lambda: docker('exec', n['ctl'], 'storageforge-edge', 'healthcheck', '--listen', '127.0.0.1:8470',
                                                            check=False).returncode == 0)
        docker('run', '-d', '--name', n['target'], '--network', self.net, '--ip', f'{P}.10', '--read-only', '--entrypoint', PY, EXIT, '-c', TARGET, 'home')

        # the exit: its token, then it runs as its compose service does
        exit_token = self.edge('token', 'new', '--kind', 'exit', '--name', 'exit1').strip()
        docker('run', '-d', '--name', n['exit'], '--network', self.net, '--ip', f'{P}.2', *HARDEN, '--cap-add', 'CHOWN',
               '--sysctl', 'net.ipv4.ip_unprivileged_port_start=0', '--sysctl', 'net.ipv4.conf.all.src_valid_mark=1',
               '--tmpfs', '/run/storageforge-edge-exit:mode=0711', '--tmpfs', '/tmp',
               '-v', f'{self.volumes[2]}:/var/lib/storageforge-edge-exit', '-v', f'{self.volumes[3]}:/etc/storageforge-edge',
               '-v', f'{self.volumes[4]}:/var/log/storageforge-edge-exit',
               '-e', 'STORAGEFORGE_EDGE_URL=https://edge.example.test:8470', '-e', f'STORAGEFORGE_EDGE_TOKEN={exit_token}',
               '-e', 'STORAGEFORGE_EDGE_PULL_EVERY=2', '-e', 'STORAGEFORGE_EDGE_SHIP_EVERY=3', '-e', 'STORAGEFORGE_EDGE_EXIT_GEOIP=off', EXIT)
        self.wait('the exit joining', lambda: 'exit1' in self.edge('nodes', 'list', '--json'))
        self.edge('net', 'endpoint', 'exit1', f'{P}.2')

        # the resource, its site and target, and a rule that lets the first client in
        self.plan('resource-add', name='web', domain=W, protocol='http')
        self.edge('site', 'exit', 'web', 'exit1')
        token = self.edge('site', 'add', 'home', '--allow', f'{P}.10:8080').strip().splitlines()[-1]
        self.edge('site', 'target', 'add', 'web', 'home', f'{P}.10', '8080')
        self.plan('rules-set', resource='web', rules=[{'action': 'allow', 'match': {'source': [f'{P}.21']}}])
        docker('run', '-d', '--name', n['site'], '--network', self.net, '--ip', f'{P}.11', *HARDEN,
               '--tmpfs', '/run/storageforge-edge-site:mode=0700', '--tmpfs', '/tmp',
               '-v', f'{self.volumes[0]}:/var/lib/storageforge-edge-site', '-v', f'{self.volumes[1]}:/etc/storageforge-edge',
               '-e', 'STORAGEFORGE_EDGE_URL=https://edge.example.test:8470', '-e', f'STORAGEFORGE_EDGE_TOKEN={token}',
               '-e', 'STORAGEFORGE_EDGE_PULL_EVERY=2', SITE)
        self.wait('the exit and the site applying their bundles', lambda: self.applied('exit1', 'home'))
        self.wait('the first request through the tunnel', lambda: self.ask(21, [[W, 'GET', '/', '']]) == ['200'], 90)

        got = self.ask(21, [[W, 'GET', '/hello', ''], [W, 'GET', '/?q=<script>alert(1)</script>', ''],
                            [W, 'GET', '/?file=../../../../etc/passwd', ''], [W, 'POST', '/form', 'note=BODY-SECRET-51c2&x=1'],
                            [W, 'POST', '/form', 'note=BODY-SECRET-51c2&q=<script>alert(1)</script>']])
        self.assertEqual(got, ['200', '403', '403', '200', '403'], 'allowed through; the WAF blocks the XSS and the traversal')
        self.assertEqual(self.ask(22, [[W, 'GET', '/', '']]), ['000'], 'not allowed by any rule: the exit firewall drops it before nginx')
        status = json.loads(docker('exec', n['exit'], 'storageforge-edge-exit', 'status').stdout)
        self.assertEqual(status['node'], 'exit1')
        self.assertGreater(status['counters']['dropped_in']['packets'], 0, 'dropped and counted (a new table starts its counters again)')

        # a public health path opens 443 to everyone in the firewall; nginx then refuses the other client everything else
        self.plan('rules-set', resource='web', rules=[{'action': 'allow', 'match': {'source': [f'{P}.21']}},
                                                      {'action': 'allow-no-login', 'match': {'source': ['any'], 'path_exact': '/health', 'methods': ['GET']}}])
        self.wait('the exit applying the new rules', lambda: self.applied('exit1'))
        self.wait('the new rules in force', lambda: self.ask(22, [[W, 'GET', '/health', '']]) == ['200'], 60)
        self.assertEqual(self.ask(22, [[W, 'GET', '/', ''], [W, 'GET', '/private', ''], [W, 'POST', '/health', 'a=1']]), ['403', '403', '403'])
        self.assertEqual(self.ask(21, [[W, 'GET', '/', '']]), ['200'])

        logs = docker('exec', n['exit'], 'sh', '-c', 'cat /var/log/storageforge-edge-exit/*').stdout
        self.assertNotIn('BODY-SECRET-51c2', logs, 'no request body in any log')
        audit = [json.loads(line) for line in docker('exec', n['exit'], 'cat', '/var/log/storageforge-edge-exit/modsec_audit.json').stdout.splitlines()]
        self.assertTrue(any(r['ruleId'] == '941100' for a in audit for r in a['rules']), audit)
        self.assertTrue(any(r['ruleId'].startswith('930') for a in audit for r in a['rules']), audit)
        access = [json.loads(line) for line in docker('exec', n['exit'], 'cat', '/var/log/storageforge-edge-exit/access.json').stdout.splitlines()]
        self.assertTrue(any(a['client'] == f'{P}.21' and a['path'] == '/hello' and a['status'] == 200 and a['rule'] == '1' for a in access))
        self.assertTrue(any(a['client'] == f'{P}.22' and a['path'] == '/' and a['status'] == 403 and a['rule'] == 'default' for a in access))
        groups = {a['group'] for a in access if a['tls']}
        self.assertTrue(groups and groups <= set(tls.HYBRIDS), f'a hybrid group, whichever curl\'s OpenSSL prefers: {groups}')
        route = docker('exec', n['exit'], 'storageforge-edge-exit', 'route', 'web', check=False)
        self.assertEqual(route.returncode, 0, route.stdout + route.stderr)
        self.assertIn('self-signed, waiting for the authority', route.stdout, 'no ACME authority on this network: the placeholder serves')
        self.assertNotIn(exit_token.split('.')[1], docker('logs', n['exit']).stderr, 'the token is never logged')

        # phase 5: the exit's logs reach the controller and are counted, per resource and per visitor
        def counted():
            m = json.loads(self.edge('monitor', '--json'))
            web = next(r for r in m['resources'] if r['name'] == 'web')
            return web['day']['requests'] >= 10 and web['day']['waf_blocks'] >= 3
        self.wait('the exit\'s logs counted on the controller', counted, 90)
        m = json.loads(self.edge('monitor', '--json'))
        exit1 = next(x for x in m['nodes'] if x['name'] == 'exit1')
        self.assertTrue(exit1['handshakes'] and exit1['handshakes'][0]['peer'] == 'home', exit1)
        self.assertIsInstance(exit1['counters']['dropped_in']['packets'], int, 'the counters are shipped (the new rules\' table began them at 0)')
        db = docker('exec', n['ctl'], 'sh', '-c', 'python3 -c "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); '
                    'print(list(c.execute(\'SELECT address, requests, denied FROM edge_visitors ORDER BY address\')))" '
                    '/var/lib/storageforge-edge/edge.db', check=False)
        if db.returncode == 0:
            self.assertIn(f"'{P}.21'", db.stdout)
            self.assertIn(f"'{P}.22'", db.stdout)
        dump = subprocess.run(['docker', 'exec', n['ctl'], 'sh', '-c', 'cat /var/lib/storageforge-edge/edge.db*'], capture_output=True,
                              timeout=60, check=False).stdout
        self.assertTrue(dump)
        self.assertNotIn(b'etc/passwd', dump, 'no query string is ever shipped')

        # phase 6: exit1's sign-in portal, a person in staff and one who is not; /app/ needs staff, and its targets are told who
        self.plan('login-set', exit='exit1', portal='auth.example.test')
        pw = 'correct horse battery staple'
        for who, group in (('alice', 'staff'), ('bob', 'other')):
            docker('exec', '-i', n['ctl'], 'storageforge-edge', 'login', 'user', 'add', who, '--group', group, '--password-stdin', input=pw + '\n')
        self.plan('resource-change', name='web', forward_identity=True)
        self.plan('rules-set', resource='web', rules=[
            {'action': 'allow-no-login', 'match': {'source': ['any'], 'path_exact': '/health', 'methods': ['GET']}},
            {'action': 'require-group', 'match': {'source': ['any'], 'path': '/app/'}, 'groups': ['staff']}])
        self.wait('the exit applying the sign-in', lambda: self.applied('exit1'))
        self.wait('the portal answering', lambda: self.login(22, [['-', 'auth.example.test', 'GET', '/api/health', None, {}]])[0][0] == 200, 90)
        secrets_ = {}
        for who in ('alice', 'bob'):
            got = docker('exec', n['exit'], 'storageforge-edge-exit', 'login', 'totp', who).stdout
            found = re.search(r'secret=([A-Z2-7]+)', got)
            self.assertTrue(found, got)
            secrets_[who] = found.group(1)
        spoof = {'Remote-User': 'mallory', 'Remote-Groups': 'staff'}
        first = {'username': None, 'password': pw, 'keepMeLoggedIn': False}
        got = self.login(22, [
            ['-', W, 'GET', '/app/x', None, spoof],                                                  # 0: not signed in
            ['-', W, 'GET', '/health', None, spoof],                                                 # 1: no sign-in, spoofed headers
            ['alice', 'auth.example.test', 'POST', '/api/firstfactor', {**first, 'username': 'alice'}, {}],
            ['alice', 'auth.example.test', 'POST', '/api/secondfactor/totp', {'totp': secrets_['alice']}, {}],
            ['alice', W, 'GET', '/app/x', None, spoof],                                              # 4: alice, staff
            ['bob', 'auth.example.test', 'POST', '/api/firstfactor', {**first, 'username': 'bob'}, {}],
            ['bob', 'auth.example.test', 'POST', '/api/secondfactor/totp', {'totp': secrets_['bob']}, {}],
            ['bob', W, 'GET', '/app/x', None, {}],                                                   # 7: bob, not staff
            ['-', W, 'GET', '/private', None, {}]])                                                  # 8: no rule
        self.assertEqual(got[0][0], 302, got[0])
        self.assertTrue(got[0][1].startswith('https://auth.example.test/'), got[0])
        self.assertEqual(got[1][0], 200)
        self.assertIn('user= groups=', got[1][2], 'a Remote-User a visitor sends never reaches the target')
        self.assertEqual([g[0] for g in got[2:4]], [200, 200], got[2:4])
        self.assertEqual(got[4][0], 200, got[4])
        self.assertIn('user=alice groups=staff', got[4][2], 'the identity is the sign-in\'s, not the spoofed one')
        self.assertEqual([g[0] for g in got[5:7]], [200, 200], got[5:7])
        self.assertEqual(got[7][0], 403, 'signed in, not in the group: refused')
        self.assertEqual(got[8][0], 403)
        access = [json.loads(line) for line in docker('exec', n['exit'], 'cat', '/var/log/storageforge-edge-exit/access.json').stdout.splitlines()]
        self.assertTrue(any(a['path'] == '/app/x' and a['user'] == 'alice' and a['status'] == 200 for a in access))
        self.assertNotIn(pw, docker('exec', n['exit'], 'sh', '-c', 'cat /var/log/storageforge-edge-exit/*').stdout, 'no password logged')
        self.assertNotIn(pw, docker('logs', n['exit']).stdout + docker('logs', n['exit']).stderr)

        # phase 6a: remote devices
        self.devices_phase()

    def device(self, conf, steps):
        """The device container (started once, kept for the test), its tunnel brought up from conf, then steps."""
        n = self.names['device']
        if docker('inspect', n, check=False).returncode != 0:
            docker('run', '-d', '--name', n, '--network', self.net, '--ip', f'{self.p}.40', '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN',
                   '--cap-add', 'NET_RAW', '--entrypoint', 'sleep', EXIT, 'infinity')
        got = docker('exec', n, PY, '-c', DEVICE, conf, json.dumps(steps), timeout=120, check=False)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        return json.loads(got.stdout.strip().splitlines()[-1])

    def devices_phase(self):
        """Phase 6a, on the controller, exit, site and target the test made."""
        P, n = self.p, self.names
        self.plan('resource-add', name='app', audience='private', protocol='http')
        self.edge('site', 'exit', 'app', 'exit1')
        self.edge('site', 'target', 'add', 'app', 'home', f'{P}.10', '8080')
        self.plan('rules-set', resource='app', rules=[{'action': 'allow', 'match': {'device': ['group:family']}}])
        out = self.plan('device-add', name='alex-phone', owner='alex', exit='exit1', make=True, groups=['family'])
        conf = out[out.index('[Interface]'):]
        self.assertIn('PrivateKey = ', conf)
        self.assertNotRegex(conf.lower(), r'storageforge|sf ?edge', 'white-label: the file names no product')
        allowed = re.search(r'^AllowedIPs = (\S+)$', conf, re.M)[1]
        exit_addr = allowed.split('/')[0]
        # an "internet" host the exit can reach on a second network: a device that routes it into the tunnel must not get there
        docker('network', 'create', '--internal', '--subnet', '198.51.100.0/24', self.inet)
        docker('network', 'connect', self.inet, n['exit'])
        docker('run', '-d', '--name', n['internet'], '--network', self.inet, '--ip', '198.51.100.80', '--read-only',
               '--entrypoint', PY, EXIT, '-c', TARGET, 'internet')
        self.wait('the exit applying the device', lambda: self.applied('exit1'))
        steps = [['resolve', 'app.edge.internal'], ['resolve', 'nope.edge.internal'], ['get', 'app.edge.internal', exit_addr]]
        got = None
        end = time.time() + 90
        while time.time() < end:
            got = self.device(conf, steps)
            if got[2][0] == '200':
                break
            time.sleep(2)
        self.assertEqual(got[0], exit_addr, 'the exit\'s DNS answers its own names with its client address')
        self.assertEqual(got[1], 'NXDOMAIN')
        self.assertEqual(got[2][0], '200', got)
        self.assertIn('target home GET /', got[2][1], 'device → exit → site → target')
        # a device that routes more into its tunnel than its .conf said: the exit forwards nothing it sends
        sneaky = self.device(conf, [['route', '198.51.100.0/24'], ['get', 'x.example', '198.51.100.80']])
        self.assertEqual(sneaky[0][0], '000', 'the internet host is not reached through the exit')
        status = json.loads(docker('exec', n['exit'], 'storageforge-edge-exit', 'status').stdout)
        self.assertGreater(status['counters']['device_egress']['packets'], 0, 'dropped and counted')
        # an address that is not a device's own is answered 444 by the proxy on the client network
        self.assertEqual(self.device(conf, [['get', 'web.example.test', exit_addr]])[0][0], '000')
        # monitoring: the handshake reaches the controller
        def seen():
            d = json.loads(self.edge('monitor', '--json'))
            exit1 = next(x for x in d['nodes'] if x['name'] == 'exit1')
            return any(x['device'] == 'alex-phone' and x['at'] for x in exit1.get('devices') or [])
        self.wait('the device\'s handshake on the controller', seen, 90)
        # revoked: the next bundle takes the peer off and the device reaches nothing
        self.plan('device-revoke', name='alex-phone')
        self.wait('the exit applying the revoke', lambda: self.applied('exit1'))
        time.sleep(3)
        got = self.device(conf, [['get', 'app.edge.internal', exit_addr]])
        self.assertEqual(got[0][0], '000', 'a revoked device has no peer on the exit')

    def login(self, ip, steps):
        got = docker('run', '--rm', '--network', self.net, '--ip', f'{self.p}.{ip}', '--entrypoint', PY, EXIT, '-c', LOGIN,
                     json.dumps(steps), f'{self.p}.2', timeout=300, check=False)
        if got.returncode != 0:
            return [[0, '', got.stderr[-300:]]]
        return json.loads(got.stdout.strip().splitlines()[-1])



# a TCP connection tried to each address:port; 'open' or why not
REACH = r"""
import json, socket, sys
out = []
for host, port in json.loads(sys.argv[1]):
    try:
        socket.create_connection((host, port), timeout=4).close(); out.append('open')
    except OSError as exc:
        out.append(type(exc).__name__)
print(json.dumps(out))
"""
# a home router: forwards from home to the internet (masqueraded), and back only what answers that; nothing starts from outside
ROUTER = """table inet router {{
    chain forward {{ type filter hook forward priority filter; policy drop;
        ct state established,related accept
        ip saddr {home}.0/24 ip daddr {pub}.0/24 accept
    }}
    chain postrouting {{ type nat hook postrouting priority srcnat;
        ip saddr {home}.0/24 ip daddr {pub}.0/24 masquerade
    }}
}}
"""


@unittest.skipUnless(shutil.which('docker') and EDGE and SITE and EXIT,
                     'needs docker and STORAGEFORGE_TEST_EDGE_IMAGE, STORAGEFORGE_TEST_EDGESITE_IMAGE and STORAGEFORGE_TEST_EDGEEXIT_IMAGE')
class ManagementOverTheEdgeNetwork(unittest.TestCase):
    """The controller at home, behind a router the exit cannot start a connection through: two internal networks, home (the
    controller, its link, a site and its target) and pub (the exit and a visitor), joined by a router container that masquerades
    home's connections out and lets nothing in that home did not start. The link calls the exit; the exit enrols over that tunnel
    with a token that names no URL; the site, at home too, joins through the exit and reaches the controller through it; a visitor's
    request goes exit → site → target. No file of the exit names the controller's own address, and the exit cannot open a TCP
    connection to it, even with a route to home through the router."""

    def setUp(self):
        tag = secrets.token_hex(4)
        self.base = f'sfe-mgmt-{tag}'
        self.home, self.pub = f'{self.base}-home', f'{self.base}-pub'
        self.names = {k: f'{self.base}-{k}' for k in ('router', 'ctl', 'link', 'target', 'site', 'exit')}
        self.volumes = [f'{self.base}-{v}' for v in ('link', 'exit-state', 'exit-root', 'exit-logs', 'site-state', 'site-root')]
        self.nets = []
        self.addCleanup(self.clean)
        for net in (self.home, self.pub):
            for _ in range(20):
                prefix = f'172.31.{secrets.randbelow(200) + 20}'
                if docker('network', 'create', '--internal', '--subnet', f'{prefix}.0/24', net, check=False).returncode == 0:
                    self.nets.append(net)
                    break
            else:
                self.skipTest('no free /24 for a test network')
            if net == self.home:
                self.H = prefix
            else:
                self.P = prefix

    def clean(self):
        docker('rm', '-f', '-v', *self.names.values(), check=False)
        for net in self.nets:
            docker('network', 'rm', net, check=False)
        docker('volume', 'rm', *self.volumes, check=False)

    def edge(self, *args, check=True):
        return docker('exec', self.names['ctl'], 'storageforge-edge', *args, check=check).stdout

    def wait(self, what, test, seconds=180):
        end = time.time() + seconds
        while time.time() < end:
            if test():
                return
            time.sleep(2)
        logs = {k: docker('logs', '--tail', '30', self.names[k], check=False) for k in ('link', 'exit', 'site', 'ctl')}
        self.fail(f'{what} did not happen in {seconds} s\n' + '\n'.join(f'--- {k}\n{v.stdout}{v.stderr}' for k, v in logs.items())
                  + '\nnodes: ' + self.edge('nodes', 'list', '--json', check=False))

    def nodes(self):
        return {n['name']: n for n in json.loads(self.edge('nodes', 'list', '--json'))}

    def applied(self, *names):
        nodes = self.nodes()
        return all(n in nodes and nodes[n]['applied_serial'] and nodes[n]['applied_serial'] == nodes[n]['bundle_serial'] for n in names)

    def db(self, sql):
        q = f'import json, sqlite3; print(json.dumps(sqlite3.connect("/var/lib/storageforge-edge/edge.db").execute({sql!r}).fetchall()))'
        return json.loads(docker('exec', self.names['ctl'], PY, '-c', q).stdout)

    def via_router(self, container):
        docker('exec', container, 'ip', 'route', 'replace', f'{self.P}.0/24', 'via', f'{self.H}.254')

    def reach(self, container, targets):
        got = docker('exec', container, PY, '-c', REACH, json.dumps(targets), check=False)
        return json.loads(got.stdout.strip().splitlines()[-1]) if got.returncode == 0 else [got.stderr[-200:]]

    def test_the_controller_calls_out_and_every_node_reaches_it_over_the_edge_network_only(self):
        H, P, n = self.H, self.P, self.names
        W = 'web.example.test'
        # the router, on both networks
        docker('run', '-d', '--name', n['router'], '--network', self.home, '--ip', f'{H}.254', '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN',
               '--sysctl', 'net.ipv4.ip_forward=1', '--entrypoint', PY, EXIT, '-c', 'import time; time.sleep(10**6)')
        docker('network', 'connect', '--ip', f'{P}.254', self.pub, n['router'])
        docker('exec', '-i', n['router'], 'nft', '-f', '-', input=ROUTER.format(home=H, pub=P))
        # the controller and its link, at home, as docker-compose.edge.yml runs them
        docker('run', '-d', '--name', n['ctl'], '--network', self.home, '--ip', f'{H}.3', '--network-alias', 'edge', '--read-only',
               '--tmpfs', '/tmp', '--tmpfs', '/var/lib/storageforge-edge:uid=10003,gid=10003,mode=0700',
               '--tmpfs', '/tls:uid=10003,gid=10003,mode=0700', '--tmpfs', '/authelia:uid=10003,gid=10003,mode=0700',
               '-v', f'{self.volumes[0]}:/link', '-e', 'STORAGEFORGE_EDGE_NODES_LISTEN=0.0.0.0:8471',
               '-e', 'STORAGEFORGE_EDGE_LINK_TOKEN_FILE=/link/token',
               '-e', 'STORAGEFORGE_EDGE_DOMAIN=edge.example.test', '-e', 'STORAGEFORGE_EDGE_TLS_DIR=/tls', '-e', 'STORAGEFORGE_EDGE_AUTHELIA_DIR=/authelia', EDGE)
        self.wait('the controller answering', lambda: docker('exec', n['ctl'], 'storageforge-edge', 'healthcheck', '--listen', '127.0.0.1:8470',
                                                            check=False).returncode == 0)
        self.edge('net', 'create', '--port', '51888')
        docker('run', '-d', '--name', n['link'], '--network', self.home, '--ip', f'{H}.4', *HARDEN, '--group-add', '10003',
               '--sysctl', 'net.ipv4.conf.all.src_valid_mark=1',
               '--tmpfs', '/run/storageforge-edge-site:mode=0700', '--tmpfs', '/tmp', '--tmpfs', '/var/lib/storageforge-edge-site:mode=0700',
               '--tmpfs', '/etc/storageforge-edge', '-v', f'{self.volumes[0]}:/link:ro',
               '-e', 'STORAGEFORGE_EDGE_URL=https://edge:8471', '-e', 'STORAGEFORGE_EDGE_LINK_UPSTREAM=edge:8471',
               '-e', 'STORAGEFORGE_EDGE_TOKEN_FILE=/link/token', '-e', 'STORAGEFORGE_EDGE_PULL_EVERY=2', SITE, 'link', 'run')
        self.via_router(n['link'])
        got = docker('exec', n['ctl'], 'storageforge-edge', 'link', 'wait', '--seconds', '120', check=False)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr + docker('logs', n['link'], check=False).stderr)
        ctl_addr = re.search(r'at (\S+)$', got.stdout.strip())[1]

        # the exit, on the internet side: its token names where the controller calls it, and no URL
        token = self.edge('token', 'new', '--kind', 'exit', '--name', 'exit1', '--endpoint', f'{P}.2').strip()
        self.assertTrue(token.startswith('sfe2.'), token[:5])
        docker('run', '-d', '--name', n['exit'], '--network', self.pub, '--ip', f'{P}.2', *HARDEN, '--cap-add', 'CHOWN',
               '--sysctl', 'net.ipv4.ip_unprivileged_port_start=0', '--sysctl', 'net.ipv4.conf.all.src_valid_mark=1',
               '--sysctl', 'net.ipv4.ip_forward=1', '--sysctl', 'net.ipv4.conf.all.send_redirects=0',
               '--tmpfs', '/run/storageforge-edge-exit:mode=0711', '--tmpfs', '/tmp',
               '-v', f'{self.volumes[1]}:/var/lib/storageforge-edge-exit', '-v', f'{self.volumes[2]}:/etc/storageforge-edge',
               '-v', f'{self.volumes[3]}:/var/log/storageforge-edge-exit', '-e', f'STORAGEFORGE_EDGE_TOKEN={token}',
               '-e', 'STORAGEFORGE_EDGE_PULL_EVERY=2', '-e', 'STORAGEFORGE_EDGE_SHIP_EVERY=3', '-e', 'STORAGEFORGE_EDGE_EXIT_GEOIP=off', EXIT)
        self.wait('the exit enrolling over the tunnel the controller called', lambda: 'exit1' in self.nodes())

        # the site and its target, at home: the site joins through the exit
        docker('run', '-d', '--name', n['target'], '--network', self.home, '--ip', f'{H}.10', '--read-only', '--entrypoint', PY, EXIT, '-c', TARGET, 'home')
        self.edge('plan', 'new', 'resource-add', '--set', 'name=web', '--set', f'domain={W}', '--set', 'protocol=http', '--apply')
        self.edge('site', 'exit', 'web', 'exit1')
        site_token = self.edge('site', 'add', 'home', '--allow', f'{H}.10:8080').strip().splitlines()[-1]
        self.assertTrue(site_token.startswith('sfe2.'), site_token[:5])
        self.edge('site', 'target', 'add', 'web', 'home', f'{H}.10', '8080')
        self.edge('plan', 'new', 'rules-set', '--set', 'resource=web', '--set', 'rules=' + json.dumps([{'action': 'allow', 'match': {'source': [f'{P}.21']}}]), '--apply')
        docker('run', '-d', '--name', n['site'], '--network', self.home, '--ip', f'{H}.11', *HARDEN,
               '--tmpfs', '/run/storageforge-edge-site:mode=0700', '--tmpfs', '/tmp',
               '-v', f'{self.volumes[4]}:/var/lib/storageforge-edge-site', '-v', f'{self.volumes[5]}:/etc/storageforge-edge',
               '-e', f'STORAGEFORGE_EDGE_TOKEN={site_token}', '-e', 'STORAGEFORGE_EDGE_PULL_EVERY=2', SITE)
        self.via_router(n['site'])
        self.wait('every node applying its bundles over the edge network', lambda: self.applied('controller', 'exit1', 'home'), 240)

        # the visitor's request: exit -> site -> target
        def ask():
            got = docker('run', '--rm', '--network', self.pub, '--ip', f'{P}.21', '--entrypoint', PY, EXIT, '-c', CLIENT,
                         json.dumps([[W, 'GET', '/', '']]), f'{P}.2', timeout=300)
            return json.loads(got.stdout.strip().splitlines()[-1])
        self.wait('the first request through the tunnel', lambda: ask() == ['200'], 120)

        # every node calls the controller at its edge network address, and has pulled there
        for c, state in ((n['exit'], '/var/lib/storageforge-edge-exit'), (n['site'], '/var/lib/storageforge-edge-site')):
            st = json.loads(docker('exec', c, 'cat', f'{state}/node.json').stdout)
            self.assertEqual(st['controller_url'], f'https://{ctl_addr}:8470', c)
            self.assertNotIn('fallback_url', st)
        rows = {r[0]: r[1:] for r in self.db('SELECT name, url_pull_at, tunnel_pull_at FROM edge_nodes')}
        self.assertEqual(rows['exit1'][0], None, 'never pulled at the URL')
        self.assertEqual(rows['home'][0], None)
        self.assertTrue(rows['exit1'][1] and rows['home'][1], rows)
        self.assertNotIn('node-public-url', self.edge('alerts', check=False))

        # nothing the exit holds names the controller's own address, its name or its nodes' listener
        held = docker('exec', n['exit'], 'sh', '-c', 'cat /var/lib/storageforge-edge-exit/node.json; '
                      'find /etc/storageforge-edge/current/ -type f -exec cat {} +').stdout
        env = json.dumps(json.loads(docker('inspect', n['exit']).stdout)[0]['Config']['Env'])
        for text in (held, env):
            for needle in ('edge.example.test', 'edge:8471'):
                self.assertNotIn(needle, text)
            # the home network's addresses it holds are the resource's target only (part of the resource, as before): not the
            # controller's (.3), its link's (.4), the site's (.11) or the router's (.254)
            self.assertLessEqual(set(re.findall(rf'{re.escape(H)}\.\d+', text)), {f'{H}.10'}, text[:2000])
        self.assertIn(ctl_addr, held)

        # the exit cannot open a TCP connection to the controller's address, even given a route home through the router
        targets = [[f'{H}.3', 8470], [f'{H}.3', 8471], [f'{H}.4', 8470]]
        before = self.reach(n['exit'], targets)
        self.assertNotIn('open', before, before)
        docker('exec', n['exit'], 'ip', 'route', 'replace', f'{H}.0/24', 'via', f'{P}.254')
        after = self.reach(n['exit'], targets)
        self.assertNotIn('open', after, after)

        # the controller's link holds a handshake with the exit, and the site's calls come through the exit
        shakes = docker('exec', n['link'], 'wg', 'show', 'all', 'latest-handshakes').stdout
        self.assertTrue(any(int(line.split()[-1]) > 0 for line in shakes.splitlines() if line.strip()), shakes)
        fw = docker('exec', n['exit'], 'nft', 'list', 'chain', 'inet', 'storageforge_edge_exit', 'forward').stdout
        self.assertRegex(fw, rf'ip daddr {re.escape(ctl_addr)} tcp dport 8470 counter packets [1-9]', fw)


if __name__ == '__main__':
    unittest.main()


# one DNS question to the hidden primary: the answer's values, sorted
ASK_DNS = r'''
import json, sys
import dns.message, dns.query, dns.rcode
r = dns.query.udp(dns.message.make_query(sys.argv[2], sys.argv[3]), sys.argv[1], port=int(sys.argv[4]), timeout=4)
print(json.dumps({'rcode': dns.rcode.to_text(r.rcode()), 'values': sorted(rd.to_text() for rr in r.answer for rd in rr),
                  'ttl': min([rr.ttl for rr in r.answer] or [0])}))
'''


@unittest.skipUnless(shutil.which('docker') and EDGE and SITE and EXIT,
                     'needs docker and STORAGEFORGE_TEST_EDGE_IMAGE, STORAGEFORGE_TEST_EDGESITE_IMAGE and STORAGEFORGE_TEST_EDGEEXIT_IMAGE')
class SeveralExits(unittest.TestCase):
    """Two exits and one site, a resource on both exits, and the hidden primary (the pinned PowerDNS image in the controller's
    network namespace, as the compose file runs it in the link's): the exits peer with each other on the edge network and probe
    each other. A device on exit1 reaches a private resource that only exit2 serves (device → exit1's proxy and rules → the edge
    network → exit2's relay port → the site → the target). Then exit2 is stopped: its address leaves the hidden primary's answer
    within the hysteresis window, without a plan; started again, it comes back once it has been up for up_after."""

    def setUp(self):
        from storageforge_edge import dnsprimary
        self.pdns_image = dnsprimary.IMAGE
        if docker('image', 'inspect', self.pdns_image, check=False).returncode != 0:
            self.skipTest('the pinned PowerDNS image is not here (docker pull it first)')
        tag = secrets.token_hex(4)
        self.net = f'sfe-multi-{tag}'
        self.names = {k: f'{self.net}-{k}' for k in ('ctl', 'pdns', 'target', 'site', 'exit1', 'exit2', 'device')}
        self.volumes = [f'{self.net}-{v}' for v in ('dns', 'site-state', 'site-root', 'exit1-state', 'exit1-root', 'exit1-logs',
                                                     'exit2-state', 'exit2-root', 'exit2-logs')]
        for _ in range(20):
            self.p = f'172.30.{secrets.randbelow(200) + 20}'
            if docker('network', 'create', '--internal', '--subnet', f'{self.p}.0/24', self.net, check=False).returncode == 0:
                break
        else:
            self.skipTest('no free /24 for a test network')
        self.addCleanup(self.clean)

    def clean(self):
        docker('rm', '-f', '-v', *self.names.values(), check=False)
        docker('network', 'rm', self.net, check=False)
        docker('volume', 'rm', *self.volumes, check=False)

    def edge(self, *args):
        return docker('exec', self.names['ctl'], 'storageforge-edge', *args).stdout

    def plan(self, kind, **params):
        sets = [a for k, v in params.items() for a in ('--set', f'{k}={json.dumps(v) if not isinstance(v, str) else v}')]
        return self.edge('plan', 'new', kind, *sets, '--apply')

    def wait(self, what, test, seconds=120):
        end = time.time() + seconds
        while time.time() < end:
            if test():
                return
            time.sleep(1)
        logs = {k: docker('logs', '--tail', '25', self.names[k], check=False) for k in ('exit1', 'exit2', 'site', 'ctl', 'pdns')}
        self.fail(f'{what} did not happen in {seconds} s\n' + '\n'.join(f'--- {k}\n{v.stdout}{v.stderr}' for k, v in logs.items())
                  + '\nexits: ' + docker('exec', self.names['ctl'], 'storageforge-edge', 'exits', '--json', check=False).stdout)

    def applied(self, *names):
        nodes = {n['name']: n for n in json.loads(self.edge('nodes', 'list', '--json'))}
        return all(n in nodes and nodes[n]['applied_serial'] and nodes[n]['applied_serial'] == nodes[n]['bundle_serial'] for n in names)

    def exit_container(self, name, ip, token):
        i = 3 if name == 'exit1' else 6
        docker('run', '-d', '--name', self.names[name], '--network', self.net, '--ip', ip, *HARDEN, '--cap-add', 'CHOWN',
               '--sysctl', 'net.ipv4.ip_unprivileged_port_start=0', '--sysctl', 'net.ipv4.conf.all.src_valid_mark=1',
               '--tmpfs', '/run/storageforge-edge-exit:mode=0711', '--tmpfs', '/tmp',
               '-v', f'{self.volumes[i]}:/var/lib/storageforge-edge-exit', '-v', f'{self.volumes[i + 1]}:/etc/storageforge-edge',
               '-v', f'{self.volumes[i + 2]}:/var/log/storageforge-edge-exit',
               '-e', 'STORAGEFORGE_EDGE_URL=https://edge.example.test:8470', '-e', f'STORAGEFORGE_EDGE_TOKEN={token}',
               '-e', 'STORAGEFORGE_EDGE_PULL_EVERY=2', '-e', 'STORAGEFORGE_EDGE_SHIP_EVERY=3', '-e', 'STORAGEFORGE_EDGE_EXIT_GEOIP=off', EXIT)

    def answer(self, name='web.example.test'):
        got = docker('run', '--rm', '--network', f'container:{self.names["ctl"]}', '--entrypoint', PY, EXIT, '-c', ASK_DNS,
                     '127.0.0.1', name, 'A', '5300', check=False, timeout=60)
        try:
            return json.loads(got.stdout.strip().splitlines()[-1])
        except (IndexError, ValueError):
            return {'rcode': 'ERROR', 'values': [], 'said': (got.stdout + got.stderr)[-300:]}

    def ask(self, exit_ip, client_ip, requests):
        got = docker('run', '--rm', '--network', self.net, '--ip', f'{self.p}.{client_ip}', '--entrypoint', PY, EXIT, '-c', CLIENT,
                     json.dumps(requests), exit_ip, timeout=300)
        return json.loads(got.stdout.strip().splitlines()[-1])

    def device(self, conf, steps):
        n = self.names['device']
        if docker('inspect', n, check=False).returncode != 0:
            docker('run', '-d', '--name', n, '--network', self.net, '--ip', f'{self.p}.40', '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN',
                   '--cap-add', 'NET_RAW', '--entrypoint', 'sleep', EXIT, 'infinity')
        got = docker('exec', n, PY, '-c', DEVICE, conf, json.dumps(steps), timeout=120, check=False)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        return json.loads(got.stdout.strip().splitlines()[-1])

    def test_two_exits_a_device_across_them_and_the_records_following_their_health(self):
        P, n = self.p, self.names
        W = 'web.example.test'
        e1, e2 = f'{P}.2', f'{P}.4'
        from storageforge_edge import composefiles
        docker('run', '-d', '--name', n['ctl'], '--network', self.net, '--ip', f'{P}.3', '--network-alias', 'edge.example.test', '--read-only',
               '--tmpfs', '/tmp', '--tmpfs', '/var/lib/storageforge-edge:uid=10003,gid=10003,mode=0700',
               '--tmpfs', '/tls:uid=10003,gid=10003,mode=0700', '--tmpfs', '/authelia:uid=10003,gid=10003,mode=0700',
               '-v', f'{self.volumes[0]}:/dns', '-e', 'STORAGEFORGE_EDGE_DNS_DIR=/dns', '-e', 'STORAGEFORGE_EDGE_DNS_API=http://127.0.0.1:8081',
               '-e', 'STORAGEFORGE_EDGE_FAILOVER_EVERY=2',
               '-e', 'STORAGEFORGE_EDGE_DOMAIN=edge.example.test', '-e', 'STORAGEFORGE_EDGE_TLS_DIR=/tls', '-e', 'STORAGEFORGE_EDGE_AUTHELIA_DIR=/authelia', EDGE)
        self.wait('the controller answering', lambda: docker('exec', n['ctl'], 'storageforge-edge', 'healthcheck', '--listen', '127.0.0.1:8470',
                                                            check=False).returncode == 0)
        # the hidden primary in the controller's namespace, as the compose file runs it in the link's, from the config the controller wrote
        docker('run', '-d', '--name', n['pdns'], '--network', f'container:{n["ctl"]}', '--user', '10003:10003', '--read-only',
               '-v', f'{self.volumes[0]}:/dns', '--tmpfs', '/tmp', '--entrypoint', '/usr/bin/tini', self.pdns_image,
               '--', '/bin/sh', '-c', composefiles.DNS_COMMAND)
        docker('run', '-d', '--name', n['target'], '--network', self.net, '--ip', f'{P}.10', '--read-only', '--entrypoint', PY, EXIT, '-c', TARGET, 'home')
        for name, ip in (('exit1', e1), ('exit2', e2)):
            self.exit_container(name, ip, self.edge('token', 'new', '--kind', 'exit', '--name', name).strip())
        self.wait('both exits joining', lambda: all(x in self.edge('nodes', 'list', '--json') for x in ('exit1', 'exit2')))
        self.edge('net', 'endpoint', 'exit1', e1)
        self.edge('net', 'endpoint', 'exit2', e2)
        self.plan('failover-set', heard_seconds=10, down_after=5, up_after=10, probe_every=5)
        self.plan('domain-add', name='example.test', hosting='exits', exits=['exit1', 'exit2'])

        # a public resource on both exits, and a private one only exit2 serves
        self.plan('resource-add', name='web', domain=W, protocol='http')
        self.edge('site', 'exit', 'web', 'exit1', 'exit2')
        token = self.edge('site', 'add', 'home', '--allow', f'{P}.10:8080').strip().splitlines()[-1]
        self.edge('site', 'target', 'add', 'web', 'home', f'{P}.10', '8080')
        self.plan('rules-set', resource='web', rules=[{'action': 'allow', 'match': {'source': [f'{P}.21']}}])
        self.plan('resource-add', name='app', audience='private', protocol='http')
        self.edge('site', 'exit', 'app', 'exit2')
        self.edge('site', 'target', 'add', 'app', 'home', f'{P}.10', '8080')
        self.plan('rules-set', resource='app', rules=[{'action': 'allow', 'match': {'device': ['alex-phone']}}])
        out = self.plan('device-add', name='alex-phone', owner='alex', exit='exit1', make=True)
        conf = out[out.index('[Interface]'):]
        exit1_client = re.search(r'^AllowedIPs = (\S+)$', conf, re.M)[1].split('/')[0]
        docker('run', '-d', '--name', n['site'], '--network', self.net, '--ip', f'{P}.11', *HARDEN,
               '--tmpfs', '/run/storageforge-edge-site:mode=0700', '--tmpfs', '/tmp',
               '-v', f'{self.volumes[1]}:/var/lib/storageforge-edge-site', '-v', f'{self.volumes[2]}:/etc/storageforge-edge',
               '-e', 'STORAGEFORGE_EDGE_URL=https://edge.example.test:8470', '-e', f'STORAGEFORGE_EDGE_TOKEN={token}',
               '-e', 'STORAGEFORGE_EDGE_PULL_EVERY=2', SITE)
        self.wait('both exits and the site applying their bundles', lambda: self.applied('exit1', 'exit2', 'home'), 180)
        for ip in (e1, e2):
            self.wait(f'a request through {ip}', lambda ip=ip: self.ask(ip, 21, [[W, 'GET', '/', '']]) == ['200'], 90)

        # the records: both exits' addresses, at the TTL set
        self.wait('the hidden primary answering with both exits', lambda: self.answer()['values'] == sorted([e1, e2]), 90)
        self.assertEqual(self.answer()['ttl'], 60)

        # a device on exit1 reaches app, which only exit2 serves: exit1's rules, then exit2's relay port, then the site
        steps = [['resolve', 'app.edge.internal'], ['get', 'app.edge.internal', exit1_client]]
        got, end = None, time.time() + 90
        while time.time() < end:
            got = self.device(conf, steps)
            if got[1][0] == '200':
                break
            time.sleep(2)
        self.assertEqual(got[0], exit1_client, 'exit1\'s DNS answers a name it does not serve, with its own address')
        self.assertEqual(got[1][0], '200', got)
        self.assertIn('target home GET /', got[1][1], 'device → exit1 → exit2 → site → target')
        access1 = docker('exec', n['exit1'], 'cat', '/var/log/storageforge-edge-exit/access.json').stdout
        self.assertTrue(any(json.loads(line).get('resource') == 'app' for line in access1.splitlines() if line.strip()),
                        'the request was decided at exit1, the device\'s own')

        # the exits probe each other; then exit2 is stopped and its address leaves the answer, without a plan
        self.wait('the probes reaching the controller', lambda: any(
            r.get('why', '').startswith(('1 of 1', '2 of 2')) for x in json.loads(self.edge('exits', '--json'))['exits'] for r in x['resources']), 90)
        # the controller is a witness of its own where anyone may reach the resource: serve probes both exits' public addresses
        self.plan('rules-set', resource='web', rules=[{'action': 'allow', 'match': {'source': ['any']}}])
        q = 'import json, sqlite3; print(json.dumps(sqlite3.connect("/var/lib/storageforge-edge/edge.db").execute(' \
            '"SELECT exit, path, ok FROM edge_probes WHERE prober = \'controller\' ORDER BY exit").fetchall()))'
        self.wait('the controller\'s own probes answered by both exits', lambda: json.loads(docker('exec', n['ctl'], PY, '-c', q).stdout)
                  == [['exit1', 'public', 1], ['exit2', 'public', 1]], 90)
        docker('stop', '-t', '2', n['exit2'])
        stopped = time.time()
        # heard_seconds 10 or a probe round (5) and the status (3), down_after 5, a failover tick (2): within about 25 s; 60 at most
        self.wait('exit2 leaving the records', lambda: self.answer()['values'] == [e1], 60)
        took = time.time() - stopped
        self.assertLess(took, 60)
        q = 'import json, sqlite3; print(json.dumps(sqlite3.connect("/var/lib/storageforge-edge/edge.db").execute(' \
            '"SELECT actor, subject, detail_json FROM edge_audit WHERE action = \'dns-failover\'").fetchall()))'
        audit = json.loads(docker('exec', n['ctl'], PY, '-c', q).stdout)
        self.assertTrue(any(a[0] == 'system' and a[1] == 'web' and json.loads(a[2])['after'] == ['exit1'] for a in audit), audit)
        view = {x['name']: x for x in json.loads(self.edge('exits', '--json'))['exits']}
        self.assertEqual(view['exit2']['health'], 'down')
        self.assertEqual(self.ask(e1, 21, [[W, 'GET', '/', '']]), ['200'], 'exit1 keeps serving')
        # back: in the records again once it has been up for up_after (10)
        docker('start', n['exit2'])
        self.wait('exit2 back in the records', lambda: self.answer()['values'] == sorted([e1, e2]), 120)
        print(f'\nexit2 left the hidden primary\'s answer {took:.0f} s after it stopped', flush=True)
