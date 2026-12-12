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

The three images are the caller's, built before:

    docker build --target edge -t edge-test:1 . && docker build --target edgesite -t edgesite-test:1 . \\
      && docker build --target edgeexit -t edgeexit-test:1 .
    STORAGEFORGE_TEST_EDGE_IMAGE=edge-test:1 STORAGEFORGE_TEST_EDGESITE_IMAGE=edgesite-test:1 \\
      STORAGEFORGE_TEST_EDGEEXIT_IMAGE=edgeexit-test:1 python -m unittest test_edge_exit_smoke

Needs WireGuard and nf_tables in the Docker host's kernel."""
from __future__ import annotations

import json
import subprocess
import os
import re
import secrets
import shutil
import time
import unittest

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
        self.assertEqual({a['group'] for a in access if a['tls']}, {'X25519MLKEM768'}, 'the hybrid group, first offered, is what curl here takes')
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


if __name__ == '__main__':
    unittest.main()
