"""The site's LAN DNS in the site connector's image, run by the real Docker on networks made for the test and removed after it (heavy
block):

    SiteDns     the connector's listeners (site.SiteDns) and its firewall (edgesites.nft_ruleset with the DNS part, loaded by the
                kernel's nft) from a set in /set with no controller at all. A router container stands in for the Docker host's
                published ports: it passes 53, 853 and 8853 on its LAN address on to the connector's 10053, 10853 and 10443 without
                rewriting the source, as Docker's own DNAT does. From the LAN: kdig over 53, kdig +tls and openssl s_client offering
                X25519MLKEM768 first and SecP384r1MLKEM1024 after it (ML-KEM-1024 agreed, through the image's openssl.cnf), and
                curl --doh-url on 8853, each trusting the connector's own authority. From the outside network: dropped by nft; with
                any_with_token and that network listed, DoH with a token answers and plain DNS is still dropped. Time moved past
                valid_days: the status says stale and the LAN is still answered. No listener but on the container's own address,
                found as site.run finds it (no bind given). The counts ship as kind dns.

The images are the caller's: the connector's built before, the client's (alpine with knot-utils, curl and openssl) built here and
skipped when it cannot be:

    docker build --target edgesite -t edgesite-dns-test:1 .
    STORAGEFORGE_TEST_EDGESITE_IMAGE=edgesite-dns-test:1 python -m unittest test_edge_site_dns_image

Not here: compose.dns.yml publishing on the host (docker compose config is checked in test_edge_sitedns), a certificate an exit had
signed (test_edge_sitedns, with a stand-in acme.sh), the controller (the set is written by the test), a real phone or laptop.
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

from storageforge_edge import devicedns, sitedns

IMAGE = os.environ.get('STORAGEFORGE_TEST_EDGESITE_IMAGE')
PREFIX = os.environ.get('STORAGEFORGE_TEST_DOCKER_PREFIX', 'sfe-sitedns-test')
PY = '/opt/venv/bin/python'
NAME = 'home.dns.edge.internal'
CLIENT_DOCKERFILE = 'FROM docker.io/library/alpine:3\nRUN apk add --no-cache knot-utils curl openssl\n'

# the connector's DNS as site.run has it, from /set, with no controller: the firewall reloaded when dns.json changes, time moved
# on by /tmp/skew's seconds, the status in /tmp/status.json
SERVE = r'''
import json, pathlib, subprocess, sys, time
from storageforge_edge import edgesites, site, sitedns
bind, router = sys.argv[1], sys.argv[2]
folder, state = pathlib.Path('/set'), pathlib.Path('/var/lib/storageforge-edge-site')
for net in json.loads(sys.argv[3]):
    subprocess.run(['ip', 'route', 'add', net, 'via', router], check=True)
T = {'site': 'home', 'iface': 'sfe-test0', 'address': '172.22.208.3', 'listen': 51830, 'off': False, 'exits': {}, 'forwards': []}
dns = site.SiteDns(state, sys.stdout)            # where site.run has it listen: no bind given (site.dns_address)
assert dns.bind == bind, (dns.bind, bind)
dns.heard(time.time())
loaded = None
while True:
    try:
        skew = float(pathlib.Path('/tmp/skew').read_text())
    except (OSError, ValueError):
        skew = 0.0
    text = (folder / sitedns.FILE).read_text()
    if text != loaded:
        cfg = sitedns.parse(text, 'home', site.own_networks())
        pathlib.Path('/tmp/rules.nft').write_text(edgesites.nft_ruleset(T, dns=edgesites.dns_part(cfg, dns.ports)))
        got = subprocess.run(['nft', '-f', '/tmp/rules.nft'], capture_output=True, text=True)
        print('nft', got.returncode, got.stderr, flush=True)
        loaded = text
    dns.sync(folder, 'home', time.time() + skew)
    dns.service.flush(force=True)
    pathlib.Path('/tmp/status.tmp').write_text(json.dumps(dns.status()))
    pathlib.Path('/tmp/status.tmp').rename('/tmp/status.json')
    sys.stdout.flush()
    time.sleep(0.5)
'''

ROUTER = r'''
set -e
cat >/tmp/nat.nft <<EOF
table ip ringtest {
  chain pre {
    type nat hook prerouting priority dstnat;
    udp dport 53 dnat to $1:10053
    tcp dport 53 dnat to $1:10053
    tcp dport 853 dnat to $1:10853
    tcp dport 8853 dnat to $1:10443
  }
}
EOF
nft -f /tmp/nat.nft
touch /tmp/ready
exec sleep infinity
'''

# from a client: plain DNS, DoT, the group agreed, DoH through curl --doh-url; one JSON object back
ASK = r'''
r=$1; token=$2
plain=$(kdig +short +time=2 +retry=0 @$r nas.edge.internal A 2>&1 | head -1)
tcp=$(kdig +short +tcp +time=2 +retry=0 @$r nas.edge.internal A 2>&1 | head -1)
dot=$(kdig +short +time=3 +retry=0 +tls-ca=/ca/ca.pem +tls-hostname=${token:+$token.}home.dns.edge.internal @$r -p 853 nas.edge.internal A 2>&1 | head -1)
group=$(echo | timeout 10 openssl s_client -connect $r:853 -servername home.dns.edge.internal -CAfile /ca/ca.pem -groups X25519MLKEM768:SecP384r1MLKEM1024 -brief 2>&1 | grep -o 'group: [A-Za-z0-9]*' | head -1)
doh=$(curl -sv --max-time 5 --connect-timeout 2 --cacert /ca/ca.pem --resolve home.dns.edge.internal:8853:$r --doh-url https://home.dns.edge.internal:8853/dns-query${token:+/$token} http://nas.edge.internal:9/ 2>&1 | grep -o 'Trying [0-9.]*' | head -1)
printf '{"plain":"%s","tcp":"%s","dot":"%s","group":"%s","doh":"%s"}\n' "$plain" "$tcp" "$dot" "$group" "$doh"
'''


def docker(*args, check=True, timeout=180, input=None):
    got = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout, input=input)
    if check and got.returncode != 0:
        raise AssertionError(f'docker {" ".join(args)}: {got.stdout}{got.stderr}')
    return got


@unittest.skipUnless(shutil.which('docker') and IMAGE, 'needs docker and STORAGEFORGE_TEST_EDGESITE_IMAGE')
class SiteDns(unittest.TestCase):
    def setUp(self):
        self.tag = secrets.token_hex(4)
        self.base = f'{PREFIX}-{self.tag}'
        self.containers, self.nets, self.images = [], [], []
        self.addCleanup(self.clean)
        self.client = f'{self.base}-client:1'
        got = docker('build', '-t', self.client, '-', input=CLIENT_DOCKERFILE, check=False, timeout=600)
        if got.returncode != 0:
            self.skipTest(f'the client image (alpine with knot-utils, curl, openssl) could not be built: {got.stderr[-300:]}')
        self.images.append(self.client)
        # lan and outside: internal (nothing reaches out); host: the connector's side, where the router hands questions on
        self.p = {}
        for what, internal in (('lan', True), ('out', True), ('host', False)):
            for _ in range(20):
                third = secrets.randbelow(200) + 20
                args = ['network', 'create', *(['--internal'] if internal else []), '--subnet', f'172.31.{third}.0/24', f'{self.base}-{what}']
                if docker(*args, check=False).returncode == 0:
                    self.p[what] = f'172.31.{third}'
                    self.nets.append(f'{self.base}-{what}')
                    break
            else:
                self.skipTest('no free /24 for a test network')
        self.tmp = Path(tempfile.mkdtemp(prefix='sfe-sitedns-image-'))
        os.chmod(self.tmp, 0o755)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for d in ('set/site', 'ca'):
            (self.tmp / d).mkdir(parents=True)
            os.chmod(self.tmp / d, 0o755)
        os.chmod(self.tmp / 'set', 0o755)
        self.token = devicedns.make_token()

    def clean(self):
        if self.containers:
            docker('rm', '-f', '-v', *self.containers, check=False)
        for n in self.nets:
            docker('network', 'rm', n, check=False)
        for i in self.images:
            docker('rmi', i, check=False)

    def write_set(self, **more):
        cfg = {'version': 1, 'site': 'home', 'name': NAME, 'listen': f'{self.p["lan"]}.254', 'ranges': [f'{self.p["lan"]}.0/24'], 'dot': True,
               'doh': True, 'upstream': [], 'fallback_plain': True, 'any_with_token': False, 'token_sources': [],
               'tokens': {devicedns.token_hash(self.token): 'guest'}, 'names': {'nas.edge.internal': f'{self.p["lan"]}.77'}, 'cert': 'private',
               'log': {'names': False, 'keep_days': 7}, 'valid_days': 1}
        cfg.update(more)
        sitedns.parse(json.dumps(cfg), 'home')
        for rel, text in ((sitedns.FILE, json.dumps(cfg)), (sitedns.INTERNAL, json.dumps({'version': 1, 'zones': {}}))):
            tmp = self.tmp / 'set' / (rel + '.tmp')
            tmp.write_text(text)
            os.chmod(tmp, 0o644)
            tmp.rename(self.tmp / 'set' / rel)

    def wait_for(self, what, test, seconds=60):
        end = time.time() + seconds
        while time.time() < end:
            if test():
                return
            time.sleep(0.5)
        self.fail(f'{what} did not happen in {seconds} s')

    def status(self) -> dict:
        got = docker('exec', self.site, 'cat', '/tmp/status.json', check=False)
        try:
            return json.loads(got.stdout)
        except ValueError:
            return {}

    def ask(self, where: str, token: str = '') -> dict:
        ip = f'{self.p[where]}.10'
        got = docker('run', '--rm', '--name', f'{self.base}-ask-{where}', '--network', f'{self.base}-{where}', '--ip', ip,
                     '-v', f'{self.tmp / "ca"}:/ca:ro', '--entrypoint', 'sh', self.client, '-c', ASK, 'ask', f'{self.p[where]}.254', token,
                     timeout=120)
        return json.loads(got.stdout.strip().splitlines()[-1])

    def test_the_lan_is_answered_three_ways_an_outside_source_only_with_a_token_and_stale_still_answers(self):
        P = self.p
        self.write_set()
        site_ip, router_host = f'{P["host"]}.2', f'{P["host"]}.3'
        # the router: on the LAN and the outside network at .254, on the host network at .3
        router = f'{self.base}-router'
        self.containers.append(router)
        docker('create', '--name', router, '--network', f'{self.base}-host', '--ip', router_host, '--cap-add', 'NET_ADMIN',
               '--sysctl', 'net.ipv4.ip_forward=1', '--entrypoint', 'sh', IMAGE, '-c', ROUTER, 'router', site_ip)
        for what in ('lan', 'out'):
            docker('network', 'connect', '--ip', f'{P[what]}.254', f'{self.base}-{what}', router)
        docker('start', router)
        self.wait_for('the router', lambda: docker('exec', router, 'test', '-e', '/tmp/ready', check=False).returncode == 0)
        self.site = f'{self.base}-site'
        self.containers.append(self.site)
        docker('run', '-d', '--name', self.site, '--network', f'{self.base}-host', '--ip', site_ip, '--read-only', '--user', '0:0',
               '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN', '--tmpfs', '/tmp', '--tmpfs', '/var/lib/storageforge-edge-site:mode=0700',
               '--tmpfs', '/run/storageforge-edge-site:mode=0711', '-v', f'{self.tmp / "set"}:/set:ro', '--entrypoint', PY, IMAGE, '-c', SERVE,
               site_ip, router_host, json.dumps([f'{P["lan"]}.0/24', f'{P["out"]}.0/24']))
        self.wait_for('the connector answering', lambda: self.status().get('state') == 'ok'
                      or docker('inspect', '-f', '{{.State.Running}}', self.site, check=False).stdout.strip() == 'false')
        logs = lambda: docker('logs', self.site, check=False)  # noqa: E731
        self.assertEqual(self.status().get('state'), 'ok', logs().stdout[-2000:] + logs().stderr[-2000:])
        self.assertIn('nft 0', logs().stdout, 'the firewall loaded')
        (self.tmp / 'ca' / 'ca.pem').write_text(self.status()['ca'])
        os.chmod(self.tmp / 'ca' / 'ca.pem', 0o644)

        lan = self.ask('lan')
        nas = f'{P["lan"]}.77'
        self.assertEqual(lan['plain'], nas, lan)
        self.assertEqual(lan['tcp'], nas, lan)
        self.assertEqual(lan['dot'], nas, lan)
        self.assertEqual(lan['group'], 'group: SecP384r1MLKEM1024', 'a client offering X25519MLKEM768 first and ML-KEM-1024 after gets '
                         'ML-KEM-1024 (the image\'s openssl.cnf)')
        self.assertEqual(lan['doh'], f'Trying {nas}', 'curl --doh-url found the name over DoH on 8853')

        out = self.ask('out', self.token)
        self.assertNotEqual(out['plain'], nas, out)
        self.assertNotEqual(out['dot'], nas, 'outside: dropped, even with a token, until opted in')
        self.assertNotEqual(out['doh'], f'Trying {nas}', out)

        self.write_set(any_with_token=True, token_sources=[f'{P["out"]}.0/24'])
        self.wait_for('the new set', lambda: logs().stdout.count('nft 0') >= 2)
        time.sleep(1)
        out = self.ask('out', self.token)
        self.assertEqual(out['doh'], f'Trying {nas}', f'a listed source with the token: {out}')
        self.assertEqual(out['dot'], nas, out)
        self.assertNotEqual(out['plain'], nas, 'plain DNS is still the LAN\'s only')
        bare = self.ask('out')
        self.assertNotEqual(bare['doh'], f'Trying {nas}', 'without the token: refused')

        # only the bind address listens
        listen = docker('exec', self.site, PY, '-c', LISTENERS).stdout
        got = [x for x in json.loads(listen) if x[0] != '127.0.0.11']      # Docker's own resolver in every container, not the connector's
        self.assertTrue(got)
        self.assertEqual({a for a, _ in got}, {site_ip}, got)
        self.assertEqual(sorted({p for _, p in got}), [10053, 10443, 10853])

        # no controller for longer than valid_days: stale, and still answering
        docker('exec', self.site, 'sh', '-c', 'echo 90000 > /tmp/skew')
        self.wait_for('stale', lambda: self.status().get('state') == 'stale')
        self.assertIn('stale', logs().stdout)
        self.assertEqual(self.ask('lan')['plain'], nas, 'stale: the LAN is still answered')

        # the counts ship as kind dns, with no token in them
        shipped = docker('exec', self.site, PY, '-c', SHIP).stdout
        batch = json.loads(shipped)
        self.assertIn('dns', batch['lines'])
        self.assertTrue(any(x.get('device') == 'lan' for x in batch['lines']['dns']))
        self.assertNotIn(self.token, shipped)


LISTENERS = r'''
import json, socket, struct
out = set()
for f, fam in (('/proc/net/tcp', 4), ('/proc/net/udp', 4), ('/proc/net/tcp6', 6), ('/proc/net/udp6', 6)):
    try:
        lines = open(f).read().splitlines()[1:]
    except OSError:
        continue
    for line in lines:
        x = line.split()
        if (f.endswith('tcp') or f.endswith('tcp6')) and x[3] != '0A':
            continue
        addr, port = x[1].split(':')
        raw = bytes.fromhex(addr)
        ip = socket.inet_ntop(socket.AF_INET, raw[::-1]) if fam == 4 else socket.inet_ntop(socket.AF_INET6, b''.join(raw[i:i+4][::-1] for i in range(0, 16, 4)))
        out.add((ip, int(port, 16)))
print(json.dumps(sorted(out)))
'''

SHIP = r'''
import json, pathlib
from storageforge_edge import logship, site
sh = logship.Shipper(pathlib.Path('/tmp/ship'), site.logs_dir(pathlib.Path('/var/lib/storageforge-edge-site')), lambda: {}, every=0)
print(json.dumps(sh.collect({})[0]))
'''


if __name__ == '__main__':
    unittest.main()
