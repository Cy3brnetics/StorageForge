"""Domains with the real servers, run by the real Docker on a network made for the test and removed after it (edge-dns):

    HiddenPrimary   the pinned PowerDNS image as the hidden primary, written to by the controller's own code (plans, push, TSIG,
                    metadata); the exit's image as a nameserver (NSD, started by the exit's own code from its dns.json and seal key)
                    transferring the zone with its TSIG key; a record changed by a plan reaches the exit by NOTIFY, not by waiting
                    for the SOA's refresh; transfers without the key are refused by both
    AcmeDnsPdns     acme.sh's own dns_pdns hook, in the exit's image, against the controller's PowerDNS-compatible API (pdnsapi.py,
                    served from the exit's image too, with a scoped key): Pebble (Let's Encrypt's test authority) checks the
                    _acme-challenge TXT at the hidden primary and issues the certificate; a change outside the key's scope is refused

    Signing         the pinned PowerDNS image signing a domain with each DNSSEC algorithm offered, and dnspython validating the answers
                    from the DS the controller shows. It needs no exit's image: STORAGEFORGE_TEST_PDNS=1

Nothing here reaches a real DNS provider or Let's Encrypt. The exit's image is the caller's, built before:

    docker build --target edgeexit -t edgeexit-test:1 .
    STORAGEFORGE_TEST_EDGEEXIT_IMAGE=edgeexit-test:1 python -m unittest test_edge_dns_live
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
import time
import unittest
import urllib.request

import dns.dnssec
import dns.message
import dns.name
import dns.query
import dns.rdata
import dns.rdatatype
import dns.rrset

from storageforge_edge import composefiles, dnsprimary, dnsproviders, edgedns, edgenet, exitdns

from test_edge_dns import DnsCase

IMAGE = os.environ.get('STORAGEFORGE_TEST_EDGEEXIT_IMAGE')
PDNS_IMAGE = dnsprimary.IMAGE
PEBBLE_IMAGE = 'ghcr.io/letsencrypt/pebble:2.10.3@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef'
PY = '/opt/venv/bin/python'
# the containers run this tree's storageforge_edge (ahead of the image's copy on the path), so the test is of the code under test
SRC = ['-v', f'{os.path.dirname(os.path.dirname(os.path.abspath(composefiles.__file__)))}/storageforge_edge:/src/storageforge_edge:ro',
       '-e', 'PYTHONPATH=/src']

# the exit's nameserver, as the exit's run loop starts it: Secondary.sync with its dns.json and its seal key, then kept running
SECONDARY = r'''
import json, os, pathlib, sys, time
from storageforge_edge import exitdns, seal
os.umask(0o077)                                     # as docker/edge-exit/entrypoint.sh
state, run = pathlib.Path('/var/lib/storageforge-edge-exit'), pathlib.Path('/run/storageforge-edge-exit')
s = exitdns.Secondary(state, run)
key = state / 'seal.key'
key.write_bytes(pathlib.Path('/keys/seal.key').read_bytes())         # root's own and 0600, as on an exit: one others can read is refused
print(s.sync({'dns.json': pathlib.Path('/keys/dns.json').read_text()}, seal.load(key), sys.argv[1]), flush=True)
while s.proc and s.proc.poll() is None:
    time.sleep(1)
print('nsd stopped', s.proc and s.proc.returncode, flush=True)
'''

# one question to a nameserver: rcode, whether the answer is authoritative, and the answer's values
ASK = r'''
import json, sys
import dns.flags, dns.message, dns.query, dns.rcode, dns.rdataclass, dns.rdatatype
q = dns.message.make_query(sys.argv[2], sys.argv[3], rdclass=dns.rdataclass.from_text(sys.argv[5]) if len(sys.argv) > 5 else dns.rdataclass.IN)
r = dns.query.udp(q, sys.argv[1], port=int(sys.argv[4]), timeout=5)
print(json.dumps({'rcode': dns.rcode.to_text(r.rcode()), 'aa': bool(r.flags & dns.flags.AA),
                  'values': sorted(rd.to_text() for rr in r.answer for rd in rr)}))
'''

# a zone transfer, with no key: what an outsider gets
AXFR = r'''
import sys
import dns.query, dns.zone
try:
    z = dns.zone.from_xfr(dns.query.xfr(sys.argv[1], sys.argv[2], port=int(sys.argv[3]), timeout=5, lifetime=10))
    print('TRANSFERRED', len(z.nodes))
except Exception as e:
    print('REFUSED', type(e).__name__, e)
'''

# the controller's page and API, served plainly inside the test's network (the proxy's TLS is not what is tested here)
API = r'''
import pathlib
from werkzeug.serving import run_simple
from storageforge_edge.app import create_app
from storageforge_edge.controller import Controller
ctl, _ = Controller.init(pathlib.Path('/ctl'), 'test')
run_simple('0.0.0.0', 8080, create_app(ctl), threaded=True)
'''


def docker(*args, check=True, timeout=180, input=None):
    out = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout, input=input)
    if check and out.returncode != 0:
        raise AssertionError(f'docker {" ".join(args[:3])}: {out.stderr.strip()[-800:]}')
    return out


def _have(image: str) -> bool:
    return docker('image', 'inspect', image, check=False).returncode == 0 or \
        docker('pull', image, check=False, timeout=600).returncode == 0


@unittest.skipUnless(shutil.which('docker') and IMAGE, 'needs docker and STORAGEFORGE_TEST_EDGEEXIT_IMAGE')
class LiveCase(DnsCase):
    """The edge network's own range as a Docker network of the test's, so each exit's edge address is its container's address and
    the primary's ALSO-NOTIFY reaches it as it would over WireGuard; the primary at a free address of that range."""

    def setUp(self):
        super().setUp()
        if not _have(PDNS_IMAGE):
            self.skipTest('the pinned PowerDNS image cannot be pulled here')
        self.tag = secrets.token_hex(4)
        self.net, self.containers = f'sfdns-test-{self.tag}', []
        with self.e.ctl.connect() as conn:
            network = edgenet.load(conn)
        self.range = network['range']
        self.exit_ip = {x: edgenet.member(network, x)['address'] for x in ('exit1', 'exit2')}
        base = self.range.rsplit('.', 2)[0]
        self.primary_ip, self.gateway = f'{base}.223.10', f'{base}.223.254'
        out = docker('network', 'create', '--subnet', self.range, '--gateway', self.gateway, self.net, check=False)
        if out.returncode != 0:
            self.skipTest(f'the edge network\'s range {self.range} is not free for a test network here: {out.stderr.strip()[:200]}')
        self.addCleanup(self.clean)
        # the hidden primary, from the configuration the controller wrote, with its API reachable from this test (the link's TLS
        # proxy is what the compose file puts in front of it: not part of this test)
        dns_dir = self._dns.name
        os.chmod(dns_dir, 0o755)
        cmd = composefiles.DNS_COMMAND + ' --webserver-address=0.0.0.0 --webserver-allow-from=0.0.0.0/0'
        self.pdns = self.run_container('pdns', self.primary_ip, '--user', f'{os.getuid()}:{os.getgid()}', '-v', f'{dns_dir}:/dns',
                                       '--tmpfs', '/tmp', '-p', '127.0.0.1::8081', '--entrypoint', '/usr/bin/tini', PDNS_IMAGE,
                                       '--', '/bin/sh', '-c', cmd)
        port = docker('port', self.pdns, '8081/tcp').stdout.strip().splitlines()[0].rsplit(':', 1)[1]
        os.environ['STORAGEFORGE_EDGE_DNS_API'] = f'http://127.0.0.1:{port}'
        self.addCleanup(os.environ.pop, 'STORAGEFORGE_EDGE_DNS_API', None)
        edgedns.SENDS.pop('primary', None)          # the real API now, not the fake
        key = dnsprimary.api_key(self.e.ctl.path)

        def up():
            try:
                req = urllib.request.Request(f'http://127.0.0.1:{port}/api/v1/servers/localhost', headers={'X-API-Key': key})
                return urllib.request.urlopen(req, timeout=3).status == 200
            except OSError:
                return False
        self.wait_for('the hidden primary\'s API', up, 60, self.pdns)

    def sync_error(self) -> str:
        with self.e.ctl.connect() as conn:
            return str(edgedns.domain(conn, 'example.org')['sync_error'])

    def clean(self):
        if self.containers:
            docker('rm', '-f', '-v', *self.containers, check=False)
        docker('network', 'rm', self.net, check=False)

    def run_container(self, name, ip, *args):
        full = f'{self.net}-{name}'
        self.containers.append(full)
        docker('run', '-d', '--name', full, '--network', self.net, '--ip', ip, *args)
        return full

    def wait_for(self, what, test, seconds=60, logs_of=None):
        end = time.time() + seconds
        while time.time() < end:
            if test():
                return
            time.sleep(1)
        said = docker('logs', '--tail', '30', logs_of, check=False) if logs_of else None
        self.fail(f'{what}: not within {seconds} seconds' + (f'\n{said.stdout}{said.stderr}' if said else ''))

    def ask(self, container, server, name, rtype, port, rdclass='IN'):
        out = docker('exec', container, PY, '-c', ASK, server, name, rtype, str(port), rdclass, check=False, timeout=60)
        try:
            return json.loads(out.stdout.strip().splitlines()[-1])
        except (IndexError, ValueError):
            return {'rcode': 'ERROR', 'aa': False, 'values': [], 'said': (out.stdout + out.stderr)[-500:]}


class HiddenPrimary(LiveCase):
    def test_the_exit_transfers_the_zone_with_its_key_and_follows_notify(self):
        self.plan('domain-add', name='example.org', hosting='exits', exits=['exit1'])
        self.plan('records-set', zone='example.org', set=[{'name': 'www', 'type': 'A', 'ttl': 300, 'values': ['192.0.2.10']}])
        d = self.dom('example.org')
        self.assertIsNone(d['sync_error'])
        # the primary has it, as the controller keeps it, and answers for it on its own port
        self.assertEqual(self.ask(self.pdns_client(), self.primary_ip, 'www.example.org', 'A', 5300)['values'], ['192.0.2.10'])
        # the exit's dns.json, as the controller would bundle it (the controller's edge address is the primary's here)
        with self.e.ctl.connect() as conn:
            row = conn.execute("SELECT name, exit_json FROM edge_dns_tsig WHERE exit = 'exit1'").fetchone()
        cfg = {'version': 1, 'primary': [self.primary_ip, dnsprimary.DNS_PORT],
               'tsig': {'name': row[0], 'algorithm': edgedns.TSIG_ALGORITHM, 'secret': json.loads(row[1])},
               'zones': [{'name': 'example.org', 'secondary': None}]}
        self.assertIsNotNone(exitdns.parse(json.dumps(cfg)))
        keys = self.tmp_keys(cfg)
        # the exit's capabilities and no more (no DAC_OVERRIDE: its root enters only what is root's, or what it gives back to root)
        nsd = self.run_container('exit1', self.exit_ip['exit1'], '--cap-drop', 'ALL', '--cap-add', 'SETUID', '--cap-add', 'SETGID',
                                 '--cap-add', 'CHOWN', '--read-only', '--tmpfs', '/tmp',
                                 '--tmpfs', '/var/lib/storageforge-edge-exit:mode=0700', '--tmpfs', '/run/storageforge-edge-exit:mode=0711',
                                 '-v', f'{keys}:/keys:ro', *SRC, '--entrypoint', PY, IMAGE, '-c', SECONDARY, 'exit1')
        self.wait_for('the exit\'s nameserver answering from the transferred zone',
                      lambda: self.ask(nsd, '127.0.0.1', 'www.example.org', 'A', exitdns.PORT)['values'] == ['192.0.2.10'], 90, nsd)
        got = self.ask(nsd, '127.0.0.1', 'www.example.org', 'A', exitdns.PORT)
        self.assertTrue(got['aa'], 'authoritative')
        ns = self.ask(nsd, '127.0.0.1', 'example.org', 'NS', exitdns.PORT)
        self.assertEqual(ns['values'], ['ns1.example.org.', 'ns2.example.org.'], 'the domain\'s own nameserver names: one exit is both')
        for n in ('ns1', 'ns2'):
            self.assertEqual(self.ask(nsd, '127.0.0.1', f'{n}.example.org', 'A', exitdns.PORT)['values'], ['203.0.113.7'], 'glue: the exit\'s public address')
        soa = self.ask(nsd, '127.0.0.1', 'example.org', 'SOA', exitdns.PORT)['values']
        self.assertEqual([v.split()[:2] for v in soa], [['ns1.example.org.', 'hostmaster.example.org.']], 'not PowerDNS\'s default primary name')
        with self.e.ctl.connect() as conn:
            z = edgedns.target(self.e.ctl, conn, d).zone('example.org')
        self.assertEqual(z['soa_edit'], dnsprimary.SOA_EDIT, 'taken by the real PowerDNS: the serial goes up when it signs anew')
        # a change reaches it by NOTIFY: the SOA refresh is hours, this is seconds
        self.plan('records-set', zone='example.org', set=[{'name': 'www', 'type': 'A', 'ttl': 300, 'values': ['192.0.2.11']}])
        start = time.time()
        self.wait_for('the change on the exit, by NOTIFY',
                      lambda: self.ask(nsd, '127.0.0.1', 'www.example.org', 'A', exitdns.PORT)['values'] == ['192.0.2.11'], 30, nsd)
        self.assertLess(time.time() - start, 30)
        # nothing else: no other zone, no recursion, no version
        self.assertEqual(self.ask(nsd, '127.0.0.1', 'example.com', 'A', exitdns.PORT)['rcode'], 'REFUSED')
        self.assertNotIn('NSD', json.dumps(self.ask(nsd, '127.0.0.1', 'version.bind', 'TXT', exitdns.PORT, 'CH')))
        # transfers without the key: refused by the exit and by the primary
        for server, port in ((self.exit_ip['exit1'], exitdns.PORT), (self.primary_ip, dnsprimary.DNS_PORT)):
            out = docker('exec', nsd, PY, '-c', AXFR, server, 'example.org', str(port), check=False, timeout=60).stdout
            self.assertIn('REFUSED', out, f'{server}: {out}')

    def pdns_client(self):
        """A container on the test's network to ask from: the exit's image, doing nothing else."""
        if not hasattr(self, '_client'):
            self._client = self.run_container('client', self.range.rsplit('.', 2)[0] + '.223.50', '--entrypoint', PY, IMAGE, '-c',
                                              'import time; time.sleep(3600)')
        return self._client

    def tmp_keys(self, cfg):
        import tempfile
        keys = tempfile.mkdtemp(prefix='sfdns-keys-')
        self.addCleanup(shutil.rmtree, keys, True)
        shutil.copy(self.e.root / 'node-exit1' / 'seal.key', os.path.join(keys, 'seal.key'))
        with open(os.path.join(keys, 'dns.json'), 'w') as f:
            json.dump(cfg, f)
        os.chmod(os.path.join(keys, 'dns.json'), 0o644)
        os.chmod(os.path.join(keys, 'seal.key'), 0o644)   # a copy, which the container's root (not its owner, no DAC_OVERRIDE) reads
        os.chmod(keys, 0o755)
        return keys


@unittest.skipUnless(shutil.which('docker') and IMAGE, 'needs docker and STORAGEFORGE_TEST_EDGEEXIT_IMAGE')
class AcmeDnsPdns(LiveCase):
    def test_acme_sh_dns_pdns_gets_a_certificate_through_the_scoped_api(self):
        if not _have(PEBBLE_IMAGE):
            self.skipTest('the pinned Pebble image cannot be pulled here')
        self.plan('domain-add', name='example.org', hosting='exits', exits=['exit1'])
        key = self.plan('dnskey-add', name='acme', scopes=[{'zone': 'example.org', 'names': ['_acme-challenge.*', '_acme-challenge'],
                                                           'types': ['TXT']}])['shown_once']['dns_key']['key']
        base = self.range.rsplit('.', 2)[0]
        # the controller's API, from the exit's image (it holds the same package), on the controller's data folder
        os.chmod(self.e.ctl.path, 0o755)
        api_ip = f'{base}.223.40'
        api = self.run_container('api', api_ip, '--user', f'{os.getuid()}:{os.getgid()}', '-v', f'{self.e.ctl.path}:/ctl',
                                 '-v', f'{self._dns.name}:/dns', '-e', 'STORAGEFORGE_EDGE_DNS_DIR=/dns',
                                 '-e', f'STORAGEFORGE_EDGE_DNS_API=http://{self.primary_ip}:8081', '--tmpfs', '/tmp', *SRC,
                                 '--entrypoint', PY, IMAGE, '-c', API)
        pebble_ip = f'{base}.223.20'
        pebble = self.run_container('pebble', pebble_ip, '--network-alias', 'pebble', '-e', 'PEBBLE_VA_NOSLEEP=1', '-e', 'PEBBLE_WFE_NONCEREJECT=0',
                                    PEBBLE_IMAGE, '-dnsserver', f'{self.primary_ip}:{dnsprimary.DNS_PORT}')
        acme = self.run_container('acme', f'{base}.223.30', '--entrypoint', PY, IMAGE, '-c', 'import time; time.sleep(3600)')
        probe = ('import urllib.request, sys\n'
                 'try:\n    urllib.request.urlopen(sys.argv[1], timeout=3)\nexcept urllib.error.HTTPError:\n    pass\n')
        self.wait_for('the API container', lambda: docker('exec', acme, PY, '-c', probe, f'http://{api_ip}:8080/api/v1/servers',
                                                          check=False).returncode == 0, 60, api)
        # outside the key's scope: refused, with the whole request
        out = docker('exec', acme, 'curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', '-X', 'PATCH', '-H', f'X-API-Key: {key}',
                     '-H', 'Content-Type: application/json', '--data', json.dumps({'rrsets': [{'name': 'www.example.org.', 'type': 'A', 'ttl': 60,
                                                                                               'changetype': 'REPLACE', 'records': [{'content': '192.0.2.66', 'disabled': False}]}]}),
                     f'http://{api_ip}:8080/api/v1/servers/localhost/zones/example.org.', check=False).stdout
        self.assertEqual(out, '403')
        ca = docker('exec', pebble, 'cat', '/test/certs/pebble.minica.pem', check=False).stdout
        if 'BEGIN CERTIFICATE' not in ca:
            self.wait_for('Pebble', lambda: docker('cp', f'{pebble}:/test/certs/pebble.minica.pem', os.path.join(self._dns.name, 'minica.pem'),
                                                   check=False).returncode == 0, 30, pebble)
            with open(os.path.join(self._dns.name, 'minica.pem')) as f:
                ca = f.read()
        docker('exec', '-i', acme, 'sh', '-c', 'cat > /tmp/minica.pem', input=ca)
        self.wait_for('Pebble\'s directory', lambda: docker('exec', acme, 'curl', '-s', '--cacert', '/tmp/minica.pem', '-o', '/dev/null',
                                                            'https://pebble:14000/dir', check=False).returncode == 0, 60, pebble)
        issue = docker('exec', '-e', f'PDNS_Url=http://{api_ip}:8080', '-e', 'PDNS_ServerId=localhost', '-e', f'PDNS_Token={key}',
                       '-e', 'PDNS_Ttl=60', acme, 'acme.sh', '--issue', '--dns', 'dns_pdns', '-d', 'www.example.org', '--server',
                       'https://pebble:14000/dir', '--ca-bundle', '/tmp/minica.pem', '--dnssleep', '2', '--keylength', 'ec-384',
                       '--home', '/tmp/acme', '--config-home', '/tmp/acme', '--cert-home', '/tmp/acme/certs', '--no-cron',
                       check=False, timeout=600)
        said = issue.stdout + issue.stderr
        self.assertEqual(issue.returncode, 0, said[-3000:] + docker('logs', '--tail', '20', api, check=False).stderr[-2000:]
                         + docker('logs', '--tail', '20', pebble, check=False).stdout[-2000:] + '\n' + self.sync_error())
        self.assertIn('Cert success', said)
        # each change by the key is audited, labelled with its name, and its challenge record removed again
        with self.e.ctl.connect() as conn:
            acts = [r[0] for r in conn.execute("SELECT action FROM edge_audit WHERE actor LIKE 'key:%' OR action = 'dns-key-change'")]
            left = [r for r in edgedns.records(conn, 'example.org') if r['name'].startswith('_acme-challenge')]
        self.assertTrue(acts, 'the key\'s changes are audited')
        self.assertEqual(left, [], 'acme.sh removed its record')


@unittest.skipUnless(shutil.which('docker') and os.environ.get('STORAGEFORGE_TEST_PDNS'), 'needs docker and STORAGEFORGE_TEST_PDNS')
class Signing(DnsCase):
    def setUp(self):
        super().setUp()
        if not _have(PDNS_IMAGE):
            self.skipTest('the pinned PowerDNS image cannot be pulled here')
        self.name = f'{os.environ.get("STORAGEFORGE_TEST_PREFIX", "sfdns-test")}-sign-{secrets.token_hex(4)}'
        os.chmod(self._dns.name, 0o755)
        self.addCleanup(docker, 'rm', '-f', '-v', self.name, check=False)
        docker('run', '-d', '--rm', '--name', self.name, '--user', f'{os.getuid()}:{os.getgid()}', '-v', f'{self._dns.name}:/dns', '--tmpfs', '/tmp',
               '-p', '127.0.0.1::8081', '-p', '127.0.0.1::5300/tcp', '--entrypoint', '/usr/bin/tini', PDNS_IMAGE, '--', '/bin/sh', '-c',
               composefiles.DNS_COMMAND + ' --webserver-address=0.0.0.0 --webserver-allow-from=0.0.0.0/0')
        api, self.port = (int(docker('port', self.name, f'{p}/tcp').stdout.split()[0].rsplit(':', 1)[1]) for p in (8081, 5300))
        os.environ['STORAGEFORGE_EDGE_DNS_API'] = f'http://127.0.0.1:{api}'
        self.addCleanup(os.environ.pop, 'STORAGEFORGE_EDGE_DNS_API', None)
        edgedns.SENDS.pop('primary', None)
        for _ in range(60):
            try:
                with self.e.ctl.connect():
                    dnsprimary.primary(self.e.ctl).zones()
                return
            except (dnsproviders.ProviderError, OSError):
                time.sleep(1)
        self.fail('the hidden primary\'s API: ' + docker('logs', '--tail', '30', self.name, check=False).stderr)

    def rrsets(self, name, rtype):
        q = dns.message.make_query(name, rtype, want_dnssec=True)
        r = dns.query.tcp(q, '127.0.0.1', port=self.port, timeout=5)
        return (next((x for x in r.answer if x.rdtype == dns.rdatatype.from_text(rtype)), None),
                next((x for x in r.answer if x.rdtype == dns.rdatatype.RRSIG), None))

    def validated(self, zone, algorithm):
        """The chain a resolver follows: the DS shown -> the DNSKEY -> the signatures over the zone's records."""
        d = self.dom(zone)
        self.assertIsNone(d['sync_error'])
        origin = dns.name.from_text(zone)
        keys, sig = self.rrsets(zone, 'DNSKEY')
        self.assertEqual([int(k.algorithm) for k in keys], [algorithm])
        shown = {dns.rdata.from_text('IN', 'DS', t) for t in d['ds']}
        self.assertIn(dns.dnssec.make_ds(origin, keys[0], 'SHA256'), shown)
        self.assertEqual({int(x.algorithm) for x in shown}, {algorithm})
        dns.dnssec.validate(keys, sig, {origin: keys})
        for name, rtype in ((zone, 'SOA'), (zone, 'NS'), (f'www.{zone}', 'A')):
            rr, sig = self.rrsets(name, rtype)
            self.assertEqual({int(s.algorithm) for s in sig}, {algorithm})
            dns.dnssec.validate(rr, sig, {origin: keys})
        forged = dns.rrset.from_text(f'www.{zone}', 300, 'IN', 'A', '192.0.2.66')
        with self.assertRaises(dns.dnssec.ValidationFailure):
            dns.dnssec.validate(forged, sig, {origin: keys})
        print(f'{zone}: algorithm {algorithm}, key tag {dns.dnssec.key_id(keys[0])}: DS, DNSKEY, SOA, NS and A validate; a forged A does not')

    def until(self, test, seconds=90):
        """PowerDNS keeps answers and keys for up to a minute."""
        end = time.time() + seconds
        while not test():
            self.assertLess(time.time(), end, f'not within {seconds} seconds')
            time.sleep(1)

    def serial(self, zone):
        return int(self.rrsets(zone, 'SOA')[0][0].serial)

    def test_each_algorithm_offered_signs_and_validates(self):
        for n in (None, *dnsproviders.DNSSEC_ALGORITHMS):
            with self.subTest(algorithm=n):
                zone = f'a{n or "default"}.example.org'
                self.plan('domain-add', name=zone, hosting='exits', exits=['exit1'], dnssec=True, **({'dnssec_algorithm': n} if n else {}))
                self.plan('records-set', zone=zone, set=[{'name': 'www', 'type': 'A', 'ttl': 300, 'values': ['192.0.2.10']}])
                self.validated(zone, n or 13)

    def test_a_domain_unsigned_and_signed_again_with_another(self):
        zone = 'example.org'
        self.plan('domain-add', name=zone, hosting='exits', exits=['exit1'], dnssec=True)
        self.plan('records-set', zone=zone, set=[{'name': 'www', 'type': 'A', 'ttl': 300, 'values': ['192.0.2.10']}])
        self.validated(zone, 13)
        self.refused('domain-change', 'its algorithm is not changed', name=zone, dnssec_algorithm=14)
        at = [self.serial(zone)]
        self.plan('domain-change', name=zone, dnssec=False)
        self.until(lambda: self.rrsets(zone, 'DNSKEY') == (None, None) and self.rrsets(zone, 'SOA')[1] is None)
        at.append(self.serial(zone))
        self.plan('domain-change', name=zone, dnssec=True, dnssec_algorithm=14)
        self.until(lambda: self.rrsets(zone, 'DNSKEY')[0] and self.rrsets(zone, 'SOA')[1] and self.rrsets(f'www.{zone}', 'A')[1])
        self.validated(zone, 14)
        at.append(self.serial(zone))
        print('serials signed, unsigned, signed again:', at)


if __name__ == '__main__':
    unittest.main()
