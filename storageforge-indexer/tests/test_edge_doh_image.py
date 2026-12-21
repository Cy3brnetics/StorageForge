"""The devices' encrypted DNS in the exit's image, run by the real Docker on a network made for the test and removed after it (heavy
block):

    EncryptedDns    the set the controller sends (the DoH server, the DoT stream, doh.json, the exit's own authority in certs.json),
                    rendered and served as the exit does: the image's nginx in front, the exit's DoH and DoT listeners and the client
                    network's resolver behind it. The test network's first half stands in for the client network. From an address in
                    it: DoH GET and POST and DoT with a device's token answer an edge.internal name; no token, a wrong one, or a DoT
                    name without one are refused; nginx and the DoT listener both agree on a hybrid group with a client that offers
                    one; and no log of the exit's holds the token. From an address outside it, with publishing off, nothing answers.

The image is the caller's, built before:

    docker build --target edgeexit -t edgeexit-doh-test:1 .
    STORAGEFORGE_TEST_EDGEEXIT_IMAGE=edgeexit-doh-test:1 python -m unittest test_edge_doh_image

Not here: the firewall (nft needs NET_ADMIN; its rules are checked as text and with nft -c in test_edge_devicedns), so "nothing
answers from outside" is nginx's and the listeners' refusal, not nft's; WireGuard (the client network is a Docker network here);
publishing on the public address; a certificate from ACME (the exit's own authority only); a real phone, Windows or Apple device.
"""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import json
import os
import shutil
import unittest

from storageforge_edge import compile_nginx as cn
from storageforge_edge import devicedns, exitdoh
from storageforge_edge import exit as ex

from test_edge_exit_image import IMAGE, PY, DockerCase, docker

NAME = 'dns.edge.internal'

# the exit as it runs a set with doh.json: nginx in front, the resolver and the DoH and DoT listeners behind it
SERVE = r'''
import json, pathlib, subprocess, sys
from storageforge_edge import exit as e, clientdns, exitdoh
state = pathlib.Path('/var/lib/storageforge-edge-exit')
files = e.read_set(pathlib.Path('/set'))
e.put_live(files, state)
e.AuditSink()
clients = json.loads(sys.argv[1])
cfg = exitdoh.parse(files[exitdoh.FILE])
r = clientdns.Resolver()
print(r.sync(clients, 5353), flush=True)
r.service = cfg['name']
svc = exitdoh.Service(r, e.certs_dir(state), e.logs_dir())
print(svc.sync(cfg, clients), flush=True)
sys.exit(subprocess.call(['/usr/bin/nginx', '-e', 'stderr', '-c', str(e.live_conf() / 'nginx.conf'), '-g', 'daemon off;']))
'''

# a client: DoH GET and POST with curl, DoT with Python's ssl, and the group openssl s_client agrees on; one JSON object back
CLIENT = r'''
import base64, json, re, socket, ssl, struct, subprocess, sys
exit_ip, token, name, ca = sys.argv[1:5]

def query(qname, ident):
    q = b''.join(bytes([len(p)]) + p.encode() for p in qname.split('.')) + b'\0'
    return struct.pack('!6H', ident, 0x0100, 1, 0, 0, 0) + q + struct.pack('!HH', 1, 1)

def a_of(reply):
    if len(reply) < 12 or not struct.unpack('!H', reply[6:8])[0]:
        return None
    return socket.inet_ntoa(reply[-4:])

def doh(path, post):
    packet = query('nas.edge.internal', 0)
    url = f'https://{name}{path}'
    argv = ['curl', '-s', '--cacert', ca, '--max-time', '10', '-o', '/tmp/body', '-w', '%{http_code}', '--resolve', f'{name}:443:{exit_ip}']
    if post:
        open('/tmp/q', 'wb').write(packet)
        argv += ['-H', 'Content-Type: application/dns-message', '--data-binary', '@/tmp/q', url]
    else:
        argv += [url + '?dns=' + base64.urlsafe_b64encode(packet).decode().rstrip('=')]
    open('/tmp/body', 'wb').close()
    code = subprocess.run(argv, capture_output=True, text=True).stdout or '000'
    return [code, a_of(open('/tmp/body', 'rb').read()) if code == '200' else None]

def dot(sni):
    ctx = ssl.create_default_context(cafile=ca)
    try:
        with socket.create_connection((exit_ip, 853), timeout=10) as raw, ctx.wrap_socket(raw, server_hostname=sni) as t:
            packet = query('nas.edge.internal', 9)
            t.sendall(struct.pack('!H', len(packet)) + packet)
            head = t.recv(2)
            if len(head) < 2:
                return 'closed'
            n, data = struct.unpack('!H', head)[0], b''
            while len(data) < n:
                more = t.recv(n - len(data))
                if not more:
                    break
                data += more
            return a_of(data) or 'no answer'
    except (OSError, ssl.SSLError) as exc:
        return 'refused: ' + type(exc).__name__

def group(port, sni):
    r = subprocess.run(['openssl', 's_client', '-connect', f'{exit_ip}:{port}', '-servername', sni, '-brief', '-CAfile', ca,
                        '-groups', 'X25519MLKEM768:X25519'], input='', capture_output=True, text=True, timeout=20)
    m = re.search(r'Negotiated TLS1\.3 group: (\S+)', r.stdout + r.stderr)
    return m[1] if m else (r.stdout + r.stderr)[-300:]

wrong = 'a' * 32
inside = sys.argv[5] == 'inside'
out = {'doh_get': doh(f'/dns-query/{token}', False), 'doh_post': doh(f'/dns-query/{token}', True), 'dot': dot(f'{token}.{name}')}
if inside:
    out.update({'doh_none': doh('/dns-query', False), 'doh_wrong': doh(f'/dns-query/{wrong}', True),
                'dot_none': dot(name), 'dot_wrong': dot(f'{wrong}.{name}'),
                'group_443': group(443, name), 'group_853': group(853, f'{token}.{name}')})
print(json.dumps(out))
'''


@unittest.skipUnless(shutil.which('docker') and IMAGE, 'needs docker and STORAGEFORGE_TEST_EDGEEXIT_IMAGE')
class EncryptedDns(DockerCase):
    def the_set(self, token: str) -> tuple[dict, dict]:
        P = self.prefix
        clients = {'address': f'{P}.2', 'range': f'{P}.0/25', 'names': {'nas.edge.internal': '172.29.160.50'}}
        dns = {'name': NAME, 'cert': NAME, 'public': False, 'auth': 'token'}
        files = {'nginx.conf': cn.main_conf(), **cn.common_files(), **cn.error_pages(''),
                 'certs.json': json.dumps({'domains': [{'domain': NAME, 'names': [NAME, f'*.{NAME}'], 'role': 'private', 'private': True,
                                                        'dns_ca': True}]}),
                 'http/_dns.conf': cn.dns_http_conf(dns, clients), 'stream/_dns.conf': cn.dns_stream_conf(dns, clients),
                 exitdoh.FILE: json.dumps({'version': 1, 'exit': 'exit1', 'name': NAME, 'cert': {'folder': NAME, 'kind': 'private'},
                                           'auth': 'token', 'public': False, 'tokens': {devicedns.token_hash(token): 'alex-phone'},
                                           'devices': {f'{P}.20': 'alex-phone'}, 'log': {'names': False, 'keep_days': 7}, 'upstream': []})}
        return files, clients

    def ask(self, ip: int, token: str, where: str) -> dict:
        name = f'{self.net}-client{ip}'
        got = docker('run', '--rm', '--name', name, '--network', self.net, '--ip', f'{self.prefix}.{ip}', '-v', f'{self.tmp / "ca"}:/ca:ro',
                     '--entrypoint', PY, IMAGE, '-c', CLIENT, f'{self.prefix}.2', token, NAME, '/ca/ca.pem', where, timeout=300)
        return json.loads(got.stdout.strip().splitlines()[-1])

    def test_doh_and_dot_answer_a_device_with_its_token_from_the_client_network_only(self):
        token = devicedns.make_token()
        files, clients = self.the_set(token)
        folder = self.tmp / 'set' / 'exit'
        for rel, text in files.items():
            ex._write(folder / rel, text, 0o644)
        for d in [self.tmp / 'set', *[p for p in folder.rglob('*') if p.is_dir()], folder]:
            os.chmod(d, 0o755)
        exit_ = self.run_container('exit', 2, '--read-only', '--tmpfs', '/tmp', '--tmpfs', '/run/storageforge-edge-exit:mode=0711',
                                   '--tmpfs', '/var/lib/storageforge-edge-exit:mode=0700', '--tmpfs', '/etc/storageforge-edge',
                                   '--tmpfs', '/var/log/storageforge-edge-exit:mode=0755', '-v', f'{self.tmp / "set"}:/set:ro',
                                   '-e', 'STORAGEFORGE_EDGE_EXIT_GEOIP=off', '--entrypoint', PY, IMAGE, '-c', SERVE, json.dumps(clients))
        self.wait_for('the exit\'s nginx listening',
                      lambda: docker('exec', exit_, 'sh', '-c', 'test -s /run/storageforge-edge-exit/nginx.pid', check=False).returncode == 0
                      or docker('inspect', '-f', '{{.State.Running}}', exit_, check=False).stdout.strip() == 'false')
        logs = lambda: (lambda g: g.stdout + g.stderr)(docker('logs', exit_, check=False))      # noqa: E731
        if docker('inspect', '-f', '{{.State.Running}}', exit_).stdout.strip() != 'true':
            self.fail('the exit stopped: ' + logs()[-4000:])
        self.assertIn(f'the devices\' encrypted DNS answers as {NAME}', logs())
        ca = docker('exec', exit_, 'cat', f'/var/lib/storageforge-edge-exit/certs/{exitdoh.CA_DIR}/ca.pem').stdout
        self.assertTrue(ca.startswith('-----BEGIN CERTIFICATE-----'))
        (self.tmp / 'ca').mkdir(mode=0o755)
        (self.tmp / 'ca' / 'ca.pem').write_text(ca)
        os.chmod(self.tmp / 'ca' / 'ca.pem', 0o644)

        got = self.ask(20, token, 'inside')
        want = '172.29.160.50'
        self.assertEqual(got['doh_get'], ['200', want], got)
        self.assertEqual(got['doh_post'], ['200', want], got)
        self.assertEqual(got['dot'], want, got)
        self.assertEqual(got['doh_none'][0], '403', 'no token')
        self.assertEqual(got['doh_wrong'][0], '403', 'a token the exit does not have')
        self.assertNotEqual(got['dot_none'], want, 'a DoT name without a token')
        self.assertNotEqual(got['dot_wrong'], want)
        self.assertEqual(got['group_443'], 'X25519MLKEM768', 'nginx, DoH')
        self.assertEqual(got['group_853'], 'X25519MLKEM768', 'the exit\'s DoT listener, behind nginx\'s stream')

        outside = self.ask(200, token, 'outside')
        self.assertEqual(outside['doh_get'][0], '000', f'publishing off: the client address closes on anyone else {outside}')
        self.assertEqual(outside['doh_post'][0], '000')
        self.assertTrue(outside['dot'].startswith('refused') or outside['dot'] == 'closed', outside)

        held = docker('exec', exit_, 'sh', '-c', f'grep -rl {token} /var/log/storageforge-edge-exit /tmp 2>/dev/null', check=False).stdout
        self.assertEqual(held, '', 'no log file holds the token')
        self.assertNotIn(token, logs(), 'nor the container\'s output (nginx\'s error log)')


if __name__ == '__main__':
    unittest.main()
