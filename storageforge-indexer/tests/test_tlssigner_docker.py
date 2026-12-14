"""The tls-signer and the proxy for real: the proxy image and the signer (the Python package as the images carry it, from the
Dockerfile's build stage), built and run by Docker as docker-compose.yml runs them. A browser-grade client trusts the web authority and
nothing else; a reissue asked for by the app's uid is served without a restart of the proxy.

    STORAGEFORGE_TEST_TLS_DOCKER=1 python -m unittest test_tlssigner_docker

Every Docker object it makes is named setupwiz-..., and removed by that name."""
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = 'sf.setupwiz.test'
PROXY_IMAGE, SIGNER_IMAGE = 'setupwiz-proxy:test', 'setupwiz-signer:test'
VOLUMES = ('setupwiz-webca', 'setupwiz-tls', 'setupwiz-tlsreq', 'setupwiz-authtls')
CONTAINERS = ('setupwiz-signer', 'setupwiz-proxy')
NETWORK = 'setupwiz-net'      # a network of its own, as compose's: Docker's DNS answers there, so the proxy's upstreams fail fast

INIT = f"""set -eu
/opt/venv/bin/storageforge-index tls init --webca /secrets/webca --tls /secrets/proxy --req /secrets/tlsreq --hostname setupwiz-box
# what init-volumes.sh writes beside the certificate, for a stack with one sign-in name
printf 'server_name {NAME};\\n' > /secrets/proxy/signin_names.conf
printf 'server_name no-sign-in-name.invalid;\\n' > /secrets/proxy/signin_tail.conf
printf 'return 421;\\n' > /secrets/proxy/signin_else.conf
printf 'proxy_set_header X-SF-Proxy-Auth "setupwiz";\\n' > /secrets/proxy/proxy_auth.conf
cp /secrets/webca/ca.crt /secrets/authtls/authelia.crt
chown -R 101:101 /secrets/proxy /secrets/webca /secrets/tlsreq
chown 101:10001 /secrets/tlsreq/requests
chmod 0700 /secrets/proxy /secrets/webca
chmod 0400 /secrets/proxy/*
chmod 0644 /secrets/authtls/authelia.crt
chmod 0755 /secrets/tlsreq /secrets/tlsreq/public
chmod 0730 /secrets/tlsreq/requests
"""


def docker(*args, check=True, timeout=120, **kw):
    r = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout, **kw)
    if check and r.returncode:
        raise AssertionError(f'docker {" ".join(args[:3])}: {r.stderr[-2000:]}')
    return r


@unittest.skipUnless(os.environ.get('STORAGEFORGE_TEST_TLS_DOCKER') == '1' and shutil.which('docker') and shutil.which('curl')
                     and shutil.which('openssl'), 'set STORAGEFORGE_TEST_TLS_DOCKER=1 (needs Docker, curl and openssl)')
class SignerAndProxy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cleanup()
        for target, tag in (('proxy', PROXY_IMAGE), ('build', SIGNER_IMAGE)):
            docker('build', '--target', target, '-t', tag, str(ROOT), timeout=3600)

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()
        docker('image', 'rm', PROXY_IMAGE, SIGNER_IMAGE, check=False)

    @staticmethod
    def cleanup():
        docker('rm', '-f', *CONTAINERS, check=False)
        docker('volume', 'rm', *VOLUMES, check=False)
        docker('network', 'rm', NETWORK, check=False)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='setupwiz-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(self.cleanup)
        for v in VOLUMES:
            docker('volume', 'create', v)
        docker('network', 'create', NETWORK)
        env = ['-e', f'STORAGEFORGE_AUTH_DOMAIN={NAME}']
        docker('run', '--rm', '--network', 'none', '-u', '0:0', *env, '-v', 'setupwiz-webca:/secrets/webca', '-v', 'setupwiz-tls:/secrets/proxy',
               '-v', 'setupwiz-tlsreq:/secrets/tlsreq', '-v', 'setupwiz-authtls:/secrets/authtls', '--entrypoint', 'sh', SIGNER_IMAGE, '-c', INIT)
        # as docker-compose.yml runs them: the signer as nginx's uid with no network, the proxy with its volume read-only
        docker('run', '-d', '--name', 'setupwiz-signer', '-u', '101:101', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
               '--network', 'none', '-w', '/', *env, '-v', 'setupwiz-webca:/webca', '-v', 'setupwiz-tls:/tls', '-v', 'setupwiz-tlsreq:/tlsreq',
               '--entrypoint', '/opt/venv/bin/storageforge-index', SIGNER_IMAGE, 'tls', 'signer', '--webca', '/webca', '--tls', '/tls', '--req', '/tlsreq')
        docker('run', '-d', '--name', 'setupwiz-proxy', '-u', '101:101', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
               '--network', NETWORK, '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=16m,uid=101,gid=101', '-v', 'setupwiz-tls:/run/secrets:ro',
               '-v', 'setupwiz-authtls:/run/authelia-tls:ro', '-p', '127.0.0.1:0:8443', PROXY_IMAGE, '-c', '/etc/nginx/nginx.conf')
        self.port = docker('port', 'setupwiz-proxy', '8443/tcp').stdout.split()[0].rsplit(':', 1)[1]
        self.ca = self.tmp / 'ca.crt'
        self.ca.write_text(self.read('/r/public/ca.crt'))

    def read(self, path: str) -> str:
        return docker('run', '--rm', '--network', 'none', '-v', 'setupwiz-tlsreq:/r:ro', '--entrypoint', 'cat', SIGNER_IMAGE, path).stdout

    def curl(self, name: str) -> subprocess.CompletedProcess:
        return subprocess.run(['curl', '-sS', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '10', '--cacert', str(self.ca),
                               '--resolve', f'{name}:{self.port}:127.0.0.1', f'https://{name}:{self.port}/'], capture_output=True, text=True, timeout=30)

    def served(self) -> str:
        r = subprocess.run(f'openssl s_client -connect 127.0.0.1:{self.port} -servername {NAME} -CAfile {self.ca} -verify_hostname {NAME} '
                           f'-verify_return_error </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256',
                           shell=True, capture_output=True, text=True, timeout=30)
        return r.stdout.strip().split('=', 1)[-1]

    def wait(self, cond, timeout):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            got = cond()
            if got:
                return got
            time.sleep(2)
        return None

    def test_a_browser_trusts_the_authority_and_a_reissue_is_served_without_a_restart(self):
        self.assertTrue(self.wait(lambda: self.curl(NAME).returncode == 0, 30), self.curl(NAME).stderr)
        # the exact name, through the authority: a browser-grade client accepts the chain
        r = self.curl(NAME)
        self.assertEqual(r.returncode, 0, r.stderr)
        # no other name: neither one the certificate lacks nor one under the server's own
        for other in ('localhost', f'x.{NAME}'):
            r = self.curl(other)
            self.assertNotEqual(r.returncode, 0, other)
        first = self.served()
        self.assertRegex(first, r'^[0-9A-F:]{95}$')
        started = docker('inspect', '-f', '{{.State.StartedAt}}', 'setupwiz-proxy').stdout
        # the app's uid leaves the request, as the app will
        docker('run', '--rm', '--network', 'none', '-u', '10001:10001', '-w', '/', '-v', 'setupwiz-tlsreq:/app/tlsreq', '--entrypoint',
               '/opt/venv/bin/storageforge-index', SIGNER_IMAGE, 'tls', 'request', 'reissue', '--req', '/app/tlsreq', '--by', 'setupwiz')
        second = self.wait(lambda: (fp := self.served()) and fp != first and fp, 90)
        self.assertTrue(second, docker('logs', 'setupwiz-proxy').stderr[-2000:] + docker('logs', 'setupwiz-signer').stderr[-2000:])
        self.assertEqual(docker('inspect', '-f', '{{.State.StartedAt}}', 'setupwiz-proxy').stdout, started, 'the proxy was not restarted')
        self.assertIn('nginx reloads', docker('logs', 'setupwiz-proxy').stderr)
        self.assertEqual(self.curl(NAME).returncode, 0, 'the new certificate verifies through the same authority')
        import json
        state = json.loads(self.read('/r/public/state.json'))
        self.assertEqual((state['mode'], state['leaf_fingerprint'], state['last_request']['ok']), ('authority', second, True))


if __name__ == '__main__':
    unittest.main()
