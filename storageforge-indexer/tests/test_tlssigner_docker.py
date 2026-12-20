"""The tls-signer and the proxy for real: the proxy image and the signer (the Python package as the images carry it, from the
Dockerfile's build stage), built and run by Docker as docker-compose.yml runs them. A browser-grade client trusts the web authority and
nothing else; a reissue asked for by the app's uid is served without a restart of the proxy.

    STORAGEFORGE_TEST_TLS_DOCKER=1 python -m unittest test_tlssigner_docker

Every Docker object it makes is named setupwiz-..., and removed by that name."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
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



RT_IMAGE = 'setupwiz-runtime:test'
RT = 'setupwiz-rt-'


def compose_services() -> dict:
    """docker-compose.yml as Docker Compose resolves it, with one sign-in name."""
    import json
    r = subprocess.run(['docker', 'compose', '-f', str(ROOT / 'docker-compose.yml'), 'config', '--format', 'json'], capture_output=True, text=True,
                       timeout=60, env={**os.environ, 'STORAGEFORGE_AUTH_DOMAIN': NAME}, check=True)
    return json.loads(r.stdout)['services']


def run_args(svc: dict, image: str, name: str, seed: Path) -> list[str]:
    """`docker run` for a compose service exactly as the file sets it up: user, read-only root, capabilities, security options,
    network, working folder, entrypoint, command, environment, tmpfs and volumes (each named volume as setupwiz-rt-<name>, the
    seed folder as an empty one of the test's)."""
    a = ['--name', name]
    if svc.get('user'):
        a += ['--user', svc['user']]
    if svc.get('read_only'):
        a.append('--read-only')
    for c in svc.get('cap_drop') or []:
        a += ['--cap-drop', c]
    for c in svc.get('cap_add') or []:
        a += ['--cap-add', c]
    for o in svc.get('security_opt') or []:
        a += ['--security-opt', o]
    a += ['--network', svc.get('network_mode') or RT + 'net']
    if svc.get('working_dir'):
        a += ['--workdir', svc['working_dir']]
    for k, v in (svc.get('environment') or {}).items():
        a += ['-e', f'{k}={v or ""}']
    for t in svc.get('tmpfs') or []:
        a += ['--tmpfs', t]
    for v in svc.get('volumes') or []:
        src = RT + v['source'].removeprefix('sf-') if v['type'] == 'volume' else str(seed)
        a += ['-v', f'{src}:{v["target"]}' + (':ro' if v.get('read_only') else '')]
    ep = svc.get('entrypoint')
    if ep:
        a += ['--entrypoint', ep[0]]
    a.append(image)
    a += (ep or [])[1:] + list(svc.get('command') or [])
    return a


@unittest.skipUnless(os.environ.get('STORAGEFORGE_TEST_TLS_RUNTIME') == '1' and shutil.which('docker') and shutil.which('curl')
                     and shutil.which('openssl'), 'set STORAGEFORGE_TEST_TLS_RUNTIME=1 (builds the full runtime image; needs Docker, curl, openssl)')
class RuntimeStack(unittest.TestCase):
    """The real runtime image and the real proxy image, each service started as docker-compose.yml starts it: init-secrets
    (docker/init-volumes.sh, on the host network) makes the authority and the certificate, the tls-signer (tini, uid 101, no network,
    read-only, working folder /) reissues on a request the app's uid leaves, and the proxy (its C entrypoint) reloads."""

    VOLUMES = tuple(RT + v for v in ('secrets', 'tls', 'webca', 'tlsreq', 'data', 'authelia', 'authelia-tls', 'breakglass'))
    CONTAINERS = (RT + 'init', RT + 'signer', RT + 'proxy', RT + 'helper')

    @classmethod
    def setUpClass(cls):
        cls.cleanup()
        for target, tag in (('runtime', RT_IMAGE), ('proxy', PROXY_IMAGE)):
            docker('build', '--target', target, '-t', tag, str(ROOT), timeout=7200)

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()
        docker('image', 'rm', RT_IMAGE, PROXY_IMAGE, check=False)

    @classmethod
    def cleanup(cls):
        docker('rm', '-f', *cls.CONTAINERS, check=False)
        docker('volume', 'rm', *cls.VOLUMES, check=False)
        docker('network', 'rm', RT + 'net', check=False)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='setupwiz-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(self.cleanup)
        (self.tmp / 'seed').mkdir()
        for v in self.VOLUMES:
            docker('volume', 'create', v)
        docker('network', 'create', RT + 'net')
        self.svc = compose_services()

    def helper(self, *args, user='0:0'):
        """A throwaway runtime container on the volumes, for what the app or an operator would do."""
        return docker('run', '--rm', '--name', RT + 'helper', '--network', 'none', '--user', user, '--workdir', '/', '-v', f'{RT}tlsreq:/tlsreq',
                      '-v', f'{RT}authelia-tls:/authelia-tls', '--entrypoint', args[0], RT_IMAGE, *args[1:])

    def curl(self, name: str, ca: Path) -> subprocess.CompletedProcess:
        return subprocess.run(['curl', '-sS', '-o', '/dev/null', '--max-time', '10', '--cacert', str(ca), '--resolve', f'{name}:{self.port}:127.0.0.1',
                               f'https://{name}:{self.port}/'], capture_output=True, text=True, timeout=30)

    def served(self, ca: Path) -> str:
        r = subprocess.run(f'openssl s_client -connect 127.0.0.1:{self.port} -servername {NAME} -CAfile {ca} -verify_hostname {NAME} '
                           f'-verify_return_error </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256',
                           shell=True, capture_output=True, text=True, timeout=30)
        return r.stdout.strip().split('=', 1)[-1]

    def test_compose_s_own_services_make_sign_reissue_and_serve(self):
        import json
        init = docker('run', '--rm', *run_args(self.svc['init-secrets'], RT_IMAGE, RT + 'init', self.tmp / 'seed'), timeout=300)
        self.assertIn('web authority SHA-256 Fingerprint=', init.stderr)
        self.assertIn(f'install the authority from Setup or https://{NAME}:8443/ca', init.stderr)
        state = json.loads(self.helper('cat', '/tlsreq/public/state.json').stdout)
        self.assertEqual(state['mode'], 'authority')
        self.assertNotIn('localhost', state['names'])
        ca = self.tmp / 'ca.crt'
        ca.write_text(self.helper('cat', '/tlsreq/public/ca.crt').stdout)
        # sf-tls as the signer's uid sees it, read-write: the lines nginx includes are out of its reach, its own two files are not
        def as_signer(script):
            return docker('run', '--rm', '--name', RT + 'helper', '--network', 'none', '--user', '101:101', '--workdir', '/', '-v', f'{RT}tls:/t',
                          '--entrypoint', 'sh', RT_IMAGE, '-c', script, check=False)
        for conf in ('proxy_auth.conf', 'signin_names.conf', 'signin_tail.conf', 'signin_else.conf'):
            for attempt in (f'echo evil > /t/.x && mv -f /t/.x /t/{conf}', f'rm -f /t/{conf}', f'echo evil > /t/{conf}'):
                r = as_signer(attempt)
                self.assertNotEqual(r.returncode, 0, attempt)
            r = as_signer(f'cat /t/{conf}')       # nginx's uid still reads it, through the group
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn('evil', r.stdout)
        as_signer('rm -f /t/.x')
        for own in ('tls_cert', 'tls_key'):
            r = as_signer(f'cp /t/{own} /t/.n && mv -f /t/.n /t/{own}')
            self.assertEqual(r.returncode, 0, r.stderr)
        # the sign-in service's internal certificate is the app's to write (authelia init); the proxy only needs one there to start
        self.helper('sh', '-c', 'cp /tlsreq/public/ca.crt /authelia-tls/authelia.crt && chmod 0644 /authelia-tls/authelia.crt')
        docker('run', '-d', *run_args(self.svc['tls-signer'], RT_IMAGE, RT + 'signer', self.tmp / 'seed'))
        proxy = run_args(self.svc['proxy'], PROXY_IMAGE, RT + 'proxy', self.tmp / 'seed')
        docker('run', '-d', '-p', '127.0.0.1:0:8443', *proxy)
        self.port = docker('port', RT + 'proxy', '8443/tcp').stdout.split()[0].rsplit(':', 1)[1]
        end = time.monotonic() + 30
        while self.curl(NAME, ca).returncode and time.monotonic() < end:
            time.sleep(1)
        r = self.curl(NAME, ca)
        self.assertEqual(r.returncode, 0, r.stderr + docker('logs', RT + 'proxy').stderr[-2000:])
        self.assertNotEqual(self.curl('localhost', ca).returncode, 0)
        first = self.served(ca)
        self.assertEqual(first, state['leaf_fingerprint'])
        started = docker('inspect', '-f', '{{.State.StartedAt}}', RT + 'proxy').stdout
        # the app's uid, as `docker compose exec storageforge storageforge-index tls request reissue` runs it
        self.helper('storageforge-index', 'tls', 'request', 'reissue', '--req', '/tlsreq', '--by', 'setupwiz', user='10001:10001')
        second = None
        end = time.monotonic() + 90
        while time.monotonic() < end:
            fp = self.served(ca)
            if fp and fp != first:
                second = fp
                break
            time.sleep(2)
        logs = docker('logs', RT + 'signer').stderr[-3000:] + docker('logs', RT + 'proxy').stderr[-2000:]
        self.assertTrue(second, logs)
        self.assertEqual(docker('inspect', '-f', '{{.State.StartedAt}}', RT + 'proxy').stdout, started, 'no restart')
        self.assertEqual(docker('inspect', '-f', '{{.State.Running}} {{.RestartCount}}', RT + 'signer').stdout.strip(), 'true 0', logs)
        self.assertIn('nginx reloads', docker('logs', RT + 'proxy').stderr)
        self.assertEqual(self.curl(NAME, ca).returncode, 0)
        state = json.loads(self.helper('cat', '/tlsreq/public/state.json').stdout)
        self.assertEqual((state['leaf_fingerprint'], state['last_request']['ok']), (second, True))
        # links the signer's uid plants in sf-tls, to a secret of the init container's and to nothing: the next deploy removes them
        # and changes nothing through them
        def secret_stat():
            return docker('run', '--rm', '--name', RT + 'helper', '--network', 'none', '--user', '0:0', '-v', f'{RT}secrets:/s:ro',
                          '--entrypoint', 'stat', RT_IMAGE, '-c', '%u:%g %a %s', '/s/vault_secret').stdout
        before = secret_stat()
        r = as_signer('ln -s /secrets/app/vault_secret /t/evil && ln -s /nowhere /t/dangling')
        self.assertEqual(r.returncode, 0, r.stderr)
        # a second deploy's init keeps what the signer made, byte for byte, and the stack still serves it
        again = docker('run', '--rm', *run_args(self.svc['init-secrets'], RT_IMAGE, RT + 'init', self.tmp / 'seed'), timeout=300)
        self.assertEqual(secret_stat(), before)
        self.assertIn('warning: removed /secrets/proxy/evil', again.stderr)
        self.assertNotEqual(as_signer('test -e /t/evil || test -L /t/evil || test -L /t/dangling').returncode, 0)
        self.assertEqual(json.loads(self.helper('cat', '/tlsreq/public/state.json').stdout)['leaf_fingerprint'], second)


if __name__ == '__main__':
    unittest.main()
