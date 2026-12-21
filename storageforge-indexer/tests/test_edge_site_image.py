"""The site connector's image, run by the real Docker: it enrols with a controller container on a network made for the test, pulls
its bundle, and sets up its WireGuard interface, its firewall and nginx from it. Everything the test makes (containers, network,
volumes) is removed after; the two images are the caller's, built before:

    docker build --target edge -t edge-test:1 . && docker build --target edgesite -t edgesite-test:1 .
    STORAGEFORGE_TEST_EDGE_IMAGE=edge-test:1 STORAGEFORGE_TEST_EDGESITE_IMAGE=edgesite-test:1 python -m unittest test_edge_site_image

Needs WireGuard and nf_tables in the Docker host's kernel."""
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

EDGE = os.environ.get('STORAGEFORGE_TEST_EDGE_IMAGE')
SITE = os.environ.get('STORAGEFORGE_TEST_EDGESITE_IMAGE')


def docker(*args, check=True, timeout=120):
    got = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout)
    if check and got.returncode != 0:
        raise AssertionError(f'docker {" ".join(args)}: {got.stdout}{got.stderr}')
    return got


@unittest.skipUnless(shutil.which('docker') and EDGE and SITE, 'needs docker and STORAGEFORGE_TEST_EDGE_IMAGE and STORAGEFORGE_TEST_EDGESITE_IMAGE')
class SiteImage(unittest.TestCase):
    def setUp(self):
        tag = secrets.token_hex(4)
        self.net, self.ctl, self.site = f'edgetest-{tag}', f'edgetest-{tag}-ctl', f'edgetest-{tag}-site'
        self.volumes = [f'edgetest-{tag}-state', f'edgetest-{tag}-root']
        docker('network', 'create', '--internal', self.net)
        self.addCleanup(self.clean)

    def clean(self):
        docker('rm', '-f', '-v', self.ctl, self.site, check=False)
        docker('network', 'rm', self.net, check=False)
        docker('volume', 'rm', *self.volumes, check=False)

    def edge(self, *args):
        return docker('exec', self.ctl, 'storageforge-edge', *args).stdout

    def wait(self, what, test, seconds=90):
        end = time.time() + seconds
        while time.time() < end:
            if test():
                return
            time.sleep(1)
        logs = docker('logs', '--tail', '30', self.site, check=False)
        nodes = docker('exec', self.ctl, 'storageforge-edge', 'nodes', 'list', '--json', check=False).stdout
        self.fail(f'{what} did not happen in {seconds} s\n{logs.stdout}{logs.stderr}\nnodes: {nodes}')

    def test_it_enrols_pulls_and_forwards_only_to_its_targets(self):
        docker('run', '-d', '--name', self.ctl, '--network', self.net, '--network-alias', 'edge.example.test', '--read-only',
               '--tmpfs', '/tmp', '--tmpfs', '/var/lib/storageforge-edge:uid=10003,gid=10003,mode=0700',
               '--tmpfs', '/tls:uid=10003,gid=10003,mode=0700', '--tmpfs', '/authelia:uid=10003,gid=10003,mode=0700',
               '-e', 'STORAGEFORGE_EDGE_DOMAIN=edge.example.test', '-e', 'STORAGEFORGE_EDGE_TLS_DIR=/tls', '-e', 'STORAGEFORGE_EDGE_AUTHELIA_DIR=/authelia', EDGE)
        self.wait('the controller answering', lambda: docker('exec', self.ctl, 'storageforge-edge', 'healthcheck', '--listen', '127.0.0.1:8470',
                                                            check=False).returncode == 0)
        # an exit, joined from inside the controller's container (the exit's image is phase 4's), with a public endpoint
        exit_token = self.edge('token', 'new', '--kind', 'exit', '--name', 'exit1').strip()
        docker('exec', self.ctl, 'storageforge-edge-node', '--state', '/tmp/exit1', 'join', '--root', '/tmp/exit1-root',
               'https://127.0.0.1:8470', exit_token)
        self.edge('net', 'endpoint', 'exit1', '203.0.113.7')
        self.edge('plan', 'new', 'resource-add', '--set', 'name=files', '--set', 'domain=files.example.org', '--apply')
        self.edge('site', 'exit', 'files', 'exit1')
        token = self.edge('site', 'add', 'home', '--allow', '192.0.2.10:443').strip().splitlines()[-1]   # the plan, then the token
        self.assertTrue(token.startswith('sfe1.'), token)
        self.edge('site', 'target', 'add', 'files', 'home', '192.0.2.10', '443')

        docker('run', '-d', '--name', self.site, '--network', self.net, '--read-only', '--cap-drop', 'ALL',
               '--cap-add', 'NET_ADMIN', '--cap-add', 'SETUID', '--cap-add', 'SETGID', '--security-opt', 'no-new-privileges:true',
               '--tmpfs', '/run/storageforge-edge-site:mode=0700', '--tmpfs', '/tmp',
               '-v', f'{self.volumes[0]}:/var/lib/storageforge-edge-site', '-v', f'{self.volumes[1]}:/etc/storageforge-edge',
               '-e', 'STORAGEFORGE_EDGE_URL=https://edge.example.test:8470', '-e', f'STORAGEFORGE_EDGE_TOKEN={token}',
               '-e', 'STORAGEFORGE_EDGE_PULL_EVERY=2', SITE)

        def applied():
            nodes = json.loads(self.edge('nodes', 'list', '--json'))
            home = next((n for n in nodes if n['name'] == 'home'), None)
            return bool(home and home['applied_serial'] and home['applied_serial'] == home['bundle_serial'])
        self.wait('the site applying its bundle', applied)
        logs = docker('logs', self.site).stderr
        self.assertIn('joined as home', logs)
        self.assertNotIn(token.split('.')[1], logs, 'the token is never logged')

        ruleset = docker('exec', self.site, 'nft', 'list', 'table', 'inet', 'storageforge_edge_site').stdout
        self.assertIn('policy drop', ruleset)
        self.assertIn('ip daddr 192.0.2.10 tcp dport 443 counter', ruleset)
        self.assertIn('tcp dport 20000 counter', ruleset)
        self.assertIn('ip saddr 203.0.113.7 udp sport', ruleset)
        wg = docker('exec', self.site, 'wg', 'show').stdout
        self.assertIn('preshared key: (hidden)', wg)
        self.assertIn('endpoint: 203.0.113.7:', wg)
        conf = docker('exec', self.site, 'cat', '/run/storageforge-edge-site/nginx.conf').stdout
        self.assertIn(':20000;', conf)
        self.assertIn('proxy_pass 192.0.2.10:443;', conf)
        pid = docker('exec', self.site, 'cat', '/run/storageforge-edge-site/nginx.pid', check=False).stdout.strip()
        self.assertTrue(pid.isdigit(), docker('logs', self.site).stderr)
        self.assertEqual(docker('exec', self.site, 'kill', '-0', pid, check=False).returncode, 0, 'nginx runs')
        uids = docker('exec', self.site, 'python3', '-c',
                      'import glob\nfor p in glob.glob("/proc/[0-9]*/status"):\n'
                      ' s = dict(l.split(":", 1) for l in open(p) if ":" in l)\n'
                      ' print(s["Name"].strip(), s["Uid"].split()[0]) if s["Name"].strip() == "nginx" else None').stdout.split()
        self.assertEqual(sorted(set(zip(uids[::2], uids[1::2]))), [('nginx', '0'), ('nginx', '65534')], 'its worker runs as nobody')
        ss = docker('exec', self.site, 'ss', '-ltnH', check=False).stdout
        self.assertIn(':20000', ss)
        self.assertNotIn('0.0.0.0:20000', ss, 'it listens on its edge address only')

        # what its firewall does not allow is dropped and counted: a connection to the controller on another port
        refused = docker('exec', self.site, 'python3', '-c',
                         'import socket,sys\ns=socket.socket(); s.settimeout(3)\n'
                         'try:\n s.connect(("edge.example.test", 22))\nexcept OSError as e:\n print(type(e).__name__); sys.exit(0)\nsys.exit(1)', check=False)
        self.assertEqual(refused.returncode, 0, refused.stdout + refused.stderr)
        status = json.loads(docker('exec', self.site, 'storageforge-edge-site', 'status').stdout)
        self.assertGreater(status['counters']['dropped_out']['packets'], 0)
        self.assertEqual(status['node'], 'home')


if __name__ == '__main__':
    unittest.main()
