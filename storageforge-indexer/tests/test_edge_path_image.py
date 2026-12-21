"""The path probe in the site connector's and the exit's images, run by the real Docker: bash, wg, nft and ping are there, ping works
with every capability dropped (iputils' ping opens an ICMP socket, which the container's ping_group_range allows), and one round of
the probe writes a state the controller takes. The images are the caller's, built before:

    docker build --target edgesite -t edgesite-test:1 . && docker build --target edgeexit -t edgeexit-test:1 .
    STORAGEFORGE_TEST_EDGESITE_IMAGE=edgesite-test:1 STORAGEFORGE_TEST_EDGEEXIT_IMAGE=edgeexit-test:1 python -m unittest test_edge_path_image

Each container is run with --rm, no network but its loopback, read-only and with every capability dropped; nothing is left after."""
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
import unittest

from storageforge_index import ringpath

IMAGES = {'site': os.environ.get('STORAGEFORGE_TEST_EDGESITE_IMAGE'), 'exit': os.environ.get('STORAGEFORGE_TEST_EDGEEXIT_IMAGE')}
PREFIX = os.environ.get('STORAGEFORGE_TEST_DOCKER_PREFIX', 'edgepath-')
KEY = 'A' * 43 + '='


def run_in(image: str, script: str, env: dict | None = None, timeout: int = 60) -> subprocess.CompletedProcess:
    name = f'{PREFIX}{secrets.token_hex(4)}'
    args = ['docker', 'run', '--rm', '--name', name, '--network', 'none', '--cap-drop', 'ALL', '--read-only', '--tmpfs', '/tmp',
            '--security-opt', 'no-new-privileges', '--entrypoint', '/bin/bash']
    for k in env or {}:
        args += ['-e', k]
    try:
        return subprocess.run([*args, image, '-c', script], capture_output=True, text=True, timeout=timeout, env={**os.environ, **(env or {})})
    finally:
        subprocess.run(['docker', 'rm', '-f', name], capture_output=True, timeout=60)


def present(image: str | None) -> bool:
    return bool(image and shutil.which('docker')
                and subprocess.run(['docker', 'image', 'inspect', image], capture_output=True, timeout=60).returncode == 0)


class ProbeInImages(unittest.TestCase):
    def each(self):
        ran = [(kind, image) for kind, image in IMAGES.items() if present(image)]
        if not ran:
            self.skipTest('needs docker and STORAGEFORGE_TEST_EDGESITE_IMAGE or STORAGEFORGE_TEST_EDGEEXIT_IMAGE, built')
        return ran

    def test_bash_wg_nft_and_a_ping_that_needs_no_capability(self):
        for kind, image in self.each():
            got = run_in(image, 'set -e; for t in bash wg nft ping; do command -v "$t"; done; ping -n -c 1 -W 2 127.0.0.1')
            self.assertEqual(got.returncode, 0, f'{kind}: {got.stdout}{got.stderr}')
            self.assertIn('1 received', got.stdout, kind)

    def test_one_round_of_the_probe_writes_a_state_the_controller_takes(self):
        ring = {'network': 'sfedge', 'edges': [('home', 'lo'), ('home', 'nowhere')], 'pairs': [],
                'nodes': {'home': {'name': 'home', 'kind': 'site', 'endpoint': None, 'address': '127.0.0.2', 'public_key': None},
                          'lo': {'name': 'lo', 'kind': 'exit', 'endpoint': '203.0.113.7:51820', 'address': '127.0.0.1', 'public_key': KEY},
                          'nowhere': {'name': 'nowhere', 'kind': 'exit', 'endpoint': '203.0.113.8:51820', 'address': '192.0.2.1',
                                      'public_key': 'B' * 43 + '='}}}
        conf = ringpath.agent_conf(ring, 'home', 'sfe-0123abcd', '/tmp/state/path.json')
        script = ('set -e; printf "%s" "$PROG" >/tmp/prog; printf "%s" "$CONF" >/tmp/path.conf; '
                  'STORAGEFORGE_PATH_ONCE=1 STORAGEFORGE_PATH_CONF=/tmp/path.conf bash /tmp/prog run; cat /tmp/state/path.json')
        for kind, image in self.each():
            got = run_in(image, script, {'PROG': ringpath.AGENT, 'CONF': conf})
            self.assertEqual(got.returncode, 0, f'{kind}: {got.stderr}')
            state = ringpath.parse_state(got.stdout.strip().splitlines()[-1])
            self.assertIsNotNone(state, f'{kind}: {got.stdout}')
            self.assertEqual((state['self'], state['mode'], state['conf']), ('home', 'observe', ringpath.conf_id(conf)), kind)
            self.assertEqual(state['peers']['lo']['state'], 'up', kind)
            self.assertIsNotNone(state['peers']['lo']['rtt_ms'], kind)
            self.assertEqual((state['peers']['nowhere']['state'], state['peers']['nowhere']['misses']), ('unknown', 1), kind)
            self.assertEqual(json.loads(got.stdout.strip().splitlines()[-1])['peers']['lo']['rx'], None, f'{kind}: no wg interface, no bytes')


if __name__ == '__main__':
    unittest.main()
