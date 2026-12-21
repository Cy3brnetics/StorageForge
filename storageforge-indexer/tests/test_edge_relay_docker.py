"""Relaying for real, in Docker: a site and three exits in the exit's image, the kernel's WireGuard between them, the relay rules
edgepath.relay_nft() writes loaded with the real nft on two of the exits, and the site's storageforge-path (ringpath.AGENT) steering
with a configuration agent_conf() writes from the paths a signed file would give. It checks the data path the unit tests cannot:

  1. direct: the site's tunnel to exit1 works with exit1's own endpoint;
  2. exit1 drops the site's WireGuard: the probe points exit1 at exit2's relay port, the tunnel works again through it, and exit1's
     WireGuard has followed to exit2's address on its own (masquerade), with no AllowedIPs changed anywhere;
  3. the site's leg to exit2 dies and exit2 stops relaying: the probe walks past exit2 to exit3, and the tunnel works through exit3;
  4. exit1 takes the site again: after the trial wait the probe tries the direct path, it passes, and the pair is direct.

What it does not cover: the controller, the bundles and the signing (the configuration is written here as a node would write it
from a verified file; test_edge_relays checks those), the site's egress rules, Docker's published ports in front of an exit, and the
controller's link. The image is the caller's, built before:

    docker build --target edgeexit -t ring-p3-edgeexit:1 .
    STORAGEFORGE_TEST_RING_DOCKER=1 STORAGEFORGE_TEST_EDGEEXIT_IMAGE=ring-p3-edgeexit:1 python -m unittest test_edge_relay_docker

Needs the kernel's WireGuard module. Everything it makes is named ring-p3-* (four containers and one network) and removed by name
afterwards, also when it fails. About a minute."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import json
import os
import shutil
import subprocess
import time
import unittest

from storageforge_edge import edgepath
from storageforge_index import ringpath

IMAGE = os.environ.get('STORAGEFORGE_TEST_EDGEEXIT_IMAGE')
ON = os.environ.get('STORAGEFORGE_TEST_RING_DOCKER') == '1'
NET = 'ring-p3-wan'
NODES = ('site1', 'exit1', 'exit2', 'exit3')
ADDR = {'site1': '10.99.0.5', 'exit1': '10.99.0.2', 'exit2': '10.99.0.3', 'exit3': '10.99.0.4'}
PORT = 51820
RELAY_PORT = 41000
POLICY = {'probe_every': 1, 'misses': 3, 'trial_backoff': [10], 'up_after': 10}


def name(node: str) -> str:
    return f'ring-p3-{node}'


def docker(*args, check=True, timeout=120, input=None) -> subprocess.CompletedProcess:
    p = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout, input=input)
    if check and p.returncode:
        raise AssertionError(f'docker {" ".join(args[:3])}: {p.stdout}{p.stderr}')
    return p


def sh(node: str, script: str, check=True, input=None) -> subprocess.CompletedProcess:
    return docker('exec', '-i', name(node), '/bin/bash', '-c', script, check=check, input=input)


def ready() -> str | None:
    if not ON:
        return 'set STORAGEFORGE_TEST_RING_DOCKER=1 to run it'
    if not (IMAGE and shutil.which('docker')):
        return 'needs docker and STORAGEFORGE_TEST_EDGEEXIT_IMAGE, built'
    if subprocess.run(['docker', 'image', 'inspect', IMAGE], capture_output=True, timeout=60).returncode:
        return f'{IMAGE} is not built'
    return None


def remove_all() -> None:
    for n in NODES:
        subprocess.run(['docker', 'rm', '-f', name(n)], capture_output=True, timeout=60)
    subprocess.run(['docker', 'network', 'rm', NET], capture_output=True, timeout=60)


@unittest.skipIf(ready(), ready() or '')
class RelayInDocker(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        remove_all()
        cls.addClassCleanup(remove_all)
        docker('network', 'create', NET)
        for n in NODES:
            docker('run', '-d', '--name', name(n), '--network', NET, '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN',
                   '--sysctl', 'net.ipv4.ip_forward=1', '--security-opt', 'no-new-privileges', '--entrypoint', '/bin/sleep', IMAGE,
                   'infinity')
        cls.ip = {n: docker('inspect', '-f', f'{{{{(index .NetworkSettings.Networks "{NET}").IPAddress}}}}', name(n)).stdout.strip()
                  for n in NODES}
        cls.key, cls.pub = {}, {}
        for n in NODES:
            cls.key[n] = sh(n, 'wg genkey').stdout.strip()
            cls.pub[n] = sh(n, 'wg pubkey', input=cls.key[n] + '\n').stdout.strip()
        for n in NODES:
            sh(n, f'umask 077; printf "%s\\n" "{cls.key[n]}" >/tmp/wg.key; ip link add wg0 type wireguard; '
                  f'wg set wg0 private-key /tmp/wg.key listen-port {PORT}; ip addr add {ADDR[n]}/24 dev wg0; ip link set wg0 up')
        for e in ('exit1', 'exit2', 'exit3'):    # the site dials each exit; an exit knows the site by its key alone
            sh('site1', f'wg set wg0 peer {cls.pub[e]} endpoint {cls.ip[e]}:{PORT} allowed-ips {ADDR[e]}/32 persistent-keepalive 5')
            sh(e, f'wg set wg0 peer {cls.pub["site1"]} allowed-ips {ADDR["site1"]}/32')
        allocs = [{'port': RELAY_PORT, 'to': f'{cls.ip["exit1"]}:{PORT}', 'pair': ['exit1', 'site1'], 'caller': 'site1',
                   'callee': 'exit1', 'gen': 1}]
        # as an exit with remote devices and a worker container writes them: neither may use the relay ports
        nft = edgepath.relay_nft(allocs, 'wg0', ('sfc-0123abcd',), ('10.255.255.251',))
        cls.relay_table = '\n'.join(['table inet ringrelay {', *nft['decl'], *nft['chains'], '\tchain forward {',
                                     '\t\ttype filter hook forward priority filter; policy drop;', *nft['forward'], '\t}', '}']) + '\n'
        for r in ('exit2', 'exit3'):
            sh(r, 'nft -f -', input=cls.relay_table)
        ring = {'network': 'sfedge', 'edges': [('exit1', 'site1'), ('exit2', 'site1'), ('exit3', 'site1')], 'pairs': [],
                'nodes': {n: {'name': n, 'kind': 'site' if n == 'site1' else 'exit', 'address': ADDR[n], 'public_key': cls.pub[n],
                              'endpoint': None if n == 'site1' else f'{cls.ip[n]}:{PORT}', 'dials': n == 'site1', 'agent': True}
                          for n in NODES}}
        steer = {'exit1': {'direct': f'{cls.ip["exit1"]}:{PORT}', 'underlay': 'icmp',
                           'via': [('exit2', f'{cls.ip["exit2"]}:{RELAY_PORT}'), ('exit3', f'{cls.ip["exit3"]}:{RELAY_PORT}')]}}
        conf = ringpath.agent_conf(ring, 'site1', 'wg0', '/tmp/path.json', POLICY, steer)
        sh('site1', 'cat >/tmp/path.conf', input=conf)
        sh('site1', 'cat >/tmp/storageforge-path', input=ringpath.AGENT)
        docker('exec', '-d', '-e', 'STORAGEFORGE_PATH_CONF=/tmp/path.conf', name('site1'), '/bin/bash', '-c',
               'bash /tmp/storageforge-path run >/tmp/path.log 2>&1')

    def state(self) -> dict:
        p = sh('site1', 'cat /tmp/path.json', check=False)
        return json.loads(p.stdout) if p.returncode == 0 and p.stdout.strip() else {}

    def exit1(self) -> dict:
        return (self.state().get('peers') or {}).get('exit1') or {}

    def endpoint(self, node: str, peer: str) -> str:
        for line in sh(node, 'wg show wg0 endpoints').stdout.splitlines():
            k, _, ep = line.partition('\t')
            if k == self.pub[peer]:
                return ep.strip()
        return ''

    def wait(self, what: str, ok, timeout: float = 60) -> None:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if ok():
                return
            time.sleep(1)
        log = sh('site1', 'tail -20 /tmp/path.log', check=False).stdout
        self.fail(f'{what}: not within {timeout} s; exit1 {self.exit1()}; site endpoint {self.endpoint("site1", "exit1")}\n{log}')

    def tunnel(self) -> bool:
        return sh('site1', f'ping -n -c 2 -W 1 {ADDR["exit1"]}', check=False).returncode == 0

    def drop_site(self, node: str) -> None:
        """The node's input drops the site's WireGuard: its leg down. Forwarded (relayed) packets are not input, so a relay still relays."""
        sh(node, 'nft -f -', input=f'table inet ringtest {{\n\tchain input {{\n\t\ttype filter hook input priority -10; policy accept;\n'
                                   f'\t\tip saddr {self.ip["site1"]} udp dport {PORT} drop\n\t}}\n}}\n')

    def allowed(self) -> dict:
        return {n: sh(n, 'wg show wg0 allowed-ips').stdout for n in NODES}

    def test_switch_walk_and_back(self):
        allowed = self.allowed()
        # 1. direct
        self.wait('the tunnel to exit1, direct', self.tunnel, 30)
        self.wait('the probe sees exit1 up', lambda: self.exit1().get('state') == 'up', 30)
        self.assertEqual(self.endpoint('site1', 'exit1'), f'{self.ip["exit1"]}:{PORT}')
        self.assertEqual(self.exit1().get('mode'), 'direct')

        # 2. exit1 drops the site's WireGuard: the site goes through exit2
        self.drop_site('exit1')
        self.wait('the switch to exit2', lambda: self.exit1().get('mode') == 'relay' and self.exit1().get('via') == 'exit2')
        self.assertEqual(self.endpoint('site1', 'exit1'), f'{self.ip["exit2"]}:{RELAY_PORT}')
        self.wait('the tunnel through exit2', self.tunnel, 30)
        self.assertEqual(self.endpoint('exit1', 'site1').rsplit(':', 1)[0], self.ip['exit2'],
                         "exit1's WireGuard follows to the relay's address by itself")
        self.assertIn(f'udp dport {RELAY_PORT}', sh('exit2', 'nft list chain inet ringrelay relay_dnat').stdout)
        self.assertNotIn('packets 0 ', sh('exit2', 'nft list chain inet ringrelay relay_dnat').stdout, 'exit2 relayed')
        self.assertEqual(sh('exit3', 'nft list chain inet ringrelay relay_dnat').stdout.count('packets 0 '), 1, 'exit3 did not')
        self.wait('the probe sees exit1 up through exit2', lambda: self.exit1().get('state') == 'up', 30)

        # 3. the site's leg to exit2 dies, then exit2 stops relaying: the probe walks past it to exit3
        self.drop_site('exit2')
        self.wait('the probe sees its leg to exit2 down',
                  lambda: ((self.state().get('peers') or {}).get('exit2') or {}).get('state') == 'down', 30)
        # Stops relaying: a forward rule ahead of its relay chain drops what the site sends through it. (Deleting the relay table
        # would not do: the flow's conntrack entry keeps its DNAT, and with the table goes the forward chain's drop policy.)
        sh('exit2', 'nft -f -', input=f'table inet ringstop {{\n\tchain forward {{\n\t\ttype filter hook forward priority -10; '
                                      f'policy accept;\n\t\tip saddr {self.ip["site1"]} drop\n\t}}\n}}\n')
        self.wait('the walk to exit3', lambda: self.exit1().get('via') == 'exit3')
        self.assertEqual(self.endpoint('site1', 'exit1'), f'{self.ip["exit3"]}:{RELAY_PORT}')
        self.wait('the tunnel through exit3', self.tunnel, 30)
        self.assertEqual(self.endpoint('exit1', 'site1').rsplit(':', 1)[0], self.ip['exit3'])

        # 4. exit1 takes the site again: after the trial wait the pair goes back direct
        sh('exit1', 'nft delete table inet ringtest')
        self.wait('the trial back to direct', lambda: self.exit1().get('mode') == 'direct', 60)
        self.assertEqual(self.endpoint('site1', 'exit1'), f'{self.ip["exit1"]}:{PORT}')
        self.wait('the tunnel direct again', self.tunnel, 30)
        time.sleep(4)
        self.assertEqual(self.exit1().get('mode'), 'direct', 'held direct once the trial passed')

        moves = [(s['from'], s['to']) for s in reversed(self.exit1().get('switches') or [])]   # the state lists the newest first
        self.assertEqual(moves[0], ('direct', 'relay:exit2'), moves)
        self.assertIn(('relay:exit2', 'relay:exit3'), moves)
        self.assertEqual(moves[-1], ('relay:exit3', 'direct'), moves)
        self.assertEqual(self.allowed(), allowed, 'no AllowedIPs changed on any node')


if __name__ == '__main__':
    unittest.main()
