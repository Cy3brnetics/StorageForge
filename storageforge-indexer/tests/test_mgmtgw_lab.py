"""A management gateway for real, in network namespaces of one user namespace (no root): the controller's link, two gateways on a
management LAN, an access hub, and a device on that LAN with a TCP port open, joined by veths, bridges and WireGuard, with the
real kernel routing and forwarding and the real nft (mgmtgw.py; the gaps closed after Phase 8).

    controller   the link (sfcontroller.LINK), run a pass at a time: it makes sf0 and routes what its peers carry beyond the network's
                 range, here the management subnet, so the controller itself reaches what is behind the gateway
    pve, nas     the gateways, active and standby: sf0 and a LAN leg (eth1) on 192.168.88.0/24, the sfnet-rules step with the real
                 storageforge-fwrules (the forward rules, the masquerade, forwarding on sf0 and eth1 alone)
    hub-b        an access hub (an operator device is homed to it), whose peers the wg-peer step sets: it routes the subnet too
    bmc          192.168.88.20 on the LAN, answering on 443 and 3306, and writing down who connected

What is proved: the controller reaches 443 and not 3306, and is seen from the active gateway's LAN address; nothing that arrives on a
gateway's other interface is forwarded into the LAN, and nothing from sf0 is forwarded out of any interface it did not name; a failover
moves the traffic to the other gateway with the routes left in place; a subnet taken away leaves no route behind on the controller or
the hub; a subnet the controller is on itself is not routed into the tunnel.
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import hashlib
import os
import shutil
import subprocess
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

from storageforge_index import accessrules as ar, changes, sfcontroller, sfnet, steps_infra, steps_sfnetrules

try:
    from test_fwrules_v2 import STUBS, fwrules_text
    from test_sfnetdevices import NS_OK, device
except ImportError:      # run as tests.test_x from the project folder
    from tests.test_fwrules_v2 import STUBS, fwrules_text
    from tests.test_sfnetdevices import NS_OK, device

SUBNET = '192.168.88.0/24'
BMC = '192.168.88.20'
PORT = 51903
UNDER = {sfcontroller.NAME: '10.99.0.1', 'hub-b': '10.99.0.2', 'pve': '10.99.0.3', 'nas': '10.99.0.4'}
LAN = {'pve': '192.168.88.3', 'nas': '192.168.88.4'}
HARNESS = ('set -u\nok() { echo "ok: $*"; }; conflict() { echo "conflict: $*"; PROBLEMS=$((PROBLEMS + 1)); }; info() { echo "info: $*"; }; '
           'missing() { echo "missing: $*"; }\nact() { echo "doing: $*"; }; try() { "$@"; }; durable() { :; }\nPROBLEMS=0 APPLY=1\nfw_tool() { FW=$PROG; }\n')
SERVER = r"""
import socket, sys, threading
seen = open(sys.argv[1], 'a', buffering=1)
def serve(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0', port)); s.listen(16)
    while True:
        c, a = s.accept(); seen.write(f'{port} {a[0]}\n'); c.sendall(b'hello\n'); c.close()
for p in (443, 3306):
    threading.Thread(target=serve, args=(p,), daemon=True).start()
threading.Event().wait()
"""
WG_OK = NS_OK and bool(shutil.which('wg') and shutil.which('nsenter')) and subprocess.run(
    ['unshare', '-rn', 'ip', 'link', 'add', 'w0', 'type', 'wireguard'], capture_output=True).returncode == 0


class Lab:
    """Network namespaces in one user namespace: the first holds the bridges, each other one a machine. One user namespace owns them
    all, so a veth can be put from the first into any of the others."""

    def __init__(self):
        self.procs = {}
        self.procs['root'] = subprocess.Popen(['unshare', '-rn', 'sleep', '900'], start_new_session=True)
        self._wait('root', None)

    def _wait(self, name, other):
        pid = self.procs[name].pid
        for _ in range(200):
            try:
                mine = os.readlink(f'/proc/{pid}/ns/net')
                if mine != os.readlink('/proc/self/ns/net') and (other is None or mine != other) and \
                        subprocess.run(self.enter(name, ['true']), capture_output=True).returncode == 0:
                    return
            except OSError:
                pass
            time.sleep(0.02)
        raise AssertionError(f'the namespace {name} did not come up')

    def enter(self, name, argv):
        return ['nsenter', '-t', str(self.procs[name].pid), '-U', '-n', '--preserve-credentials'] + argv

    def add(self, name):
        self.procs[name] = subprocess.Popen(self.enter('root', ['unshare', '-n', 'sleep', '900']), start_new_session=True)
        self._wait(name, os.readlink(f'/proc/{self.procs["root"].pid}/ns/net'))

    def run(self, name, script, env=None, check=True, timeout=60):
        r = subprocess.run(self.enter(name, ['bash', '-c', script]), capture_output=True, text=True, timeout=timeout, env=env or os.environ)
        if check and r.returncode != 0:
            raise AssertionError(f'{name}: {script}\n{r.stdout}{r.stderr}')
        return r.stdout + r.stderr

    def wire(self, name, bridge, ifname, address):
        """A veth from the bridge in the first namespace to ifname in this one, with this address."""
        pid = self.procs[name].pid
        self.run('root', f'ip link add {name[:6]}-{bridge} type veth peer name {ifname} netns {pid} && ip link set {name[:6]}-{bridge} master {bridge} up')
        self.run(name, f'ip link set lo up; ip addr add {address} dev {ifname} && ip link set {ifname} up')

    def close(self):
        for p in self.procs.values():
            try:
                os.killpg(p.pid, 9)
            except ProcessLookupError:
                pass
            p.wait()


@unittest.skipUnless(WG_OK, 'needs nft, wg, unshare and nsenter, a user namespace, and WireGuard in the kernel')
class ThroughAGateway(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.lab = Lab()
        self.addCleanup(self.lab.close)
        self.lab.run('root', 'for b in bu bl; do ip link add $b type bridge && ip link set $b up; done; ip addr add 10.99.0.254/24 dev bu')
        for name in (sfcontroller.NAME, 'hub-b', 'pve', 'nas'):
            self.lab.add(self.ns(name))
            self.lab.wire(self.ns(name), 'bu', 'eth0', f'{UNDER[name]}/24')
        self.lab.add('bmc')
        self.lab.wire('bmc', 'bl', 'eth0', f'{BMC}/24')
        # its default route is the gateway, as a LAN's router often is: whatever the gateway lets in gets an answer
        self.lab.run('bmc', f'ip route add default via {LAN["pve"]}')
        for g in ('pve', 'nas'):
            self.lab.wire(g, 'bl', 'eth1', f'{LAN[g]}/24')
            self.lab.run(g, 'sysctl -q -w net.ipv4.ip_forward=0')
        (self.d / 'server.py').write_text(SERVER)
        self.seen = self.d / 'seen'
        self.seen.touch()
        self.server = subprocess.Popen(self.lab.enter('bmc', ['python3', str(self.d / 'server.py'), str(self.seen)]), start_new_session=True)
        self.addCleanup(lambda: (os.killpg(self.server.pid, 9), self.server.wait()))
        # the keys: the link makes the controller's own on its first pass
        self.keys = {}
        for name in ('hub-b', 'pve', 'nas'):
            priv = subprocess.run(['wg', 'genkey'], capture_output=True, text=True, check=True).stdout.strip()
            self.keys[name] = (priv, subprocess.run(['wg', 'pubkey'], input=priv, capture_output=True, text=True, check=True).stdout.strip())
        for name, own in (('want', 0o755), ('state', 0o755), ('keys', 0o700), ('hubwg', 0o700)):
            (self.d / name).mkdir(mode=own)
        (self.d / 'link').write_text(sfcontroller.LINK)
        self.n = self.network(None)
        (self.d / 'want' / 'sf0.want').write_text(f'v\t1\ni\tsf0\t10.203.0.1/20\t{PORT}\n')
        self.link()
        self.n = self.network(self.lab.run('ctl', 'wg show sf0 public-key').strip())
        # the gateways and the hub: sf0 with its key, then their peers
        for name in ('hub-b', 'pve', 'nas'):
            i = list(UNDER).index(name) + 1
            (self.d / f'{name}.key').write_text(self.keys[name][0] + '\n')
            self.lab.run(self.ns(name), f'ip link add sf0 type wireguard && wg set sf0 private-key {self.d}/{name}.key listen-port {PORT} '
                                        f'&& ip addr add 10.203.0.{i}/20 dev sf0 && ip link set sf0 up')
        (self.d / 'hubwg' / 'sf0.storageforge').touch()
        self.fw = {}
        for g in ('pve', 'nas'):
            self.peers(g)
            self.rules(g)
        self.peers('hub-b')
        self.link()

    @staticmethod
    def ns(name):
        return 'ctl' if name == sfcontroller.NAME else name

    def network(self, ctl_key):
        members = [{'host': h, 'address': f'10.203.0.{i}', 'public_key': ctl_key if h == sfcontroller.NAME else self.keys[h][1], 'next_public_key': None,
                    'endpoint': UNDER[h], 'endpoint_port': PORT, 'hub': False, 'state': 'active', 'rotation': None, 'nat': False}
                   for i, h in enumerate(UNDER, 1)]
        if ctl_key is None:
            members = members[1:]
        rec = {'subnet': SUBNET, 'name': 'switches', 'gateways': ['pve', 'nas'], 'active': 'pve', 'lan': dict(LAN), 'tcp': None, 'udp': None, 'bmcs': []}
        return {'range': '10.203.0.0/20', 'port': PORT, 'topology': 'mesh', 'controller': sfcontroller.NAME, 'members': members,
                'devices': [device(hub_a='hub-b', hub_b=None)], 'mgmt': [rec]}

    # ── the parts ──
    def link(self):
        """The controller's link: the want file from the network as the controller writes it, and one pass."""
        if any(m['host'] == sfcontroller.NAME for m in self.n['members']):
            me = sfnet.member(self.n, sfcontroller.NAME)
            (self.d / 'want' / 'sf0.want').write_text(sfcontroller.want(self.n, me, sfnet.desired_peers(self.n, sfcontroller.NAME)))
        env = {**os.environ, 'SF_WG_DIR': str(self.d / 'keys'), 'SF_WG_WANT': str(self.d / 'want'), 'SF_WG_STATE': str(self.d / 'state')}
        out = self.lab.run('ctl', f'bash {self.d}/link once', env)
        state = (self.d / 'state' / 'sf0.state').read_text()
        self.assertNotIn('x\t', state, out)
        return state

    def peers(self, host):
        """A member's peers as the network wants them; the hub's through the wg-peer step, which routes and sweeps."""
        if host == 'hub-b':
            body = HARNESS + changes.bash_fn(steps_infra.BASH, 'wg_route_sweep', 'wg_psk_hook', 'wg_psk_program', 't_wg_peer')
            have = {line.split('\t')[0] for line in self.lab.run('hub-b', 'wg show sf0 peers').split()}
            calls = []
            want = sfnet.desired_peers(self.n, 'hub-b')
            for p in want:
                calls.append(f"t_wg_peer sf0 '{p['public_key']}' '{','.join(p['allowed'])}' present '{p['endpoint'] or ''}' '' ''")
            for k in have - {p['public_key'] for p in want}:
                calls.append(f"t_wg_peer sf0 '{k}' '' absent '' '' ''")
            out = self.lab.run('hub-b', body + '\n' + '\n'.join(calls) + '\nexit $((PROBLEMS > 0))\n', {**os.environ, 'SF_WG_DIR': str(self.d / 'hubwg')})
            self.assertNotIn('conflict', out)
            return out
        script = []
        for p in sfnet.desired_peers(self.n, host):
            script.append(f"wg set sf0 peer '{p['public_key']}' allowed-ips '{','.join(p['allowed'])}'" + (f" endpoint {p['endpoint']}" if p['endpoint'] else ''))
        return self.lab.run(host, '\n'.join(script))

    def rules(self, g):
        """The sfnet-rules step on a gateway, with the real storageforge-fwrules: its table, forwarding on sf0 and its LAN leg alone."""
        fw = self.d / f'fw-{g}'
        (fw / 'bin').mkdir(parents=True, exist_ok=True)
        for name, body in STUBS.items():
            (fw / 'bin' / name).write_text(f'#!/bin/bash\n{body}\n')
            (fw / 'bin' / name).chmod(0o755)
        prog = fw / 'storageforge-fwrules'
        prog.write_text(fwrules_text(fw / 'bin'))
        prog.chmod(0o755)
        env = {**os.environ, 'LOG': str(fw / 'log'), 'SF_FW_DIR': str(fw / 'dir'), 'SF_FW_UNDO': str(fw / 'undo'), 'PROG': str(prog), 'FW': str(prog),
               'SF_SYSCTL_DIR': str(fw / 'sysctl.d')}
        self.fw[g] = env
        text = ar.sfnet_ruleset(self.n, g, [], {}, 'sf0', 22)
        ops = steps_sfnetrules.operator_words(self.n, g)
        words = ['present', '10', base64.b64encode(text.encode()).decode(), hashlib.sha256(text.encode()).hexdigest(), '0', *ops, '',
                 steps_sfnetrules.gateway_word(self.n, g), 'sf0,eth1']
        body = changes.bash_fn(steps_infra.BASH, 'fw_need_nft', 'fw_arm', 'fw_note') + steps_sfnetrules.BASH
        out = self.lab.run(g, HARNESS + body + '\nt_sfnet_rules ' + ' '.join(f"'{w}'" for w in words) + '\nexit $((PROBLEMS > 0))\n', env)
        self.assertNotIn('conflict', out)
        self.lab.run(g, '"$FW" confirm', env)

    def connect(self, frm, port, address=BMC, seconds=3) -> bool:
        """A TCP connection from that namespace gets an answer, within seconds (a WireGuard handshake first, the first time)."""
        for _ in range(4):
            r = subprocess.run(self.lab.enter(frm, ['bash', '-c', f'timeout {seconds} bash -c "exec 3<>/dev/tcp/{address}/{port}; head -n 1 <&3"']),
                               capture_output=True, text=True, timeout=seconds + 10)
            if r.returncode == 0 and 'hello' in r.stdout:
                return True
            if 'unreachable' in r.stderr:
                return False
        return False

    def last_seen(self, port):
        lines = [line.split() for line in self.seen.read_text().splitlines() if line.startswith(f'{port} ')]
        return lines[-1][1] if lines else None

    def route(self, name, subnet=SUBNET):
        return self.lab.run(self.ns(name), f'ip -4 route show exact {subnet}').strip()

    # ── what is proved ──
    def test_the_controller_reaches_the_admin_ports_through_the_active_gateway_and_no_further(self):
        state = self.link()
        self.assertIn('dev sf0', self.route(sfcontroller.NAME), 'the link routes the subnet where the controller\'s traffic leaves')
        self.assertIn(f'ro\tsf0\t{SUBNET}', state)
        self.assertIn('dev sf0', self.route('hub-b'), 'the access hub routes it too')
        self.assertTrue(self.connect('ctl', 443), 'the controller reaches 443 on the device')
        self.assertEqual(self.last_seen(443), LAN['pve'], 'seen from the active gateway\'s LAN address: the masquerade')
        self.assertFalse(self.connect('ctl', 3306, seconds=2), 'a port that is no administration port is dropped at the gateway')
        self.assertIsNone(self.last_seen(3306))
        # the gateway forwards on sf0 and eth1 alone: what arrives on its other interface is not forwarded into the LAN
        fwd = self.lab.run('pve', 'sysctl -n net.ipv4.ip_forward net.ipv4.conf.sf0.forwarding net.ipv4.conf.eth1.forwarding net.ipv4.conf.eth0.forwarding').split()
        self.assertEqual(fwd, ['0', '1', '1', '0'])
        self.lab.run('root', f'ip route add {SUBNET} via {UNDER["pve"]}')
        self.assertFalse(self.connect('root', 443, seconds=2), 'the underlay does not get into the management LAN through the gateway')
        # as it did when forwarding was on for the whole host (storageforge-fwrules 6): the test sees the difference
        self.lab.run('pve', '"$FW" opfwd-off && "$FW" opfwd-on', self.fw['pve'])
        self.assertEqual(self.lab.run('pve', 'sysctl -n net.ipv4.conf.eth0.forwarding').strip(), '1')
        self.assertTrue(self.connect('root', 443), 'with the whole host forwarding, the underlay got in')
        self.lab.run('pve', '"$FW" opfwd-on sf0,eth1', self.fw['pve'])
        self.assertEqual(self.lab.run('pve', 'sysctl -n net.ipv4.ip_forward net.ipv4.conf.eth0.forwarding').split(), ['0', '0'])
        self.assertFalse(self.connect('root', 443, seconds=2))
        # and with the whole host forwarding again (Docker started since), the table still keeps the LAN's answers off the underlay
        self.lab.run('pve', 'sysctl -q -w net.ipv4.ip_forward=1')
        self.assertFalse(self.connect('root', 443, seconds=2))
        self.lab.run('pve', 'sysctl -q -w net.ipv4.ip_forward=0 && sysctl -q -p "$SF_SYSCTL_DIR/90-storageforge-operators.conf"', self.fw['pve'])
        # nothing from sf0 leaves through an interface it did not name: the opfwd table drops it, and counts it
        peer = self.keys['pve'][1]
        self.lab.run('ctl', f"wg set sf0 peer '{peer}' allowed-ips 10.203.0.3/32,{SUBNET},10.99.0.254/32 && ip route replace 10.99.0.254/32 dev sf0")
        self.lab.run('ctl', 'timeout 2 bash -c "exec 3<>/dev/tcp/10.99.0.254/22" || true', check=False)
        drops = self.lab.run('pve', 'nft list table inet storageforge_opfwd')
        self.assertRegex(drops, r'packets [1-9][0-9]* bytes [0-9]+ drop comment "sfnet-opfwd"')
        self.link()
        self.assertEqual(self.route(sfcontroller.NAME, '10.99.0.254/32'), '', 'the next pass takes the route no peer carries away')

    def test_a_failover_moves_the_traffic_and_a_subnet_taken_away_leaves_no_route(self):
        self.assertTrue(self.connect('ctl', 443))
        self.assertEqual(self.last_seen(443), LAN['pve'])
        self.n['mgmt'][0]['active'] = 'nas'
        for host in ('pve', 'nas'):
            self.peers(host)
        self.link()
        self.assertIn('dev sf0', self.route(sfcontroller.NAME), 'the route stays: the other gateway is reached the same way')
        out = self.peers('hub-b')
        self.assertIn('dev sf0', self.route('hub-b'))
        self.assertTrue(self.connect('ctl', 443))
        self.assertEqual(self.last_seen(443), LAN['nas'], 'now through the standby')
        self.assertNotIn(SUBNET, self.lab.run('ctl', 'wg show sf0 allowed-ips').split(self.keys['nas'][1])[0].split('\n')[-1])
        # the subnet goes: no route on the controller or the hub, and nothing reaches it
        self.n['mgmt'] = []
        for host in ('pve', 'nas'):
            self.peers(host)
        state = self.link()
        self.assertEqual(self.route(sfcontroller.NAME), '')
        self.assertNotIn(f'ro\tsf0\t{SUBNET}', state)
        out = self.peers('hub-b')
        self.assertEqual(self.route('hub-b'), '', out)
        self.assertIn(f'no peer on sf0 carries {SUBNET} any longer', out)
        self.assertFalse(self.connect('ctl', 443, seconds=2))

    def test_a_route_left_from_before_goes_with_the_next_peer_step(self):
        """A host where a subnet was taken away by a release that left its route: the next wg-peer step there takes it away."""
        self.lab.run('hub-b', 'ip route add 192.168.77.0/24 dev sf0')
        out = self.peers('hub-b')
        self.assertEqual(self.route('hub-b', '192.168.77.0/24'), '', out)
        self.assertIn('dev sf0', self.route('hub-b'), 'what a peer carries stays')
        self.assertIn('proto kernel', self.lab.run('hub-b', 'ip -4 route show exact 10.203.0.0/20'), 'the network\'s own route is never touched')

    def test_a_subnet_the_controller_is_on_itself_is_not_taken_into_the_tunnel(self):
        self.lab.run('ctl', 'ip route del 192.168.88.0/24 dev sf0; ip link add lan0 type dummy && ip addr add 192.168.88.200/24 dev lan0 && ip link set lan0 up')
        state = self.link()
        self.assertNotIn('dev sf0', self.route(sfcontroller.NAME))
        self.assertIn(f'rc\tsf0\t{SUBNET}', state)
        with unittest.mock.patch.dict(os.environ, {sfcontroller.WANT_ENV: str(self.d / 'want'), sfcontroller.STATE_ENV: str(self.d / 'state')}):
            rep = sfcontroller.report()
        self.assertEqual((rep['routes'], rep['route_clash'], rep['version']), (set(), {SUBNET}, sfcontroller.LINK_VERSION))
        self.lab.run('ctl', 'ip link del lan0')
        state = self.link()
        self.assertIn('dev sf0', self.route(sfcontroller.NAME))
        with unittest.mock.patch.dict(os.environ, {sfcontroller.WANT_ENV: str(self.d / 'want'), sfcontroller.STATE_ENV: str(self.d / 'state')}):
            self.assertEqual(sfcontroller.report()['routes'], {SUBNET})


if __name__ == '__main__':
    unittest.main()
