"""Relays of the storage network for real, in Docker (the ring design, phase 4): the kernel's WireGuard between four members, the
relay that sfnet-relay would install run as its unit's own socat command, the relay table relay_nft() writes loaded with the real nft,
the directory signed with Ed25519 and ML-DSA-87 and pulled by the members' own pull script (real ssh-keygen and openssl 3.5), and the
caller's storageforge-path (ringpath.AGENT) steering from the steer file that script wrote. The steps:

  1. a and b cannot reach each other directly: b's probe points a at relay r1, an SSH session from b to a carries on through it within
     10 s, a's WireGuard follows to r1 by itself, and no AllowedIPs change anywhere;
  2. r1 stops: b moves to r2 (another failure domain) within 10 s, and the SSH session survives; tcpdump in r2's network namespace
     sees only WireGuard messages, never the marker b's pings carry inside the tunnel;
  3. r1 comes back, the controller stops (the pull takes the copy it kept), and r2 fails: b goes back to r1 from its cached paths;
  4. with the controller back, the callee a pulls the directory while relayed: its endpoint for b stays at the relay;
  5. a flood of datagrams from spoofed sources at r1's port: the relay stays under its 16 tasks and b's pair still works through it;
  6. the direct path comes back: b tries it on its backoff and the pair is direct again;
  7. the drill (t_sfnet_path_drill) holds the pair on each path in turn and reports two independent ones.

What it does not cover, and why: there is no systemd in a container, so the relay runs as the unit's ExecStart argv in a container of
its own in r1's (or r2's) network namespace, under Docker's limits in place of the unit's (--pids-limit 16, --memory 32m, a user of no
account, every capability dropped, read-only, no-new-privileges); the drill step runs with stand-ins for the step runner's helpers and
for systemctl; the controller's database and plan are not used: the network, the allocations and the paths are written here as the
controller would, and test_sfnet_relays checks the controller's side. Only b runs a probe.

    STORAGEFORGE_TEST_RING_DOCKER=1 python -m unittest test_sfnet_ring_docker

Needs Docker, the kernel's WireGuard module, and an image with bash, wg, socat, nft, ssh, tcpdump, python3, openssl 3.5 and curl:
STORAGEFORGE_TEST_RING_IMAGE names it, or ring-p4-node:1 is built from alpine:3 (BASE) when it is not there, with apk. Everything it
runs is named ring-p4-* (eight containers and three networks) and removed by name afterwards, also when it fails; the image is kept.
About four minutes."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import base64
import json
import os
import shlex
import shutil
import struct
import io
import re
import subprocess
import tarfile
import time
import unittest

from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

from storageforge_index import pqsign, ringpath, sfnet, sfnetwork, steps_sfnetpath

ON = os.environ.get('STORAGEFORGE_TEST_RING_DOCKER') == '1'
IMAGE = os.environ.get('STORAGEFORGE_TEST_RING_IMAGE') or 'ring-p4-node:1'
BASE = os.environ.get('STORAGEFORGE_TEST_RING_BASE') or 'alpine:3'
PACKAGES = 'bash coreutils iproute2 iputils nftables wireguard-tools-wg socat openssh openssh-keygen tcpdump python3 openssl curl procps'

NETS = {'wan': ('ring-p4-wan', '198.51.100.0/24'), 'lan': ('ring-p4-lan', '10.77.0.0/24'), 'dc2': ('ring-p4-dc2', '203.0.113.0/24')}
IP = {'ctl': '198.51.100.20', 'a': '198.51.100.10', 'r1': '198.51.100.11', 'x': '198.51.100.30', 'rtr': '198.51.100.2',
      'rtr-lan': '10.77.0.2', 'b': '10.77.0.10', 'rtr-dc2': '203.0.113.2', 'r2': '203.0.113.12'}
WG = {'a': '10.203.0.2', 'b': '10.203.0.3', 'r1': '10.203.0.4', 'r2': '10.203.0.5'}
MEMBERS = ('a', 'b', 'r1', 'r2')
NODES = ('ctl', 'rtr', 'a', 'b', 'r1', 'r2', 'x')
HELPERS = ('r1-relay', 'r2-relay', 'r2-dump')
PORT = 51903
RELAY = 44000
POLICY = {'probe_every': 1, 'misses': 3, 'trial_backoff': [10, 20], 'up_after': 20}
MARKER = 'SFRELAYMARKER-01'           # 16 bytes: what ping -p can carry, inside the tunnel


def name(node: str) -> str:
    return f'ring-p4-{node}'


def docker(*args, check=True, timeout=180, input=None) -> subprocess.CompletedProcess:
    p = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout, input=input)
    if check and p.returncode:
        raise AssertionError(f'docker {" ".join(args[:4])}: {p.stdout}{p.stderr}')
    return p


def sh(node: str, script: str, check=True, input=None, timeout=180) -> subprocess.CompletedProcess:
    return docker('exec', '-i', name(node), '/bin/bash', '-c', script, check=check, input=input, timeout=timeout)


def ready() -> str | None:
    if not ON:
        return 'set STORAGEFORGE_TEST_RING_DOCKER=1 to run it'
    if not shutil.which('docker'):
        return 'needs docker'
    if not os.path.exists('/sys/module/wireguard'):
        return 'needs the kernel\'s WireGuard module'
    return None


def image() -> None:
    if subprocess.run(['docker', 'image', 'inspect', IMAGE], capture_output=True, timeout=60).returncode == 0:
        return
    if subprocess.run(['docker', 'image', 'inspect', BASE], capture_output=True, timeout=60).returncode:
        raise unittest.SkipTest(f'neither {IMAGE} nor {BASE} is here, and this test pulls no image')
    docker('build', '-q', '-t', IMAGE, '-', input=f'FROM {BASE}\nRUN apk add --no-cache {PACKAGES}\n', timeout=600)


def remove_all() -> None:
    for n in HELPERS + NODES:
        subprocess.run(['docker', 'rm', '-f', name(n)], capture_output=True, timeout=60)
    for net, _ in NETS.values():
        subprocess.run(['docker', 'network', 'rm', net], capture_output=True, timeout=60)


def network_doc(pub: dict) -> dict:
    """The storage network as the controller keeps it: b behind NAT with its port forwarded, r1 and r2 relays in two failure domains,
    and the allocations the plan staged for the pair a and b (b, harder to reach, calls; a is the callee)."""
    def m(host, ep, **kw):
        return {'host': host, 'address': WG[host], 'public_key': pub[host], 'next_public_key': None, 'endpoint': ep, 'hub': False,
                'state': 'active', 'rotation': None, **kw}
    net = {'range': '10.203.0.0/20', 'port': PORT, 'topology': 'mesh', 'controller': 'ctl', 'interface': 'sf0',
           'members': [m('a', IP['a']), m('b', IP['rtr'], nat=True), m('r1', IP['r1'], relay=True, domain='dc1'),
                       m('r2', IP['r2'], relay=True, domain='dc2')]}
    net['allocations'] = [{'pair': sfnet.pair_key('a', 'b'), 'relay': r, 'port': RELAY, 'caller': 'b', 'callee': 'a', 'gen': 1}
                          for r in ('r1', 'r2')]
    return net


def paths_of(net: dict) -> dict:
    """The paths section sfnetwork.paths_section() gives for this network once both relays said their port runs."""
    return {'policy': {k: ringpath.policy_of(POLICY)[k] for k in ('probe_every', 'misses', 'up_after', 'trial_backoff')},
            'pairs': [{'pair': ['a', 'b'], 'caller': 'b', 'callee': 'a', 'mode': 'direct', 'direct': f'{IP["a"]}:{PORT}', 'underlay': None,
                       'relays': [{'relay': r, 'endpoint': sfnet.relay_endpoint(net, r, RELAY), 'port': RELAY, 'gen': 1} for r in ('r1', 'r2')]}]}


FLOOD = r'''
import random, socket, struct, sys
def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
dst, port, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
d = socket.inet_aton(dst)
for i in range(n):
    src = socket.inet_aton("192.0.2.%d" % random.randint(1, 254))
    sport = random.randint(1024, 65535)
    data = b"\x01\0\0\0" + random.randbytes(144)          # shaped like a WireGuard handshake initiation, from no one
    udp = struct.pack("!HHHH", sport, port, 8 + len(data), 0) + data
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), i & 0xffff, 0, 64, 17, 0, src, d)
    s.sendto(ip + udp, (dst, 0))
print("sent", n)
'''

# t_sfnet_path_drill's helpers, as the step runner has them, for the drill run by hand in b
DRILL_PRELUDE = r'''
APPLY=1
conflict() { echo "CONFLICT $*"; }
info() { echo "INFO $*"; }
ok() { echo "OK $*"; }
act() { echo "ACT $*"; return 0; }
'''


@unittest.skipIf(ready(), ready() or '')
class RingInDocker(unittest.TestCase):
    report: list = []

    @classmethod
    def setUpClass(cls):
        image()
        remove_all()
        cls.addClassCleanup(remove_all)
        for key, (net, subnet) in NETS.items():
            docker('network', 'create', '--subnet', subnet, net)
        caps = ['--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN', '--cap-add', 'NET_RAW', '--cap-add', 'SETUID', '--cap-add', 'SETGID',
                '--cap-add', 'CHOWN', '--cap-add', 'DAC_OVERRIDE', '--cap-add', 'FOWNER', '--cap-add', 'SYS_CHROOT', '--cap-add', 'KILL',
                '--cap-add', 'AUDIT_WRITE', '--security-opt', 'no-new-privileges']
        first = {'ctl': 'wan', 'a': 'wan', 'r1': 'wan', 'x': 'wan', 'rtr': 'wan', 'b': 'lan', 'r2': 'dc2'}
        for n in NODES:
            extra = ['--sysctl', 'net.ipv4.ip_forward=1'] if n == 'rtr' else []
            docker('run', '-d', '--name', name(n), '--hostname', n, '--network', NETS[first[n]][0], '--ip', IP[n], *caps, *extra,
                   '--entrypoint', '/bin/sleep', IMAGE, 'infinity')
        docker('network', 'connect', '--ip', IP['rtr-lan'], NETS['lan'][0], name('rtr'))
        docker('network', 'connect', '--ip', IP['rtr-dc2'], NETS['dc2'][0], name('rtr'))
        # rtr: b's LAN masqueraded behind its WAN address, with b's WireGuard port forwarded; r2's network routed, not translated
        sh('rtr', 'nft -f -', input=(
            'table ip ringnat {\n'
            '\tchain pre { type nat hook prerouting priority dstnat; policy accept;\n'
            f'\t\tip daddr {IP["rtr"]} udp dport {PORT} dnat to {IP["b"]}\n\t}}\n'
            '\tchain post { type nat hook postrouting priority srcnat; policy accept;\n'
            f'\t\tip saddr {NETS["lan"][1]} ip daddr != {NETS["lan"][1]} masquerade\n\t}}\n}}\n'))
        for n in ('b', 'r2', 'ctl', 'a', 'r1', 'x'):
            cls.routes(n)
        cls.pub = {}
        for n in MEMBERS:
            sh(n, 'umask 077; mkdir -p /root/.wg; wg genkey >/root/.wg/key')
            cls.pub[n] = sh(n, 'wg pubkey </root/.wg/key').stdout.strip()
        for n in MEMBERS:
            cls.wg_up(n)
        # the controller: the network, the paths, the directory signed with both keys, served over HTTP
        cls.net = network_doc(cls.pub)
        ed, pq = ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA87PrivateKey.generate()
        try:
            from test_wave_pqsign import ed_line as line_of, pq_raw
        except ImportError:
            from tests.test_wave_pqsign import ed_line as line_of, pq_raw
        ed_line, pq_line = line_of(ed), pqsign.public_line(pq_raw(pq))
        doc = sfnet.directory_payload(cls.net, seq=1, issued=int(time.time()), ttl=7200, paths=paths_of(cls.net))
        text = json.dumps(doc, separators=(',', ':'), sort_keys=True)
        sig = pqsign.hybrid(ed, pq, text.encode(), sfnet.DIRECTORY_NS)
        sfnet.verify_directory(text, sig, [ed_line], now=int(time.time()), mldsa_signers=[pq_line], require_pq=True)
        sh('ctl', 'mkdir -p /srv && cat >/srv/directory.json', input=json.dumps({'directory_json': text, 'signature': sig, 'namespace': sfnet.DIRECTORY_NS}))
        docker('exec', '-d', name('ctl'), 'python3', '-m', 'http.server', '8080', '--bind', IP['ctl'], '--directory', '/srv')
        cls.pull = sfnet.mirror_pull_script([f'http://{IP["ctl"]}:8080/directory.json'], [ed_line], mldsa_signers=[pq_line])
        for n in ('a', 'b'):
            sh(n, 'cat >/root/pull.sh', input=cls.pull)
        # the relays: the table and the unit's command, as sfnet-relay would put them
        for r in ('r1', 'r2'):
            cls.relay_up(r)
        # SSH on a, over the tunnel, for b
        sh('a', 'ssh-keygen -A >/dev/null; echo "root:$(head -c 18 /dev/urandom | base64)" | chpasswd >/dev/null 2>&1; mkdir -p /root/.ssh; '
                f'printf "ListenAddress {WG["a"]}\\nPermitRootLogin prohibit-password\\n" >/etc/ssh/sshd_config.d/ring.conf; /usr/sbin/sshd')
        sh('b', 'mkdir -p /root/.ssh && ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_ed25519')
        sh('a', 'cat >>/root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys', input=sh('b', 'cat /root/.ssh/id_ed25519.pub').stdout)
        # both ends take the directory once, then b's probe starts in steer mode from the steer file the pull wrote
        for n in ('a', 'b'):
            p = sh(n, 'bash /root/pull.sh', check=False)
            assert p.returncode == 0, p.stdout + p.stderr
        ring = ringpath.sfnet_ring(cls.net, 'ctl', agents={'b'})
        conf = ringpath.agent_conf(ring, 'b', 'sf0', ringpath.STATE_FILE, POLICY, steer_file=ringpath.STEER_FILE)
        sh('b', 'mkdir -p /etc/storageforge /var/lib/storageforge /run/storageforge && cat >/etc/storageforge/path.conf', input=conf)
        sh('b', 'mkdir -p /usr/local/sbin && cat >/usr/local/sbin/storageforge-path && chmod 755 /usr/local/sbin/storageforge-path', input=ringpath.AGENT)
        docker('exec', '-d', name('b'), '/bin/bash', '-c', 'storageforge-path run >/tmp/path.log 2>&1')

    @classmethod
    def routes(cls, n: str) -> None:
        """b's and r2's ways out through rtr, and the WAN's way to r2's network; again after a container is started again."""
        if n == 'b':
            sh(n, f'ip route replace default via {IP["rtr-lan"]}')
        elif n == 'r2':
            sh(n, f'ip route replace default via {IP["rtr-dc2"]}')
        else:
            sh(n, f'ip route replace {NETS["dc2"][1]} via {IP["rtr"]}')

    @classmethod
    def wg_up(cls, n: str) -> None:
        """sf0 on a member, as the network's plan makes it: each peer for its own /32, b (behind NAT) keeping its mappings alive."""
        ep = {'a': IP['a'], 'b': IP['rtr'], 'r1': IP['r1'], 'r2': IP['r2']}
        lines = [f'ip link del sf0 2>/dev/null; ip link add sf0 type wireguard; wg set sf0 private-key /root/.wg/key listen-port {PORT}',
                 f'ip addr add {WG[n]}/20 dev sf0; ip link set sf0 up']
        for p in MEMBERS:
            if p != n:
                lines.append(f'wg set sf0 peer {cls.pub[p]} endpoint {ep[p]}:{PORT} allowed-ips {WG[p]}/32'
                             + (' persistent-keepalive 5' if 'b' in (n, p) else ''))
        sh(n, '\n'.join(lines))

    @classmethod
    def relay_up(cls, r: str) -> None:
        work = sfnetwork.relay_work(cls.net, r)
        assert [x['port'] for x in work] == [RELAY], work
        sh(r, 'nft delete table inet storageforge_relay 2>/dev/null; nft -f -', input=steps_sfnetpath.relay_nft(work))
        unit = steps_sfnetpath.relay_unit(RELAY, work[0]['to'], 'a and b')
        argv = shlex.split(next(line for line in unit.splitlines() if line.startswith('ExecStart='))[len('ExecStart='):])
        assert argv[0] == 'socat', argv
        subprocess.run(['docker', 'rm', '-f', name(f'{r}-relay')], capture_output=True, timeout=60)
        docker('run', '-d', '--name', name(f'{r}-relay'), '--network', f'container:{name(r)}', '--pids-limit', '16', '--memory', '32m',
               '--memory-swap', '32m', '--user', '65534:65534', '--cap-drop', 'ALL', '--read-only', '--security-opt', 'no-new-privileges',
               '--entrypoint', argv[0], IMAGE, *argv[1:])

    # ── reading the members ──

    def endpoint(self, node: str, peer: str) -> str:
        for line in sh(node, 'wg show sf0 endpoints', check=False).stdout.splitlines():
            k, _, ep = line.partition('\t')
            if k == self.pub[peer]:
                return ep.strip()
        return ''

    def allowed(self, nodes=MEMBERS) -> dict:
        return {n: sorted(sh(n, 'wg show sf0 allowed-ips').stdout.splitlines()) for n in nodes}

    def tunnel(self) -> bool:
        return sh('b', f'ping -n -c 1 -W 1 {WG["a"]}', check=False).returncode == 0

    def session_lines(self) -> int:
        return len(sh('b', 'cat /tmp/session.log 2>/dev/null', check=False).stdout.split())

    def session_alive(self) -> bool:
        return sh('b', 'kill -0 "$(cat /tmp/session.pid)"', check=False).returncode == 0

    def switched_at(self) -> float:
        """When b's probe last switched the pair with a, by its own clock (the host's: a container has no clock of its own)."""
        p = sh('b', f'cat {ringpath.STATE_FILE}', check=False)
        try:
            return float(json.loads(p.stdout)['peers']['a']['switches'][0]['at'])
        except (ValueError, KeyError, TypeError, IndexError):
            return float('nan')

    def switches(self, n: int = 3) -> str:
        """b's last switches of the pair with a, newest first, from its probe's state."""
        p = sh('b', f'cat {ringpath.STATE_FILE}', check=False)
        try:
            sw = json.loads(p.stdout)['peers']['a']['switches'][:n]
        except (ValueError, KeyError, TypeError):
            return '?'
        return '; '.join(f'{x["from"]} -> {x["to"]} ({x["cause"]})' for x in sw)

    def wait(self, what: str, ok, timeout: float) -> float:
        start = time.monotonic()
        while time.monotonic() - start < timeout:
            if ok():
                return time.monotonic() - start
            time.sleep(0.5)
        log = sh('b', 'tail -30 /tmp/path.log; cat /var/lib/storageforge/sfnet-path.json', check=False).stdout
        self.fail(f'{what}: not within {timeout} s; b sends to a at {self.endpoint("b", "a")!r}, a to b at {self.endpoint("a", "b")!r}\n{log}')

    def say(self, line: str) -> None:
        self.report.append(line)
        print(f'  [ring-p4] {line}', flush=True)

    def via(self, relay: str):
        want = f'{sfnet.relay_endpoint(self.net, relay, RELAY)}'
        return lambda: self.endpoint('b', 'a') == want and self.tunnel()

    def test_relays_end_to_end(self):
        base = self.allowed()
        self.wait('the tunnel from b to a, direct', lambda: self.endpoint('b', 'a') == f'{IP["a"]}:{PORT}' and self.tunnel(), 30)
        docker('exec', '-d', name('b'), '/bin/bash', '-c',
               f'ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ServerAliveInterval=2 -o ServerAliveCountMax=60 '
               f'-o ConnectTimeout=10 root@{WG["a"]} "while :; do date +%s; sleep 1; done" >/tmp/session.log 2>/tmp/session.err & '
               'echo $! >/tmp/session.pid; wait')
        self.wait('the SSH session from b to a', lambda: self.session_lines() >= 2, 20)

        # 1. the direct path between a and b goes down: b's probe moves the pair to r1, and the session goes on through it
        t0 = time.time()
        sh('a', 'nft -f -', input=(
            'table inet ringtest {\n'
            f'\tchain input {{ type filter hook input priority -10; policy accept; ip saddr {IP["rtr"]} udp dport {PORT} drop; }}\n'
            f'\tchain output {{ type filter hook output priority -10; policy accept; ip daddr {IP["rtr"]} udp sport {PORT} drop; }}\n}}\n'))
        took = self.wait('step 1: the pair through r1', self.via('r1'), 10)
        switch = self.switched_at() - t0
        n = self.session_lines()
        self.wait('step 1: the SSH session through r1', lambda: self.session_lines() > n + 1, 10)
        self.assertTrue(self.endpoint('a', 'b').startswith(f'{IP["r1"]}:'), 'a followed b to r1 by itself')
        self.assertEqual(self.allowed(), base, 'no AllowedIPs changed')
        self.say(f'step 1: direct path blocked -> b switched to r1 {switch:.1f} s after, the tunnel answered through it {took:.1f} s after; SSH session carried on; a\'s endpoint for b {self.endpoint("a", "b")}; AllowedIPs unchanged')

        # 2. r1 stops: r2, in another failure domain; tcpdump in r2's namespace sees ciphertext only
        docker('run', '-d', '--name', name('r2-dump'), '--network', f'container:{name("r2")}', '--cap-drop', 'ALL', '--cap-add', 'NET_RAW',
               '--cap-add', 'NET_ADMIN', '--entrypoint', 'tcpdump', IMAGE, '-i', 'any', '-n', '-U', '-s', '0', '-w', '/tmp/r2.pcap', 'udp')
        time.sleep(1)
        docker('stop', '-t', '1', name('r1-relay'), name('r1'))
        t0 = time.time()
        took = self.wait('step 2: the pair through r2', self.via('r2'), 10)
        switch = self.switched_at() - t0
        n = self.session_lines()
        self.wait('step 2: the SSH session through r2', lambda: self.session_lines() > n + 1, 15)
        self.assertTrue(self.session_alive(), 'the SSH session survived the move to r2')
        self.assertTrue(self.endpoint('a', 'b').startswith(f'{IP["r2"]}:'))
        hexmark = MARKER.encode().hex()
        sh('b', f'ping -n -c 5 -i 0.3 -p {hexmark} {WG["a"]} >/dev/null', check=False)
        time.sleep(1)
        docker('stop', '-t', '2', name('r2-dump'))
        tar = subprocess.run(['docker', 'cp', f'{name("r2-dump")}:/tmp/r2.pcap', '-'], capture_output=True, timeout=60).stdout
        with tarfile.open(fileobj=io.BytesIO(tar)) as t:
            out = t.extractfile(t.getmembers()[0]).read()
        kinds, seen = self.wireguard_only(out)
        self.assertGreater(seen, 0, 'tcpdump saw the relayed datagrams')
        self.assertNotIn(MARKER.encode(), out, 'the marker inside the tunnel never crosses r2 in the clear')
        self.say(f'step 2: r1 stopped -> b switched to r2 {switch:.1f} s after, the tunnel answered through it {took:.1f} s after; SSH session alive ({self.session_lines()} lines); '
                 f'tcpdump on r2: {seen} relay datagrams, WireGuard message types {sorted(kinds)}, marker not found')

        # 3. r1 back; the controller stops, and r2 fails: b goes back to r1 by the paths it keeps
        docker('start', name('r1'))
        self.routes('r1')
        self.wg_up('r1')
        self.relay_up('r1')
        docker('stop', '-t', '1', name('ctl'))
        p = sh('b', 'bash /root/pull.sh', check=False)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn('took the signed directory, seq 1', p.stdout, 'the copy it kept, with the controller down')
        self.assertEqual(self.endpoint('b', 'a'), f'{IP["r2"]}:{RELAY}', 'the caller\'s own pull left its relayed endpoint alone')
        docker('stop', '-t', '1', name('r2-relay'), name('r2'))
        took = self.wait('step 3: the pair back through r1', self.via('r1'), 60)
        self.say(f'step 3: controller stopped, pull took the kept copy; r2 failed -> b back on r1 in {took:.1f} s (switches: {self.switches()})')

        # 4. the controller back: the callee pulls while relayed, and keeps the relay's address for b
        docker('start', name('ctl'))
        self.routes('ctl')
        docker('exec', '-d', name('ctl'), 'python3', '-m', 'http.server', '8080', '--bind', IP['ctl'], '--directory', '/srv')
        before = self.endpoint('a', 'b')
        self.assertTrue(before.startswith(f'{IP["r1"]}:'), before)
        time.sleep(1)
        p = sh('a', 'bash /root/pull.sh', check=False)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn('left the endpoint of b as it is', p.stdout)
        self.assertEqual(self.endpoint('a', 'b'), before, 'the callee\'s pull did not send b back to the address that is down')
        self.assertTrue(self.tunnel())
        self.say(f'step 4: callee a pulled the directory while relayed; its endpoint for b stayed {before}')

        # 5. a flood from spoofed sources at r1's relay port
        sh('x', 'cat >/tmp/flood.py', input=FLOOD)
        p = sh('x', f'python3 /tmp/flood.py {IP["r1"]} {RELAY} 3000', check=False, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        time.sleep(2)
        pids = int(docker('inspect', '-f', '{{.State.Pid}}', name('r1-relay')).stdout.strip() or 0)
        tasks = docker('stats', '--no-stream', '--format', '{{.PIDs}}', name('r1-relay')).stdout.strip()
        running = docker('inspect', '-f', '{{.State.Running}}', name('r1-relay')).stdout.strip()
        got = re.search(r'packets (\d+) bytes (\d+)', sh('r1', 'nft list counter inet storageforge_relay relay_dropped', check=False).stdout)
        dropped = f'{got[1]} datagrams' if got else '?'
        self.assertLessEqual(int(tasks), 16, 'the relay stays within its 16 tasks')
        self.assertEqual(running, 'true')
        self.wait('step 5: the pair still through r1 after the flood', self.via('r1'), 15)
        self.say(f'step 5: 3000 spoofed datagrams at r1:{RELAY} -> the relay holds {tasks} task(s) (limit 16, pid {pids}), still running, '
                 f'b\'s pair still through r1; relay_dropped counted {dropped}')

        # 6. the direct path back: a trial on the backoff, and the pair is direct
        sh('a', 'nft delete table inet ringtest')
        took = self.wait('step 6: the pair direct again', lambda: self.endpoint('b', 'a') == f'{IP["a"]}:{PORT}' and self.tunnel(), 60)
        last = self.switches(1)
        time.sleep(POLICY['up_after'] + 2)
        self.assertEqual(self.endpoint('b', 'a'), f'{IP["a"]}:{PORT}', f'still direct after up_after ({POLICY["up_after"]} s)')
        self.assertTrue(self.session_alive(), 'the SSH session lived through every move')
        self.assertEqual(self.allowed(('a', 'b', 'r1')), {n: base[n] for n in ('a', 'b', 'r1')}, 'no AllowedIPs changed')
        self.say(f'step 6: direct path unblocked -> b direct again in {took:.1f} s, and still direct {POLICY["up_after"]} s later ({last}); '
                 f'SSH session alive ({self.session_lines()} lines); AllowedIPs unchanged')

        # 7. the drill: r2 back, then each path held in turn
        docker('start', name('r2'))
        self.routes('r2')
        self.wg_up('r2')
        self.relay_up('r2')
        sh('b', 'printf "#!/bin/sh\\nexit 0\\n" >/usr/local/bin/systemctl && chmod 755 /usr/local/bin/systemctl')
        lines = sfnetwork.drill_lines(self.net, 'b')
        self.assertEqual(lines, [f'peer {self.pub["a"]} {WG["a"]} a', 'domain r1 dc1', 'domain r2 dc2'])
        blob = base64.b64encode(''.join(f'{x}\n' for x in lines).encode()).decode()
        p = sh('b', DRILL_PRELUDE + steps_sfnetpath.DRILL_BASH + f'\nt_sfnet_path_drill {blob} 20\n', check=False, timeout=240)
        self.assertIn(f'PATH-DRILL {self.pub["a"]} two', p.stdout, p.stdout + p.stderr)
        legs = [x for x in p.stdout.splitlines() if x.startswith('PATH-DRILL-LEG')]
        self.assertEqual([x.split()[-1] for x in legs], ['1', '1', '1'], p.stdout)
        self.wait('step 7: the pair given back to the probe, direct', lambda: self.endpoint('b', 'a') == f'{IP["a"]}:{PORT}' and self.tunnel(), 20)
        self.say(f'step 7: drill: {len(legs)} paths held in turn (direct, r1, r2), all answered: "{[x for x in p.stdout.splitlines() if x.startswith("OK ")][-1]}"')
        self.assertEqual(self.allowed(), base, 'no AllowedIPs changed')

    def wireguard_only(self, pcap: bytes) -> tuple[set, int]:
        """The kinds of WireGuard message in the UDP datagrams to or from the relay port in a pcap (any link type tcpdump -i any
        writes), and how many there were. A datagram there that is not a WireGuard message fails."""
        kinds, seen = set(), 0
        if len(pcap) < 24:
            return kinds, 0
        endian = '<' if pcap[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
        link = struct.unpack(endian + 'I', pcap[20:24])[0]
        hdr = {113: 16, 276: 20}.get(link, 14 if link == 1 else 0)
        i = 24
        while i + 16 <= len(pcap):
            _, _, incl, _ = struct.unpack(endian + 'IIII', pcap[i:i + 16])
            frame = pcap[i + 16:i + 16 + incl]
            i += 16 + incl
            ip = frame[hdr:]
            if len(ip) < 28 or ip[0] >> 4 != 4 or ip[9] != 17:
                continue
            ihl = (ip[0] & 15) * 4
            sport, dport = struct.unpack('!HH', ip[ihl:ihl + 4])
            data = ip[ihl + 8:]
            if RELAY not in (sport, dport) and PORT not in (sport, dport):
                continue
            seen += 1
            self.assertIn(data[0], (1, 2, 3, 4), f'a datagram that is no WireGuard message: {data[:16].hex()}')
            self.assertEqual(data[1:4], b'\0\0\0')
            kinds.add(data[0])
        return kinds, seen


if __name__ == '__main__':
    unittest.main()
