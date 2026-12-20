"""The learning relay for real, in Docker (the ring design, decision 6, phase 9): two members each behind a NAT of its own (nft
masquerade with random ports in a router container), with no way to each other but two relay members, r1 and r2, each running the
learning relay as the unit sfnet-relay writes would run it. The directory is signed with Ed25519 and ML-DSA-87 and pulled by both
members' own pull script, which writes the learn lines into their steer files; both members run storageforge-path (ringpath.AGENT),
which steers the pair from both ends. The steps:

  1. the direct path (to each other's NAT) never works: both probes point the pair at r1, the tunnel and an SSH session from a to b
     come up through it, and no AllowedIPs change;
  2. tcpdump in r1's network namespace sees WireGuard messages only, never the marker a's pings carry inside the tunnel;
  3. a stranger on the relays' network that knows both public keys sends well-formed initiations and answers at r1's port: the
     pair's tunnel is untouched and the relay commits none of its addresses;
  4. r1 stops: both ends move to r2 by the slot rule within 30 s, and the SSH session survives;
  5. a's NAT gives it a new port: the relay follows a after its next handshake, and the session survives;
  6. a flood from spoofed sources at r2's port: the relay holds within its limits, and the pair still works through it;
  7. both NATs keep source ports (masquerade without random, their connection tracking flushed): the next direct trial (path
     probe version 5) takes the pair off its relay to each other's NAT, and it stays there;
  8. both NATs pick random ports again (flushed again): the direct path dies, both ends go back to a learning relay without
     comparing clocks, and the next trial finds no answer and puts the pair back on that relay.

What it does not cover, and why: there is no systemd in a container, so each relay runs its unit's ExecStart argv in a container of
its own in r1's (or r2's) network namespace under Docker's limits in place of the unit's (--pids-limit 4, --memory 32m, a user of
no account, every capability dropped, read-only, no-new-privileges), with the program mounted read-only where the step installs
it; the controller's database and plan are not used: the network and the paths are written here as the controller would, and
test_sfnet_learn checks the controller's side.

    STORAGEFORGE_TEST_RING_DOCKER=1 python -m unittest test_sfnet_learn_docker

Needs Docker and the kernel's WireGuard module, and the image of test_sfnet_ring_docker (built from alpine:3 when missing).
Everything it runs is named ring-p9-* (STORAGEFORGE_TEST_P9_PREFIX names another prefix; nine containers and three networks) and removed by name afterwards, also when it fails; the
image is kept. About ten minutes."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import io
import os
import json
import re
import shlex
import struct
import subprocess
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

from storageforge_index import learnfwd, pqsign, ringpath, sfnet, sfnetwork, steps_sfnetpath

try:
    import test_sfnet_ring_docker as p4
except ImportError:
    from tests import test_sfnet_ring_docker as p4

PREFIX = os.environ.get('STORAGEFORGE_TEST_P9_PREFIX') or 'ring-p9'
NETS = {'wan': (f'{PREFIX}-wan', '198.51.100.0/24'), 'lana': (f'{PREFIX}-lana', '10.78.1.0/24'), 'lanb': (f'{PREFIX}-lanb', '10.78.2.0/24')}
IP = {'ctl': '198.51.100.20', 'r1': '198.51.100.11', 'r2': '198.51.100.12', 'x': '198.51.100.30', 'rtra': '198.51.100.2', 'rtrb': '198.51.100.3',
      'rtra-lan': '10.78.1.254', 'rtrb-lan': '10.78.2.254', 'a': '10.78.1.10', 'b': '10.78.2.10'}
WG = {'a': '10.203.0.2', 'b': '10.203.0.3', 'r1': '10.203.0.4', 'r2': '10.203.0.5'}
MEMBERS = ('a', 'b', 'r1', 'r2')
NODES = ('ctl', 'rtra', 'rtrb', 'a', 'b', 'r1', 'r2', 'x')
HELPERS = ('r1-learn', 'r2-learn', 'r1-dump')
PORT = 51903
RELAY = 44000
# the first direct trial comes after steps 1 to 6, the later ones every 45 s
POLICY = {'probe_every': 1, 'misses': 3, 'trial_backoff': [150, 45], 'up_after': 20}
MARKER = 'SFLEARNMARKER-09'


def name(node: str) -> str:
    return f'{PREFIX}-{node}'


def docker(*args, **kw):
    return p4.docker(*args, **kw)


def sh(node: str, script: str, check=True, input=None, timeout=180) -> subprocess.CompletedProcess:
    return docker('exec', '-i', name(node), '/bin/bash', '-c', script, check=check, input=input, timeout=timeout)


def remove_all() -> None:
    for n in HELPERS + NODES:
        subprocess.run(['docker', 'rm', '-f', name(n)], capture_output=True, timeout=60)
    for net, _ in NETS.values():
        subprocess.run(['docker', 'network', 'rm', net], capture_output=True, timeout=60)


def nat_rules(lan: str, keep_ports: bool) -> str:
    """A home router's NAT: the LAN masqueraded behind the WAN address, with random ports or keeping them, and what comes in unasked
    dropped, as a router's firewall does. The drop matters to the hole punch: a datagram of the other end that comes before this
    end's own first one, taken in rather than dropped, leaves a connection to the router's own port, whose tuple the masquerade
    then must not reuse, and it gives this end's datagrams another port."""
    return ('table ip ringnat {\n'
            '\tchain post { type nat hook postrouting priority srcnat; policy accept;\n'
            f'\t\tip saddr {NETS[lan][1]} ip daddr != {NETS[lan][1]} masquerade{"" if keep_ports else " random"}\n\t}}\n'
            '\tchain in { type filter hook input priority filter; policy accept;\n'
            f'\t\tip saddr != {NETS[lan][1]} ct state new drop\n\t}}\n}}\n')


def network_doc(pub: dict) -> dict:
    """a and b each behind a NAT no relay can send through (their endpoints are their routers' WAN addresses, as STUN found them),
    r1 and r2 relays in two failure domains, and the learning allocations a plan stages for the pair."""
    def m(host, ep, **kw):
        return {'host': host, 'address': WG[host], 'public_key': pub[host], 'next_public_key': None, 'endpoint': ep, 'hub': False,
                'state': 'active', 'rotation': None, **kw}
    net = {'range': '10.203.0.0/20', 'port': PORT, 'topology': 'mesh', 'controller': 'ctl', 'interface': 'sf0',
           'members': [m('a', IP['rtra'], nat=True), m('b', IP['rtrb'], nat=True), m('r1', IP['r1'], relay=True, domain='dc1'),
                       m('r2', IP['r2'], relay=True, domain='dc2')]}
    ring = ringpath.sfnet_ring(net, 'ctl')
    assert ringpath.learns(ring, ring['nodes']['a'], ring['nodes']['b'])
    caller = ringpath.caller_of(ring['nodes']['a'], ring['nodes']['b'])
    net['allocations'] = [{'pair': sfnet.pair_key('a', 'b'), 'relay': r, 'port': RELAY, 'caller': caller, 'callee': 'b' if caller == 'a' else 'a',
                           'gen': 1, 'learn': True} for r in ('r1', 'r2')]
    return net


def paths_of(net: dict) -> dict:
    x = net['allocations'][0]
    return {'policy': {k: ringpath.policy_of(POLICY)[k] for k in ('probe_every', 'misses', 'up_after', 'trial_backoff')},
            'pairs': [{'pair': ['a', 'b'], 'caller': x['caller'], 'callee': x['callee'], 'mode': 'direct', 'learn': True,
                       'anchor': ringpath.learn_anchor(x['caller'], x['callee'], 'ctl'),
                       'direct': f'{IP["rtrb"] if x["callee"] == "b" else IP["rtra"]}:{PORT}', 'underlay': None,
                       'relays': [{'relay': r, 'endpoint': sfnet.relay_endpoint(net, r, RELAY), 'port': RELAY, 'gen': 1} for r in ('r1', 'r2')]}]}


STRANGER = r'''
import base64, os, socket, struct, sys
sys.path.insert(0, "/tmp")
import learnfwd as lf
a, b = (base64.b64decode(k) for k in sys.argv[1:3])
relay, port = sys.argv[3], int(sys.argv[4])
socks = []
for p in (51903, 51904):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", p)); s.settimeout(0.2); socks.append(s)
got = 0
for i in range(40):
    for s, to, idx in ((socks[0], b, 0x5000 + i), (socks[1], a, 0x6000 + i)):
        head = struct.pack("<BxxxI", 1, idx) + os.urandom(108)
        s.sendto(head + lf.mac1(lf.mac1_key(to), head) + bytes(16), (relay, port))
    for s, me in ((socks[0], a), (socks[1], b)):
        try:
            m, _ = s.recvfrom(2048)
        except OSError:
            continue
        got += 1
        if m[0] == 1:
            head = struct.pack("<BxxxII", 2, 0x7000 + i, struct.unpack_from("<I", m, 4)[0]) + os.urandom(48)
            s.sendto(head + lf.mac1(lf.mac1_key(b if me is a else a), head) + bytes(16), (relay, port))
print("stranger received", got)
'''


# an IPCTNL_MSG_CT_DELETE with no attributes, for IPv4: the kernel flushes the namespace's connection tracking; prints its error
FLUSH = r'''
import socket, struct
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)
body = struct.pack("=BBH", socket.AF_INET, 0, 0)
s.send(struct.pack("=IHHII", 16 + len(body), (1 << 8) | 2, 1 | 4, 1, 0) + body)
print(struct.unpack_from("=i", s.recv(4096), 16)[0])
'''


@unittest.skipIf(p4.ready(), p4.ready() or '')
class LearnInDocker(unittest.TestCase):
    report: list = []

    @classmethod
    def setUpClass(cls):
        p4.image()
        remove_all()
        cls.addClassCleanup(remove_all)
        cls.tmp = Path(tempfile.mkdtemp(prefix=f'{PREFIX}-', dir=os.environ.get('STORAGEFORGE_TEST_TMP') or None))
        cls.addClassCleanup(lambda: subprocess.run(['rm', '-rf', str(cls.tmp)]))
        prog = cls.tmp / 'storageforge-learn'
        prog.write_text(steps_sfnetpath.learn_program())
        prog.chmod(0o755)
        cls.tmp.chmod(0o755)
        for net, subnet in NETS.values():
            docker('network', 'create', '--subnet', subnet, net)
        caps = ['--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN', '--cap-add', 'NET_RAW', '--cap-add', 'SETUID', '--cap-add', 'SETGID',
                '--cap-add', 'CHOWN', '--cap-add', 'DAC_OVERRIDE', '--cap-add', 'FOWNER', '--cap-add', 'SYS_CHROOT', '--cap-add', 'KILL',
                '--cap-add', 'AUDIT_WRITE', '--security-opt', 'no-new-privileges']
        first = {'ctl': 'wan', 'r1': 'wan', 'r2': 'wan', 'x': 'wan', 'rtra': 'wan', 'rtrb': 'wan', 'a': 'lana', 'b': 'lanb'}
        for n in NODES:
            extra = ['--sysctl', 'net.ipv4.ip_forward=1'] if n.startswith('rtr') else []
            docker('run', '-d', '--name', name(n), '--hostname', n, '--network', NETS[first[n]][0], '--ip', IP[n], *caps, *extra,
                   '--entrypoint', '/bin/sleep', p4.IMAGE, 'infinity')
        for r, lan in (('rtra', 'lana'), ('rtrb', 'lanb')):
            docker('network', 'connect', '--ip', IP[f'{r}-lan'], NETS[lan][0], name(r))
            # each LAN masqueraded behind its router's WAN address with random ports, and nothing forwarded in: neither end can be called
            sh(r, 'nft -f -', input=nat_rules(lan, keep_ports=False))
        sh('a', f'ip route replace default via {IP["rtra-lan"]}')
        sh('b', f'ip route replace default via {IP["rtrb-lan"]}')
        cls.pub = {}
        for n in MEMBERS:
            sh(n, 'umask 077; mkdir -p /root/.wg; wg genkey >/root/.wg/key')
            cls.pub[n] = sh(n, 'wg pubkey </root/.wg/key').stdout.strip()
        cls.net = network_doc(cls.pub)
        for n in ('a', 'b'):
            cls.wg_up(n)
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
        for r in ('r1', 'r2'):
            cls.relay_up(r)
        sh('b', 'ssh-keygen -A >/dev/null; echo "root:$(head -c 18 /dev/urandom | base64)" | chpasswd >/dev/null 2>&1; mkdir -p /root/.ssh; '
                f'printf "ListenAddress {WG["b"]}\\nPermitRootLogin prohibit-password\\n" >/etc/ssh/sshd_config.d/ring.conf; /usr/sbin/sshd')
        sh('a', 'mkdir -p /root/.ssh && ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_ed25519')
        sh('b', 'cat >>/root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys', input=sh('a', 'cat /root/.ssh/id_ed25519.pub').stdout)
        ring = ringpath.sfnet_ring(cls.net, 'ctl', agents={'a', 'b'})
        for n in ('a', 'b'):
            sh(n, 'cat >/root/pull.sh', input=cls.pull)
            p = sh(n, 'bash /root/pull.sh', check=False)
            assert p.returncode == 0, p.stdout + p.stderr
            steer = sh(n, f'cat {ringpath.STEER_FILE}').stdout
            assert [x for x in steer.splitlines() if x.startswith('learn ')], steer
            conf = ringpath.agent_conf(ring, n, 'sf0', ringpath.STATE_FILE, POLICY, steer_file=ringpath.STEER_FILE)
            sh(n, 'mkdir -p /etc/storageforge /var/lib/storageforge /run/storageforge && cat >/etc/storageforge/path.conf', input=conf)
            sh(n, 'mkdir -p /usr/local/sbin && cat >/usr/local/sbin/storageforge-path && chmod 755 /usr/local/sbin/storageforge-path', input=ringpath.AGENT)
            docker('exec', '-d', name(n), '/bin/bash', '-c', 'storageforge-path run >/tmp/path.log 2>&1')

    @classmethod
    def wg_up(cls, n: str, port: int = PORT) -> None:
        """sf0 on a member as the network's plan makes it: the other end for its /32 at the endpoint the directory gives (its NAT's
        WAN address, which never answers), with the keepalive a member behind NAT has."""
        other = 'b' if n == 'a' else 'a'
        ep = IP['rtrb'] if other == 'b' else IP['rtra']
        sh(n, f'ip link del sf0 2>/dev/null; ip link add sf0 type wireguard; wg set sf0 private-key /root/.wg/key listen-port {port}\n'
              f'ip addr add {WG[n]}/20 dev sf0; ip link set sf0 up\n'
              f'wg set sf0 peer {cls.pub[other]} endpoint {ep}:{PORT} allowed-ips {WG[other]}/32 persistent-keepalive {sfnet.KEEPALIVE}')

    @classmethod
    def relay_up(cls, r: str) -> None:
        work = sfnetwork.relay_work(cls.net, r)
        assert [(x['port'], x.get('learn')) for x in work] == [(RELAY, True)], work
        sh(r, 'nft delete table inet storageforge_relay 2>/dev/null; nft -f -', input=steps_sfnetpath.relay_nft(work))
        unit = steps_sfnetpath.learn_unit(RELAY, work[0]['keys'], 'a and b')
        argv = shlex.split(next(line for line in unit.splitlines() if line.startswith('ExecStart='))[len('ExecStart='):])
        assert argv[:4] == ['python3', '-I', '-S', steps_sfnetpath.LEARN_PROGRAM], argv
        subprocess.run(['docker', 'rm', '-f', name(f'{r}-learn')], capture_output=True, timeout=60)
        docker('run', '-d', '--name', name(f'{r}-learn'), '--network', f'container:{name(r)}', '--pids-limit', str(steps_sfnetpath.LEARN_TASKS),
               '--memory', '32m', '--memory-swap', '32m', '--user', '65534:65534', '--cap-drop', 'ALL', '--read-only', '--security-opt', 'no-new-privileges',
               '-v', f'{cls.tmp / "storageforge-learn"}:{steps_sfnetpath.LEARN_PROGRAM}:ro', '--entrypoint', argv[0], p4.IMAGE, *argv[1:])

    # ── reading the members ──
    def endpoint(self, node: str, peer: str) -> str:
        for line in sh(node, 'wg show sf0 endpoints', check=False).stdout.splitlines():
            k, _, ep = line.partition('\t')
            if k == self.pub[peer]:
                return ep.strip()
        return ''

    def allowed(self) -> dict:
        return {n: sorted(sh(n, 'wg show sf0 allowed-ips').stdout.splitlines()) for n in ('a', 'b')}

    def tunnel(self) -> bool:
        return sh('a', f'ping -n -c 1 -W 1 {WG["b"]}', check=False).returncode == 0

    def session_lines(self) -> int:
        return len(sh('a', 'cat /tmp/session.log 2>/dev/null', check=False).stdout.split())

    def session_alive(self) -> bool:
        return sh('a', 'kill -0 "$(cat /tmp/session.pid)"', check=False).returncode == 0

    def learn_log(self, r: str) -> str:
        p = docker('logs', name(f'{r}-learn'), check=False)
        return p.stdout + p.stderr

    def via(self, relay: str):
        want = sfnet.relay_endpoint(self.net, relay, RELAY)
        return lambda: self.endpoint('a', 'b') == want and self.endpoint('b', 'a') == want and self.tunnel()

    def wait(self, what: str, ok, timeout: float) -> float:
        start = time.monotonic()
        while time.monotonic() - start < timeout:
            if ok():
                return time.monotonic() - start
            time.sleep(0.5)
        logs = ''.join(f'--- {n}\n' + sh(n, 'tail -20 /tmp/path.log; wg show sf0', check=False).stdout for n in ('a', 'b'))
        logs += ''.join(f'--- {r}-learn\n{self.learn_log(r)[-2000:]}' for r in ('r1', 'r2'))
        logs += '--- ssh\n' + sh('a', 'cat /tmp/session.err; ping -n -c 1 -W 1 -M do -s 1392 ' + WG['b'], check=False).stdout + sh('b', 'pgrep -a sshd; ss -ltn', check=False).stdout
        self.fail(f'{what}: not within {timeout} s; a sends to b at {self.endpoint("a", "b")!r}, b to a at {self.endpoint("b", "a")!r}\n{logs}')

    def say(self, line: str) -> None:
        self.report.append(line)
        print(f'  [{PREFIX}] {line}', flush=True)

    def test_learning_relays_end_to_end(self):
        base = self.allowed()
        # 1. the direct path never works: both ends move to r1, and the tunnel and a session come up through it
        took = self.wait('step 1: the pair through the learning relay r1', self.via('r1'), 45)
        docker('exec', '-d', name('a'), '/bin/bash', '-c',
               f'ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ServerAliveInterval=2 -o ServerAliveCountMax=60 '
               f'-o ConnectTimeout=10 root@{WG["b"]} "while :; do date +%s; sleep 1; done" >/tmp/session.log 2>/tmp/session.err & '
               'echo $! >/tmp/session.pid; wait')
        self.wait('step 1: the SSH session from a to b', lambda: self.session_lines() >= 2, 20)
        self.wait('step 1: a packet of the full MTU (1420) through the relay',
                  lambda: sh('a', f'ping -n -c 1 -W 2 -M do -s 1392 {WG["b"]}', check=False).returncode == 0, 30)
        self.assertEqual(self.allowed(), base, 'no AllowedIPs changed')
        keep = dict(line.split('\t') for line in sh('a', 'wg show sf0 persistent-keepalive').stdout.splitlines())
        self.assertEqual(keep[self.pub['b']], str(sfnet.KEEPALIVE), 'the end keeps its NAT open towards the relay')
        log = self.learn_log('r1')
        self.assertGreaterEqual(log.count(' is at '), 2, log)
        self.say(f'step 1: both ends behind NAT, direct never up -> both on learning relay r1, tunnel answered {took:.1f} s after start; SSH session up; '
                 f'AllowedIPs unchanged; r1 committed: {"; ".join(x.split(": ", 1)[1] for x in log.splitlines() if " is at " in x)}')

        # 2. tcpdump in r1's namespace: ciphertext only
        docker('run', '-d', '--name', name('r1-dump'), '--network', f'container:{name("r1")}', '--cap-drop', 'ALL', '--cap-add', 'NET_RAW',
               '--cap-add', 'NET_ADMIN', '--entrypoint', 'tcpdump', p4.IMAGE, '-i', 'any', '-n', '-U', '-s', '0', '-w', '/tmp/r1.pcap', 'udp')
        time.sleep(1)
        sh('a', f'ping -n -c 5 -i 0.3 -p {MARKER.encode().hex()} {WG["b"]} >/dev/null', check=False)
        time.sleep(1)
        docker('stop', '-t', '2', name('r1-dump'))
        tar = subprocess.run(['docker', 'cp', f'{name("r1-dump")}:/tmp/r1.pcap', '-'], capture_output=True, timeout=60).stdout
        with tarfile.open(fileobj=io.BytesIO(tar)) as t:
            pcap = t.extractfile(t.getmembers()[0]).read()
        kinds, seen = self.wireguard_only(pcap)
        self.assertGreater(seen, 0)
        self.assertNotIn(MARKER.encode(), pcap)
        self.say(f'step 2: tcpdump on r1: {seen} relay datagrams, WireGuard message types {sorted(kinds)}, marker not found')

        # 3. a stranger with both public keys at r1's port
        sh('x', 'cat >/tmp/learnfwd.py', input=Path(learnfwd.__file__).read_text())
        sh('x', 'cat >/tmp/stranger.py', input=STRANGER)
        p = sh('x', f'python3 -I /tmp/stranger.py {self.pub["a"]} {self.pub["b"]} {IP["r1"]} {RELAY}', timeout=120)
        self.wait('step 3: the pair still through r1', self.via('r1'), 30)
        self.assertNotIn(IP['x'], self.learn_log('r1'), 'the stranger was never committed for an end')
        self.say(f'step 3: a stranger sent 80 well-formed initiations as a and b at r1 ({p.stdout.strip()}); the pair stayed on r1 and r1 committed none of its addresses')

        # 4. r1 stops: both ends move to r2 by the slot rule, and the session survives
        docker('stop', '-t', '1', name('r1-learn'), name('r1'))
        t0 = time.monotonic()
        took = self.wait('step 4: the pair through r2', self.via('r2'), 90)
        n = self.session_lines()
        # the session's TCP has backed off through the outage: its next retransmission may be a minute away
        self.wait('step 4: the SSH session through r2', lambda: self.session_lines() > n + 1, 90)
        self.assertTrue(self.session_alive())
        self.say(f'step 4: r1 stopped -> both ends on learning relay r2 in {took:.1f} s (slot {ringpath.learn_slot(POLICY["probe_every"])} s); SSH session alive')

        # 5. a's NAT gives it a new port: the relay follows it after its next handshake
        sh('a', 'wg set sf0 listen-port 51999')
        took = self.wait('step 5: the tunnel after a moved to a new NAT port', self.tunnel, 60)
        n = self.session_lines()
        # a trial of the direct path may fall in this step too: the session's TCP backs off through both
        self.wait('step 5: the SSH session after the move', lambda: self.session_lines() > n + 1, 90)
        log = self.learn_log('r2')
        self.assertTrue([x for x in log.splitlines() if f' was {IP["rtra"]}:' in x], log)
        self.say(f'step 5: a\'s NAT mapping changed -> r2 followed it, tunnel back in {took:.1f} s; SSH session alive ({self.session_lines()} lines)')

        # 6. a flood of spoofed sources at r2's port
        sh('x', 'cat >/tmp/flood.py', input=p4.FLOOD)
        sh('x', f'python3 /tmp/flood.py {IP["r2"]} {RELAY} 3000', timeout=120)
        time.sleep(2)
        running = docker('inspect', '-f', '{{.State.Running}}', name('r2-learn')).stdout.strip()
        tasks = docker('stats', '--no-stream', '--format', '{{.PIDs}} {{.MemUsage}}', name('r2-learn')).stdout.strip()
        self.assertEqual(running, 'true')
        self.wait('step 6: the pair still through r2 after the flood', self.via('r2'), 40)
        self.assertTrue(self.session_alive(), 'the SSH session lived through every move')
        self.assertEqual(self.allowed(), base)
        self.say(f'step 6: 3000 spoofed datagrams at r2:{RELAY} -> the learning relay still running ({tasks}), the pair still through it; '
                 f'SSH session alive; AllowedIPs unchanged')

        # 7. both NATs keep source ports: the next direct trial takes the pair to each other's NAT, and it stays there
        sh('a', f'wg set sf0 listen-port {PORT}')
        self.wait('step 7: the pair through r2 with a back on its port', self.via('r2'), 60)
        for r, lan in (('rtra', 'lana'), ('rtrb', 'lanb')):
            self.nat(r, lan, keep_ports=True)
        direct = lambda: (self.endpoint('a', 'b') == f'{IP["rtrb"]}:{PORT}' and self.endpoint('b', 'a') == f'{IP["rtra"]}:{PORT}'
                          and self.tunnel())
        took = self.wait('step 7: the pair direct after a trial', direct, 260)
        # no flapping: both ends stay on the direct path past up_after and the next trial's due time
        end = time.monotonic() + 60
        while time.monotonic() < end:
            got = (self.endpoint('a', 'b'), self.endpoint('b', 'a'))
            if got != (f'{IP["rtrb"]}:{PORT}', f'{IP["rtra"]}:{PORT}'):
                self.fail(f'the pair left the direct path it had taken: {got}\n'
                          + ''.join(f'--- {e}\n' + sh(e, 'tail -40 /tmp/path.log; cat /var/lib/storageforge/*learn* 2>/dev/null', check=False).stdout for e in ('a', 'b')))
            time.sleep(1)
        self.assertTrue(self.tunnel())
        n = self.session_lines()
        self.wait('step 7: the SSH session on the direct path', lambda: self.session_lines() > n + 1, 60)
        log = {e: sh(e, 'cat /tmp/path.log').stdout for e in ('a', 'b')}
        failed = {e: log[e].count('the direct path did not answer') for e in log}
        self.assertTrue(all('trying the direct path' in log[e] and '-> direct' in log[e] for e in log), log)
        self.say(f'step 7: both NATs keep ports -> the pair went direct (NAT to NAT) {took:.1f} s later, by a trial '
                 f'(trials that found no answer before: a {failed["a"]}, b {failed["b"]}); held direct for 60 s; SSH session alive')

        # 8. random ports again: the direct path dies, the pair goes back to a relay, and the next trial puts it back there
        for r, lan in (('rtra', 'lana'), ('rtrb', 'lanb')):
            self.nat(r, lan, keep_ports=False)
        took = self.wait('step 8: the pair back on learning relay r2', self.via('r2'), 150)
        before = {e: sh(e, 'cat /tmp/path.log').stdout.count('the direct path did not answer') for e in ('a', 'b')}
        self.wait('step 8: a trial that finds no answer on both ends',
                  lambda: all(sh(e, 'cat /tmp/path.log').stdout.count('the direct path did not answer') > before[e] for e in ('a', 'b')), 150)
        self.wait('step 8: the pair on learning relay r2 after the trial', self.via('r2'), 30)
        self.assertTrue(self.session_alive(), 'the SSH session lived through every move')
        self.assertEqual(self.allowed(), base)
        tail = ' | '.join([x for x in sh('a', 'cat /tmp/path.log').stdout.splitlines() if 'direct' in x or 'relay' in x][-6:])
        self.say(f'step 8: both NATs random again -> back on learning relay r2 in {took:.1f} s (r1 still stopped); the next trial found no answer '
                 f'and both ends went back to r2; SSH session alive; a\'s log: {tail}')

    def nat(self, r: str, lan: str, keep_ports: bool) -> None:
        """The router's masquerade with random ports or keeping them, and its connection tracking flushed (by netlink: the image has
        no conntrack), so the mappings it has already made follow the new rule."""
        sh(r, 'nft delete table ip ringnat; nft -f -', input=nat_rules(lan, keep_ports))
        p = docker('exec', name(r), 'python3', '-I', '-c', FLUSH, check=False)
        self.assertEqual(p.stdout.strip(), '0', f'flushing the connection tracking of {r}: {p.stdout} {p.stderr}')

    def wireguard_only(self, pcap: bytes) -> tuple[set, int]:
        kinds, seen = set(), 0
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
            if RELAY not in (sport, dport):
                continue
            data = ip[ihl + 8:]
            seen += 1
            self.assertIn(data[0], (1, 2, 3, 4), f'a datagram that is no WireGuard message: {data[:16].hex()}')
            self.assertEqual(data[1:4], b'\0\0\0')
            kinds.add(data[0])
        return kinds, seen


if __name__ == '__main__':
    unittest.main()
