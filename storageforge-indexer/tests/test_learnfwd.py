"""The learning relay (learnfwd.py, storageforge-learn; the ring design's decision 6, phase 9).

Rules: WireGuard messages crafted byte for byte, mac1 computed as WireGuard computes it, against the forwarder's tables: an end is
learned only from an initiation whose mac1 verifies, committed only when the far end answers it from where it was sent with the
matching receiver index, and data passes by receiver index between committed addresses. Forged and replayed initiations, answers
from elsewhere, a live end moved by an answer it did not give, roaming, rekeys, expiry, every cap and rate, and no amplification.

Sockets: the program itself on 127.0.0.1, with UDP clients standing in for the two ends.

WireGuardThroughIt: two real WireGuard interfaces, each in a network namespace of its own behind a NAT (nft masquerade in a third and
a fourth), whose only way to each other is the forwarder in a fifth: the tunnel works, a forged initiation from a sixth namespace moves
nothing, and an end whose NAT gives it a new port is followed after its next handshake.
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import os
import random
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from storageforge_index import learnfwd as lf


def pub(n: int) -> bytes:
    return bytes([n]) * 32


A, B, C = pub(1), pub(2), pub(3)
XA, XB, XZ, XZ2 = ('198.51.100.7', 40001), ('203.0.113.9', 50002), ('192.0.2.66', 6666), ('192.0.2.67', 7777)


def init(sender: int, to: bytes, rest: bytes | None = None) -> bytes:
    """A handshake initiation (type 1, 148 bytes) from the end whose sender index it carries, its mac1 keyed for the recipient."""
    head = struct.pack('<BxxxI', 1, sender) + (rest if rest is not None else os.urandom(108))
    return head + lf.mac1(lf.mac1_key(to), head) + b'\0' * 16


def resp(sender: int, receiver: int, to: bytes) -> bytes:
    """A handshake response (type 2, 92 bytes) to the initiation whose sender index is receiver, its mac1 keyed for the initiator."""
    head = struct.pack('<BxxxII', 2, sender, receiver) + os.urandom(48)
    return head + lf.mac1(lf.mac1_key(to), head) + b'\0' * 16


def cookie(receiver: int) -> bytes:
    return struct.pack('<BxxxI', 3, receiver) + os.urandom(56)


def data(receiver: int, size: int = 32) -> bytes:
    return struct.pack('<BxxxIQ', 4, receiver, 7) + os.urandom(size - 16)


class Tables(unittest.TestCase):
    def setUp(self):
        self.f = lf.Forwarder([A, B])
        self.t = 1000.0

    def at(self, msg, src, dt=0.1):
        self.t += dt
        return self.f.handle(msg, src, self.t)

    def pair(self, ia=0x11, ib=0x22):
        """The first handshake through the relay: A calls, nobody known; B calls, its initiation goes to A's candidate; A answers it."""
        self.assertIsNone(self.at(init(ia, B), XA), 'nowhere to send it yet: kept as a candidate')
        m = init(ib, A)
        self.assertEqual(self.at(m, XB), (m, XA), 'B\'s initiation goes to the newest candidate of A')
        self.assertEqual(self.f.addr, [None, None], 'an initiation commits nothing')
        r = resp(0x33, ib, B)
        self.assertEqual(self.at(r, XA), (r, XB))
        self.assertEqual(self.f.addr, [XA, XB])
        return 0x33, ib        # A's session index (data to A carries it), B's

    def test_mac1_is_keyed_blake2s_of_the_label_and_the_recipient_key(self):
        import hashlib
        key = hashlib.blake2s(b'mac1----' + B, digest_size=32).digest()
        self.assertEqual(lf.mac1_key(B), key)
        m = init(5, B)
        self.assertEqual(m[116:132], hashlib.blake2s(m[:116], digest_size=16, key=key).digest())
        self.assertEqual(len(m), 148)
        self.assertEqual(len(resp(1, 2, A)), 92)

    def test_kind_takes_only_wireguard_messages_of_their_length_with_zero_reserved_bytes(self):
        self.assertEqual([lf.kind(init(1, B)), lf.kind(resp(1, 2, A)), lf.kind(cookie(1)), lf.kind(data(1)), lf.kind(data(1, 1440)), lf.kind(data(1) + bytes(1420))],
                         [1, 2, 3, 4, 4, 4], 'a full-size packet of a 1420 MTU (1452 bytes, not a multiple of 16) is data')
        for bad in (init(1, B)[:147], init(1, B) + b'x', b'\x01\x01\0\0' + init(1, B)[4:], resp(1, 2, A)[:91], cookie(1) + b'\0',
                    data(1)[:31], b'\x05\0\0\0' + bytes(60), b'', b'\x04\0\0'):
            self.assertIsNone(lf.kind(bad), bad[:8].hex())

    def test_an_end_that_rotates_its_key_is_known_by_both(self):
        A2 = pub(9)
        self.f = lf.Forwarder([[A, A2], [B]])
        self.pair()
        m = init(0x90, A2)                            # B calls A at its next key
        self.assertEqual(self.at(m, XB, dt=1), (m, XA))
        self.assertEqual(self.at(resp(0x91, 0x90, B), XA)[1], XB)
        k = base64.b64encode
        self.assertEqual(lf.main(['run', '--port', '44000', '--key', f'{k(A).decode()},{k(A).decode()}', '--key', k(B).decode()]), 2)

    def test_the_first_handshake_commits_both_ends_and_data_goes_by_receiver_index(self):
        to_a, to_b = self.pair()
        d = data(to_b, 96)
        self.assertEqual(self.at(d, XA), (d, XB))
        d = data(to_a)
        self.assertEqual(self.at(d, XB), (d, XA))
        self.assertIsNone(self.at(data(to_a), XA), 'an index of A\'s own session from A goes nowhere')
        self.assertIsNone(self.at(data(0xdead), XA), 'an index that is no session')
        self.assertIsNone(self.at(data(to_b), XZ), 'data from a source that is no end')

    def test_an_initiation_whose_mac1_is_for_neither_key_teaches_nothing(self):
        for m in (init(9, C), init(9, B)[:116] + bytes(16) + bytes(16), bytes([1, 0, 0, 0]) + os.urandom(144)):
            self.assertIsNone(self.at(m, XZ))
        self.assertEqual((self.f.pending, self.f.addr), ({}, [None, None]))
        self.assertGreaterEqual(self.f.counts['dropped: initiation whose mac1 is for neither key'], 3)

    def test_a_forged_initiation_redirects_no_leg(self):
        to_a, to_b = self.pair()
        forged = init(0x99, B)                       # mac1 needs only B's public key: a copy, a replay, or made by anyone who has it
        self.assertEqual(self.at(forged, XZ), (forged, XB), 'passed to B, which does not answer it')
        self.assertEqual(self.f.addr, [XA, XB])
        d = data(to_a)
        self.assertEqual(self.at(d, XB), (d, XA), 'B\'s data still goes to the true A')
        self.assertIsNone(self.at(resp(0x77, 0x99, A), XZ2), 'an answer from where the initiation was not sent')
        self.assertIsNone(self.at(resp(0x77, 0x99, A), XZ), 'nor from the forger itself')
        self.assertEqual(self.f.addr, [XA, XB])

    def test_an_answer_needs_the_matching_receiver_index_and_the_initiators_key(self):
        self.at(init(0x11, B), XA)
        self.at(init(0x22, A), XB)
        self.assertIsNone(self.at(resp(0x33, 0x23, B), XA), 'no initiation has that index')
        self.assertIsNone(self.at(resp(0x33, 0x22, A), XA), 'mac1 keyed for A: an answer to an initiation of B goes to B')
        self.assertIsNone(self.at(resp(0x33, 0x11, B), XA), 'an end answering its own initiation')
        self.assertEqual(self.f.addr, [None, None])
        self.assertIsNotNone(self.at(resp(0x33, 0x22, B), XA))

    def test_a_live_end_is_not_moved_by_an_answer_it_did_not_give(self):
        to_a, to_b = self.pair()
        self.t += lf.LIVE + 1
        self.assertEqual(self.at(data(to_b), XA)[1], XB, 'A is live; B has been silent for LIVE seconds')
        # Z knows both keys: as B it sends an initiation, which goes to A (live; A does not answer it), and it is B's newest
        # candidate, so Z2's initiation as A goes to Z, which answers it as B
        self.assertEqual(self.at(init(0x55, A), XZ)[1], XA)
        self.assertEqual(self.at(init(0x56, B), XZ2)[1], XZ)
        self.assertIsNone(self.at(resp(0x57, 0x56, A), XZ), 'it would move A, which is live')
        self.assertEqual(self.f.addr, [XA, XB])
        self.assertEqual(self.f.counts['dropped: response that would move a live end'], 1)
        # and an answer to Z's initiation from anywhere but where it went is no answer
        self.assertIsNone(self.at(resp(0x58, 0x55, B), XZ2))
        self.assertEqual(self.f.addr, [XA, XB])

    def test_before_the_first_answer_a_poisoned_candidate_costs_only_that_relay(self):
        # the residual risk the module names: with both keys and two addresses, before any end is committed, an attacker can be
        # committed for both ends. Then the true ends' next handshake moves the end it answers through, once one of them is live.
        self.at(init(0x11, B), XA)
        self.at(init(0x66, A), XZ)                   # Z as B, newest candidate of B
        m = init(0x12, B)
        self.assertEqual(self.at(m, XA, dt=6), (m, XZ))
        self.at(resp(0x67, 0x12, A), XZ)              # Z answers A's initiation as B
        self.assertEqual(self.f.addr, [XA, XZ], 'Z is committed for B')
        # B's own initiation goes to A, which is live and answers it from its committed address: B is moved to its true address
        m = init(0x22, A)
        self.assertEqual(self.at(m, XB), (m, XA))
        self.assertEqual(self.at(resp(0x34, 0x22, B), XA)[1], XB)
        self.assertEqual(self.f.addr, [XA, XB])

    def test_an_end_that_roams_is_followed_after_its_next_handshake(self):
        to_a, to_b = self.pair()
        XA2 = ('198.51.100.7', 40999)
        self.assertIsNone(self.at(data(to_b), XA2), 'data from the new port is dropped until a handshake')
        m = init(0x44, B)
        self.assertEqual(self.at(m, XA2), (m, XB), 'its initiation goes to B, which is live')
        r = resp(0x45, 0x44, A)
        self.assertEqual(self.at(r, XB), (r, XA2), 'B answers from its committed address: A is moved though its old address is live')
        self.assertEqual(self.f.addr, [XA2, XB])
        d = data(0x45)
        self.assertEqual(self.at(d, XA2), (d, XB))
        d = data(0x44)
        self.assertEqual(self.at(d, XB), (d, XA2))

    def test_rekeys_renew_the_sessions_and_old_ones_expire(self):
        to_a, to_b = self.pair()
        for i in range(5):                            # a rekey every two minutes, each way in turn
            self.t += 120
            ia, ib = 0x100 + i, 0x200 + i
            if i % 2:
                self.assertEqual(self.at(init(ia, A), XB)[1], XA)
                self.assertEqual(self.at(resp(ib, ia, B), XA)[1], XB)
            else:
                self.assertEqual(self.at(init(ia, B), XA)[1], XB)
                self.assertEqual(self.at(resp(ib, ia, A), XB)[1], XA)
            self.f.expire(self.t)
        self.assertNotIn(to_a, self.f.sessions, 'the first session is older than SESSION_TTL')
        self.assertIn(0x104, self.f.sessions)
        self.assertEqual(self.f.addr, [XA, XB])

    def test_pending_initiations_and_silent_ends_expire(self):
        self.at(init(0x11, B), XA)
        self.f.expire(self.t + lf.PENDING_TTL + 1)
        self.assertEqual(self.f.pending, {})
        self.pair()
        self.f.expire(self.t + lf.SIDE_TTL + 1)
        self.assertEqual((self.f.addr, self.f.sessions), ([None, None], {}))
        self.assertTrue(any('forgotten' in e for e in self.f.events))

    def test_a_cookie_reply_goes_back_to_the_initiator_only_from_where_the_initiation_went(self):
        self.pair()
        self.at(init(0x70, B), XA, dt=1)
        c = cookie(0x70)
        self.assertIsNone(self.at(c, XZ))
        self.assertEqual(self.at(c, XB), (c, XA))
        self.assertIsNone(self.at(cookie(0x71), XB))

    def test_limits_per_source_in_all_and_on_every_table(self):
        # at most MAX_PENDING_PER_SOURCE initiations waiting from one source, MAX_PENDING in all
        for i in range(10):
            self.at(init(i + 1, B), XZ, dt=1)
        self.assertEqual(len(self.f.pending), lf.MAX_PENDING_PER_SOURCE)
        self.assertEqual(sorted(self.f.pending), [7, 8, 9, 10], 'the oldest go first')
        for i in range(100):
            self.at(init(1000 + i, B), ('192.0.2.%d' % (i % 250 + 1), 1000 + i), dt=1)
        self.assertEqual(len(self.f.pending), lf.MAX_PENDING)
        # handshake messages: HS_BURST at once from one source, then HS_RATE a second
        f, t = lf.Forwarder([A, B]), 5000.0
        got = [f.handle(init(i + 1, B), XZ, t) for i in range(40)]
        self.assertEqual(f.counts['dropped: over the handshake rate'], 40 - int(lf.HS_BURST))
        t += 1
        f.handle(init(99, B), XZ, t)
        self.assertEqual(f.counts['dropped: over the handshake rate'], 40 - int(lf.HS_BURST), 'a second later it has tokens again')
        self.assertTrue(all(g is None for g in got))
        # in all: HS_TOTAL_BURST from many sources at once
        f = lf.Forwarder([A, B])
        for i in range(int(lf.HS_TOTAL_BURST) + 50):
            f.handle(init(i + 1, B), ('192.0.2.1', 2000 + i), t)
        self.assertEqual(f.counts['dropped: over the handshake rate'], 50)
        # rate buckets and sessions are bounded too
        for i in range(lf.MAX_SOURCES + 100):
            f.handle(init(i + 1, B), ('10.%d.%d.1' % (i // 250, i % 250), 1), t + 10 + i)
        self.assertLessEqual(len(f.buckets), lf.MAX_SOURCES)
        self.pair()
        for i in range(40):
            self.at(init(0x500 + i, B), XA, dt=1)
            self.at(resp(0x600 + i, 0x500 + i, A), XB)
        self.assertEqual(len(self.f.sessions), lf.MAX_SESSIONS)

    def test_it_never_sends_more_than_it_received(self):
        rnd = random.Random(7)
        to_a, to_b = self.pair()
        msgs = []
        for i in range(4000):
            k = rnd.randrange(8)
            m = [init(rnd.randrange(1 << 32), rnd.choice([A, B, C])), resp(rnd.randrange(1 << 32), rnd.choice([0x11, 0x22, 0x33, rnd.randrange(1 << 32)]), rnd.choice([A, B])),
                 cookie(rnd.choice([0x11, 0x22])), data(rnd.choice([to_a, to_b, 5]), 32 + 16 * rnd.randrange(4)), os.urandom(rnd.randrange(200)),
                 bytes([rnd.randrange(256)]) + os.urandom(rnd.randrange(160)), data(to_a), init(rnd.randrange(9), A)][k]
            src = rnd.choice([XA, XB, XZ, XZ2, ('192.0.2.%d' % rnd.randrange(255), rnd.randrange(65536))])
            msgs.append((m, src))
        sent = 0
        for m, src in msgs:
            out = self.at(m, src, dt=0.01)
            if out is not None:
                self.assertIs(out[0], m, 'what it sends is what it got, unchanged')
                self.assertNotEqual(out[1], src)
                sent += len(out[0])
        self.assertLessEqual(sent, sum(len(m) for m, _ in msgs))

    def test_public_keys_and_the_command_line(self):
        k = base64.b64encode(A).decode()
        self.assertEqual(lf.public_key(k), A)
        for bad in ('', 'x' * 44, k[:-1], base64.b64encode(bytes(31)).decode() + 'AAA=', k[:-2] + '!='):
            with self.assertRaises(ValueError):
                lf.public_key(bad)
        for bad in ([A, A], [A], [[A, C], [B, C]], [[A, B, C], [pub(4)]], [[], [B]]):
            with self.assertRaises(ValueError):
                lf.Forwarder(bad)
        self.assertEqual(lf.main(['run', '--port', '80', '--key', k, '--key', base64.b64encode(B).decode()]), 2)
        self.assertEqual(lf.main(['run', '--port', '44000', '--key', k]), 2)
        self.assertEqual(lf.main(['nonsense']), 2)

    def test_the_program_runs_on_its_own_with_the_standard_library(self):
        p = subprocess.run([sys.executable, '-I', '-S', lf.__file__, 'version'], capture_output=True, text=True, timeout=30)
        self.assertEqual(p.stdout.strip(), f'LEARN-VERSION {lf.VERSION}', p.stderr)
        src = Path(lf.__file__).read_text()
        self.assertNotIn('storageforge_index', src.split('"""', 2)[2], 'no import from the package: it is installed alone')


class Sockets(unittest.TestCase):
    """The program's own loop on 127.0.0.1, two UDP sockets standing in for the ends."""

    def test_the_loop_passes_a_handshake_and_data_between_two_sockets(self):
        f = lf.Forwarder([A, B])
        relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        relay.bind(('127.0.0.1', 0))
        port = relay.getsockname()[1]
        ends = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
        for s in ends:
            s.bind(('127.0.0.1', 0))
            s.settimeout(3)
            self.addCleanup(s.close)
        stop = threading.Event()
        th = threading.Thread(target=lf.serve, args=(f, relay), kwargs={'stop': stop}, daemon=True)
        th.start()
        self.addCleanup(relay.close)
        self.addCleanup(th.join, 5)
        self.addCleanup(stop.set)
        a, b = ends
        a.sendto(init(0x11, B), ('127.0.0.1', port))
        time.sleep(0.2)
        m = init(0x22, A)
        b.sendto(m, ('127.0.0.1', port))
        self.assertEqual(a.recvfrom(2048), (m, ('127.0.0.1', port)))
        r = resp(0x33, 0x22, B)
        a.sendto(r, ('127.0.0.1', port))
        self.assertEqual(b.recvfrom(2048)[0], r)
        d = data(0x22, 1440)
        a.sendto(d, ('127.0.0.1', port))
        self.assertEqual(b.recvfrom(2048)[0], d)
        d = data(0x33)
        b.sendto(d, ('127.0.0.1', port))
        self.assertEqual(a.recvfrom(2048)[0], d)
        self.assertEqual(f.addr, [a.getsockname(), b.getsockname()])


NS_OK = bool(shutil.which('nft') and shutil.which('unshare') and shutil.which('nsenter') and shutil.which('wg')) \
    and subprocess.run(['unshare', '-rn', 'true'], capture_output=True).returncode == 0 \
    and subprocess.run(['unshare', '-rn', 'ip', 'link', 'add', 'wgt', 'type', 'wireguard'], capture_output=True).returncode == 0


@unittest.skipUnless(NS_OK, 'needs nft, wg, unshare, nsenter, a user namespace and the kernel\'s WireGuard')
class WireGuardThroughIt(unittest.TestCase):
    """Two kernel WireGuard interfaces, each behind a masquerading NAT, meeting only at the forwarder.

        a (10.1.0.2, wg 10.9.0.1) -- nata (10.1.0.1 | 198.51.100.2) --+
                                                                        +-- relay (198.51.100.1, storageforge-learn on UDP 44000)
        b (10.2.0.2, wg 10.9.0.2) -- natb (10.2.0.1 | 198.51.100.3) --+
        z (198.51.100.66): a stranger on the relay's network that knows both public keys

    The relay namespace holds the bridge of 198.51.100.0/24 and forwards nothing; the NATs forward only from their LAN out and back."""

    PORT = 44000

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.root = subprocess.Popen(['unshare', '-rn', 'sleep', '600'], start_new_session=True)
        self.addCleanup(self.kill, self.root)
        for _ in range(100):
            if self.run_in(self.root.pid, 'true', check=False).returncode == 0:
                break
            time.sleep(0.02)
        self.ns = {}
        for n in ('nata', 'natb', 'a', 'b', 'z'):
            p = subprocess.Popen(self.enter(self.root.pid) + ['unshare', '-n', 'sleep', '600'], start_new_session=True)
            self.addCleanup(self.kill, p)
            self.ns[n] = p.pid
        time.sleep(0.3)
        R = self.root.pid
        self.sh(R, 'set -e; ip link set lo up; ip link add br0 type bridge; ip addr add 198.51.100.1/24 dev br0; ip link set br0 up')
        for n, ip in (('nata', '198.51.100.2'), ('natb', '198.51.100.3'), ('z', '198.51.100.66')):
            self.sh(R, f'set -e; ip link add w-{n} type veth peer name up0; ip link set up0 netns {self.ns[n]}; ip link set w-{n} master br0; ip link set w-{n} up')
            self.sh(self.ns[n], f'set -e; ip link set lo up; ip addr add {ip}/24 dev up0; ip link set up0 up')
        for nat, end, net in (('nata', 'a', '10.1.0'), ('natb', 'b', '10.2.0')):
            self.sh(self.ns[nat], f'set -e; ip link add lan0 type veth peer name eth0; ip link set eth0 netns {self.ns[end]}; '
                                  f'ip addr add {net}.1/24 dev lan0; ip link set lan0 up; echo 1 >/proc/sys/net/ipv4/ip_forward; '
                                  'ip route add default via 198.51.100.1')
            self.sh(self.ns[nat], 'nft -f -', input=(
                'table ip nat {\n\tchain post {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n'
                f'\t\tip saddr {net}.0/24 oifname "up0" masquerade random\n\t}}\n}}\n'
                'table ip filter {\n\tchain forward {\n\t\ttype filter hook forward priority 0; policy drop;\n'
                '\t\tiifname "lan0" oifname "up0" accept\n\t\tct state established,related accept\n\t}\n}\n'))
            self.sh(self.ns[end], f'set -e; ip link set lo up; ip addr add {net}.2/24 dev eth0; ip link set eth0 up; ip route add default via {net}.1')
        self.priv = {}
        self.pubk = {}
        for n in ('a', 'b'):
            k = subprocess.run(['wg', 'genkey'], capture_output=True, text=True, check=True).stdout.strip()
            (self.d / f'{n}.key').write_text(k + '\n')
            os.chmod(self.d / f'{n}.key', 0o600)
            self.pubk[n] = subprocess.run(['wg', 'pubkey'], input=k, capture_output=True, text=True, check=True).stdout.strip()
        self.log = open(self.d / 'learn.log', 'w')
        self.addCleanup(self.log.close)
        self.fwd = subprocess.Popen(self.enter(R) + [sys.executable, '-I', '-S', lf.__file__, 'run', '--port', str(self.PORT),
                                                     '--key', self.pubk['a'], '--key', self.pubk['b']],
                                    stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True)
        self.addCleanup(self.kill, self.fwd)
        for n, me, other in (('a', '10.9.0.1', 'b'), ('b', '10.9.0.2', 'a')):
            peer_ip = '10.9.0.2' if n == 'a' else '10.9.0.1'
            self.sh(self.ns[n], f'set -e; ip link add wg0 type wireguard; wg set wg0 private-key {self.d}/{n}.key listen-port 51820; '
                                f'ip addr add {me}/24 dev wg0; ip link set wg0 up; '
                                f'wg set wg0 peer {self.pubk[other]} endpoint 198.51.100.1:{self.PORT} allowed-ips {peer_ip}/32 persistent-keepalive 2')

    # ── namespaces ──
    def enter(self, pid):
        return ['nsenter', '-t', str(pid), '-U', '-n', '--preserve-credentials']

    def run_in(self, pid, script, check=True, input=None, timeout=60):
        p = subprocess.run(self.enter(pid) + ['bash', '-c', script], capture_output=True, text=True, input=input, timeout=timeout)
        if check and p.returncode:
            raise AssertionError(f'{script[:120]}: {p.stdout}{p.stderr}')
        return p

    sh = run_in

    def kill(self, p):
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        p.wait()

    def ping(self, n='a', to='10.9.0.2', count=1):
        return self.run_in(self.ns[n], f'ping -n -c {count} -W 1 {to}', check=False).returncode == 0

    def wait(self, what, ok, timeout):
        start = time.monotonic()
        while time.monotonic() - start < timeout:
            if ok():
                return time.monotonic() - start
            time.sleep(0.3)
        self.fail(f'{what}: not within {timeout} s\n{(self.d / "learn.log").read_text()}\n'
                  + self.run_in(self.ns['a'], 'wg show wg0', check=False).stdout + self.run_in(self.ns['b'], 'wg show wg0', check=False).stdout)

    def test_two_ends_behind_nat_meet_through_it_and_a_stranger_moves_nothing(self):
        took = self.wait('the tunnel between a and b through the forwarder', self.ping, 30)
        self.assertTrue(self.ping('b', '10.9.0.1'))
        mtu = self.run_in(self.ns['a'], 'ip -o link show wg0').stdout.split(' mtu ')[1].split()[0]
        full = self.run_in(self.ns['a'], f'ping -n -c 1 -W 1 -M do -s {int(mtu) - 28} 10.9.0.2', check=False)
        self.assertEqual(full.returncode, 0, f'a packet of the full MTU ({mtu}) passes, though it is no multiple of 16 on the wire')
        # neither NAT can be reached from outside: the only way between them is the relay
        self.assertNotEqual(self.run_in(self.ns['z'], 'ping -n -c 1 -W 1 10.1.0.2', check=False).returncode, 0)
        # the forwarder committed both ends from real initiations: their mac1, keyed with the recipient's key, is what learnfwd computes
        self.assertEqual((self.d / 'learn.log').read_text().count(' is at '), 2)
        ep = self.run_in(self.ns['a'], 'wg show wg0 endpoints').stdout.split()
        self.assertEqual(ep[1], f'198.51.100.1:{self.PORT}', 'a sends to the relay')
        # z knows both public keys: it sends initiations as a and as b, well formed with a good mac1, and answers to them
        z = r'''
import socket, struct, os, sys, base64
sys.path.insert(0, sys.argv[1])
import learnfwd as lf
a, b = (base64.b64decode(k) for k in sys.argv[2:4])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("198.51.100.66", 51820)); s.settimeout(0.3)
t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); t.bind(("198.51.100.66", 51821)); t.settimeout(0.3)
got = 0
for i in range(30):
    for sock, to, idx in ((s, b, 0x5000 + i), (t, a, 0x6000 + i)):
        head = struct.pack("<BxxxI", 1, idx) + os.urandom(108)
        sock.sendto(head + lf.mac1(lf.mac1_key(to), head) + bytes(16), ("198.51.100.1", int(sys.argv[4])))
    for sock, mine in ((s, a), (t, b)):
        try:
            m, _ = sock.recvfrom(2048)
            got += 1
            if m[0] == 1:
                rx = struct.unpack_from("<I", m, 4)[0]
                head = struct.pack("<BxxxII", 2, 0x7000 + i, rx) + os.urandom(48)
                sock.sendto(head + lf.mac1(lf.mac1_key(a if mine is b else b), head) + bytes(16), ("198.51.100.1", int(sys.argv[4])))
        except OSError:
            pass
print("z received", got)
'''
        (self.d / 'z.py').write_text(z)
        pz = self.run_in(self.ns['z'], f'{sys.executable} -I {self.d}/z.py {Path(lf.__file__).parent} {self.pubk["a"]} {self.pubk["b"]} {self.PORT}', timeout=60)
        sent = pz.stdout.strip()
        self.assertTrue(all(self.ping() for _ in range(3)), 'the tunnel is untouched by the stranger: ' + sent)
        self.assertNotIn('198.51.100.66', (self.d / 'learn.log').read_text(), 'the stranger was never committed for an end')

        # a's NAT gives it a new port (its WireGuard listens on another, so the NAT makes a new mapping): followed after a handshake
        self.sh(self.ns['a'], 'wg set wg0 listen-port 51999')
        roamed = self.wait('the tunnel after a moved to a new NAT port', lambda: self.ping(count=1), 40)
        log = (self.d / 'learn.log').read_text()
        self.assertGreaterEqual(log.count('end '), 3, log)
        self.assertGreater(len([line for line in log.splitlines() if ' was 198.51.100.2:' in line]), 0, f'a was moved, not added: {log}')
        print(f'\n  [learn] first tunnel through the forwarder in {took:.1f} s; {sent}; after a new NAT port, the tunnel again in {roamed:.1f} s')


if __name__ == '__main__':
    unittest.main()
