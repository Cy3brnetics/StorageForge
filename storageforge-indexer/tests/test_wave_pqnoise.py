"""The post-quantum handshakes (docs/agent.md, "The tunnel"; docs/security.md): the agent's tunnel is
Noise_IKhfs_25519+MLKEM1024_AESGCM_SHA256 and the key enclave's channel Noise_NXhfs_25519+MLKEM1024_AESGCM_SHA256, with no classical
handshake left in either language.

What is real here: the Python handshakes with cryptography's X25519 and ML-KEM-1024, replaying the vectors the Rust code wrote
(wire/src/noise_ikhfs_vector.txt, enclave/src/noise_nxhfs_vector.txt) byte for byte; the receiver on a port of this machine with
agents played over real sockets, including one that still speaks the classical handshake; the real enclave program, built with cargo,
on a socket file; agentview.js under node; the agent list through Flask's test client. The real storageforge-agent meets the
receiver in test_agent_tunnel.RealAgent and test_agent_receiver.Delivery, which this change runs as they were."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import json
import os
import shutil
import socket
import struct
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from storageforge_index import agenttunnel as t, agentwatch, enclave, server, users, vault

import test_agent_receiver
import test_agent_trust
import test_wave_agent
from signin import sign_in

ROOT = Path(__file__).resolve().parents[1]


def vector(path: Path) -> dict:
    return {k: bytes.fromhex(v) for k, v in (line.split(' ') for line in path.read_text().splitlines() if line and not line.startswith('#'))}


IK = vector(ROOT / 'wire/src/noise_ikhfs_vector.txt')
NX = vector(ROOT / 'enclave/src/noise_nxhfs_vector.txt')


class Wire:
    """A socket that reads from what it was given and keeps what is written to it."""

    def __init__(self, *frames: bytes, raw: bytes = b''):
        self.input = b''.join(struct.pack('>I', len(f)) + f for f in frames) + raw
        self.out = b''

    def recv(self, n):
        chunk, self.input = self.input[:n], self.input[n:]
        return chunk

    def sendall(self, b):
        self.out += b

    def frame(self) -> bytes:
        return self.out[4:]


def seal(key: bytes, plain: bytes) -> bytes:
    return AESGCM(key).encrypt(bytes(12), plain, None)


def bad_kem_key(ek: bytes) -> bytes:
    """The key with its first coefficient set to 4095, which is q (3329) or more: FIPS 203's check refuses it."""
    return b'\xff' + bytes([ek[1] | 0x0f]) + ek[2:]


def first_carrying(ek: bytes) -> bytes:
    """The vector's first message built step by step with `ek` sent as the ML-KEM key, sealed properly whatever it is, so that the
    responder's own check of the key is what is tested."""
    s = t._Symmetric()
    rs = t.public_of(IK['responder_static'])
    s.mix_hash(rs)
    out = t.public_of(IK['initiator_ephemeral'])
    s.mix_hash(out)
    s.mix_key(t._dh(IK['initiator_ephemeral'], rs))
    out += s.encrypt_and_hash(ek)
    out += s.encrypt_and_hash(t.public_of(IK['initiator_static']))
    s.mix_key(t._dh(IK['initiator_static'], rs))
    return out + s.encrypt_and_hash(IK['initiator_payload'])


class TunnelVector(unittest.TestCase):
    """The Python side of the tunnel replays the Rust vector: the roles it can replay with fixed randomness."""

    def test_the_protocol_name_is_hashed_because_it_is_longer_than_32_bytes(self):
        self.assertEqual(t.PROTOCOL_NAME, IK['protocol'])
        self.assertEqual(len(t.PROTOCOL_NAME), 41)
        self.assertEqual(t.initial_hash(t.PROTOCOL_NAME), __import__('hashlib').sha256(t.PROTOCOL_NAME).digest())
        self.assertEqual(t.initial_hash(b'Noise_IK_25519_AESGCM_SHA256'), b'Noise_IK_25519_AESGCM_SHA256' + bytes(4))
        self.assertEqual(t.initial_hash(b'x' * 32), b'x' * 32, '32 bytes is padded with nothing, not hashed')
        self.assertEqual(t.PROLOGUE, IK['prologue'], 'the tunnel version both sides bind')

    def test_a_python_kem_seed_gives_the_rust_key(self):
        ek = MLKEM1024PrivateKey.from_seed_bytes(IK['kem_seed']).public_key().public_bytes_raw()
        self.assertEqual(first_carrying(ek), IK['message_1'], 'the key the Rust code sent, sealed after es')
        self.assertNotIn(ek[:64], IK['message_1'], 'e1 is not in clear in the first message')

    def test_the_initiator_makes_message_1_and_ends_with_the_vectors_hash_and_keys(self):
        w = Wire(IK['message_2'])
        s, theirs = t.initiate(w, IK['initiator_static'], t.public_of(IK['responder_static']), IK['initiator_payload'],
                               ephemeral=IK['initiator_ephemeral'], kem_seed=IK['kem_seed'])
        self.assertEqual(w.frame(), IK['message_1'])
        self.assertEqual(len(IK['message_1']), 32 + 1584 + 48 + len(IK['initiator_payload']) + 16)
        self.assertEqual(len(IK['message_2']), 32 + 1584 + len(IK['responder_payload']) + 16)
        self.assertEqual(theirs, IK['responder_payload'])
        self.assertEqual(s.hash, IK['handshake_hash'])
        self.assertEqual(s.send.seal(IK['initiator_frame_plain']), IK['initiator_frame'])
        self.assertEqual(s.recv.open(IK['responder_frame']), IK['responder_frame_plain'])
        self.assertEqual(seal(IK['initiator_to_responder_key'], IK['initiator_frame_plain']), IK['initiator_frame'])

    def test_the_responder_takes_message_1_and_learns_the_initiators_key_and_payload(self):
        seen = {}

        def admit(key):
            seen['key'] = key
            return True
        w = Wire(IK['message_1'])
        s, theirs = t.respond(w, IK['responder_static'], admit, lambda k, p: b'{"last_counter":0}')
        self.assertEqual((seen['key'], s.remote, theirs), (t.public_of(IK['initiator_static']),) * 2 + (IK['initiator_payload'],))
        # Python cannot encapsulate with fixed randomness, so its answer is checked live: the vector's initiator finishes on it
        self.assertEqual(len(w.frame()), 32 + 1584 + len(b'{"last_counter":0}') + 16)
        back = Wire(w.frame())
        mine, welcome = t.initiate(back, IK['initiator_static'], t.public_of(IK['responder_static']), IK['initiator_payload'],
                                   ephemeral=IK['initiator_ephemeral'], kem_seed=IK['kem_seed'])
        self.assertEqual((welcome, mine.hash), (b'{"last_counter":0}', s.hash))
        self.assertNotEqual(mine.hash, IK['handshake_hash'], 'another encapsulation, another session')
        self.assertEqual(s.recv.open(mine.send.seal(b'ping')), b'ping')

    def test_the_kem_secret_is_mixed_into_the_keys(self):
        """Every X25519 value fixed on both sides: only ML-KEM's own randomness differs between the two runs, and the sessions differ."""
        hashes = set()
        for _ in range(2):
            with mock.patch.object(t.os, 'urandom', lambda n: bytes([4]) * n):        # the responder's ephemeral, fixed
                w = Wire(IK['message_1'])
                s, _ = t.respond(w, IK['responder_static'], lambda k: True, lambda k, p: b'')
            hashes.add(s.hash)
            frame = s.send.seal(b'same plaintext')
            mine, _ = t.initiate(Wire(w.frame()), IK['initiator_static'], t.public_of(IK['responder_static']), IK['initiator_payload'],
                                 ephemeral=IK['initiator_ephemeral'], kem_seed=IK['kem_seed'])
            self.assertEqual(mine.recv.open(frame), b'same plaintext')
            self.assertEqual(w.frame()[:32], t.public_of(bytes([4]) * 32), 'the X25519 half was the same')
        self.assertEqual(len(hashes), 2)


class TunnelRefusals(unittest.TestCase):
    """What the Python side refuses, each with an error and never a hang: the receiver catches TunnelError and ConnectionError."""

    def respond(self, *frames, raw=b'', admit=lambda k: True):
        return t.respond(Wire(*frames, raw=raw), IK['responder_static'], admit, lambda k, p: b'')

    def test_a_changed_or_invalid_kem_key_is_refused(self):
        m1 = IK['message_1']
        ek = MLKEM1024PrivateKey.from_seed_bytes(IK['kem_seed']).public_key().public_bytes_raw()
        with self.assertRaisesRegex(t.HandshakeFailed, 'ML-KEM key that is not valid'):
            self.respond(first_carrying(bad_kem_key(ek)))
        for at in (32 + 1567, 32 + 1583):               # in the sealed key, and in its tag: it does not open
            changed = bytearray(m1)
            changed[at] ^= 0x80
            with self.assertRaises(t.HandshakeFailed) as cm:
                self.respond(bytes(changed))
            self.assertIn('an agent from before the post-quantum tunnel, which must be upgraded', str(cm.exception))

    def test_the_classical_first_message_of_an_old_agent_is_refused_for_its_size(self):
        old = t.public_of(os.urandom(32)) + os.urandom(48 + 16)      # Noise_IK_25519's e, s sealed, an empty payload sealed
        with self.assertRaises(t.OldHandshake) as cm:
            self.respond(old)
        self.assertIn('must be upgraded', str(cm.exception))
        with self.assertRaises(t.HandshakeFailed) as cm:
            self.respond(old + bytes(t.FIRST_LEAST - len(old)))     # padded to the new size, it does not open
        self.assertNotIsInstance(cm.exception, t.OldHandshake)

    def test_only_the_one_size_old_agents_sent_is_taken_for_an_old_agent(self):
        """Every agent before the post-quantum tunnel sent 96 bytes: Noise_IK_25519 with an empty payload. Nothing else is one."""
        self.assertEqual(t.CLASSICAL_FIRST, 96)
        # any other size too short for the new tunnel, shorter than 96 bytes too, is a handshake that failed (the decision for noise-3)
        for n in (0, 10, 95, 97, 500, 1000, t.FIRST_LEAST - 1):
            with self.assertRaises(t.HandshakeFailed, msg=n) as cm:
                self.respond(os.urandom(n))
            self.assertNotIsInstance(cm.exception, t.OldHandshake, n)
            self.assertIn('not what an old agent sent', str(cm.exception))
        for n in (t.FIRST_LEAST + t.MAX_HANDSHAKE_PAYLOAD + 1, 1 << 20):     # a frame too long is no handshake at all
            with self.assertRaises(t.TunnelError, msg=n) as cm:
                self.respond(raw=struct.pack('>I', n) + bytes(min(n, 100)))
            self.assertNotIsInstance(cm.exception, t.HandshakeFailed, n)
        with self.assertRaises(ConnectionError):
            self.respond(raw=struct.pack('>I', 96))      # a bare length of 96 with nothing after it is not an old agent either

    def test_cut_short_too_long_and_not_admitted(self):
        m1 = IK['message_1']
        with self.assertRaises(t.TunnelError) as cm:
            self.respond(raw=struct.pack('>I', 1 << 20))
        self.assertNotIsInstance(cm.exception, t.HandshakeFailed, 'a frame too long is not an old agent')
        with self.assertRaises(ConnectionError):
            self.respond(raw=struct.pack('>I', len(m1)) + m1[:-10])    # the stream ends inside the frame: an error, not a wait
        with self.assertRaises(t.TunnelError) as cm:
            self.respond(m1, admit=lambda k: False)
        self.assertNotIsInstance(cm.exception, t.HandshakeFailed, 'a key not admitted is counted as an unknown key instead')

    def test_an_answer_changed_cut_short_or_too_long_is_refused_by_the_initiator(self):
        def finish(reply=None, raw=b''):
            w = Wire(reply, raw=raw) if reply is not None else Wire(raw=raw)
            return t.initiate(w, IK['initiator_static'], t.public_of(IK['responder_static']), IK['initiator_payload'],
                              ephemeral=IK['initiator_ephemeral'], kem_seed=IK['kem_seed'])
        m2 = IK['message_2']
        for at in (40, 32 + 1583, len(m2) - 1):              # in the sealed ciphertext, its tag, the payload's tag
            changed = bytearray(m2)
            changed[at] ^= 1
            with self.assertRaises(t.TunnelError):
                finish(bytes(changed))
        with self.assertRaises(t.TunnelError):
            finish(m2[:t.ANSWER_LEAST - 1])
        with self.assertRaises(t.TunnelError):
            finish(m2 + bytes(t.MAX_HANDSHAKE_PAYLOAD + 1))
        with self.assertRaises(ConnectionError):
            finish(raw=struct.pack('>I', len(m2)) + m2[:100])


class ReceiverRecords(test_agent_receiver.Base):
    """The receiver records the tunnel each session used, and a failed handshake as one an old agent makes."""

    def raw(self, body: bytes):
        sock = socket.create_connection(('127.0.0.1', self.port), timeout=10)
        self.addCleanup(sock.close)
        sock.sendall(struct.pack('>I', len(body)) + body)
        try:
            self.assertEqual(sock.recv(16), b'', 'hung up without an answer')
        except ConnectionResetError:
            pass

    def flushed(self, kind):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            self.r._flush_unknown()
            rows = self.events(kind)
            if rows:
                return rows
            time.sleep(0.05)
        self.fail(f'no {kind} event')

    def test_an_old_agents_classical_handshake_is_refused_and_recorded_with_its_address(self):
        a = test_agent_receiver.Agent(self, 'nas')
        for _ in range(2):
            self.raw(t.public_of(os.urandom(32)) + os.urandom(64))
        rows = self.flushed('old-tunnel')
        self.assertEqual(sum(c for _h, c, _d in rows), 2)
        host, _count, detail = rows[0]
        self.assertIsNone(host, 'no key said who it was')
        self.assertIn('from 127.0.0.1', detail)
        self.assertIn('before the post-quantum tunnel, which must be upgraded', detail)
        self.assertIn('over SSH meanwhile', detail)
        self.assertEqual(self.records(), [])
        self.assertIsNone(self.peer(a.fp), 'no session was opened')

    def test_a_handshake_that_does_not_open_is_recorded_as_a_wrong_key_or_an_old_agent(self):
        a = test_agent_receiver.Agent(self, 'nas')
        sock = socket.create_connection(('127.0.0.1', self.port), timeout=10)
        self.addCleanup(sock.close)
        with self.assertRaises((ConnectionError, t.TunnelError, OSError)):
            t.initiate(sock, t.x25519_of_seed(a.seed), t.public_of(os.urandom(32)))     # pinned another receiver key
        detail = self.flushed('handshake-failed')[0][2]
        self.assertIn('a wrong key, or an agent from before the post-quantum tunnel, which must be upgraded', detail)

    def test_a_first_message_shorter_than_an_old_agents_is_a_handshake_that_failed(self):
        test_agent_receiver.Agent(self, 'nas')
        self.raw(os.urandom(40))
        detail = self.flushed('handshake-failed')[0][2]
        self.assertIn('from 127.0.0.1', detail)
        self.assertEqual(self.events('old-tunnel'), [], 'never taken for an old agent')

    def test_a_session_records_the_post_quantum_tunnel_and_the_web_app_reads_it(self):
        a = test_agent_receiver.Agent(self, 'nas')
        self.conn.execute("UPDATE agents SET endpoint = '127.0.0.1:7843' WHERE host = 'nas'")
        a.open()
        a.hello()
        self.assertEqual(json.loads(self.peer(a.fp)['claims_json'])['tunnel'], 'Noise_IKhfs_25519+MLKEM1024_AESGCM_SHA256')
        p = agentwatch.peer(self.conn, 'nas')
        self.assertEqual((p['tunnel'], p['pq_tunnel'], p['needs_pq_tunnel']), (t.PROTOCOL_NAME.decode(), True, False))
        self.assertNotIn('agent-old-tunnel:nas', agentwatch.problems(self.conn))
        # the same agent as the receiver last heard it before the change: no tunnel recorded
        self.conn.execute('UPDATE agent_peers SET claims_json = :c', {'c': json.dumps({'version': '0.5.7', 'claims': {}})})
        self.raw(t.public_of(os.urandom(32)) + os.urandom(64))
        self.flushed('old-tunnel')
        p = agentwatch.peer(self.conn, 'nas')
        self.assertEqual((p['tunnel'], p['needs_pq_tunnel'], p['failed_handshakes']), (None, True, 1))
        title, detail = agentwatch.problems(self.conn)['agent-old-tunnel:nas'][2:4]
        self.assertIn('needs the post-quantum tunnel', title)
        self.assertIn('install the new agent image', detail)
        self.assertIn('1 handshake(s) from its address 127.0.0.1 failed', detail)
        self.assertIn('over SSH', detail)


class EnclaveVector(unittest.TestCase):
    """enclave.py's client side replays the vector the enclave's own code wrote."""

    def test_the_client_makes_message_1_and_ends_with_the_vectors_keys(self):
        self.assertEqual((enclave.NOISE_NAME, enclave.NOISE_PROLOGUE, enclave.PROTOCOL), (NX['protocol'], NX['prologue'], 4))
        hs = enclave._Handshake(NX['initiator_ephemeral'], NX['kem_seed'])
        self.assertEqual(hs.first, NX['message_1'])
        self.assertEqual(len(NX['message_1']), 32 + 1568)
        static, send, recv = hs.finish(NX['message_2'])
        self.assertEqual(static, t.public_of(NX['responder_static']), 'the enclave proved its static key')
        self.assertEqual((send, recv), (NX['initiator_to_responder_key'], NX['responder_to_initiator_key']))
        self.assertEqual(hs.noise.h, NX['handshake_hash'])
        self.assertEqual(seal(send, NX['initiator_frame_plain']), NX['initiator_frame'])
        self.assertEqual(AESGCM(recv).decrypt(bytes(12), NX['responder_frame'], None), NX['responder_frame_plain'])

    def test_an_answer_that_was_changed_cut_or_padded_is_refused(self):
        m2 = NX['message_2']
        for at in (5, 40, 32 + 1584 + 10, len(m2) - 1):
            changed = bytearray(m2)
            changed[at] ^= 1
            with self.assertRaises((InvalidTag, ValueError)):
                enclave._Handshake(NX['initiator_ephemeral'], NX['kem_seed']).finish(bytes(changed))
        for wrong in (m2[:-1], m2 + b'\0', m2[:96]):
            with self.assertRaises(ValueError):
                enclave._Handshake(NX['initiator_ephemeral'], NX['kem_seed']).finish(wrong)
        other = enclave._Handshake(NX['initiator_ephemeral'], bytes(64))       # another ML-KEM key: the ciphertext was not for it
        with self.assertRaises((InvalidTag, ValueError)):
            other.finish(m2)


class OldEnclave(unittest.TestCase):
    """An enclave image from before the channel (protocol 3): it read a 32-byte first frame, so it hangs up on this one."""

    def test_an_enclave_that_hangs_up_on_the_handshake_is_named_as_an_old_image(self):
        tmp = Path(os.environ.get('TMPDIR', '/tmp')) / f'sfpq-{os.getpid()}-{time.monotonic_ns()}'
        tmp.mkdir()
        self.addCleanup(shutil.rmtree, tmp, True)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(tmp / 'old.sock'))
        listener.listen(2)
        self.addCleanup(listener.close)
        sizes = []

        def old_enclave():
            conn, _ = listener.accept()
            sizes.append(struct.unpack('>I', conn.recv(4))[0])       # read_frame(conn, 32, 32): the length is out of range
            conn.close()
        th = threading.Thread(target=old_enclave, daemon=True)
        th.start()
        with self.assertRaises(enclave.EnclaveError) as cm:
            enclave.Enclave(f'unix:{tmp}/old.sock', timeout=5).status()
        th.join(5)
        self.assertEqual(sizes, [32 + 1568])
        self.assertEqual(cm.exception.code, 'old-image')          # its own kind (pm-upgrade-4), which the inventory and the starter test for
        self.assertIn('this enclave image predates the post-quantum channel: rebuild the image (docs/operations.md, Key enclave)', str(cm.exception))

    def test_an_enclave_that_says_protocol_3_is_refused(self):
        with mock.patch.object(enclave.Enclave, 'request', return_value={'ok': True, 'protocol': 3}):
            with self.assertRaises(enclave.EnclaveError) as cm:
                enclave.Enclave('unix:/nonexistent').status()
        self.assertIn('predates the post-quantum channel', str(cm.exception))


@unittest.skipUnless(shutil.which('cargo'), 'needs cargo to build the enclave (CI builds it)')
class EnclaveLive(unittest.TestCase):
    """The real enclave program on a socket file, against enclave.py: the live handshake, and what it refuses."""

    def setUp(self):
        import subprocess
        from test_enclave import build
        self.tmp = Path(os.environ.get('TMPDIR', '/tmp')) / f'sfpqe-{os.getpid()}-{time.monotonic_ns()}'
        self.tmp.mkdir()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = mock.patch.dict(os.environ, {'XDG_RUNTIME_DIR': str(self.tmp), 'STORAGEFORGE_ENCLAVE_RUN_DIR': str(self.tmp)})
        env.start()
        self.addCleanup(env.stop)
        self.path = self.tmp / 'enclave.sock'
        self.proc = subprocess.Popen([str(build()), '--unix', str(self.path)], stderr=subprocess.DEVNULL)
        self.addCleanup(self.proc.wait)
        self.addCleanup(self.proc.kill)                  # the process this test started
        self.address = f'unix:{self.path}'
        for _ in range(200):
            if self.path.exists():
                break
            time.sleep(0.02)

    def bare(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(8)
        s.connect(str(self.path))
        self.addCleanup(s.close)
        return s

    def gone(self, s):
        try:
            return s.recv(16) == b''
        except ConnectionResetError:
            return True

    def test_the_live_channel_is_the_post_quantum_one(self):
        st = enclave.Enclave(self.address, timeout=8).status()
        self.assertEqual((st['protocol'], st['channel']['noise']), (4, 'Noise_NXhfs_25519+MLKEM1024_AESGCM_SHA256'))
        self.assertEqual(base64.b64decode(st['channel']['key']), enclave.pinned(self.address), 'pinned at first contact, as before')
        self.assertEqual(st['channel']['handshakes'], 1)

    def test_a_tampered_kem_key_an_old_client_and_cut_frames_are_refused_and_counted(self):
        hs = enclave._Handshake()
        tries = [
            hs.first[:32] + bad_kem_key(hs.first[32:]),      # a coefficient of q or more
            os.urandom(32),                                   # the first frame of a client from before the channel
            hs.first[:-1],                                    # one byte short
            hs.first + b'\0',                                 # one byte over
        ]
        for frame in tries:
            s = self.bare()
            s.sendall(struct.pack('>I', len(frame)) + frame)
            self.assertTrue(self.gone(s), 'it hangs up without a word')
        st = enclave.Enclave(self.address, timeout=8).status()
        self.assertEqual((st['bad_requests'], st['channel']['handshakes']), (4, 1), 'each counted; only the status asked here got through')

    def test_a_changed_kem_key_that_is_still_valid_gives_an_answer_the_client_cannot_open(self):
        hs = enclave._Handshake()
        changed = bytearray(hs.first)
        changed[-1] ^= 0x80                               # in rho: still a valid key, and it went into h on the enclave's side only
        s = self.bare()
        s.sendall(struct.pack('>I', len(changed)) + bytes(changed))
        size = struct.unpack('>I', s.recv(4))[0]
        reply = b''
        while len(reply) < size:
            reply += s.recv(size - len(reply))
        self.assertEqual(size, enclave.ANSWER)
        with self.assertRaises((InvalidTag, ValueError)):
            hs.finish(reply)


class AgentLine(test_agent_trust.Base):
    """Keys → Agents: an agent last heard over the classical tunnel says so on its line, and that the host goes over SSH meanwhile."""

    def setUp(self):
        super().setUp()
        vault.Vault(self.db, self.conn, test_agent_trust.SECRET).init()
        users.create(self.conn, 'viewer', test_agent_trust.PW, 'viewer')
        self.web = server.create_app(server.App(self.db), 's' * 48)
        self.enroll()

    def client(self, name):
        c = self.web.test_client()
        self.assertEqual(sign_in(c, name).status_code, 200)
        return c

    def test_the_agent_list_names_an_agent_that_predates_the_post_quantum_tunnel(self):
        self.peer('SHA256:nas', claims={'version': '0.5.7', 'claims': {}})
        got = self.client('viewer').get('/api/agents')
        self.assertEqual(got.status_code, 200, got.get_json())
        why = got.get_json()['old_tunnels']['nas']
        self.assertIn('needs the post-quantum tunnel: install the new agent image', why)
        self.conn.execute('UPDATE agent_peers SET claims_json = :c', {'c': json.dumps({'claims': {}, 'tunnel': t.PROTOCOL_NAME.decode()})})
        self.assertEqual(self.client('viewer').get('/api/agents').get_json()['old_tunnels'], {})

    def test_the_page_shows_it_on_the_agents_line(self):
        # the API sends the finished sentence (fixnoise: what becomes of the host meanwhile depends on its mode), and the page shows it
        why = agentwatch.NEEDS_PQ + ' (its last session used the classical tunnel); the host is reached over SSH meanwhile'
        listing = {'body': {'agents': [test_wave_agent.agent('nas', 'running'), test_wave_agent.agent('web', 'running')], 'plugins': [],
                            'old_tunnels': {'nas': why}}}
        got = test_wave_agent.run_page(self, "await loadAgents();", {'GET /api/agents': listing})
        nas = got['text'].split('web · running')[0]
        self.assertIn(why, nas)
        self.assertNotIn('post-quantum', got['text'].split('web · running')[1])


if __name__ == '__main__':
    unittest.main()
