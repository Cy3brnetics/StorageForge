"""The fixnoise package: the tunnel's token order checked against the specifications themselves, the old-agent heuristic, and the agent's
hybrid batch signatures.

Conformance. tests/test_wave_pqnoise.py replays the vectors with agenttunnel.py, but agenttunnel.py and the Rust code that wrote the
vectors came from one brief, so a misreading they share passes there. Reference below is written from the specifications instead, with
nothing taken from either implementation:

- The Noise Protocol Framework, revision 34 (2018-07-11): its processing rules (CipherState, SymmetricState, HandshakeState and the
  tokens), its interactive handshake patterns (IK and NX), its HKDF over HMAC-SHA256, and the AESGCM cipher functions' nonce.
- The Noise HFS extension, revision 1 (2018-11-17):
  - section 4: `e1` makes a KEM key pair and sends its public key "as if it was a static DH public key (i.e. using EncryptAndHash()
    if a key is available)"; `ekem1` encapsulates to the received KEM key, sends the ciphertext the same way, and both sides then call
    MixKey(kem_output).
  - section 5: the hfs modifier "adds an e1 token directly following the first occurrence of e, unless there is a DH operation in this
    same message, in which case the hfs token is placed directly after this DH (so that the public key will be encrypted)", and "an
    ekem1 token directly following the first occurrence of ee". Its table gives `-> e, es, e1, s, ss / <- e, ee, ekem1, se` for IKhfs
    and `-> e, e1 / <- e, ee, ekem1, s, es` for NXhfs.

The patterns here are derived from the base patterns by that rule and compared with the table, and the handshakes are then driven
token by token from the derived pattern. Python's cryptography cannot encapsulate with fixed randomness, so the vectors' second messages
are read (and every value they lead to checked), not written; the live checks against agenttunnel.py cover the writing side.
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import hashlib
import hmac
import json
import os
import shutil
import socket
import struct
import threading
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey, MLKEM1024PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from storageforge_index import agentreceiver, agenttunnel, agentwatch, cryptoinventory, pqsign, sfagent, vault

import test_agent
import test_agent_receiver
import test_agent_trust
import test_wave_agent

ROOT = Path(__file__).resolve().parents[1]
DHLEN, HASHLEN, TAGLEN = 32, 32, 16
KEMPUBLICKEYLEN, KEMCIPHERTEXTLEN = 1568, 1568          # ML-KEM-1024 (FIPS 203, table 3)
DH_TOKENS = ('ee', 'es', 'se', 'ss')

# Noise revision 34's interactive patterns: the responder's pre-message, then the messages in turn, initiator first.
BASE = {
    'IK': {'pre_responder': ['s'], 'messages': [['e', 'es', 's', 'ss'], ['e', 'ee', 'se']]},
    'NX': {'pre_responder': [], 'messages': [['e'], ['e', 'ee', 's', 'es']]},
}
# Noise HFS revision 1, section 5's table, as printed there.
HFS_TABLE = {
    'IK': [['e', 'es', 'e1', 's', 'ss'], ['e', 'ee', 'ekem1', 'se']],
    'NX': [['e', 'e1'], ['e', 'ee', 'ekem1', 's', 'es']],
}


def hfs(messages: list[list[str]]) -> list[list[str]]:
    """Noise HFS section 5's modifier: e1 after the first `e`, or after the first DH of that same message when it has one; ekem1 after
    the first `ee`."""
    out = [list(m) for m in messages]
    for m in out:
        if 'e' in m:
            dhs = [i for i, tok in enumerate(m) if tok in DH_TOKENS]
            m.insert((dhs[0] if dhs else m.index('e')) + 1, 'e1')
            break
    for m in out:
        if 'ee' in m:
            m.insert(m.index('ee') + 1, 'ekem1')
            break
    return out


def vector(path: Path) -> dict:
    return {k: bytes.fromhex(v) for k, v in (line.split(' ') for line in path.read_text().splitlines() if line and not line.startswith('#'))}


def x25519_public(secret: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(secret).public_key().public_bytes_raw()


def x25519(secret: bytes, public: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(secret).exchange(X25519PublicKey.from_public_bytes(public))


def hkdf2(ck: bytes, ikm: bytes) -> tuple[bytes, bytes]:
    """Noise's HKDF with two outputs, over HMAC-SHA256."""
    temp = hmac.new(ck, ikm, hashlib.sha256).digest()
    one = hmac.new(temp, b'\x01', hashlib.sha256).digest()
    return one, hmac.new(temp, one + b'\x02', hashlib.sha256).digest()


class CipherState:
    """Noise's CipherState. AESGCM's nonce is 32 bits of zeros and the 64-bit counter big-endian."""

    def __init__(self, k: bytes | None = None):
        self.k, self.n = k, 0

    def encrypt_with_ad(self, ad: bytes, plaintext: bytes) -> bytes:
        if self.k is None:
            return plaintext
        out = AESGCM(self.k).encrypt(b'\0' * 4 + self.n.to_bytes(8, 'big'), plaintext, ad)
        self.n += 1
        return out

    def decrypt_with_ad(self, ad: bytes, ciphertext: bytes) -> bytes:
        if self.k is None:
            return ciphertext
        out = AESGCM(self.k).decrypt(b'\0' * 4 + self.n.to_bytes(8, 'big'), ciphertext, ad)
        self.n += 1
        return out


class SymmetricState:
    """Noise's SymmetricState."""

    def __init__(self, protocol_name: bytes):
        self.h = protocol_name.ljust(HASHLEN, b'\0') if len(protocol_name) <= HASHLEN else hashlib.sha256(protocol_name).digest()
        self.ck = self.h
        self.cipher = CipherState()

    def mix_key(self, ikm: bytes):
        self.ck, k = hkdf2(self.ck, ikm)
        self.cipher = CipherState(k)

    def mix_hash(self, data: bytes):
        self.h = hashlib.sha256(self.h + data).digest()

    def has_key(self) -> bool:
        return self.cipher.k is not None

    def encrypt_and_hash(self, plaintext: bytes) -> bytes:
        out = self.cipher.encrypt_with_ad(self.h, plaintext)
        self.mix_hash(out)
        return out

    def decrypt_and_hash(self, ciphertext: bytes) -> bytes:
        out = self.cipher.decrypt_with_ad(self.h, ciphertext)
        self.mix_hash(ciphertext)
        return out

    def split(self) -> tuple[bytes, bytes]:
        return hkdf2(self.ck, b'')


class HandshakeState:
    """Noise's HandshakeState, with the HFS extension's KEM tokens (its section 4). Fixed ephemeral keys and KEM seeds come in from the vectors; the KEM's
    encapsulation randomness cannot be fixed with this library, so `ekem1` is only ever written live."""

    def __init__(self, pattern: str, initiator: bool, prologue: bytes, s: bytes | None = None, rs: bytes | None = None,
                 e: bytes | None = None, kem_seed: bytes | None = None):
        self.messages = hfs(BASE[pattern]['messages'])
        self.initiator, self.s, self.rs, self.e, self.kem_seed = initiator, s, rs, e, kem_seed
        self.re = self.re1 = self.e1 = None
        name = f'Noise_{pattern}hfs_25519+MLKEM1024_AESGCM_SHA256'.encode()
        self.ss = SymmetricState(name)
        self.ss.mix_hash(prologue)
        for tok in BASE[pattern]['pre_responder']:       # pre-messages are hashed initiator's first, then responder's
            assert tok == 's'
            self.ss.mix_hash(x25519_public(self.s) if not initiator else self.rs)
        self.turn = 0

    def _dh(self, tok: str) -> bytes:
        # in a DH token the first letter is the initiator's key and the second the responder's, whoever sends it
        mine, theirs = (tok[0], tok[1]) if self.initiator else (tok[1], tok[0])
        local = self.e if mine == 'e' else self.s
        remote = self.re if theirs == 'e' else self.rs
        return x25519(local, remote)

    def write_message(self, payload: bytes) -> bytes:
        out = b''
        for tok in self.messages[self.turn]:
            if tok == 'e':
                self.e = self.e or os.urandom(32)
                pub = x25519_public(self.e)
                out += pub
                self.ss.mix_hash(pub)
            elif tok == 's':
                out += self.ss.encrypt_and_hash(x25519_public(self.s))
            elif tok in DH_TOKENS:
                self.ss.mix_key(self._dh(tok))
            elif tok == 'e1':
                self.e1 = MLKEM1024PrivateKey.from_seed_bytes(self.kem_seed or os.urandom(64))
                out += self.ss.encrypt_and_hash(self.e1.public_key().public_bytes_raw())
            elif tok == 'ekem1':
                kem_output, ct = MLKEM1024PublicKey.from_public_bytes(self.re1).encapsulate()
                out += self.ss.encrypt_and_hash(ct)
                self.ss.mix_key(kem_output)
            else:
                raise AssertionError(tok)
        self.turn += 1
        return out + self.ss.encrypt_and_hash(payload)

    def read_message(self, message: bytes) -> bytes:
        at = 0

        def take(n: int) -> bytes:
            nonlocal at
            n += TAGLEN if self.ss.has_key() else 0
            assert at + n <= len(message), 'cut short'
            at += n
            return message[at - n:at]
        for tok in self.messages[self.turn]:
            if tok == 'e':
                self.re = message[at:at + DHLEN]
                at += DHLEN
                self.ss.mix_hash(self.re)
            elif tok == 's':
                self.rs = self.ss.decrypt_and_hash(take(DHLEN))
            elif tok in DH_TOKENS:
                self.ss.mix_key(self._dh(tok))
            elif tok == 'e1':
                self.re1 = self.ss.decrypt_and_hash(take(KEMPUBLICKEYLEN))
            elif tok == 'ekem1':
                ct = self.ss.decrypt_and_hash(take(KEMCIPHERTEXTLEN))
                self.ss.mix_key(self.e1.decapsulate(ct))
            else:
                raise AssertionError(tok)
        self.turn += 1
        return self.ss.decrypt_and_hash(message[at:])


IK = vector(ROOT / 'wire/src/noise_ikhfs_vector.txt')
NX = vector(ROOT / 'enclave/src/noise_nxhfs_vector.txt')


class HfsPatterns(unittest.TestCase):
    """The modifier rule, applied to the base patterns, gives the HFS spec's own table."""

    def test_the_rule_gives_the_table(self):
        for name in ('IK', 'NX'):
            self.assertEqual(hfs(BASE[name]['messages']), HFS_TABLE[name], name)

    def test_e1_is_sealed_in_ik_and_in_clear_in_nx(self):
        """IK's first message has a DH, so the KEM key goes after it, under a key; NX's has none, so it goes in clear."""
        self.assertLess(HFS_TABLE['IK'][0].index('es'), HFS_TABLE['IK'][0].index('e1'))
        self.assertEqual(HFS_TABLE['NX'][0], ['e', 'e1'])


class IKhfsVector(unittest.TestCase):
    """wire/src/noise_ikhfs_vector.txt, replayed by the reference."""

    def initiator(self):
        return HandshakeState('IK', True, IK['prologue'], s=IK['initiator_static'], rs=x25519_public(IK['responder_static']),
                              e=IK['initiator_ephemeral'], kem_seed=IK['kem_seed'])

    def test_the_name_and_prologue(self):
        self.assertEqual(IK['protocol'], b'Noise_IKhfs_25519+MLKEM1024_AESGCM_SHA256')
        self.assertEqual(IK['prologue'], b'storageforge-agent-tunnel-v2')

    def test_the_initiators_first_message_is_the_vectors_byte_for_byte(self):
        hs = self.initiator()
        m1 = hs.write_message(IK['initiator_payload'])
        self.assertEqual(len(m1), DHLEN + KEMPUBLICKEYLEN + TAGLEN + DHLEN + TAGLEN + len(IK['initiator_payload']) + TAGLEN)
        self.assertEqual(m1, IK['message_1'])

    def test_the_answer_gives_the_vectors_payload_hash_keys_and_frames(self):
        hs = self.initiator()
        hs.write_message(IK['initiator_payload'])
        self.assertEqual(hs.read_message(IK['message_2']), IK['responder_payload'])
        self.assertEqual(hs.ss.h, IK['handshake_hash'])
        one, two = hs.ss.split()
        self.assertEqual((one, two), (IK['initiator_to_responder_key'], IK['responder_to_initiator_key']))
        self.assertEqual(AESGCM(one).encrypt(bytes(12), IK['initiator_frame_plain'], b''), IK['initiator_frame'])
        self.assertEqual(AESGCM(two).decrypt(bytes(12), IK['responder_frame'], b''), IK['responder_frame_plain'])

    def test_the_responder_reads_the_vectors_first_message(self):
        hs = HandshakeState('IK', False, IK['prologue'], s=IK['responder_static'])
        self.assertEqual(hs.read_message(IK['message_1']), IK['initiator_payload'])
        self.assertEqual(hs.rs, x25519_public(IK['initiator_static']))
        self.assertEqual(hs.re1, MLKEM1024PrivateKey.from_seed_bytes(IK['kem_seed']).public_key().public_bytes_raw())


class NXhfsVector(unittest.TestCase):
    """enclave/src/noise_nxhfs_vector.txt, replayed by the reference."""

    def test_the_first_message_and_the_answer(self):
        self.assertEqual(NX['protocol'], b'Noise_NXhfs_25519+MLKEM1024_AESGCM_SHA256')
        hs = HandshakeState('NX', True, NX['prologue'], e=NX['initiator_ephemeral'], kem_seed=NX['kem_seed'])
        m1 = hs.write_message(b'')
        self.assertEqual(len(m1), DHLEN + KEMPUBLICKEYLEN)
        self.assertEqual(m1, NX['message_1'])
        self.assertEqual(hs.read_message(NX['message_2']), b'')
        self.assertEqual(hs.rs, x25519_public(NX['responder_static']))
        self.assertEqual(hs.ss.h, NX['handshake_hash'])
        one, two = hs.ss.split()
        self.assertEqual((one, two), (NX['initiator_to_responder_key'], NX['responder_to_initiator_key']))
        self.assertEqual(AESGCM(one).encrypt(bytes(12), NX['initiator_frame_plain'], b''), NX['initiator_frame'])
        self.assertEqual(AESGCM(two).decrypt(bytes(12), NX['responder_frame'], b''), NX['responder_frame_plain'])


class LiveAgainstAgenttunnel(unittest.TestCase):
    """The reference and agenttunnel.py meet live on a socket pair, each in each role, with fresh randomness."""

    def test_the_reference_initiator_and_the_receivers_responder(self):
        agent, receiver = os.urandom(32), os.urandom(32)
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.settimeout(10)
        b.settimeout(10)
        got = {}

        def serve():
            try:
                got['session'], got['payload'] = agenttunnel.respond(b, receiver, lambda k: k == x25519_public(agent), lambda k, p: b'welcome')
            except Exception as exc:         # handed to the test below
                got['error'] = exc
        th = threading.Thread(target=serve)
        th.start()
        hs = HandshakeState('IK', True, agenttunnel.PROLOGUE, s=agent, rs=x25519_public(receiver))
        m1 = hs.write_message(b'hello')
        a.sendall(struct.pack('>I', len(m1)) + m1)
        n = struct.unpack('>I', agenttunnel.read_exact(a, 4))[0]
        self.assertEqual(hs.read_message(agenttunnel.read_exact(a, n)), b'welcome')
        th.join(10)
        self.assertNotIn('error', got)
        self.assertEqual((got['payload'], got['session'].hash), (b'hello', hs.ss.h))
        one, _two = hs.ss.split()
        self.assertEqual(got['session'].recv.open(AESGCM(one).encrypt(bytes(12), b'frame', b'')), b'frame')

    def test_the_agent_side_initiator_and_the_reference_responder(self):
        agent, receiver = os.urandom(32), os.urandom(32)
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.settimeout(10)
        b.settimeout(10)
        got = {}

        def serve():
            try:
                n = struct.unpack('>I', agenttunnel.read_exact(b, 4))[0]
                hs = HandshakeState('IK', False, agenttunnel.PROLOGUE, s=receiver)
                got['payload'] = hs.read_message(agenttunnel.read_exact(b, n))
                got['rs'] = hs.rs
                m2 = hs.write_message(b'welcome')
                b.sendall(struct.pack('>I', len(m2)) + m2)
                got['hash'] = hs.ss.h
            finally:
                b.shutdown(socket.SHUT_WR)       # an error here ends the initiator's wait instead of hanging it
        th = threading.Thread(target=serve)
        th.start()
        session, welcome = agenttunnel.initiate(a, agent, x25519_public(receiver), b'hello')
        th.join(10)
        self.assertEqual((welcome, got['payload'], got['rs'], got['hash']), (b'welcome', b'hello', x25519_public(agent), session.hash))


class OldTunnelMeanwhile(test_agent_trust.Base):
    """noise-2: what the page and the notification say becomes of a host while the receiver refuses its old agent. A host with SSH
    is reached over SSH; a monitoring-only host has nothing to fall back on, and is said to be heard from no more."""

    def old_agent(self, host, mode):
        if host != 'nas':
            self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port) VALUES (:h, '10.0.0.9', 22)", {'h': host})
        fp = self.enroll(host)
        self.conn.execute('UPDATE agents SET mode = :m WHERE host = :h', {'m': mode, 'h': host})
        self.peer(fp, host=host, claims={'version': '0.5.7', 'claims': {}})      # heard last before the post-quantum tunnel
        return fp

    def test_a_host_with_ssh_is_said_to_be_reached_over_ssh(self):
        self.old_agent('nas', 'ssh')
        why = agentwatch.old_tunnels(self.conn)['nas']
        self.assertIn('the host is reached over SSH meanwhile', why)
        kind, _h, _title, text, level = agentwatch.problems(self.conn)['agent-old-tunnel:nas']
        self.assertIn('scans, deploys and the console go over SSH', text)
        self.assertEqual(level, 'warn')
        self.assertIn('reached over SSH meanwhile', agentwatch.peer(self.conn, 'nas')['pq_tunnel_note'])

    def test_a_monitoring_only_host_is_said_to_be_heard_from_no_more(self):
        self.old_agent('mon', 'monitoring')
        why = agentwatch.old_tunnels(self.conn)['mon']
        self.assertNotIn('SSH meanwhile', why)
        self.assertIn('monitoring only: nothing is heard from this host until the new agent image is installed', why)
        _kind, _h, title, text, level = agentwatch.problems(self.conn)['agent-old-tunnel:mon']
        self.assertIn('is not monitored', title)
        self.assertNotIn('go over SSH', text)
        self.assertIn('no SSH scan or deploy access to fall back on', text)
        self.assertEqual(level, 'crit', 'nothing else watches this host')
        note = agentwatch.peer(self.conn, 'mon')['pq_tunnel_note']
        self.assertIn('nothing is heard from this host', note)
        self.assertNotIn('over SSH', note)

    def test_the_page_says_it_on_the_agents_line_and_its_panel(self):
        self.old_agent('mon', 'monitoring')
        why = agentwatch.old_tunnels(self.conn)['mon']
        listing = {'body': {'agents': [test_wave_agent.agent('mon', 'running', mode='monitoring')], 'plugins': [], 'old_tunnels': {'mon': why}}}
        got = test_wave_agent.run_page(self, "await loadAgents();", {'GET /api/agents': listing})
        self.assertIn('nothing is heard from this host until the new agent image is installed', got['text'])
        self.assertNotIn('reached over SSH meanwhile', got['text'])

    def test_the_agents_panel_shows_the_note_the_api_made(self):
        self.old_agent('mon', 'monitoring')
        peer = agentwatch.peer(self.conn, 'mon')
        data = {'host': 'mon', 'label': agentwatch.LABEL, 'records': [], 'actions': [], 'peer': peer | {'last_seen': 1795000000}}
        script = "await loadAgents(); await T.click(T.hostButtons('mon').find((b) => b.textContent === 'Load recent records'));"
        got = test_wave_agent.run_page(self, script, {'GET /api/agents': test_wave_agent.listing(test_wave_agent.agent('mon', 'running', mode='monitoring')),
                                                      'GET /api/agents/mon/records': {'body': data}})
        self.assertIn('nothing is heard from this host until the new agent image is installed', got['text'])
        self.assertNotIn('reached over SSH meanwhile', got['text'])

    def test_a_handshake_from_no_known_host_names_both_cases(self):
        """The receiver cannot tell whose handshake failed, so its event names what happens to either kind of host."""
        for kind in ('old-tunnel', 'handshake-failed'):
            detail = agentreceiver.FAILED_DETAIL[kind].format(n=1, address='192.0.2.7')
            self.assertIn('A host with SSH access is reached over SSH meanwhile', detail)
            self.assertIn('a monitoring-only host is not heard from at all', detail)


# ── the agent's batches, signed with both of its keys (sig-4, downgrade-9) ──────────────────────────────────────────────────────────
BATCH_VECTOR = ROOT / 'agent' / 'src' / 'batchsig_vector.txt'


def mldsa_key(seed: bytes | None = None):
    return mldsa.MLDSA87PrivateKey.from_seed_bytes(seed or os.urandom(32))


def raw(key) -> bytes:
    return key.public_key().public_bytes_raw()


class BatchVector(unittest.TestCase):
    """A batch signed by the agent's own code (agent/src/batchsig.rs, fixed keys and fixed randomness), checked here by the receiver's
    check and by pqsign: the two languages agree on the key a seed makes, on M' and on the block."""

    def setUp(self):
        self.v = vector(BATCH_VECTOR)
        self.ed = ed25519.Ed25519PrivateKey.from_private_bytes(self.v['ed25519_seed']).public_key().public_bytes_raw()
        self.pq = raw(mldsa_key(self.v['mldsa87_seed']))
        self.text = self.v['signature'].decode()

    def test_the_seed_gives_the_same_key_in_both_languages(self):
        self.assertEqual(self.pq, self.v['mldsa87_public'], "FIPS 204's KeyGen_internal from the same 32 bytes")

    def test_the_receiver_takes_it_with_both_keys_pinned(self):
        self.assertIsNone(agenttunnel.check_batch(self.ed, self.pq, self.v['body'], self.text))
        self.assertEqual(self.text.count(pqsign.BEGIN), 1)
        self.assertLessEqual(len(self.text), agenttunnel.MAX_BATCH_SIGNATURE)
        signers = (f'agent namespaces="{agenttunnel.NS_BATCH}" ssh-ed25519 {base64.b64encode(agenttunnel._s(b"ssh-ed25519") + agenttunnel._s(self.ed)).decode()}\n'
                   + pqsign.signer_line('agent', agenttunnel.NS_BATCH, self.pq) + '\n')
        self.assertEqual(pqsign.verify(self.v['body'], self.text, signers, agenttunnel.NS_BATCH), 'agent', 'and by pqsign with ssh-keygen')

    def test_each_half_is_checked(self):
        def kind(pq, body, text):
            with self.assertRaises(agenttunnel.BatchRefused) as cm:
                agenttunnel.check_batch(self.ed, pq, body, text)
            return cm.exception.kind
        body, text = self.v['body'], self.text
        self.assertEqual(kind(self.pq, body + b' ', text), 'signature', 'other bytes: the SSH half fails first')
        self.assertEqual(kind(None, body, text), 'pq-unpinned', 'its key not pinned: never taken on Ed25519 alone')
        self.assertEqual(kind(raw(mldsa_key()), body, text), 'pq-signature', 'another ML-DSA-87 key pinned')
        ssh_only = text[:text.index(pqsign.SSH_END) + len(pqsign.SSH_END)] + '\n'
        self.assertEqual(kind(self.pq, body, ssh_only), 'pq-missing')
        ns, public, sig = pqsign.decode_block(pqsign.split(text).pq)
        flipped = ssh_only + pqsign.encode_block(ns, public, sig[:-1] + bytes([sig[-1] ^ 1]))
        self.assertEqual(kind(self.pq, body, flipped), 'pq-signature', 'a signature that does not verify')
        other_ns = ssh_only + pqsign.encode_block('storageforge-agentctl', public, sig)
        self.assertEqual(kind(self.pq, body, other_ns), 'pq-signature', 'made for another namespace')
        self.assertEqual(kind(self.pq, body, text + 'x' * agenttunnel.MAX_BATCH_SIGNATURE), 'signature', 'over 16 KiB')
        self.assertEqual(kind(self.pq, body, ssh_only + 'junk\n'), 'signature')
        # the text is exactly the SSH block and then one ML-DSA-87 block: nothing after it, and no second block
        self.assertEqual(kind(self.pq, body, text + 'junk\n'), 'signature', 'something after the ML-DSA-87 block')
        self.assertEqual(kind(self.pq, body, text + '\u00e9' * 100), 'signature', 'text after the block that is not even ASCII')
        self.assertEqual(kind(self.pq, body, text.rstrip('\n') + f'\n{pqsign.BEGIN}\nAAAA\n{pqsign.END}\n'), 'signature',
                         'a second ML-DSA-87 block, small enough to be under the cap')
        self.assertEqual(kind(self.pq, body, ssh_only + f'{pqsign.BEGIN}\nAAAA\n{pqsign.END}\n' + text[text.index(pqsign.BEGIN):]),
                         'signature', 'and one before the real one')
        self.assertEqual(kind(self.pq, body, text[:-1] + 'junk' + text[-1:]), 'signature', 'its END line not on a line of its own')
        self.assertIsNone(agenttunnel.check_batch(self.ed, self.pq, body, '\n' + text + '\n\n'), 'blank lines around it are not content')
        self.assertEqual(kind(b'', body, text), 'pq-signature', 'a pinned value that is no key matches nothing')


class ReceiverBatches(test_agent_receiver.Base):
    """The receiver takes an agent's batch only with both signatures by the keys pinned for it: until its ML-DSA-87 key is pinned it
    refuses them with retry, a batch without the pinned key's block is refused, and each refusal is counted and shown on its line."""

    def setUp(self):
        super().setUp()
        vault.Vault(self.db, self.conn, test_agent.SECRET).init()
        p = mock_env({'STORAGEFORGE_VAULT_SECRET': test_agent.SECRET.decode(), 'STORAGEFORGE_DATA_DIR': str(self.tmp / 'data')})
        p.start()
        self.addCleanup(p.stop)

    def pin(self, key, row=None):
        """What sfagent.apply does with the answer of an apply that names the agent's ML-DSA-87 key."""
        return sfagent.learn_mldsa(self.db, self.conn, 'nas', 'test', row or sfagent.get(self.conn, 'nas'), {'mldsa_public': pqsign.public_line(raw(key))})

    def wait_pins(self, check):
        deadline = time.monotonic() + 10
        while not check() and time.monotonic() < deadline:
            time.sleep(0.02)

    def count(self, kind):
        return sum(c for _h, c, _d in self.events(kind))

    def test_an_agent_whose_key_is_not_pinned_is_refused_with_retry_counted_and_taken_once_pinned(self):
        a = test_agent_receiver.Agent(self, 'nas', pin_mldsa=False)
        self.conn.execute("UPDATE agents SET endpoint = '10.0.0.1:7843' WHERE host = 'nas'")
        a.open()
        a.hello()
        body = a.body()
        for _ in range(3):
            got = a.send(body)
            self.assertEqual((got['op'], got.get('retry')), ('refused', True), got)      # refused before its counter is read, as over quota
            self.assertIn('not pinned yet', got['why'])
        self.assertEqual(self.records(), [], 'nothing taken on Ed25519 alone')
        self.assertEqual(self.count('pq-unpinned'), 1, 'the first of a session is recorded at once')
        b = agentwatch.batch_signatures(self.conn)['nas']
        self.assertEqual(b['state'], 'unpinned')
        self.assertIn('refuses its batches (1 refused in the last day)', b['note'])
        self.assertIn('SSH scans go on', b['note'])
        _kind, _h, title, text, level = agentwatch.problems(self.conn)['agent-batch-pq:nas']
        self.assertIn('refused for their post-quantum signature', title)
        self.assertEqual(level, 'warn')
        inv = {r['id']: r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn))}
        self.assertEqual(inv['agent-batch-signatures']['status'], 'hybrid')
        self.assertEqual(inv['agent-batch-signatures:nas']['status'], 'needs-action')
        # no ML-DSA-87 key in its controller signers: a storageforge-agentctl from before them, which no apply replaces
        self.assertTrue(b['old_agentctl'])
        self.assertIn('setup-again nas', inv['agent-batch-signatures:nas']['action'])
        # one that pinned the controller's twin reads ML-DSA-87: saving its Plugins pins the agent's key
        pqsign.record(self.conn, 'agent', 'nas', mode='required', public='ab' * 32, actor='test')
        self.assertFalse(agentwatch.batch_signatures(self.conn)['nas']['old_agentctl'])
        inv = {r['id']: r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn))}
        self.assertIn('Save its Plugins', inv['agent-batch-signatures:nas']['action'])
        self.assertIn('pins the ML-DSA-87 key', inv['agent-batch-signatures:nas']['action'])
        # an apply brings the key back: pinned, and the same batch, sent again, is taken
        self.assertEqual(self.pin(a.mldsa), {'mldsa': 'pinned-now'})
        self.wait_pins(lambda: self.r.pins.mldsa(agenttunnel.ed25519_to_x25519(a.pub)))
        self.assertEqual(a.send(body), {'op': 'ack', 'counter': 1})
        self.assertEqual(len(self.records()), 1)
        self.assertNotIn('nas', agentwatch.batch_signatures(self.conn))
        a.sock.close()
        deadline = time.monotonic() + 10
        while self.count('pq-unpinned') < 3 and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(self.count('pq-unpinned'), 3, 'the rest of the session counted when it ends')
        inv = {r['id']: r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn))}
        self.assertNotIn('agent-batch-signatures:nas', inv)
        self.assertIn('1 agent(s) with both keys pinned, 0 whose batches are refused now', inv['agent-batch-signatures']['detail'])

    def test_a_monitoring_only_host_with_its_key_unpinned_is_critical(self):
        test_agent_receiver.Agent(self, 'nas', pin_mldsa=False)
        self.conn.execute("UPDATE agents SET endpoint = '10.0.0.1:7843', mode = 'monitoring' WHERE host = 'nas'")
        _kind, _h, _title, text, level = agentwatch.problems(self.conn)['agent-batch-pq:nas']
        self.assertEqual(level, 'crit')
        self.assertIn('nothing is heard from it meanwhile', text)
        self.assertNotIn('SSH', text)

    def test_a_batch_without_the_pinned_keys_signature_is_refused_and_counted(self):
        a = test_agent_receiver.Agent(self, 'nas')
        a.open()
        a.hello()
        body = a.body()
        got = a.send(body, agenttunnel.sign_batch(a.key, body))
        self.assertEqual((got['op'], got.get('retry')), ('refused', None), 'the SSH signature alone: not sent again')
        self.assertIn('no ML-DSA-87 signature', got['why'])
        got = a.send(body, agenttunnel.sign_batch(a.key, body, mldsa_key()))
        self.assertIn('not among the signers', got['why'])
        self.assertEqual(self.records(), [])
        self.assertEqual(self.count('pq-signature'), 1)
        self.assertEqual(self.peer(a.fp)['malformed'], 0, 'counted as what it is, not as a malformed batch')
        self.assertEqual(a.send(body), {'op': 'ack', 'counter': 1}, 'the session goes on, and a batch with both is taken')
        self.assertEqual(agentwatch.batch_signatures(self.conn)['nas']['state'], 'refused')
        a.sock.close()
        deadline = time.monotonic() + 10
        while self.count('pq-signature') < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(self.count('pq-signature'), 2)

    def test_a_changed_key_is_held_until_an_admin_accepts_it(self):
        a = test_agent_receiver.Agent(self, 'nas')
        a.open()
        a.hello()
        new = mldsa_key()
        self.assertEqual(self.pin(a.mldsa), {'mldsa': 'pinned'}, 'the same key again changes nothing')
        self.assertEqual(self.pin(new), {'mldsa': 'changed'})
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual((row['mldsa_key'], row['mldsa_pending']), (a.mldsa_b64, pqsign.public_b64(raw(new))), 'the pinned key stays in force')
        body = a.body()
        got = a.send(body, agenttunnel.sign_batch(a.key, body, new))
        self.assertEqual(got['op'], 'refused', 'signed with the key that came back: refused until it is accepted')
        b = agentwatch.batch_signatures(self.conn)['nas']
        self.assertEqual(b['state'], 'changed')
        self.assertIn(pqsign.fingerprint(raw(new)), b['note'])
        self.conn.execute("UPDATE agents SET endpoint = '10.0.0.1:7843' WHERE host = 'nas'")
        self.assertIn('security-agent-mldsa:nas', agentwatch.problems(self.conn))
        self.assertEqual(sfagent.view(self.conn)[0]['mldsa_pending'], pqsign.fingerprint(raw(new)), 'the page shows its fingerprint, not the key')
        got = sfagent.accept_mldsa(self.db, 'nas', 'admin', expect=pqsign.fingerprint(raw(new)))
        self.assertEqual(got['mldsa_key'], pqsign.fingerprint(raw(new)))
        self.wait_pins(lambda: self.r.pins.mldsa(agenttunnel.ed25519_to_x25519(a.pub)) == raw(new))
        self.assertEqual(a.send(body, agenttunnel.sign_batch(a.key, body, new)), {'op': 'ack', 'counter': 1})
        self.assertEqual(a.send(a.body())['op'], 'refused', 'and the old key counts no more')
        with self.assertRaisesRegex(sfagent.AgentError, 'no other ML-DSA-87 key waiting'):
            sfagent.accept_mldsa(self.db, 'nas', 'admin', expect=pqsign.fingerprint(raw(new)))
        actions = self.conn.all("SELECT action, outcome FROM audit_log WHERE action LIKE 'agent.mldsa%' ORDER BY audit_id")
        self.assertEqual([tuple(r) for r in actions], [('agent.mldsa', 'denied'), ('agent.mldsa-accept', 'ok')])

    def test_what_comes_back_as_a_key_and_is_not_one_is_never_pinned(self):
        test_agent_receiver.Agent(self, 'nas', pin_mldsa=False)
        row = sfagent.get(self.conn, 'nas')
        for bad in ('mldsa87 AAAA', 'ssh-ed25519 AAAA', 7, 'mldsa87 ' + 'A' * 5000):
            got = sfagent.learn_mldsa(self.db, self.conn, 'nas', 'test', row, {'mldsa_public': bad})
            self.assertEqual(got['mldsa'], 'refused', bad)
            self.assertIn('nothing was pinned', got['warning'])
        got = sfagent.learn_mldsa(self.db, self.conn, 'nas', 'test', row, {'mldsa_public': None})
        self.assertEqual(got['mldsa'], 'none', 'an agent that has not made it yet: its storageforge-agentctl says so with a null')
        self.assertIn('save its Plugins again', got['warning'])
        self.assertIsNone(sfagent.get(self.conn, 'nas')['mldsa_key'])
        with self.assertRaisesRegex(sfagent.AgentError, 'not one'):
            sfagent.mldsa_of({'mldsa_public': 'mldsa87 AAAA'})


class ReceiverUpgrade(unittest.TestCase):
    """The receiver reads agents.mldsa_key from migration 086 on. On PostgreSQL it runs as its own role, which reads only the columns of
    agents it was granted: a role granted before 086 is given the new column by the migration, and a role that still lacks a column it
    reads stops the receiver at start with the grant named, rather than a traceback."""

    def setUp(self):
        import tempfile
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    @staticmethod
    def before_086():
        """The receiver's column list as it was before 086: grants() and SQLite's authorizer both read it."""
        from unittest import mock
        cols = tuple(c for c in agentreceiver.READ_COLUMNS['agents'] if c != 'mldsa_key')
        return mock.patch.dict(agentreceiver.READ_COLUMNS, {'agents': cols})

    def role(self, db, grant: bool = True):
        """A new PostgreSQL role for the receiver, given what grants() prints when `grant`: (its name, a Database that connects as it)."""
        import uuid
        from storageforge_index.db import Database
        name, password = 'sf_recv_' + uuid.uuid4().hex[:8], uuid.uuid4().hex
        admin = db.connect()
        try:
            admin.raw.execute(f"CREATE ROLE {name} LOGIN PASSWORD '{password}'")
            self.addCleanup(test_agent_receiver._drop_role, db, name)
            for g in agentreceiver.grants(name) if grant else ():
                admin.raw.execute(g)
        finally:
            admin.close()
        return name, Database(f'postgresql://{name}:{password}@' + db.url.split('://', 1)[1].split('@', 1)[1])

    def test_a_role_without_a_column_it_reads_stops_it_with_the_grant_named(self):
        import dbfactory
        db = dbfactory.make(self, self.tmp / 'index.db')
        conn = db.connect()
        db.migrate(conn)
        conn.close()
        lines = []
        with self.before_086():
            receiver_db = db if db.dialect == 'sqlite' else self.role(db)[1]
            r = agentreceiver.Receiver(receiver_db, os.urandom(32), log=lines.append)
            with self.assertRaises(SystemExit) as cm:
                r.serve_forever()
        self.assertIn('agentreceiver grant ROLE', str(cm.exception))
        self.assertIn('run again after an upgrade', str(cm.exception))
        self.assertTrue(any('grant ROLE' in line for line in lines), 'and in its log')

    def test_the_upgrade_grants_the_new_column_to_a_role_granted_before_it(self):
        import dbfactory
        from unittest import mock
        from storageforge_index import db as dbmodule
        db = dbfactory.make(self, self.tmp / 'old.db', empty=True)
        if db.dialect == 'sqlite':
            self.skipTest('SQLite has no roles: its authorizer reads the column list from the code, so an upgrade needs no grant')
        old = self.tmp / 'migrations'
        (old / 'postgres').mkdir(parents=True)
        for f in (dbmodule.MIGRATIONS / 'postgres').glob('*.sql'):
            if int(f.name.split('_')[0]) < 86:
                shutil.copy(f, old / 'postgres' / f.name)
        conn = db.connect()
        try:
            with mock.patch.object(dbmodule, 'MIGRATIONS', old):
                db.migrate(conn)
            with self.before_086():
                receiver, receiver_db = self.role(db)
            stranger, _ = self.role(db, grant=False)
            self.assertIn('086_agent_mldsa.sql', db.migrate(conn), 'the upgrade itself')
            granted = "SELECT has_column_privilege(%s, 'agents', 'mldsa_key', 'SELECT')"
            self.assertTrue(conn.raw.execute(granted, (receiver,)).fetchone()[0])
            self.assertFalse(conn.raw.execute(granted, (stranger,)).fetchone()[0], 'a role that could not read the keys gets nothing')
        finally:
            conn.close()
        agentreceiver.Pins(receiver_db).refresh(force=True)


def mock_env(values):
    from unittest import mock
    return mock.patch.dict(os.environ, values)


class AcceptRoute(test_agent_trust.Routes):
    """POST /api/agents/<host>/mldsa/accept: keys.manage, a fresh password and agent.privilege, like a receiver key that changed."""

    def test_only_an_admin_accepts_another_key(self):
        new = pqsign.public_b64(raw(mldsa_key()))
        self.conn.execute('UPDATE agents SET mldsa_key = :k, mldsa_pending = :p WHERE host = \'nas\'', {'k': pqsign.public_b64(raw(mldsa_key())), 'p': new})
        self.assertEqual(self.client('viewer').post('/api/agents/nas/mldsa/accept', json={}).status_code, 403)
        got = self.client('keeper').post('/api/agents/nas/mldsa/accept', json={'expect': pqsign.fingerprint(base64.b64decode(new))})
        self.assertEqual((got.status_code, got.get_json()['code']), (403, 'privilege'))
        root = self.client('root')
        with root.session_transaction() as s:
            s['auth_at'] = 0
        shown = pqsign.fingerprint(base64.b64decode(new))
        self.assertTrue(root.post('/api/agents/nas/mldsa/accept', json={'expect': shown}).get_json().get('reauth'))
        self.assertEqual(sfagent.get(self.conn, 'nas')['mldsa_pending'], new, 'nothing changed yet')
        got = self.client('root').post('/api/agents/nas/mldsa/accept', json={'expect': shown})
        self.assertEqual(got.status_code, 200, got.get_json())
        self.assertEqual((sfagent.get(self.conn, 'nas')['mldsa_key'], sfagent.get(self.conn, 'nas')['mldsa_pending']), (new, None))
        self.assertEqual(self.client('root').post('/api/agents/nas/mldsa/accept', json={'expect': shown}).status_code, 409, 'nothing waiting')
        listing = self.client('viewer').get('/api/agents').get_json()
        self.assertEqual(listing['batch_signatures'], {})
        self.assertEqual(listing['agents'][0]['mldsa_key'], pqsign.fingerprint(base64.b64decode(new)))


class BatchPage(unittest.TestCase):
    """The agent's line says why its batches are refused, and offers an admin the new key."""

    def test_the_note_and_the_button(self):
        a = test_wave_agent.agent('nas', 'running', mldsa_key='SHA256:old', mldsa_pending='SHA256:new')
        note = {'state': 'changed', 'note': 'it came back with another ML-DSA-87 key (SHA256:new) than the pinned one (SHA256:old)'}
        routes = {'GET /api/agents': {'body': {'agents': [a], 'plugins': [], 'batch_signatures': {'nas': note}}},
                  'POST /api/agents/nas/mldsa/accept': {'body': {'host': 'nas', 'mldsa_key': 'SHA256:new'}}}
        script = "await loadAgents(); return T.hostButtons('nas').map((b) => b.textContent);"
        keeper = test_wave_agent.run_page(self, script, routes)
        self.assertIn('another ML-DSA-87 key (SHA256:new)', keeper['text'])
        self.assertIn('ML-DSA-87 SHA256:old', keeper['text'])
        self.assertNotIn('Accept new ML-DSA-87 key', keeper['result'], 'it takes agent.privilege')
        script = "await loadAgents(); await T.click(T.hostButtons('nas').find((b) => b.textContent === 'Accept new ML-DSA-87 key'));"
        admin = test_wave_agent.run_page(self, script, routes, perms=('keys.view', 'keys.manage', 'agent.privilege'))
        self.assertIsNone(admin.get('error'), admin.get('error'))
        posts = [r for r in admin['requests'] if r['method'] == 'POST']
        self.assertEqual([r['path'] for r in posts], ['/api/agents/nas/mldsa/accept'])
        self.assertEqual(posts[0]['body'], {'expect': 'SHA256:new'}, 'bound to the key the dialog showed')


@unittest.skipUnless(shutil.which('cargo'), 'needs cargo to build the agent (CI builds it)')
class RealPinning(test_agent.Base):
    """Through the real storageforge-agentctl and agent: the ML-DSA-87 key the agent made is pinned at enrollment with its Ed25519 key,
    an agent enrolled before it had one gets it pinned by the next apply, and a key that came back changed is held."""

    def test_enroll_pins_both_an_apply_pins_a_missing_one_and_holds_a_changed_one(self):
        self.install()
        public = self.host.root / 'var/lib/storageforge-agent/state/agent_key.pub'
        ed_line, pq_line = public.read_text().splitlines()
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual((row['public_key'], row['mldsa_key'], row['mldsa_pending']), (ed_line, pqsign.public_b64(pq_line), None))
        self.assertEqual(oct((self.host.root / 'var/lib/storageforge-agent/state/agent_key').stat().st_mode & 0o777), '0o600')
        # a controller that pinned no ML-DSA-87 key for it (an agent enrolled before it had one): the apply pins the one it reports
        self.conn.execute("UPDATE agents SET mldsa_key = NULL WHERE host = 'nas'")
        self.assertEqual(sfagent.apply(self.db, 'nas', [], actor='test')['mldsa'], 'pinned-now')
        self.assertEqual(sfagent.get(self.conn, 'nas')['mldsa_key'], pqsign.public_b64(pq_line))
        # one that pinned another key: the one the agent reports is held, the pinned one stays
        other = pqsign.public_b64(raw(mldsa_key()))
        self.conn.execute("UPDATE agents SET mldsa_key = :k WHERE host = 'nas'", {'k': other})
        self.assertEqual(sfagent.apply(self.db, 'nas', [], actor='test')['mldsa'], 'changed')
        row = sfagent.get(self.conn, 'nas')
        self.assertEqual((row['mldsa_key'], row['mldsa_pending']), (other, pqsign.public_b64(pq_line)))
        self.assertEqual(public.read_text().splitlines(), [ed_line, pq_line], 'the agent made its key once')
        self.assertIn(('agent.mldsa', 'denied'), self.audit(), 'held, and said so in the audit log')


if __name__ == '__main__':
    unittest.main()
