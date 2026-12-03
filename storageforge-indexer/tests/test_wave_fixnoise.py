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
import hashlib
import hmac
import os
import socket
import struct
import threading
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey, MLKEM1024PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from storageforge_index import agentreceiver, agenttunnel, agentwatch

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


if __name__ == '__main__':
    unittest.main()
