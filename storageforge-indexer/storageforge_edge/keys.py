"""The hybrid key SF Edge signs with: Ed25519 and ML-DSA-87 (FIPS 204), both always, as the owner's directive of 2026-12-03 asks.

A signature counts only when both halves verify against the pinned public key. A flaw found in the young lattice maths, or a quantum
computer that breaks Ed25519, opens nothing by itself.

    what each half signs, for data in a namespace:
        Ed25519    b"STORAGEFORGE-EDGE-ED25519-V1\\0" + namespace + b"\\0" + SHA-512(data)
        ML-DSA-87  pqsign.message(namespace, data): b"STORAGEFORGE-MLDSA87-V1\\0" + namespace + b"\\0" + SHA-512(data), pure, empty context

    a public key:  {"ed25519": base64 of 32 bytes, "mldsa87": base64 of 2592 bytes}
    a signature:   {"ed25519": base64 of 64 bytes, "mldsa87": base64 of 4627 bytes}
    a key file (0600, made once, never overwritten nor written through a symlink):
        storageforge-edge-key 1
        ed25519 <base64 of the 32-byte seed>
        mldsa87 <base64 of the 32-byte seed>

The namespace keeps one kind of signed thing from passing for another: a bundle is never a request, a request never an enrolment.
The ML-DSA half reuses pqsign's message and its LocalSigner, so the domain separation is the one the rest of StorageForge has.

The WireGuard key a node makes is X25519, as WireGuard is. Its post-quantum part is the preshared key the sfedge network adds
(a later phase), as sfnet does.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, x25519

from storageforge_index import pqsign

ED_PREFIX = b'STORAGEFORGE-EDGE-ED25519-V1\x00'
FILE_HEADER = 'storageforge-edge-key 1'
ED_PUBLIC_LEN, ED_SIGNATURE_LEN = 32, 64

# the namespaces, one per kind of signed thing
NS_BUNDLE = 'storageforge-edge-bundle'
NS_REQUEST = 'storageforge-edge-request'
NS_ENROL = 'storageforge-edge-enrol'
NS_TLS = 'storageforge-edge-tls'           # the statement that names the controller's TLS certificate (tls.py)
NS_PATHS = 'storageforge-edge-paths'       # the relay paths and a relay's forwards (edgepath.py)
NS_RELEASE = 'storageforge-edge-release'   # the release the controller runs, as it says it to one node's updater (node.py)


class EdgeSignError(ValueError):
    """A key, a public key or a signature that is refused. The text says why, for a person."""


def canonical(obj) -> bytes:
    """The bytes that are signed: JSON with sorted keys, no spaces, UTF-8. Never a float, so two Pythons agree."""
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')


def _ed_message(namespace: str, data: bytes) -> bytes:
    if not isinstance(namespace, str) or not pqsign.NAMESPACE_RE.fullmatch(namespace):
        raise EdgeSignError(f'{str(namespace)[:40]!r} is not a namespace')
    return ED_PREFIX + namespace.encode('ascii') + b'\x00' + hashlib.sha512(bytes(data)).digest()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode('ascii')


def _unb64(text, length: int, what: str) -> bytes:
    try:
        if not isinstance(text, str):
            raise ValueError
        raw = base64.b64decode(text.encode('ascii'), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        raise EdgeSignError(f'{what} is not base64') from None
    if len(raw) != length:
        raise EdgeSignError(f'{what} is {len(raw)} bytes, not {length}')
    return raw


def public_raw(public) -> tuple[bytes, bytes]:
    """(Ed25519, ML-DSA-87) raw public keys of a public-key object, or EdgeSignError. Both halves must be there."""
    if not isinstance(public, dict) or set(public) != {'ed25519', 'mldsa87'}:
        raise EdgeSignError('a public key has exactly two halves, ed25519 and mldsa87')
    return (_unb64(public['ed25519'], ED_PUBLIC_LEN, 'the Ed25519 public key'),
            _unb64(public['mldsa87'], pqsign.PUBLIC_LEN, 'the ML-DSA-87 public key'))


def fingerprint(public) -> str:
    """SHA-256 over both raw halves, in hex: what a token carries so a node knows the controller it joins, and what pages show."""
    ed, pq = public_raw(public)
    return hashlib.sha256(b'ed25519\x00' + ed + b'mldsa87\x00' + pq).hexdigest()


class HybridKey:
    """Both private halves, in this process. Made by generate or read by load; the seeds are not kept once the keys are made."""

    def __init__(self, ed: ed25519.Ed25519PrivateKey, pq: pqsign.LocalSigner):
        self._ed, self._pq = ed, pq
        self.public = {'ed25519': _b64(ed.public_key().public_bytes_raw()), 'mldsa87': _b64(pq.public)}

    @classmethod
    def from_seeds(cls, ed_seed: bytes, pq_seed: bytes) -> HybridKey:
        return cls(ed25519.Ed25519PrivateKey.from_private_bytes(bytes(ed_seed)), pqsign.LocalSigner.from_seed(pq_seed))

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.public)

    def sign(self, namespace: str, data: bytes) -> dict:
        """Both halves over data in namespace. Each is checked before it is given out, so a fault stops here, not at a node."""
        ed_sig = self._ed.sign(_ed_message(namespace, data))
        pq_sig, _ = self._pq.sign_mldsa(pqsign.message(namespace, data))
        signature = {'ed25519': _b64(ed_sig), 'mldsa87': _b64(pq_sig)}
        verify(self.public, namespace, data, signature)
        return signature


def verify(public, namespace: str, data: bytes, signature) -> None:
    """Returns when both halves of signature verify over data in namespace against public; EdgeSignError naming the half otherwise."""
    ed_pub, pq_pub = public_raw(public)
    if not isinstance(signature, dict) or set(signature) != {'ed25519', 'mldsa87'}:
        raise EdgeSignError('a signature has exactly two halves, ed25519 and mldsa87')
    ed_sig = _unb64(signature['ed25519'], ED_SIGNATURE_LEN, 'the Ed25519 signature')
    pq_sig = _unb64(signature['mldsa87'], pqsign.SIGNATURE_LEN, 'the ML-DSA-87 signature')
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(ed_pub).verify(ed_sig, _ed_message(namespace, data))
    except (InvalidSignature, ValueError):
        raise EdgeSignError('the Ed25519 half of the signature does not verify') from None
    try:
        mldsa.MLDSA87PublicKey.from_public_bytes(pq_pub).verify(pq_sig, pqsign.message(namespace, data))
    except (InvalidSignature, ValueError):
        raise EdgeSignError('the ML-DSA-87 half of the signature does not verify') from None


# ── files ───────────────────────────────────────────────────────────
def write_private(path, data: bytes) -> None:
    """A new file of mode 0600, never one that is there already and never through a symlink."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def read_private(path, limit: int = 4096) -> bytes:
    """A key file, refused when it is a symlink or anyone but its owner can read it."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        if os.fstat(f.fileno()).st_mode & 0o077:
            raise EdgeSignError(f'{path} can be read by others: it must be mode 0600')
        return f.read(limit)


def generate(path) -> HybridKey:
    """A new hybrid key, written to path. A key is never overwritten: FileExistsError when path is there."""
    ed_seed, pq_seed = bytearray(os.urandom(32)), bytearray(os.urandom(pqsign.SEED_LEN))
    try:
        key = HybridKey.from_seeds(bytes(ed_seed), bytes(pq_seed))
        write_private(path, f'{FILE_HEADER}\ned25519 {_b64(ed_seed)}\nmldsa87 {_b64(pq_seed)}\n'.encode('ascii'))
        return key
    finally:
        ed_seed[:] = bytes(len(ed_seed))
        pq_seed[:] = bytes(len(pq_seed))


def load(path) -> HybridKey:
    """The key generate wrote."""
    lines = read_private(path).decode('ascii', 'replace').split('\n')
    words = [line.split(' ') for line in lines if line]
    if len(words) != 3 or ' '.join(words[0]) != FILE_HEADER or [w[0] for w in words[1:]] != ['ed25519', 'mldsa87'] \
            or any(len(w) != 2 for w in words[1:]):
        raise EdgeSignError(f'{path} is not a key storageforge-edge wrote')
    ed_seed = bytearray(_unb64(words[1][1], 32, 'the Ed25519 seed'))
    pq_seed = bytearray(_unb64(words[2][1], pqsign.SEED_LEN, 'the ML-DSA-87 seed'))
    try:
        return HybridKey.from_seeds(bytes(ed_seed), bytes(pq_seed))
    finally:
        ed_seed[:] = bytes(len(ed_seed))
        pq_seed[:] = bytes(len(pq_seed))


def generate_wireguard(path) -> str:
    """A WireGuard private key made in place (0600, base64 as wg genkey writes it); its public key is returned."""
    key = x25519.X25519PrivateKey.generate()
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    write_private(path, (_b64(raw) + '\n').encode('ascii'))
    return _b64(key.public_key().public_bytes_raw())


def wireguard_public(path) -> str:
    """The public key of the WireGuard private key generate_wireguard wrote."""
    raw = _unb64(read_private(path, 128).decode('ascii', 'replace').strip(), 32, 'the WireGuard private key')
    return _b64(x25519.X25519PrivateKey.from_private_bytes(raw).public_key().public_bytes_raw())


def wireguard_public_ok(text) -> bool:
    """A WireGuard public key as wg pubkey prints it: base64 of 32 bytes."""
    try:
        _unb64(text, 32, 'the WireGuard public key')
        return True
    except EdgeSignError:
        return False
