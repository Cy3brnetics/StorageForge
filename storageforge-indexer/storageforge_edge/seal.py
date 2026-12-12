"""Sealing a small secret to one node, so that only that node can read it: hybrid X25519 + ML-KEM-1024 (the owner's directive of
2026-12-03), HKDF-SHA512, AES-256-GCM.

What it seals is each pair's WireGuard preshared key on the edge network (edgenet.py). The controller makes the key, seals it at once
to both ends, and forgets it: the database, its backups, the bundles and the audit log hold only the sealed copies, which are no
use without a node's private half. A bundle travels over TLS as well; this is what keeps the key out of the controller's own files.

    a node's seal key file (0600, made at join, never sent anywhere):
        storageforge-edge-seal 1
        x25519 <base64 of the 32-byte private key>
        mlkem1024 <base64 of the 64-byte seed>
    its public half, pinned at enrolment:   {"x25519": base64 of 32 bytes, "mlkem1024": base64 of 1568 bytes}
    a sealed secret:   {"v": 1, "epk": the sender's one-time X25519 public key, "kem": the ML-KEM-1024 ciphertext, "nonce": 12 bytes,
                        "ct": AES-256-GCM of the secret}, each base64

The key is HKDF-SHA512 over both shared secrets, with the context, the one-time key, the ciphertext and both of the recipient's public
keys in its info: an attacker has to break both X25519 and ML-KEM-1024 to read it. The context (which pair, which generation, for
which node) is the AEAD's associated data too, so a sealed key cannot be moved to another peer's entry and still open.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey, MLKEM1024PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import keys

HEADER = 'storageforge-edge-seal 1'
INFO = b'STORAGEFORGE-EDGE-SEAL-V1\x00'
X_LEN, KEM_PUBLIC_LEN, KEM_CT_LEN, KEM_SEED_LEN, NONCE_LEN = 32, 1568, 1568, 64, 12
MAX_SECRET = 4096
MAX_LARGE = 1024 * 1024


class SealError(ValueError):
    """A seal key or a sealed secret that is refused, or one that does not open."""


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode('ascii')


def _unb64(text, length: int | None, what: str) -> bytes:
    try:
        if not isinstance(text, str):
            raise ValueError
        raw = base64.b64decode(text.encode('ascii'), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        raise SealError(f'{what} is not base64') from None
    if length is not None and len(raw) != length:
        raise SealError(f'{what} is {len(raw)} bytes, not {length}')
    return raw


def public_raw(public) -> tuple[bytes, bytes]:
    """(X25519, ML-KEM-1024) raw public keys of a public seal key, or SealError. Both halves must be there."""
    if not isinstance(public, dict) or set(public) != {'x25519', 'mlkem1024'}:
        raise SealError('a seal key has exactly two halves, x25519 and mlkem1024')
    x = _unb64(public['x25519'], X_LEN, 'the X25519 seal key')
    kem = _unb64(public['mlkem1024'], KEM_PUBLIC_LEN, 'the ML-KEM-1024 seal key')
    try:
        MLKEM1024PublicKey.from_public_bytes(kem)
    except ValueError:
        raise SealError('the ML-KEM-1024 seal key is not one') from None
    return x, kem


def fingerprint(public) -> str:
    x, kem = public_raw(public)
    return hashlib.sha256(b'x25519\x00' + x + b'mlkem1024\x00' + kem).hexdigest()


def _key(shared_x: bytes, shared_kem: bytes, context: str, epk: bytes, kem_ct: bytes, x_pub: bytes, kem_pub: bytes) -> bytes:
    info = INFO + context.encode('utf-8') + b'\x00' + epk + kem_ct + x_pub + hashlib.sha512(kem_pub).digest()
    return HKDF(algorithm=hashes.SHA512(), length=32, salt=None, info=info).derive(shared_x + shared_kem)


def _context(context) -> str:
    if not isinstance(context, str) or not 0 < len(context) <= 1024 or '\x00' in context:
        raise SealError('the context is a text of 1 to 1024 characters')
    return context


def seal(public, secret: bytes, context: str, limit: int = MAX_SECRET) -> dict:
    """secret sealed to the node whose public seal key this is, for this context. limit: its longest (MAX_SECRET, a key; a sign-in's
    users file is allowed more, MAX_LARGE)."""
    x_pub, kem_pub = public_raw(public)
    context = _context(context)
    limit = min(int(limit), MAX_LARGE)
    if not isinstance(secret, (bytes, bytearray)) or not 0 < len(secret) <= limit:
        raise SealError(f'a sealed secret is 1 to {limit} bytes')
    eph = x25519.X25519PrivateKey.generate()
    epk = eph.public_key().public_bytes_raw()
    shared_x = eph.exchange(x25519.X25519PublicKey.from_public_bytes(x_pub))
    shared_kem, kem_ct = MLKEM1024PublicKey.from_public_bytes(kem_pub).encapsulate()
    key = _key(shared_x, shared_kem, context, epk, kem_ct, x_pub, kem_pub)
    nonce = os.urandom(NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, bytes(secret), context.encode('utf-8'))
    return {'v': 1, 'epk': _b64(epk), 'kem': _b64(kem_ct), 'nonce': _b64(nonce), 'ct': _b64(ct)}


class SealKey:
    """A node's private seal key, in this process."""

    def __init__(self, x: x25519.X25519PrivateKey, kem: MLKEM1024PrivateKey):
        self._x, self._kem = x, kem
        self.public = {'x25519': _b64(x.public_key().public_bytes_raw()), 'mlkem1024': _b64(kem.public_key().public_bytes_raw())}

    def open(self, sealed, context: str, limit: int = MAX_SECRET) -> bytes:
        """The secret, or SealError when it was not sealed to this key for this context, or was changed."""
        context = _context(context)
        if not isinstance(sealed, dict) or set(sealed) != {'v', 'epk', 'kem', 'nonce', 'ct'} or sealed['v'] != 1:
            raise SealError('a sealed secret has exactly v (1), epk, kem, nonce and ct')
        epk = _unb64(sealed['epk'], X_LEN, 'the one-time key')
        kem_ct = _unb64(sealed['kem'], KEM_CT_LEN, 'the ML-KEM-1024 ciphertext')
        nonce = _unb64(sealed['nonce'], NONCE_LEN, 'the nonce')
        ct = _unb64(sealed['ct'], None, 'the ciphertext')
        if len(ct) > min(int(limit), MAX_LARGE) + 16:
            raise SealError('the ciphertext is too long')
        x_pub, kem_pub = public_raw(self.public)
        try:
            shared_x = self._x.exchange(x25519.X25519PublicKey.from_public_bytes(epk))
            shared_kem = self._kem.decapsulate(kem_ct)
            return AESGCM(_key(shared_x, shared_kem, context, epk, kem_ct, x_pub, kem_pub)).decrypt(nonce, ct, context.encode('utf-8'))
        except (InvalidTag, ValueError):
            raise SealError('it does not open with this node\'s seal key for this context') from None


def generate(path) -> SealKey:
    """A new seal key, written to path (0600, never over a file that is there)."""
    x = x25519.X25519PrivateKey.generate()
    seed = bytearray(os.urandom(KEM_SEED_LEN))
    try:
        kem = MLKEM1024PrivateKey.from_seed_bytes(bytes(seed))
        raw_x = x.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        keys.write_private(path, f'{HEADER}\nx25519 {_b64(raw_x)}\nmlkem1024 {_b64(bytes(seed))}\n'.encode('ascii'))
        return SealKey(x, kem)
    finally:
        seed[:] = bytes(len(seed))


def load(path) -> SealKey:
    words = [line.split(' ') for line in keys.read_private(path).decode('ascii', 'replace').split('\n') if line]
    if len(words) != 3 or ' '.join(words[0]) != HEADER or [w[0] for w in words[1:]] != ['x25519', 'mlkem1024'] \
            or any(len(w) != 2 for w in words[1:]):
        raise SealError(f'{path} is not a seal key storageforge-edge-node wrote')
    seed = bytearray(_unb64(words[2][1], KEM_SEED_LEN, 'the ML-KEM-1024 seed'))
    try:
        return SealKey(x25519.X25519PrivateKey.from_private_bytes(_unb64(words[1][1], X_LEN, 'the X25519 seal key')),
                       MLKEM1024PrivateKey.from_seed_bytes(bytes(seed)))
    finally:
        seed[:] = bytes(len(seed))
