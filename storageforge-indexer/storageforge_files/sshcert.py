"""SF Files' own SSH CA key (the design's *Reaching the hosts*, open question 1): a certificate of minutes for each connection.

Each connection gets a fresh Ed25519 key and a user certificate for it, made with the main controller's builder (sshca.issue): the
principal is the host's account (sf-files), it lasts 5 minutes (backdated 60 s), its key id names the Authelia user
(sf-files:<user>:<serial>, which sshd logs), it has no extensions (no pty, no forwarding) and the helper as its forced command. On
the host the CA is trusted for that one account only (a cert-authority line in its authorized_keys), never host-wide.

The CA key is 32 raw bytes in the data volume, 0600 (storageforge_common.keyfiles.write_private).
"""
from __future__ import annotations

import base64
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from storageforge_common import keyfiles
from storageforge_index import sshca
from storageforge_index.sshwire import fingerprint_of_line, put

HELPER = '/usr/local/libexec/storageforge-files-helper'
FORCE_COMMAND = f'sudo -n {HELPER}'
SECONDS = 300


def _public_line(pub: ed25519.Ed25519PublicKey, comment: str = '') -> str:
    line = pub.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    return f'{line} {comment}'.strip()


class CA:
    def __init__(self, key: ed25519.Ed25519PrivateKey):
        self._key = key

    @classmethod
    def generate(cls, path) -> 'CA':
        raw = os.urandom(32)
        keyfiles.write_private(Path(path), raw)
        return cls(ed25519.Ed25519PrivateKey.from_private_bytes(raw))

    @classmethod
    def load(cls, path) -> 'CA':
        raw = keyfiles.read_private(Path(path), 64)
        if len(raw) != 32:
            raise ValueError(f'{path} is not an SF Files CA key')
        return cls(ed25519.Ed25519PrivateKey.from_private_bytes(raw))

    @property
    def public_line(self) -> str:
        return _public_line(self._key.public_key(), 'sf-files-ca')

    @property
    def fingerprint(self) -> str:
        return fingerprint_of_line(self.public_line)

    def _sign(self, data: bytes) -> bytes:
        return put(b'ssh-ed25519') + put(self._key.sign(data))

    def issue(self, actor: str, principal: str = 'sf-files', seconds: int = SECONDS, now: float | None = None) -> tuple[bytes, str, int]:
        """(the new private key in OpenSSH's format, its certificate line, the serial)."""
        key = ed25519.Ed25519PrivateKey.generate()
        serial = secrets.randbelow((1 << 63) - 2) + 1
        who = ''.join(c if c.isalnum() or c in '._@-' else '_' for c in actor)[:120] or 'unknown'
        cert = sshca.issue(_public_line(key.public_key()), self.public_line, self._sign, key_id=f'sf-files:{who}:{serial}',
                           principals=[principal], serial=serial, seconds=seconds, force_command=FORCE_COMMAND, now=now)
        private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption())
        return private, cert, serial

    def authorized_keys_line(self, principal: str = 'sf-files') -> str:
        """The one line on a host: this CA, for that account only, and only the helper."""
        return f'cert-authority,principals="{principal}",restrict,command="{FORCE_COMMAND}" {self.public_line}'


def cert_fields(cert_line: str) -> dict:
    """What a certificate line says, for tests and `ca show`: its key id is the line's comment; the rest is in the blob."""
    kind, blob, *rest = cert_line.split()
    return {'type': kind, 'key_id': rest[0] if rest else '', 'bytes': len(base64.b64decode(blob))}
