"""Encrypted SSH credential vault and tamper-evident audit log.

Envelope encryption:

    STORAGEFORGE_VAULT_SECRET ──Argon2id(salt, t=3, m=64 MiB, p=4)──► KEK (32 bytes, never stored)
    KEK ──AES-256-GCM──► wraps one random DEK per key, the audit MAC key and a verifier
    DEK ──AES-256-GCM──► encrypts the OpenSSH private key

Each ciphertext carries associated data naming its row and purpose, so a ciphertext
copied into another row fails authentication. Rotating the secret rewraps DEKs only;
the key ciphertexts never change.

Plaintext handling: secrets are decrypted with `update_into` into bytearrays that are
mlock()ed (best effort) and zeroed after use. Python cannot guarantee no other copy
exists (the import path and the env var itself are ordinary objects), so the design
goal is minimal lifetime, never zero copies.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import fnmatch
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from . import enclave as _enclave
from . import lock2, names
from .sshwire import fingerprint_of_line

MIN_SECRET_LEN = 32
KDF_DEFAULTS = {'time_cost': 3, 'memory_kib': 64 * 1024, 'lanes': 4}
VERIFIER = b'storageforge-vault-v1'
GENESIS = '0' * 64


POLICY_KEY = 'vault.policy'
# Set while a rotation rewraps the rows, so that nothing is sealed under the KEK that is about to go. A mark older than this is a
# rotation that died, and is ignored.
ROTATING_KEY = 'vault.rotating_since'
ROTATING_STALE = 3600
# Every table that holds a DEK wrapped by the KEK, which a rotation rewraps in one transaction: (table, id column, uuid column in the
# DEK's associated data, whether the row keeps a rotated_at stamp). ssh_keys comes first: a rotation returns how many of its rows it
# rewrapped. A new sealed table goes here, or a rotation leaves it under a KEK that is gone (test_vault_rotation checks the migrations).
# The names are put into SQL as they are: they come from here only.
SEALED_TABLES = (
    ('ssh_keys', 'key_id', 'key_uuid', True),
    ('device_credentials', 'credential_id', 'cred_uuid', True),
    ('enclave_stepup', 'username', 'rec_uuid', False),
)


class VaultError(RuntimeError):
    pass


class VaultLocked(VaultError):
    pass


class NoBinding(VaultError):
    pass


class StepUpNeeded(VaultError):
    """The key enclave wants a step-up it checks itself before it does this: a password or a security key (enclave_stepup.py)."""


class ChainBroken(VaultError):
    """The audit log in the database no longer ends where the key enclave last signed it, and cannot be led there: entries were
    removed or changed."""


class NotReleased(VaultError):
    """The key enclave would not release a secret for this request: its policy does not name the step, host or platform."""


# memory hygiene

_libc = None
if os.name == 'posix':
    try:
        _libc = ctypes.CDLL(ctypes.util.find_library('c'), use_errno=True)
    except OSError:
        _libc = None


def _with_address(buf: bytearray, fn):
    if not buf:
        return None
    arr = (ctypes.c_char * len(buf)).from_buffer(buf)
    try:
        return fn(ctypes.addressof(arr), len(buf))
    finally:
        del arr


def lock_memory(buf: bytearray):
    """Keep the page out of swap where RLIMIT_MEMLOCK allows; silently best effort."""
    if _libc is not None:
        _with_address(buf, lambda a, n: _libc.mlock(ctypes.c_void_p(a), ctypes.c_size_t(n)))


def wipe(buf: bytearray | None):
    if not buf:
        return
    _with_address(buf, lambda a, n: ctypes.memset(a, 0, n))
    if _libc is not None:
        _with_address(buf, lambda a, n: _libc.munlock(ctypes.c_void_p(a), ctypes.c_size_t(n)))


class SecretBuffer:
    """A wipeable plaintext buffer; use as a context manager or call wipe()."""

    def __init__(self, size: int):
        self.buf = bytearray(size)
        self.length = 0
        lock_memory(self.buf)

    def view(self) -> memoryview:
        return memoryview(self.buf)[:self.length]

    def wipe(self):
        wipe(self.buf)
        self.length = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.wipe()


# AES-256-GCM

def seal(key, plaintext, aad: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    enc = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    enc.authenticate_additional_data(aad)
    ct = enc.update(plaintext) + enc.finalize()
    return nonce, ct + enc.tag


def open_into(key, nonce: bytes, blob: bytes, aad: bytes) -> SecretBuffer:
    if len(blob) < 16:
        raise VaultError('ciphertext too short')
    ct, tag = blob[:-16], blob[-16:]
    dec = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
    dec.authenticate_additional_data(aad)
    out = SecretBuffer(len(ct) + 15)
    out.length = dec.update_into(ct, out.buf)
    try:
        dec.finalize()
    except InvalidTag:
        out.wipe()
        raise VaultError('authentication failed: wrong secret or tampered ciphertext') from None
    return out


# Argon2id hung when two threads derived at once in the image, and later callers failed with "Not enough memory to
# derive key" until a restart: one at a time. Each takes about 0.1 s.
_KDF_LOCK = threading.Lock()


def derive_kek(secret: bytes, salt: bytes, p: dict) -> SecretBuffer:
    kdf = Argon2id(salt=salt, length=32, iterations=p['time_cost'], lanes=p['lanes'], memory_cost=p['memory_kib'])
    out = SecretBuffer(32)
    with _KDF_LOCK:
        kdf.derive_into(secret, out.buf)
    out.length = 32
    return out


def importable_keys(folder) -> list[Path]:
    """The files vault import-dir would take from a folder."""
    return [f for f in sorted(Path(folder).iterdir())
            if f.suffix not in ('.pub', '.md', '.txt') and f.is_file() and not f.name.startswith('.')]


def secret_from_env() -> bytes:
    s = os.environ.get('STORAGEFORGE_VAULT_SECRET')
    path = os.environ.get('STORAGEFORGE_VAULT_SECRET_FILE')
    if not s and path:
        s = Path(path).read_text()
    # The enclave paths strip the secret, so this one does too: the same value must open the vault wherever it is given.
    s = (s or '').strip()
    if not s:
        raise VaultLocked('Set STORAGEFORGE_VAULT_SECRET (or STORAGEFORGE_VAULT_SECRET_FILE) to unlock the vault')
    if len(s) < MIN_SECRET_LEN:
        raise VaultError(f'The vault secret must be at least {MIN_SECRET_LEN} characters. '
                         'Generate one with: openssl rand -base64 48')
    return s.encode()


def _unstripped_from_env() -> bytes | None:
    """The environment's secret as it was written, when that differs from the stripped one: a vault initialised before the
    secret was stripped may have been sealed with the whitespace in it."""
    s = os.environ.get('STORAGEFORGE_VAULT_SECRET')
    path = os.environ.get('STORAGEFORGE_VAULT_SECRET_FILE')
    if not s and path:
        try:
            s = Path(path).read_text()
        except OSError:
            return None
    return s.encode() if s and s != s.strip() else None


fingerprint = fingerprint_of_line          # SHA256:... of an OpenSSH public key line (sshwire)


def actor_name(kind: str = 'cli') -> str:
    try:
        return f'{kind}:{getpass.getuser()}'
    except Exception:
        return f'{kind}:uid{os.getuid()}'


def _ip(s: str):
    try:
        return ipaddress.ip_address(s)
    except ValueError:
        return None


def resolve_ips(host: str, timeout: float = 3.0) -> set:
    """IP literals as-is; names through getaddrinfo with a hard timeout (it has none of its own)."""
    if _ip(host):
        return {_ip(host)}
    out: set = set()

    def lookup():
        try:
            out.update(ipaddress.ip_address(a[4][0].split('%')[0]) for a in socket.getaddrinfo(host, None))
        except (OSError, ValueError):
            pass
    t = threading.Thread(target=lookup, daemon=True)
    t.start()
    t.join(timeout)
    return set(out)


@dataclass
class Binding:
    binding_id: int
    key_id: int
    key_name: str
    fingerprint: str
    pattern: str
    user: str
    port: int
    actions: list[str]


# ── the key enclave (roadmap section 14) ────────────────────────────
# With STORAGEFORGE_ENCLAVE set, a vault unlocked without a secret of its own does not derive the KEK here: the enclave holds it. What
# the rest of the program gets back are these three stand-ins, which go where a SecretBuffer went and hold no secret: a key that can
# only be used through an agent socket, a signer, and the audit chain's MAC.
def _asked(fn, *a, **kw):
    """One request of the enclave, with its refusals as the vault's own errors, so every caller that handles a locked vault handles this."""
    try:
        return fn(*a, **kw)
    except _enclave.EnclaveError as exc:
        if exc.code == 'stepup':
            raise StepUpNeeded(f'key enclave: {exc}') from None
        if exc.code == 'chain':
            raise ChainBroken(f'key enclave: {exc}') from None
        if exc.code == 'policy':
            raise NotReleased(f'key enclave: {exc}') from None
        if exc.code in ('locked', 'lockdown', 'down', _enclave.OLD_IMAGE_CODE, 'auth', 'rate'):   # an old image answers no request, as one down
            raise VaultLocked(f'key enclave: {exc}') from None
        raise VaultError(f'key enclave: {exc}') from None


_shown = threading.local()


def present_token(token: str | None) -> None:
    """The step-up token of whoever this thread is working for, from the enclave (enclave_stepup.check). A web request presents
    the one of its session; what the vault then asks the enclave for in this thread goes with it."""
    _shown.token = token


def presented_token() -> str | None:
    return getattr(_shown, 'token', None)


class EnclaveKey:
    """An SSH key that stays in the enclave: the row's ciphertexts and where to ask. runner.ephemeral_agent serves an agent socket
    from it; nothing can read it."""

    def __init__(self, address: str, row: dict, task: str = 'other'):
        self.address, self.row, self.task = address, row, task

    def view(self):
        raise VaultError('this key is held by the key enclave and does not leave it')

    def wipe(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    # what deploy.sshsig asks of an ed25519 private key
    def public_key(self):
        return serialization.load_ssh_public_key(' '.join(self.row['public_key'].split()[:2]).encode())

    def sign(self, data: bytes) -> bytes:
        """The bare signature, as Ed25519PrivateKey.sign gives it. Only an ed25519 key has one."""
        with _enclave.Enclave(self.address) as e:
            blob, _ = _asked(e.sign, self.row, data, 0, 'sign')
        algo_len = int.from_bytes(blob[:4], 'big')
        if blob[4:4 + algo_len] != b'ssh-ed25519':
            raise VaultError('only an ed25519 key signs requests')
        return blob[4 + algo_len + 4:]


class EnclaveMlDsaKey(EnclaveKey):
    """An ML-DSA-87 key that stays in the enclave. sign_mldsa(M') gives what pqsign.LocalSigner gives: (signature, public key), raw."""

    def public_key(self):
        raise VaultError('an ML-DSA-87 key signs StorageForge\'s own signatures and nothing else')

    def sign(self, data: bytes) -> bytes:
        raise VaultError('an ML-DSA-87 key signs through pqsign, never as an SSH key')

    def sign_mldsa(self, data: bytes) -> tuple[bytes, bytes]:
        from . import pqsign
        with _enclave.Enclave(self.address) as e:
            sig, public = _asked(e.sign, self.row, data, 0, 'sign')
        if public != pqsign.public_raw(self.row['public_key']):
            raise VaultError('the key enclave signed with another key than this row\'s')
        return sig, public


class EnclaveMacKey:
    """The audit chain's MAC key, in the enclave: AuditLog asks for each MAC."""

    def __init__(self, address: str):
        self.address = address

    def mac(self, prev: str, payload: str, append: bool = False) -> str:
        with _enclave.Enclave(self.address) as e:
            return _asked(e.mac, prev, payload, append)

    def view(self):
        raise VaultError('the audit key is held by the key enclave and does not leave it')

    def wipe(self):
        pass


POLICY_NAME = re.compile(r'[A-Za-z0-9._:-]{1,253}')


def policy_text(policy: dict | None) -> str | None:
    """A secret's policy as it is sealed with the secret and stored beside it: {'steps', 'hosts', 'platforms'} name what it may be
    released for (an empty list names no limit), and 'sensitive' says a release takes a step-up the enclave checks. The text is
    the enclave's own, to the byte: it goes into the ciphertext's associated data."""
    if policy is None:
        return None
    names = {}
    for kind in ('steps', 'hosts', 'platforms'):
        got = policy.get(kind) or []
        if not isinstance(got, (list, tuple)) or len(got) > 32 or not all(isinstance(x, str) and POLICY_NAME.fullmatch(x) for x in got):
            raise VaultError(f'a policy\'s {kind} are at most 32 names of letters, digits, dot, dash, colon and underscore')
        names[kind] = sorted(set(got))
    if set(policy) - {'steps', 'hosts', 'platforms', 'sensitive'} or not isinstance(policy.get('sensitive', False), bool):
        raise VaultError('a policy has steps, hosts, platforms and sensitive (true or false)')
    return json.dumps({'hosts': names['hosts'], 'platforms': names['platforms'], 'sensitive': bool(policy.get('sensitive')), 'steps': names['steps']}, separators=(',', ':'), sort_keys=True)


def release_name(text: str | None) -> str:
    """A step, host or platform as a release names it: what the enclave writes into the audit log needs no escaping."""
    return re.sub(r'[^A-Za-z0-9._:-]', '_', text or '')[:253]


META = ('kdf_salt', 'kdf_time_cost', 'kdf_memory_kib', 'kdf_lanes', 'verifier_nonce', 'verifier', 'audit_key_nonce', 'audit_key_wrapped')


class Vault:
    def __init__(self, db, conn, secret: bytes | None = None):
        self.db, self.conn = db, conn
        self._secret = secret
        self._kek: SecretBuffer | None = None
        self.audit_key: SecretBuffer | EnclaveMacKey | None = None
        # where the enclave is, once unlock() has found it holding this vault's KEK. A vault given its secret (init, reset, rotation,
        # the tests) is whoever holds the secret speaking, and works here as before
        self.enclave: str | None = None
        self._token: str | None = None          # a step-up token this vault got for itself, as the holder of the vault secret

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        for b in (self._kek, self.audit_key):
            if b:
                b.wipe()
        self._kek = self.audit_key = self.enclave = None

    def _blob(self, v) -> bytes:
        return bytes(v) if v is not None else b''

    @property
    def initialized(self) -> bool:
        return bool(self.conn.scalar('SELECT count(*) FROM vault_meta'))

    def init(self) -> bool:
        if self.initialized:
            return False
        p = dict(KDF_DEFAULTS)
        salt = os.urandom(16)
        kek = derive_kek(self._secret, salt, p)
        try:
            vn, vct = seal(kek.view(), VERIFIER, b'storageforge:verifier')
            with SecretBuffer(32) as audit:
                audit.buf[:] = os.urandom(32)
                audit.length = 32
                an, act = seal(kek.view(), audit.view(), b'storageforge:audit-key')
        finally:
            kek.wipe()
        self.conn.execute("""INSERT INTO vault_meta (id, kdf, kdf_salt, kdf_time_cost, kdf_memory_kib, kdf_lanes,
                                 verifier_nonce, verifier, audit_key_nonce, audit_key_wrapped, created_at)
                             VALUES (1, 'argon2id', :s, :t, :m, :l, :vn, :v, :an, :ak, :now)""",
                          {'s': salt, 't': p['time_cost'], 'm': p['memory_kib'], 'l': p['lanes'], 'vn': vn, 'v': vct,
                           'an': an, 'ak': act, 'now': int(time.time())})
        return True

    def second_lock(self) -> dict | None:
        """The vault's second lock (lock2.py), or None where the KEK comes from the secret alone."""
        text = self.conn.scalar('SELECT second_lock FROM vault_meta WHERE id = 1')
        return json.loads(text) if text else None

    def _meta(self) -> dict:
        """The vault_meta row as the enclave takes it, with the host's share where the vault has a second lock: reading the
        share is what raises VaultLocked on a machine that does not hold it."""
        row = self.conn.all(f'SELECT {", ".join(META)} FROM vault_meta WHERE id = 1')[0]
        meta = {c: (self._blob(v) if isinstance(v, (bytes, memoryview)) else v) for c, v in zip(META, row)}
        lock = self.second_lock()
        if lock:
            meta['share'] = lock2.read_share(lock)
        return meta

    def _guarded(self, e, fn, *a):
        """A request the enclave takes a step-up for once step-up is on: making, importing or rotating a key. It goes with the token
        a person's step-up got (present_token). A command that holds the vault secret needs no person: the secret gets it a token."""
        try:
            return _asked(fn, *a, token=self._token or presented_token())
        except StepUpNeeded:
            try:
                secret = secret_from_env()
            except VaultError:
                secret = None
            if secret is None:
                raise
            self._token = _asked(e.stepup_secret, secret, self._meta())['token']
            return _asked(fn, *a, token=self._token)

    def _unlock_enclave(self, address: str, secret: bytes | None = None, proof: dict | None = None) -> 'Vault':
        """The enclave holds the KEK. It is unlocked once, with the vault's stored parameters and the secret; after that nothing here
        needs the secret, and a web app that was never given it works. secret: handed in by the starter or typed by a person
        (enclave_start.py); without one, the secret of this process's environment is used where there is one."""
        row = self.conn.all(f'SELECT {", ".join(META)} FROM vault_meta WHERE id = 1')
        if not row:
            raise VaultLocked('The vault is not initialised. Run: storageforge-index vault init')
        with _enclave.Enclave(address) as e:
            if _asked(e.status)['state'] != 'unlocked':
                from_env = secret is None
                if from_env:
                    try:
                        secret = secret_from_env()
                    except VaultLocked:
                        raise VaultLocked('The key enclave is locked, and there is no vault secret here to unlock it with: the starter or a person unlocks it') from None
                from . import enclave_stepup
                # the step-up records there are go with it, so the enclave knows step-up is on: it is not told so, it sees one open
                args = dict(records=enclave_stepup.records(self.conn), stepup=enclave_stepup.wanted(), proof=proof)
                try:
                    _asked(e.unlock, secret, self._meta(), **args)
                except VaultLocked:
                    # a secret from the environment is tried stripped, and once more as written (a vault initialised with whitespace in it)
                    raw = _unstripped_from_env() if from_env else None
                    if raw is None:
                        raise
                    _asked(e.unlock, raw, self._meta(), **args)
        self.enclave, self.audit_key = address, EnclaveMacKey(address)
        return self

    def unlock_enclave(self, secret, address: str | None = None, proof: dict | None = None) -> 'Vault':
        """The secret handed to the enclave by whoever holds it for that one moment: the starter, or a person who typed it.
        proof: {user, record, password or fido}, the person's own step-up, which lifting a lock-down takes once step-up is on."""
        try:
            address = address or _enclave.configured()
        except _enclave.EnclaveError as exc:
            raise VaultLocked(str(exc)) from None
        if not address:
            raise VaultError('this installation has no key enclave: the vault is unlocked from STORAGEFORGE_VAULT_SECRET')
        return self._unlock_enclave(address, bytes(secret), proof)

    def unlock(self) -> 'Vault':
        try:
            address = _enclave.configured()
        except _enclave.EnclaveError as exc:
            raise VaultLocked(str(exc)) from None
        if address and self._secret is None:
            return self._unlock_enclave(address)
        return self._unlock_here()

    def _unlock_here(self) -> 'Vault':
        from_env = self._secret is None
        if from_env:
            self._secret = secret_from_env()
        row = self.conn.all("""SELECT kdf_salt, kdf_time_cost, kdf_memory_kib, kdf_lanes, verifier_nonce, verifier,
                                      audit_key_nonce, audit_key_wrapped FROM vault_meta WHERE id = 1""")
        if not row:
            raise VaultLocked('The vault is not initialised. Run: storageforge-index vault init')
        salt, t, m, l, vn, v, an, ak = row[0]
        lock = self.second_lock()
        share = lock2.read_share(lock) if lock else None          # before the costly part: without the share nothing here opens
        # A secret from the environment is tried stripped, and once more as written if that does not open the vault.
        tries = [self._secret] + ([_unstripped_from_env()] if from_env and _unstripped_from_env() else [])
        for i, secret in enumerate(tries):
            kek = derive_kek(secret, self._blob(salt), {'time_cost': t, 'memory_kib': m, 'lanes': l})
            if share:
                kek.buf[:32] = lock2.mix(kek.view(), share)
            try:
                with open_into(kek.view(), self._blob(vn), self._blob(v), b'storageforge:verifier') as check:
                    if not hmac.compare_digest(bytes(check.view()), VERIFIER):
                        raise VaultError('verifier mismatch')
                self.audit_key = open_into(kek.view(), self._blob(an), self._blob(ak), b'storageforge:audit-key')
                self._secret = secret
                break
            except VaultError:
                kek.wipe()
                if i + 1 < len(tries):
                    continue
                raise VaultLocked('Wrong vault secret: the stored verifier did not authenticate' + (', or the host share is not this vault\'s' if share else '')) from None
        self._kek = kek
        return self

    def _need_kek(self) -> memoryview:
        if self._kek is None and self.enclave:
            raise VaultError('the KEK is in the key enclave and is not used here')          # every path that needs it asks the enclave instead
        if self._kek is None:
            raise VaultLocked('vault is locked')
        return self._kek.view()

    # keys
    @staticmethod
    def _aad(uuid: str, purpose: str) -> bytes:
        return f'storageforge:{purpose}:{uuid}'.encode()

    def _rotating(self) -> bool:
        """True while a rotation is rewrapping the rows. A mark older than an hour is a rotation that died."""
        v = self.conn.scalar('SELECT value_json FROM settings WHERE key = :k', {'k': ROTATING_KEY})
        try:
            since = json.loads(v) if v else None
        except ValueError:
            return False
        return isinstance(since, (int, float)) and time.time() - since < ROTATING_STALE

    def _not_rotating(self):
        """Every path that seals something under the KEK asks first: a row sealed during a rotation would stay under the old KEK."""
        if self._rotating():
            raise VaultError('a vault rotation is under way: try again in a moment')

    def _mark_rotating(self):
        # Committed on its own, before the rows are read, so that every other process sees it.
        self._not_rotating()
        with self.conn.tx():
            self.conn.execute('DELETE FROM settings WHERE key = :k', {'k': ROTATING_KEY})
            self.conn.execute('INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES (:k, :v, :t, :a)',
                              {'k': ROTATING_KEY, 'v': json.dumps(int(time.time())), 't': int(time.time()), 'a': actor_name('vault')})

    def _unmark_rotating(self):
        self.conn.execute('DELETE FROM settings WHERE key = :k', {'k': ROTATING_KEY})

    def key_policy(self) -> str:
        """'generate-only': this site's keys are made in this vault and never leave it, so none can be shared with
        another client. 'open' takes imports too."""
        v = self.conn.scalar('SELECT value_json FROM settings WHERE key = :k', {'k': POLICY_KEY})
        return json.loads(v) if v else 'open'

    def add_key(self, name: str, private_bytes: bytes, passphrase: bytes | None = None, comment: str | None = None) -> dict:
        if self.key_policy() == 'generate-only':
            raise VaultError('This site only takes keys generated in its vault, so no key is shared between clients. '
                             'Use: vault generate')
        return self._store_key(name, private_bytes, passphrase, comment, 'imported')

    def _store_key(self, name: str, private_bytes: bytes, passphrase: bytes | None, comment: str | None, origin: str) -> dict:
        kek = None if self.enclave else self._need_kek()
        self._not_rotating()
        try:
            key = serialization.load_ssh_private_key(private_bytes, passphrase)
        except ValueError:
            try:
                key = serialization.load_pem_private_key(private_bytes, passphrase)
            except (ValueError, TypeError) as exc:
                raise VaultError(f'Not a readable private key ({exc}). Passphrase-protected keys need --passphrase-env.') from None
        if isinstance(key, rsa.RSAPrivateKey) and key.key_size < 3072:
            raise VaultError(f'RSA-{key.key_size} is too weak; use ed25519 or RSA ≥ 3072 bits')
        if not isinstance(key, (ed25519.Ed25519PrivateKey, rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
            raise VaultError('Only ed25519, RSA and ECDSA keys are supported')
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption())
        public = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        comment = comment or f'storageforge:{name}'
        public_line = f'{public} {comment}'
        fp = fingerprint(public_line)
        if origin == 'imported':
            from .site import foreign
            if fp in foreign()['key']:
                raise VaultError('Another site on this machine already uses this key, and one key should not serve two '
                                 'clients. Generate a new one.')
        uuid = secrets.token_hex(16)
        if self.enclave:
            # it came through here to be imported, and is sealed inside: nothing here keeps it, and nothing here can open it again
            with _enclave.Enclave(self.enclave) as e:
                made = self._guarded(e, e.import_key, uuid, pem)
            dn, wdek, kn, ct = made['dek_nonce'], made['wrapped_dek'], made['key_nonce'], made['ciphertext']
        else:
            with SecretBuffer(32) as dek:
                dek.buf[:] = os.urandom(32)
                dek.length = 32
                dn, wdek = seal(kek, dek.view(), self._aad(uuid, 'dek'))
                kn, ct = seal(dek.view(), pem, self._aad(uuid, 'key'))
        del pem
        self._not_rotating()          # again, after the sealing: a rotation may have begun meanwhile
        self.conn.execute("""INSERT INTO ssh_keys (key_uuid, name, key_type, public_key, fingerprint, comment,
                                 dek_nonce, wrapped_dek, key_nonce, ciphertext, created_at, origin)
                             VALUES (:u, :n, :t, :p, :f, :c, :dn, :wd, :kn, :ct, :now, :o)""",
                          {'u': uuid, 'n': name, 't': public.split()[0], 'p': public_line, 'f': fp, 'c': comment,
                           'dn': dn, 'wd': wdek, 'kn': kn, 'ct': ct, 'now': int(time.time()), 'o': origin})
        return {'name': name, 'type': public.split()[0], 'fingerprint': fp, 'public_key': public_line}

    def _generate_mldsa(self, name: str, comment: str | None) -> dict:
        """An ML-DSA-87 key (pqsign.py): its 32-byte seed sealed as an SSH key's private half is, made inside the enclave when there
        is one. It signs the controller's own signatures beside an Ed25519 key and logs in nowhere."""
        from . import pqsign
        kek = None if self.enclave else self._need_kek()
        self._not_rotating()
        uuid, comment = secrets.token_hex(16), comment or f'storageforge:{name}'
        if self.enclave:
            with _enclave.Enclave(self.enclave) as e:
                made = self._guarded(e, e.generate, uuid, pqsign.KIND, comment)
            public = pqsign.public_raw(made['public_key'])
            dn, wdek, kn, ct = made['dek_nonce'], made['wrapped_dek'], made['key_nonce'], made['ciphertext']
        else:
            with SecretBuffer(pqsign.SEED_LEN) as seed, SecretBuffer(32) as dek:
                seed.buf[:] = os.urandom(pqsign.SEED_LEN)
                seed.length = pqsign.SEED_LEN
                public = pqsign.LocalSigner.from_seed(seed.view()).public
                dek.buf[:] = os.urandom(32)
                dek.length = 32
                dn, wdek = seal(kek, dek.view(), self._aad(uuid, 'dek'))
                kn, ct = seal(dek.view(), seed.view(), self._aad(uuid, 'key'))
        public_line = pqsign.public_line(public, comment)
        fp = pqsign.fingerprint(public)
        self._not_rotating()
        self.conn.execute("""INSERT INTO ssh_keys (key_uuid, name, key_type, public_key, fingerprint, comment,
                                 dek_nonce, wrapped_dek, key_nonce, ciphertext, created_at, origin)
                             VALUES (:u, :n, :t, :p, :f, :c, :dn, :wd, :kn, :ct, :now, 'generated')""",
                          {'u': uuid, 'n': name, 't': pqsign.KIND, 'p': public_line, 'f': fp, 'c': comment, 'dn': dn, 'wd': wdek, 'kn': kn,
                           'ct': ct, 'now': int(time.time())})
        return {'name': name, 'type': pqsign.KIND, 'fingerprint': fp, 'public_key': public_line}

    def generate_key(self, name: str, kind: str = 'ed25519', comment: str | None = None) -> dict:
        if kind == 'mldsa87':
            return self._generate_mldsa(name, comment)
        if self.enclave and kind == 'rsa':
            raise VaultError("the key enclave does not generate RSA keys; use ed25519 or import an RSA key with 'vault add'")
        if self.enclave and kind == 'ed25519':
            # made inside: the private half is never in this process, not even once.
            self._not_rotating()
            uuid, comment = secrets.token_hex(16), comment or f'storageforge:{name}'
            with _enclave.Enclave(self.enclave) as e:
                made = self._guarded(e, e.generate, uuid, 'ed25519', comment)
            public_line = made['public_key']
            fp = fingerprint(public_line)
            self._not_rotating()
            self.conn.execute("""INSERT INTO ssh_keys (key_uuid, name, key_type, public_key, fingerprint, comment,
                                     dek_nonce, wrapped_dek, key_nonce, ciphertext, created_at, origin)
                                 VALUES (:u, :n, :t, :p, :f, :c, :dn, :wd, :kn, :ct, :now, 'generated')""",
                              {'u': uuid, 'n': name, 't': public_line.split()[0], 'p': public_line, 'f': fp, 'c': comment, 'dn': made['dek_nonce'],
                               'wd': made['wrapped_dek'], 'kn': made['key_nonce'], 'ct': made['ciphertext'], 'now': int(time.time())})
            return {'name': name, 'type': public_line.split()[0], 'fingerprint': fp, 'public_key': public_line}
        key = ed25519.Ed25519PrivateKey.generate() if kind == 'ed25519' else rsa.generate_private_key(65537, 4096)
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption())
        return self._store_key(name, pem, None, comment, 'generated')

    def list_keys(self) -> list[dict]:
        return self.conn.dicts("""SELECT k.key_id, k.name, k.key_type AS type, k.fingerprint, k.created_at, k.disabled_at, k.origin,
                                         (SELECT count(*) FROM key_bindings b WHERE b.key_id = k.key_id) AS bindings
                                  FROM ssh_keys k ORDER BY k.name""")

    def public_key(self, name: str) -> str:
        v = self.conn.scalar('SELECT public_key FROM ssh_keys WHERE name = :n', {'n': name})
        if v is None:
            raise VaultError(f'No key named {name}')
        return v

    def remove_key(self, name: str) -> int:
        return self.conn.execute('DELETE FROM ssh_keys WHERE name = :n', {'n': name}).rowcount

    def lock_key_for_removal(self, name: str) -> str | None:
        """Within a write transaction, lock the key before checking bindings and return its fingerprint."""
        lock = ' FOR UPDATE' if self.conn.dialect == 'postgres' else ''
        return self.conn.scalar('SELECT fingerprint FROM ssh_keys WHERE name = :n' + lock, {'n': name})

    def decrypt_key(self, key_id: int, task: str = 'other') -> SecretBuffer | EnclaveKey:
        """The key, to hand to runner.ephemeral_agent. With the enclave it is not decrypted at all: what comes back is the row and
        the enclave's address, and the agent socket asks the enclave for each signature. task: the kind of work it is for, which
        the enclave limits and counts apart (scan, deploy, console, device, access, rotate, git)."""
        rows = self.conn.all("""SELECT key_uuid, dek_nonce, wrapped_dek, key_nonce, ciphertext, public_key, key_type FROM ssh_keys
                                WHERE key_id = :k AND disabled_at IS NULL""", {'k': key_id})
        if not rows:
            raise VaultError(f'key {key_id} is missing or disabled')
        uuid, dn, wd, kn, ct, public, key_type = rows[0]
        if key_type == 'mldsa87' and task != 'sign':      # its seed is no SSH key: no agent socket is ever served from it
            raise VaultError('an ML-DSA-87 key signs StorageForge\'s own signatures and logs in nowhere')
        if self.enclave:
            return EnclaveKey(self.enclave, {'key_uuid': uuid, 'dek_nonce': self._blob(dn), 'wrapped_dek': self._blob(wd), 'key_nonce': self._blob(kn),
                                             'ciphertext': self._blob(ct), 'public_key': public}, task)
        kek = self._need_kek()
        with open_into(kek, self._blob(dn), self._blob(wd), self._aad(uuid, 'dek')) as dek:
            return open_into(dek.view(), self._blob(kn), self._blob(ct), self._aad(uuid, 'key'))

    def signing_key(self, key_id: int):
        """The key to sign with, for deploy and agent requests, SSH certificates and overlay certificates: with the enclave the
        EnclaveKey as is, which signs inside it, else the key loaded from the decrypted buffer, which is wiped before this returns.
        Either has public_key() and sign(data). The caller looks the key up by name and says which key is missing."""
        buf = self.decrypt_key(key_id, 'sign')
        mldsa = self.conn.scalar('SELECT key_type FROM ssh_keys WHERE key_id = :k', {'k': key_id}) == 'mldsa87'
        if isinstance(buf, EnclaveKey):
            return EnclaveMlDsaKey(buf.address, buf.row, buf.task) if mldsa else buf
        try:
            if mldsa:           # an ML-DSA-87 key (pqsign.py): its seed, which LocalSigner expands; sign_mldsa as the enclave's
                from .pqsign import LocalSigner, PQSignError
                try:
                    return LocalSigner.from_seed(buf.view())
                except PQSignError:
                    raise VaultError(f'key {key_id} is not an ML-DSA-87 seed') from None
            return serialization.load_ssh_private_key(bytes(buf.view()), None)
        finally:
            buf.wipe()

    # device passwords: for gear that takes no SSH key. Each has its own key, wrapped as an SSH key's is
    def store_credential(self, name: str, username: str | None, password: str, enable_password: str | None = None, policy: dict | None = None,
                         made: dict | None = None) -> dict:
        """policy: what this secret may be released for and whether a release takes a step-up (policy_text). None: no policy, as
        every secret stored before 0.5.5 has none. made: how a step's secret was made (secretstore.py): {'kind', 'length', 'origin',
        'rotated_at'}, stored beside it in the clear, as its name is."""
        kek = None if self.enclave else self._need_kek()
        if not names.SECRET.fullmatch(name or ''):
            raise VaultError('a credential name is letters, digits, dot, dash and underscore')
        if not password:
            raise VaultError('a credential needs a password')
        self._not_rotating()
        uuid = secrets.token_hex(16)
        body = json.dumps({'password': password, 'enable': enable_password}).encode()
        text = policy_text(policy)
        if self.enclave:
            with _enclave.Enclave(self.enclave) as e:
                sealed = _asked(e.seal, uuid, body, 'credential', json.loads(text) if text else None)
            dn, wdek, n, ct = sealed['dek_nonce'], sealed['wrapped_dek'], sealed['nonce'], sealed['ciphertext']
            if sealed['policy'] != text:
                raise VaultError('the key enclave wrote the policy another way than this program does: nothing was stored')
        else:
            with SecretBuffer(32) as dek:
                dek.buf[:] = os.urandom(32)
                dek.length = 32
                dn, wdek = seal(kek, dek.view(), self._aad(uuid, 'dek'))
                n, ct = seal(dek.view(), body, self._aad(uuid, 'credential') + (b':' + text.encode() if text else b''))
        with self.conn.tx():
            self._not_rotating()          # again, after the sealing: a rotation may have begun meanwhile
            self.conn.execute('DELETE FROM device_credentials WHERE name = :n', {'n': name})
            made = made or {}
            self.conn.execute("""INSERT INTO device_credentials (cred_uuid, name, username, dek_nonce, wrapped_dek, nonce, ciphertext, created_at, policy_json,
                                                             secret_kind, secret_length, secret_origin, value_rotated_at)
                                 VALUES (:u, :n, :un, :dn, :wd, :non, :ct, :t, :p, :sk, :sl, :so, :vr)""",
                              {'u': uuid, 'n': name, 'un': username, 'dn': dn, 'wd': wdek, 'non': n, 'ct': ct, 't': made.get('created_at') or int(time.time()), 'p': text,
                               'sk': made.get('kind'), 'sl': made.get('length'), 'so': made.get('origin'), 'vr': made.get('rotated_at')})
        return {'name': name, 'username': username, 'policy': json.loads(text) if text else None}

    def credential(self, name: str, host: str | None = None, step: str | None = None, platform: str | None = None) -> dict:
        """{'username', 'password', 'enable'}. For the moment of connecting: a transport needs them as plain strings. host, step,
        platform: what it is wanted for. A secret with a policy is given only for what the policy names. With the enclave this
        is a release: the enclave checks the policy, takes a step-up for a secret marked sensitive, limits how often one secret
        leaves, and writes the release into the audit log itself."""
        rows = self.conn.all('SELECT cred_uuid, username, dek_nonce, wrapped_dek, nonce, ciphertext, policy_json FROM device_credentials WHERE name = :n', {'n': name})
        if not rows:
            raise VaultError(f'no credential named {name!r}')
        uuid, username, dn, wd, n, ct, policy = rows[0]
        named = {'step': release_name(step), 'host': release_name(host), 'platform': release_name(platform)}
        if not any(named.values()):
            named['step'] = 'unnamed'
        if self.enclave:
            log = AuditLog(self.db, self.conn, self.audit_key)
            try:
                body = log.release(uuid, {'dek_nonce': self._blob(dn), 'wrapped_dek': self._blob(wd), 'nonce': self._blob(n), 'ciphertext': self._blob(ct)},
                                   named, policy, self._token or presented_token())
            except (NotReleased, StepUpNeeded, ChainBroken, VaultLocked) as exc:
                # a release the enclave refused is written up here: one it made is written up by the enclave itself
                why = 'step-up' if isinstance(exc, StepUpNeeded) else 'policy' if isinstance(exc, NotReleased) else 'audit log' if isinstance(exc, ChainBroken) else str(exc)[:120]
                try:
                    log.append('vault', 'enclave.release', 'denied', named['host'] or None, None, {'secret': name, 'for': named, 'why': why})
                except VaultError:
                    pass
                raise
            return {'username': username, **json.loads(body)}
        kek = self._need_kek()
        if policy:          # whoever holds the vault secret opens it here; the policy still says what it is for
            said = json.loads(policy)
            for kind, what in (('steps', 'step'), ('hosts', 'host'), ('platforms', 'platform')):
                if said[kind] and named[what] not in said[kind]:
                    raise NotReleased(f'this secret is not released for that {what}: its policy names {", ".join(said[kind])}')
        with open_into(kek, self._blob(dn), self._blob(wd), self._aad(uuid, 'dek')) as dek:
            with open_into(dek.view(), self._blob(n), self._blob(ct), self._aad(uuid, 'credential') + (b':' + policy.encode() if policy else b'')) as body:
                return {'username': username, **json.loads(bytes(body.view()))}

    def list_credentials(self) -> list[dict]:
        rows = self.conn.dicts('SELECT name, username, created_at, rotated_at, policy_json AS policy FROM device_credentials ORDER BY name')
        return [r | {'policy': json.loads(r['policy']) if r['policy'] else None} for r in rows]

    def remove_credential(self, name: str) -> int:
        return self.conn.execute('DELETE FROM device_credentials WHERE name = :n', {'n': name}).rowcount

    def _next_lock(self, second_lock) -> tuple[bytes | None, str | None]:
        """(share, marker) of the vault after a rotation. second_lock: lock2.KEEP, None for no second lock, or (share, marker)."""
        if second_lock is lock2.KEEP:
            lock = self.second_lock()
            return (lock2.read_share(lock), json.dumps(lock, sort_keys=True, separators=(',', ':'))) if lock else (None, None)
        return second_lock or (None, None)

    def rotate_secret(self, new_secret: bytes | None, second_lock=lock2.KEEP, current: bytes | None = None) -> int:
        """Rewrap every DEK, the audit key and the verifier under a KEK derived from new_secret. current: the secret in force, which the enclave
        checks before it takes a new one (from the environment when not given). second_lock: left as it is unless
        said otherwise (None turns it off, (share, marker) turns it on: lock2.py). new_secret None, with the enclave: the same
        secret under a new salt, from what the enclave holds: a scheduled rewrap, which needs nobody to hand the secret over."""
        if self.enclave:
            return self._rotate_in_enclave(new_secret, second_lock, current)
        if new_secret is None:
            raise VaultError('the vault secret is needed to derive the KEK again')
        kek = self._need_kek()
        share, marker = self._next_lock(second_lock)
        p = dict(KDF_DEFAULTS)
        salt = os.urandom(16)
        new = derive_kek(new_secret, salt, p)
        if share:
            new.buf[:32] = lock2.mix(new.view(), share)
        marked = False
        try:
            self._mark_rotating()
            marked = True
            with self.conn.tx():
                # read inside the transaction, with writers held off by the mark, so no row is left under the old KEK
                def rewrap(uuid, dn, wd):
                    with open_into(kek, dn, wd, self._aad(uuid, 'dek')) as dek:
                        return seal(new.view(), dek.view(), self._aad(uuid, 'dek'))
                count = self._rewrap_rows(rewrap, lambda: int(time.time()))       # each row stamped when it is rewrapped
                vn, vct = seal(new.view(), VERIFIER, b'storageforge:verifier')
                an, act = seal(new.view(), self.audit_key.view(), b'storageforge:audit-key')
                self.conn.execute("""UPDATE vault_meta SET kdf_salt = :s, kdf_time_cost = :t, kdf_memory_kib = :m,
                                         kdf_lanes = :l, verifier_nonce = :vn, verifier = :v, audit_key_nonce = :an,
                                         audit_key_wrapped = :ak, rotated_at = :now, second_lock = :sl WHERE id = 1""",
                                  {'s': salt, 't': p['time_cost'], 'm': p['memory_kib'], 'l': p['lanes'], 'vn': vn,
                                   'v': vct, 'an': an, 'ak': act, 'now': int(time.time()), 'sl': marker})
        except BaseException:
            new.wipe()
            raise
        finally:
            if marked:
                self._unmark_rotating()
        self._kek.wipe()
        self._kek, self._secret = new, new_secret
        return count

    def _rewrap_rows(self, rewrap, now) -> int:
        """Rewrap the DEK of every row of SEALED_TABLES with rewrap(uuid, dek_nonce, wrapped_dek) -> (dek_nonce, wrapped_dek), inside the
        caller's transaction, stamping rotated_at with now() where the table keeps one. Returns how many ssh_keys rows it rewrapped."""
        count = 0
        for table, id_col, uuid_col, stamped in SEALED_TABLES:
            rows = self.conn.all(f'SELECT {id_col}, {uuid_col}, dek_nonce, wrapped_dek FROM {table}')
            stamp = ', rotated_at = :t' if stamped else ''
            for rid, uuid, dn, wd in rows:
                n2, w2 = rewrap(uuid, self._blob(dn), self._blob(wd))
                self.conn.execute(f'UPDATE {table} SET dek_nonce = :n, wrapped_dek = :w{stamp} WHERE {id_col} = :i',
                                  {'n': n2, 'w': w2, 'i': rid} | ({'t': now()} if stamped else {}))
            if table == 'ssh_keys':
                count = len(rows)
        return count

    def _rotate_in_enclave(self, new_secret: bytes | None, second_lock=lock2.KEEP, current: bytes | None = None) -> int:
        """The same rotation with the KEKs inside: the enclave derives the new one, rewraps each DEK without letting it out, and
        switches only when every row is written. If the transaction fails it is told to forget the new KEK, and nothing changed."""
        share, marker = self._next_lock(second_lock) if new_secret is not None else (None, self.conn.scalar('SELECT second_lock FROM vault_meta WHERE id = 1'))
        p = dict(KDF_DEFAULTS)
        salt = os.urandom(16)
        now = int(time.time())
        with _enclave.Enclave(self.enclave) as e:
            if new_secret is None:          # the secret and the share it holds, under a new salt: no step-up, and nothing new for anyone
                meta = _asked(e.rotate_begin, None, salt, p['time_cost'], p['memory_kib'], p['lanes'])
            else:
                # the enclave takes a new secret only from whoever has the one in force: given, held here, or in the environment
                current = current or self._secret or secret_from_env()
                meta = self._guarded(e, lambda *a, token=None: e.rotate_begin(*a, token=token, share=share, current=current), new_secret, salt, p['time_cost'], p['memory_kib'], p['lanes'])
            marked = False
            try:
                self._mark_rotating()
                marked = True
                with self.conn.tx():
                    # every row stamped with the one time this rotation began
                    count = self._rewrap_rows(lambda uuid, dn, wd: _asked(e.rewrap, uuid, dn, wd), lambda: now)
                    self.conn.execute("""UPDATE vault_meta SET kdf_salt = :s, kdf_time_cost = :t, kdf_memory_kib = :m, kdf_lanes = :l, verifier_nonce = :vn, verifier = :v,
                                             audit_key_nonce = :an, audit_key_wrapped = :ak, rotated_at = :now, second_lock = :sl WHERE id = 1""",
                                      {'s': salt, 't': p['time_cost'], 'm': p['memory_kib'], 'l': p['lanes'], 'vn': meta['verifier_nonce'], 'v': meta['verifier'],
                                       'an': meta['audit_key_nonce'], 'ak': meta['audit_key_wrapped'], 'now': now, 'sl': marker})
            except BaseException:
                if marked:
                    self._unmark_rotating()
                try:
                    e.close()
                    e.rotate_abort()
                except _enclave.EnclaveError:
                    pass                    # it is gone or locked: it holds no new KEK either way
                raise
            # The rows are written. An enclave that stops before this line comes back locked, and unlocks with the new secret.
            try:
                _asked(e.rotate_commit)
            finally:
                self._unmark_rotating()          # only now: until the enclave switches, a new seal would still go under the old KEK
        return count

    # host bindings
    @staticmethod
    def pattern_kind(pattern: str) -> str:
        try:
            ipaddress.ip_network(pattern, strict=False)
            return 'cidr' if '/' in pattern else 'host'
        except ValueError:
            return 'glob' if any(c in pattern for c in '*?[') else 'host'

    def bind(self, key_name: str, pattern: str, user: str, port: int = 22, actions: str = 'scan', priority: int = 100) -> int:
        kid = self.conn.scalar('SELECT key_id FROM ssh_keys WHERE name = :n', {'n': key_name})
        if kid is None:
            raise VaultError(f'No key named {key_name}')
        from .sshcerts import CA_KEY
        if key_name == CA_KEY:
            raise VaultError('the SSH CA signs certificates and logs in nowhere: bind another key')
        if self.conn.scalar('SELECT key_type FROM ssh_keys WHERE key_id = :k', {'k': kid}) == 'mldsa87':
            raise VaultError('an ML-DSA-87 key signs StorageForge\'s own signatures and logs in nowhere: bind an SSH key')
        bad = set(actions.split(',')) - {'scan', 'checksum', 'deploy', 'console'}
        if bad:
            raise VaultError(f'unknown action(s): {", ".join(sorted(bad))}; allowed: scan, checksum, deploy, console')
        return self.conn.scalar("""INSERT INTO key_bindings (key_id, host_pattern, pattern_kind, ssh_user, ssh_port,
                                       allowed_actions, priority, created_at)
                                   VALUES (:k, :p, :pk, :u, :port, :a, :pr, :now) RETURNING binding_id""",
                                {'k': kid, 'p': pattern, 'pk': self.pattern_kind(pattern), 'u': user, 'port': port,
                                 'a': actions, 'pr': priority, 'now': int(time.time())})

    def set_actions(self, binding_id: int, actions: str) -> int:
        bad = set(actions.split(',')) - {'scan', 'checksum', 'deploy', 'console'}
        if bad or not actions:
            raise VaultError(f'unknown action(s): {", ".join(sorted(bad)) or "none given"}; allowed: scan, checksum, deploy, console')
        return self.conn.execute('UPDATE key_bindings SET allowed_actions = :a WHERE binding_id = :b',
                                 {'a': actions, 'b': binding_id}).rowcount

    def unbind(self, binding_id: int) -> int:
        return self.conn.execute('DELETE FROM key_bindings WHERE binding_id = :b', {'b': binding_id}).rowcount

    def bindings(self) -> list[dict]:
        return self.conn.dicts("""SELECT b.binding_id, k.name AS key, b.host_pattern AS pattern, b.pattern_kind AS kind, b.ssh_user AS user,
                                         b.ssh_port AS port, b.allowed_actions AS actions, b.priority, k.fingerprint
                                  FROM key_bindings b JOIN ssh_keys k ON k.key_id = b.key_id
                                  ORDER BY b.priority, b.binding_id""")

    def resolve(self, host: str, action: str = 'scan') -> Binding:
        """Most specific binding wins: exact host > glob > CIDR (longest prefix), then lowest priority."""
        rows = self.conn.all("""SELECT b.binding_id, b.key_id, k.name, k.fingerprint, b.host_pattern, b.pattern_kind,
                                       b.ssh_user, b.ssh_port, b.allowed_actions, b.priority
                                FROM key_bindings b JOIN ssh_keys k ON k.key_id = b.key_id
                                WHERE k.disabled_at IS NULL""")
        ips = resolve_ips(host)
        best, denied = None, False
        for bid, kid, name, fp, pat, kind, user, port, actions, prio in rows:
            if kind == 'host' and (pat.lower() == host.lower() or _ip(pat) in ips):
                score = (3, len(pat))
            elif kind == 'glob' and fnmatch.fnmatch(host.lower(), pat.lower()):
                score = (2, len(pat.replace('*', '')))
            elif kind == 'cidr' and any(ip in ipaddress.ip_network(pat, strict=False) for ip in ips):
                score = (1, ipaddress.ip_network(pat, strict=False).prefixlen)
            else:
                continue
            if action not in actions.split(','):
                denied = True
                continue
            cand = (score, -prio, Binding(bid, kid, name, fp, pat, user, port, actions.split(',')))
            if best is None or cand[:2] > best[:2]:
                best = cand
        if best is None:
            why = f'a binding matches {host} but does not allow "{action}"' if denied else f'no key is bound to {host}'
            raise NoBinding(why + '. Add one with: storageforge-index vault bind --key <name> --host <host|glob|cidr> --user <user>')
        return best[2]


class AuditLog:
    """Append-only, hash-chained log. Each entry's MAC covers the previous entry's hash, so a
    deleted, reordered or edited row breaks verification. The DB also rejects UPDATE/DELETE."""

    def __init__(self, db, conn, mac_key: SecretBuffer | None):
        self.db, self.conn, self.key = db, conn, mac_key

    def _digest(self, prev: str, payload: str, alg: str) -> str:
        msg = prev.encode() + payload.encode()
        if alg == 'hmac-sha256':
            if self.key is None:
                raise VaultLocked('unlock the vault to verify HMAC audit entries')
            if isinstance(self.key, EnclaveMacKey):
                return self.key.mac(prev, payload)
            return hmac.new(bytes(self.key.view()), msg, hashlib.sha256).hexdigest()
        return hashlib.sha256(msg).hexdigest()

    def append(self, actor: str, action: str, outcome: str, host: str | None = None, key_fp: str | None = None,
               detail: dict | None = None) -> str:
        alg = 'hmac-sha256' if self.key is not None else 'sha256'
        ts = time.time_ns() // 1000
        detail_json = json.dumps(detail or {}, sort_keys=True, separators=(',', ':'), default=str)
        with self.conn.tx():
            if self.db.dialect == 'postgres':
                self.conn.execute('SELECT pg_advisory_xact_lock(727274)')
            prev = self.conn.scalar('SELECT entry_hash FROM audit_log ORDER BY audit_id DESC LIMIT 1') or GENESIS
            payload = json.dumps([ts, actor, action, host, key_fp, outcome, detail_json], separators=(',', ':'))
            try:
                h = self._signed_as_head(prev, payload) if alg == 'hmac-sha256' and isinstance(self.key, EnclaveMacKey) else self._digest(prev, payload, alg)
            except VaultLocked:
                if not isinstance(self.key, EnclaveMacKey):
                    raise
                # a locked enclave is a locked vault: the entry is still written, chained without the key, and counted by unkeyed()
                alg = 'sha256'
                h = self._digest(prev, payload, alg)
            self.conn.execute("""INSERT INTO audit_log (ts_us, actor, action, target_host, key_fingerprint, outcome,
                                     detail_json, hash_alg, prev_hash, entry_hash)
                                 VALUES (:ts, :a, :ac, :h, :fp, :o, :d, :alg, :p, :e)""",
                              {'ts': ts, 'a': actor, 'ac': action, 'h': host, 'fp': key_fp, 'o': outcome,
                               'd': detail_json, 'alg': alg, 'p': prev, 'e': h})
        return h

    # ── the head of the chain, kept by the key enclave (roadmap section 14) ──
    # The enclave remembers the entry it signed last. A log cut short in the database no longer ends there, and whoever holds the
    # database cannot make the enclave forget. What it cannot tell apart from a cut, it is shown: entries others wrote after its
    # head (a command with an enclave of its own, entries chained without the key while it was locked) are led past it one by one.
    def _signed_as_head(self, prev: str, payload: str) -> str:
        try:
            return self.key.mac(prev, payload, True)
        except ChainBroken:
            pass
        try:
            self.catch_up()
            return self.key.mac(prev, payload, True)
        except ChainBroken:
            # The log was cut or changed. The entry is still written and keyed, since an audit log that stops taking entries hides
            # more than it shows; the enclave keeps the head it had, and verifying and the notification center say so.
            return self.key.mac(prev, payload)

    def _id_of(self, entry_hash: str) -> int | None:
        return 0 if entry_hash == GENESIS else self.conn.scalar('SELECT audit_id FROM audit_log WHERE entry_hash = :h', {'h': entry_hash})

    def catch_up(self) -> dict:
        """Lead the enclave from the head it remembers to the end of the log. Raises ChainBroken where the log does not hold that
        head (nor the entry before it, when the last one signed was never written), or where an entry after it does not follow."""
        with _enclave.Enclave(self.key.address) as e:
            chain = _asked(e.chain)
            start = chain.get('head')
            if not start:
                return chain
            at = self._id_of(start)
            if at is None and chain.get('prior'):
                start = chain['prior']
                at = self._id_of(start)
            if at is None:
                try:          # shown where the log ends now, the enclave notes for itself that it does not lead there: its own count says so
                    e.advance(self.conn.scalar('SELECT entry_hash FROM audit_log ORDER BY audit_id DESC LIMIT 1') or GENESIS, [])
                except _enclave.EnclaveError:
                    pass
                raise ChainBroken('the audit log does not hold the entry the key enclave signed last: entries were removed from it')
            while True:
                rows = self.conn.all("""SELECT audit_id, ts_us, actor, action, target_host, key_fingerprint, outcome, detail_json, hash_alg, entry_hash
                                        FROM audit_log WHERE audit_id > :a ORDER BY audit_id LIMIT 200""", {'a': at})
                if not rows:
                    return chain
                entries, size = [], 0
                for aid, ts, actor, action, host, fp, outcome, d, alg, h in rows:
                    payload = json.dumps([ts, actor, action, host, fp, outcome, d], separators=(',', ':'))
                    size += len(payload) + 100
                    if entries and size > 512 << 10:
                        break
                    entries.append((alg, payload, h))
                    at = aid
                chain = _asked(e.advance, start, entries)
                start = entries[-1][2]

    def head_check(self) -> dict:
        """Whether the log still ends where the key enclave last signed it. {'enclave': False} without the enclave. 'ok' is None
        where it cannot be asked (locked)."""
        if not isinstance(self.key, EnclaveMacKey):
            return {'enclave': False}
        try:
            chain = self.catch_up()
        except ChainBroken as exc:
            return {'enclave': True, 'ok': False, 'why': str(exc)}
        except VaultLocked as exc:
            return {'enclave': True, 'ok': None, 'why': str(exc)}
        last = self.conn.scalar('SELECT entry_hash FROM audit_log ORDER BY audit_id DESC LIMIT 1') or GENESIS
        head = chain.get('head')
        out = {'enclave': True, 'signed': chain.get('appended', 0), 'taken_in': chain.get('taken_in', 0), 'unwritten': chain.get('unwritten', 0), 'releases_unwritten': chain.get('releases_unwritten', 0)}
        if not head:
            return {**out, 'ok': True, 'why': 'the key enclave has signed no entry since it started: it takes the log as it finds it at the next one'}
        if head == last:
            return {**out, 'ok': True, 'why': 'the log ends at the entry the key enclave signed last'}
        if chain.get('prior') == last:
            release = bool(chain.get('head_release'))
            return {**out, 'ok': not release, 'why': 'the key enclave released a secret and the entry it made for that is not in the log' if release
                    else 'the entry the key enclave signed last was not written: a write that failed'}
        return {**out, 'ok': False, 'why': 'the log does not end at the entry the key enclave signed last'}

    def accept_head(self, token: str | None = None) -> dict:
        """A person takes the log as it is now: the enclave's head is set to its last entry. Once step-up is on this takes a token."""
        last = self.conn.scalar('SELECT entry_hash FROM audit_log ORDER BY audit_id DESC LIMIT 1') or GENESIS
        with _enclave.Enclave(self.key.address) as e:
            return _asked(e.chain_accept, last, token or presented_token())

    def release(self, uuid: str, row: dict, named: dict, policy: str | None, token: str | None) -> bytes:
        """A secret released by the enclave, with the entry the enclave made for it written into the log in the same transaction.
        The enclave signs that entry after the log's last one before it hands the secret over, so a release that is not written
        here leaves a log that no longer ends where the enclave says. A secret is not released into a log that was cut."""
        ts = time.time_ns() // 1000
        with self.conn.tx():
            if self.db.dialect == 'postgres':
                self.conn.execute('SELECT pg_advisory_xact_lock(727274)')
            prev = self.conn.scalar('SELECT entry_hash FROM audit_log ORDER BY audit_id DESC LIMIT 1') or GENESIS
            with _enclave.Enclave(self.key.address) as e:
                try:
                    plain, entry = _asked(e.release, uuid, row, named, ts, prev, 'credential', policy, token)
                except ChainBroken:
                    self.catch_up()
                    plain, entry = _asked(e.release, uuid, row, named, ts, prev, 'credential', policy, token)
            self.conn.execute("""INSERT INTO audit_log (ts_us, actor, action, target_host, key_fingerprint, outcome,
                                     detail_json, hash_alg, prev_hash, entry_hash)
                                 VALUES (:ts, :a, :ac, :h, NULL, :o, :d, 'hmac-sha256', :p, :e)""",
                              {'ts': entry['ts'], 'a': entry['actor'], 'ac': entry['action'], 'h': entry['host'], 'o': entry['outcome'],
                               'd': entry['detail_json'], 'p': entry['prev'], 'e': entry['hash']})
        return plain

    def tail(self, limit: int = 50) -> list[dict]:
        rows = self.conn.all("""SELECT audit_id, ts_us, actor, action, target_host, key_fingerprint, outcome, detail_json
                                FROM audit_log ORDER BY audit_id DESC LIMIT :l""", {'l': limit})
        return [{'id': r[0], 'ts': r[1] / 1e6, 'actor': r[2], 'action': r[3], 'host': r[4], 'key': r[5],
                 'outcome': r[6], 'detail': json.loads(r[7] or '{}')} for r in rows]

    def unkeyed(self) -> dict:
        """How much of the chain a database writer could rewrite. Entries written while the vault was locked carry a
        plain SHA-256 (no key): anyone who can write the database could replace them, and every entry after them, with
        a chain that still verifies. Expected for the first entries before vault init; suspicious after keyed ones."""
        first_keyed = self.conn.scalar("SELECT min(audit_id) FROM audit_log WHERE hash_alg = 'hmac-sha256'")
        total = self.conn.scalar("SELECT count(*) FROM audit_log WHERE hash_alg <> 'hmac-sha256'") or 0
        later = self.conn.all("""SELECT min(audit_id), count(*) FROM audit_log
                                WHERE hash_alg <> 'hmac-sha256' AND audit_id > :k""", {'k': first_keyed or 0})[0] \
            if first_keyed else (None, 0)
        return {'unkeyed': total, 'unkeyed_after_keyed': later[1] or 0, 'first_unkeyed_after_keyed': later[0]}

    def verify(self) -> tuple[bool, int, int | None]:
        prev, n = GENESIS, 0
        for aid, ts, actor, action, host, fp, outcome, d, alg, p, e in self.conn.all(
                """SELECT audit_id, ts_us, actor, action, target_host, key_fingerprint, outcome, detail_json, hash_alg,
                          prev_hash, entry_hash FROM audit_log ORDER BY audit_id"""):
            payload = json.dumps([ts, actor, action, host, fp, outcome, d], separators=(',', ':'))
            if p != prev or not hmac.compare_digest(self._digest(prev, payload, alg), e):
                return False, n, aid
            prev, n = e, n + 1
        return True, n, None
