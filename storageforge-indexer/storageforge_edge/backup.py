"""storageforge-edge backup and restore: the database, the keys, the certificates and the sign-in service in one age-encrypted file.

    inside, a tar.gz:  manifest.json  {"format": "storageforge-edge-backup", "version": 1, "controller": <fingerprint>,
                                       "created_at": ..., "storageforge": <version>, "files": {name: sha256}}
                       edge.db        a consistent copy (SQLite's online backup), taken while the controller runs
                       signing.key  audit.key  dns.seal (the seal key DNS hosts' tokens are sealed to, edgedns.py)
                       dns/           db/pdns.sqlite3 (a consistent copy: the hidden primary's zones and its DNSSEC keys, so the DS
                                      records at the registrar stay true after a restore)
                       tls/           tls.crt  tls.key  internal.crt  internal.key   (from the TLS folder, tls.tls_dir)
                       authelia/      configuration.yml  users_database.yml  secrets/{jwt,session,storage_key}
                                      db.sqlite3 (a consistent copy: the users' TOTP and WebAuthn registrations)  assets/*
                                      (from the sign-in service's folder, authelia.folder)

The file is an age file (age-encryption.org/v1), in one of two ways:

- **A passphrase** (the default): age's scrypt recipient, written here in Python to age's specification, so `age -d` opens it
  too. The file key is wrapped with ChaCha20-Poly1305 under scrypt(passphrase) and the payload is ChaCha20-Poly1305 with 256-bit
  keys: symmetric, which a quantum computer does not break. This is the main controller's approach as well (storageforge_index/
  backup.py: a key from a secret, then an AEAD), in age's format as the spec asks. The work factor is 2^18, age's own.
- **Recipients** (`--recipient`), through the age program (1.3 or later in the image: Wolfi's age 1.4). Only post-quantum hybrid
  recipients are taken, age1pq1… (ML-KEM-768 with X25519, made with `age-keygen -pq`). ML-KEM-768, not 1024, is what age has: that
  is a listed exception of the inventory. A classical recipient (age1… X25519, or an ssh key) is refused unless
  --allow-classical-recipient says so, and then the backup is recorded as a classical exception, with who and when.

Restore refuses a backup made by another controller (another signing-key fingerprint) over a data folder that holds a controller,
unless --force; what was there is moved aside into the data folder's replaced-<time>/, never deleted. The backup's signing key must
be the one its manifest names. Restore is for a stopped controller: in the container, `docker compose stop edge` first.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from storageforge_index import __version__

from . import authelia, keys, store, tls

FORMAT, VERSION = 'storageforge-edge-backup', 1
FILES = ('signing.key', 'audit.key', 'dns.seal')                                # beside edge.db
TLS_FILES = ('tls.crt', 'tls.key', 'internal.crt', 'internal.key')                # tls/ in the archive
AUTHELIA_FILES = ('configuration.yml', 'users_database.yml', 'secrets/jwt', 'secrets/session', 'secrets/storage_key',
                  'db.sqlite3', 'assets/logo.png', 'assets/favicon.ico')         # authelia/ in the archive
DNS_FILES = ('db/pdns.sqlite3',)                                                # dns/ in the archive (dnsprimary.folder)
MEMBERS = ('edge.db', *FILES, *(f'tls/{n}' for n in TLS_FILES), *(f'authelia/{n}' for n in AUTHELIA_FILES), *(f'dns/{n}' for n in DNS_FILES))
AGE_HEADER = b'age-encryption.org/v1'
SCRYPT_LABEL = b'age-encryption.org/v1/scrypt'
WORK_FACTOR = 18               # age's default: scrypt N = 2^18, 256 MiB
MAX_WORK_FACTOR = 20           # the most a restore spends (1 GiB), so a crafted file cannot take the host's memory
CHUNK = 64 * 1024
MIN_PASSPHRASE = 12
PQ_RECIPIENT = re.compile(r'age1pq1[02-9ac-hj-np-z]{100,4000}')
CLASSICAL_RECIPIENT = re.compile(r'age1[02-9ac-hj-np-z]{58}|ssh-(ed25519|rsa) [A-Za-z0-9+/=]{20,2000}( .*)?')
MAX_ARCHIVE = 2 * 1024 ** 3


class BackupError(ValueError):
    pass


# ── age, the scrypt recipient (C2SP age v1) ─────────────────────────
def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode('ascii').rstrip('=')


def _unb64(text: str) -> bytes:
    if not re.fullmatch(r'[A-Za-z0-9+/]*', text) or len(text) % 4 == 1:
        raise BackupError('the age header is damaged')
    return base64.b64decode(text + '=' * (-len(text) % 4))


def _hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def _scrypt_key(passphrase: bytes, salt: bytes, log_n: int) -> bytes:
    return Scrypt(salt=SCRYPT_LABEL + salt, length=32, n=2 ** log_n, r=8, p=1).derive(passphrase)


def _stream(key: bytes, src, out, encrypt: bool) -> None:
    """age's STREAM: 64 KiB chunks, each sealed with an 11-byte counter and a last-chunk flag as the nonce."""
    aead, n = ChaCha20Poly1305(key), 0
    size = CHUNK if encrypt else CHUNK + 16
    chunk = src.read(size)
    while True:
        following = src.read(size)
        last = not following
        nonce = n.to_bytes(11, 'big') + (b'\x01' if last else b'\x00')
        if encrypt:
            out.write(aead.encrypt(nonce, chunk, None))
        else:
            if not last and len(chunk) != size or last and not chunk:
                raise BackupError('the backup is cut short or damaged')
            try:
                out.write(aead.decrypt(nonce, chunk, None))
            except InvalidTag:
                raise BackupError('the backup is damaged or cut short') from None
        if last:
            return
        chunk, n = following, n + 1


def age_encrypt_passphrase(src, out, passphrase: bytes, log_n: int = WORK_FACTOR) -> None:
    file_key, salt = os.urandom(16), os.urandom(16)
    body = ChaCha20Poly1305(_scrypt_key(passphrase, salt, log_n)).encrypt(bytes(12), file_key, None)
    header = AGE_HEADER + b'\n-> scrypt ' + _b64(salt).encode() + b' ' + str(log_n).encode() + b'\n' + _b64(body).encode() + b'\n---'
    mac = hmac.new(_hkdf(file_key, b'', b'header'), header, hashlib.sha256).digest()
    out.write(header + b' ' + _b64(mac).encode() + b'\n')
    nonce = os.urandom(16)
    out.write(nonce)
    _stream(_hkdf(file_key, nonce, b'payload'), src, out, True)


def _read_header(src) -> tuple[list[tuple[list[str], bytes]], bytes, bytes]:
    """([(stanza arguments, body)], the header up to ---, the MAC) of an age file, or BackupError."""
    first = src.readline(64)
    if first.rstrip(b'\n') != AGE_HEADER:
        raise BackupError('that is not an age file (age-encryption.org/v1)')
    header, stanzas = first, []
    while True:
        line = src.readline(4096)
        if not line.endswith(b'\n'):
            raise BackupError('the age header is damaged')
        if line.startswith(b'---'):
            header += b'---'
            mac = line[4:].rstrip(b'\n').decode('ascii', 'replace')
            return stanzas, header, _unb64(mac)
        if not line.startswith(b'-> ') or len(stanzas) > 20:
            raise BackupError('the age header is damaged')
        header += line
        args, body = line[3:].rstrip(b'\n').decode('ascii', 'replace').split(' '), b''
        while True:
            part = src.readline(80)
            if not part.endswith(b'\n'):
                raise BackupError('the age header is damaged')
            header += part
            body += _unb64(part.rstrip(b'\n').decode('ascii', 'replace'))
            if len(part.rstrip(b'\n')) < 64:
                break
        stanzas.append((args, body))


def age_kinds(path) -> list[str]:
    """The recipient types of an age file's stanzas: ['scrypt'], ['mlkem768x25519', ...], ['X25519'], ..."""
    with open(path, 'rb') as f:
        return [args[0] for args, _ in _read_header(f)[0]]


def age_decrypt_passphrase(src, out, passphrase: bytes) -> None:
    stanzas, header, mac = _read_header(src)
    if len(stanzas) != 1 or stanzas[0][0][0] != 'scrypt':
        raise BackupError('this backup was made for recipients, not with a passphrase: restore it with --identity')
    args, body = stanzas[0]
    if len(args) != 3 or not re.fullmatch(r'[1-9][0-9]?', args[2]):
        raise BackupError('the age header is damaged')
    log_n = int(args[2])
    if log_n > MAX_WORK_FACTOR:
        raise BackupError(f'the backup asks for scrypt work factor {log_n}, more than the {MAX_WORK_FACTOR} a restore spends')
    salt = _unb64(args[1])
    if len(salt) != 16 or len(body) != 32:
        raise BackupError('the age header is damaged')
    try:
        file_key = ChaCha20Poly1305(_scrypt_key(passphrase, salt, log_n)).decrypt(bytes(12), body, None)
    except InvalidTag:
        raise BackupError('wrong passphrase (or the backup is damaged)') from None
    if not hmac.compare_digest(hmac.new(_hkdf(file_key, b'', b'header'), header, hashlib.sha256).digest(), mac):
        raise BackupError('the backup\'s header has been changed')
    nonce = src.read(16)
    if len(nonce) != 16:
        raise BackupError('the backup is cut short')
    _stream(_hkdf(file_key, nonce, b'payload'), src, out, False)


# ── recipients, through the age program ─────────────────────────────
def recipient_kind(text: str) -> str:
    """'hybrid' for an age1pq1 recipient, 'classical' for X25519 or an ssh key; BackupError for anything else."""
    text = (text or '').strip()
    if PQ_RECIPIENT.fullmatch(text):
        return 'hybrid'
    if CLASSICAL_RECIPIENT.fullmatch(text):
        return 'classical'
    raise BackupError(f'{text[:24]}… is not an age recipient this backup takes (age1pq1… from age-keygen -pq)')


def _age() -> str:
    path = shutil.which('age')
    if not path:
        raise BackupError('the age program is not installed here: back up with a passphrase, or install age 1.3 or later')
    return path


def _run_age(args: list[str]) -> None:
    done = subprocess.run([_age(), *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=3600, check=False)
    if done.returncode != 0:
        raise BackupError(f'age said: {done.stderr.decode("utf-8", "replace").strip()[:500]}')


# ── the archive ─────────────────────────────────────────────────────
def _where(data: Path, name: str) -> Path:
    """Where an archive member lives on disk, for the data folder data."""
    if name.startswith('tls/'):
        return tls.tls_dir(data) / name[4:]
    if name.startswith('authelia/'):
        return authelia.folder(data) / name[9:]
    if name.startswith('dns/'):
        from . import dnsprimary
        return dnsprimary.folder(data) / name[4:]
    return data / name


def _sqlite_copy(path: Path, scratch: Path) -> bytes:
    """A consistent copy of a SQLite database that may be in use (the online backup API)."""
    copy = scratch / f'.backup-{os.urandom(4).hex()}.db'
    try:
        src = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
        dst = sqlite3.connect(str(copy))
        try:
            os.chmod(copy, 0o600)
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        return copy.read_bytes()
    finally:
        copy.unlink(missing_ok=True)


def _archive(ctl, out_path: Path) -> dict:
    """The tar.gz of the data folder, the TLS folder and the sign-in service's folder at out_path; returns its manifest."""
    members = {}
    for name in MEMBERS:
        path = _where(ctl.path, name)
        if not path.exists():
            continue
        members[name] = _sqlite_copy(path, ctl.path) if name.endswith(('.db', '.sqlite3')) else keys.read_private(path, 64 * 1024 * 1024)
    manifest = {'format': FORMAT, 'version': VERSION, 'controller': ctl.fingerprint, 'created_at': int(time.time()),
                'storageforge': __version__, 'files': {n: hashlib.sha256(b).hexdigest() for n, b in members.items()}}
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as raw, tarfile.open(fileobj=raw, mode='w:gz') as tar:
        for name, data in [('manifest.json', json.dumps(manifest, indent=1, sort_keys=True).encode()), *members.items()]:
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode, ti.mtime = len(data), 0o600, manifest['created_at']
            tar.addfile(ti, io.BytesIO(data))
    return manifest


def backup(ctl, out, actor: str, passphrase: bytes | None = None, recipients=(), allow_classical: bool = False) -> dict:
    """Writes the backup to out (a new file). Returns {manifest, encryption, size}."""
    out = Path(out)
    if out.exists() or out.is_symlink():
        raise BackupError(f'{out} is there already: a backup never overwrites a file')
    recipients = [r.strip() for r in recipients if r and r.strip()]
    if bool(passphrase) == bool(recipients):
        raise BackupError('give a passphrase or recipients (--recipient age1pq1…), one of the two')
    if passphrase is not None and len(passphrase) < MIN_PASSPHRASE:
        raise BackupError(f'a backup passphrase is at least {MIN_PASSPHRASE} characters')
    kinds = [recipient_kind(r) for r in recipients]
    if 'classical' in kinds and not allow_classical:
        raise BackupError('a classical recipient (age1… X25519 or an ssh key) is refused: use one from age-keygen -pq, or record an '
                          'exception with --allow-classical-recipient')
    encryption = 'passphrase' if passphrase else 'age-classical' if 'classical' in kinds else 'age-pq'
    tmp = ctl.path / f'.backup-{os.urandom(4).hex()}.tar.gz'
    try:
        manifest = _archive(ctl, tmp)
        part = out.with_name(f'.{out.name}.{os.urandom(4).hex()}.part')
        try:
            if passphrase:
                fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with open(tmp, 'rb') as src, os.fdopen(fd, 'wb') as dst:
                    age_encrypt_passphrase(src, dst, passphrase)
            else:
                args = ['--encrypt', '--output', str(part)]
                for r in recipients:
                    args += ['--recipient', r]
                _run_age([*args, str(tmp)])
                os.chmod(part, 0o600)
            os.link(part, out)          # never over a file that appeared meanwhile
        finally:
            part.unlink(missing_ok=True)
    finally:
        tmp.unlink(missing_ok=True)
    size = out.stat().st_size
    with ctl.connect() as conn, store.tx(conn):
        record = {'at': manifest['created_at'], 'by': actor, 'encryption': encryption, 'recipients': len(recipients), 'size': size}
        store.set_setting(conn, 'last_backup', json.dumps(record, sort_keys=True))
        ctl.audit(conn, actor, 'backup', 'ok', out.name, {'encryption': encryption, 'recipients': len(recipients), 'bytes': size,
                                                          'fingerprint': manifest['controller'],
                                                          **({'exception': 'classical age recipient allowed by --allow-classical-recipient'}
                                                             if encryption == 'age-classical' else {})})
    return {'manifest': manifest, 'encryption': encryption, 'size': size}


def _open(path, passphrase: bytes | None, identity, work: Path) -> Path:
    """The decrypted tar.gz of a backup, in work."""
    plain = work / 'backup.tar.gz'
    if identity:
        _run_age(['--decrypt', '--identity', str(identity), '--output', str(plain), str(path)])
        return plain
    if not passphrase:
        raise BackupError('give the passphrase, or --identity for a backup made for recipients')
    fd = os.open(plain, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with open(path, 'rb') as src, os.fdopen(fd, 'wb') as dst:
        age_decrypt_passphrase(src, dst, passphrase)
    return plain


def read(path, passphrase: bytes | None = None, identity=None) -> tuple[dict, dict[str, bytes]]:
    """(manifest, {name: bytes}) of a backup, each file checked against the manifest and the signing key against its fingerprint."""
    with tempfile.TemporaryDirectory(prefix='sfedge-restore-') as tmp:
        plain = _open(path, passphrase, identity, Path(tmp))
        if plain.stat().st_size > MAX_ARCHIVE:
            raise BackupError('the backup is larger than a backup of an edge controller can be')
        files: dict[str, bytes] = {}
        try:
            with tarfile.open(plain, mode='r:gz') as tar:
                for ti in tar:
                    if not ti.isfile() or ti.name not in ('manifest.json', *MEMBERS) or ti.name in files:
                        raise BackupError(f'the backup holds {ti.name[:60]!r}, which an edge backup does not')
                    files[ti.name] = tar.extractfile(ti).read()
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise BackupError(f'the backup\'s archive is damaged: {exc}') from None
    try:
        manifest = json.loads(files.pop('manifest.json'))
    except (KeyError, ValueError):
        raise BackupError('the backup has no manifest: it is not an edge controller\'s backup') from None
    if not isinstance(manifest, dict) or manifest.get('format') != FORMAT or manifest.get('version') != VERSION:
        raise BackupError('that is not an edge controller\'s backup, or one this version does not read')
    if set(files) != set(manifest.get('files', {})) or not {'edge.db', 'signing.key', 'audit.key'} <= set(files):
        raise BackupError('the backup\'s files are not the ones its manifest lists')
    for name, data in files.items():
        if hashlib.sha256(data).hexdigest() != manifest['files'][name]:
            raise BackupError(f'{name} in the backup does not match its manifest')
    with tempfile.TemporaryDirectory(prefix='sfedge-key-') as tmp:
        keys.write_private(Path(tmp) / 'k', files['signing.key'])
        if keys.load(Path(tmp) / 'k').fingerprint != manifest.get('controller'):
            raise BackupError('the backup\'s signing key is not the one its manifest names')
    return manifest, files


def restore(data, path, actor: str, passphrase: bytes | None = None, identity=None, force: bool = False) -> dict:
    """Restores a backup into the data folder data. Returns {manifest, replaced, audit_ok}."""
    from .controller import Controller, data_dir
    manifest, files = read(path, passphrase, identity)
    where = data_dir(data)
    here = None
    if (where / 'signing.key').exists():
        here = keys.load(where / 'signing.key').fingerprint
    if here and here != manifest['controller'] and not force:
        raise BackupError(f'this backup is of controller {manifest["controller"][:16]}…, and {where} holds controller {here[:16]}…: '
                          'restore refuses to replace one controller with another. Give --force to do it anyway; what is there '
                          'is kept in a replaced-<time> folder')
    where.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(where, 0o700)
    replaced = None
    extra = ('edge.db-wal', 'edge.db-shm', 'authelia/db.sqlite3-wal', 'authelia/db.sqlite3-shm')
    present = [n for n in (*MEMBERS, *extra) if _where(where, n).exists()]
    if present:
        replaced = where / f'replaced-{time.strftime("%Y%m%d-%H%M%S")}-{os.urandom(2).hex()}'
        replaced.mkdir(mode=0o700)
        for n in present:
            (replaced / n).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.move(str(_where(where, n)), str(replaced / n))     # the TLS and sign-in folders may be other volumes
    for name, data_ in files.items():
        dest = _where(where, name)
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        keys.write_private(dest, data_)
    ctl = Controller(where)
    with ctl.connect() as conn:
        ok, n, bad = ctl.verify_audit(conn)
        with store.tx(conn):
            ctl.audit(conn, actor, 'restore', 'ok', Path(path).name,
                      {'fingerprint': manifest['controller'], 'made_at': manifest['created_at'], 'forced': bool(force and here and here != manifest['controller']),
                       'replaced': replaced.name if replaced else None, 'audit_entries': n, 'audit_ok': ok})
    return {'manifest': manifest, 'replaced': str(replaced) if replaced else None, 'audit_ok': ok, 'audit_bad': bad}
