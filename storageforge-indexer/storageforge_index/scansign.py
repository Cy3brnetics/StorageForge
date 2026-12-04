"""Signed scan payloads: every byte a host sends a scan is signed on the host, and checked here before any of it is used.

    host                                               this machine
    ────                                               ────────────
    the scan's command | tee ──► stdout ──ssh──►       hashes what arrives (sha256)
          └─► sha256 of exactly those bytes
    "storageforge-scan-v1\\n<nonce>\\n<sha256>\\n"
    signed with ssh-keygen -Y sign -n storageforge-scan  ──stderr, last line──►  SFSIG1 <sha256> <signature> [why Ed25519 alone]
    and, where its openssl is 3.5 or later, with
    its ML-DSA-87 key too (pqsign.BASH_SIGN)              the digests agree, and the signature verifies with the keys pinned
                                                       for this host: the data is used. Anything else: it is not.

The nonce is new for every command, so an old signed payload cannot be played again, and one stream's payload cannot stand
in for another's. The key that signs is, in order: the scan signing key the read-only scan access setup made
(/usr/local/lib/storageforge/scan-sign, readable only by the storageforge-scan group, its public half pinned when StorageForge
ran that setup over a connection that accepted only the confirmed host key), or the host's own SSH host key when the scan logs
in as root (already pinned in known_hosts, since the scan's connection proved it). The namespace keeps these signatures from
meaning anything to SSH, git or anything else that verifies SSHSIG.

Both ends are StorageForge's, so by the owner's post-quantum directive the signature is hybrid wherever the host can make it: the
SSHSIG block, then the SFSIG-MLDSA87 v1 block (pqsign.py) by the ML-DSA-87 key the same setup made beside the scan signing key
(scan-sign-mldsa87, openssl genpkey). Its raw public half is pinned beside the Ed25519 key, by the setup or by the first hybrid
signature whose Ed25519 half the pinned key made: trust on first use, as for the Ed25519 key itself, since the SSHSIG covers the nonce
and the payload's hash and never the ML-DSA-87 key. Once pinned it is required, as pqsign's verification rule says: a payload with the
Ed25519 half alone is refused, and only forgetting the host's signing key (an admin action) lets it back to Ed25519 alone. A host whose
openssl is older than 3.5 signs with Ed25519 alone and says why; the crypto inventory lists it as needing action.

What it does not do: a host whose scan account is taken over can sign whatever that account sends, because the account is what
reads the host. It proves the payload came from the host the key belongs to, unchanged, and for this request. docs/security.md.

A host that has never signed and cannot (no key it can read, OpenSSH older than 8.0) says why, and its payloads count as unsigned:
used, and shown as unsigned, unless the site requires signed scans (setting scans.require_signed), when they are refused like a bad one.
A host that has signed before is never downgraded quietly: unsigned, or a new key, is refused until a person forgets its key.
"""
from __future__ import annotations

import base64
import hashlib
import io
import os
import secrets
import struct
import subprocess
import tempfile
import time

from . import names, pqsign
from .remote import RemoteError, known_host_entries
from .sshwire import fingerprint_of_line

NAMESPACE = 'storageforge-scan'
VERSION = 'storageforge-scan-v1'
SIGNING_KEY = '/usr/local/lib/storageforge/scan-sign'          # made by access.SETUP, beside the capability tools
MLDSA_KEY = SIGNING_KEY + '-mldsa87'                           # its ML-DSA-87 twin, made by the same setup where openssl can
KEY_PATHS = (SIGNING_KEY, '/etc/ssh/ssh_host_ed25519_key', '/etc/ssh/ssh_host_ecdsa_key', '/etc/ssh/ssh_host_rsa_key')      # tried in order
REQUIRE = 'scans.require_signed'
MARK_SIGNED, MARK_UNSIGNED = 'SFSIG1 ', 'SFSIG0 '
MLDSA_TAG = 'ML-DSA-87:'                                        # before an ML-DSA-87 key's fingerprint among a scan's keys

# Run on the host around a scan command. %(cmd)s is the command, %(nonce)s a hex nonce. POSIX sh: the scan may land in dash,
# busybox or bash. The command keeps its own stdin (the checksum pass and the git survey read theirs) and its exit status. After the
# SSHSIG block the ML-DSA-87 block is appended where it can be made; where it cannot, the reason follows the signature on its line.
# openssl is asked whether it can do ML-DSA-87 before the key is looked for, since the setup makes no key where it cannot: that host
# says its openssl is too old, not that its key is missing. Its answer is captured, not piped into grep -q, which would stop at the
# first match and leave openssl to die of SIGPIPE (a failure where the shell has pipefail).
WRAP = r"""sf_n=%(nonce)s
%(sign)ssf_d=$(mktemp -d /tmp/sfsig.XXXXXX 2>/dev/null) && mkfifo "$sf_d/p" 2>/dev/null || { [ -n "$sf_d" ] && rm -rf "$sf_d"; sf_d=; }
if [ -z "$sf_d" ]; then
  ( %(cmd)s
  )
  sf_rc=$?
  echo "SFSIG0 there is no temporary folder to sign in" >&2
  exit $sf_rc
fi
sf_sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi; }
sf_sum < "$sf_d/p" > "$sf_d/h" &
{ ( %(cmd)s
  ); echo $? > "$sf_d/rc"; } | tee "$sf_d/p"
wait
sf_rc=$(cat "$sf_d/rc" 2>/dev/null || echo 1)
sf_h=$(cut -d' ' -f1 "$sf_d/h")
printf '%(version)s\n%%s\n%%s\n' "$sf_n" "$sf_h" > "$sf_d/m"
sf_k=
for f in %(keys)s; do
  if [ -r "$f" ]; then sf_k=$f; break; fi
done
if [ -z "$sf_k" ]; then
  echo "SFSIG0 this account can read no signing key: run the read-only scan access setup again" >&2
elif ssh-keygen -Y sign -n %(namespace)s -f "$sf_k" "$sf_d/m" >/dev/null 2>&1 && [ -s "$sf_d/m.sig" ]; then
  sf_q=
  case $(%(openssl)s list -signature-algorithms 2>/dev/null) in *ML-DSA-87*) sf_a=yes ;; *) sf_a= ;; esac
  if [ -z "$sf_a" ]; then
    sf_q=" Ed25519 alone: the openssl here is older than 3.5 (or missing) and cannot sign with ML-DSA-87: upgrade it and run the read-only scan access setup again"
  elif [ -r %(pqkey)s ]; then
    sf_mldsa_sign %(pqkey)s "$sf_d/m" %(namespace)s "$sf_d" %(openssl)s > "$sf_d/m.pq"
    case $? in
      0) cat "$sf_d/m.pq" >> "$sf_d/m.sig" ;;
      2) sf_q=" Ed25519 alone: the openssl here is older than 3.5 (or missing) and cannot sign with ML-DSA-87: upgrade it and run the read-only scan access setup again" ;;
      *) sf_q=" Ed25519 alone: the ML-DSA-87 key here could not sign" ;;
    esac
  else
    sf_q=" Ed25519 alone: this account can read no ML-DSA-87 scan signing key: run the read-only scan access setup again"
  fi
  printf 'SFSIG1 %%s %%s%%s\n' "$sf_h" "$(base64 < "$sf_d/m.sig" | tr -d '\n')" "$sf_q" >&2
else
  echo "SFSIG0 ssh-keygen could not sign here: it needs OpenSSH 8.0 or later" >&2
fi
rm -rf "$sf_d"
exit "$sf_rc"
"""


class BadSignature(RemoteError):
    """A payload that must not be used: its signature is missing where it is required, does not verify, or covers other bytes."""


def wrap(script: str, nonce: str, keys=KEY_PATHS, mldsa_key: str = MLDSA_KEY, openssl: str = 'openssl') -> str:
    import shlex
    return WRAP % {'cmd': script, 'nonce': nonce, 'version': VERSION, 'keys': ' '.join(shlex.quote(k) for k in keys), 'namespace': NAMESPACE,
                   'sign': pqsign.BASH_SIGN.lstrip('\n'), 'pqkey': shlex.quote(mldsa_key), 'openssl': shlex.quote(openssl)}


def message(nonce: str, digest: str) -> bytes:
    return f'{VERSION}\n{nonce}\n{digest}\n'.encode()


def _ssh_string(buf: bytes, at: int) -> tuple[bytes, int]:
    """A length-prefixed string. ValueError, never struct.error, when the buffer is too short for it: a host chooses these bytes."""
    try:
        (n,) = struct.unpack('>I', buf[at:at + 4])
    except struct.error:
        raise ValueError('the signature is cut short') from None
    if len(buf) < at + 4 + n:
        raise ValueError('the signature is cut short')
    return buf[at + 4:at + 4 + n], at + 4 + n


def signer_key(armored: str) -> str:
    """The public key inside an SSHSIG signature, as an authorized_keys-style 'type base64' line. ValueError if it is not one."""
    body = ''.join(line for line in armored.splitlines() if line and not line.startswith('-----'))
    blob = base64.b64decode(body, validate=True)
    if not blob.startswith(b'SSHSIG'):
        raise ValueError('not an SSH signature')
    key, _ = _ssh_string(blob, 10)               # magic (6) and version (4), then the public key
    kind, _ = _ssh_string(key, 0)
    return f'{kind.decode()} {base64.b64encode(key).decode()}'


fingerprint = fingerprint_of_line          # SHA256:... of an OpenSSH public key line (sshwire)


def known_host_lines(host: str, port: int, known_hosts: str | None) -> list[str]:
    """The SSH host keys pinned for host:port in a known_hosts file (~/.ssh/known_hosts without one), as 'type base64'. ssh-keygen failing
    to run is raised, not read as a host with no keys: a scan's signature check stops rather than treat a host key as a new signer."""
    return [f'{kind} {b64}' for kind, b64 in known_host_entries(host, port, known_hosts or os.path.expanduser('~/.ssh/known_hosts'), raise_errors=True)]


def _verify(msg: bytes, armored: str, keys: list[str]) -> bool:
    with tempfile.TemporaryDirectory(prefix='sfsig-') as d:
        signers, sig = os.path.join(d, 'signers'), os.path.join(d, 'm.sig')
        with open(signers, 'w') as f:
            f.write(''.join(f'storageforge namespaces="{NAMESPACE}" {k}\n' for k in keys))
        with open(sig, 'w') as f:
            f.write(armored)
        p = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', signers, '-I', 'storageforge', '-n', NAMESPACE, '-s', sig],
                           input=msg, capture_output=True, timeout=15)
        return p.returncode == 0


def _valid_alone(msg: bytes, armored: str) -> bool:
    """The signature is sound for this message, whoever made it (before a key is pinned for the first time)."""
    with tempfile.TemporaryDirectory(prefix='sfsig-') as d:
        sig = os.path.join(d, 'm.sig')
        with open(sig, 'w') as f:
            f.write(armored)
        p = subprocess.run(['ssh-keygen', '-Y', 'check-novalidate', '-n', NAMESPACE, '-s', sig], input=msg, capture_output=True, timeout=15)
        return p.returncode == 0


def _said(text: str) -> str:
    """What a host says of itself (why it did not sign, or signed with Ed25519 alone), as it is kept and shown: printable ASCII, and
    short. It is the host's own text, and goes to a terminal (access signing), the database and error messages."""
    out = ''.join(c if 0x20 <= ord(c) < 0x7f else ' ' for c in str(text))
    out = ' '.join(out.split())
    return out if len(out) <= 200 else out[:197] + '...'


def _mldsa_part(text: str) -> tuple[bool, bytes]:
    """Whether text carries any of the ML-DSA block's armor, and the public key its block names (b'' where it cannot be read). Only a
    proposal of the key to pin: verify_mldsa judges the block by pqsign's own grammar, and must find it made by this very key. Read
    here, and not from pqsign.split's parts, so the check holds whatever shape pqsign gives them."""
    if pqsign.BEGIN[5:-5] not in text and pqsign.END[5:-5] not in text:
        return False, b''
    lines = [line.strip() for line in text.splitlines()]
    try:
        at = lines.index(pqsign.BEGIN)
        return True, pqsign.decode_block(''.join(lines[at + 1:lines.index(pqsign.END, at)]))[1]
    except ValueError:                                  # a marker missing, or a block pqsign cannot read (PQSignError)
        return True, b''


class Signing:
    """What one scan of one host needs to check its payloads, and what it found. Created by whoever opens the Transport.

    pinned: the scan signing key already pinned for this host ('type base64'), or None. host_keys: the SSH host keys pinned in
    known_hosts. require: refuse unsigned payloads. pin(key_line): called once, when a host with no pinned key signs for the first
    time with a key that is not one of its host keys (trust on first use, as for the host key itself). mldsa: the raw ML-DSA-87 public
    key pinned for this host, or None; once there, every payload needs its signature too. pin_mldsa(raw): called once, when the first
    hybrid signature arrives from a host with none pinned, its Ed25519 half by the pinned key (trust on first use: the Ed25519 signature
    does not cover the ML-DSA-87 key). note_pq(why): called once a scan, with why
    a host with no ML-DSA-87 key pinned signed with Ed25519 alone."""

    def __init__(self, host_keys, pinned: str | None = None, require: bool = False, pin=None, key_paths=KEY_PATHS,
                 mldsa: bytes | None = None, pin_mldsa=None, note_pq=None, mldsa_key: str = MLDSA_KEY, openssl: str = 'openssl'):
        # host_keys may be a function: on a host's first scan, known_hosts learns its key only once the connection is made
        self._host_keys, self.pinned, self.require, self._pin, self.key_paths = host_keys, pinned, require, pin, tuple(key_paths)
        self.mldsa, self._pin_mldsa, self._note_pq, self.mldsa_key, self.openssl = mldsa, pin_mldsa, note_pq, mldsa_key, openssl
        self.signed, self.unsigned, self.keys, self.reasons = 0, 0, set(), []
        self.hybrid, self.pq_reasons = 0, []        # how many signatures carried the ML-DSA-87 half, and why the others did not
        self.host_key_signed = False                # the host key signed in this scan: it has signed, though nothing is pinned yet

    def nonce(self) -> str:
        return secrets.token_hex(16)

    def wrap(self, script: str, nonce: str) -> str:
        return wrap(script, nonce, self.key_paths, self.mldsa_key, self.openssl)

    def check(self, nonce: str, digest: str, stderr_tail, what: str = 'a scan command') -> str:
        """Raises BadSignature when the payload must not be used; otherwise returns 'signed' or 'unsigned'."""
        mark = next((line for line in reversed(list(stderr_tail)) if line.startswith((MARK_SIGNED, MARK_UNSIGNED))), None)
        if mark is None or mark.startswith(MARK_UNSIGNED):
            reason = _said(mark[len(MARK_UNSIGNED):]) if mark else 'no signature came back with it'
            if (self.pinned or self.host_key_signed) and not self.require:
                # a host that has signed and now does not is a downgrade, not a host that never could: someone made signing fail, or
                # replaced the host. A person decides (forget its key), whatever scans.require_signed says.
                raise BadSignature(f'{what}: not signed ({reason}), but this host has signed its scans before. Nothing it sent was used. If it '
                                   'no longer can sign, forget its scan signing key (storageforge-index access signing --forget <host>, or the forget '
                                   'button) and its scans are used unsigned until it signs again')
            if self.require:
                raise BadSignature(f'{what}: not signed ({reason}), and this site requires signed scans. Nothing it sent was used')
            self.unsigned += 1
            if reason not in self.reasons:
                self.reasons.append(reason)
            return 'unsigned'
        try:
            claimed, b64, *why = mark[len(MARK_SIGNED):].split(' ', 2)
            why = _said(why[0]) if why else ''
            armored = base64.b64decode(b64, validate=True).decode()
            if len(armored.encode()) > pqsign.MAX_TEXT:
                raise ValueError('it is over 16 KiB')
            # Only .ssh of pqsign.split's parts is read: the rest of its shape is pqsign's own (verify_mldsa reads it), and a split
            # that refuses a text (PQSignError, a ValueError) refuses it here. Two SSH blocks are refused whichever pqsign it is.
            ssh = pqsign.split(armored).ssh
            if ssh is None or sum(line.strip() == pqsign.SSH_BEGIN for line in armored.splitlines()) != 1:
                raise ValueError('it holds no single SSH signature')
            key = signer_key(ssh)
        except (ValueError, UnicodeDecodeError) as exc:
            raise BadSignature(f'{what}: the signature that came back cannot be read ({exc}). Nothing it sent was used') from None
        if not names.SHA256_HEX.fullmatch(claimed) or claimed != digest:
            raise BadSignature(f'{what}: the host signed other bytes than arrived, so they were changed on the way. Nothing it sent was used')
        msg = message(nonce, digest)
        host_keys = list(self._host_keys() if callable(self._host_keys) else self._host_keys)
        allowed = host_keys + ([self.pinned] if self.pinned else [])
        first_host_key = first_key = False
        if key in allowed and _verify(msg, ssh, [key]):
            first_host_key = key in host_keys and not self.pinned and not self.host_key_signed
        elif not self.pinned and not self.host_key_signed and key not in host_keys and _valid_alone(msg, ssh):
            first_key = True
        else:
            raise BadSignature(f'{what}: signed with a key that is not pinned for this host ({fingerprint(key)}), or the signature does not '
                               'verify. If the host was rebuilt, forget its scan signing key and scan again. Nothing it sent was used')
        pq = self._check_mldsa(msg, armored, why, what)
        # Only now, with both halves checked, is anything pinned: a payload refused for its ML-DSA half leaves no trace.
        if first_host_key:
            # signed with the SSH host key (a root scan): pinned too, so a different signer is a mismatch from now on
            self.host_key_signed = True
            if self._pin:
                self._pin(key)
        elif first_key:
            self.pinned = key                      # the first signature from this host's scan key: pinned, and said so
            if self._pin:
                self._pin(key)
        if pq is not None and self.mldsa is None:
            self.mldsa = pq                        # the first hybrid signature (its Ed25519 half by the key pinned for the host): trust on first use
            if self._pin_mldsa:
                self._pin_mldsa(pq)
        elif pq is None:
            # said after the pin above, so a host's first signed scan keeps why too: the note goes on the row the pin made
            self._note(why or 'Ed25519 alone: the host sent no ML-DSA-87 signature')
        self.signed += 1
        self.keys.add(fingerprint(key))
        if pq is not None:
            self.keys.add(MLDSA_TAG + pqsign.fingerprint(pq))   # by which keys: the ML-DSA-87 one too, named so (no space: keys are space-joined)
        return 'signed'

    def _check_mldsa(self, msg: bytes, armored: str, why: str, what: str) -> bytes | None:
        """The ML-DSA-87 half, after the SSHSIG half verified: the raw key of a block that verified, or None for Ed25519 alone from a
        host with no ML-DSA-87 key pinned. A pinned host's payload without a good block, or a block that does not verify, is refused."""
        carried, public = _mldsa_part(armored)
        if self.mldsa is not None:
            signers = pqsign.Signers('', [pqsign.Signer('scan', (NAMESPACE,), bytes(self.mldsa))])
        elif carried:
            # nothing pinned yet: the block must hold up with the key it carries, and that key is what gets pinned
            signers = pqsign.Signers('', [pqsign.Signer('scan', (NAMESPACE,), public)])
        else:
            return None
        try:
            pqsign.verify_mldsa(msg, armored, signers, NAMESPACE)
        except pqsign.PQSignError as exc:
            if self.mldsa is not None and not carried:
                raise BadSignature(f'{what}: this host pinned an ML-DSA-87 scan signing key, and this payload is signed with Ed25519 alone'
                                   f'{" (" + why + ")" if why else ""}. Nothing it sent was used. If the host can no longer sign with '
                                   'ML-DSA-87 (its openssl is older than 3.5 again, or the key is gone), forget its scan signing key '
                                   '(storageforge-index access signing --forget <host>, or the forget button) and run the scan access setup '
                                   'again') from None
            raise BadSignature(f'{what}: the post-quantum (ML-DSA-87) half of its signature is refused: {exc}. Nothing it sent was used') from None
        self.hybrid += 1
        return signers.mldsa[0].public

    def _note(self, why: str):
        if why not in self.pq_reasons:
            self.pq_reasons.append(why)
            if self._note_pq:
                self._note_pq(why)

    def summary(self) -> dict:
        state = 'signed' if self.signed and not self.unsigned else 'partly signed' if self.signed else 'unsigned'
        return {'state': state, 'signed': self.signed, 'unsigned': self.unsigned, 'keys': sorted(self.keys), 'reasons': self.reasons[:3],
                'hybrid': self.hybrid, 'pq_reasons': self.pq_reasons[:3]}


class HashingReader(io.RawIOBase):
    """Passes a raw stream through unchanged and hashes every byte, so a stream's payload can be checked once it ends."""

    def __init__(self, raw):
        super().__init__()
        self.raw, self.h = raw, hashlib.sha256()

    def readable(self):
        return True

    def fileno(self):
        return self.raw.fileno()

    def readinto(self, buf):
        n = self.raw.readinto(buf)
        if n:
            self.h.update(memoryview(buf)[:n])
        return n

    def digest(self) -> str:
        return self.h.hexdigest()


# ── what is pinned, and what the last scan found (migrations 041 and 088) ──────────────────────────────────────────────

def address(host: str, port: int) -> str:
    return host if int(port or 22) == 22 else f'{host}:{int(port)}'


def pinned_key(conn, host: str, port: int) -> str | None:
    return conn.scalar('SELECT public_key FROM scan_signers WHERE address = :a', {'a': address(host, port)})


def pin(conn, host: str, port: int, key_line: str, how: str, mldsa: bytes | None = None, note: str | None = None):
    """Pins the scan signing key of host:port, and its ML-DSA-87 twin (raw) when there is one. Replacing the Ed25519 key keeps an
    ML-DSA-87 key already pinned unless another is given: once a host signs with both, only forget() takes it back to one. note: why
    there is no ML-DSA-87 key, when there is none: host-said text, kept as _said keeps it (printable ASCII, 200 characters)."""
    kept = None if mldsa is not None else conn.scalar('SELECT mldsa_note FROM scan_signers WHERE address = :a', {'a': address(host, port)})
    raw = bytes(mldsa) if mldsa is not None else pinned_mldsa(conn, host, port)
    note = how if mldsa is not None else kept if raw is not None else note
    if raw is not None:
        pqsign.public_raw(f'{pqsign.KIND} {pqsign.public_b64(bytes(raw))}')         # 2592 bytes, or PQSignError before anything changes
    conn.execute('DELETE FROM scan_signers WHERE address = :a', {'a': address(host, port)})
    conn.execute("""INSERT INTO scan_signers (address, public_key, fingerprint, pinned_at, how, mldsa_public, mldsa_pinned_at, mldsa_note)
                    VALUES (:a, :k, :f, :t, :h, :m, :mt, :n)""",
                 {'a': address(host, port), 'k': key_line, 'f': fingerprint(key_line), 't': int(time.time()), 'h': how[:80],
                  'm': pqsign.public_b64(raw) if raw is not None else None, 'mt': int(time.time()) if raw is not None else None,
                  'n': _said(note) if note else None})


def pinned_mldsa(conn, host: str, port: int) -> bytes | None:
    """The raw ML-DSA-87 public key pinned for host:port, or None while it signs with Ed25519 alone."""
    b64 = conn.scalar('SELECT mldsa_public FROM scan_signers WHERE address = :a', {'a': address(host, port)})
    return pqsign.public_raw(f'{pqsign.KIND} {b64}') if b64 else None


def pin_mldsa(conn, host: str, port: int, raw: bytes, how: str):
    """Pins the ML-DSA-87 key beside the Ed25519 key already pinned for host:port, from the first hybrid signature whose Ed25519 half
    that key made (trust on first use: the Ed25519 signature does not cover the ML-DSA-87 key)."""
    b64 = pqsign.public_b64(pqsign.public_raw(f'{pqsign.KIND} {pqsign.public_b64(bytes(raw))}'))
    conn.execute('UPDATE scan_signers SET mldsa_public = :m, mldsa_pinned_at = :t, mldsa_note = :h WHERE address = :a AND mldsa_public IS NULL',
                 {'a': address(host, port), 'm': b64, 't': int(time.time()), 'h': how[:300]})


def note_mldsa(conn, host: str, port: int, why: str):
    """Why host:port signs with Ed25519 alone, as its setup or its last scan said: what the crypto inventory shows beside its row.
    The host's own text, so it is kept as _said keeps it: printable ASCII, 200 characters."""
    why = _said(why).removeprefix('Ed25519 alone: ')       # the inventory and access signing say 'alone' themselves
    conn.execute('UPDATE scan_signers SET mldsa_note = :n WHERE address = :a AND mldsa_public IS NULL', {'a': address(host, port), 'n': why})


def pinned_list(conn) -> list[dict]:
    """Every pinned scan signer, with its ML-DSA-87 key's fingerprint (None: Ed25519 alone, and mldsa_note says why)."""
    out = []
    for r in conn.dicts('SELECT address, public_key, fingerprint, pinned_at, how, mldsa_public, mldsa_pinned_at, mldsa_note FROM scan_signers ORDER BY address'):
        b64 = r.pop('mldsa_public')
        r['key_type'] = (r.pop('public_key') or '').split(' ', 1)[0]          # ssh-ed25519, or the host key's type for a root scan
        try:
            r['mldsa_fingerprint'] = pqsign.fingerprint(f'{pqsign.KIND} {b64}') if b64 else None
        except pqsign.PQSignError:
            r['mldsa_fingerprint'] = None
        r['signatures'] = 'ed25519+mldsa87' if r['mldsa_fingerprint'] else 'ed25519'
        out.append(r)
    return out


def forget(conn, host: str, port: int = 22) -> bool:
    return bool(conn.execute('DELETE FROM scan_signers WHERE address = :a', {'a': address(host, port)}).rowcount)


def parse_switch(value) -> bool:
    """The signing switch from a request: a JSON boolean, or text that plainly says on or off. Anything else is ValueError (a 400), never 'on'."""
    if isinstance(value, bool):
        return value
    text = value.strip().lower() if isinstance(value, str) else None
    if text in ('true', 'on', 'yes', '1'):
        return True
    if text in ('false', 'off', 'no', '0'):
        return False
    raise ValueError('require must be true or false')


def required(conn) -> bool:
    from .alerts import get_setting
    return bool(get_setting(conn, REQUIRE))


def for_scan(conn, host: str, port: int, known_hosts: str | None) -> Signing:
    """The Signing a scan of host:port opens its Transport with."""
    return Signing(lambda: known_host_lines(host, port, known_hosts), pinned_key(conn, host, port), required(conn),
                   pin=lambda key: pin(conn, host, port, key, 'first signed scan'), mldsa=pinned_mldsa(conn, host, port),
                   pin_mldsa=lambda raw: pin_mldsa(conn, host, port, raw, 'first hybrid signed scan (trust on first use; its Ed25519 half by the pinned key)'),
                   note_pq=lambda why: note_mldsa(conn, host, port, why))


def record(conn, host_name: str, s: Signing):
    sm = s.summary()
    conn.execute('DELETE FROM scan_signatures WHERE host = :h', {'h': host_name})
    conn.execute('INSERT INTO scan_signatures (host, state, signed, unsigned, keys, reason, checked_at) VALUES (:h, :s, :n, :u, :k, :r, :t)',
                 {'h': host_name, 's': sm['state'], 'n': sm['signed'], 'u': sm['unsigned'], 'k': ' '.join(sm['keys']),
                  'r': '; '.join(sm['reasons'])[:500], 't': int(time.time())})


def status(conn, host_name: str | None = None) -> list[dict]:
    sql = 'SELECT host, state, signed, unsigned, keys, reason, checked_at FROM scan_signatures'
    return conn.dicts(sql + (' WHERE host = :h' if host_name else '') + ' ORDER BY host', {'h': host_name} if host_name else {})
