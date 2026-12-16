"""Dual signatures: Ed25519 (OpenSSH SSHSIG, as before) and ML-DSA-87 (FIPS 204), in the SFSIG-MLDSA87 v1 format.

    message ──SHA-512──► M' = b"STORAGEFORGE-MLDSA87-V1\\0" + namespace + b"\\0" + SHA-512(message)
    ML-DSA-87, pure, empty context, hedged ──► the signature over M'
    the signature text = the SSHSIG armored block as ssh-keygen -Y sign writes it, then

        -----BEGIN STORAGEFORGE MLDSA87 SIGNATURE-----
        base64 of b"SFSIG1" || u32be(len(ns)) || ns || u32be(2592) || public key || u32be(4627) || signature, 70 columns
        -----END STORAGEFORGE MLDSA87 SIGNATURE-----

    a signer of a signers file, next to the ssh-ed25519 lines:
        <principal> namespaces="<ns>[,<ns>...]" mldsa87 <base64 of the 2592-byte public key> [comment]

    a signers file is printable ASCII, space and tab, its lines ending in LF (CRLF is taken): any other control character or
    non-ASCII character anywhere refuses the whole file, here and in the agent alike (parse_signers)

The shape of a signature text, the one grammar every verifier keeps (this module, agent/src/sig.rs, BASH_VERIFY's sf_sig_split, which
storageforge-run and the sfnet-directory step use, and the roaming peer's pull script, which runs SHAPE_PY itself):

    - at most 16 KiB, and only printable ASCII, space, tab, CR and LF: anything else refuses the text
    - lines end in LF; space, tab and CR at either end of a line are not read, so CRLF and indented lines are taken
    - blank lines, then the SSH armor (its BEGIN line, base64 lines, its END line), then blank lines, then at most one ML-DSA armor
      (its BEGIN line, base64 lines, its END line), then blank lines, and nothing else: no line of anything else before, between or
      after, no block before the SSH one, no second SSH block or ML-DSA block, and a marker alone on its line
    - each body is base64 once its spaces, tabs and CRs are taken out: the standard alphabet, padded with = at its end only, with
      nothing after the last whole byte (it encodes back to the same text), and not empty

The shape is checked first, whatever the signers name, so a text one verifier takes is one every verifier takes. Only what is inside
the ML-DSA block is not read where no mldsa87 signer is pinned for the namespace.

The rule a verifier keeps: the SSHSIG block verifies as it always did. When the signers name one or more mldsa87 keys for the
namespace, exactly one ML-DSA block must be there too, for that namespace, with a public key byte-equal to one of those keys,
verifying over M'. When they name none, an ML-DSA block is ignored. The whole text is at most 16 KiB. Either half alone is not
enough where both keys are pinned: a flaw found in the young lattice maths, or a quantum computer that breaks Ed25519, opens nothing
by itself. The agent (agent/src/sig.rs) keeps the same rule in Rust, and tests/vectors/pqsign/ holds cases both are checked against.

Only verifiers that pinned an ML-DSA key are sent the hybrid text: a verifier set up before this change reads a signature of at most
4 KiB (the agent) or does not know the new request version (storageforge-run), and refuses it. Those keep getting Ed25519 alone, and
verifiers() lists them for the inventory, as hosts to set up again.

The ML-DSA twin of a signing key in the vault is named <name>-mldsa87 and made next to it the first time it is needed (ensure_twin).
Owner tools, for the release key, which never comes near the controller:

    python -m storageforge_index.pqsign keygen --out FILE        the seed, 0600, and the signer line to add to the release signers
    python -m storageforge_index.pqsign sign --key FILE --namespace NS DATA          the block to append to DATA's ssh-keygen signature
    python -m storageforge_index.pqsign verify --signers FILE --namespace NS --signature SIG DATA
    python -m storageforge_index.pqsign verify-evidence [--signers FILE] EXPORT       a security evidence export, as it was saved
"""
from __future__ import annotations

import argparse
import base64
import binascii
import functools
import hashlib
import os
import re
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

KIND = 'mldsa87'                       # the key kind in the vault, the enclave and a signers line
PUBLIC_LEN, SIGNATURE_LEN, SEED_LEN = 2592, 4627, 32
PREFIX = b'STORAGEFORGE-MLDSA87-V1\x00'
MAGIC = b'SFSIG1'
BEGIN = '-----BEGIN STORAGEFORGE MLDSA87 SIGNATURE-----'
END = '-----END STORAGEFORGE MLDSA87 SIGNATURE-----'
SSH_BEGIN = '-----BEGIN SSH SIGNATURE-----'
SSH_END = '-----END SSH SIGNATURE-----'
MAX_TEXT = 16 * 1024                   # the whole signature text, both blocks
TWIN = '-mldsa87'                      # the suffix of a signing key's ML-DSA twin in the vault
SEED_HEADER = 'storageforge-mldsa87-seed'
RELEASE_NAMESPACES = ('storageforge-catalog', 'storageforge-plugin', 'storageforge-agent-image', 'storageforge-enclave')
# The SubjectPublicKeyInfo header of an ML-DSA-87 key (RFC 9881): with the raw key after it, the DER openssl reads with -keyform DER
SPKI_PREFIX = bytes.fromhex('30820a32300b060960864801650304031303820a2100')
NAMESPACE_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._@+-]{0,99}')
# An mldsa87 line, as the agent reads one too (agent/src/sig.rs): the principal, namespaces="..." and nothing else before the key type.
PRINCIPAL_RE = re.compile(r'[A-Za-z0-9._@-]{1,64}')
SIGNER_NS_RE = re.compile(r'[a-z0-9-]+')
_SIGNER_RE = re.compile(r'(?P<principal>[A-Za-z0-9._@-]{1,64})\s+namespaces="(?P<ns>[a-z0-9-]+(?:,[a-z0-9-]+)*)"\s+mldsa87\s+(?P<key>[A-Za-z0-9+/]+={0,2})(?:\s+(?P<comment>.*))?')


class PQSignError(ValueError):
    """A signature, a signer line or a key that is refused. The text says why, for a person."""


# ── the format ──────────────────────────────────────────────────────
def _namespace(namespace: str) -> bytes:
    if not isinstance(namespace, str) or not NAMESPACE_RE.fullmatch(namespace):
        raise PQSignError(f'{str(namespace)[:40]!r} is not a namespace: ASCII letters, digits and . _ @ + -')
    return namespace.encode('ascii')


def message(namespace: str, data: bytes) -> bytes:
    """M', what ML-DSA-87 signs: the prefix, the namespace, a NUL and the 64 raw bytes of SHA-512(data)."""
    return PREFIX + _namespace(namespace) + b'\x00' + hashlib.sha512(bytes(data)).digest()


def _u32(b: bytes) -> bytes:
    return struct.pack('>I', len(b)) + b


def encode_block(namespace: str, public: bytes, signature: bytes) -> str:
    """The armored ML-DSA block, ending in a newline, to append after the SSHSIG block."""
    if len(public) != PUBLIC_LEN or len(signature) != SIGNATURE_LEN:
        raise PQSignError('an ML-DSA-87 block holds a 2592-byte public key and a 4627-byte signature')
    b64 = base64.b64encode(MAGIC + _u32(_namespace(namespace)) + _u32(bytes(public)) + _u32(bytes(signature))).decode()
    return BEGIN + '\n' + '\n'.join(b64[i:i + 70] for i in range(0, len(b64), 70)) + '\n' + END + '\n'


def decode_block(body: str) -> tuple[str, bytes, bytes]:
    """(namespace, public key, signature) from the base64 between the markers. Every length is checked, nothing may follow."""
    try:
        raw = base64.b64decode(''.join(body.split()), validate=True)
    except (binascii.Error, ValueError):
        raise PQSignError('the ML-DSA block is not base64') from None
    if raw[:6] != MAGIC:
        raise PQSignError('the ML-DSA block does not start SFSIG1')
    at, fields = 6, []
    for want in (None, PUBLIC_LEN, SIGNATURE_LEN):
        if len(raw) < at + 4:
            raise PQSignError('the ML-DSA block is cut short')
        (n,) = struct.unpack('>I', raw[at:at + 4])
        if (want is not None and n != want) or (want is None and not 0 < n <= 100) or len(raw) < at + 4 + n:
            raise PQSignError('the ML-DSA block is cut short, or a length in it is wrong')
        fields.append(raw[at + 4:at + 4 + n])
        at += 4 + n
    if at != len(raw):
        raise PQSignError('the ML-DSA block has bytes after its signature')
    try:
        namespace = fields[0].decode('ascii')
        _namespace(namespace)
    except (UnicodeDecodeError, PQSignError):
        raise PQSignError('the ML-DSA block names no namespace a verifier knows') from None
    return namespace, fields[1], fields[2]


# The grammar of a signature text (the module doc), as Python source: this module runs it, and the roaming peer's pull script carries
# it word for word (sfnet.mirror_pull_script), so the two cannot drift. Standard library only. sig_shape(text) gives the SSH body and
# the ML-DSA body (None where there is no block), each base64 with its whitespace taken out, or raises ValueError with the reason.
SHAPE_PY = r'''
def sig_shape(text):
    import base64
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("latin-1")
    marks = {"ssh": ("-----BEGIN SSH SIGNATURE-----", "-----END SSH SIGNATURE-----", "the SSH signature"),
             "pq": ("-----BEGIN STORAGEFORGE MLDSA87 SIGNATURE-----", "-----END STORAGEFORGE MLDSA87 SIGNATURE-----", "the ML-DSA-87 block")}
    if len(text.encode("utf-8", "replace")) > 16384:
        raise ValueError("the signature text is over 16 KiB")
    if any(not (" " <= c <= "~" or c in "\t\r\n") for c in text):
        raise ValueError("the signature text holds a character that is not printable ASCII")
    alphabet = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
    state, bodies = "before", {"ssh": [], "pq": []}
    for line in text.split("\n"):
        s = line.strip(" \t\r")
        if state in ("ssh", "pq"):
            if s == marks[state][1]:
                state = "between" if state == "ssh" else "after"
                continue
            body = s.replace(" ", "").replace("\t", "").replace("\r", "")
            if not set(body) <= alphabet:
                raise ValueError(f"a line inside {marks[state][2]} is not base64")
            bodies[state].append(body)
        elif not s:
            continue
        elif state == "before" and s == marks["ssh"][0]:
            state = "ssh"
        elif state == "between" and s == marks["pq"][0]:
            state = "pq"
        elif state == "before":
            raise ValueError("the ML-DSA-87 block comes before the SSH signature" if s == marks["pq"][0] else "there is something before the SSH signature")
        elif state == "between":
            raise ValueError("the signature text holds more than one SSH signature" if s == marks["ssh"][0]
                             else "there is something after the SSH signature that is not an ML-DSA-87 block")
        else:
            raise ValueError("the signature text holds more than one ML-DSA-87 block" if s == marks["pq"][0]
                             else "there is something after the ML-DSA-87 block")
    if state == "before":
        raise ValueError("the signature text holds no SSH signature")
    if state in ("ssh", "pq"):
        raise ValueError(f"{marks[state][2]} has no END line")
    out = []
    for kind in ("ssh", "pq"):
        body = "".join(bodies[kind])
        if kind == "pq" and state != "after":
            out.append(None)
            continue
        try:
            raw = base64.b64decode(body, validate=True)
        except ValueError:
            raw = b""
        if not raw or base64.b64encode(raw).decode() != body:
            raise ValueError(f"{marks[kind][2]} is not base64 (canonical: padded once, at its end)")
        out.append(body)
    return out[0], out[1]
'''
_shape_ns: dict = {}
exec(compile(SHAPE_PY, f'{__file__}:SHAPE_PY', 'exec'), _shape_ns)
sig_shape = _shape_ns['sig_shape']


def armor_ssh(body: str) -> str:
    """The SSH armor of a base64 body, wrapped at 70 columns, as ssh-keygen writes it: what ssh-keygen is given, so that it reads the
    signature this module checked the shape of and nothing else."""
    return SSH_BEGIN + '\n' + ''.join(body[i:i + 70] + '\n' for i in range(0, len(body), 70)) + SSH_END + '\n'


@dataclass
class Parts:
    """What a signature text holds, once its shape passed: the SSH signature armored again (for ssh-keygen), and the base64 body of
    the ML-DSA block, or None where there is none."""
    ssh: str
    pq: str | None = None


def split(text) -> Parts:
    """The two blocks of a signature text, by the grammar (sig_shape). PQSignError says why the shape is refused."""
    try:
        ssh, pq = sig_shape(str(text or '') if not isinstance(text, (bytes, bytearray)) else text)
    except ValueError as exc:
        raise PQSignError(str(exc)) from None
    return Parts(armor_ssh(ssh), pq)


# ── keys and signer lines ───────────────────────────────────────────
def public_raw(line: str) -> bytes:
    """The raw public key of a 'mldsa87 <base64> [comment]' line, as the vault and the enclave give it."""
    parts = str(line or '').split()
    if len(parts) < 2 or parts[0] != KIND:
        raise PQSignError('not an ML-DSA-87 public key line (mldsa87 <base64> [comment])')
    try:
        raw = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError):
        raise PQSignError('the ML-DSA-87 public key is not base64') from None
    if base64.b64encode(raw).decode() != parts[1]:
        raise PQSignError('the ML-DSA-87 public key is not base64 as it is written (padded once, at its end)')
    if len(raw) != PUBLIC_LEN:
        raise PQSignError(f'an ML-DSA-87 public key is {PUBLIC_LEN} bytes, and this one is {len(raw)}')
    return raw


def public_line(public: bytes, comment: str = '') -> str:
    return f'{KIND} {base64.b64encode(bytes(public)).decode()}' + (f' {comment}' if comment else '')


def public_b64(line_or_raw) -> str:
    """The base64 of the raw key, one word, as a host pins it."""
    raw = line_or_raw if isinstance(line_or_raw, (bytes, bytearray)) else public_raw(line_or_raw)
    return base64.b64encode(bytes(raw)).decode()


def fingerprint(line_or_raw) -> str:
    """SHA256:base64 of the raw public key, as the vault shows every key's fingerprint."""
    raw = line_or_raw if isinstance(line_or_raw, (bytes, bytearray)) else public_raw(line_or_raw)
    return 'SHA256:' + base64.b64encode(hashlib.sha256(bytes(raw)).digest()).decode().rstrip('=')


def sha256_hex(line_or_raw) -> str:
    """The hex SHA-256 of the raw public key: what a host reports of the key it pinned (sha256sum), and what is recorded of it."""
    raw = line_or_raw if isinstance(line_or_raw, (bytes, bytearray)) else public_raw(line_or_raw)
    return hashlib.sha256(bytes(raw)).hexdigest()


def spki_der(public: bytes) -> bytes:
    return SPKI_PREFIX + bytes(public)


def signer_line(principal: str, namespaces, public, comment: str = '') -> str:
    """One mldsa87 line of a signers file. public: the raw key or its 'mldsa87 ...' line."""
    raw = public if isinstance(public, (bytes, bytearray)) else public_raw(public)
    names = [namespaces] if isinstance(namespaces, str) else list(namespaces)
    for n in names:
        if not SIGNER_NS_RE.fullmatch(str(n)):
            raise PQSignError(f'{str(n)[:40]!r} is not a namespace of a signer line: lower-case letters, digits and -')
    if not principal or not PRINCIPAL_RE.fullmatch(principal):
        raise PQSignError('a signer is named in one word of letters, digits, . _ @ and -, at most 64')
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in comment):
        raise PQSignError('a signer line comment is printable text')
    return f'{principal} namespaces="{",".join(names)}" {public_line(raw, comment)}'.rstrip()


@dataclass
class Signer:
    principal: str
    namespaces: tuple
    public: bytes


@dataclass
class Signers:
    """A signers file read apart: its SSH lines as they were (for ssh-keygen), and its mldsa87 signers."""
    ssh: str
    mldsa: list

    def for_namespace(self, namespace: str) -> list[Signer]:
        return [s for s in self.mldsa if namespace in s.namespaces]


# The key types ssh-keygen 10 reads in an allowed-signers file (what OpenSSH 10 lists as its key types). A line whose key type is none of these and is not
# mldsa87 is refused: ssh-keygen would skip it, and a skipped line can be an ML-DSA key written wrong (mldsa87 glued to its key, left
# out, quoted, called dilithium5), which would make a required signature optional.
SSH_KEY_TYPES = frozenset({
    'ssh-ed25519', 'ssh-ed25519-cert-v01@openssh.com', 'sk-ssh-ed25519@openssh.com', 'sk-ssh-ed25519-cert-v01@openssh.com',
    'ssh-mldsa44-ed25519', 'ssh-mldsa44-ed25519-cert',
    'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp256-cert-v01@openssh.com', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp384-cert-v01@openssh.com',
    'ecdsa-sha2-nistp521', 'ecdsa-sha2-nistp521-cert-v01@openssh.com',
    'sk-ecdsa-sha2-nistp256@openssh.com', 'sk-ecdsa-sha2-nistp256-cert-v01@openssh.com',
    'ssh-rsa', 'ssh-rsa-cert-v01@openssh.com'})


def _is_mldsa_key(word: str) -> bool:
    """Whether a word is base64 of exactly an ML-DSA-87 public key, whatever key type stands before it."""
    if len(word) < PUBLIC_LEN or not re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', word):
        return False
    try:
        return len(base64.b64decode(word, validate=True)) == PUBLIC_LEN
    except (binascii.Error, ValueError):
        return False


def _key_type_at(words: list[str]) -> int:
    """Where the key type of a signers line stands: after the principals, or after the principals and the options, as ssh-keygen
    reads it."""
    return 1 if len(words) > 1 and (words[1] in SSH_KEY_TYPES or words[1] == KIND) else 2


def _names_mldsa(words: list[str]) -> bool:
    """Whether a signers line names an ML-DSA key: before its SSH key type, a word that reads mldsa... anywhere once lower case,
    - and _ are taken out (mldsa87, MLDSA87, ML-DSA-87, mldsa65, mldsa87 glued to its key), or a key that is an ML-DSA-87 public
    key, there or right after the SSH key type. The comment after an SSH key is not read."""
    for i, w in enumerate(words[1:], 1):
        if w in SSH_KEY_TYPES:
            return i + 1 < len(words) and _is_mldsa_key(words[i + 1])
        if 'mldsa' in re.sub(r'[-_]', '', w.lower()) or _is_mldsa_key(w):
            return True
    return False


# What a signers file may hold besides its LF line ends: printable ASCII, space and tab. One CR right before an LF is dropped.
_SIGNERS_BAD = re.compile(r'[^\t\x20-\x7e]')


def signers_line_bad(line: str) -> bool:
    """Whether one line of a signers file, its LF and the one CR before it taken off, holds what the line grammar refuses."""
    return bool(_SIGNERS_BAD.search(line))


def read_signers(path) -> str:
    """A signers file as its bytes, one character each: no newline translation (which would read CR-only line ends as LF ones) and
    no decoding that could fail or fold anything. A byte that is not printable ASCII stays one parse_signers refuses."""
    with open(path, 'rb') as f:
        return f.read().decode('latin-1')


def parse_signers(text: str) -> Signers:
    """A signers file: ssh-keygen's allowed-signers lines and mldsa87 lines.

    Its lines are one grammar, kept the same here and in the agent (agent/src/sig.rs Signers::parse): lines are separated by LF
    alone, and one CR right before an LF is dropped; any other control character (a CR anywhere else, VT, FF, 0x1c to 0x1f, NUL,
    DEL) or any character that is not ASCII (NEL, U+2028, U+2029, a no-break space), anywhere, comments included, refuses the whole
    file. That is checked before anything is trimmed or split at whitespace, so nothing but LF can end a line: a file whose lines
    another reader would split elsewhere (str.splitlines, a text-mode open) is refused by both, never read as one mldsa87 line more
    by one of them and one less by the other.

    A line that names an ML-DSA key and is not exactly `principal namespaces="..." mldsa87 KEY [comment]` is refused, never handed
    to ssh-keygen (which would skip it): an option before the key type, a key type in capitals or spelled ML-DSA-87, a bad key. So
    is any line whose key type is neither mldsa87 nor one ssh-keygen reads (SSH_KEY_TYPES), or that has no key: mldsa87 glued to its
    key, left out, quoted, called dilithium5. So a typo can never quietly turn a required ML-DSA signature into an optional one, and
    the agent's parser, which keeps the same line grammar and reads only ssh-ed25519 and mldsa87 lines, refuses every file Python
    refuses."""
    ssh, pq = [], []
    for no, line in enumerate(str(text or '').split('\n'), 1):
        line = line[:-1] if line.endswith('\r') else line
        if signers_line_bad(line):
            raise PQSignError(f'signers line {no} holds a control character or a character that is not ASCII (a signers file is '
                              'printable ASCII, space and tab, with LF or CRLF line ends): write it again as plain ASCII text')
        s = line.strip()
        if not s or s.startswith('#'):
            continue
        # Quoted options are read as one word, so that namespaces="a b" cannot move the key type out of its place.
        words = re.sub(r'"[^"]*"', '""', s).split()
        at = _key_type_at(words)
        if not _names_mldsa(words):
            if len(words) < at + 2 or words[at] not in SSH_KEY_TYPES:
                raise PQSignError(f'signers line {no}: its key type is neither mldsa87 nor one ssh-keygen reads, or it has no key '
                                  '(a line ssh-keygen would skip is refused, so a mistyped ML-DSA line cannot make its signature optional)')
            ssh.append(s + '\n')
            continue
        m = _SIGNER_RE.fullmatch(s)
        if not m:
            raise PQSignError(f'signers line {no} names an ML-DSA key and is not: principal namespaces="..." mldsa87 KEY [comment] '
                              '(no other option, the key type mldsa87 in lower case)')
        try:
            raw = public_raw(f'{KIND} {m["key"]}')
        except PQSignError as exc:
            raise PQSignError(f'signers line {no}: {exc}') from None
        pq.append(Signer(m['principal'], tuple(m['ns'].split(',')), raw))
    return Signers(''.join(ssh), pq)


# ── signing ─────────────────────────────────────────────────────────
class LocalSigner:
    """An ML-DSA-87 key held in this process (the vault without the enclave, an owner tool, a test). sign_mldsa gives what the
    enclave's sign gives for an mldsa87 key: (raw signature, raw public key)."""

    def __init__(self, key: mldsa.MLDSA87PrivateKey):
        self._key = key
        self.public = key.public_key().public_bytes_raw()

    @classmethod
    def from_seed(cls, seed) -> 'LocalSigner':
        if len(seed) != SEED_LEN:
            raise PQSignError('an ML-DSA-87 seed is 32 bytes')
        return cls(mldsa.MLDSA87PrivateKey.from_seed_bytes(bytes(seed)))

    def sign_mldsa(self, data: bytes) -> tuple[bytes, bytes]:
        return self._key.sign(bytes(data)), self.public          # OpenSSL signs hedged: fresh randomness in every signature


def _as_signer(signer):
    return LocalSigner(signer) if isinstance(signer, mldsa.MLDSA87PrivateKey) else signer


def sign(signer, namespace: str, data: bytes, expect: bytes | None = None) -> str:
    """The armored ML-DSA block for data in namespace. signer: anything with sign_mldsa (LocalSigner, the vault's keys) or an
    MLDSA87PrivateKey. The signature is checked before it is given out, so a signer that answers wrongly (a fault, an enclave of
    another version) stops here rather than locking a host out. expect: the public key the caller pinned, which must be the one used."""
    m = message(namespace, data)
    sig, public = _as_signer(signer).sign_mldsa(m)
    if len(public) != PUBLIC_LEN or len(sig) != SIGNATURE_LEN or (expect is not None and bytes(public) != bytes(expect)):
        raise PQSignError('the ML-DSA-87 signer answered with another key, or not with one signature')
    try:
        mldsa.MLDSA87PublicKey.from_public_bytes(bytes(public)).verify(bytes(sig), m)
    except (InvalidSignature, ValueError):
        raise PQSignError('the ML-DSA-87 signer gave a signature that does not verify') from None
    return encode_block(namespace, public, sig)


def hybrid(ed_signer, pq_signer, data: bytes, namespace: str, expect: bytes | None = None) -> str:
    """The SSHSIG block by the Ed25519 key, then the ML-DSA block by its twin: the text sent to a verifier that pinned both."""
    from .deploy import sshsig
    return sshsig(ed_signer, data, namespace) + sign(pq_signer, namespace, data, expect)


def load_seed(path) -> LocalSigner:
    """An owner's key from the file keygen wrote."""
    with open(path, 'rb') as f:
        raw = f.read(4096)
    words = raw.split()
    try:
        if len(words) != 2 or words[0] != SEED_HEADER.encode():
            raise ValueError
        seed = bytearray(base64.b64decode(words[1], validate=True))
    except (binascii.Error, ValueError):
        raise PQSignError(f'{path} is not an ML-DSA-87 key that keygen wrote') from None
    try:
        return LocalSigner.from_seed(seed)
    finally:
        seed[:] = bytes(len(seed))


# ── verifying ───────────────────────────────────────────────────────
def verify_mldsa(data: bytes, text: str, signers, namespace: str) -> str | None:
    """The ML-DSA half of the rule, after the shape of the text (split). None: the signers name no mldsa87 key for namespace, and
    what is inside the block is not read. Otherwise the principal of the signer whose key made the one block, or PQSignError. Any
    mldsa87 signer of the namespace may have made it, whatever principal the SSH half was checked for: the rule, and the agent, are so."""
    if len(str(text or '').encode()) > MAX_TEXT:
        raise PQSignError('the signature text is over 16 KiB')
    parts = split(text)
    sig = signers if isinstance(signers, Signers) else parse_signers(signers)
    mine = sig.for_namespace(namespace)
    if not mine:
        return None
    if parts.pq is None:
        raise PQSignError('a post-quantum (ML-DSA-87) signature is required here, and there is none')
    ns, public, signature = decode_block(parts.pq)
    if ns != namespace:
        raise PQSignError(f'the ML-DSA signature is for {ns}, not {namespace}')
    match = [s for s in mine if s.public == public]
    if not match:
        raise PQSignError('the ML-DSA signature is by a key that is not among the signers')
    try:
        mldsa.MLDSA87PublicKey.from_public_bytes(public).verify(signature, message(namespace, data))
    except (InvalidSignature, ValueError):
        raise PQSignError('the ML-DSA signature does not verify') from None
    return match[0].principal


def ssh_verify(data: bytes, sshsig: str, ssh_signers: str, namespace: str, principal: str | None = None) -> str | None:
    """The principal of ssh_signers (allowed-signers text) whose key made the SSHSIG block over data, or None. ssh-keygen is given
    the SSH block and the SSH lines alone, so that an older OpenSSH never meets text it does not know."""
    if not sshsig or not ssh_signers.strip():
        return None
    with tempfile.TemporaryDirectory(prefix='sfpq-') as d:
        sf, sp = os.path.join(d, 'signers'), os.path.join(d, 'm.sig')
        with open(sf, 'w') as f:
            f.write(ssh_signers)
        with open(sp, 'w') as f:
            f.write(sshsig)
        try:
            if principal is None:
                found = subprocess.run(['ssh-keygen', '-Y', 'find-principals', '-f', sf, '-s', sp, '-n', namespace],
                                       capture_output=True, text=True, timeout=15)
                names = found.stdout.split() if found.returncode == 0 else []
            else:
                names = [principal]
            for name in names:
                ok = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', sf, '-I', name, '-n', namespace, '-s', sp],
                                    input=bytes(data), capture_output=True, timeout=15)
                if ok.returncode == 0:
                    return name
        except (OSError, subprocess.TimeoutExpired):
            return None
    return None


def verify(data: bytes, text: str, signers_text: str, namespace: str, principal: str | None = None) -> str:
    """The whole rule: the principal whose Ed25519 key made the SSHSIG block, after the ML-DSA half passed where the signers ask
    for it. PQSignError says why not."""
    if not text or len(str(text).encode()) > MAX_TEXT:
        raise PQSignError('no signature' if not text else 'the signature text is over 16 KiB')
    parts = split(text)                    # the shape first, whatever the signers name: as the agent and the hosts check it
    sig = parse_signers(signers_text)
    who = ssh_verify(bytes(data), parts.ssh, sig.ssh, namespace, principal)
    if who is None:
        raise PQSignError('the Ed25519 (SSH) signature does not verify with any of the signers')
    verify_mldsa(bytes(data), text, sig, namespace)
    return who


# ── the vault's twins ───────────────────────────────────────────────
def twin_name(name: str) -> str:
    return name + TWIN


def ensure_twin(vault, name: str, comment: str | None = None) -> str:
    """The public line of the ML-DSA twin of the vault's signing key `name`, made the first time it is asked for."""
    twin = twin_name(name)
    if not vault.conn.scalar('SELECT 1 FROM ssh_keys WHERE name = :n', {'n': twin}):
        vault.generate_key(twin, KIND, comment=comment or f'storageforge:{twin}')
    line = vault.public_key(twin)
    public_raw(line)
    return line


def twin_public(conn, name: str) -> str | None:
    """The public line of the twin, or None while there is none. Reads the table only: no vault, no key."""
    return conn.scalar('SELECT public_key FROM ssh_keys WHERE name = :n AND key_type = :t', {'n': twin_name(name), 't': KIND})


def twin_signer(vault, name: str):
    """The twin's signer (sign_mldsa), in the enclave or in this process. A pinned host refuses a request without it, so its absence
    is an error, not a reason to send less."""
    kid = vault.conn.scalar('SELECT key_id FROM ssh_keys WHERE name = :n AND key_type = :t', {'n': twin_name(name), 't': KIND})
    if kid is None:
        raise PQSignError(f'the ML-DSA-87 key {twin_name(name)} is not in the vault, and hosts that pinned it take nothing signed without it: '
                          'set them up again to pin a new one')
    return vault.signing_key(kid)


# ── who verifies what (for the inventory) ───────────────────────────
VERIFIER_KINDS = {'deploy': 'storageforge-run (signed deploys)', 'agent': 'storageforge-agentctl (agent requests and manifests)'}
SETUP_AGAIN = {'deploy': 'set up deploy access again to get post-quantum signatures',
               'agent': 'set the agent up again to get post-quantum signatures: Set up again on its line under Keys → Agents, or '
                        'storageforge-index agent setup-again HOST (on a monitoring-only host, run the setup by hand and paste the line '
                        'it prints into Set up again). It stays enrolled with its keys'}
# A verifier set up 'preferred' (its openssl could not verify ML-DSA-87) whose openssl still cannot: it pinned the twin, and checks the
# Ed25519 signature alone on every run. Hybrid on paper, classical in effect, so it is flagged as the old verifiers are.
OPENSSL_OLD = {kind: "the host's openssl is older than 3.5, so it checks the Ed25519 signature alone: upgrade it, then "
                     + ('set up deploy access again' if kind == 'deploy'
                        else 'set the agent up again (Set up again on its line under Keys → Agents, or storageforge-index agent setup-again HOST)')
               for kind in VERIFIER_KINDS}


def record(conn, kind: str, host: str, *, mode: str | None, public=None, capable: bool | None = None,
           runner_version: int | None = None, actor: str = 'system') -> None:
    """What a host's verifier pinned: mode 'required' or 'preferred' with the ML-DSA key (its raw public half, its line, or the hex
    SHA-256 the host reported), or None for both when it pinned Ed25519 alone. One row per (kind, host); a newer setup replaces it."""
    import time
    if kind not in VERIFIER_KINDS or mode not in (None, 'required', 'preferred') or (mode is None) != (public is None):
        raise ValueError('a verifier is deploy or agent, and an ML-DSA key goes with required or preferred')
    digest = public if isinstance(public, str) and re.fullmatch(r'[0-9a-f]{64}', public) else (sha256_hex(public) if public is not None else None)
    conn.execute('DELETE FROM pq_verifiers WHERE kind = :k AND host = :h', {'k': kind, 'h': host})
    conn.execute("""INSERT INTO pq_verifiers (kind, host, runner_version, mode, mldsa_sha256, mldsa_capable, updated_at, updated_by)
                    VALUES (:k, :h, :r, :m, :s, :c, :t, :a)""",
                 {'k': kind, 'h': host, 'r': runner_version, 'm': mode, 's': digest,
                  'c': None if capable is None else int(bool(capable)), 't': int(time.time()), 'a': actor[:60]})


def forget(conn, kind: str, host: str) -> None:
    conn.execute('DELETE FROM pq_verifiers WHERE kind = :k AND host = :h', {'k': kind, 'h': host})


def pinned(conn, kind: str, host: str) -> dict | None:
    """The row of a host whose verifier pinned an ML-DSA key, or None: then it is sent Ed25519 alone."""
    row = conn.one("""SELECT kind, host, runner_version, mode, mldsa_sha256, mldsa_capable, updated_at, updated_by FROM pq_verifiers
                      WHERE kind = :k AND host = :h AND mode IS NOT NULL AND mldsa_sha256 IS NOT NULL""", {'k': kind, 'h': host})
    return row or None


def checked(conn, kind: str, host: str, capable: bool) -> None:
    """What a verifier's last run said: whether its openssl checked the ML-DSA-87 signature. A 'preferred' runner says it on every
    run (deploy.record_run_pq), so the record follows an openssl upgraded, or swapped, since the setup."""
    conn.execute('UPDATE pq_verifiers SET mldsa_capable = :c WHERE kind = :k AND host = :h',
                 {'k': kind, 'h': host, 'c': int(bool(capable))})


def verifiers(conn) -> list[dict]:
    """Every host's signature verifiers and what each pinned: the crypto inventory's view. A deploy host or an agent host with no row,
    or a row without an ML-DSA key, was set up before this change and gets Ed25519 signatures alone; one set up 'preferred' whose
    openssl cannot verify ML-DSA-87 pinned the key and still checks Ed25519 alone. Both are labelled 'ed25519', 'needs' says which
    ('setup-again' or 'openssl') and 'setup_again' what to do."""
    rows = {(r['kind'], r['host']): r for r in conn.dicts('SELECT kind, host, runner_version, mode, mldsa_sha256, mldsa_capable, updated_at FROM pq_verifiers')}
    hosts = [('deploy', h) for (h,) in conn.all("SELECT host FROM deploy_access WHERE state = 'ready' ORDER BY host")]
    hosts += [('agent', h) for (h,) in conn.all("SELECT host FROM agents WHERE fingerprint IS NOT NULL AND state NOT IN ('removed', 'wiped') ORDER BY host")]
    out = []
    for kind, host in hosts:
        r = rows.get((kind, host)) or {}
        pinned = bool(r.get('mode') and r.get('mldsa_sha256'))
        unchecked = pinned and r.get('mode') == 'preferred' and not r.get('mldsa_capable')
        pq = pinned and not unchecked
        needs = None if pq else 'openssl' if unchecked else 'setup-again'
        out.append({'kind': kind, 'verifier': VERIFIER_KINDS[kind], 'host': host, 'signatures': 'ed25519+mldsa87' if pq else 'ed25519',
                    'mode': r.get('mode'), 'mldsa_sha256': r.get('mldsa_sha256'), 'openssl_mldsa': None if r.get('mldsa_capable') is None else bool(r['mldsa_capable']),
                    'runner_version': r.get('runner_version'), 'updated_at': r.get('updated_at'), 'needs': needs,
                    'setup_again': {None: None, 'openssl': OPENSSL_OLD[kind], 'setup-again': SETUP_AGAIN[kind]}[needs]})
    return out


# ── the same check in bash, for hosts ───────────────────────────────
# sf_sig_split SIGS DIR: the shape of the signature text in the file SIGS, by the grammar in the module doc, as sig_shape checks it.
# 0: DIR/sig.ssh holds the SSH signature armored again (what ssh-keygen is given, so it reads nothing this did not check), and
# DIR/sig.pq the base64 of the ML-DSA block, when there is one. 1: the shape is refused, and why is on stdout.
# sf_mldsa_verify SIGS DATA PUB NS DIR [OPENSSL]: the one ML-DSA-87 block of the signature text in the file SIGS, checked over the file
# DATA for the namespace NS against the key pinned in the file PUB (base64 of the raw key, one line). DIR is a private folder for
# its work files. 0: it verifies. 1: it does not, and why is on stdout. 2: this openssl cannot verify ML-DSA-87 (3.5 or later can).
# M' is built in a file, since bash cannot hold a NUL, with openssl dgst. The header the block must start with is built from the
# pinned key, so one comparison checks the namespace and the key. It holds no apostrophe, as no change-plan text may.
BASH_VERIFY = r"""
sf_sig_split() { local sigs=$1 d=$2 at=before line t body ssh="" pq=""
  local sb="-----BEGIN SSH SIGNATURE-----" se="-----END SSH SIGNATURE-----"
  local pb="-----BEGIN STORAGEFORGE MLDSA87 SIGNATURE-----" pe="-----END STORAGEFORGE MLDSA87 SIGNATURE-----"
  rm -f -- "$d/sig.ssh" "$d/sig.pq"
  if [[ $(wc -c <"$sigs") -gt 16384 ]]; then echo "is over 16 KiB"; return 1; fi
  if [[ $(LC_ALL=C tr -d "\t\r\n -~" <"$sigs" | wc -c) -ne 0 ]]; then echo "holds a character that is not printable ASCII"; return 1; fi
  while IFS= read -r line || [[ -n $line ]]; do
    t=${line#"${line%%[![:space:]]*}"}; t=${t%"${t##*[![:space:]]}"}
    case $at in
      ssh|pq)
        if [[ $at == ssh && $t == "$se" ]]; then at=between; continue; fi
        if [[ $at == pq && $t == "$pe" ]]; then at=after; continue; fi
        body=${t//[[:space:]]/}
        if [[ ! $body =~ ^[A-Za-z0-9+/=]*$ ]]; then echo "has a line inside a block that is not base64"; return 1; fi
        if [[ $at == ssh ]]; then ssh+=$body; else pq+=$body; fi ;;
      *)
        [[ -z $t ]] && continue
        if [[ $at == before && $t == "$sb" ]]; then at=ssh
        elif [[ $at == between && $t == "$pb" ]]; then at=pq
        elif [[ $at == before && $t == "$pb" ]]; then echo "has the ML-DSA-87 block before the SSH signature"; return 1
        elif [[ $at == before ]]; then echo "has something before the SSH signature"; return 1
        elif [[ $at == between && $t == "$sb" ]]; then echo "holds more than one SSH signature"; return 1
        elif [[ $at == between ]]; then echo "has something after the SSH signature that is not an ML-DSA-87 block"; return 1
        elif [[ $t == "$pb" ]]; then echo "holds more than one ML-DSA-87 block"; return 1
        else echo "has something after the ML-DSA-87 block"; return 1; fi ;;
    esac
  done <"$sigs"
  case $at in
    before) echo "holds no SSH signature"; return 1 ;;
    ssh|pq) echo "has a block with no END line"; return 1 ;;
  esac
  for body in "$ssh" ${pq:+"$pq"}; do
    if [[ -z $body || $((${#body} % 4)) -ne 0 || $(printf "%s" "$body" | base64 -d 2>/dev/null | base64 -w0) != "$body" ]]; then
      echo "has a block that is not base64 (canonical: padded once, at its end)"; return 1
    fi
  done
  if [[ $at == after && -z $pq ]]; then echo "has a block that is not base64 (canonical: padded once, at its end)"; return 1; fi
  printf "%s\n%s\n%s\n" "$sb" "$ssh" "$se" >"$d/sig.ssh"
  if [[ $at == after ]]; then printf "%s" "$pq" >"$d/sig.pq"; fi
  return 0
}
sf_mldsa_verify() { local sigs=$1 data=$2 pub=$3 ns=$4 d=$5 ossl=${6:-openssl} head why
  # not a pipe: grep -q leaves at the match, openssl dies of SIGPIPE, and under pipefail that would read as an openssl that cannot
  grep -q "ML-DSA-87" < <("$ossl" list -signature-algorithms 2>/dev/null) || return 2
  if [[ ! $ns =~ ^[A-Za-z0-9][A-Za-z0-9._@+-]{0,99}$ ]]; then echo "names no namespace"; return 1; fi
  if ! why=$(sf_sig_split "$sigs" "$d"); then echo "is refused: the signature text $why"; return 1; fi
  if [[ ! -f $d/sig.pq ]]; then echo "is missing: the text holds no ML-DSA-87 block, and must hold one"; return 1; fi
  if ! base64 -d <"$d/sig.pq" >"$d/pq.blk" 2>/dev/null; then
    echo "does not decode"; return 1
  fi
  if ! base64 -d <"$pub" >"$d/pq.raw" 2>/dev/null || [[ $(wc -c <"$d/pq.raw") -ne 2592 ]]; then echo "cannot be checked: the pinned key is not an ML-DSA-87 key"; return 1; fi
  head=$((6 + 4 + ${#ns} + 4 + 2592 + 4))
  if [[ $(wc -c <"$d/pq.blk") -ne $((head + 4627)) ]]; then echo "is not one ML-DSA-87 signature for $ns"; return 1; fi
  { printf "SFSIG1\x00\x00\x00"; printf "%b" "\\0$(printf %o "${#ns}")"; printf "%s" "$ns"; printf "\x00\x00\x0a\x20"; cat "$d/pq.raw"; printf "\x00\x00\x12\x13"; } >"$d/pq.want"
  if ! cmp -s -n "$head" "$d/pq.want" "$d/pq.blk"; then echo "is not for $ns, or not by the key pinned here"; return 1; fi
  tail -c 4627 "$d/pq.blk" >"$d/pq.sig"
  { printf "\x30\x82\x0a\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13\x03\x82\x0a\x21\x00"; cat "$d/pq.raw"; } >"$d/pq.der"
  { printf "STORAGEFORGE-MLDSA87-V1\x00%s\x00" "$ns"; "$ossl" dgst -sha512 -binary <"$data"; } >"$d/pq.msg"
  if [[ $(wc -c <"$d/pq.msg") -ne $((24 + ${#ns} + 1 + 64)) ]]; then echo "cannot be checked: openssl did not hash the message"; return 1; fi
  if ! "$ossl" pkeyutl -verify -pubin -keyform DER -inkey "$d/pq.der" -rawin -in "$d/pq.msg" -sigfile "$d/pq.sig" >/dev/null 2>&1; then
    echo "does not verify"; return 1
  fi
  return 0
}
"""

# sf_mldsa_sign KEY DATA NS DIR [OPENSSL]: the armored ML-DSA-87 block of the file DATA for the namespace NS, made with the private key
# in the file KEY (openssl genpkey -algorithm ML-DSA-87), on stdout: what a host appends after its SSHSIG block. DIR is a private
# folder for its work files. 0: written. 1: it could not sign, and nothing was written. 2: this openssl cannot sign ML-DSA-87 (3.5 or
# later can). POSIX sh, unlike BASH_VERIFY, because the scan wrapper (scansign.py) runs in dash and busybox too: no local, no [[ ]],
# octal escapes and never \x. M' is built in a file, as BASH_VERIFY builds it, and pkeyutl signs it in pure mode with an empty context,
# hedged (OpenSSL's default). The public key is the DER SubjectPublicKeyInfo minus its 22-byte header (SPKI_PREFIX). No apostrophe.
BASH_SIGN = r"""
sf_mldsa_sign() { sf_pk=$1 sf_pm=$2 sf_pn=$3 sf_pd=$4 sf_po=${5:-openssl}
  case $("$sf_po" list -signature-algorithms 2>/dev/null) in *ML-DSA-87*) ;; *) return 2 ;; esac
  case $sf_pn in ""|[!A-Za-z0-9]*|*[!A-Za-z0-9._@+-]*) return 1 ;; esac
  [ "${#sf_pn}" -le 100 ] || return 1
  "$sf_po" pkey -in "$sf_pk" -pubout -outform DER >"$sf_pd/pq.der" 2>/dev/null || return 1
  [ "$(wc -c <"$sf_pd/pq.der")" -eq 2614 ] || return 1
  tail -c 2592 "$sf_pd/pq.der" >"$sf_pd/pq.pub" || return 1
  { printf "STORAGEFORGE-MLDSA87-V1\000%s\000" "$sf_pn"; "$sf_po" dgst -sha512 -binary <"$sf_pm"; } >"$sf_pd/pq.msg" || return 1
  [ "$(wc -c <"$sf_pd/pq.msg")" -eq $((24 + ${#sf_pn} + 1 + 64)) ] || return 1
  "$sf_po" pkeyutl -sign -rawin -inkey "$sf_pk" -in "$sf_pd/pq.msg" -out "$sf_pd/pq.sig" >/dev/null 2>&1 || return 1
  [ "$(wc -c <"$sf_pd/pq.sig")" -eq 4627 ] || return 1
  { printf "SFSIG1\000\000\000"; printf "%b" "\\0$(printf %o "${#sf_pn}")"; printf %s "$sf_pn"; printf "\000\000\012\040"; cat "$sf_pd/pq.pub"
    printf "\000\000\022\023"; cat "$sf_pd/pq.sig"; } >"$sf_pd/pq.blk" || return 1
  [ "$(wc -c <"$sf_pd/pq.blk")" -eq $((6 + 4 + ${#sf_pn} + 4 + 2592 + 4 + 4627)) ] || return 1
  printf "%s\n" "-----BEGIN STORAGEFORGE MLDSA87 SIGNATURE-----"
  base64 <"$sf_pd/pq.blk" | tr -d "\n" | fold -w 70
  printf "\n%s\n" "-----END STORAGEFORGE MLDSA87 SIGNATURE-----"
}
"""


# ── owner tools ─────────────────────────────────────────────────────
def _keygen(args) -> int:
    """The seed (0600) and its signer line in <out>.pub (0644). Neither file is ever overwritten, nor written through a symlink: both
    are made with O_CREAT|O_EXCL|O_NOFOLLOW, and when either is there already nothing is made at all."""
    pub = args.out + '.pub'
    for path in (args.out, pub):
        if os.path.lexists(path):
            print(f'{path} is there already: a release key is never overwritten', file=sys.stderr)
            return 2
    seed = bytearray(os.urandom(SEED_LEN))
    made = []
    try:
        signer = LocalSigner.from_seed(seed)
        line = signer_line(args.principal, args.namespaces.split(','), signer.public, args.comment or '')
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        try:
            for path, mode, text in ((pub, 0o644, line.encode() + b'\n'),
                                     (args.out, 0o600, SEED_HEADER.encode() + b' ' + base64.b64encode(bytes(seed)) + b'\n')):
                fd = os.open(path, flags, mode)
                made.append(path)
                with os.fdopen(fd, 'wb') as f:
                    f.write(text)
                    f.flush()
                    os.fsync(f.fileno())
        except OSError as exc:
            for path in made:            # never half a pair: a seed without its line, or a line without its seed
                os.unlink(path)
            if isinstance(exc, FileExistsError):
                print(f'{exc.filename} is there already: a release key is never overwritten', file=sys.stderr)
                return 2
            raise
    finally:
        seed[:] = bytes(SEED_LEN)
    print(f'wrote {args.out} (keep it where the release Ed25519 key is kept) and {pub}. Add this line to the release signers:', file=sys.stderr)
    print(line)
    return 0


def _sign(args) -> int:
    signer = load_seed(args.key)
    with open(args.file, 'rb') as f:
        data = f.read()
    sys.stdout.write(sign(signer, args.namespace, data))
    return 0


def _verify(args) -> int:
    signers = read_signers(args.signers)          # as its bytes, as the agent reads one: CR-only line ends are refused, not translated
    # The signature as its bytes, one character each: text mode would turn CR-only line ends into LF and so take a text the agent,
    # the hosts and verify itself refuse. A byte that is not printable ASCII stays one the grammar refuses.
    with open(args.signature, 'rb') as f:
        text = f.read(MAX_TEXT + 1).decode('latin-1')
    with open(args.file, 'rb') as f:
        data = f.read()
    try:
        who = verify(data, text, signers, args.namespace, args.principal)
        pq = verify_mldsa(data, text, signers, args.namespace)
    except PQSignError as exc:
        print(f'refused: {exc}', file=sys.stderr)
        return 1
    print(f'Good "{args.namespace}" signature for {who}: Ed25519' + (' and ML-DSA-87' if pq else ' (the signers name no ML-DSA-87 key for it)'))
    return 0


def _ssh_string(blob: bytes, at: int) -> tuple[bytes, int]:
    """One SSH wire string (a 4-byte length, then that many bytes) of blob at offset at, and the offset after it."""
    n = int.from_bytes(blob[at:at + 4], 'big')
    if at + 4 > len(blob) or at + 4 + n > len(blob):
        raise PQSignError('the SSH signature is cut short')
    return blob[at + 4:at + 4 + n], at + 4 + n


def _sshsig_key(text: str) -> tuple[str, str]:
    """The key type and the SHA256:... fingerprint (as ssh-keygen -l prints it) of the public key an SSHSIG block carries: the key
    that made it, once ssh-keygen verified it (PROTOCOL.sshsig: the magic, a version, then the public key)."""
    blob = base64.b64decode(sig_shape(text)[0])
    if blob[:6] != b'SSHSIG':
        raise PQSignError('the SSH signature is not an SSHSIG blob')
    public, _ = _ssh_string(blob, 10)
    kind, _ = _ssh_string(public, 0)
    return kind.decode('ascii', 'replace'), 'SHA256:' + base64.b64encode(hashlib.sha256(public).digest()).decode().rstrip('=')


def _glob(s: str, p: str) -> bool:
    """Whether s matches the pattern p (* any run of characters, ? any one), as OpenSSH's match_pattern decides, in time linear in
    len(s) * len(p): on a mismatch only the last * is moved on. A backtracking matcher (a regex, or match_pattern itself) retries
    every earlier * as well, which takes exponential time on a pattern of many * that never matches, and the patterns come from
    whoever edited the file. A * or ? of the pattern is always a wildcard, as for match_pattern, even where s holds the same
    character there."""
    if '*' not in p and '?' not in p:
        return s == p
    p = re.sub(r'\*+', '*', p)
    i = j = 0
    star = mark = -1
    while i < len(s):
        if j < len(p) and p[j] == '*':
            star, mark, j = j, i, j + 1
        elif j < len(p) and p[j] in ('?', s[i]):
            i, j = i + 1, j + 1
        elif star >= 0:
            mark += 1
            i, j = mark, star + 1
        else:
            return False
    return p[j:] in ('', '*')


def _namespace_allowed(patterns: str, namespace: str) -> bool:
    """Whether an allowed-signers namespaces="..." list takes namespace, as ssh-keygen reads it (match_pattern_list): comma-separated
    patterns with * and ?, case-sensitive, read in order, where a pattern after ! that matches excludes it whatever else matches,
    and a pattern of 1023 characters or more (its ! not counted) makes the whole list take nothing from there on."""
    found = False
    for pattern in patterns.split(','):
        negated = pattern.startswith('!')
        pattern = pattern[1:] if negated else pattern
        if len(pattern) >= 1023:
            return False
        if _glob(namespace, pattern):
            if negated:
                return False
            found = True
    return found


def _ssh_quote_end(s: str, at: int) -> int:
    """Where the quoted run that opens with the quote at s[at] ends: the index of the first quote after it with no backslash right
    before it, or -1 when none does. OpenSSH's opt_dequote and sshkey_advance_past_options read a backslash then a quote as a quote
    that ends nothing, and a backslash before anything else as itself, so a quote right after a backslash never ends the run, even
    after two backslashes; and they never go back to end it at a quote they have read past. Each quote is looked at once, so this
    takes time linear in the length of s whatever it holds. (Plain loops rather than a regex: a possessive quantifier, which a regex
    would need to be linear here, is Python 3.11's, and pqsign runs on 3.10.)"""
    end = s.find('"', at + 1)
    while end > 0 and s[end - 1] == '\\':
        end = s.find('"', end + 1)
    return end


# The characters that can end or change the options word of an allowed-signers line, outside quotes.
_SSH_OPTIONS_STOP = re.compile(r'[ \t"]')


def _ssh_options_end(s: str) -> int | None:
    """Where the options word at the start of s ends, as OpenSSH's sshkey_advance_past_options skips it: at the first space or tab
    outside quotes, or the end of s; a backslash then a quote neither opens nor ends a quoted run. None when a quote is left open,
    which sshkey_advance_past_options refuses. Linear in the length of s, as _ssh_quote_end is."""
    at = 0
    while True:
        m = _SSH_OPTIONS_STOP.search(s, at)
        if m is None:
            return len(s)
        at = m.start()
        if m[0] != '"':
            return at
        if at and s[at - 1] == '\\':
            at += 1
            continue
        at = _ssh_quote_end(s, at)
        if at < 0:
            return None
        at += 1


# The fields of a valid-after or valid-before time (YYYYMMDD[HHMM[SS]]) with the ranges glibc's strptime takes for each.
_SSH_TIME_FIELDS = ((0, 4, 0, 9999), (4, 2, 1, 12), (6, 2, 1, 31), (8, 2, 0, 23), (10, 2, 0, 59), (12, 2, 0, 61))


@functools.lru_cache(maxsize=None)
def _ssh_keygen_takes(options: str, tz: str | None = None) -> bool:
    """Whether the ssh-keygen here reads an allowed-signers line with these options (in the time zone tz), for what differs between
    OpenSSH releases: it is asked, as a distribution can carry a change its version does not tell. No signature is needed
    (match-principals, OpenSSH 8.9). False when it cannot be run, as no key is read then either (_ssh_fingerprints)."""
    key = base64.b64encode(b'\0\0\0\x0bssh-ed25519\0\0\0\x20' + b'\7' * 32).decode()
    try:
        return subprocess.run(['ssh-keygen', '-Y', 'match-principals', '-I', 'p', '-f', '/dev/stdin'], capture_output=True, timeout=120,
                              input=f'p {options} ssh-ed25519 {key}\n'.encode(), env={**os.environ, 'TZ': tz} if tz else None).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _ssh_summer_time() -> bool:
    """Whether the ssh-keygen here reads a local time in summer as summer time (OpenSSH 10.6) or as winter time, an hour later (the
    releases before). In this zone midnight of 1 July is 23:00 UTC in summer time, which is before the valid-after, and refused."""
    return not _ssh_keygen_takes('valid-after="20300630233000Z",valid-before="20300701"', 'XST0XDT,M3.5.0,M10.5.0')


def _ssh_time(value: str) -> int | None:
    """A valid-after or valid-before time as seconds since the epoch, read as the parse_absolute_time of the ssh-keygen here reads it:
    YYYYMMDD, YYYYMMDDHHMM or YYYYMMDDHHMMSS in local time, or in UTC with a Z or UTC suffix (any case; OpenSSH 8.9 refuses one);
    None for what it refuses (the epoch itself included, as sshsigopt_parse refuses a time of 0). A time before the epoch is refused
    up to OpenSSH 10.3. From 10.4 on it is kept as sshsigopt_parse keeps it, in an unsigned 64-bit field, where it wraps round to a
    time far in the future: a valid-before before 1970 never expires, and a valid-after before 1970 is never reached."""
    import time
    s, utc = value, False
    if len(s) > 1 and s[-1:].lower() == 'z':
        s, utc = s[:-1], True
    elif len(s) > 3 and s[-3:].lower() == 'utc':
        s, utc = s[:-3], True
    if len(s) not in (8, 12, 14) or (utc and not _ssh_keygen_takes('valid-before="20991231Z"')):
        return None
    fields = []
    for at, n, low, high in _SSH_TIME_FIELDS[:{8: 3, 12: 5, 14: 6}[len(s)]]:
        m = re.fullmatch(r'[ \t\n\v\f\r]*([0-9]+)', s[at:at + n])           # strptime skips white space before a number
        if m is None or not low <= int(m[1]) <= high:
            return None
        fields.append(int(m[1]))
    year, month, day, hour, minute, second = (*fields, *[0] * (6 - len(fields)))
    if utc:
        # timegm, worked out here rather than with calendar.timegm, whose datetime arithmetic refuses year 0, which glibc's takes.
        t = _days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second
    else:
        # tm_isdst: -1 lets mktime decide; 0 is the zeroed struct tm of the releases before 10.6. One with no Z suffix is older still.
        summer = _ssh_keygen_takes('valid-before="20991231Z"') and _ssh_summer_time()
        try:
            t = int(time.mktime((year, month, day, hour, minute, second, 0, 0, -1 if summer else 0)))
        except (OverflowError, ValueError):
            return None
    if t < 0 and not _ssh_keygen_takes('valid-before="19690101"'):
        return None
    return t % 2 ** 64 if t else None


def _days_from_civil(year: int, month: int, day: int) -> int:
    """The days from 1970-01-01 to a date of the proleptic Gregorian calendar, for any year, as timegm counts them: a day past the end
    of its month runs on into the next (31 February is 2 or 3 March), as glibc's strptime takes 1-31 for every month."""
    year -= month <= 2                                     # a year counted from March, so the leap day comes last
    era, year_of_era = divmod(year, 400)
    day_of_year = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    day_of_era = year_of_era * 365 + year_of_era // 4 - year_of_era // 100 + day_of_year
    return era * 146097 + day_of_era - 719468


def _ssh_options(options: str) -> tuple[str | None, int, int] | None:
    """The namespaces list (None when there is none), valid-after and valid-before (0 when absent) of an allowed-signers options
    word, read as OpenSSH's sshsigopt_parse reads it, or None for a word it refuses: an option other than cert-authority (a flag),
    namespaces, valid-after and valid-before (names in any case, values quoted), one given twice, anything but a comma between two,
    a comma at the end, a time it cannot read, or a valid-before not after the valid-after. An empty option (a comma at the start,
    or two together) is passed over, as sshsigopt_parse passes over it."""
    namespaces, times = None, {'valid-after': 0, 'valid-before': 0}
    lower, at = options.lower(), 0
    while at < len(options):
        if lower.startswith('cert-authority', at):
            at += len('cert-authority')
        else:
            name = next((n for n in ('namespaces', 'valid-after', 'valid-before') if lower.startswith(n + '=', at)), None)
            if name:
                # The value, as opt_dequote reads it: quoted, where \" is a quote and ends nothing.
                at += len(name) + 1
                end = _ssh_quote_end(options, at) if options.startswith('"', at) else -1
                if end < 0:
                    return None
                value, at = options[at + 1:end].replace('\\"', '"'), end + 1
                if name == 'namespaces':
                    if namespaces is not None:
                        return None
                    namespaces = value
                else:
                    if times[name] or (t := _ssh_time(value)) is None:
                        return None
                    times[name] = t
            # No option here: only a comma may follow (an empty option), as anything else is an unknown option.
        if at == len(options):
            break
        if options[at] != ',' or at + 1 == len(options):
            return None
        at += 1
    after, before = times['valid-after'], times['valid-before']
    if after and before and before <= after:
        return None
    return namespaces, after, before


def _ssh_key(text: str) -> tuple[str, str] | None:
    """The two words at the start of text that sshkey_read would read as a key (its type, then its base64, each up to a space or
    tab), or None when there are not two. Whether they are a key is for ssh-keygen to say (_ssh_fingerprints)."""
    m = re.match(r'([^ \t]+)[ \t]+([^ \t]+)', text)
    return None if m is None else (m[1], m[2])


def _ssh_line(line: str) -> tuple[tuple[str, str] | None, str | None, tuple[str, str] | None] | None:
    """One allowed-signers line split as ssh-keygen splits it (parse_principals_key_and_options), or None for a line it skips or
    refuses whatever the words are: the words read as a key right after the principals; and, for when they are not a key, the
    options word there and the words read as a key after it (None when there is no such options word, as with an unclosed quote,
    or no key after it). The line ends at a NUL, as for ssh-keygen, which reads it as a C string."""
    s = line.split('\0', 1)[0].lstrip(' \t\r\n')
    if not s or s.startswith('#'):
        return None
    # The principals: up to a space or tab, or a run quoted from a quote before any (strdelimw).
    m = re.search(r'[ \t\r\n"]', s)
    if m is None:
        return None
    end = s.find('"', m.start() + 1) if m[0] == '"' else m.start()
    if end < 0:
        return None
    rest = s[end + 1:].lstrip(' \t\r\n')
    # If the words there are no key, options first, then the key.
    end = _ssh_options_end(rest)
    after = _ssh_key(rest[end:].lstrip(' \t')) if end is not None and rest[end:end + 1] in (' ', '\t') else None
    return _ssh_key(rest), (rest[:end] if after else None), after


def _ssh_fingerprints(keys) -> dict[tuple[str, str], str]:
    """The SHA256 fingerprint (that of the plain key, for a certificate) of each of keys (pairs of words, as _ssh_key gives) that
    ssh-keygen reads as a key, from one run of ssh-keygen -l. It reads each with sshkey_read, the function that reads the key of an
    allowed-signers line, so it decides as -Y verify does: the whole structure of the key for its type with nothing left over, an
    RSA key's size, an elliptic curve point, a certificate's signature. Each key goes on its own line with a comment naming it, the
    comment being what ssh-keygen prints beside the fingerprint; a key it refuses prints nothing, and if ssh-keygen cannot be run,
    no key has a fingerprint."""
    keys = list(keys)
    if not keys:
        return {}
    text = ''.join(f'{kind} {body} sfkey{i}\n' for i, (kind, body) in enumerate(keys))
    try:
        out = subprocess.run(['ssh-keygen', '-l', '-E', 'sha256', '-f', '-'], input=text.encode('utf-8', 'surrogatepass'),
                             capture_output=True, timeout=120).stdout.decode('utf-8', 'replace')
    except (OSError, subprocess.SubprocessError):
        return {}
    return {keys[int(m[2])]: m[1] for m in re.finditer(r'^[0-9]+ (SHA256:[A-Za-z0-9+/]+) sfkey([0-9]+) \(', out, re.M)
            if int(m[2]) < len(keys)}


def _ssh_keys_for(ssh: str, namespace: str, now: float | None = None) -> set[str]:
    """The fingerprints of the distinct SSH keys the SSH lines of a signers file allow for namespace at now, line by line as
    ssh-keygen reads them: a line whose key it refuses, or with an option it refuses (an unknown option, an unclosed quote, a bad
    time), allows nothing; one with no namespaces option allows every namespace; and one outside its valid-after and valid-before
    allows nothing. A cert-authority line counts as its key, which vouches for the keys it certifies. A key listed twice, or listed
    again for another namespace only, is one key or none."""
    import time
    now = time.time() if now is None else now
    lines = [parsed for parsed in map(_ssh_line, ssh.split('\n')) if parsed]
    known = _ssh_fingerprints(dict.fromkeys(key for parsed in lines for key in (parsed[0], parsed[2]) if key))
    keys = set()
    for first, word, after in lines:
        if first in known:
            word, after = '', first           # a key right after the principals: no options
        options = after in known and _ssh_options(word)
        if not options:
            continue
        patterns, valid_after, valid_before = options
        if patterns is not None and not _namespace_allowed(patterns, namespace):
            continue
        if (valid_after and now < valid_after) or (valid_before and now > valid_before):
            continue
        keys.add(known[after])
    return keys


SSH_KEY_NAMES = {'ssh-ed25519': 'Ed25519', 'sk-ssh-ed25519@openssh.com': 'Ed25519 (security key)'}


def _verify_evidence(args) -> int:
    """`verify-evidence EXPORT`: the security evidence export the Security page saves, checked as it is, with nothing extracted by
    hand: its "document" (the exact bytes that were signed), its "signature" and its "signers", or the signers file --signers names.
    Both halves are required, as every export is signed with both. The fingerprints printed are those of the two keys that made the
    signatures, taken from the signatures themselves: what the auditor compares with keys they trust, since signers carried in the
    same file prove only that it is unchanged since whoever holds those keys signed it. The file comes from another machine, so
    whatever it holds ends in 'refused', never a traceback; it is read whole, as an export has no size limit. A UTF-8 byte order mark
    at its start (a Windows editor adds one when it saves the file again) is read past: it is outside the JSON, so the document and
    its signed bytes are the same with or without it."""
    import json
    with open(args.file, 'rb') as f:
        raw = f.read()
    try:
        export = json.loads(raw.decode('utf-8-sig'))
        document, text, signers = (export[k] for k in ('document', 'signature', 'signers'))
        if not all(isinstance(x, str) for x in (document, text, signers)):
            raise TypeError
    # RecursionError: JSON nested deeper than the interpreter's stack, which a hostile file can be.
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        print(f'refused: {args.file} is not a StorageForge evidence export (a JSON file with "document", "signature" and "signers")', file=sys.stderr)
        return 1
    if args.signers:
        signers = read_signers(args.signers)
    namespace = 'storageforge-evidence'
    try:
        try:
            data = document.encode('utf-8')
        except UnicodeError:
            raise PQSignError('its "document" is not text that was ever signed (it holds a lone UTF-16 surrogate)') from None
        who = verify(data, text, signers, namespace)
        if verify_mldsa(data, text, signers, namespace) is None:
            raise PQSignError(f'the signers name no ML-DSA-87 key for {namespace}, and every export is signed with both')
        _, public, _ = decode_block(split(text).pq)
        kind, ed = _sshsig_key(text)
        carried = len(_ssh_keys_for(parse_signers(signers).ssh, namespace))
    except (PQSignError, ValueError) as exc:
        print(f'refused: {exc}', file=sys.stderr)
        return 1
    name = SSH_KEY_NAMES.get(kind, kind)
    more = f' (the signers carry {carried} SSH keys for {namespace}; this is the one that signed)' if carried > 1 else ''
    print(f'Good "{namespace}" signature for {who}: {name} and ML-DSA-87. Keys: {name} {ed}{more}; ML-DSA-87 {fingerprint(public)}')
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog='python -m storageforge_index.pqsign', description='ML-DSA-87 release signatures, next to ssh-keygen -Y sign')
    sub = p.add_subparsers(dest='cmd', required=True)
    k = sub.add_parser('keygen', help='make an ML-DSA-87 key: the seed, 0600, and its signer line')
    k.add_argument('--out', required=True)
    k.add_argument('--principal', default='storageforge')
    k.add_argument('--namespaces', default=','.join(RELEASE_NAMESPACES))
    k.add_argument('--comment', default='')
    s = sub.add_parser('sign', help='print the ML-DSA block to append to an ssh-keygen -Y sign signature of FILE')
    s.add_argument('--key', required=True)
    s.add_argument('--namespace', required=True)
    s.add_argument('file')
    v = sub.add_parser('verify', help='check both signatures of FILE, as the controller and the agent do')
    v.add_argument('--signers', required=True)
    v.add_argument('--namespace', required=True)
    v.add_argument('--signature', required=True)
    v.add_argument('--principal')
    v.add_argument('file')
    e = sub.add_parser('verify-evidence', help='check both signatures of a security evidence export (the JSON file the Security page saves)')
    e.add_argument('--signers', help='an allowed-signers file to check against instead of the one the export carries')
    e.add_argument('file')
    args = p.parse_args(argv)
    try:
        return {'keygen': _keygen, 'sign': _sign, 'verify': _verify, 'verify-evidence': _verify_evidence}[args.cmd](args)
    except (PQSignError, OSError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
