"""Paths are bytes (the design's *Paths*): a name on a Linux host is any bytes but '/' and NUL, and need not be UTF-8.

In SF Files' API a path travels as URL-safe base64 (`p`) with a display form beside it, where every byte that is not UTF-8 shows as
\\xNN. The controller's index keeps names as text decoded with surrogate escapes (os.fsdecode), so of_index() and to_index() convert
both ways byte for byte. A path is refused, never repaired, when it is relative, holds NUL, a '.' or '..' component, or is longer than
MAX bytes; repeated slashes are folded and a trailing slash dropped.
"""
from __future__ import annotations

import base64
import binascii
import re

MAX = 4096
MAX_NAME = 255


class PathError(ValueError):
    pass


def check(raw: bytes) -> bytes:
    """The path, normalised (no '//', no trailing '/'), or PathError."""
    if not isinstance(raw, (bytes, bytearray)):
        raise PathError('a path is bytes')
    raw = bytes(raw)
    if not raw.startswith(b'/'):
        raise PathError('a path starts at /')
    if b'\0' in raw:
        raise PathError('a path holds no NUL byte')
    if len(raw) > MAX:
        raise PathError(f'a path is at most {MAX} bytes')
    parts = [p for p in raw.split(b'/') if p]
    for p in parts:
        if p in (b'.', b'..'):
            raise PathError("a path has no '.' or '..' in it")
        if len(p) > MAX_NAME:
            raise PathError(f'a name is at most {MAX_NAME} bytes')
    return b'/' + b'/'.join(parts)


def check_name(name: bytes) -> bytes:
    """One entry's name, as a host listed it."""
    if not isinstance(name, (bytes, bytearray)) or not name or b'/' in name or b'\0' in name or name in (b'.', b'..') \
            or len(name) > MAX_NAME:
        raise PathError('not a name of one entry')
    return bytes(name)


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode('ascii').rstrip('=')


def unb64(text) -> bytes:
    """A path from its URL-safe base64, checked."""
    if not isinstance(text, str) or not text or len(text) > MAX * 2:
        raise PathError('give the path as p, URL-safe base64')
    try:
        raw = base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise PathError('p is not URL-safe base64') from None
    return check(raw)


def unb64_name(text) -> bytes:
    """One entry's name from its URL-safe base64, checked."""
    if not isinstance(text, str) or not text or len(text) > MAX_NAME * 2:
        raise PathError('not a name')
    try:
        raw = base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise PathError('not a name') from None
    return check_name(raw)


def display(raw: bytes) -> str:
    """For people: UTF-8, with \\xNN for each byte that is not, and control characters escaped too."""
    text = raw.decode('utf-8', 'backslashreplace')
    return ''.join(c if c.isprintable() or c == ' ' else f'\\x{ord(c):02x}' if ord(c) < 256 else f'\\u{ord(c):04x}' for c in text)


_ESCAPED = re.compile(rb'\\x([89a-f][0-9a-f])')


def of_index(text: str) -> bytes:
    """The bytes of a name or path as the controller's index keeps it. A scan decodes names with 'backslashreplace'
    (storageforge_index.stream.decode), so a byte that is not UTF-8 is the text \\xNN, always with NN of 0x80 or more; that is turned
    back into the byte. (A name whose real text holds a backslash, an x and two such hex digits reads the same: the index cannot tell
    them apart, and such a name compares as changed when its folder is checked.) Surrogate escapes, from os.fsdecode, are taken too."""
    raw = text.encode('utf-8', 'surrogateescape')
    if b'\\x' not in raw:
        return raw
    return _ESCAPED.sub(lambda m: bytes([int(m.group(1), 16)]), raw)


def to_index(raw: bytes) -> str:
    """The text the index keeps for these bytes (as a scan writes it)."""
    return raw.decode('utf-8', 'backslashreplace')


def under(path: bytes, prefix: bytes) -> bool:
    """path is prefix or inside it, by whole components (/srv/media covers /srv/media/a, never /srv/media-old)."""
    if prefix == b'/':
        return True
    return path == prefix or path.startswith(prefix + b'/')


def join(parent: bytes, name: bytes) -> bytes:
    return check((parent.rstrip(b'/') or b'') + b'/' + check_name(name))


def parent(path: bytes) -> bytes:
    if path == b'/':
        return b'/'
    return path.rsplit(b'/', 1)[0] or b'/'


def basename(path: bytes) -> bytes:
    return path.rsplit(b'/', 1)[-1]


def wire(raw: bytes) -> dict:
    """How a path goes to the page: its base64 and its display form."""
    return {'p': b64(raw), 'path': display(raw)}
