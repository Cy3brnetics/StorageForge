"""Private files: a key, a token, a secret. Written once as a new file of mode 0600, never through a symlink; read only when nobody
but the owner can read it. (storageforge_edge.keys.write_private and read_private.)"""
from __future__ import annotations

import os


class KeyFileError(ValueError):
    pass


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
            raise KeyFileError(f'{path} can be read by others: it must be mode 0600')
        return f.read(limit)
