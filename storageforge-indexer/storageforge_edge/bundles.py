"""Config bundles: everything one node should hold, signed by the edge controller and numbered.

    a bundle   {"manifest": <the manifest>, "signature": {"ed25519": ..., "mldsa87": ...}}
    a manifest {"version": 1, "node": "<name>", "serial": <n>, "created": <unix seconds>,
                "files": [{"path": "<relative path>", "mode": <int>, "sha256": "<hex>", "content": "<UTF-8 text>"}, ...],
                "check": ["nginx", "-t", ...] or null, "reload": ["systemctl", "reload", "nginx"] or null}

The signature is the controller's hybrid key over keys.canonical(manifest) in the namespace storageforge-edge-bundle. A node takes
a bundle only when both halves verify against the controller key it pinned at join, the manifest names that node, its serial is
above the last one the node applied, and every path stays inside the node's root. Anything else is refused whole, before a byte is
written.

Commands are argument lists, never a shell line: the node runs them with no shell, so no value in them is read as code. In the check
command, a word that is exactly {staging} becomes the folder the new files were written to, so `nginx -t -c {staging}/nginx.conf`
tests the new set before it is swapped in.
"""
from __future__ import annotations

import hashlib
import re

from . import keys

VERSION = 1
MAX_FILES = 500
MAX_BYTES = 8 * 1024 * 1024        # all the files' content together
MAX_DEPTH = 8
MAX_COMMAND_WORDS = 32
_WORD = re.compile(r'[A-Za-z0-9_@+][A-Za-z0-9._@+-]{0,127}')
_HEX64 = re.compile(r'[0-9a-f]{64}')


class BundleError(ValueError):
    """A bundle that is refused. The text says why, and goes into the node's report."""


def check_path(path) -> tuple[str, ...]:
    """The parts of a relative path that stays inside the root: no absolute path, no .. or ., no empty part, no backslash,
    nothing but letters, digits and . _ @ + - in a part, and no part starting with a dot (no hidden files, no .staging)."""
    if not isinstance(path, str) or not path or len(path) > 1024:
        raise BundleError('a file path is a non-empty text of at most 1024 characters')
    if path.startswith('/'):
        raise BundleError(f'{path[:80]!r} is absolute: a bundle path is relative to the node\'s root')
    parts = tuple(path.split('/'))
    if len(parts) > MAX_DEPTH:
        raise BundleError(f'{path[:80]!r} is more than {MAX_DEPTH} folders deep')
    for part in parts:
        if part in ('', '.', '..'):
            raise BundleError(f'{path[:80]!r} has an empty, . or .. part: it could leave the node\'s root')
        if not _WORD.fullmatch(part):
            raise BundleError(f'{path[:80]!r}: a part is letters, digits and . _ @ + -, not starting with . or -')
    return parts


def check_command(command, what: str) -> list[str] | None:
    if command is None:
        return None
    if not isinstance(command, list) or not 1 <= len(command) <= MAX_COMMAND_WORDS \
            or not all(isinstance(w, str) and 0 < len(w) <= 4096 and '\x00' not in w for w in command):
        raise BundleError(f'the {what} command is a list of 1 to {MAX_COMMAND_WORDS} words, with no NUL')
    return list(command)


def check_manifest(manifest) -> dict:
    """The manifest's shape, on both sides: the controller checks what it signs, the node what it is given."""
    if not isinstance(manifest, dict) or set(manifest) != {'version', 'node', 'serial', 'created', 'files', 'check', 'reload'}:
        raise BundleError('a manifest has exactly version, node, serial, created, files, check and reload')
    if manifest['version'] != VERSION:
        raise BundleError(f'manifest version {manifest["version"]!r} is not one this node reads')
    for field in ('serial', 'created'):
        if type(manifest[field]) is not int or manifest[field] < (1 if field == 'serial' else 0):
            raise BundleError(f'the manifest\'s {field} is not a whole number')
    if not isinstance(manifest['node'], str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', manifest['node']):
        raise BundleError('the manifest\'s node is not a node name')
    files = manifest['files']
    if not isinstance(files, list) or len(files) > MAX_FILES:
        raise BundleError(f'a manifest has at most {MAX_FILES} files')
    seen, total = {}, 0
    for f in files:
        if not isinstance(f, dict) or set(f) != {'path', 'mode', 'sha256', 'content'}:
            raise BundleError('a file has exactly path, mode, sha256 and content')
        parts = check_path(f['path'])
        if type(f['mode']) is not int or not 0 <= f['mode'] <= 0o777 or f['mode'] & 0o002:
            raise BundleError(f'{f["path"]}: the mode is 0 to 0777 and not writable by everyone')
        if not isinstance(f['content'], str) or not isinstance(f['sha256'], str) or not _HEX64.fullmatch(f['sha256']):
            raise BundleError(f'{f["path"]}: content is text and sha256 is 64 hex digits')
        data = f['content'].encode('utf-8')
        if hashlib.sha256(data).hexdigest() != f['sha256']:
            raise BundleError(f'{f["path"]}: the content does not match its sha256')
        total += len(data)
        if parts in seen or any(parts[:i] in seen for i in range(1, len(parts))) \
                or any(other[:len(parts)] == parts for other in seen):
            raise BundleError(f'{f["path"]}: the same path twice, or a file where another needs a folder')
        seen[parts] = True
    if total > MAX_BYTES:
        raise BundleError(f'a bundle holds at most {MAX_BYTES} bytes of content')
    check_command(manifest['check'], 'check')
    check_command(manifest['reload'], 'reload')
    return manifest


def manifest(node: str, serial: int, created: int, files, check=None, reload=None) -> dict:
    """A manifest from [(path, mode, content)], with each file's sha256 worked out, checked as a node will check it."""
    return check_manifest({
        'version': VERSION, 'node': node, 'serial': serial, 'created': created,
        'files': [{'path': p, 'mode': m, 'sha256': hashlib.sha256(c.encode('utf-8')).hexdigest(), 'content': c} for p, m, c in files],
        'check': check, 'reload': reload})


def sign(key: keys.HybridKey, manifest_: dict) -> dict:
    check_manifest(manifest_)
    return {'manifest': manifest_, 'signature': key.sign(keys.NS_BUNDLE, keys.canonical(manifest_))}


def verify(bundle, controller_public, node: str, last_serial: int) -> dict:
    """The manifest of a bundle the node may apply, or BundleError saying why not. In order: the shape, both halves of the
    signature against the pinned controller key, the node's name, the serial, then every file."""
    if not isinstance(bundle, dict) or set(bundle) != {'manifest', 'signature'}:
        raise BundleError('a bundle has exactly a manifest and a signature')
    m = bundle['manifest']
    if not isinstance(m, dict):
        raise BundleError('the manifest is not an object')
    try:
        keys.verify(controller_public, keys.NS_BUNDLE, keys.canonical(m), bundle['signature'])
    except (keys.EdgeSignError, TypeError, ValueError) as exc:
        raise BundleError(f'refused: {exc}') from None
    check_manifest(m)
    if m['node'] != node:
        raise BundleError(f'refused: the bundle is for {m["node"]}, not {node}')
    if m['serial'] <= last_serial:
        raise BundleError(f'refused: bundle {m["serial"]} is not newer than {last_serial}, the last one applied')
    return m
