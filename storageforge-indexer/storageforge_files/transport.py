"""How SF Files reaches a host: ONE folder (not recursive, capped), one stat, one file (size-capped, streamed), and the guarded write of one file
(phase 2: write(), checked on the host against the hash taken at load, the old file kept in the host's trash).

    Transport             the interface
    SshTransport          SSH with a certificate of minutes from SF Files' own CA (sshcert.py) to the host's sf-files account, whose
                          forced command is the helper (helper.sh); the request on its standard input, never on a command line
    FakeTransport         hosts in memory, for tests and the page without hosts

Every connection is a remote.Transport of the main controller's: the key exchange pqpolicy allows for the mode the inventory records
(strict by default: post-quantum only), the host keys pinned from the inventory (StrictHostKeyChecking=yes, a known_hosts file of that
host's keys alone, -F /dev/null), BatchMode, and the host's StorageForge-network address when it has one. One Transport per
operation, closed after it, so a connection is never shared between two people's certificates.

Errors are TransportError with a kind the page shows: unreachable (down, refused, the key exchange, the host key), denied (outside
the host's roots or on its deny list), notfound, notdir, notfile, symlink, bad, toolarge, cancelled.
"""
from __future__ import annotations

import base64
import os
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from . import paths, sshcert

KINDS = {'f': 'file', 'd': 'dir', 'l': 'symlink', 'p': 'fifo', 's': 'socket', 'c': 'char', 'b': 'block'}
MAX_LIST = 10_000
LIST_TIMEOUT = 15
LIST_OUTPUT = 8 << 20
READ_IDLE = 60.0          # seconds a read may go without a byte, from the request on: then its ssh is killed
CHUNK = 1 << 16


class TransportError(RuntimeError):
    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


@dataclass
class Entry:
    name: bytes
    type: str              # file, dir, symlink, fifo, socket, char, block
    size: int
    mtime: int
    target: bytes | None = None

    def wire(self) -> dict:
        return {'name': paths.display(self.name), 'n': paths.b64(self.name), 'type': self.type, 'size': self.size, 'mtime': self.mtime,
                'target': paths.display(self.target) if self.target is not None else None}


def helper_text() -> str:
    return resources.files(__package__).joinpath('helper.sh').read_text()


class Transport:
    def list_dir(self, host: str, path: bytes, cap: int = MAX_LIST, actor: str = '', cancel: threading.Event | None = None
                 ) -> tuple[list[Entry], bool]:
        """(entries, truncated): the folder's entries, at most cap; truncated when it holds more."""
        raise NotImplementedError

    def stat(self, host: str, path: bytes, actor: str = '') -> Entry:
        raise NotImplementedError

    def read(self, host: str, path: bytes, offset: int = 0, length: int = 1 << 20, actor: str = ''):
        """(the file's size, an iterator of its bytes from offset, at most length)."""
        raise NotImplementedError

    def write(self, host: str, path: bytes, content, size: int, loaded_sha256: str | None, actor: str = '') -> dict:
        """Replace path with content (bytes, or a binary file object of exactly size bytes), only when the file's SHA-256 is still
        loaded_sha256 (None: make a new file, refused when one is there). {size, sha256, backup (bytes path or None)}. TransportError
        'conflict' when the file changed or is gone since it was loaded, with the hash it has now in the message."""
        raise NotImplementedError


# ── parsing what the helper says ────────────────────────────────────
def parse_records(data: bytes) -> list[Entry]:
    fields = data.split(b'\0')
    if fields and fields[-1] == b'':
        fields.pop()
    if len(fields) % 5:
        raise TransportError('bad', 'the host sent a listing cut in the middle of an entry')
    out = []
    for i in range(0, len(fields), 5):
        y, size, mtime, name, target = fields[i:i + 5]
        try:
            kind = KINDS.get(y.decode('ascii'), 'other')
            entry = Entry(name=name, type=kind, size=int(size), mtime=int(float(mtime)), target=target if kind == 'symlink' else None)
        except (ValueError, UnicodeDecodeError):
            raise TransportError('bad', 'the host sent an entry that is not one') from None
        if name not in (b'/',):
            try:
                paths.check_name(name)
            except paths.PathError:
                raise TransportError('bad', 'the host sent a name that is not one') from None
        out.append(entry)
    return out


def split_answer(data: bytes) -> tuple[str, list[str], bytes]:
    """('OK' or 'ERR', the words after it, the rest)."""
    head, sep, rest = data.partition(b'\n')
    if not sep:
        raise TransportError('bad', 'the host did not answer as the helper does (is the files-access step on it?)')
    words = head.decode('ascii', 'replace').split()
    if not words or words[0] not in ('OK', 'ERR'):
        raise TransportError('bad', 'the host did not answer as the helper does (is the files-access step on it?)')
    return words[0], words[1:], rest


def error_of(words: list[str], rest: bytes) -> TransportError:
    kind = words[0] if words and words[0] in ('denied', 'notfound', 'notdir', 'notfile', 'symlink', 'bad', 'io', 'conflict', 'short',
                                              'toolarge', 'nospace', 'busy') else 'bad'
    why = rest.split(b'\n', 1)[0].decode('utf-8', 'replace')[:200]
    return TransportError(kind, why or kind)


def request(op: str, path: bytes, *numbers: int, word: str | None = None) -> bytes:
    return ' '.join([op, base64.b64encode(path).decode('ascii'), *(str(int(n)) for n in numbers), *([word] if word else [])]).encode() + b'\n'


def write_request(path: bytes, size: int, loaded_sha256: str | None) -> bytes:
    want = loaded_sha256 or 'new'
    if want != 'new' and (len(want) != 64 or any(c not in '0123456789abcdef' for c in want)):
        raise TransportError('bad', 'the hash at load is 64 lower-case hex digits')
    return request('write', paths.check(path), int(size), word=want)


def write_answer(words: list[str]) -> dict:
    if len(words) != 4 or words[0] != 'write' or not words[1].isdigit():
        raise TransportError('bad', 'the host did not answer as the helper does')
    backup = base64.b64decode(words[3])
    return {'size': int(words[1]), 'sha256': words[2], 'backup': None if backup == b'-' else backup}


# ── over SSH ────────────────────────────────────────────────────────
class SshTransport(Transport):
    """hosts: name → the inventory row (store.host); ca: sshcert.CA."""

    def __init__(self, hosts, ca: sshcert.CA, tmp: str | None = None):
        self.hosts, self.ca, self.tmp = hosts, ca, tmp

    def _host(self, name: str) -> dict:
        h = self.hosts(name)
        if not h:
            raise TransportError('unreachable', f'{name} is not in SF Files\' inventory: storageforge-files host add')
        return h

    def _session(self, h: dict, actor: str):
        from storageforge_index import pqpolicy, remote
        folder = tempfile.mkdtemp(prefix='sff-ssh-', dir=self.tmp)
        try:
            private, cert, _serial = self.ca.issue(actor or 'unknown', principal=h['user'])
            key = Path(folder) / 'id'
            fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(private)
            (Path(folder) / 'id-cert.pub').write_text(cert + '\n')
            known = Path(folder) / 'known_hosts'
            name = remote.known_hosts_name(h['address'], h['port'])
            known.write_text(''.join(f'{name} {k}\n' for k in h['host_keys']))
            try:
                kex = ['-o', pqpolicy.option(h['kex_mode'])]
            except pqpolicy.NoPQKex as exc:
                raise TransportError('unreachable', str(exc)) from None
            t = remote.Transport(host=h['address'], user=h['user'], key=str(key), port=h['port'], known_hosts=str(known), isolated=True,
                                 strict=True, via=h.get('via'), kex=kex, connect_timeout=8,
                                 extra_opts=[f'CertificateFile={folder}/id-cert.pub'])
        except BaseException:
            shutil.rmtree(folder, ignore_errors=True)
            raise
        return t, folder

    def _start(self, host: str, req: bytes, actor: str, body=None):
        h = self._host(host)
        t, folder = self._session(h, actor)
        try:
            proc = t.stream('storageforge-files-helper', stdin=True)
            try:
                proc.stdin.write(req)
                if isinstance(body, (bytes, bytearray)):
                    proc.stdin.write(body)
                elif body is not None:
                    while block := body.read(CHUNK):
                        proc.stdin.write(block)
                proc.stdin.close()
            except OSError:
                pass
        except BaseException:
            t.close()
            shutil.rmtree(folder, ignore_errors=True)
            raise
        return t, folder, proc

    @staticmethod
    def _finish(t, folder, proc):
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        for pipe in (proc.stdout, proc.stderr):
            if pipe:
                pipe.close()
        t.close()
        shutil.rmtree(folder, ignore_errors=True)

    def _whole(self, host: str, req: bytes, actor: str, limit: int, timeout: int, cancel: threading.Event | None = None) -> bytes:
        t, folder, proc = self._start(host, req, actor)
        stop = threading.Event()
        why = {}
        deadline = time.monotonic() + timeout

        def watch():
            while not stop.wait(0.05):
                if cancel is not None and cancel.is_set():
                    why['kind'] = 'cancelled'
                elif time.monotonic() > deadline:
                    why['kind'] = 'timeout'
                else:
                    continue
                proc.kill()
                return
        w = threading.Thread(target=watch, daemon=True)
        w.start()
        err = b''
        try:
            out = proc.stdout.read(limit + 1)
            if len(out) > limit:
                proc.kill()
            err = proc.stderr.read(4096) if proc.stderr else b''
            rc = proc.wait()
        finally:
            stop.set()
            w.join(1)
            self._finish(t, folder, proc)
        if why.get('kind') == 'cancelled':
            raise TransportError('cancelled', 'no longer wanted')
        if why.get('kind') == 'timeout':
            raise TransportError('unreachable', f'{host} did not answer in {timeout} s')
        if rc == 255:
            raise TransportError('unreachable', _ssh_said(err) or f'ssh to {host} failed')
        return out

    def list_dir(self, host, path, cap=MAX_LIST, actor='', cancel=None):
        cap = max(1, min(int(cap), MAX_LIST))
        out = self._whole(host, request('list', paths.check(path), cap), actor, LIST_OUTPUT, LIST_TIMEOUT, cancel)
        if len(out) > LIST_OUTPUT:
            return self._entries(out[:LIST_OUTPUT], cap, cut=True)
        return self._entries(out, cap)

    def _entries(self, out: bytes, cap: int, cut: bool = False):
        status, words, rest = split_answer(out)
        if status == 'ERR':
            raise error_of(words, rest)
        if cut:                                             # the output's cap: keep the whole records before it
            fields = rest.split(b'\0')
            keep = (len(fields) - 1) // 5 * 5
            rest = b'\0'.join(fields[:keep]) + b'\0'
        entries = parse_records(rest)
        truncated = cut or len(entries) > cap
        return entries[:cap], truncated

    def stat(self, host, path, actor=''):
        out = self._whole(host, request('stat', paths.check(path)), actor, 1 << 16, LIST_TIMEOUT)
        status, words, rest = split_answer(out)
        if status == 'ERR':
            raise error_of(words, rest)
        entries = parse_records(rest)
        if len(entries) != 1:
            raise TransportError('bad', 'the host sent no entry for the path')
        e = entries[0]
        e.name = paths.basename(path) or b'/'
        return e

    def read(self, host, path, offset=0, length=1 << 20, actor=''):
        t, folder, proc = self._start(host, request('read', paths.check(path), max(0, int(offset)), max(0, int(length))), actor)
        idle = _Idle(proc, READ_IDLE)          # from the request on, before the first byte, and again after every block
        try:
            head = proc.stdout.readline(256)
            idle.touch()
            if not head:
                err = proc.stderr.read(4096) if proc.stderr else b''
                rc = proc.wait()
                if idle.fired:
                    raise TransportError('unreachable', f'{host} sent nothing for {READ_IDLE:.0f} s')
                raise TransportError('unreachable', (_ssh_said(err) if rc == 255 else '') or f'{host} did not answer')
            status, words, rest = split_answer(head + (b'' if head.endswith(b'\n') else b'\n'))
            if status == 'ERR':
                raise error_of(words, proc.stdout.readline(256))
            if len(words) != 2 or words[0] != 'read' or not words[1].isdigit():
                raise TransportError('bad', 'the host did not answer as the helper does')
            size = int(words[1])
        except BaseException:
            idle.stop()
            self._finish(t, folder, proc)
            raise

        def chunks():
            sent = 0
            try:
                while sent < length:
                    block = proc.stdout.read1(min(CHUNK, length - sent)) if hasattr(proc.stdout, 'read1') else proc.stdout.read(min(CHUNK, length - sent))
                    if not block:
                        break
                    idle.touch()
                    sent += len(block)
                    yield block
                if idle.fired:
                    raise TransportError('unreachable', f'{host} stopped sending for {READ_IDLE:.0f} s')
            finally:
                idle.stop()
                self._finish(t, folder, proc)
        return size, chunks()


    def write(self, host, path, content, size, loaded_sha256, actor=''):
        req = write_request(path, size, loaded_sha256)
        t, folder, proc = self._start(host, req, actor, content)
        idle = _Idle(proc, READ_IDLE)
        try:
            head = proc.stdout.readline(4096)
            rest = proc.stdout.readline(4096)
            err = proc.stderr.read(4096) if proc.stderr else b''
            rc = proc.wait()
        finally:
            idle.stop()
            self._finish(t, folder, proc)
        if not head:
            raise TransportError('unreachable', (_ssh_said(err) if rc == 255 else '') or f'{host} did not answer')
        status, words, _ = split_answer(head)
        if status == 'ERR':
            raise error_of(words, rest)
        return write_answer(words)


class _Idle:
    """Kills proc when nothing was read from it for `seconds`; touch() after every read starts the wait again."""

    def __init__(self, proc, seconds: float):
        self.proc, self.seconds, self.fired = proc, seconds, False
        self._at, self._stop = time.monotonic(), threading.Event()
        threading.Thread(target=self._watch, daemon=True).start()

    def touch(self):
        self._at = time.monotonic()

    def stop(self):
        self._stop.set()

    def _watch(self):
        while not self._stop.wait(min(0.25, self.seconds / 4)):
            if time.monotonic() - self._at > self.seconds:
                self.fired = True
                try:
                    self.proc.kill()
                except OSError:
                    pass
                return


def _ssh_said(err: bytes) -> str:
    """ssh's own last words, kept short and free of anything but printable text."""
    lines = [ln for ln in err.decode('utf-8', 'replace').splitlines() if ln.strip()]
    text = (lines[-1] if lines else '')[:300]
    return ''.join(c for c in text if c.isprintable())


# ── in memory ───────────────────────────────────────────────────────
class FakeTransport(Transport):
    """hosts: {name: {path bytes: Entry or (type, size, mtime, content or target)}}. unreachable: host names that do not answer.
    gate: an Event every list_dir waits on first (to test cancelling and limits). served: path prefixes the host serves (its roots)."""

    def __init__(self, hosts: dict | None = None, unreachable=(), served: dict | None = None):
        self.files: dict[str, dict[bytes, tuple]] = {}
        for h, items in (hosts or {}).items():
            self.files[h] = {paths.check(p if isinstance(p, bytes) else p.encode()): v for p, v in items.items()}
        self.unreachable = set(unreachable)
        self.served = served or {}
        self.gate: threading.Event | None = None
        self.calls: list[tuple] = []

    def _reach(self, host: str, path: bytes):
        if host in self.unreachable or host not in self.files:
            raise TransportError('unreachable', f'ssh: connect to host {host} port 22: Connection refused')
        roots = self.served.get(host)
        if roots is not None and not any(paths.under(path, r) for r in roots):
            raise TransportError('denied', 'outside what this host serves')

    def _entry(self, path: bytes, v) -> Entry:
        if isinstance(v, Entry):
            return v
        kind, size, mtime, data = v
        return Entry(name=paths.basename(path) or b'/', type=kind, size=size if size is not None else len(data or b''), mtime=mtime,
                     target=data if kind == 'symlink' else None)

    def list_dir(self, host, path, cap=MAX_LIST, actor='', cancel=None):
        self.calls.append(('list', host, path, actor))
        if self.gate is not None:
            while not self.gate.wait(0.01):
                if cancel is not None and cancel.is_set():
                    raise TransportError('cancelled', 'no longer wanted')
        if cancel is not None and cancel.is_set():
            raise TransportError('cancelled', 'no longer wanted')
        self._reach(host, path)
        tree = self.files[host]
        if path not in tree and path != b'/':
            raise TransportError('notfound', 'no such path')
        if path in tree and self._entry(path, tree[path]).type != 'dir':
            raise TransportError('notdir', 'not a folder')
        kids = sorted((self._entry(p, v) for p, v in tree.items() if p != path and paths.parent(p) == path), key=lambda e: e.name)
        return kids[:cap], len(kids) > cap

    def stat(self, host, path, actor=''):
        self.calls.append(('stat', host, path, actor))
        self._reach(host, path)
        v = self.files[host].get(path)
        if v is None:
            raise TransportError('notfound', 'no such path')
        return self._entry(path, v)

    def read(self, host, path, offset=0, length=1 << 20, actor=''):
        self.calls.append(('read', host, path, actor, offset, length))
        self._reach(host, path)
        v = self.files[host].get(path)
        if v is None:
            raise TransportError('notfound', 'no such path')
        e = self._entry(path, v)
        if e.type != 'file':
            raise TransportError('notfile', 'not a regular file')
        data = v[3] if isinstance(v, tuple) else b''
        piece = data[offset:offset + length]
        return len(data), iter([piece[i:i + CHUNK] for i in range(0, len(piece), CHUNK)])

    def write(self, host, path, content, size, loaded_sha256, actor=''):
        import hashlib
        import time as _time
        data = bytes(content) if isinstance(content, (bytes, bytearray)) else content.read(size + 1)
        self.calls.append(('write', host, path, actor, len(data), loaded_sha256))
        write_request(path, size, loaded_sha256)          # the same checks as the real request
        self._reach(host, path)
        tree = self.files[host]
        parent = paths.parent(path)
        if parent != b'/' and (parent not in tree or self._entry(parent, tree[parent]).type != 'dir'):
            raise TransportError('notdir', 'its folder is not there')
        if len(data) != size:
            raise TransportError('short', 'the content ended before its size')
        old = tree.get(path)
        backup = None
        if old is not None:
            e = self._entry(path, old)
            if e.type == 'symlink':
                raise TransportError('symlink', 'the path is a symlink')
            if e.type != 'file':
                raise TransportError('notfile', 'not a regular file')
            have = hashlib.sha256(old[3] if isinstance(old, tuple) else b'').hexdigest()
            if loaded_sha256 is None:
                raise TransportError('conflict', 'a file of that name is there already')
            if have != loaded_sha256:
                raise TransportError('conflict', f'the file changed since it was loaded: {have}')
            backup = b'/.storageforge-trash/' + _time.strftime('%Y-%m-%d').encode() + path
            tree[backup] = old
        elif loaded_sha256 is not None:
            raise TransportError('conflict', 'the file is gone since it was loaded')
        tree[path] = ('file', len(data), int(_time.time()), data)
        return {'size': len(data), 'sha256': hashlib.sha256(data).hexdigest(), 'backup': backup}
