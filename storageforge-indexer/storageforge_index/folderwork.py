"""The folder analyses (the file map, twin folders, cold folders), made by one function that runs in a worker process under serve() and in the
caller's own process anywhere else (tests, an App without timers).

They are Python reading every file record, seconds of the one interpreter each at a few million files. In the web's process they shared that
interpreter with every request: at 64 clients the light routes waited 3 s behind them (tests/stress/hammer.py). In a process of their own they
run on another core, the folder index they keep is not the web's memory, and if the worker dies, out of memory say, the server stays up.

A worker that dies is started again with the next request, once. One the kernel killed for memory (the container's memory.events count an
OOM kill while it ran), or that died twice in a row, is not: the analyses that need it are refused for a while (OutOfMemory, 10 minutes,
doubling up to 4 hours), with what the page shows: that the index is too large for the memory limit, and the setting that raises it. Each
start read the whole index again and was killed again, six times in a few minutes on a 13 M-file index (issue #19).
"""
from __future__ import annotations

import signal
import threading
import time
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from multiprocessing import get_context

from . import copies, filemap, folders
from .db import Database

_kept: dict[str, dict] = {}        # database url → {mount id → (its mark, its folders)}, in whichever process makes the analyses
_build = threading.Lock()
_dbs: dict[str, Database] = {}

HOLD_FIRST, HOLD_MOST = 600, 4 * 3600      # seconds an analysis is refused after the worker ran out of memory making it, first and at most
MEMORY_SETTING = 'STORAGEFORGE_MEM_LIMIT'  # in .env beside docker-compose.yml: the app container's memory limit (2g unless set)
CGROUP = '/sys/fs/cgroup'


class OutOfMemory(RuntimeError):
    """The worker ran out of memory making this analysis, and it is not tried again until `until`. `details` is what the page shows."""

    def __init__(self, message: str, details: dict):
        super().__init__(message)
        self.details = details


def _read(path: str) -> str | None:
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def memory_limit() -> int | None:
    """This process's memory limit in bytes, from its cgroup (v2, else v1), or None when there is none."""
    raw = _read(f'{CGROUP}/memory.max') or _read(f'{CGROUP}/memory/memory.limit_in_bytes')
    try:
        limit = int(raw.strip()) if raw else None
    except ValueError:                     # 'max': no limit
        return None
    return limit if limit and limit < 1 << 60 else None


def oom_kills() -> int | None:
    """How many processes of this cgroup the kernel has killed for memory, or None where that cannot be read."""
    for name in ('memory.events', 'memory/memory.oom_control'):
        for line in (_read(f'{CGROUP}/{name}') or '').splitlines():
            key, _, value = line.partition(' ')
            if key == 'oom_kill' and value.strip().isdigit():
                return int(value)
    return None


def _size(n: int) -> str:
    return f'{n / (1 << 30):.1f} GiB' if n >= 1 << 30 else f'{n >> 20} MiB'


def family(kind: str, args: tuple) -> str:
    """Analyses that fail for the same reason: all that read the folder index are one."""
    if kind in ('dupes', 'index') or (kind == 'filemap' and args and args[-1]):
        return 'index'
    return kind


def _database(url: str) -> Database:
    if url not in _dbs:
        _dbs[url] = Database(url)
    return _dbs[url]


def dir_index(url: str, conn) -> dict:
    """The folder index, rebuilding only the mounts a scan changed since they were kept, one build at a time and one mount at a time:
    each is kept as it is made, so what is held while one is built is the others' index and that one mount's work. A mount whose host
    is being scanned, or that changed while it was read, serves this call and is built again next time."""
    with _build:
        kept_all = _kept.get(url, {})
        marks = folders.mount_marks(conn)
        kept = {m: v for m, v in kept_all.items() if marks.get(m) == v[0]}
        _kept[url] = kept                    # what went stale goes first: two copies of a big mount is a lot of memory
        index = {m: v[1] for m, v in kept.items() if v[1] is not None}
        for m in (m for m in marks if m not in kept):
            built = folders.dir_index(conn, None, [m]).get(m)
            if folders.mount_marks(conn).get(m) == marks[m] and m not in folders.scanning_mounts(conn):
                kept[m] = (marks[m], built)
            if built is not None:
                index[m] = built
        return index


def compute(url: str, kind: str, args: tuple):
    """One analysis: ('cold', (host, years, min_size)), ('dupes', (host, min_files, min_size, include_system)),
    ('filemap', (host, min_size, system, with_folders)), or ('index', ()) to build the folder index ahead of the first request."""
    conn = _database(url).connect()
    try:
        if kind == 'cold':
            host, years, min_size = args
            return folders.cold_folders(conn, host, years, min_size, limit=200)
        if kind == 'dupes':           # a folder a deployed sync keeps is that sync's copy, not a duplicate (copies.py)
            host, min_files, min_size, include_system = args
            return folders.duplicate_folders(conn, host, min_files, min_size, limit=200, include_system=include_system, index=dir_index(url, conn),
                                             syncs=copies.syncs(conn))
        if kind == 'filemap':
            host, min_size, system, with_folders = args
            twins = (folders.duplicate_folders(conn, host, 3, min_size, limit=200, include_system=system, index=dir_index(url, conn),
                                               syncs=copies.syncs(conn))
                     if with_folders else None)
            return filemap.build(conn, host, min_size, system, twins)
        if kind == 'index':
            dir_index(url, conn)
            return None
        raise ValueError(f'no analysis {kind!r}')
    finally:
        conn.close()


class Worker:
    """One process for the analyses: started when first needed, started again if it dies, unless it ran out of memory (OutOfMemory)."""

    def __init__(self):
        self.pool = None
        self.lock = threading.Lock()
        self.deaths: dict[str, int] = {}   # family → deaths in a row while making it
        self.held: dict[str, dict] = {}     # family → the OutOfMemory details while it is refused
        self.procs: tuple = (None, [])      # (pool, its processes as last seen): their exit codes say how a broken one ended

    def run(self, url: str, kind: str, args: tuple):
        fam = family(kind, args)
        with self.lock:
            held = self.held.get(fam)
            if held is not None and time.time() < held['until']:
                raise OutOfMemory(held['message'], held)
            if self.pool is None:
                self.pool = ProcessPoolExecutor(max_workers=1, mp_context=get_context('spawn'))
            pool = self.pool
        before = oom_kills()
        try:
            future = pool.submit(compute, url, kind, args)
            with self.lock:                  # started by submit, and gone from the pool once it breaks
                self.procs = (pool, list((getattr(pool, '_processes', None) or {}).values()))
            result = future.result()
        except BrokenProcessPool:
            after = oom_kills()
            with self.lock:
                procs = self.procs[1] if self.procs[0] is pool else []
            codes = [p.exitcode for p in procs if p.exitcode is not None]
            oom = before is not None and after is not None and after > before
            with self.lock:
                if self.pool is pool:
                    self.pool = None
                deaths = self.deaths[fam] = self.deaths.get(fam, 0) + 1
                if oom or deaths >= 2:
                    raise self._hold(fam, oom, deaths, codes) from None
            raise RuntimeError('the folder analysis worker stopped (out of memory, or killed): another starts with the next request') from None
        with self.lock:
            self.deaths.pop(fam, None)
            self.held.pop(fam, None)
        return result

    def _hold(self, fam: str, oom: bool, deaths: int, codes: list) -> OutOfMemory:
        """Refuse this family for a while, longer each time it fails again. Under self.lock."""
        was = self.held.get(fam)
        wait = min(HOLD_MOST, was['wait'] * 2) if was else HOLD_FIRST
        limit, now = memory_limit(), time.time()
        killed = ' (killed)' if -signal.SIGKILL in codes else ''
        why = ('ran out of memory' if oom else f'stopped {deaths} times in a row{killed}, most likely out of memory')
        within = f'the memory limit of {_size(limit)}' if limit else 'the memory this machine has'
        message = (f'The folder analysis {why}: this index is too large for {within}. Raise {MEMORY_SETTING} in .env beside '
                   f'docker-compose.yml (2g unless set) and run docker compose up -d; without Docker, give the service more memory '
                   f'(MemoryMax= in systemd). It is tried again at {time.strftime("%H:%M", time.localtime(now + wait))}, or when the server restarts.')
        details = {'message': message, 'out_of_memory': oom, 'deaths': deaths, 'limit': limit, 'setting': MEMORY_SETTING,
                   'since': int(now), 'until': int(now + wait), 'wait': wait}
        self.held[fam] = details
        return OutOfMemory(message, details)

    def status(self) -> dict:
        """The analyses refused for now, by family, with why and until when."""
        with self.lock:
            now = time.time()
            return {f: dict(d) for f, d in self.held.items() if now < d['until']}

    def stop(self):
        with self.lock:
            pool, self.pool = self.pool, None
        if pool is not None:
            pool.shutdown(wait=False, cancel_futures=True)
