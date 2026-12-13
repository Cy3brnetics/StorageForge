"""The folder in view, checked on its host (answer 8; the design's *Browsing: index first, then the folder in view*).

diff() sets the index's listing of one folder against the host's live listing of it, by name (as bytes):

    same        in both, same type (and for a file its size and mtime to the second; for a symlink its target)
    new         on the host, not in the index
    gone        in the index, not on the host
    changed     in both, but the type, size, mtime or target differ: the host's values, the index's beside them
    unchecked   the host's listing was cut before it (a gone entry cannot be told), or the index's list was cut (a new one cannot)

and the folder: verified, truncated (the host's listing hit the cap), unreachable, denied, index-unavailable (live only).
A folder's own mtime is not compared: it changes whenever anything inside does.

Verifier runs one check at a time per request, never recursive, with the limits of the design: per host at most PARALLEL at once and
PER_HOST_MINUTE a minute, per person PER_USER_MINUTE a minute, a wait of at most WAIT seconds for a slot, then 'unreachable: busy'. A
folder checked in the last REUSE seconds is answered from that check unless asked again. A newer request from the same page (the
same person and tab, a higher generation) cancels the older one still running: the person has moved on. Each tab counts on its own.
"""
from __future__ import annotations

import collections
import threading
import time

from . import paths
from .transport import Entry, Transport, TransportError

PARALLEL = 2
PER_HOST_MINUTE = 30
PER_USER_MINUTE = 60
WAIT = 10.0
REUSE = 30.0
CAP = 10_000
MAX_CACHE = 2000


def _kind(t: str) -> str:
    """The index knows folders, symlinks and the rest (files): a fifo or a socket on the host is a file to it."""
    return t if t in ('dir', 'symlink') else 'file'


def index_entries(listing: dict | None) -> dict[bytes, dict]:
    out = {}
    for e in (listing or {}).get('entries') or []:
        try:
            name = paths.check_name(paths.of_index(e['name']))
        except (paths.PathError, KeyError, TypeError):
            continue
        out[name] = e
    return out


def diff(index_listing: dict | None, live: list[Entry] | None, live_truncated: bool = False) -> dict:
    """The merged view: entries (each with its state) and counts. index_listing None: the index did not answer (live only).
    live None: the host did not (the index only, every entry unchecked)."""
    idx = index_entries(index_listing)
    index_cut = bool((index_listing or {}).get('more'))
    entries, counts = [], collections.Counter()
    live_by = {e.name: e for e in live or []}
    if live is None:
        for name, ie in idx.items():
            entries.append(_from_index(name, ie, 'unchecked'))
            counts['unchecked'] += 1
        return {'entries': _sorted(entries), 'counts': dict(counts)}
    for name, le in live_by.items():
        ie = idx.get(name)
        if index_listing is None:
            state = 'live'
        elif ie is None:
            state = 'unchecked' if index_cut else 'new'
        else:
            state = 'changed' if _differs(ie, le) else 'same'
        row = le.wire() | {'state': state}
        if state == 'changed':
            row['index'] = {'type': ie.get('type'), 'size': ie.get('size'), 'mtime': ie.get('mtime'), 'target': ie.get('target')}
        entries.append(row)
        counts[state] += 1
    if index_listing is not None:
        for name, ie in idx.items():
            if name in live_by:
                continue
            state = 'unchecked' if live_truncated else 'gone'
            entries.append(_from_index(name, ie, state))
            counts[state] += 1
    return {'entries': _sorted(entries), 'counts': dict(counts)}


def _differs(ie: dict, le: Entry) -> bool:
    if _kind(le.type) != (ie.get('type') or 'file'):
        return True
    if le.type == 'symlink':
        return (ie.get('target') or '') != paths.to_index(le.target or b'')
    if _kind(le.type) == 'file':
        mtime = ie.get('mtime')
        return ie.get('size') != le.size or (mtime is not None and int(mtime) != le.mtime)
    return False


def _from_index(name: bytes, ie: dict, state: str) -> dict:
    return {'name': paths.display(name), 'n': paths.b64(name), 'type': ie.get('type') or 'file', 'size': ie.get('size'),
            'mtime': ie.get('mtime'), 'target': ie.get('target'), 'state': state}


def _sorted(entries: list[dict]) -> list[dict]:
    return sorted(entries, key=lambda e: (e['type'] != 'dir', e['name'].lower(), e['name']))


class Busy(Exception):
    pass


class _Window:
    """At most n events in any 60 seconds."""

    def __init__(self, n: int):
        self.n, self.at = n, collections.deque()

    def take(self, now: float) -> float:
        """0 when taken now, else how long until one is free."""
        while self.at and now - self.at[0] >= 60:
            self.at.popleft()
        if len(self.at) < self.n:
            self.at.append(now)
            return 0.0
        return 60 - (now - self.at[0])


class Verifier:
    def __init__(self, transport: Transport, cap: int = CAP, parallel: int = PARALLEL, per_host_minute: int = PER_HOST_MINUTE,
                 per_user_minute: int = PER_USER_MINUTE, wait: float = WAIT, reuse: float = REUSE, clock=time.monotonic):
        self.transport, self.cap, self.wait, self.reuse, self.clock = transport, cap, wait, reuse, clock
        self.parallel, self.per_host_minute, self.per_user_minute = parallel, per_host_minute, per_user_minute
        self._lock = threading.Lock()
        self._slots: dict[str, threading.BoundedSemaphore] = {}
        self._host_windows: dict[str, _Window] = {}
        self._user_windows: dict[str, _Window] = {}
        self._cache: collections.OrderedDict = collections.OrderedDict()
        self._latest: dict[str, tuple[int, threading.Event]] = {}

    # ── limits ──────────────────────────────────────────────────────
    def _admit(self, user: str, host: str, deadline: float, cancel: threading.Event):
        while True:
            with self._lock:
                now = self.clock()
                hw = self._host_windows.setdefault(host, _Window(self.per_host_minute))
                uw = self._user_windows.setdefault(user, _Window(self.per_user_minute))
                wait_u = uw.take(now)
                wait_h = 0.0
                if not wait_u:
                    wait_h = hw.take(now)
                    if wait_h:
                        uw.at.pop()                 # not taken after all
                if not wait_u and not wait_h:
                    return
            pause = max(wait_u, wait_h)
            if now + pause > deadline:
                raise Busy('too many checks of this host or by you this minute')
            if cancel.wait(min(pause, 0.5)):
                raise TransportError('cancelled', 'no longer wanted')

    def _slot(self, host: str) -> threading.BoundedSemaphore:
        with self._lock:
            return self._slots.setdefault(host, threading.BoundedSemaphore(self.parallel))

    # ── one check ───────────────────────────────────────────────────
    def forget(self, host: str, path: bytes) -> None:
        """A folder SF Files just changed: its next check lists it again."""
        with self._lock:
            self._cache.pop((host, path), None)

    def cached(self, host: str, path: bytes):
        with self._lock:
            hit = self._cache.get((host, path))
        if hit and self.clock() - hit[0] < self.reuse:
            return hit
        return None

    def live(self, user: str, host: str, path: bytes, gen: int | None = None, fresh: bool = False, tab: str = ''):
        """(entries, truncated, checked_at, from_cache): the host's listing of the folder. Raises TransportError (unreachable, denied,
        notfound, cancelled, ...) or Busy."""
        if not fresh:
            hit = self.cached(host, path)
            if hit:
                return hit[1], hit[2], hit[3], True
        cancel = threading.Event()
        if gen is not None:
            key = (user, tab)
            with self._lock:
                prev = self._latest.get(key)
                if prev and prev[0] > gen:
                    raise TransportError('cancelled', 'a newer folder was asked for')
                if prev and prev[0] < gen:
                    prev[1].set()                   # the person moved on: the older check is no longer wanted
                self._latest[key] = (gen, cancel) if not prev or prev[0] != gen else prev
                cancel = self._latest[key][1]
                while len(self._latest) > MAX_CACHE:
                    self._latest.pop(next(iter(self._latest)))
        deadline = self.clock() + self.wait
        self._admit(user, host, deadline, cancel)
        slot = self._slot(host)
        if not slot.acquire(timeout=max(0.0, deadline - self.clock())):
            raise Busy('this host is answering as many checks as it takes at once')
        try:
            if cancel.is_set():
                raise TransportError('cancelled', 'no longer wanted')
            entries, truncated = self.transport.list_dir(host, path, self.cap, actor=user, cancel=cancel)
        finally:
            slot.release()
        at = int(time.time())
        with self._lock:
            self._cache[(host, path)] = (self.clock(), entries, truncated, at)
            self._cache.move_to_end((host, path))
            while len(self._cache) > MAX_CACHE:
                self._cache.popitem(last=False)
        return entries, truncated, at, False
