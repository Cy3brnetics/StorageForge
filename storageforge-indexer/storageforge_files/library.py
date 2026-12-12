"""The library (the design's *The library* and *Browsing*): every host, its folders from StorageForge's index, the folder in view
checked live, StorageForge's search, and one file at a time from its host. Every answer is filtered by the person's rules.

    hosts(user)                     the sidebar: SF Files' inventory and the index's hosts, those a rule lets the person read in
    folder(user, host, path)        the index's listing at once (or 'index-unavailable')
    verify(user, host, path, gen)   that one folder listed live and set against the index (verify.diff)
    search(user, params)            StorageForge's search (answer 6), never a crawl
    stat / read                     one path, one file
"""
from __future__ import annotations

from . import index as index_mod
from . import paths, rules as rules_mod, store
from .transport import Transport, TransportError
from .verify import Busy, Verifier, diff

SEARCH_FIELDS = ('q', 'size_gt', 'size_lt', 'type', 'exts', 'under', 'path_contains', 'newer_than', 'older_than', 'sort', 'desc')
SEARCH_MOST = 500
INDEX_LIMIT = 10_000


class Refused(Exception):
    def __init__(self, status: int, message: str, **extra):
        super().__init__(message)
        self.status, self.message, self.extra = status, message, extra


class Library:
    def __init__(self, conn_factory, index: index_mod.IndexClient | None, transport: Transport, verifier: Verifier | None = None,
                 audit_key: bytes | None = None):
        self.conn_factory, self.index, self.transport = conn_factory, index, transport
        self.verifier = verifier or Verifier(transport)
        self.audit_key = audit_key

    def _rules(self, conn) -> list[dict]:
        return store.rules(conn)

    def _index_for(self, user: dict):
        if self.index is None:
            return None
        per = getattr(self.index, 'for_user', None)
        return per(user['username']) if per else self.index

    # ── the sidebar ──────────────────────────────────────────────────
    def hosts(self, conn, user: dict) -> dict:
        inv = {h['name']: h for h in store.hosts(conn)}
        indexed, index_state = {}, 'ok'
        idx = self._index_for(user)
        if idx is None:
            index_state = 'unavailable'
        else:
            try:
                indexed = {h['name']: h for h in idx.hosts()}
            except index_mod.IndexUnavailable:
                index_state = 'unavailable'
            except index_mod.IndexRefused:
                index_state = 'refused'
        names = sorted(set(inv) | set(indexed), key=str.lower)
        allowed = rules_mod.hosts_for(self._rules(conn), user, names)
        return {'index': index_state, 'hosts': [{'name': n, 'reachable': n in inv, 'indexed': n in indexed,
                                                 'scanned_at': (indexed.get(n) or {}).get('scanned_at')} for n in allowed]}

    # ── one folder ───────────────────────────────────────────────────
    def _visible(self, conn, user, host: str, path: bytes) -> tuple[list[dict], str]:
        rules = self._rules(conn)
        vis = rules_mod.visibility(rules, user, host, path)
        if vis is None:
            raise Refused(403, 'no rule lets you read this folder')
        return rules, vis

    def _filter(self, rules, user, host: str, folder: bytes, entries: list[dict], vis: str) -> tuple[list[dict], int]:
        out, hidden = [], 0
        for e in entries:
            try:
                child = paths.join(folder, paths.unb64_name(e['n']))
            except paths.PathError:
                hidden += 1
                continue
            v = rules_mod.visibility(rules, user, host, child)
            if v == 'read':
                out.append(e)
            elif v == 'way' and e.get('type') == 'dir':
                out.append({'name': e['name'], 'n': e['n'], 'type': 'dir', 'state': e.get('state'), 'way': True})
            else:
                hidden += 1
        return out, hidden

    def _index_listing(self, user, host: str, path: bytes) -> tuple[dict | None, str, str | None]:
        idx = self._index_for(user)
        if idx is None:
            return None, 'unavailable', 'SF Files has no index client: storageforge-files index set'
        try:
            return idx.listing(host, paths.to_index(path), INDEX_LIMIT), 'ok', None
        except index_mod.IndexUnavailable as exc:
            return None, 'unavailable', str(exc)
        except index_mod.IndexRefused as exc:
            return None, 'refused' if exc.status != 404 else 'not-indexed', str(exc)

    @staticmethod
    def _index_rows(listing: dict | None) -> list[dict]:
        rows = []
        for e in (listing or {}).get('entries') or []:
            try:
                name = paths.check_name(paths.of_index(e['name']))
            except (paths.PathError, KeyError, TypeError):
                continue
            rows.append({'name': paths.display(name), 'n': paths.b64(name), 'type': e.get('type') or 'file', 'size': e.get('size'),
                         'mtime': e.get('mtime'), 'target': e.get('target'), 'state': 'index'})
        return sorted(rows, key=lambda r: (r['type'] != 'dir', r['name'].lower()))

    def folder(self, conn, user: dict, host: str, path: bytes) -> dict:
        rules, vis = self._visible(conn, user, host, path)
        listing, state, why = self._index_listing(user, host, path)
        entries, hidden = self._filter(rules, user, host, path, self._index_rows(listing), vis)
        return way_only(vis, {'host': host, **paths.wire(path), 'access': vis, 'crumbs': crumbs(path),
                              'index': {'state': state, 'why': why, 'scanned_at': (listing or {}).get('scanned_at'),
                                        'more': (listing or {}).get('more') or 0, 'exists': (listing or {}).get('exists')},
                              'entries': entries, 'hidden': hidden, 'reachable': store.host(conn, host) is not None})

    def verify(self, conn, user: dict, host: str, path: bytes, gen: int | None = None, fresh: bool = False, tab: str = '') -> dict:
        return way_only(self._visible(conn, user, host, path)[1], self._verify(conn, user, host, path, gen, fresh, tab))

    def _verify(self, conn, user, host, path, gen, fresh, tab=''):
        rules, vis = self._visible(conn, user, host, path)
        listing, istate, iwhy = self._index_listing(user, host, path)
        result = {'host': host, **paths.wire(path), 'access': vis, 'gen': gen,
                  'index': {'state': istate, 'why': iwhy, 'scanned_at': (listing or {}).get('scanned_at'), 'more': (listing or {}).get('more') or 0}}
        try:
            live, truncated, checked_at, cached = self.verifier.live(user['username'], host, path, gen, fresh, tab)
        except TransportError as exc:
            if exc.kind == 'cancelled':
                raise Refused(409, 'a newer folder was asked for', cancelled=True) from None
            folder_state = 'denied' if exc.kind in ('denied', 'symlink') else 'unreachable' if exc.kind in ('unreachable', 'bad', 'io') \
                else exc.kind
            merged = diff(listing, None)
            entries, hidden = self._filter(rules, user, host, path, merged['entries'], vis)
            return result | {'state': folder_state, 'why': str(exc), 'entries': entries, 'hidden': hidden, 'counts': merged['counts']}
        except Busy as exc:
            merged = diff(listing, None)
            entries, hidden = self._filter(rules, user, host, path, merged['entries'], vis)
            return result | {'state': 'unreachable', 'why': f'busy: {exc}', 'entries': entries, 'hidden': hidden, 'counts': merged['counts']}
        merged = diff(listing, live, truncated)
        entries, hidden = self._filter(rules, user, host, path, merged['entries'], vis)
        state = 'index-unavailable' if listing is None else 'truncated' if truncated else 'verified'
        counts = merged['counts']
        write_back = None
        if listing is not None and not cached and any(counts.get(k) for k in ('new', 'gone', 'changed')):
            examples = [f'{e["state"]}: {e["name"]}' for e in merged['entries'] if e['state'] in ('new', 'gone', 'changed')][:50]
            store.record_disagreement(conn, host, paths.b64(path), f'authelia:{user["username"]}', counts, examples, listing.get('scanned_at'))
            write_back = self.write_back(user, host, path, live, truncated, checked_at)
        return result | {'state': state, 'checked_at': checked_at, 'cached': cached, 'entries': entries, 'hidden': hidden,
                         'counts': counts, 'cap': self.verifier.cap, 'write_back': write_back}

    def write_back(self, user: dict, host: str, path: bytes, live, truncated: bool, checked_at: int) -> dict:
        """The folder just checked, sent back to correct StorageForge's index (owner's answer 12). The whole live listing, as the host
        gave it (the controller checks it against the token's scope, not the person's rules); deletions only when it was complete.
        Never fails the verify: what happened is in the answer."""
        idx = self._index_for(user)
        if idx is None:
            return {'state': 'off'}
        body = {'host': host, 'p': paths.b64(path), 'complete': not truncated, 'at': checked_at, 'user': f'authelia:{user["username"]}',
                'entries': [{'n': paths.b64(e.name), 'type': e.type if e.type in ('file', 'dir', 'symlink') else 'other', 'size': e.size,
                             'mtime': e.mtime, **({'target': paths.to_index(e.target)} if e.target is not None else {})} for e in live]}
        try:
            done = idx.refresh(body)
        except index_mod.IndexUnavailable as exc:
            return {'state': 'failed', 'why': str(exc)}
        except index_mod.IndexRefused as exc:
            return {'state': 'refused', 'why': str(exc)}
        return {'state': 'sent', **{k: done.get(k, 0) for k in ('added', 'updated', 'removed', 'needs_scan')}}

    # ── search ───────────────────────────────────────────────────────
    def search(self, conn, user: dict, params: dict) -> dict:
        rules = self._rules(conn)
        limit = max(1, min(int(params.get('limit') or 100), 200))
        q = {k: params[k] for k in SEARCH_FIELDS if params.get(k) not in (None, '')}
        if not q:
            raise Refused(400, 'search for something: a name, a size, a type or an age')
        may = [h['name'] for h in self.hosts(conn, user)['hosts']]
        asked = [h for h in params.get('host') or [] if h]
        hosts = [h for h in may if not asked or h.lower() in {a.lower() for a in asked}]
        if not hosts:
            return {'results': [], 'hidden': 0, 'index': 'ok'}
        narrowed = narrow_under(q.get('under'), rules_mod.read_prefixes(rules, user, hosts))
        if narrowed is False:
            return {'results': [], 'hidden': 0, 'index': 'ok'}
        if narrowed:
            q['under'] = narrowed
        idx = self._index_for(user)
        if idx is None:
            raise Refused(503, 'search is StorageForge\'s, and SF Files has no index client', index='unavailable')
        try:
            found = idx.search(q | {'host': hosts, 'limit': str(min(limit * 4, SEARCH_MOST))})
        except index_mod.IndexUnavailable as exc:
            raise Refused(503, f'search is StorageForge\'s, and the controller is not answering: {exc}', index='unavailable') from None
        except index_mod.IndexRefused as exc:
            raise Refused(400 if exc.status in (400, 422) else 502, str(exc)) from None
        out, hidden = [], 0
        for r in found:
            try:
                p = paths.check(paths.of_index(r['path']))
            except (paths.PathError, KeyError, TypeError):
                hidden += 1
                continue
            if not rules_mod.decide(rules, user, r.get('host') or '', p, 'read'):
                hidden += 1
                continue
            out.append({'host': r['host'], **paths.wire(p), 'name': paths.display(paths.basename(p)), 'type': r.get('type'),
                        'size': r.get('size'), 'mtime': r.get('modified_at'), 'target': r.get('symlink_target'),
                        'parent': paths.b64(paths.parent(p))})
        return {'results': out[:limit], 'hidden': hidden, 'more': len(out) > limit, 'index': 'ok'}

    # ── one path, one file ───────────────────────────────────────────
    def may_write(self, conn, user: dict, host: str, path: bytes) -> None:
        """The role first (an editor or an admin), then a rule allowing write, then the host in the inventory."""
        if not rules_mod.decide(self._rules(conn), user, host, path, 'write'):
            raise Refused(403, 'no rule lets you change this')
        if store.host(conn, host) is None:
            raise Refused(404, f'{host} is not in SF Files\' inventory (storageforge-files host add)')

    def managed(self, user: dict, host: str, path: bytes) -> bool | None:
        """Whether StorageForge manages this file on the host (agentfiles: what its deploys wrote and its drift check watches): an edit
        there is drift the next deploy may undo. None when the controller cannot be asked."""
        idx = self._index_for(user)
        if idx is None:
            return None
        try:
            return bool(idx.managed(host, paths.to_index(path)))
        except (index_mod.IndexUnavailable, index_mod.IndexRefused, NotImplementedError):
            return None

    def may_read(self, conn, user: dict, host: str, path: bytes) -> None:
        if not rules_mod.decide(self._rules(conn), user, host, path, 'read'):
            raise Refused(403, 'no rule lets you read this')
        if store.host(conn, host) is None:
            raise Refused(404, f'{host} is not in SF Files\' inventory, so its files cannot be opened (storageforge-files host add)')


def way_only(vis: str, answer: dict) -> dict:
    """A folder the person may only pass through says what leads down and nothing else: no count of what is hidden, no totals."""
    if vis != 'way':
        return answer
    out = {k: v for k, v in answer.items() if k not in ('hidden', 'counts', 'cap')}
    if isinstance(out.get('index'), dict):
        out['index'] = {k: v for k, v in out['index'].items() if k != 'more'}
    return out


def narrow_under(under, prefixes: set[bytes]):
    """The `under` a search asks the index with: the one place the person may read, when there is one and the asked `under` is
    above it; the asked one when it is inside it; False when they do not meet. None (leave it) when there are several places."""
    if len(prefixes) != 1:
        return None
    (only,) = prefixes
    if only == b'/':
        return None
    asked = None
    if under:
        try:
            asked = paths.check(paths.of_index(under))
        except paths.PathError:
            raise Refused(400, 'under is an absolute path') from None
    if asked is None or paths.under(only, asked):
        return paths.to_index(only)
    if paths.under(asked, only):
        return paths.to_index(asked)
    return False


def crumbs(path: bytes) -> list[dict]:
    out = [{'name': '/', 'p': paths.b64(b'/')}]
    acc = b''
    for part in [x for x in path.split(b'/') if x]:
        acc += b'/' + part
        out.append({'name': paths.display(part), 'p': paths.b64(acc)})
    return out
