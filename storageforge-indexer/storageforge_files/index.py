"""The index client: StorageForge's file index, read through the main controller's read API (answer 6: search and folder contents
are StorageForge's; SF Files never crawls). The controller's side is storageforge_index/routes_filesindex.py.

    hosts()                      [{name, scanned_at, mounts}]: the hosts the index has, within the token's scope
    listing(host, path, limit)   one folder from the index: {host, path, mount, scanned_at, indexed, entries: [...], more}
    search(params)               the controller's search, its fields as /api/search takes them
    duplicates(params)           folders.duplicate_folders, within the token's scope
    refresh(body)                one folder just checked on its host, sent back to correct that folder of the index (owner's answer 12;
                                 the token must be issued with write_back)

Every answer is limited on the controller to the token's scope; SF Files then filters it again for the person asking (library.py).
IndexUnavailable is raised when the controller cannot be asked or does not answer: browsing then falls back to live only.

The token is a file in the data volume (0600), sent as Authorization: Bearer and never logged. The controller's certificate is pinned
by its SHA-256 (STORAGEFORGE_FILES_INDEX_PIN, or the setting index_pin), or checked against a CA file (index_cafile).
"""
from __future__ import annotations

import hashlib
import http.client
import json
import posixpath
import ssl
import time
from urllib.parse import urlencode, urlsplit

API = '/api/files-index/v1'
TIMEOUT = 10
MAX_ANSWER = 32 * 1024 * 1024


class IndexUnavailable(RuntimeError):
    """The controller could not be asked, or did not answer as it should."""


class IndexRefused(RuntimeError):
    """The controller answered, and said no (an unknown host, a path outside the token's scope, a bad query)."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class IndexClient:
    def hosts(self) -> list[dict]:
        raise NotImplementedError

    def listing(self, host: str, path: str, limit: int = 10_000) -> dict:
        raise NotImplementedError

    def search(self, params: dict) -> list[dict]:
        raise NotImplementedError

    def duplicates(self, params: dict) -> dict:
        raise NotImplementedError

    def refresh(self, body: dict) -> dict:
        raise NotImplementedError

    def managed(self, host: str, path: str) -> bool:
        """Whether StorageForge manages host:path (a file its deploys wrote and its drift check watches)."""
        raise NotImplementedError


class HttpIndex(IndexClient):
    def __init__(self, url: str, token: str, pin: str | None = None, cafile: str | None = None, user: str = '', timeout: int = TIMEOUT):
        u = urlsplit(url)
        if u.scheme != 'https' or not u.hostname:
            raise ValueError('the controller is reached over https://')
        if not token:
            raise ValueError('no index token: storageforge-files index set --token-file FILE')
        if not pin and not cafile:
            raise ValueError("pin the controller's certificate (--pin SHA256) or give a CA file (--cafile)")
        self.host, self.port, self.base = u.hostname, u.port or 443, u.path.rstrip('/')
        self.token, self.pin, self.cafile, self.user, self.timeout = token, (pin or '').replace(':', '').lower() or None, cafile, user, timeout

    def for_user(self, username: str) -> 'HttpIndex':
        other = type(self).__new__(type(self))
        other.__dict__.update(self.__dict__)
        other.user = username
        return other

    def _context(self) -> ssl.SSLContext:
        if self.pin:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE           # the pin below is the check: the certificate's own SHA-256, nothing else
        else:
            ctx = ssl.create_default_context(cafile=self.cafile)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def get(self, route: str, params: dict | None = None, body: dict | None = None):
        query = urlencode([(k, v) for k, vs in (params or {}).items() for v in (vs if isinstance(vs, list) else [vs]) if v is not None])
        path = posixpath.join(self.base or '/', API.lstrip('/'), route) + (f'?{query}' if query else '')
        data = json.dumps(body).encode() if body is not None else None
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self._context())
        try:
            conn.connect()
            if self.pin:
                der = conn.sock.getpeercert(binary_form=True)
                if not der or hashlib.sha256(der).hexdigest() != self.pin:
                    raise IndexUnavailable("the controller's certificate is not the one pinned")
            headers = {'Authorization': f'Bearer {self.token}', 'Accept': 'application/json', 'X-SF-Files-User': self.user[:128]}
            if data is not None:
                headers['Content-Type'] = 'application/json'
            conn.request('GET' if data is None else 'POST', path, body=data, headers=headers)
            resp = conn.getresponse()
            body = resp.read(MAX_ANSWER + 1)
        except (OSError, http.client.HTTPException) as exc:
            raise IndexUnavailable(f'the controller did not answer: {type(exc).__name__}') from None
        finally:
            conn.close()
        return _answer(resp.status, body)

    def hosts(self):
        return self.get('hosts')['hosts']

    def listing(self, host, path, limit=10_000):
        from . import paths                         # a path is bytes: sent as base64, so a name that is not UTF-8 survives
        return self.get('listing', {'host': host, 'p': paths.b64(paths.of_index(path)), 'limit': str(limit)})

    def search(self, params):
        return self.get('search', params)['results']

    def duplicates(self, params):
        return self.get('duplicates', params)

    def refresh(self, body):
        return self.get('refresh', None, body)

    def managed(self, host, path):
        from . import paths
        return self.get('managed', {'host': host, 'p': paths.b64(paths.of_index(path))})['managed']


def _answer(status: int, body: bytes):
    if len(body) > MAX_ANSWER:
        raise IndexUnavailable('the controller sent more than an answer can be')
    try:
        data = json.loads(body or b'{}')
    except ValueError:
        raise IndexUnavailable(f'the controller answered {status} with something that is not JSON') from None
    if status in (401, 403, 404, 400, 409, 422, 429):
        raise IndexRefused(status, str((data or {}).get('error') or f'the controller refused ({status})'))
    if status != 200:
        raise IndexUnavailable(f'the controller answered {status}')
    return data


class SendIndex(HttpIndex):
    """The same client over a send(method, path, headers) -> (status, body) callable: tests, with the controller's Flask test client."""

    def __init__(self, send, token: str = 't', user: str = ''):
        self.send, self.token, self.user, self.base = send, token, user, ''

    def get(self, route, params=None, body=None):
        query = urlencode([(k, v) for k, vs in (params or {}).items() for v in (vs if isinstance(vs, list) else [vs]) if v is not None])
        status, answer = self.send(f'{API}/{route}' + (f'?{query}' if query else ''),
                                   {'Authorization': f'Bearer {self.token}', 'X-SF-Files-User': self.user}, body)
        return _answer(status, answer)


class FakeIndex(IndexClient):
    """An index in memory, for tests and for a page without a controller. folders: {host: {path: [entry, ...]}}, each entry
    {name, type: file|dir|symlink, size, mtime, target?}. down=True makes every call IndexUnavailable."""

    def __init__(self, folders: dict | None = None, scanned_at: int | None = None, down: bool = False):
        self.folders = folders or {}
        self.scanned_at = scanned_at or int(time.time()) - 3600
        self.down = down
        self.refused = None             # a message: refresh() is refused with it (a token without write_back)
        self.managed_paths: dict[str, set] = {}     # host → paths StorageForge manages
        self.calls: list[tuple] = []

    def _up(self, *call):
        self.calls.append(call)
        if self.down:
            raise IndexUnavailable('the controller did not answer: ConnectionRefusedError')

    def hosts(self):
        self._up('hosts')
        return [{'name': h, 'scanned_at': self.scanned_at} for h in sorted(self.folders)]

    def listing(self, host, path, limit=10_000):
        self._up('listing', host, path)
        if host not in self.folders:
            raise IndexRefused(404, f'{host} has not been scanned')
        entries = self.folders[host].get(path)
        if entries is None:
            return {'host': host, 'path': path, 'indexed': True, 'exists': False, 'scanned_at': self.scanned_at, 'entries': [], 'more': 0}
        return {'host': host, 'path': path, 'indexed': True, 'exists': True, 'scanned_at': self.scanned_at,
                'entries': entries[:limit], 'more': max(0, len(entries) - limit)}

    def search(self, params):
        self._up('search', dict(params))
        q = (params.get('q') or '').strip('*').lower()
        hosts = params.get('host') or []
        hosts = [hosts] if isinstance(hosts, str) else hosts
        out = []
        for h, folders in sorted(self.folders.items()):
            if hosts and h not in hosts:
                continue
            for folder, entries in sorted(folders.items()):
                for e in entries:
                    if q in e['name'].lower():
                        out.append({'host': h, 'path': posixpath.join(folder, e['name']), 'size': e.get('size'), 'type': e['type'],
                                    'modified_at': e.get('mtime'), 'symlink_target': e.get('target')})
        return out[:int(params.get('limit') or 100)]

    def duplicates(self, params):
        self._up('duplicates', dict(params))
        return {'groups': []}

    def refresh(self, body):
        self._up('refresh', body)
        if self.refused:
            raise IndexRefused(403, self.refused)
        return {'host': body['host'], 'complete': body['complete'], 'added': 0, 'updated': 0, 'removed': 0, 'needs_scan': 0, 'same': 0}

    def managed(self, host, path):
        self._up('managed', host, path)
        return path in self.managed_paths.get(host, set())
