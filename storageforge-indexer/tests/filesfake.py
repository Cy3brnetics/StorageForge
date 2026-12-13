"""SF Files for tests: a data folder of its own, an index and hosts in memory (index.FakeIndex, transport.FakeTransport), and a browser
that sends the identity headers the proxy would set from Authelia's answer."""
import os
import secrets
import shutil
import tempfile
from pathlib import Path

from storageforge_files import authn, index, store, transport
from storageforge_files.library import Library
from storageforge_files.verify import Verifier
from storageforge_files.web import create_app

GROUPS = {'viewer': 'files-viewers', 'editor': 'files-editors', 'admin': 'files-admins'}
# the proxy's secret, as the stack's nginx sends it (authn.SECRET_ENV): loopback is trusted only with it
PROXY_SECRET = secrets.token_urlsafe(48)
KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'


class Browser:
    def __init__(self, app, username=None, groups=(), remote='127.0.0.1'):
        self.client = app.test_client()
        self.client.environ_base.update({'wsgi.url_scheme': 'https', 'REMOTE_ADDR': remote})
        self.identity = {'Remote-User': username, 'Remote-Groups': ','.join(groups), 'X-SF-Proxy-Auth': PROXY_SECRET} if username else {}

    def get(self, path, headers=None, **kw):
        return self.client.get(path, headers={**self.identity, **(headers or {})}, base_url='https://localhost', **kw)

    def post(self, path, json=None, headers=None, **kw):
        h = {**self.identity, 'Sec-Fetch-Site': 'same-origin', **(headers or {})}
        return self.client.post(path, json=json if json is not None else {}, headers=h, base_url='https://localhost', **kw)


class Files:
    """index_folders: FakeIndex's {host: {path: [entries]}}; hosts: FakeTransport's {host: {path: (type, size, mtime, data)}}."""

    def __init__(self, index_folders=None, hosts=None, rules=(), index_down=False, inventory=None, verifier_kw=None):
        self.tmp = Path(tempfile.mkdtemp(prefix='sff-test-'))
        self.data = store.Data(self.tmp / 'data')
        self.data.init()
        self.index = index.FakeIndex(index_folders or {}, down=index_down)
        self.transport = transport.FakeTransport(hosts or {})
        self.verifier = Verifier(self.transport, **(verifier_kw or {}))
        self.library = Library(self.data.connect, self.index, self.transport, self.verifier)
        with self.conn() as c:
            for name in (inventory if inventory is not None else sorted(hosts or {})):
                store.put_host(c, {'name': name, 'address': f'{name}.lan', 'host_keys': [KEY]}, 'test')
            store.set_rules(c, list(rules), 'test')
        secret = self.tmp / 'proxy_auth'
        fd = os.open(secret, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(PROXY_SECRET)
        self.trusted = authn.Trusted('127.0.0.1 ::1', secret_file=str(secret))
        self.app = create_app(self.data, self.library, self.trusted)
        self.app.config['TESTING'] = True

    def conn(self):
        c = self.data.connect()

        class Closing:
            def __enter__(self_):
                return c

            def __exit__(self_, *exc):
                c.close()
        return Closing()

    def set_rules(self, rules):
        with self.conn() as c:
            store.set_rules(c, list(rules), 'test')

    def browser(self, username='alice', role='viewer', groups=None, remote='127.0.0.1'):
        return Browser(self.app, username, groups if groups is not None else ([GROUPS[role]] if role else []), remote)

    def audit(self):
        with self.conn() as c:
            return store.audit_tail(c, 500)

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def allow(who='*', hosts='*', paths='/', ops=('read',)):
    return {'action': 'allow', 'who': [who] if isinstance(who, str) else list(who), 'hosts': [hosts] if isinstance(hosts, str) else list(hosts),
            'paths': [paths] if isinstance(paths, str) else list(paths), 'ops': list(ops)}


def deny(who='*', hosts='*', paths='/', ops=('read',)):
    return allow(who, hosts, paths, ops) | {'action': 'deny'}
