"""What the SF Edge tests share: a controller in a temporary folder, its API through Flask's test client as a node's transport,
and a node joined to it; and, for the page, browsers signed in through a pretend Authelia. No network, no main controller."""
import sys
import tempfile
from pathlib import Path

from storageforge_edge import node as edgenode
from storageforge_edge.app import create_app
from storageforge_edge.controller import Controller

PY = sys.executable
ROLE_GROUP = {'admin': 'edge-admins', 'operator': 'edge-operators', 'viewer': 'edge-viewers'}


def client_transport(client):
    """A node's transport that goes through Flask's test client."""
    def post(path, payload):
        resp = client.post(path, json=payload)
        return resp.status_code, resp.get_json(silent=True) or {}
    return post


class FakeAuthelia:
    """Authelia's second-factor API as the controller's Elevation calls it: a TOTP code in codes is taken once (as Authelia takes
    each code once), a security key's assertion when it says ok. Each call is kept in calls."""

    def __init__(self):
        self.codes, self.calls, self.used = {'123456', '654321'}, [], set()

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, dict(headers), body))
        if headers.get('Cookie') != 'edge_session=good-session':
            return 401, {'status': 'KO', 'message': 'Unauthorized'}
        if url.endswith('/api/secondfactor/totp'):
            code = body.get('token')
            if code in self.codes and code not in self.used:
                self.used.add(code)
                return 200, {'status': 'OK'}, ['edge_session=renewed-session; Path=/; Secure; HttpOnly', 'other=x']
            return 401, {'status': 'KO', 'message': 'Authentication failed. Check your credentials.'}
        if url.endswith('/api/secondfactor/webauthn'):
            if method == 'GET':
                return 200, {'status': 'OK', 'data': {'publicKey': {'challenge': 'Y2hhbGxlbmdl', 'rpId': 'edge.example.net',
                                                                    'allowCredentials': [{'type': 'public-key', 'id': 'a2V5'}]}}}
            ok = isinstance(body.get('response'), dict) and body['response'].get('ok') is True
            return (200, {'status': 'OK'}) if ok else (401, {'status': 'KO'})
        return 404, {}


class Browser:
    """A test client over https that comes, as the proxy's requests do, from a trusted address (127.0.0.1, the default) with the
    identity headers the proxy set from Authelia's answer, Authelia's session cookie, and Sec-Fetch-Site: same-origin as a browser
    on the page sends."""

    def __init__(self, app, username=None, groups=(), remote='127.0.0.1'):
        self.client = app.test_client()
        self.client.environ_base.update({'wsgi.url_scheme': 'https', 'REMOTE_ADDR': remote})
        self.identity = {'Remote-User': username, 'Remote-Groups': ','.join(groups), 'Remote-Name': username or '',
                         'Remote-Email': f'{username}@example.net' if username else ''} if username else {}
        if username:
            self.client.set_cookie('edge_session', 'good-session', domain='localhost')

    def _h(self, headers):
        return {**self.identity, **(headers or {})}

    def get(self, path, headers=None, **kw):
        return self.client.get(path, headers=self._h(headers), base_url='https://localhost', **kw)

    def post(self, path, json=None, headers=None, **kw):
        h = self._h({'Sec-Fetch-Site': 'same-origin', **(headers or {})})
        return self.client.post(path, json=json if json is not None else {}, headers=h, base_url='https://localhost', **kw)


class Edge:
    """A temporary folder with a controller (ctl), its app's test client (client) and, after join(), a node."""

    def __init__(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ctl, _ = Controller.init(self.root / 'ctl', 'test', domain='edge.example.net', port=8443)
        self.authelia = FakeAuthelia()
        self.app = create_app(self.ctl)
        self.app.config['EDGE_AUTHELIA_SEND'] = self.authelia
        self.client = self.app.test_client()
        self.transport = client_transport(self.client)

    def token(self, name='exit1', kind='exit', **kw):
        with self.ctl.connect() as conn:
            return self.ctl.new_token(conn, name, kind, 'test', **kw)

    def join(self, name='exit1', kind='exit'):
        return edgenode.join(self.root / f'node-{name}', self.transport, self.token(name, kind), self.root / f'root-{name}')

    def bundle(self, node, files, check=None, reload=None):
        with self.ctl.connect() as conn:
            return self.ctl.make_bundle(conn, node, files, check, reload, 'test')

    def browser(self, name=None, role=None, groups=None, remote='127.0.0.1'):
        """A browser; with a name, that Authelia user, in the group of role (or in groups) by the default mapping."""
        return Browser(self.app, name, groups if groups is not None else ([ROLE_GROUP[role]] if role else []), remote)

    def audit(self, conn=None):
        with self.ctl.connect() as c:
            return [(r[0], r[1], r[2]) for r in c.execute('SELECT actor, action, outcome FROM edge_audit ORDER BY audit_id')]

    def close(self):
        self._tmp.cleanup()
