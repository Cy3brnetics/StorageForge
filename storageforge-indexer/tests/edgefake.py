"""What the SF Edge tests share: a controller in a temporary folder, its API through Flask's test client as a node's transport,
and a node joined to it. No network, no main controller."""
import sys
import tempfile
from pathlib import Path

from storageforge_edge import node as edgenode
from storageforge_edge.app import create_app
from storageforge_edge.controller import Controller

PY = sys.executable


def client_transport(client):
    """A node's transport that goes through Flask's test client."""
    def post(path, payload):
        resp = client.post(path, json=payload)
        return resp.status_code, resp.get_json(silent=True) or {}
    return post


class Edge:
    """A temporary folder with a controller (ctl), its app's test client (client) and, after join(), a node."""

    def __init__(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ctl, _ = Controller.init(self.root / 'ctl', 'test')
        self.client = create_app(self.ctl).test_client()
        self.transport = client_transport(self.client)

    def token(self, name='exit1', kind='exit', **kw):
        with self.ctl.connect() as conn:
            return self.ctl.new_token(conn, name, kind, 'test', **kw)

    def join(self, name='exit1', kind='exit'):
        return edgenode.join(self.root / f'node-{name}', self.transport, self.token(name, kind), self.root / f'root-{name}')

    def bundle(self, node, files, check=None, reload=None):
        with self.ctl.connect() as conn:
            return self.ctl.make_bundle(conn, node, files, check, reload, 'test')

    def close(self):
        self._tmp.cleanup()
