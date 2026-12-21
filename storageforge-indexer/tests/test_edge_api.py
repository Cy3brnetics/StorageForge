"""SF Edge's API through Flask's test client: a node joins, fetches its signed bundle, applies it and reports, and the requests it
signs cannot be replayed, sent late or sent by anyone else."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import io
import json
import time
import unittest

import storageforge_index

from storageforge_edge import audit, cli, keys, tokens
from storageforge_edge import node as edgenode

from edgefake import PY, Edge


class RoundTrip(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)

    def test_health_and_the_edge_page(self):
        health = self.e.client.get('/api/v1/health').get_json()
        self.assertEqual((health['ok'], health['fingerprint']), (True, self.e.ctl.fingerprint))
        self.assertEqual(health['tls_sha256'], self.e.ctl.tls_fingerprint)
        self.assertEqual(health['version'], storageforge_index.__version__, 'SF Edge has no version of its own')
        page = self.e.client.get('/')
        self.assertEqual(page.status_code, 200)
        self.assertEqual(page.headers['Cache-Control'], 'no-store')
        self.assertIn("script-src 'self'", page.headers['Content-Security-Policy'])
        for asset in ('/edge.js', '/shell.js', '/edge.css', '/shell.css', '/favicon.ico', '/brand.json', '/licences'):
            self.assertEqual(self.e.client.get(asset).status_code, 200, asset)
        # nothing from another site: every script and stylesheet the page names is its own
        import re
        self.assertEqual([u for u in re.findall(rb'(?:src|href)="([^"]+)"', page.data) if not u.startswith(b'/')], [])

    def test_join_pins_both_ends_and_a_bundle_goes_round(self):
        node = self.e.join('exit1', 'exit')
        self.assertEqual(node.state['controller_public'], self.e.ctl.key.public)
        with self.e.ctl.connect() as conn:
            pinned = json.loads(conn.execute("SELECT sign_public FROM edge_nodes WHERE name = 'exit1'").fetchone()[0])
        self.assertEqual(pinned, node.key.public)

        self.assertEqual(node.pull_once(self.e.transport)['reason'], 'up to date')
        self.e.bundle('exit1', [('nginx.conf', 0o644, 'events {}\n')], [PY, '-c', 'pass'], [PY, '-c', 'pass'])
        result = node.pull_once(self.e.transport)
        self.assertTrue(result['ok'], result)
        self.assertTrue(result['reported'])
        self.assertEqual((self.e.root / 'root-exit1' / 'current' / 'nginx.conf').read_text(), 'events {}\n')
        self.assertEqual(node.pull_once(self.e.transport)['reason'], 'up to date')

        with self.e.ctl.connect() as conn:
            row = self.e.ctl.nodes(conn)[0]
            actions = [a['action'] for a in reversed(audit.tail(conn))]
        self.assertEqual((row['bundle_serial'], row['applied_serial'], row['state']), (1, 1, 'ok'))
        self.assertIsNotNone(row['last_pull'])
        self.assertEqual(actions, ['init', 'token-new', 'enrol', 'net-create', 'net-join', 'bundle-new', 'bundle-applied'])

    def test_a_failed_check_is_reported_and_not_tried_again(self):
        node = self.e.join()
        self.e.bundle('exit1', [('nginx.conf', 0o644, 'x')], [PY, '-c', 'import sys; print("emerg: bad"); sys.exit(1)'])
        first = node.pull_once(self.e.transport)
        self.assertFalse(first['ok'])
        self.assertTrue(first['reported'])
        self.assertIn('emerg: bad', first['reason'])
        again = node.pull_once(self.e.transport)
        self.assertEqual((again['ok'], again['reported'], again['serial']), (False, False, 1))
        with self.e.ctl.connect() as conn:
            row = self.e.ctl.nodes(conn)[0]
        self.assertEqual((row['state'], row['applied_serial'], row['last_report']['serial']), ('failed', 0, 1))
        self.e.bundle('exit1', [('nginx.conf', 0o644, 'events {}\n')])
        self.assertTrue(node.pull_once(self.e.transport)['ok'])

    def test_a_bundle_for_another_node_is_never_handed_out_and_one_from_another_controller_is_refused(self):
        a, b = self.e.join('exit1'), self.e.join('site1', 'site')
        self.e.bundle('site1', [('x.conf', 0o644, 'for site1')])
        self.assertEqual(a.pull_once(self.e.transport)['reason'], 'up to date')
        self.assertTrue(b.pull_once(self.e.transport)['ok'])

        other = Edge()
        self.addCleanup(other.close)
        with other.ctl.connect() as conn:            # the same node name on another controller, which signs its own bundle
            conn.execute("INSERT INTO edge_nodes (name, kind, wg_public, sign_public, enrolled_at) VALUES ('exit1', 'exit', 'x', '{}', 0)")
        forged = other.bundle('exit1', [('nginx.conf', 0o644, 'evil')])
        result = a.pull_once(lambda path, payload: (200, {'bundle': forged}) if path.endswith('/bundle') else self.e.transport(path, payload))
        self.assertFalse(result['ok'])
        self.assertIn('does not verify', result['reason'])
        self.assertFalse((self.e.root / 'root-exit1' / 'current').exists())

    def test_a_join_to_a_controller_that_is_not_the_one_in_the_token_is_refused(self):
        other = Edge()
        self.addCleanup(other.close)
        secret, _ = tokens.parse(other.token('exit1'))
        lying = f'sfe1.{secret}.{self.e.ctl.fingerprint}'            # the other controller's secret, this one's fingerprint
        # the other controller will not take a proof made for this one
        with self.assertRaisesRegex(edgenode.NodeError, 'refused the enrolment'):
            edgenode.join(self.e.root / 'n', other.transport, lying, self.e.root / 'r')
        # and a node does not pin a key that is not the one its token names, whatever answers
        impostor = lambda path, payload: (200, {'node': 'exit1', 'kind': 'exit', 'controller_public': other.ctl.key.public})  # noqa: E731
        with self.assertRaisesRegex(edgenode.NodeError, 'not the one that made the token'):
            edgenode.join(self.e.root / 'n', impostor, self.e.token('exit1'), self.e.root / 'r')
        self.assertFalse((self.e.root / 'n' / 'node.json').exists())

    def test_an_enrolment_without_proof_of_the_key_is_refused(self):
        secret, _ = tokens.parse(self.e.token())
        k = keys.generate(self.e.root / 'k')
        wg = keys.generate_wireguard(self.e.root / 'w')
        stranger = keys.generate(self.e.root / 's')
        proof = {'purpose': 'enrol', 'wg_public': wg, 'sign_public': k.public, 'controller': self.e.ctl.fingerprint}
        resp = self.e.client.post('/api/v1/enrol', json={'token': secret, 'wg_public': wg, 'sign_public': k.public,
                                                         'proof': stranger.sign(keys.NS_ENROL, keys.canonical(proof))})
        self.assertEqual(resp.status_code, 400)
        resp = self.e.client.post('/api/v1/enrol', json={'token': secret, 'wg_public': wg, 'sign_public': k.public,
                                                         'proof': k.sign(keys.NS_ENROL, keys.canonical(proof))})
        self.assertEqual(resp.status_code, 200, 'the refused attempt did not use the token up')

    def test_the_cli_makes_a_token_and_a_bundle_and_lists_nodes(self):
        data = str(self.e.root / 'ctl')
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(['--data', data, 'token', 'new', '--kind', 'site', '--name', 'site1']), 0)
        node = edgenode.join(self.e.root / 'n', self.e.transport, out.getvalue().strip(), self.e.root / 'r')
        src = self.e.root / 'a.conf'
        src.write_text('server {}\n')
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(['--data', data, 'bundle', 'new', '--node', 'site1', '--file', f'conf.d/a.conf={src}:600',
                                       '--check', f'{PY} -c pass']), 0)
        self.assertTrue(node.pull_once(self.e.transport)['ok'])
        self.assertEqual(oct((self.e.root / 'r' / 'current' / 'conf.d' / 'a.conf').stat().st_mode & 0o777), oct(0o600))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(['--data', data, 'nodes', 'list', '--json']), 0)
        # 1 is the site's own, published when it enrolled (its targets.conf); 2 is the one made here
        self.assertEqual(json.loads(out.getvalue())[0]['applied_serial'], 2)


class SignedRequests(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.node = self.e.join()

    def post(self, envelope, path='/api/v1/bundle'):
        return self.e.client.post(path, json=envelope)

    def test_a_replayed_request_is_refused(self):
        envelope = self.node.signed('bundle')
        self.assertEqual(self.post(envelope).status_code, 200)
        resp = self.post(envelope)
        self.assertEqual(resp.status_code, 403)
        self.assertIn('replay', resp.get_json()['error'])

    def test_a_stale_or_future_request_is_refused(self):
        for skew in (-310, 310):        # past the 300 s window by more than the request itself takes
            resp = self.post(self.node.signed('bundle', now=int(time.time()) + skew))
            self.assertEqual(resp.status_code, 403)
            self.assertIn('clock', resp.get_json()['error'])

    def test_a_request_signed_by_another_key_or_changed_after_signing_is_refused(self):
        envelope = self.node.signed('bundle')
        stranger = keys.generate(self.e.root / 'stranger')
        forged = {'request': envelope['request'], 'signature': stranger.sign(keys.NS_REQUEST, keys.canonical(envelope['request']))}
        self.assertEqual(self.post(forged).status_code, 403)
        changed = {'request': {**envelope['request'], 'nonce': '0' * 32}, 'signature': envelope['signature']}
        self.assertEqual(self.post(changed).status_code, 403)

    def test_a_request_for_another_controller_or_purpose_is_refused(self):
        self.node.state['controller_fingerprint'] = '0' * 64
        self.assertEqual(self.post(self.node.signed('bundle')).status_code, 403)
        self.node.state['controller_fingerprint'] = self.e.ctl.fingerprint
        self.assertEqual(self.post(self.node.signed('bundle'), '/api/v1/report').status_code, 400)

    def test_an_unknown_node_is_refused(self):
        self.node.state['name'] = 'exit9'
        self.assertEqual(self.post(self.node.signed('bundle')).status_code, 403)

    def test_a_report_with_a_bad_shape_is_refused(self):
        resp = self.post(self.node.signed('report', report={'serial': '1', 'ok': True, 'reason': ''}), '/api/v1/report')
        self.assertEqual(resp.status_code, 400)

    def test_a_request_that_is_not_json_is_refused(self):
        self.assertEqual(self.e.client.post('/api/v1/bundle', data='x').status_code, 400)


class PullLoop(unittest.TestCase):
    def test_an_unreachable_controller_is_said_and_the_loop_goes_on(self):
        e = Edge()
        self.addCleanup(e.close)
        node = e.join()
        calls = []

        def down(path, payload):
            calls.append(path)
            raise OSError('connection refused')
        out = io.StringIO()
        edgenode.pull_loop(node, down, every=0, rounds=3, sleep=lambda s: None, out=out)
        self.assertEqual(len(calls), 3)
        self.assertEqual(out.getvalue().count('could not be reached'), 3)


if __name__ == '__main__':
    unittest.main()
