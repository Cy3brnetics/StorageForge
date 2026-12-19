"""SF Edge's parts updating themselves (issue #20): the controller says its release with every bundle, a node keeps it for the
host's updater (docker/update/storageforge-update, which installs no release newer than it), every node says its own release in
its status, and the controller shows it and opens node-behind for an exit or a site older than itself. The updater itself is
tested in test_selfupdate.EdgeRoles; install.sh --edge/--exit --auto-update in test_install_tui."""
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from storageforge_edge import logship, monitor, node as edgenode
from storageforge_index import __version__

from edgefake import Edge

NOW = 1_800_000_000


class ControllerRelease(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.node = self.e.join('exit1')

    def test_the_bundle_answer_says_the_controllers_release_and_the_node_keeps_it(self):
        self.assertIsNone(self.node.state.get('controller_release'))
        self.node.pull_once(self.e.transport)
        self.assertEqual(self.node.state['controller_release'], __version__)
        again = edgenode.Node(self.node.path)
        self.assertEqual(again.state['controller_release'], __version__, 'kept in node.json')

    def test_a_controller_that_says_nothing_or_nonsense_leaves_what_was_kept(self):
        for said in (None, '', 'latest', '1.2', '1.2.3.4.5', '1.2.3; rm -rf /', 7):
            self.node.note_controller_release(said)
            self.assertIsNone(self.node.state.get('controller_release'), said)
        self.node.note_controller_release('0.6.16')
        self.node.note_controller_release(None)
        self.assertEqual(self.node.state['controller_release'], '0.6.16')

    def test_release_prints_this_nodes_and_with_controller_the_controllers(self):
        out = io.StringIO()
        self.assertEqual(edgenode.release_cmd(self.node.path, False, out), 0)
        self.assertEqual(out.getvalue().strip(), __version__)
        out = io.StringIO()
        with mock.patch('sys.stderr', io.StringIO()) as err:
            self.assertEqual(edgenode.release_cmd(self.node.path, True, out), 3, 'not said yet: the updater takes nothing')
        self.assertEqual(out.getvalue(), '')
        self.assertIn('has not said', err.getvalue())
        self.node.note_controller_release('0.6.16.2')
        out = io.StringIO()
        self.assertEqual(edgenode.release_cmd(self.node.path, True, out), 0)
        self.assertEqual(out.getvalue().strip(), '0.6.16.2')
        with tempfile.TemporaryDirectory() as d, mock.patch('sys.stderr', io.StringIO()):
            self.assertEqual(edgenode.release_cmd(Path(d), True, io.StringIO()), 3, 'no node joined there')

    def test_the_exit_and_site_commands_have_release(self):
        from storageforge_edge import exit as edgeexit, site
        for prog in (edgeexit.main, site.main, edgenode.main):
            out = io.StringIO()
            with mock.patch('sys.stdout', out):
                self.assertEqual(prog(['--state', str(self.node.path), 'release']), 0)
            self.assertEqual(out.getvalue().strip(), __version__)


class NodeRelease(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.exit = self.e.join('exit1')
        self.site = self.e.join('site1', 'site')
        self.seq = {}

    def ship(self, node, status):
        self.seq[node.name] = self.seq.get(node.name, 0) + 1
        batch = {'seq': self.seq[node.name], 'at': NOW, 'lines': {}, 'skipped': {}, 'status': status}
        with mock.patch('time.time', return_value=NOW + self.seq[node.name] * 100):
            code, _ = self.e.transport('/api/v1/logs', node.signed('logs', NOW + self.seq[node.name] * 100, logs=batch))
        self.assertEqual(code, 200)

    def health(self):
        with self.e.ctl.connect() as conn:
            conn.execute('UPDATE edge_nodes SET last_pull = ?', (NOW,))
            return {n['name']: n for n in monitor.health(conn, NOW)}, {a['key']: a for a in monitor.evaluate(conn, NOW)}

    def test_the_shipper_says_this_nodes_release_in_every_status(self):
        with tempfile.TemporaryDirectory() as d:
            sent = []

            class Fake:
                def ship(self, transport, batch, now):
                    sent.append(batch)
                    return 200, {}
            logship.Shipper(Path(d), None, lambda: {'ok': 1}, every=0).once(Fake(), None, NOW)

            def broken():
                raise OSError('nft is not there')
            Path(d, 'x').mkdir()
            logship.Shipper(Path(d, 'x'), None, broken, every=0).once(Fake(), None, NOW)
        self.assertEqual(sent[0]['status'], {'ok': 1, 'release': __version__})
        self.assertEqual(sent[1]['status']['release'], __version__, 'also when the rest of the status could not be read')

    def test_a_node_on_the_controllers_release_is_not_behind(self):
        self.ship(self.exit, {'release': __version__})
        self.ship(self.site, {'release': __version__})
        nodes, alerts = self.health()
        self.assertEqual((nodes['exit1']['release'], nodes['exit1']['behind'], nodes['site1']['behind']), (__version__, False, False))
        self.assertFalse([k for k in alerts if k.startswith('node-behind')])

    def test_an_older_node_and_one_that_says_no_release_are_behind_and_alerted(self):
        self.ship(self.exit, {'release': '0.0.1'})
        self.ship(self.site, {'counters': {}})                  # older than 0.6.16: no release in its status
        nodes, alerts = self.health()
        self.assertEqual((nodes['exit1']['release'], nodes['exit1']['behind']), ('0.0.1', True))
        self.assertEqual((nodes['site1']['release'], nodes['site1']['behind']), (None, True))
        self.assertEqual(alerts['node-behind:exit1']['level'], 'warn')
        self.assertIn('runs 0.0.1', alerts['node-behind:exit1']['text'])
        self.assertIn(__version__, alerts['node-behind:exit1']['text'])
        self.assertIn('older than 0.6.16', alerts['node-behind:site1']['text'])
        self.assertEqual(monitor._title_of('node-behind', 'exit1'), 'exit1 runs the controller\'s release')

    def test_a_node_that_never_said_its_status_and_a_newer_one_are_not_behind(self):
        nodes, alerts = self.health()
        self.assertFalse(nodes['exit1']['behind'], 'nothing heard yet: not known, not alerted')
        self.ship(self.exit, {'release': '99.0.0'})
        self.ship(self.site, {'release': 'not a release'})       # read as none: behind
        nodes, alerts = self.health()
        self.assertEqual((nodes['exit1']['behind'], nodes['site1']['release'], nodes['site1']['behind']), (False, None, True))

    def test_releases_compare_as_numbers(self):
        k = monitor.release_key
        self.assertLess(k('0.6.15'), k('0.6.15.1'))
        self.assertLess(k('0.6.15.9'), k('0.6.15.10'))
        self.assertLess(k('0.6.9'), k('0.6.10'))
        self.assertEqual(k('0.6.16'), k('0.6.16.0'))

    def test_the_monitoring_route_says_the_controllers_release(self):
        self.ship(self.exit, {'release': '0.0.1'})
        b = self.e.browser('alice', 'viewer')
        got = b.get('/api/monitor').get_json()
        self.assertEqual(got['release'], __version__)
        self.assertEqual({n['name']: n['behind'] for n in got['nodes']}['exit1'], True)


if __name__ == '__main__':
    unittest.main()
