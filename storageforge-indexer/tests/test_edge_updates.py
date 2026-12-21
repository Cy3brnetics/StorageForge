"""SF Edge's parts updating themselves (issue #20): a node asks its controller which release it runs, just before the host's
updater chooses a release and again just before it restarts (docker/update/storageforge-update, which installs no release newer
than it), and takes the answer only signed by the controller's pinned key, for itself and fresh; an exit and a site say when
they are ready (the updater takes a release back otherwise); every node says its own release in its status, and the controller
shows it and opens node-behind for an exit or a site older than itself. The updater itself is tested in test_selfupdate.EdgeRoles;
install.sh --edge/--exit --auto-update in test_install_tui."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import io
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from storageforge_edge import compile_nginx as cn, exit as edgeexit, keys, logship, monitor, node as edgenode, site as edgesite, store, updatelease
from storageforge_edge.app import create_app
from storageforge_index import __version__

from edgefake import Edge

NOW = 1_800_000_000


class ControllerRelease(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.node = self.e.join('exit1')

    def ask(self, transport=None):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch('sys.stderr', err):
            code = edgenode.release_cmd(self.node.path, True, out, transport or self.e.transport)
        return code, out.getvalue().strip(), err.getvalue()

    def test_the_controller_says_its_release_signed_for_the_node_that_asks(self):
        self.assertEqual(self.node.controller_release(self.e.transport), __version__)
        before = (self.node.path / 'node.json').read_bytes()
        self.assertEqual(self.ask(), (0, __version__, ''))
        self.assertEqual((self.node.path / 'node.json').read_bytes(), before, 'nothing is kept: the next question asks again')

    def test_a_controller_that_went_back_says_the_older_release_at_once(self):
        self.assertEqual(self.ask()[:2], (0, __version__))
        with mock.patch('storageforge_index.__version__', '0.6.15.8'):          # the controller was rolled back
            self.assertEqual(self.ask()[:2], (0, '0.6.15.8'))
        self.assertEqual(self.ask()[:2], (0, __version__))

    def test_a_disconnected_or_older_controller_gives_no_release(self):
        self.assertEqual(self.ask()[0], 0)

        def unreachable(path, payload):
            raise OSError('no route to host')
        code, out, err = self.ask(unreachable)
        self.assertEqual((code, out), (3, ''), 'an answer had before is not used')
        self.assertIn('no route to host', err)
        for status, answer in ((404, {'error': 'not found'}), (503, {}), (200, {'release': __version__})):
            self.assertEqual(self.ask(lambda path, payload, a=(status, answer): a)[:2], (3, ''),
                             f'{status} {answer}: an older controller, a broken one, or an unsigned answer')
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(edgenode.release_cmd(Path(d), True, io.StringIO(), self.e.transport), 3, 'no node joined there')

    def crafted(self, key=None, **change):
        """A transport that answers with a statement signed by key (the controller's own by default), changed as said."""
        key = key or self.e.ctl.key

        def call(path, payload):
            self.assertEqual(path, '/api/v1/release')
            req = payload['request']
            st = {'purpose': 'release', 'release': '0.9.0', 'node': req['node'], 'nonce': req['nonce'], 'ts': req['ts'],
                  'controller': self.e.ctl.fingerprint, **change}
            st = {k: v for k, v in st.items() if v is not None}
            return 200, {'statement': st, 'signature': key.sign(keys.NS_RELEASE, keys.canonical(st))}
        return call

    def test_only_a_fresh_statement_for_this_node_and_question_signed_by_the_pinned_key_is_taken(self):
        self.assertEqual(self.ask(self.crafted())[:2], (0, '0.9.0'))
        with tempfile.TemporaryDirectory() as d:
            other = keys.generate(Path(d) / 'k')
            refused = {'another key': self.crafted(other), 'stale': self.crafted(ts=int(time.time()) - 600),
                       'ahead': self.crafted(ts=int(time.time()) + 600), 'another node': self.crafted(node='exit2'),
                       'another question (a replay)': self.crafted(nonce='0' * 32),
                       'another controller': self.crafted(controller='f' * 64), 'not a release': self.crafted(release='latest'),
                       'another purpose': self.crafted(purpose='bundle'), 'no time': self.crafted(ts=None),
                       'more fields': self.crafted(extra=1)}
            for why, transport in refused.items():
                self.assertEqual(self.ask(transport)[:2], (3, ''), why)

        def other_namespace(path, payload):
            req = payload['request']
            st = {'purpose': 'release', 'release': '0.9.0', 'node': req['node'], 'nonce': req['nonce'], 'ts': req['ts'],
                  'controller': self.e.ctl.fingerprint}
            return 200, {'statement': st, 'signature': self.e.ctl.key.sign(keys.NS_BUNDLE, keys.canonical(st))}
        self.assertEqual(self.ask(other_namespace)[:2], (3, ''), 'a signature made for something else')

    def test_the_controller_answers_only_a_signed_request_of_an_enrolled_node(self):
        got = self.e.client.post('/api/v1/release', json={'request': {}, 'signature': {}}, base_url='https://localhost')
        self.assertEqual(got.status_code, 400)
        envelope = self.node.signed('release')
        self.assertEqual(self.e.transport('/api/v1/release', envelope)[0], 200)
        self.assertEqual(self.e.transport('/api/v1/release', envelope)[0], 403, 'a request is answered once: a replay is refused')
        nodes = create_app(self.e.ctl, nodes_only=True).test_client()
        got = nodes.post('/api/v1/release', json=self.node.signed('release'), base_url='https://localhost')
        self.assertEqual((got.status_code, got.get_json()['statement']['release']), (200, __version__), 'over the edge network too')

    def test_the_bundle_answer_no_longer_carries_a_release_to_keep(self):
        status, answer = self.e.transport('/api/v1/bundle', self.node.signed('bundle'))
        self.assertEqual((status, 'release' in answer), (200, False))
        self.node.pull_once(self.e.transport)
        self.assertNotIn('controller_release', self.node.state)

    def test_release_prints_this_nodes(self):
        out = io.StringIO()
        self.assertEqual(edgenode.release_cmd(self.node.path, False, out), 0)
        self.assertEqual(out.getvalue().strip(), __version__)

    def test_the_exit_and_site_commands_have_release(self):
        from storageforge_edge import exit as edgeexit, site
        for prog in (edgeexit.main, site.main, edgenode.main):
            out = io.StringIO()
            with mock.patch('sys.stdout', out):
                self.assertEqual(prog(['--state', str(self.node.path), 'release']), 0)
            self.assertEqual(out.getvalue().strip(), __version__)


class Ready(unittest.TestCase):
    """What an exit and a site say to `ready`: the updater keeps a release only when they are ready, not merely running."""

    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.node = self.e.join('exit1')
        self.run = self.e.root / 'run'
        self.run.mkdir()
        self.started = (True, 'the set in use is taken')

    def apply(self, files=None):
        self.e.bundle('exit1', files or [('exit/a.conf', 0o644, 'a\n')])
        rep = self.node.pull_once(self.e.transport, run=lambda argv, cwd, env: (0, ''))
        self.assertTrue(rep['ok'], rep)

    def loop(self, failed_before=None, pulled=True, now=None, started=None):
        edgenode.mark_ready(self.run, self.node, started or self.started, failed_before, pulled, now)
        return edgenode.loop_ready(self.run, self.node, 60, now)

    def test_ready_once_the_loop_of_this_release_has_taken_the_newest_bundle(self):
        ok, why, _ = edgenode.loop_ready(self.run, self.node, 60)
        self.assertEqual((ok, why), (False, 'its loop has not finished a round since it started'))
        self.apply()
        ok, why, data = self.loop()
        self.assertEqual((ok, data['release'], data['pulled']), (True, __version__, True), why)
        edgenode.clear_ready(self.run)
        self.assertFalse(edgenode.loop_ready(self.run, self.node, 60)[0], 'a new start forgets what the last one said')

    def test_not_ready_when_the_start_failed_a_new_bundle_failed_or_the_loop_is_stuck(self):
        self.apply()
        ok, why, _ = self.loop(started=(False, 'nginx: [emerg] unknown directive'))
        self.assertEqual((ok, why), (False, 'the set in use was not taken at the start: nginx: [emerg] unknown directive'))
        edgenode.mark_ready(self.run, self.node, self.started, None, True, int(time.time()) - 600)
        ok, why, _ = edgenode.loop_ready(self.run, self.node, 60)
        self.assertEqual((ok, 'lately' in why), (False, True), 'its loop stopped or hangs')
        self.e.bundle('exit1', [('exit/b.conf', 0o644, 'b\n')], check=['false'])
        self.node.pull_once(self.e.transport, run=lambda argv, cwd, env: (1, 'refused by this release'))
        failed = edgenode.failed_serial(self.node)
        ok, why, _ = self.loop()
        self.assertEqual((ok, why.startswith(f'bundle {failed} failed')), (False, True), why)
        ok, why, _ = self.loop(failed_before=failed)
        self.assertTrue(ok, 'a bundle the release before refused is not held against this one (it is not tried again)')
        with mock.patch.object(edgenode, 'this_release', return_value='0.0.1'):
            self.assertFalse(edgenode.loop_ready(self.run, self.node, 60)[0], 'what an older release wrote')

    def test_a_round_is_fresh_for_two_and_a_half_pulls_and_ready_says_which_round(self):
        self.assertEqual([edgenode.ready_fresh(e) for e in (60, 30, 1, 0.1)], [150, 75, 3, 1])
        self.apply()
        at = int(time.time())
        self.assertTrue(self.loop(now=at)[0])
        self.assertTrue(edgenode.loop_ready(self.run, self.node, 60, at + 150)[0])
        ok, why, _ = edgenode.loop_ready(self.run, self.node, 60, at + 151)
        self.assertEqual((ok, 'lately' in why), (False, True), 'shorter than the 180 s the updater now settles for')
        seen = {}

        def bundle():
            ok, why, data = edgenode.loop_ready(self.run, self.node, 60, at)
            seen.update(data)
            return ok, why
        out = io.StringIO()
        self.assertEqual(edgenode.ready_cmd([('bundle', bundle)], out, (seen, 60)), 0)
        self.assertEqual(out.getvalue().splitlines()[-1], f'round {at} fresh 150', 'the updater wants a newer round while it settles')
        out = io.StringIO()
        self.assertEqual(edgenode.ready_cmd([('bundle', lambda: (False, 'no'))], out, ({}, 60)), 1)
        self.assertEqual(out.getvalue(), 'bundle: not ready: no\n', 'no round when it is not ready')

    def test_not_ready_without_a_bundle_or_with_another_set_in_use(self):
        self.assertEqual(self.loop()[:2], (False, 'no bundle is applied'))
        self.apply()
        cur = Path(self.node.state['root']) / 'current'
        cur.unlink()
        os.symlink('sets/999', cur)
        ok, why, _ = self.loop()
        self.assertEqual((ok, why), (False, f'the set in use is not bundle {self.node.state["last_applied"]}'))

    def http_server(self, answer: bytes, asked: list | None = None):
        srv = socket.socket()
        srv.bind(('127.0.0.1', 0))
        srv.listen()
        self.addCleanup(srv.close)

        def serve():
            with srv.accept()[0] as c:
                got = c.recv(1024)
                if asked is not None:
                    asked.append(got)
                c.sendall(answer)
        threading.Thread(target=serve, daemon=True).start()
        return srv.getsockname()[1]

    def test_nginx_must_answer_http(self):
        port = self.http_server(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n')
        ok, why = edgeexit.nginx_answers(port, timeout=5)
        self.assertEqual((ok, why), (True, f'nginx answers on port {port} (HTTP/1.1 404 Not Found)'))
        port = self.http_server(b'')
        self.assertFalse(edgeexit.nginx_answers(port, timeout=5)[0], 'closed without an answer')
        free = socket.socket()
        free.bind(('127.0.0.1', 0))
        port = free.getsockname()[1]
        free.close()
        self.assertFalse(edgeexit.nginx_answers(port, timeout=2)[0], 'nothing listens')

    def test_modsecurity_must_block_its_test_request(self):
        """issue #35, L2: nginx answering is not enough; the exit's own probe server must have ModSecurity block its test request"""
        asked = []
        port = self.http_server(b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n', asked)
        ok, why = edgeexit.waf_answers(port, timeout=5)
        self.assertEqual((ok, why), (True, 'ModSecurity blocks its test request (HTTP/1.1 403 Forbidden)'))
        self.assertIn(b'\r\nX-SFE-Ready: waf\r\n', asked[0], 'the header its one rule matches')
        port = self.http_server(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n')    # nginx without ModSecurity, or its engine off
        ok, why = edgeexit.waf_answers(port, timeout=5)
        self.assertEqual((ok, why), (False, 'ModSecurity did not block its test request (HTTP/1.1 404 Not Found): the WAF is not loaded or not on'))
        self.assertFalse(edgeexit.waf_answers(self.http_server(b''), timeout=5)[0], 'closed without an answer')
        free = socket.socket()
        free.bind(('127.0.0.1', 0))
        port = free.getsockname()[1]
        free.close()
        ok, why = edgeexit.waf_answers(port, timeout=2)
        self.assertEqual((ok, why.startswith(f'its ModSecurity probe does not answer on port {port}')), (False, True), why)

    def test_the_exit_writes_its_modsecurity_probe_into_every_set_it_renders(self):
        """The probe is the exit's own, not the controller's: it is in the set whatever controller compiled it"""
        state = self.e.root / 'render-state'
        state.mkdir()
        with mock.patch.dict(os.environ, {'STORAGEFORGE_EDGE_EXIT_RUN': str(self.run), 'STORAGEFORGE_EDGE_EXIT_LOGS': str(self.e.root / 'logs')}):
            edgeexit.render(edgeexit.empty_set(), self.e.root / 'out', state)
        conf = (self.e.root / 'out' / 'http' / '_ready.conf').read_text()
        self.assertIn(f'listen 127.0.0.1:{cn.WAF_READY_PORT};', conf, 'loopback only')
        for line in ('modsecurity on;', 'SecRuleEngine On', 'SecAuditEngine Off', 'access_log off;',
                     'SecRule REQUEST_HEADERS:X-SFE-Ready "@streq waf" "id:9475001,phase:1,deny,status:403,nolog,noauditlog"',
                     'location / { try_files /.sfe-none =404; }'):
            self.assertIn(line, conf)
        self.assertIn('include @CONF@/http/*.conf;', cn.main_conf(), 'nginx reads it with the resources\' servers')
        self.assertIn(cn.WAF_READY_PORT, cn.RESERVED_PORTS, 'no resource may listen there')

    def test_the_crowdsec_bouncer_must_have_been_answered_since_the_exit_started(self):
        """issue #35, L2: a release whose exit runs without CrowdSec's bouncer is not kept"""
        key = self.e.root / 'bouncer.key'
        env = {'STORAGEFORGE_EDGE_EXIT_RUN': str(self.run), 'STORAGEFORGE_EDGE_EXIT_NFT': 'no-nft-in-these-tests'}
        with mock.patch.dict(os.environ, env):
            os.environ.pop('STORAGEFORGE_EDGE_EXIT_CROWDSEC_KEY_FILE', None)
            ok, why = edgeexit.bouncer_answers()
            self.assertEqual((ok, 'the bouncer is off' in why), (False, True), why)
            os.environ['STORAGEFORGE_EDGE_EXIT_CROWDSEC_KEY_FILE'] = str(key)
            self.assertEqual(edgeexit.bouncer_answers(), (False, f'the CrowdSec bouncer key {key} is missing: the bouncer is off'))
            key.write_text('k\n')
            self.assertEqual(edgeexit.bouncer_answers(), (False, 'CrowdSec has not answered the bouncer since the exit started'))
            self.assertEqual(edgeexit.crowdsec_once(fetch=lambda u: b'{"new": null}' if 'stream' in u else b'null', state=self.node.path),
                             'CrowdSec: 0 change(s)')
            self.assertTrue((self.run / edgeexit.CROWDSEC_ANSWERED).is_file(), 'each poll it answered says so')
            ok, why = edgeexit.bouncer_answers()
            self.assertTrue(ok, why)
            ok, why = edgeexit.bouncer_answers(now=time.time() + 6 * edgeexit.CROWDSEC_EVERY + 5)
            self.assertEqual((ok, why.startswith('CrowdSec has not answered the bouncer for ')), (False, True), why)
            with mock.patch.object(edgeexit, '_tool', return_value='/usr/sbin/nft'), \
                    mock.patch.object(edgeexit, '_call', return_value=(1, 'Error: No such file or directory')) as call:
                ok, why = edgeexit.bouncer_answers()
            self.assertEqual((ok, why), (False, "the firewall has no set crowdsec_v4 for CrowdSec's bans: Error: No such file or directory"))
            self.assertEqual(call.call_args[0][0], ['/usr/sbin/nft', 'list', 'set', 'inet', cn.TABLE, 'crowdsec_v4'])
            with mock.patch.object(edgeexit, '_tool', return_value='/usr/sbin/nft'), mock.patch.object(edgeexit, '_call', return_value=(0, '')):
                self.assertTrue(edgeexit.bouncer_answers()[0], 'both sets are there')

    def dns_server(self, flags: bytes | None):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(('127.0.0.1', 0))
        self.addCleanup(srv.close)

        def serve():
            data, peer = srv.recvfrom(512)
            if flags is not None:
                srv.sendto(data[:2] + flags + data[4:], peer)
        threading.Thread(target=serve, daemon=True).start()
        return srv.getsockname()[1]

    def test_nsd_must_answer_with_authority_for_a_domain_of_the_set(self):
        state = self.node.path
        dns = json.dumps({'version': 1, 'primary': ['10.99.0.1', 5300],
                          'tsig': {'name': 'k', 'algorithm': 'hmac-sha256', 'secret': 'x'}, 'zones': [{'name': 'example.org', 'secondary': None}]})
        with mock.patch.object(edgeexit, 'current_set', return_value={}):
            self.assertEqual(edgeexit.nameserver_answers(state)[0], True, 'no domain yet: NSD has nothing to answer for')
        with mock.patch.object(edgeexit, 'current_set', return_value={'dns.json': dns}), \
                mock.patch.object(edgeexit.exitdns, 'parse', return_value={'zones': [{'name': 'example.org'}]}):
            port = self.dns_server(b'\x84\x00')                                                     # QR AA, NOERROR
            ok, why = edgeexit.nameserver_answers(state, port, timeout=5)
            self.assertEqual((ok, why), (True, f'NSD answers on port {port} for example.org, with authority'))
            ok, why = edgeexit.nameserver_answers(state, self.dns_server(b'\x80\x02'), timeout=5)       # SERVFAIL, no AA
            self.assertEqual((ok, 'without authority' in why), (False, True), why)
            self.assertFalse(edgeexit.nameserver_answers(state, self.dns_server(None), timeout=1)[0], 'no answer')

    def test_the_soa_question_is_well_formed(self):
        q = edgeexit.soa_query('example.org.', 0x1234)
        self.assertEqual(q, b'\x12\x34\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03org\x00\x00\x06\x00\x01')

    def test_the_exits_ready_command(self):
        self.apply()
        self.loop()
        waf = mock.patch.object(edgeexit, 'waf_answers', return_value=(True, 'ModSecurity blocks its test request'))
        bouncer = mock.patch.object(edgeexit, 'bouncer_answers', return_value=(True, 'the CrowdSec bouncer was answered'))
        waf.start()
        bouncer.start()
        self.addCleanup(waf.stop)
        self.addCleanup(bouncer.stop)
        with mock.patch.object(edgeexit, 'run_dir', return_value=self.run), \
                mock.patch.object(edgeexit, 'nginx_answers', return_value=(True, 'nginx answers')), \
                mock.patch.object(edgeexit, 'nameserver_answers', return_value=(False, 'NSD does not answer')) as ns:
            out = io.StringIO()
            with mock.patch('sys.stdout', out):
                self.assertEqual(edgeexit.main(['--state', str(self.node.path), 'ready']), 0, out.getvalue())
            ns.assert_not_called()
            out = io.StringIO()
            with mock.patch('sys.stdout', out):
                self.assertEqual(edgeexit.main(['--state', str(self.node.path), 'ready', '--nameserver']), 1)
            self.assertIn('nameserver: not ready: NSD does not answer', out.getvalue())
        with mock.patch.object(edgeexit, 'run_dir', return_value=self.run), \
                mock.patch.object(edgeexit, 'nginx_answers', return_value=(False, 'nothing answers on port 80')):
            out = io.StringIO()
            with mock.patch('sys.stdout', out):
                self.assertEqual(edgeexit.main(['--state', str(self.node.path), 'ready']), 1)
            self.assertIn('nginx: not ready: nothing answers on port 80', out.getvalue())
        # issue #35, L2: nginx answers, but without ModSecurity, or without CrowdSec's bouncer: not ready
        for name, said in (('waf_answers', 'waf: not ready: ModSecurity did not block its test request'),
                           ('bouncer_answers', 'crowdsec: not ready: CrowdSec has not answered the bouncer since the exit started')):
            with mock.patch.object(edgeexit, 'run_dir', return_value=self.run), \
                    mock.patch.object(edgeexit, 'nginx_answers', return_value=(True, 'nginx answers')), \
                    mock.patch.object(edgeexit, name, return_value=(False, said.split(': not ready: ')[1])):
                out = io.StringIO()
                with mock.patch('sys.stdout', out):
                    self.assertEqual(edgeexit.main(['--state', str(self.node.path), 'ready']), 1, name)
                self.assertIn(said, out.getvalue())

    def test_the_sites_ready_command_wants_its_tunnel_up(self):
        site = self.e.join('site1', 'site')
        self.e.bundle('site1', [('site/a.conf', 0o644, 'a\n')])
        self.assertTrue(site.pull_once(self.e.transport, run=lambda argv, cwd, env: (0, ''))['ok'])
        edgenode.mark_ready(self.run, site, self.started, None, False)

        def ready():
            out = io.StringIO()
            with mock.patch.object(edgesite, 'run_dir', return_value=self.run), mock.patch('sys.stdout', out):
                return edgesite.main(['--state', str(site.path), 'ready']), out.getvalue()
        code, said = ready()
        self.assertEqual(code, 1)
        self.assertIn('tunnel: not ready: the controller did not answer its last pull', said)
        edgenode.mark_ready(self.run, site, self.started, None, True)
        self.assertEqual(ready()[0], 0, 'no edge network interface in the set: the pull is the tunnel')
        net = Path(site.state['root']) / 'current' / 'sfedge' / 'net.json'
        net.parent.mkdir(parents=True, exist_ok=True)
        net.write_text(json.dumps({'iface': 'sfe-test'}))
        with mock.patch.object(edgesite, 'handshakes', return_value=[{'peer': 'p', 'at': int(time.time()) - 900}]):
            code, said = ready()
        self.assertEqual(code, 1)
        self.assertIn('no exit has shaken hands on sfe-test', said)
        with mock.patch.object(edgesite, 'handshakes', return_value=[{'peer': 'p', 'at': int(time.time()) - 30}]):
            self.assertEqual(ready()[0], 0)

    def test_the_loop_marks_each_round(self):
        marks = []
        edgenode.pull_loop(self.node, self.e.transport, rounds=1, sleep=lambda s: None, out=io.StringIO(), mark=marks.append)

        def down(path, payload):
            raise OSError('down')
        edgenode.pull_loop(self.node, down, rounds=1, sleep=lambda s: None, out=io.StringIO(), mark=marks.append)
        edgenode.pull_loop(self.node, lambda p, q: (500, {}), rounds=1, sleep=lambda s: None, out=io.StringIO(), mark=marks.append)
        self.assertEqual(marks, [True, False, False])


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


class UpdateTurns(unittest.TestCase):
    """issue #44 (from #35 M1): the exits install a release one at a time, each in a turn the controller hands out in its signed
    release statement; a failure halts the rollout, a turn whose holder went silent runs out."""

    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.exits = [self.e.join(f'exit{i}') for i in (1, 2, 3)]
        self.site = self.e.join('site1', 'site')

    def turn(self, node, do='ask', reason='', release=__version__):
        return node.controller_lease(self.e.transport, release, do, reason)[1]

    def ask(self, node, *extra, transport=None):
        out, err = io.StringIO(), io.StringIO()
        args = edgenode.argparse.Namespace(controller=True, lease=__version__, healthy='--healthy' in extra,
                                           failed=extra[1] if extra[:1] == ('--failed',) else None, give_back='--give-back' in extra)
        with mock.patch('sys.stderr', err):
            if transport:
                do = 'healthy' if args.healthy else 'failed' if args.failed else 'give-back' if args.give_back else 'ask'
                code = edgenode.release_cmd(node.path, True, out, transport, lease=__version__, do=do, reason=args.failed or '')
            else:
                with mock.patch.object(edgenode, 'ask_transport', lambda n: self.e.transport):
                    code = edgenode.release_args(node.path, args, out)
        return code, out.getvalue().splitlines(), err.getvalue()

    def alerts(self, now=None):
        with self.e.ctl.connect() as conn:
            conn.execute('UPDATE edge_nodes SET last_pull = ?', (int(now or time.time()),))
            return {a['key']: a for a in monitor.evaluate(conn, now)}

    def test_the_first_exit_is_granted_its_turn_in_the_signed_statement(self):
        before = int(time.time())
        got = self.turn(self.exits[0])
        self.assertEqual((got['release'], got['state']), (__version__, 'granted'))
        self.assertGreaterEqual(got['until'], before + 3600, 'a turn lasts 60 minutes unless renewed')
        code, lines, _ = self.ask(self.exits[0])
        self.assertEqual((code, lines[0]), (0, __version__), 'the release first, as the updater has always read it')
        self.assertRegex(lines[1], r'^lease granted \d+ exit1 holds the turn for ')
        self.assertIn(('node:exit1', 'update-turn-granted', 'ok'), self.e.audit())

    def test_another_exit_waits_while_one_holds_the_turn_and_takes_it_once_that_one_is_healthy(self):
        self.assertEqual(self.turn(self.exits[0])['state'], 'granted')
        got = self.turn(self.exits[1])
        self.assertEqual((got['state'], got['until']), ('wait', None))
        self.assertIn('exit1 holds the turn', got['why'])
        self.assertEqual(self.turn(self.exits[0])['state'], 'granted', 'the holder renews its turn')
        self.assertEqual(self.turn(self.exits[0], 'healthy')['state'], 'done')
        self.assertEqual(self.turn(self.exits[1])['state'], 'granted', 'handed on')
        self.assertEqual(self.turn(self.exits[2])['state'], 'wait')
        self.assertEqual(self.turn(self.exits[1], 'give-back')['state'], 'returned')
        self.assertEqual(self.turn(self.exits[2])['state'], 'granted', 'a turn given back unused goes on too')

    def test_more_turns_at_once_when_set(self):
        with self.e.ctl.connect() as conn, store.tx(conn):
            updatelease.set_settings(conn, turns=2)
        self.assertEqual([self.turn(n)['state'] for n in self.exits], ['granted', 'granted', 'wait'])
        with self.e.ctl.connect() as conn, store.tx(conn), self.assertRaises(updatelease.LeaseError):
            updatelease.set_settings(conn, turns=0)

    def test_a_turn_runs_out_when_its_holder_goes_silent(self):
        self.assertEqual(self.turn(self.exits[0])['state'], 'granted')
        self.assertEqual(self.turn(self.exits[1])['state'], 'wait')
        later = int(time.time()) + 3601
        self.assertIn(f'update-turn-expired:exit1/{__version__}', self.alerts(later), 'the holder said nothing in its turn')
        with mock.patch('time.time', return_value=later):
            got = self.turn(self.exits[1])
        self.assertEqual(got['state'], 'granted', 'the next exit takes the turn that ran out')
        self.assertIn(('system', 'update-turn-expired', 'expired'), self.e.audit())
        with self.e.ctl.connect() as conn:
            self.assertEqual(conn.execute("SELECT state FROM edge_update_leases WHERE node = 'exit1'").fetchone()[0], 'expired')
        alerts = self.alerts(later)
        self.assertEqual(alerts[f'update-turn-expired:exit1/{__version__}']['level'], 'warn')
        with mock.patch('time.time', return_value=later):        # once exit1 runs the release, it is not alerted any more
            batch = {'seq': 1, 'at': later, 'lines': {}, 'skipped': {}, 'status': {'release': __version__}}
            self.assertEqual(self.e.transport('/api/v1/logs', self.exits[0].signed('logs', later, logs=batch))[0], 200)
        self.assertNotIn(f'update-turn-expired:exit1/{__version__}', self.alerts(later))

    def test_a_failure_halts_the_rollout_alerts_and_can_be_resumed(self):
        self.assertEqual(self.turn(self.exits[0])['state'], 'granted')
        code, lines, _ = self.ask(self.exits[0], '--failed', 'nginx: not ready: nothing answers on port 80')
        self.assertEqual((code, lines[1].split()[:3]), (0, ['lease', 'halted', '-']))
        for n in self.exits[1:]:
            got = self.turn(n)
            self.assertEqual(got['state'], 'halted', 'the other exits stay on their release')
            self.assertIn('exit1 reported it failed (nginx: not ready: nothing answers on port 80)', got['why'])
        alert = self.alerts()[f'update-halted:{__version__}']
        self.assertEqual(alert['level'], 'crit')
        self.assertIn(f'storageforge-edge updates resume {__version__}', alert['text'])
        self.assertIn(('node:exit1', 'update-halted', 'failed'), self.e.audit())
        from storageforge_edge import cli
        out = io.StringIO()
        with mock.patch('sys.stdout', out):
            self.assertEqual(cli.main(['--data', str(self.e.ctl.path), 'updates', 'show']), 0)
            self.assertIn(f'HALTED {__version__}: exit1 reported it failed', out.getvalue())
            self.assertEqual(cli.main(['--data', str(self.e.ctl.path), 'updates', 'resume', __version__]), 0)
            self.assertEqual(cli.main(['--data', str(self.e.ctl.path), 'updates', 'resume', __version__]), 1, 'not halted any more')
        self.assertNotIn(f'update-halted:{__version__}', self.alerts())
        self.assertEqual(self.turn(self.exits[1])['state'], 'granted')

    def test_a_site_takes_no_turn_and_a_node_that_asks_none_gets_the_statement_as_before(self):
        got = self.turn(self.site)
        self.assertEqual((got['state'], got['until']), ('none', None))
        status, answer = self.e.transport('/api/v1/release', self.exits[0].signed('release'))
        self.assertEqual((status, set(answer['statement'])), (200, {'purpose', 'release', 'node', 'nonce', 'ts', 'controller'}),
                         'an updater that knows no turns reads the answer it always did')
        self.assertEqual(self.exits[0].controller_release(self.e.transport), __version__)

    def test_a_controller_older_than_turns_is_asked_again_without_one(self):
        asked = []

        def old_controller(path, payload):
            asked.append(set(payload['request']))
            if 'lease' in payload['request']:          # what check_request of a controller before turns says
                return 400, {'error': 'a release request has exactly controller, node, nonce, purpose, ts'}
            return self.e.transport(path, payload)
        self.assertEqual(self.exits[0].controller_lease(old_controller, __version__), (__version__, None))
        self.assertEqual(len(asked), 2)
        code, lines, _ = self.ask(self.exits[0], transport=old_controller)
        self.assertEqual((code, lines[0], lines[1].split()[:3]), (0, __version__, ['lease', 'none', '-']))

    def crafted(self, key=None, statement=None, **lease):
        """A transport that answers a lease request with a statement signed by key (the controller's own by default)."""
        key = key or self.e.ctl.key

        def call(path, payload):
            req = payload['request']
            st = {'purpose': 'release', 'release': __version__, 'node': req['node'], 'nonce': req['nonce'], 'ts': req['ts'],
                  'controller': self.e.ctl.fingerprint,
                  'lease': {'release': req['lease']['release'], 'state': 'granted', 'until': req['ts'] + 3600, 'why': 'yours', **lease}}
            st = {k: v for k, v in {**st, **(statement or {})}.items() if v is not None}
            return 200, {'statement': st, 'signature': key.sign(keys.NS_RELEASE, keys.canonical(st))}
        return call

    def test_a_forged_unsigned_or_mismatched_turn_is_refused(self):
        self.assertEqual(self.ask(self.exits[0], transport=self.crafted())[0], 0)
        with tempfile.TemporaryDirectory() as d:
            other = keys.generate(Path(d) / 'k')
            refused = {'another key (a node\'s own)': self.crafted(other), 'another release': self.crafted(release='9.9.9'),
                       'not a state': self.crafted(state='mine'), 'granted with no end': self.crafted(until=None),
                       'a done answer to an ask': self.crafted(state='done'), 'no lease at all': self.crafted(statement={'lease': None}),
                       'more fields': self.crafted(holder='exit1'), 'another node': self.crafted(statement={'node': 'exit2'})}
            for why, transport in refused.items():
                self.assertEqual(self.ask(self.exits[0], transport=transport)[:2], (3, []), why)

        def unsigned(path, payload):
            st = self.crafted()(path, payload)[1]['statement']
            return 200, {'statement': st, 'signature': {}}

        def bare(path, payload):
            return 200, {'release': __version__, 'lease': {'release': __version__, 'state': 'granted', 'until': 2**40, 'why': ''}}
        for why, transport in (('unsigned', unsigned), ('not a statement', bare)):
            self.assertEqual(self.ask(self.exits[0], transport=transport)[:2], (3, []), why)
        with mock.patch('sys.stderr', io.StringIO()):
            self.assertEqual(edgenode.release_args(self.exits[0].path, edgenode.argparse.Namespace(
                controller=False, lease=__version__, healthy=False, failed=None, give_back=False)), 2)

    def test_the_controller_refuses_a_lease_request_it_cannot_read(self):
        for lease in ({'release': 'latest', 'do': 'ask', 'reason': ''}, {'release': __version__, 'do': 'take', 'reason': ''},
                      {'release': __version__, 'do': 'ask'}, 'ask'):
            status, _ = self.e.transport('/api/v1/release', self.exits[0].signed('release', lease=lease))
            self.assertEqual(status, 400, lease)
        status, answer = self.e.transport('/api/v1/release', self.exits[0].signed('bundle', lease={}))
        self.assertEqual(status, 400, 'only a release request carries a lease')

    def test_no_turn_for_a_release_newer_than_the_controllers(self):
        got = self.turn(self.exits[0], release='99.0.0')
        self.assertEqual(got['state'], 'wait')
        self.assertIn('older than 99.0.0', got['why'])

    def test_the_exit_and_site_commands_ask_for_a_turn(self):
        out = io.StringIO()
        with mock.patch('sys.stdout', out), mock.patch.object(edgenode, 'ask_transport', lambda n: self.e.transport):
            self.assertEqual(edgeexit.main(['--state', str(self.exits[0].path), 'release', '--controller', '--lease', __version__]), 0)
            self.assertEqual(edgesite.main(['--state', str(self.site.path), 'release', '--controller', '--lease', __version__]), 0)
        lines = out.getvalue().splitlines()
        self.assertTrue(lines[1].startswith('lease granted '), lines)
        self.assertTrue(lines[3].startswith('lease none - '), lines)
        with mock.patch('sys.stderr', io.StringIO()), self.assertRaises(SystemExit) as exc:
            edgeexit.main(['--state', str(self.exits[0].path), 'release', '--controller', '--lease', __version__, '--healthy', '--give-back'])
        self.assertEqual(exc.exception.code, 2)
