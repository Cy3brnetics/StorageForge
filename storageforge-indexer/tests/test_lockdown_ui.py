"""Lockdown, phase 7 part B (docs/superpowers/specs/2026-12-12-ring-relay-lockdown-design.md): the controller's own web UI (stage D,
uilock) and the relay-removal guard.

uilock: the want file's section (link version 4) and what the link reports of it; when the lock is offered (the controller a member
through a link of version 4 that runs where the UI's port listens, an operator device confirmed over the private network, nothing else
pending for the link); the window, the confirm (only from an operator device's address as the server saw it, and only once the link's
own table saw that address on sf0), and the off; where a request came from (the socket's peer, or what the trusted proxy appended,
never a header anyone else set). TheLink runs the link program itself with the real wg, ip and nft of a network namespace: the table in
place for its window, gone at the deadline without the confirm, kept with it, gone when sf0 is down or the link is stopped before the
confirm, a confirmed one kept through a want file it cannot read, and the ports that listen where it runs.

The guard: proven paths count the allocations in place for a locked host's pair with the controller; a relay role, relaying or a
relay's allocations are not taken away below two of them, by a person (set_relay, set_measure) or by a plan at deploy time
(sfnet-relay absent); and the network plan keeps an allocation a locked host rests on rather than dropping it.
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
import test_lockdown as tl
import wgworld
from storageforge_index import alerts, changes, hostpaths, identity, lockdown, sfcontroller, sfnet, sfnetdevices, sfnetwork
from test_sfnet import key
from signin import confirm, sign_in

NAME = sfcontroller.NAME
OPS = ['10.203.15.193', '10.203.15.194']


def member(host, n, **extra):
    return {'host': host, 'address': f'10.203.0.{n}', 'public_key': key(n), 'next_public_key': None, 'endpoint': '192.0.2.10', 'hub': False,
            'state': 'active', 'rotation': None, **extra}


def device(i=1, a=OPS[0], b=OPS[1]):
    return {'id': i, 'name': 'phone', 'public_key': key(100 + i), 'address_a': a, 'address_b': b, 'hub_a': 'nas', 'hub_b': 'pi',
            'revoked': None, 'suspended': None}


class Want(unittest.TestCase):
    """The section as the controller writes it, and as it reads the link's report."""
    UI = {'seq': 3, 'deadline': 1765000600, 'port': 8443, 'confirmed': None, 'operators': [OPS[1], OPS[0] + '/32'], 'breakglass': ['192.168.1.9', 'fd00::9']}

    def test_the_section_makes_the_file_version_4_and_holds_only_addresses(self):
        net = {'range': '10.203.0.0/20', 'port': 51903}
        text = sfcontroller.want(net, member(NAME, 1), [], ui=self.UI)
        self.assertEqual(text.splitlines(), ['v\t4', 'i\tsf0\t10.203.0.1/20\t51903', 'u\t3\t1765000600\t8443\t-', f'o\t{OPS[0]}', f'o\t{OPS[1]}',
                                             'g\t192.168.1.9', 'g\tfd00::9'])
        self.assertIn('u\t3\t1765000600\t8443\t3', sfcontroller.want(net, member(NAME, 1), [], ui={**self.UI, 'confirmed': 3}))
        for bad in ({'operators': []}, {'operators': ['10.203.15.0/26']}, {'breakglass': ['192.168.1.0/24']}, {'confirmed': 2}, {'port': 0},
                    {'operators': ['fd00::1']}, {'seq': '3'}):
            with self.subTest(bad=bad), self.assertRaises(sfnet.NetworkError):
                sfcontroller.ui_lines({**self.UI, **bad})

    def test_with_ui_puts_the_section_in_and_takes_it_out_and_leaves_the_rest(self):
        base = f'v\t2\ni\tsf0\t10.203.0.1/20\t51903\np\t{key(2)}\t10.203.0.2/32\t-\t25\tpsk-1\n'
        locked = sfcontroller.with_ui(base, self.UI)
        self.assertTrue(locked.startswith('v\t4\n'))
        self.assertIn(f'p\t{key(2)}\t10.203.0.2/32\t-\t25\tpsk-1', locked)
        self.assertEqual(sfcontroller.with_ui(locked, None), base, 'back as it was, version 2 for its preshared key')
        self.assertEqual(sfcontroller.with_ui('v\t1\ni\tsf0\t10.203.0.1/20\t51903\n', None), 'v\t1\ni\tsf0\t10.203.0.1/20\t51903\n')
        with self.assertRaisesRegex(sfnet.NetworkError, 'no interface'):
            sfcontroller.with_ui('v\t1\n', self.UI)

    def test_the_report_gives_the_state_the_addresses_seen_and_the_ports_that_listen(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        with mock.patch.dict(os.environ, {sfcontroller.WANT_ENV: str(tmp), sfcontroller.STATE_ENV: str(tmp)}):
            (tmp / 'sf0.state').write_text(f't\t{int(time.time())}\nv\t5\nu\t3\twindow\nus\t{OPS[0]}\nus\tnot-an-address\nud\t12\nul\t22\nul\t8443\nul\tx\n'
                                           'uf\t8443\nuf\t70000\nuu\t2376\nuu\t-1\n')
            r = sfcontroller.report()
            self.assertEqual(r['ui'], {'seq': 3, 'state': 'window', 'seen': [OPS[0]], 'dropped': 12})
            self.assertEqual((r['listening'], r['forwarded'], r['userland']), ({22, 8443}, {8443}, {2376}))
            (tmp / 'sf0.state').write_text(f't\t{int(time.time())}\nv\t4\nu\t-\tmaybe\n')
            self.assertIsNone(sfcontroller.report()['ui'], 'a state it does not know is no state')


class Ui(unittest.TestCase):
    """The window, the confirm and the off, against a link's report written here."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        env = mock.patch.dict(os.environ, {sfcontroller.WANT_ENV: str(self.tmp), sfcontroller.STATE_ENV: str(self.tmp), 'STORAGEFORGE_HTTPS_PORT': '8443'})
        env.start()
        self.addCleanup(env.stop)
        self.net = {'range': '10.203.0.0/20', 'port': 51903, 'topology': 'mesh', 'controller': NAME,
                    'members': [member(NAME, 1, endpoint=None), member('nas', 2), member('pi', 3)], 'devices': [device()]}
        for p in (mock.patch.object(sfnetwork, 'load', lambda conn: self.net), mock.patch.object(sfnetdevices, 'fresh_handshake', lambda conn, now=None: self.fresh),
                  mock.patch.object(sfnetwork, '_controller_want', lambda network, readings, psk=None, ui=None: sfcontroller.want(network, network['members'][0], [], ui=ui))):
            p.start()
            self.addCleanup(p.stop)
        self.fresh = True
        sfcontroller.write('v\t1\ni\tsf0\t10.203.0.1/20\t51903\n')
        self.link = {'running': True, 'version': 5, 'listening': {22, 8443}, 'forwarded': set(), 'userland': set(),
                     'ui': {'seq': None, 'state': 'off', 'seen': [], 'dropped': 0}}

    def want(self):
        return (self.tmp / 'sf0.want').read_text()

    def test_offered_only_where_the_link_can_lock_it_and_a_device_was_confirmed_over_the_network(self):
        self.assertEqual(lockdown.ui_refusals(self.conn, self.net, self.link), [])
        cases = {'link-old': ({**self.link, 'version': 4}, None), 'link-down': ({**self.link, 'running': False}, None),
                 'no-front': ({**self.link, 'listening': {22}}, None),
                 'userland-proxy': ({**self.link, 'userland': {8443}}, None),
                 'no-link': (self.link, {**self.net, 'controller': 'nas'})}
        for code, (link, net) in cases.items():
            with self.subTest(code=code):
                self.assertIn(code, [r['code'] for r in lockdown.ui_refusals(self.conn, net or self.net, link)])
        # the port forwarded here by a DNAT rule (Docker's, with its userland proxy off) is a front; held by the userland proxy alone it
        # is not, and with a DNAT rule beside it the rule carries every connection from outside, with its source address
        self.assertEqual(lockdown.ui_refusals(self.conn, self.net, {**self.link, 'listening': {22}, 'forwarded': {8443}}), [])
        self.assertEqual(lockdown.ui_refusals(self.conn, self.net, {**self.link, 'userland': {8443}, 'forwarded': {8443}}), [])
        bad = lockdown.ui_refusals(self.conn, self.net, {**self.link, 'userland': {8443}})
        self.assertEqual([r['code'] for r in bad], ['userland-proxy'])
        self.assertIn('"userland-proxy": false', bad[0]['text'])
        self.assertIn('run the link as a service on the Docker host', lockdown.ui_refusals(self.conn, self.net, {**self.link, 'listening': {22}})[0]['text'])
        self.fresh = False
        self.assertIn('confirm one over the private network first', lockdown.ui_refusals(self.conn, self.net, self.link)[0]['text'])
        self.fresh = True
        self.assertIn('no-device', [r['code'] for r in lockdown.ui_refusals(self.conn, {**self.net, 'devices': []}, self.link)])
        sfcontroller.write('v\t1\n')
        self.assertIn('pending', [r['code'] for r in lockdown.ui_refusals(self.conn, self.net, self.link)])
        with self.assertRaisesRegex(lockdown.LockdownError, 'apply the controller first'):
            lockdown.ui_start(self.conn, 'gabe', report=self.link)
        self.assertEqual(lockdown.ui_state(self.conn, self.link)['phase'], 'off')

    def test_the_window_the_confirm_from_an_operator_device_over_sf0_and_the_off(self):
        t0 = time.time()
        got = lockdown.ui_start(self.conn, 'gabe', 5, '192.168.1.9', report=self.link, now=t0)
        self.assertEqual((got['phase'], got['seq'], got['deadline'], got['breakglass']), ('window', 1, int(t0) + 300, ['192.168.1.9']))
        self.assertEqual(self.want().splitlines(), ['v\t4', 'i\tsf0\t10.203.0.1/20\t51903', f'u\t1\t{int(t0) + 300}\t8443\t-', f'o\t{OPS[0]}', f'o\t{OPS[1]}', 'g\t192.168.1.9'])
        said = {**self.link, 'ui': {'seq': 1, 'state': 'window', 'seen': [], 'dropped': 0}}
        asked = []

        def report():
            asked.append(1)
            return said
        # from the LAN, or a member's own address, or a device's address the link's table never saw on sf0: nothing is confirmed
        for src, why in (('192.168.1.50', 'not an operator device'), ('10.203.0.2', 'not an operator device'), (OPS[0], 'has not seen 10.203.15.193')):
            with self.subTest(src=src), self.assertRaisesRegex(lockdown.LockdownError, why):
                lockdown.ui_confirm(self.conn, 'gabe', src, report=report, wait=0)
        self.assertIn('\t-\n', self.want(), 'not confirmed')
        # the link loaded another window than this one: nothing either
        said['ui'] = {'seq': 0, 'state': 'window', 'seen': [OPS[0]], 'dropped': 0}
        with self.assertRaisesRegex(lockdown.LockdownError, 'has not loaded this lock'):
            lockdown.ui_confirm(self.conn, 'gabe', OPS[0], report=report, wait=0)
        # it waits for the link's next report for a little while, then takes it
        said['ui'] = {'seq': 1, 'state': 'window', 'seen': [], 'dropped': 0}
        n = len(asked)

        def later(_):
            said['ui'] = {'seq': 1, 'state': 'window', 'seen': [OPS[1]], 'dropped': 4}
        got = lockdown.ui_confirm(self.conn, 'gabe', OPS[1], report=report, wait=5, sleep=later)
        self.assertGreater(len(asked) - n, 1)
        self.assertEqual((got['phase'], got['confirmed_by'], got['source']), ('locked', 'gabe', OPS[1]))
        self.assertIn(f'u\t1\t{int(t0) + 300}\t8443\t1\n', self.want())
        with self.assertRaisesRegex(lockdown.LockdownError, 'confirmed already'):
            lockdown.ui_confirm(self.conn, 'gabe', OPS[1], report=report, wait=0)
        # a device revoked: the lock follows it at the next apply, and with none left it is not written at all
        self.net['devices'] = [device(2, '10.203.15.195', '10.203.15.196')]
        self.assertEqual(lockdown.ui_section(self.conn, self.net)['operators'], ['10.203.15.195', '10.203.15.196'])
        self.net['devices'] = []
        self.assertIsNone(lockdown.ui_section(self.conn, self.net))
        self.assertIn('lockdown-ui-no-device', lockdown.problems(self.conn))
        self.net['devices'] = [device()]
        off = lockdown.ui_off(self.conn, 'gabe', report=self.link)
        self.assertEqual(off['phase'], 'off')
        self.assertEqual(self.want(), 'v\t1\ni\tsf0\t10.203.0.1/20\t51903\n')

    def test_past_the_deadline_the_window_is_over(self):
        t0 = time.time() - 3600
        lockdown.ui_start(self.conn, 'gabe', 1, report=self.link, now=t0)
        self.assertEqual(lockdown.ui_state(self.conn, self.link)['phase'], 'expired')
        with self.assertRaisesRegex(lockdown.LockdownError, 'window is over'):
            lockdown.ui_confirm(self.conn, 'gabe', OPS[0], report=lambda: self.link, wait=0)
        got = lockdown.ui_start(self.conn, 'gabe', report=self.link)
        self.assertEqual((got['phase'], got['seq']), ('window', 2), 'started again: a new sequence number')
        for bad in (0, 121, 'x'):
            with self.subTest(minutes=bad), self.assertRaises(lockdown.LockdownError):
                lockdown.ui_start(self.conn, 'gabe', bad, report=self.link)
        with self.assertRaisesRegex(lockdown.LockdownError, 'single addresses'):
            lockdown.ui_start(self.conn, 'gabe', 5, ['192.168.1.0/24'], report=self.link)

    def test_where_a_request_came_from_is_what_the_server_saw(self):
        trusted = identity.Trusted('')
        trusted.named = True
        raw = {'REMOTE_ADDR': '192.168.1.50', 'HTTP_X_FORWARDED_FOR': OPS[0]}
        self.assertEqual(lockdown.request_source(raw, trusted), '192.168.1.50', 'a header from anyone else is no source')
        fixed = {'REMOTE_ADDR': OPS[0], 'werkzeug.proxy_fix.orig': {'REMOTE_ADDR': '192.168.1.50'}, 'HTTP_X_FORWARDED_FOR': OPS[0]}
        self.assertEqual(lockdown.request_source(fixed, trusted), '192.168.1.50', 'nor what ProxyFix made of it for a peer that is no proxy')
        proxied = {'REMOTE_ADDR': OPS[0], 'werkzeug.proxy_fix.orig': {'REMOTE_ADDR': '172.18.0.5'}, identity.FROM_PROXY: True,
                   'HTTP_X_FORWARDED_FOR': f'{OPS[1]}, 192.168.1.50'}
        self.assertEqual(lockdown.request_source(proxied, trusted), '192.168.1.50', 'from the trusted proxy: the address it met, its last entry')
        self.assertEqual(lockdown.request_source({'REMOTE_ADDR': OPS[0]}, trusted), OPS[0], 'straight to the server over sf0: its own peer')


class TheRoutes(tl.Base):
    def test_security_manage_a_fresh_second_factor_the_audit_and_the_source_the_server_saw(self):
        from storageforge_index import permissions, server, users
        for path in ('/api/lockdown/ui-start', '/api/lockdown/ui-confirm', '/api/lockdown/ui-off'):
            self.assertEqual(permissions.required('POST', path), 'security.manage', path)
        users.create(self.conn, 'viewer', tl.PW, 'viewer')
        app = server.create_app(server.App(self.db), 's' * 48)
        admin, viewer = app.test_client(), app.test_client()
        sign_in(viewer, 'viewer')
        self.assertEqual(sign_in(admin, 'gabe', fresh=False).status_code, 200)
        self.assertEqual(viewer.post('/api/lockdown/ui-start', json={}).status_code, 403)
        self.assertEqual(admin.post('/api/lockdown/ui-start', json={}).get_json().get('reauth'), True, 'a fresh second factor first')
        self.assertEqual(confirm(admin).status_code, 200)
        with mock.patch.object(lockdown, 'ui_start', lambda conn, actor, minutes, bg: {'seq': 1, 'deadline': 9, 'breakglass': []}), \
                mock.patch.object(lockdown, 'ui_confirm', side_effect=lambda conn, actor, src: {'seq': 1, 'source': src}) as confirmed, \
                mock.patch.object(lockdown, 'ui_off', lambda conn, actor: {'seq': 1}):
            self.assertEqual(admin.post('/api/lockdown/ui-start', json={'minutes': 5}).status_code, 200)
            self.assertEqual(admin.post('/api/lockdown/ui-start', json={'breakglass': 5}).status_code, 400)
            # the client puts an operator device's address first: the proxy's own entry, the last, is the source
            got = admin.post('/api/lockdown/ui-confirm', json={}, headers={'X-Forwarded-For': f'{OPS[0]}, 192.168.1.50'})
            self.assertEqual(got.status_code, 200)
            self.assertEqual(confirmed.call_args.args[2], '192.168.1.50')
            self.assertEqual(admin.post('/api/lockdown/ui-off', json={}).status_code, 200)
        with mock.patch.object(lockdown, 'ui_confirm', side_effect=lockdown.LockdownError('not from a device')):
            self.assertEqual(admin.post('/api/lockdown/ui-confirm', json={}).status_code, 400)
        audit = [tuple(r) for r in self.conn.all("SELECT target_host, outcome FROM audit_log WHERE action = 'lockdown.ui' ORDER BY audit_id")]
        self.assertEqual(audit, [('start', 'ok'), ('confirm', 'ok'), ('off', 'ok'), ('confirm', 'denied')])


@unittest.skipUnless(wgworld.WORKS and shutil.which('nft'), wgworld.NEEDS + ', and nft')
class TheLink(unittest.TestCase):
    """The link program itself, with the real wg, ip and nft of a network namespace."""

    def setUp(self):
        self.m = wgworld.Machines(self, (('controller', '10.42.0.2'), ('lan', '10.42.0.10')))
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.want, self.state = self.d / 'want', self.d / 'state'
        self.want.mkdir()
        self.state.mkdir()
        self.program = self.d / 'link'
        self.program.write_text(sfcontroller.LINK)
        self.env = {'SF_WG_WANT': str(self.want), 'SF_WG_STATE': str(self.state)}

    def write(self, *ui, base='v\t4\ni\tsf0\t10.203.0.1/20\t51903\n'):
        (self.want / 'sf0.want').write_text(base + ''.join(f'{x}\n' for x in ui))

    def once(self):
        ran = self.m.run('controller', f'bash {self.program} once', **self.env)
        return ran

    def table(self):
        return self.m.run('controller', 'nft list table inet storageforge_ui 2>/dev/null').stdout

    def said(self):
        return [line for line in (self.state / 'sf0.state').read_text().splitlines() if line.startswith('u')]

    def test_the_table_for_its_window_gone_at_the_deadline_kept_once_confirmed(self):
        now = int(time.time())
        self.write(f'u\t1\t{now + 600}\t8443\t-', f'o\t{OPS[0]}', f'o\t{OPS[1]}', 'g\t10.42.0.9', 'g\tfd00::9')
        self.assertEqual(self.once().returncode, 0)
        t = self.table()
        for want in ('tcp dport @armed jump gate', f'iifname "sf0" ip saddr @ops update @seen {{ ip saddr }} accept', 'counter packets 0 bytes 0 drop comment "storageforge-ui"',
                     'ct original proto-dst @armed jump gate', OPS[0], '10.42.0.9', 'fd00::9'):
            self.assertIn(want, t)
        # unconfirmed, the port's element in armed times out at the deadline, in the kernel
        self.assertRegex(t, r'elements = \{ 8443 timeout (9m[0-9]+s|10m)')
        self.assertIn('u\t1\twindow', self.said())
        # a listener on the UI's port: the report says so, which is where the controller offers the lock
        self.m.run('controller', 'python3 -c "import socket,time; s=socket.socket(); s.bind((\'0.0.0.0\', 8443)); s.listen(); time.sleep(30)" >/dev/null 2>&1 & sleep 0.5')
        self.once()
        self.assertIn('ul\t8443', (self.state / 'sf0.state').read_text())
        # the LAN is dropped on that port, and on no other
        lan = self.m.run('lan', 'timeout 3 bash -c "</dev/tcp/10.42.0.2/8443" && echo open || echo shut').stdout.strip()
        self.assertEqual(lan, 'shut')
        self.assertRegex(self.table(), r'packets [1-9]\d* bytes \d+ drop comment "storageforge-ui"')
        # the deadline passes without the confirm: the table goes, and stays gone
        self.write(f'u\t1\t{now - 1}\t8443\t-', f'o\t{OPS[0]}')
        self.once()
        self.assertEqual(self.table(), '')
        self.assertIn('u\t1\texpired', self.said())
        # confirmed: past its deadline it stays
        self.write(f'u\t2\t{now - 1}\t8443\t2', f'o\t{OPS[0]}')
        self.once()
        self.assertIn('storageforge-ui', self.table())
        self.assertIn('elements = { 8443 }', self.table(), 'confirmed: no timeout')
        self.assertIn('u\t2\tlocked', self.said())
        # a want file this link does not take: a confirmed lock is kept (it was the last one taken), and the pass says why it stopped
        self.write(f'u\t2\t{now - 1}\t8443\t2', 'o\t10.203.15.300')
        self.assertNotEqual(self.once().returncode, 0)
        self.assertIn('storageforge-ui', self.table())
        self.assertIn('x\tan operator line of the UI lock is not an address', (self.state / 'sf0.state').read_text())
        # ... and an unconfirmed one past its deadline is taken away all the same
        self.write(f'u\t3\t{now + 600}\t8443\t-', f'o\t{OPS[0]}')
        self.once()
        (self.d / 'keys').mkdir(exist_ok=True)
        rec = wgworld.Machines.keys(self.m, 'controller') / 'sf0.uilock'
        rec.write_text(f'3\t{now - 1}\t0\n')
        self.write(f'u\t3\t{now + 600}\t8443\t-', 'o\tnope')
        self.once()
        self.assertEqual(self.table(), '')
        self.assertIn('u\t3\texpired', self.said())
        # no section: no table
        self.write(f'u\t4\t{now + 600}\t8443\t4', f'o\t{OPS[0]}')
        self.once()
        self.assertIn('storageforge-ui', self.table())
        self.write()
        self.once()
        self.assertEqual(self.table(), '')
        self.assertIn('u\t-\toff', self.said())

    def test_sf0_down_takes_it_away_and_a_stopped_link_takes_an_unconfirmed_one_away(self):
        now = int(time.time())
        self.write(f'u\t1\t{now + 600}\t8443\t-', f'o\t{OPS[0]}')
        self.once()
        self.assertIn('storageforge-ui', self.table())
        self.write(f'u\t1\t{now + 600}\t8443\t-', f'o\t{OPS[0]}', base='v\t4\nx\tsf0\n')
        self.once()
        self.assertEqual(self.table(), '', 'sf0 gone: nobody could reach the UI over it')
        self.assertIn('u\t1\tdown', self.said())
        # run, then stopped before the confirm: the table goes with it
        self.write(f'u\t2\t{now + 600}\t8443\t-', f'o\t{OPS[0]}')
        pid = self.m.run('controller', f'SF_WG_EVERY=1 bash {self.program} run >/dev/null 2>&1 & echo $!', **self.env).stdout.strip()
        for _ in range(40):
            if 'storageforge-ui' in self.table():
                break
            time.sleep(0.25)
        self.assertIn('storageforge-ui', self.table())
        self.m.run('controller', f'kill -TERM {pid}; sleep 1.5')
        self.assertEqual(self.table(), '')
        # confirmed, it stays when the link stops, and the link started again keeps it
        self.write(f'u\t3\t{now + 600}\t8443\t3', f'o\t{OPS[0]}')
        pid = self.m.run('controller', f'SF_WG_EVERY=1 bash {self.program} run >/dev/null 2>&1 & echo $!', **self.env).stdout.strip()
        for _ in range(40):
            if 'storageforge-ui' in self.table():
                break
            time.sleep(0.25)
        self.m.run('controller', f'kill -TERM {pid}; sleep 1.5')
        self.assertIn('storageforge-ui', self.table())

    def started(self):
        pid = self.m.run('controller', f'SF_WG_EVERY=1 bash {self.program} run >/dev/null 2>&1 & echo $!', **self.env).stdout.strip()
        for _ in range(40):
            if 'storageforge-ui' in self.table():
                break
            time.sleep(0.25)
        return pid

    def test_killed_outright_before_the_confirm_the_kernel_ends_the_lock_at_its_deadline(self):
        self.m.run('controller', 'python3 -c "import socket,time; s=socket.socket(); s.bind((\'0.0.0.0\', 8443)); s.listen(50); time.sleep(40)" >/dev/null 2>&1 & sleep 0.5')
        lan = lambda: self.m.run('lan', 'timeout 2 bash -c "</dev/tcp/10.42.0.2/8443" && echo open || echo shut').stdout.strip()
        self.assertEqual(lan(), 'open')
        deadline = int(time.time()) + 7
        self.write(f'u\t1\t{deadline}\t8443\t-', f'o\t{OPS[0]}')
        pid = self.started()
        self.assertIn('storageforge-ui', self.table())
        # SIGKILL: no trap runs, nothing is taken away by the link
        self.m.run('controller', f'kill -KILL {pid}')
        self.assertEqual(lan(), 'shut', 'before its deadline the lock holds')
        time.sleep(max(0.0, deadline - time.time()) + 1.5)
        self.assertIn('table inet storageforge_ui', self.table(), 'the killed link took nothing away')
        self.assertNotIn('8443', self.m.run('controller', 'nft list set inet storageforge_ui armed').stdout, 'the kernel timed the port out')
        self.assertEqual(lan(), 'open', 'past its deadline the LAN reaches the port again, with no link running')
        # started again, the link takes the inert table away
        self.once()
        self.assertEqual(self.table(), '')
        self.assertIn('u\t1\texpired', self.said())

    def test_the_report_says_which_ports_a_dnat_rule_forwards_and_which_dockers_userland_proxy_holds(self):
        self.m.run('controller', "printf 'table ip sftest_dnat {\\n chain pre {\\n  type nat hook prerouting priority -100;\\n"
                                 "  tcp dport 8446 dnat to 10.42.0.10:80\\n }\\n}\\n' | nft -f -")
        # docker-proxy as Docker starts it, one for a TCP port and one for a UDP port (only the TCP one is the UI's kind)
        for proto, port in (('tcp', 8445), ('udp', 8447)):
            self.m.run('controller', f'bash -c \'exec -a /usr/bin/docker-proxy python3 -c "import time; time.sleep(30)" -proto {proto} -host-ip 0.0.0.0 '
                                     f'-host-port {port} -container-ip 172.18.0.3 -container-port 8443 -use-listen-fd\' >/dev/null 2>&1 & sleep 0.3')
        self.write()
        self.once()
        said = (self.state / 'sf0.state').read_text().splitlines()
        self.assertIn('uf\t8446', said)
        self.assertIn('uu\t8445', said)
        self.assertNotIn('uu\t8447', said)
        self.assertNotIn('uf\t8445', said)


class Guard(unittest.TestCase):
    """The relay-removal guard: the allocations in place for a locked host's pair with the controller."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        for name in ('nas', 'pi', 'relay1', 'relay2', 'relay3'):
            self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port) VALUES (:h, :h, 22)", {'h': name})
        self.key = sfnet.pair_key('nas', NAME)
        self.allocs = [{'pair': self.key, 'relay': 'relay1', 'port': 44000, 'caller': NAME, 'callee': 'nas', 'gen': 1},
                       {'pair': self.key, 'relay': 'relay2', 'port': 44000, 'caller': NAME, 'callee': 'nas', 'gen': 1}]
        self.net = {'range': '10.203.0.0/20', 'port': 51903, 'topology': 'mesh', 'controller': NAME, 'relay': {'measure': True},
                    'members': [member(NAME, 1, endpoint=None), member('nas', 2), member('pi', 3),
                                member('relay1', 4, relay=True, domain='office'), member('relay2', 5, relay=True, domain='home'),
                                member('relay3', 6, relay=True, domain='home')],
                    'allocations': self.allocs}
        alerts.set_setting(self.conn, 'sfnet', self.net, 'test')
        hostpaths.set_require_sfnet(self.conn, 'nas', True)

    def test_proven_paths_count_the_allocations_in_place(self):
        net = sfnetwork.load(self.conn)
        self.assertEqual((lockdown.ways(net, 'nas'), lockdown.proven(net, 'nas')), (3, 3))
        self.assertEqual(lockdown.proven({**net, 'allocations': self.allocs[:1]}, 'nas'), 2)
        self.assertEqual(lockdown.proven({**net, 'relay': {'measure': False}}, 'nas'), 1, 'not relaying: the direct path alone')
        off = {**net, 'members': [dict(m, relay=False) if m['host'] == 'relay2' else m for m in net['members']]}
        self.assertEqual(lockdown.proven(off, 'nas'), 2, 'an allocation on a member without the relay role carries nothing')

    def test_a_relay_role_is_not_taken_below_two_proven_paths(self):
        # relay3 carries nothing for nas: its role goes (and the ways that may carry nas stay at three)
        sfnetwork.set_relay(self.conn, 'relay3', 'gabe', relay=False)
        sfnetwork.set_relay(self.conn, 'relay1', 'gabe', relay=False)          # 3 proven to 2: still two
        with self.assertRaises(sfnet.NetworkError) as e:
            sfnetwork.set_relay(self.conn, 'relay2', 'gabe', relay=False)
        self.assertIn('nas would have 1 way in', str(e.exception))

    def test_an_allocation_is_not_taken_below_two_proven_paths(self):
        net = sfnetwork.load(self.conn)
        lockdown.guard(self.conn, net, {**net, 'allocations': self.allocs[:1]}, 'x')         # 3 to 2
        two = {**net, 'allocations': self.allocs[:1]}
        with self.assertRaises(lockdown.LockdownError) as e:
            lockdown.guard(self.conn, two, {**two, 'allocations': []}, 'dropping the allocation')
        self.assertIn('nas would have 1 proven path with the controller (it has 2)', str(e.exception))
        lockdown.acknowledge(self.conn, 'nas', 'single_path', lockdown.ACKS['single_path'].format(host='nas'), 'gabe')
        lockdown.guard(self.conn, two, {**two, 'allocations': []}, 'with one path acknowledged')

    def test_the_plan_keeps_what_a_locked_host_rests_on_and_drops_the_rest(self):
        net = sfnetwork.load(self.conn)
        other = {'pair': sfnet.pair_key('pi', NAME), 'relay': 'relay1', 'port': 44001, 'caller': NAME, 'callee': 'pi', 'gen': 1}
        had = self.allocs + [other]
        # choose() ranks neither relay for nas now: one of them is kept, enough for two proven paths; pi's is dropped as staged
        want, kept = lockdown.keep_for_locked(self.conn, net, had, [])
        self.assertEqual(kept, [{'host': 'nas', 'relay': 'relay1', 'port': 44000}])
        self.assertEqual(want, [self.allocs[0]])
        # with a new relay for nas staged in its place, nothing is kept
        new = [{'pair': self.key, 'relay': 'relay3', 'port': 44000, 'caller': NAME, 'callee': 'nas', 'gen': 1}]
        self.assertEqual(lockdown.keep_for_locked(self.conn, net, had, new), (new, []))
        # a port another allocation took on that relay is not taken twice
        clash = [{'pair': sfnet.pair_key('pi', NAME), 'relay': 'relay1', 'port': 44000, 'caller': NAME, 'callee': 'pi', 'gen': 1}]
        want, kept = lockdown.keep_for_locked(self.conn, net, had, clash)
        self.assertEqual(kept, [{'host': 'nas', 'relay': 'relay2', 'port': 44000}])
        hostpaths.set_require_sfnet(self.conn, 'nas', False)
        self.assertEqual(lockdown.keep_for_locked(self.conn, net, had, []), ([], []), 'nothing is kept with no host locked')

    def test_the_network_plan_stages_the_kept_allocation(self):
        with mock.patch.object(sfnetwork, '_staged', lambda network, ring, choice: ([], [])), \
                mock.patch.object(sfnetwork, '_choose', lambda conn, network, now: ({'nodes': {}}, {}, {}, None, {}, {})), \
                mock.patch.object(sfnetwork, 'observe', lambda conn, actor='reading': []):
            staged, kept = [], []
            sfnetwork.tasks(self.conn, staged_out=staged, kept_out=kept)
        self.assertEqual([x['relay'] for x in staged], ['relay1'])
        self.assertEqual(kept, [{'host': 'nas', 'relay': 'relay1', 'port': 44000}])

    def test_a_plan_that_stops_a_relay_a_locked_host_rests_on_is_refused_at_deploy(self):
        net = sfnetwork.load(self.conn)
        alerts.set_setting(self.conn, 'sfnet', {**net, 'allocations': self.allocs[:1]}, 'test')
        plan = {'tasks': [{'type': 'sfnet-relay', 'host': 'relay1', 'params': {'state': 'absent', 'rollback': '10'}}]}
        self.assertIn('stopping the relay on relay1 is refused', lockdown.relay_refusals(self.conn, plan)[0])
        with self.assertRaisesRegex(ValueError, 'cannot be deployed now'):
            for fn in changes.DEPLOY_CHECKS:
                fn(self.conn, plan, 'apply')
        self.assertEqual(lockdown.relay_refusals(self.conn, {'tasks': [{'type': 'sfnet-relay', 'host': 'relay3', 'params': {'state': 'absent'}}]}), [])
        self.assertEqual(lockdown.relay_refusals(self.conn, {'tasks': [{'type': 'sfnet-relay', 'host': 'relay1', 'params': {'state': 'present'}}]}), [])


if __name__ == '__main__':
    unittest.main()
