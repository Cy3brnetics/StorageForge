"""The edge controller's own page is not on the internet by default, wherever it runs: the address the deploy publishes it on in each
placement; a public address (or every address of a host that has a public one) refused by the wizard and a crit in the plan's check
unless a person says it is meant, and then a warning and a standing finding on both sides; the guard of its port on an exit's host,
with the kernel's nft in a network namespace of the test's own; the private page for remote devices of its admins only (the exit's
stream conf, its client firewall, the controller's link); this controller as a device of an exit, made by the edge controller's
command line; and its requests sent over that way in, through a byte relay that stands in for the exit and the edge network, with the
certificate still checked against its pin. Nothing here runs install.sh, docker, SSH or a firewall on this machine."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import datetime
import hashlib
import http.server
import io
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import test_edge_deploy as td
import yaml
from test_edge_devices import DeviceCase, device_key

from storageforge_edge import admin, authelia, cli, keys, compile_nginx as cn, composefiles, edgedevices, edgenet, link, monitor, publish
from storageforge_index import changes, edgeconnection as ec, edgedeploy as ed, steps_edgectl, steps_infra

NFT = shutil.which('nft') and shutil.which('unshare') and subprocess.run(['unshare', '-rn', 'nft', 'list', 'ruleset'], capture_output=True).returncode == 0
MORE_HOSTS = {
    # an exit at home: a public address on one interface, the LAN on the other; and the host this controller runs on, on that LAN
    'homeexit': ('Debian GNU/Linux 13 (trixie)', [td.nic('eth0', '81.169.145.11'), td.nic('eth1', '192.168.1.20')], [], True, False),
    'ctlbox': ('Debian GNU/Linux 13 (trixie)', [td.nic('eth0', '192.168.1.30')], [], True, False),
}


class Case(td.Base):
    def setUp(self):
        p = mock.patch.dict(td.HOSTS, MORE_HOSTS)
        p.start()
        self.addCleanup(p.stop)
        super().setUp()

    def ctl(self, host, **more):
        return {'host': host, 'domain': 'edge.example.net', 'port': 8470, **more}

    def made(self, placement, ctl, exits=None, sites=()):
        a = self.answers(placement=placement, controller=ctl, exits=exits if exits is not None else [{'host': 'exit1'}],
                         sites=list(sites), resource=None)
        return ed.plan_tasks(self.conn, a)


class DefaultBind(Case):
    def test_each_placement_publishes_the_page_on_a_lan_address_or_loopback_never_everywhere(self):
        # on an exit with a LAN address, this controller on that LAN: there, reached directly; the port guarded on that host
        m = self.made('exit', self.ctl('homeexit', main_host='ctlbox'), exits=[{'host': 'homeexit'}])
        c = m['answers']['controller']
        self.assertEqual((c['bind'], c['admin'], c['admin_url'], c['guard']), ('192.168.1.20', 'direct', 'https://192.168.1.20:8470', '192.168.1.0/24'))
        self.assertEqual([n for n, _ in m['plans']], ['Edge: set up'], 'no tunnel: this controller reaches it on the LAN')
        # on an exit with a public address only: on 127.0.0.1 there, and this controller is a device of that exit
        c = self.made('exit', self.ctl('exit1', main_host='nas'))['answers']['controller']
        self.assertEqual((c['bind'], c['admin'], c['admin_url']), ('127.0.0.1', 'edge', None))
        # on a site host, and beside this controller: the host's LAN address, reached there
        c = self.made('site', self.ctl('nas', main_host='ctlbox'))['answers']['controller']
        self.assertEqual((c['bind'], c['admin'], c['admin_url'], c['guard']), ('192.168.1.10', 'direct', 'https://192.168.1.10:8470', ''))
        c = self.made('beside', self.ctl('ctlbox', main_host='ctlbox'))['answers']['controller']
        self.assertEqual((c['bind'], c['admin'], c['admin_url']), ('192.168.1.30', 'direct', 'https://192.168.1.30:8470'))
        # with no host named for this controller, a LAN address is taken as reachable (the LAN it manages)
        self.assertEqual(self.made('site', self.ctl('nas'))['answers']['controller']['admin'], 'direct')
        cand = {x['host']: x for x in ed.candidates(self.conn)['controller']}
        self.assertEqual((cand['exit1']['bind'], cand['nas']['bind'], cand['homeexit']['bind']), ('127.0.0.1', '192.168.1.10', '192.168.1.20'))

    def test_the_way_in_that_cannot_work_is_refused_with_why(self):
        for placement, ctl, why in (('exit', self.ctl('exit1'), 'say which host this controller runs on'),
                                    ('site', self.ctl('exit1', main_host='nas'), None),
                                    ('beside', self.ctl('exit1', main_host='exit1'), 'publish the page on that host'),
                                    ('site', self.ctl('nas', main_host='ctlbox', admin='edge'), 'no exit runs there'),
                                    ('site', self.ctl('nas', bind='127.0.0.1', main_host='ctlbox'), 'no exit runs there')):
            if why is None:
                continue
            with self.assertRaises(ed.DeployError, msg=ctl) as cm:
                self.made(placement, ctl, exits=[{'host': 'exit1'}] if ctl['host'] == 'exit1' else [{'host': 'exit2'}])
            self.assertIn(why, str(cm.exception))

    def test_the_step_writes_the_bind_it_is_given_and_its_form_defaults_to_loopback(self):
        m = self.made('site', self.ctl('nas', main_host='ctlbox'))
        t = next(t for t in m['tasks'] if t['type'] == 'edge-controller')
        compose = yaml.safe_load(base64.b64decode(steps_edgectl._ctl_args(self.conn, t)[0]))
        self.assertEqual(compose['services']['proxy']['ports'], ['192.168.1.10:8470:8443'])
        self.assertEqual(compose['services']['edge']['environment']['STORAGEFORGE_EDGE_MGMT_PUBLIC'], '')
        field = next(f for f in changes.TYPES['edge-controller']['fields'] if f['name'] == 'bind')
        self.assertEqual(field['default'], '127.0.0.1')
        self.assertNotIn('0.0.0.0', field.get('placeholder') or '')
        ref = yaml.safe_load((td.ROOT / 'docker-compose.edge.yml').read_text())
        self.assertIn('127.0.0.1', str(ref['services']['proxy']['ports']), 'the compose file of a hand install publishes on loopback by default')


class Public(Case):
    def check_of(self, host, **params):
        p = {'domain': 'edge.example.net', 'bind': '0.0.0.0', 'port': '8470', 'url': 'https://edge.example.net:8470', 'wg_port': '', 'nodes': '',
             'state': 'present', **params}
        pid = changes.stage(self.conn, 'by hand', [{'type': 'edge-controller', 'host': host, 'params': p}], 'gabe')
        chk = changes.check(self.conn, changes.get_plan(self.conn, pid))
        return [(i['level'], i['text']) for t in chk['tasks'] for i in t['items'] if i['level'] in ('crit', 'warn')]

    def test_a_public_page_is_refused_without_the_option(self):
        for bind in ('0.0.0.0', td.PUBLIC, '::'):
            with self.assertRaises(ed.DeployError, msg=bind) as cm:
                self.made('exit', self.ctl('exit1', bind=bind, main_host='nas'))
            self.assertIn('would be on the internet', str(cm.exception))
        ec.ensure_key(self.db, self.conn)
        crit = [t for lv, t in self.check_of('exit1') if lv == 'crit']
        self.assertTrue(any('would be on the internet' in t and td.PUBLIC in t for t in crit), crit)
        self.assertTrue(any('would be on the internet' in t for lv, t in self.check_of('exit1', bind=td.PUBLIC) if lv == 'crit'))
        # every address of a host with no public one is not the internet; one whose network was never read cannot be ruled out
        self.assertFalse([t for lv, t in self.check_of('nas') if 'internet' in t])
        hid = self.conn.scalar('SELECT host_id FROM hosts WHERE hostname = :n', {'n': 'nas'})
        self.conn.execute('DELETE FROM host_network WHERE host_id = :h', {'h': hid})
        self.assertTrue(any('has not been read' in t for lv, t in self.check_of('nas') if lv == 'crit'))

    def test_with_the_option_a_warning_on_both_sides_and_a_standing_finding(self):
        ec.ensure_key(self.db, self.conn)
        warn = self.check_of('exit1', public_ok=True)
        self.assertFalse([t for lv, t in warn if lv == 'crit' and 'internet' in t], warn)
        self.assertTrue(any(lv == 'warn' and 'edge-mgmt-public' in t for lv, t in warn), warn)
        got = ed.stage(self.conn, self.answers(controller=self.ctl('exit1', bind='0.0.0.0', public_ok=True, main_host='nas')), 'gabe', db=self.db)
        notes = ' '.join(got['notes'])
        self.assertIn('on the internet, as you chose', notes)
        t = next(t for t in changes.get_plan(self.conn, got['plan_id'])['tasks'] if t['type'] == 'edge-controller')
        self.assertEqual((t['params']['guard'], t['params']['admin']), ('', 'direct'), 'meant for anyone: no guard, and reached there')
        compose = yaml.safe_load(base64.b64decode(steps_edgectl._ctl_args(self.conn, t)[0]))
        self.assertEqual(compose['services']['edge']['environment']['STORAGEFORGE_EDGE_MGMT_PUBLIC'], '1')
        # this controller's finding, from what the deploy chose
        f = [x for x in ec.findings(self.conn) if x['code'] == 'edge-mgmt-public']
        self.assertEqual([(x['level'], x['ref']) for x in f], [('warn', 'page')])
        # the edge controller's own, from its environment, which this controller maps to the same finding, once
        with mock.patch.dict(os.environ, {'STORAGEFORGE_EDGE_MGMT_PUBLIC': '1', 'STORAGEFORGE_EDGE_PUBLISHED': '0.0.0.0:8470'}):
            e = td.Edge()
            self.addCleanup(e.close)
            with e.ctl.connect() as c:
                alerts = [a for a in monitor.evaluate(c) if a['kind'] == 'mgmt-public']
        self.assertEqual([(a['level'], a['subject']) for a in alerts], [('warn', 'page')])
        self.assertIn('edge-admin.edge.internal', alerts[0]['text'])
        ec.alerts.set_setting(self.conn, ec.STATUS_KEY, {'ok': True, 'at': 1, 'data': {'alerts': alerts}}, 'test')
        self.assertEqual(len([x for x in ec.findings(self.conn) if x['code'] == 'edge-mgmt-public']), 1)
        with mock.patch.dict(os.environ, {'STORAGEFORGE_EDGE_MGMT_PUBLIC': ''}):
            with e.ctl.connect() as c:
                self.assertFalse([a for a in monitor.evaluate(c) if a['kind'] == 'mgmt-public'])


class GuardRules(unittest.TestCase):
    def test_the_networks_it_stays_open_to(self):
        nets = ['192.168.1.20/24', '10.0.0.5/16', '81.169.145.11/24']
        self.assertEqual(composefiles.ui_guard_nets('192.168.1.20', nets), ['192.168.1.0/24'])
        self.assertEqual(composefiles.ui_guard_nets('127.0.0.1', nets), ['127.0.0.0/8', '::1/128'])
        self.assertEqual(composefiles.ui_guard_nets('0.0.0.0', nets), ['10.0.0.0/16', '192.168.1.0/24'], 'never the public network')
        with self.assertRaisesRegex(ValueError, 'everyone'):
            composefiles.ui_guard_ruleset(8470, ['0.0.0.0/0'])
        text = composefiles.ui_guard_ruleset(8470, ['192.168.1.0/24', '::1/128'])
        self.assertIn('priority -150', text)
        self.assertIn('fib daddr type local', text)
        self.assertNotRegex(text, r'dport (22|8006)\b')


@unittest.skipUnless(NFT and shutil.which('bash') and shutil.which('nsenter'), 'needs bash, unshare -rn, nsenter and nft')
class GuardOnAHost(unittest.TestCase):
    """The guard with the kernel's nft, in network namespaces of the test's own: a listener on the page's port, reached from a
    network it names and refused from one it does not; loaded by storageforge-fwrules, found again, and taken off."""

    HARNESS = ('set -u\nok() { echo "ok: $*"; }; conflict() { echo "conflict: $*"; PROBLEMS=$((PROBLEMS + 1)); }; info() { :; }; missing() { echo "missing: $*"; }\n'
               'act() { if ((APPLY)); then echo "doing: $*"; return 0; else echo "would: $*"; return 1; fi; }\nPROBLEMS=0\n'
               'fw_tool() { FW=$FAKE/fwrules; }\nfw_need_nft() { command -v nft >/dev/null; }\n')

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.fake = self.d / 'fake'
        self.fake.mkdir()
        (self.fake / 'fwrules').write_text(steps_infra.FWRULES)
        (self.fake / 'fwrules').chmod(0o755)
        (self.fake / 'ctl').write_text('#!/bin/sh\n[ "$1 $2" = "net ranges" ] && echo "10.77.0.0/24,172.29.160.0/20"\n')
        (self.fake / 'ctl').chmod(0o755)
        self.env = {**os.environ, 'FAKE': str(self.fake), 'SF_FW_DIR': str(self.fake / 'fw')}

    def ns(self, script: str) -> subprocess.CompletedProcess:
        """script in a namespace with a second one beside it (10.9.0.2 on a veth, its peer 10.9.0.1 here): $IN runs a command there."""
        head = ('set -u\nip link set lo up\nunshare -n sleep 60 & pid=$!\nsleep 0.3\n'
                'ip link add v0 type veth peer name v1\nip link set v1 netns $pid\nip addr add 10.9.0.1/24 dev v0\nip link set v0 up\n'
                'IN="nsenter -t $pid -n --preserve-credentials"\n'
                '$IN sh -c "ip link set lo up; ip addr add 10.9.0.2/24 dev v1; ip link set v1 up"\n'
                'python3 -c \'import socket,time;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("10.9.0.1",8470));'
                's.listen(8);time.sleep(50)\' & sleep 0.4\n'
                'reach() { $IN python3 -c \'import socket\ntry:\n socket.create_connection(("10.9.0.1",8470),timeout=1.5);print("REACHED")\n'
                'except OSError:\n print("REFUSED")\'; }\n')
        return subprocess.run(['unshare', '-rn', 'bash', '-c', head + script + '\nrc=$?\necho ===; nft list ruleset; kill $(jobs -p) 2>/dev/null; exit $rc'],
                              capture_output=True, text=True, timeout=90, env=self.env)

    def call(self, nets, apply=True):
        g64 = base64.b64encode(composefiles.ui_guard_ruleset(8470, nets).encode()).decode() if nets else ''
        return (self.HARNESS + f'APPLY={int(apply)}\n' + steps_edgectl.BASH + f'\nedge_ui_guard 8470 \'{g64}\' "$FAKE/ctl"\n')

    def test_nft_takes_it_and_it_refuses_all_but_the_networks_it_names(self):
        p = self.ns(f'nft -c -f - <<"EOF"\n{composefiles.ui_guard_ruleset(8470, ["192.168.1.0/24"])}EOF\necho CHECKED\nreach\n'
                    + self.call(['192.168.1.0/24']) + 'reach\n' + self.call(['192.168.1.0/24']) + self.call(['10.9.0.0/24']) + 'reach\n')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        out, loaded = p.stdout.split('===')
        self.assertIn('CHECKED', out)
        self.assertEqual([w for w in out.split() if w in ('REACHED', 'REFUSED')], ['REACHED', 'REFUSED', 'REACHED'],
                         'open before, refused from a network it does not name, reached from one it does')
        self.assertIn('ok: tcp 8470 on this host is open to the network it is published on only', out.split('REFUSED')[1])
        self.assertIn('table inet storageforge_edge_ui', loaded)
        self.assertIn('10.77.0.0/24', loaded, 'the edge network and the remote devices, added on the host')
        self.assertIn('172.29.160.0/20', loaded)
        self.assertTrue((self.fake / 'fw' / 'edgeui.nft').exists(), 'kept for the boot reload')

    def test_a_report_changes_nothing_and_absent_takes_it_off(self):
        p = self.ns(self.call(['192.168.1.0/24'], apply=False) + 'reach\n' + self.call(['192.168.1.0/24']) + 'reach\n'
                    + self.HARNESS + 'APPLY=1\n' + steps_edgectl.BASH + '\nedge_ui_guard_off\nreach\n')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        out, loaded = p.stdout.split('===')
        self.assertIn('would: refuse tcp 8470', out)
        self.assertEqual([w for w in out.split() if w in ('REACHED', 'REFUSED')], ['REACHED', 'REFUSED', 'REACHED'])
        self.assertNotIn('storageforge_edge_ui', loaded)

    def test_the_writer_refuses_a_file_that_touches_another_table(self):
        bad = composefiles.ui_guard_ruleset(8470, ['192.168.1.0/24']) + 'table inet filter { chain input { type filter hook input priority 0; policy drop; } }\n'
        (self.d / 'bad.nft').write_text(bad)
        (self.d / 'flush.nft').write_text('flush ruleset\n' + composefiles.ui_guard_ruleset(8470, ['192.168.1.0/24']))
        p = self.ns(f'"$FAKE/fwrules" edgeui-set {self.d}/bad.nft; echo "rc=$?"; "$FAKE/fwrules" edgeui-set {self.d}/flush.nft; echo "rc=$?"')
        self.assertEqual(p.stdout.count('rc=1'), 2, p.stdout + p.stderr)
        self.assertIn('touches more than its own table', p.stderr)
        self.assertNotIn('table inet', p.stdout.split('===')[1])


class PrivatePage(DeviceCase):
    """edge-admin.edge.internal: for the devices of people with an admin, operator or viewer role, on an exit's client network."""

    def setUp(self):
        super().setUp()
        authelia.add_user(self.e.ctl.authelia_dir, 'alice', 'correct horse battery staple', ['edge-admins'])
        authelia.add_user(self.e.ctl.authelia_dir, 'olga', 'correct horse battery staple', ['edge-operators'])
        authelia.add_user(self.e.ctl.authelia_dir, 'bob', 'correct horse battery staple', ['family'])
        self.alice, self.olga, self.bob = (self.address_of(self.add(n, owner=o)) for n, o in
                                           (('alice-phone', 'alice'), ('olga-laptop', 'olga'), ('bob-phone', 'bob')))

    def address_of(self, done):
        return re.search(r'^Address = ([0-9.]+)/32$', done['shown_once']['device']['conf'], re.M)[1]

    def page(self, node='exit1'):
        f = self.exit_files(node).get('exit/stream/_admin.conf')
        return f['content'] if f else None

    def test_off_until_the_operator_turns_it_on_then_for_staff_devices_only(self):
        self.assertIsNone(self.page(), 'off by default: no device reaches the page')
        self.assertNotIn(edgedevices.private_name(edgedevices.ADMIN), json.dumps(self.clients()))
        self.plan('admin-page-set', on=True)
        conf = self.page()
        self.assertIn(f'{self.alice}/32 1;', conf)
        self.assertIn(f'{self.olga}/32 1;', conf)
        self.assertNotIn(f'{self.bob}/32', conf, 'a device of someone with no role on the edge controller is refused')
        self.assertIn('default sfe_closed;', conf)
        self.assertIn('listen 172.', conf)
        self.assertIn(':8443;', conf)
        names = self.clients()
        self.assertIn('edge-admin.edge.internal', json.dumps(names))
        fw = json.loads(self.exit_files()['exit/firewall.json']['content'])
        self.assertIn('controller_page', fw, 'the exit lets its page out to the controller (none here: no link in this test)')
        with self.e.ctl.connect() as conn:
            net = edgenet.load(conn)
            exit1 = next(m['address'] for m in net['members'] if m['host'] == 'exit1')
            self.assertEqual(publish.page_exits(conn, net), [exit1], 'the controller\'s link takes the page from that exit only')
        self.assertEqual(link.parse_link(link.link_text([exit1])), {'port': 8443, 'from': [exit1]})
        self.assertIsNone(self.page('exit2'), 'an exit with no devices serves no page')
        # a person taken off the sign-in service takes their device's way in with them at the next publish
        authelia.remove_user(self.e.ctl.authelia_dir, 'olga')
        self.plan('device-revoke', name='bob-phone')
        self.assertNotIn(f'{self.olga}/32', self.page())
        self.plan('admin-page-set', on=False)
        self.assertIsNone(self.page())
        self.assertIn(('authelia:alice', 'admin-page-set', 'ok'), self.e.audit())

    def test_no_resource_takes_its_name_or_port(self):
        self.refused('resource-add', 'edge-admin', name='edge-admin', domain='x.example.org')
        self.refused('resource-add', '8443', name='nas', audience='private', protocol='tcp', port=8443)

    def test_the_link_passes_the_page_on_from_the_listed_exits_only(self):
        s = {'node': 'ctl', 'iface': 'sfedge', 'address': '10.77.0.1', 'port': 51820, 'peers': [('exit1', '203.0.113.7', 51820)],
             'api': ('10.77.0.1', 8471), 'page': {'port': 8443, 'from': ['10.77.0.2']}}
        rules = link.nft_ruleset(s, ('172.20.0.2', 8471), (), ('172.20.0.3', 8443))
        self.assertIn('ip saddr { 10.77.0.2 } ip daddr 10.77.0.1 tcp dport 8443 counter accept', rules)
        self.assertIn('ip daddr 172.20.0.3 tcp dport 8443 counter accept', rules)
        conf = link.nginx_conf(s, ('172.20.0.2', 8471), '/run/x', page_up=('172.20.0.3', 8443))
        self.assertIn('listen 10.77.0.1:8443;', conf)
        self.assertIn('proxy_pass 172.20.0.3:8443;', conf)
        none = link.nft_ruleset({**s, 'page': None}, ('172.20.0.2', 8471), (), ('172.20.0.3', 8443))
        self.assertNotIn('8443', none)
        self.assertIsNone(link.parse_link(link.link_text([])))
        self.assertIsNone(link.parse_link('{"version": 1, "page": {"port": 22, "from": ["10.77.0.2"]}}'))

    def test_the_stream_conf_closes_everything_without_the_controller(self):
        client = {'iface': 'sfc-0', 'address': '172.29.160.1', 'range': '172.29.160.0/24'}
        conf = cn.admin_conf(client, ['172.29.160.2', '10.0.0.9'], None)
        self.assertIn('172.29.160.2/32 1;', conf)
        self.assertNotIn('10.0.0.9', conf, 'an address off the client network is never let through')
        self.assertNotIn('upstream', conf)


class AdminDevice(DeviceCase):
    """This controller as a device of an exit (the edge-admin-device step runs this on the edge controller's host)."""

    def edge_cli(self, *argv, stdin=''):
        out, err = io.StringIO(), io.StringIO()
        old = os.sys.stdin
        os.sys.stdin = io.StringIO(stdin)
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = cli.main(['--data', str(self.e.root / 'ctl'), *argv])
        finally:
            os.sys.stdin = old
        return code, out.getvalue(), err.getvalue()

    def test_a_trusted_admin_client_gets_a_device_that_reaches_the_page_only(self):
        pub, psk = device_key(), base64.b64encode(os.urandom(32)).decode()
        code, out, err = self.edge_cli('admin', 'client-device', 'main', '--exit', 'exit1', '--public-key', pub, '--psk-file', '-', '--wait', '0', stdin=psk + '\n')
        self.assertNotEqual(code, 0, 'not a trusted admin client yet')
        with self.e.ctl.connect() as c:
            admin.trust(self.e.ctl, c, 'main', keys.generate(self.e.root / 'main').public, 'cli')
        code, out, err = self.edge_cli('admin', 'client-device', 'main', '--exit', 'exit1', '--public-key', pub, '--psk-file', '-', '--wait', '0', stdin=psk + '\n')
        self.assertEqual(code, 0, out + err)
        m = steps_edgectl.DEV_PIN.search(out)
        self.assertTrue(m, out)
        self.assertNotIn(psk, out + err, 'the preshared key is never printed')
        client, exit_, address, exit_address, port, endpoint, exit_public = m.groups()
        self.assertEqual((client, exit_, port, endpoint), ('main', 'exit1', '8443', '203.0.113.7:' + endpoint.rsplit(':', 1)[1]))
        conf = self.page()
        self.assertIn(f'{address}/32 1;', conf, 'the page is served for it, though not turned on for people')
        self.assertEqual(conf.count('/32 1;'), 1)
        self.assertNotIn(psk, self.dump(), 'the preshared key is sealed to the exit')
        # the same key again keeps the device; trust taken away takes it out
        code, out2, _ = self.edge_cli('admin', 'client-device', 'main', '--exit', 'exit1', '--public-key', pub, '--psk-file', '-', '--wait', '0', stdin=psk + '\n')
        self.assertEqual(steps_edgectl.DEV_PIN.search(out2)[3], address)
        self.assertEqual(self.edge_cli('admin', 'remove', 'main')[0], 0)
        self.assertIsNone(self.page())

    def page(self, node='exit1'):
        f = self.exit_files(node).get('exit/stream/_admin.conf')
        return f['content'] if f else None


class _Proxy(http.server.BaseHTTPRequestHandler):
    """The edge controller's proxy, as far as this controller's requests go: TLS with its own certificate, the app behind it."""
    edge = None

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
        r = self.edge.client.post(self.path, data=body, headers={'Content-Type': 'application/json'})
        raw = r.get_data()
        self.send_response(r.status_code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *a):
        pass


def _relay(listen: socket.socket, to: tuple[str, int], seen: list):
    """Bytes only, as the exit's stream and the link pass them on: TLS stays end to end."""
    def pipe(a, b):
        try:
            while True:
                data = a.recv(65536)
                if not data:
                    break
                b.sendall(data)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    while True:
        try:
            c, _ = listen.accept()
        except OSError:
            return
        seen.append(1)
        u = socket.create_connection(to)
        threading.Thread(target=pipe, args=(c, u), daemon=True).start()
        threading.Thread(target=pipe, args=(u, c), daemon=True).start()


class WayIn(td.Base):
    """This controller's requests over the edge network: to the exit's client address, passed on as bytes, the pin checked."""

    def setUp(self):
        super().setUp()
        self.e = td.Edge()
        self.addCleanup(self.e.close)
        public = ec.ensure_key(self.db, self.conn)
        with self.e.ctl.connect() as c:
            admin.trust(self.e.ctl, c, 'main', public, 'cli')
        self.cert, self.key = _certificate(self.tmp)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cert, self.key)
        _Proxy.edge = self.e
        self.srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Proxy)
        self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        self.srv.handle_error = lambda *a: None          # a handshake that only reads the certificate closes early
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.relay = socket.socket()
        self.relay.bind(('127.0.0.1', 0))
        self.relay.listen(8)
        self.addCleanup(self.relay.close)
        self.relayed = []
        threading.Thread(target=_relay, args=(self.relay, self.srv.server_address, self.relayed), daemon=True).start()
        der = ssl.PEM_cert_to_DER_cert(Path(self.cert).read_text())
        self.sha = hashlib.sha256(der).hexdigest()

    def test_the_requests_go_over_the_way_in_signed_and_pinned(self):
        # the address it was published on is not reachable from here (a documentation address): only the way in is
        ec.pin_deployed(self.conn, 'https://192.0.2.1:8470', self.e.ctl.fingerprint, self.sha, 'system', host='exit1')
        port = self.relay.getsockname()[1]
        out = 'EDGE-ADMIN-DEVICE client=main exit=exit1 address=172.29.160.2 exit_address=127.0.0.1 port=%d endpoint=203.0.113.7:53312 exit_public=%s\n' \
              % (port, 'E' * 43 + '=')
        steps_edgectl._on_device_output(self.db, 'exit1', [], out)
        row = ec.get(self.conn)
        self.assertEqual((row['admin_url'], row['admin_via']), (f'https://127.0.0.1:{port}', 'exit1'))
        self.assertEqual(ec.device(self.conn)['address'], '172.29.160.2')
        st = ec.refresh(self.db, self.conn)
        self.assertIn('nodes', st)
        self.assertTrue(self.relayed, 'through the relay, not the published address')
        # another certificate at the way in gets nothing
        row['tls_sha256'] = 'f' * 64
        ec._save(self.conn, row, 'test')
        with self.assertRaises(ec.CertificateChanged):
            ec.https_send(row, '/api/v1/admin/status', {})
        # a deploy that reaches it directly again drops the way in
        ec.pin_deployed(self.conn, 'https://192.168.1.20:8470', self.e.ctl.fingerprint, self.sha, 'system', host='exit1', direct=True)
        self.assertNotIn('admin_url', ec.get(self.conn))
        # the link's tasks for its host: the address, the exit's client address, the endpoint and the key, nothing secret
        self.assertEqual(steps_edgectl._link_args(self.conn, {'params': {'state': 'present'}})[:3], ['172.29.160.2', '127.0.0.1', '203.0.113.7:53312'])


def _certificate(folder: Path) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec as ecc
    from cryptography.x509.oid import NameOID
    k = ecc.generate_private_key(ecc.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'edge.example.net')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(1) \
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=2)).sign(k, hashes.SHA256())
    c, kk = folder / 'tls.crt', folder / 'tls.key'
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kk.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(c), str(kk)


if __name__ == '__main__':
    unittest.main()
