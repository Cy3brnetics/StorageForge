"""Management gateways and ros-service-from (mgmtgw.py, netdevice.service_from; docs/superpowers/specs/2026-12-12-ring-relay-lockdown-design.md,
Phase 8): a management subnet carried on the controller's and the access hubs' peer of its active gateway alone, the gateway's forward
rules (the controller and the operator devices to the administration ports, and nothing else) with their masquerade, the way back
that shuts the subnets off, what a subnet must be, the pair and its failover, the lockdown guard, each BMC's checklist verified with
exposure, the inventory rows, the routes, and the /ip service change on a RouterOS device.

The arithmetic and the nft text first, then nft itself in a user namespace (check mode, a loaded table read back for exposure, and
the sfnet-rules step's gwguard way back), then the index and the routes.
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
from storageforge_index import (accessrules as ar, changes, cryptoinventory, firewall, lockdown, mgmtgw, netdevice, permissions, rostranspiler,
                                server, sfnet, sfnetwork, steps_infra, steps_sfnetrules, users, vault)
from signin import confirm, sign_in
from test_sfnet import key

try:
    from test_fwrules_v2 import STUBS, fwrules_text
    from test_sfnetdevices import NS_OK, device
    from test_wave_net import Namespace
except ImportError:      # run as tests.test_x from the project folder
    from tests.test_fwrules_v2 import STUBS, fwrules_text
    from tests.test_sfnetdevices import NS_OK, device
    from tests.test_wave_net import Namespace

PW = 'correct horse battery staple 9'
VAULT_SECRET = 'v' * 48
SUBNET = '192.168.88.0/24'


def network(topology='mesh', devices=None, active='pve', gateways=('pve', 'nas')):
    members = [{'host': h, 'address': f'10.203.0.{i}', 'public_key': key(i), 'next_public_key': None, 'endpoint': f'192.168.1.{i}', 'hub': h.startswith('hub'),
                'state': 'active', 'rotation': None} for i, h in enumerate(('hub-a', 'hub-b', 'pve', 'nas', 'db'), 1)]
    rec = {'subnet': SUBNET, 'name': 'switches', 'gateways': list(gateways), 'active': active, 'lan': {'pve': '192.168.88.3', 'nas': '192.168.88.4'},
           'tcp': None, 'udp': None, 'bmcs': []}
    return {'range': '10.203.0.0/20', 'port': 51903, 'topology': topology, 'controller': 'hub-a', 'members': members,
            'devices': [device()] if devices is None else devices, 'mgmt': [rec]}


def allowed(net, host, of):
    return next(p for p in sfnet.desired_peers(net, host) if p['host'] == of)['allowed']


class Arithmetic(unittest.TestCase):
    def test_the_subnet_rides_on_the_active_gateways_peer_of_the_controller_and_the_hubs_only(self):
        n = network()
        self.assertIn(SUBNET, allowed(n, 'hub-a', 'pve'), 'the controller\'s member routes the subnet to the gateway')
        self.assertIn(SUBNET, allowed(n, 'hub-b', 'pve'), 'an access hub forwards its operator devices there')
        self.assertNotIn(SUBNET, allowed(n, 'hub-a', 'nas'), 'the standby carries nothing until a failover')
        for host in ('nas', 'db'):
            self.assertNotIn(SUBNET, allowed(n, host, 'pve'), f'{host} is no route taker: its own LAN keeps its route')
        n['mgmt'][0]['active'] = 'nas'
        self.assertIn(SUBNET, allowed(n, 'hub-a', 'nas'))
        self.assertNotIn(SUBNET, allowed(n, 'hub-a', 'pve'))

    def test_a_gateway_that_is_no_active_member_carries_nothing(self):
        n = network()
        n['members'][2]['state'] = 'pending'
        self.assertEqual([r['carried'] for r in sfnet.mgmt_subnets(n)], [False])
        self.assertNotIn(SUBNET, sum((p['allowed'] for p in sfnet.desired_peers(n, 'hub-a')), []))
        self.assertEqual({w['code'] for w in mgmtgw.warnings(n, n['mgmt'][0])}, {'inactive', 'uncarried'})

    def test_one_gateway_is_a_single_point_of_failure(self):
        n = network(gateways=('pve',))
        self.assertEqual([w['code'] for w in mgmtgw.warnings(n, n['mgmt'][0])], ['single'])
        self.assertEqual(mgmtgw.warnings(network(), network()['mgmt'][0]), [])

    def test_what_a_subnet_must_be(self):
        n = network()
        n['mgmt'] = []
        self.assertEqual(str(mgmtgw.check_subnet(n, ' 192.168.88.0/24 ')), SUBNET)
        for bad, words in (('192.168.88.1/24', 'host bits'), ('0.0.0.0/0', 'default route'), ('10.0.0.0/8', 'a /16 to a /30'),
                           ('192.168.88.4/31', 'a /16 to a /30'), ('8.8.8.0/24', 'not a private'), ('100.64.1.0/24', 'not a private'),
                           ('169.254.1.0/24', 'not a private'), ('127.0.0.0/24', 'not a private'), ('10.203.4.0/24', 'storage network'),
                           ('fd00::/64', 'not an IPv4'), ('192.168.88.0', 'not an IPv4'), ('a; rm -rf /', 'not an IPv4'), ('', 'not an IPv4')):
            with self.assertRaises(sfnet.NetworkError, msg=bad) as ctx:
                mgmtgw.check_subnet(n, bad)
            self.assertIn(words, str(ctx.exception), bad)
        n = network()
        with self.assertRaisesRegex(sfnet.NetworkError, 'overlaps the management subnet'):
            mgmtgw.check_subnet(n, '192.168.88.128/25')
        with self.assertRaisesRegex(sfnet.NetworkError, 'add the gateway to that one'):
            mgmtgw.check_subnet(n, SUBNET)
        self.assertEqual(str(mgmtgw.check_subnet(n, SUBNET, same_ok=True)), SUBNET)

    def test_ports(self):
        self.assertIsNone(mgmtgw._ports('443, 22, 80, 8291, 8728, 8729', 'TCP', sfnet.GATEWAY_TCP), 'the defaults are kept as none')
        self.assertEqual(mgmtgw._ports('443,22', 'TCP', sfnet.GATEWAY_TCP), [22, 443])
        for bad in ('0', '65536', 'ssh', '22;reboot', ','.join(map(str, range(1, 20)))):
            with self.assertRaises(sfnet.NetworkError):
                mgmtgw._ports(bad, 'TCP', sfnet.GATEWAY_TCP)

    def test_the_service_text_and_the_language(self):
        text = mgmtgw.service_text(['192.168.88.3/32', '192.168.88.4/32'])
        stmts = rostranspiler.parse(text)
        self.assertEqual([s['numbers'] for s in stmts], ['winbox', 'api', 'api-ssl', 'www', 'www-ssl', 'ssh'])
        self.assertEqual(stmts[0].text(), '/ip service set numbers=winbox address=192.168.88.3/32,192.168.88.4/32')
        self.assertEqual(rostranspiler.compile_text(text, 'routeros')['text'], text)
        self.assertTrue(rostranspiler.compile_text(text, 'nftables')['unsupported'], 'no other target has /ip service')
        for bad in ('/ip service set numbers=ssh address=1.2.3.4/32 ; /system reboot', '/ip service set numbers=nosuch address=1.2.3.4/32',
                    '/ip service set numbers=ssh address=[/system/reboot]', '/ip service set numbers=ssh address=1.2.3.4/33', '/ip service add numbers=ssh',
                    '/ip service set address=1.2.3.4/32', '/ip service set numbers=ssh port=2222'):
            with self.assertRaises(rostranspiler.DslError, msg=bad):
                rostranspiler.parse(bad)
        with self.assertRaises(sfnet.NetworkError):
            mgmtgw.service_text([])
        with self.assertRaises(sfnet.NetworkError):
            mgmtgw.service_text(['1.2.3.4/32'], ('telnet',))


class Rules(unittest.TestCase):
    def test_a_gateway_forwards_the_controller_and_the_devices_to_the_admin_ports_and_masquerades(self):
        text = ar.sfnet_ruleset(network(), 'pve', [], {}, 'sf0', 22)
        fwd = text.split('chain forward {')[1].split('chain postrouting')[0]
        srcs = '{ 10.203.0.1/32, 10.203.15.193/32, 10.203.15.194/32 }'
        self.assertIn(f'iifname "sf0" oifname != "sf0" ip saddr {srcs} ip daddr {SUBNET} tcp dport {{ 22, 80, 443, 8291, 8728, 8729 }} counter accept comment "sfnet-fwd-gw"', fwd)
        self.assertIn(f'iifname "sf0" oifname != "sf0" ip saddr {srcs} ip daddr {SUBNET} udp dport {{ 623 }} counter accept comment "sfnet-fwd-gw"', fwd)
        self.assertIn(f'iifname != "sf0" oifname "sf0" ip saddr {{ {SUBNET} }} ct state established,related counter accept comment "sfnet-fwd-gw-reply"', fwd)
        self.assertIn(f'iifname "sf0" oifname != "sf0" ip daddr {{ {SUBNET} }} counter drop comment "sfnet-fwd-gw-drop"', fwd)
        self.assertIn(f'iifname != "sf0" oifname "sf0" ip saddr {{ {SUBNET} }} counter drop comment "sfnet-fwd-gw-drop"', fwd)
        self.assertIn('type nat hook postrouting priority srcnat; policy accept;', text)
        self.assertIn(f'iifname "sf0" oifname != "sf0" ip daddr {{ {SUBNET} }} counter masquerade comment "sfnet-gw-masq"', text)
        self.assertIn('sfnet-fwd-gw"', ar.sfnet_ruleset(network(), 'nas', [], {}, 'sf0', 22), 'a standby has its rules too')
        for host in ('db', 'hub-b'):
            self.assertNotIn('sfnet-fwd-gw', ar.sfnet_ruleset(network(), host, [], {}, 'sf0', 22))
            self.assertNotIn('postrouting', ar.sfnet_ruleset(network(), host, [], {}, 'sf0', 22))

    def test_the_controller_that_is_no_member_is_let_through_by_its_own_address(self):
        n = network(devices=[])
        n['controller'] = None
        text = ar.operators_ruleset(n, 'pve', 'sf0', 22, (), ('10.203.0.200',))
        self.assertIn(f'ip saddr {{ 10.203.0.200/32 }} ip daddr {SUBNET} tcp dport', text)
        self.assertNotIn('ip saddr 10.203.0.0/20', text, 'never the range: no other member reaches a subnet')

    def test_own_ports_for_a_subnet(self):
        n = network()
        n['mgmt'][0].update(tcp=[443], udp=[])
        fwd = ar.sfnet_ruleset(n, 'pve', [], {}, 'sf0', 22)
        self.assertIn('tcp dport { 443 } counter accept comment "sfnet-fwd-gw"', fwd)
        self.assertNotIn('udp dport { 623 }', fwd)

    def test_an_access_hub_forwards_its_devices_to_the_subnet_on_the_admin_ports(self):
        fwd = ar.sfnet_ruleset(network(), 'hub-a', [], {}, 'sf0', 22).split('chain forward {')[1]
        self.assertIn(f'iifname "sf0" oifname "sf0" ip saddr {{ 10.203.15.193 }} ip daddr {SUBNET} tcp dport {{ 22, 80, 443, 8291, 8728, 8729 }} counter accept '
                      'comment "sfnet-fwd-operator"', fwd)
        self.assertLess(fwd.index(f'ip daddr {SUBNET} tcp dport'), fwd.index('sfnet-fwd-operator-drop'))

    def test_the_traffic_view_names_the_new_rules(self):
        self.assertEqual(ar.GATEWAY_FWD['fwd-gw'], ('allow', 'admin'))

    def test_the_step_words(self):
        n = network()
        self.assertEqual(steps_sfnetrules.gateway_word(n, 'pve'), SUBNET)
        self.assertEqual(steps_sfnetrules.gateway_word(n, 'nas'), SUBNET)
        self.assertEqual(steps_sfnetrules.gateway_word(n, 'db'), '')
        self.assertEqual(steps_sfnetrules.operator_words(n, 'pve'), ['', '1', 'sf0'], 'a gateway forwards')
        self.assertEqual(steps_sfnetrules.operator_words(n, 'db'), ['', '0', ''])


@unittest.skipUnless(NS_OK, 'needs nft and unshare, and a user namespace')
class NftCheck(unittest.TestCase):
    def nft(self, script, text=''):
        return subprocess.run(['unshare', '-rn', 'bash', '-c', script], input=text, capture_output=True, text=True, timeout=60)

    def test_every_table_passes_check_mode(self):
        for topo in ('mesh', 'hub'):
            for host in ('hub-a', 'hub-b', 'pve', 'nas', 'db'):
                n = network(topo)
                for text in (ar.sfnet_ruleset(n, host, [], {}, 'sf0', 22), ar.operators_ruleset(n, host, 'sf0', 22)):
                    p = self.nft('nft -c -f -', text)
                    self.assertEqual(p.returncode, 0, f'{topo} {host}: {p.stderr}\n{text}')

    def test_exposure_reads_the_loaded_table_as_the_checklist_says(self):
        n = network()
        p = self.nft('nft -f - && nft -j list ruleset', ar.sfnet_ruleset(n, 'pve', [], {}, 'sf0', 22))
        self.assertEqual(p.returncode, 0, p.stderr)
        fw = {'readable': True, **firewall.parse_nft(p.stdout)}
        bmc = {'address': '192.168.88.20', 'ports': [443, 623]}
        got = mgmtgw.forward_check(n, n['mgmt'][0], bmc, fw, 'eth1')
        self.assertEqual((got['ok'], got['bad']), (True, []), got)
        self.assertTrue({'sfnet-fwd-gw', 'sfnet-fwd-gw-drop', 'sfnet-fwd-gw-reply', 'sfnet-gw-masq'} <= set(ar.counters_of({'firewall': fw})))
        # a table from before the gateway: nothing is forwarded on purpose, and the check says so
        bare = network()
        bare['mgmt'] = []
        p = self.nft('nft -f - && nft -j list ruleset', ar.sfnet_ruleset(bare, 'pve', [], {}, 'sf0', 22))
        fw = {'readable': True, **firewall.parse_nft(p.stdout)}
        got = mgmtgw.forward_check(n, n['mgmt'][0], bmc, fw, 'eth1')
        self.assertFalse(got['ok'])
        self.assertIn('another member (10.203.0.2) is let through to 443', got['text'])
        self.assertIsNone(mgmtgw.forward_check(n, n['mgmt'][0], bmc, None, 'eth1')['ok'])
        got = mgmtgw.forward_check(n, n['mgmt'][0], {'address': '192.168.88.20', 'ports': [3389]}, {'readable': True, **firewall.parse_nft(p.stdout)}, 'eth1')
        self.assertIn('port 3389 is not one the subnet forwards to', got['text'])


@unittest.skipUnless(NS_OK and shutil.which('nsenter'), 'needs nft, unshare and nsenter, and a user namespace')
class GuardOnAGateway(unittest.TestCase):
    """The sfnet-rules step on a gateway in bash, with storageforge-fwrules and the real nft of a network namespace: a table that goes
    back leaves the subnets shut off from the interface, never forwarded with nothing to stop it; a reboot keeps that."""

    HARNESS = ('set -u\nok() { echo "ok: $*"; }; conflict() { echo "conflict: $*"; PROBLEMS=$((PROBLEMS + 1)); }; info() { :; }; missing() { echo "missing: $*"; }\n'
               'act() { echo "doing: $*"; }\nPROBLEMS=0 APPLY=1\nfw_tool() { FW=$PROG; }\n')

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.bin = self.d / 'bin'
        self.bin.mkdir()
        for name, body in STUBS.items():
            (self.bin / name).write_text(f'#!/bin/bash\n{body}\n')
            (self.bin / name).chmod(0o755)
        self.dir = self.d / 'fw'
        prog = self.d / 'storageforge-fwrules'
        prog.write_text(fwrules_text(self.bin))
        prog.chmod(0o755)
        self.env = {**os.environ, 'LOG': str(self.d / 'log'), 'SF_FW_DIR': str(self.dir), 'SF_FW_UNDO': str(self.d / 'undo'), 'PROG': str(prog), 'FW': str(prog),
                    'SF_SYSCTL_DIR': str(self.d / 'sysctl.d')}
        self.ns = Namespace()
        self.addCleanup(lambda: self.ns.close())
        self.sh(self.LINKS)

    LINKS = 'sysctl -q -w net.ipv4.ip_forward=0 && for i in sf0 eth1 eth0; do ip link add $i type dummy; done'

    def forwarding(self):
        """net.ipv4.ip_forward, then each interface's forwarding, and the opfwd table's rule when there is one."""
        return self.sh('sysctl -n net.ipv4.ip_forward net.ipv4.conf.sf0.forwarding net.ipv4.conf.eth1.forwarding net.ipv4.conf.eth0.forwarding').split()

    def sh(self, script, ok=True):
        r = self.ns.run(script, self.env)
        if ok:
            self.assertEqual(r.returncode, 0, f'{script}\n{r.stdout}{r.stderr}')
        return r.stdout + r.stderr

    def step(self, text, gw=SUBNET, state='present', scope='', fwifs='sf0,eth1', fwd='1'):
        body = changes.bash_fn(steps_infra.BASH, 'fw_need_nft', 'fw_arm', 'fw_note') + steps_sfnetrules.BASH
        words = [state, '10', base64.b64encode(text.encode()).decode(), hashlib.sha256(text.encode()).hexdigest(), '0', '', fwd, 'sf0', scope, gw, fwifs]
        out = self.sh(self.HARNESS + body + '\nt_sfnet_rules ' + ' '.join(f"'{w}'" for w in words) + '\nexit $((PROBLEMS > 0))\n')
        self.assertNotIn('conflict', out)
        return out

    def tables(self):
        return {line.split()[-1] for line in self.sh('nft list tables').splitlines() if line.startswith('table ')}

    def test_a_rollback_shuts_the_subnets_off_and_a_reboot_keeps_it(self):
        out = self.step(ar.sfnet_ruleset(network(), 'pve', [], {}, 'sf0', 22))
        self.assertIn(f'into the management subnets {SUBNET} on sf0,eth1 alone', out)
        self.assertEqual(self.tables(), {'storageforge_sfnet', 'storageforge_opfwd'})
        self.assertEqual(self.forwarding(), ['0', '1', '1', '0'], 'forwarding on the interface and the LAN leg, never the whole host')
        self.assertIn('iifname { "eth1", "sf0" } oifname != { "eth1", "sf0" }', self.sh('nft list table inet storageforge_opfwd'))
        self.assertIn(f'gwguard-set sf0 {SUBNET}', (self.dir / 'journal').read_text())
        self.assertIn('FW-ROLLBACK reverted', self.sh('"$FW" revert'))
        self.assertEqual(self.tables(), {'storageforge_sfnet_gwguard'})
        self.assertEqual(self.forwarding(), ['0', '0', '0', '0'], 'the way back puts each interface as it was')
        guard = self.sh('nft list table inet storageforge_sfnet_gwguard')
        for line in (f'iifname "sf0" ip daddr {SUBNET}', f'oifname "sf0" ip saddr {SUBNET}'):      # nft lists a set of one as its element
            self.assertIn(line, guard)
        self.assertEqual(self.sh('"$FW" gwguard-has; echo rc=$?', ok=False).strip().splitlines()[-1], 'rc=0')
        self.ns.close()
        self.ns = Namespace()
        self.sh(self.LINKS + ' && "$FW" boot')
        self.assertIn('storageforge_sfnet_gwguard', self.tables())
        self.step(ar.sfnet_ruleset(network(), 'pve', [], {}, 'sf0', 22))
        self.assertEqual(self.tables(), {'storageforge_sfnet', 'storageforge_opfwd'}, 'the next load that knows the subnets takes the guard away')
        self.sh('"$FW" confirm')
        # a reboot after the confirm: the drop-in and the table come back, still for those interfaces alone
        self.ns.close()
        self.ns = Namespace()
        self.sh(self.LINKS + ' && "$FW" boot')
        self.assertEqual(self.forwarding(), ['0', '1', '1', '0'])
        self.assertIn('storageforge_opfwd', self.tables())

    def test_a_host_that_forwarded_already_is_left_forwarding(self):
        """A host that forwards as a whole already (Docker turns ip_forward on) gets no table of ours, and keeps forwarding after the way back."""
        self.sh('sysctl -q -w net.ipv4.ip_forward=1')
        self.step(ar.sfnet_ruleset(network(), 'pve', [], {}, 'sf0', 22))
        self.assertEqual(self.tables(), {'storageforge_sfnet'})
        self.sh('"$FW" revert')
        self.assertEqual(self.forwarding(), ['1', '1', '1', '1'])

    def test_a_drop_in_from_before_version_7_moves_to_the_interfaces_and_back(self):
        """A gateway that the release before turned forwarding on for as a whole: the next load narrows it, and its way back puts the whole
        host back as that release left it."""
        self.sh('"$FW" opfwd-on')
        self.assertEqual(self.sh('"$FW" opfwd-ifs').strip(), 'all')
        self.assertEqual(self.forwarding(), ['1', '1', '1', '1'])
        self.step(ar.sfnet_ruleset(network(), 'pve', [], {}, 'sf0', 22))
        self.assertEqual(self.forwarding(), ['0', '1', '1', '0'])
        self.assertIn('opfwd-on\n', (self.dir / 'journal').read_text() + '\n')
        self.sh('"$FW" revert')
        self.assertEqual(self.forwarding(), ['1', '1', '1', '1'])
        self.assertEqual(self.sh('"$FW" opfwd-ifs').strip(), 'all')
        self.sh('"$FW" opfwd-off')
        self.assertEqual(self.forwarding(), ['0', '0', '0', '0'])

    def test_a_second_subnet_on_another_leg_widens_the_interfaces_and_the_way_back_narrows_them(self):
        self.sh('ip link add eth2 type dummy')
        self.step(ar.sfnet_ruleset(network(), 'pve', [], {}, 'sf0', 22))
        self.sh('"$FW" confirm')
        self.step(ar.sfnet_ruleset(network(), 'pve', [], {}, 'sf0', 22), fwifs='sf0,eth1,eth2')
        self.assertEqual(self.sh('sysctl -n net.ipv4.conf.eth2.forwarding').strip(), '1')
        self.assertIn('opfwd-on sf0,eth1', (self.dir / 'journal').read_text())
        self.sh('"$FW" revert')
        self.assertEqual(self.sh('sysctl -n net.ipv4.conf.eth2.forwarding').strip(), '0')
        self.assertEqual(self.forwarding(), ['0', '1', '1', '0'])
        # no longer a gateway, nor a hub: forwarding goes back, under the timer too
        self.step(ar.sfnet_ruleset(network(), 'pve', [], {}, 'sf0', 22), fwd='0', fwifs='')
        self.assertEqual(self.forwarding(), ['0', '0', '0', '0'])
        self.assertNotIn('storageforge_opfwd', self.tables())
        self.assertIn('opfwd-on sf0,eth1', (self.dir / 'journal').read_text())

    def test_the_forwarding_verbs_refuse_what_the_controller_never_writes(self):
        for args in ('"sf0;reboot"', '"sf0,"', '"nosuch0"', '"sf 0"'):
            self.assertNotEqual(self.sh(f'"$FW" opfwd-on {args}; echo rc=$?', ok=False).strip().splitlines()[-1], 'rc=0', args)
        self.assertEqual(self.forwarding(), ['0', '0', '0', '0'])
        body = changes.bash_fn(steps_infra.BASH, 'fw_need_nft', 'fw_arm', 'fw_note') + steps_sfnetrules.BASH
        out = self.sh(self.HARNESS + body + "\nt_sfnet_rules present 10 '' '' 0 '' 1 sf0 '' '' 'sf0;id'\n", ok=False)
        self.assertIn('conflict: the interfaces to forward on', out)

    def test_taking_the_rules_off_a_gateway_shuts_the_subnets_off(self):
        self.step(ar.sfnet_ruleset(network(), 'pve', [], {}, 'sf0', 22))
        self.sh('"$FW" confirm')
        self.step('', state='absent')
        self.assertEqual(self.tables(), {'storageforge_sfnet_gwguard', 'storageforge_opfwd'})

    def test_the_verbs_refuse_what_the_controller_never_writes(self):
        for args in ('"sf0" "192.168.88.0/24;reboot"', '"sf 0" "192.168.88.0/24"', '"sf0" ""', '"sf0" "fd00::/64"'):
            self.assertNotEqual(self.sh(f'"$FW" gwguard-set {args}; echo rc=$?', ok=False).strip().splitlines()[-1], 'rc=0', args)
        self.assertNotIn('storageforge_sfnet_gwguard', self.tables())

    def test_the_step_refuses_words_the_controller_never_writes(self):
        body = changes.bash_fn(steps_infra.BASH, 'fw_need_nft', 'fw_arm', 'fw_note') + steps_sfnetrules.BASH
        out = self.sh(self.HARNESS + body + "\nt_sfnet_rules present 10 '' '' 0 '' 1 sf0 '' '1.2.3.0/24;id'\n", ok=False)
        self.assertIn('conflict: the management subnets', out)


class Kept(unittest.TestCase):
    """Gateways, BMCs, the plan, the guard and ros-service-from against the index."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        for i, name in enumerate(('hub-a', 'hub-b', 'pve', 'nas', 'db'), 1):
            self.conn.execute('INSERT INTO hosts (hostname, ip_address, ssh_host, ssh_port) VALUES (:h, :a, :a, 22)', {'h': name, 'a': f'192.168.1.{i}'})
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': VAULT_SECRET})
        env.start()
        self.addCleanup(env.stop)
        users.create(self.conn, 'gabe', PW, 'admin')
        vault.Vault(self.db, self.conn, VAULT_SECRET.encode()).init()
        self.open_vault = lambda: vault.Vault(self.db, self.conn).unlock()
        sfnetwork.create(self.conn, 'gabe')
        for i, host in enumerate(('hub-a', 'hub-b', 'pve', 'nas', 'db'), 1):
            sfnetwork.join(self.conn, host, 'gabe')
            self.read(host, i)
        sfnetwork.observe(self.conn)
        sfnetwork.controller_on(self.conn, 'hub-a', 'gabe')
        self.lan('pve', '192.168.88.3')
        self.lan('nas', '192.168.88.4')
        self.lan('db', '192.168.50.5')
        self.lan('hub-a', '192.168.1.1')

    def read(self, host, own, firewall_=None):
        data = {'access': {'wireguard': [{'name': 'sf0', 'public_key': key(own), 'listen_port': 51903, 'peers': []}]}}
        if firewall_:
            data['firewall'] = firewall_
        self.conn.execute("DELETE FROM security_measurements WHERE host = :h AND kind = 'infra'", {'h': host})
        self.conn.execute("INSERT INTO security_measurements (host, kind, measured_at, via, data_json) VALUES (:h, 'infra', :t, 'controller', :d)",
                          {'h': host, 't': int(time.time()), 'd': json.dumps(data)})

    def lan(self, host, ip, prefix=24):
        hid = self.conn.scalar('SELECT host_id FROM hosts WHERE hostname = :h', {'h': host})
        data = {'interfaces': [{'name': 'lo', 'kind': 'loopback', 'addresses': [{'ip': '127.0.0.1', 'prefix': 8}]},
                               {'name': 'eth1', 'kind': 'ether', 'addresses': [{'ip': ip, 'prefix': prefix, 'scope': 'global'}]},
                               {'name': 'sf0', 'kind': 'wireguard', 'addresses': [{'ip': '10.203.0.9', 'prefix': 20}]}],
                'routes': [{'dst': 'default', 'via': '192.168.1.254', 'dev': 'eth0'}], 'listeners': [], 'unreadable': []}
        self.conn.execute('DELETE FROM host_network WHERE host_id = :h', {'h': hid})
        self.conn.execute('INSERT INTO host_network (host_id, data_json, scan_id, updated_at) VALUES (:h, :d, NULL, :t)', {'h': hid, 'd': json.dumps(data), 't': int(time.time())})

    def test_a_subnet_its_pair_and_what_is_refused(self):
        got = mgmtgw.add(self.conn, 'gabe', SUBNET, 'pve', 'switches')
        self.assertEqual((got['active'], [g['host'] for g in got['gateways']], got['gateways'][0]['lan']), ('pve', ['pve'], '192.168.88.3'))
        self.assertEqual([w['code'] for w in got['warnings']], ['single'])
        for subnet, gw, words in ((SUBNET, 'pve', 'already a gateway'), (SUBNET, 'db', 'no address on'), (SUBNET, 'nobody', 'not an active member'),
                                  ('192.168.88.0/25', 'nas', 'overlaps the management subnet'), ('192.168.1.0/24', 'pve', 'no address on'),
                                  ('10.203.1.0/24', 'pve', 'storage network')):
            with self.assertRaisesRegex(sfnet.NetworkError, words, msg=f'{subnet} {gw}'):
                mgmtgw.add(self.conn, 'gabe', subnet, gw)
        got = mgmtgw.add(self.conn, 'gabe', SUBNET, 'nas')
        self.assertEqual(([g['host'] for g in got['gateways']], got['warnings']), (['pve', 'nas'], []))
        self.lan('db', '192.168.88.5')
        with self.assertRaisesRegex(sfnet.NetworkError, 'its 2 gateways'):
            mgmtgw.add(self.conn, 'gabe', SUBNET, 'db')
        n = sfnetwork.load(self.conn)
        self.assertIn(SUBNET, allowed(n, 'hub-a', 'pve'))
        self.assertEqual(mgmtgw.failover(self.conn, 'gabe', SUBNET)['active'], 'nas')
        self.assertIn(SUBNET, allowed(sfnetwork.load(self.conn), 'hub-a', 'nas'))
        with self.assertRaisesRegex(sfnet.NetworkError, 'management gateway of'):
            sfnetwork.leave(self.conn, 'nas', 'gabe')
        mgmtgw.remove(self.conn, 'gabe', SUBNET, 'nas')
        self.assertEqual(sfnetwork.load(self.conn)['mgmt'][0]['active'], 'pve')
        mgmtgw.remove(self.conn, 'gabe', SUBNET)
        self.assertEqual(sfnetwork.load(self.conn)['mgmt'], [])

    def test_a_subnet_a_route_taker_is_on_is_refused(self):
        self.lan('hub-a', '192.168.88.1')
        with self.assertRaisesRegex(sfnet.NetworkError, 'hub-a is on 192.168.88.0/24 itself'):
            mgmtgw.add(self.conn, 'gabe', SUBNET, 'pve')

    def test_the_lockdown_guard_keeps_a_break_glass_console_reachable(self):
        mgmtgw.add(self.conn, 'gabe', SUBNET, 'pve')
        with mock.patch.object(lockdown, 'locked_hosts', return_value=['db']), \
                mock.patch.object(lockdown, 'get', return_value={'breakglass': [{'kind': 'bmc', 'address': '192.168.88.50', 'reachable': False}]}), \
                mock.patch.object(sfnetwork, '_guard'):
            with self.assertRaisesRegex(sfnet.NetworkError, 'the BMC console of db'):
                mgmtgw.remove(self.conn, 'gabe', SUBNET)
            with self.assertRaisesRegex(sfnet.NetworkError, 'break-glass'):
                mgmtgw.remove(self.conn, 'gabe', SUBNET, 'pve')
            mgmtgw.add(self.conn, 'gabe', SUBNET, 'nas')
            mgmtgw.remove(self.conn, 'gabe', SUBNET, 'pve')          # the other carries it: nothing is lost
        with mock.patch.object(lockdown, 'locked_hosts', return_value=['db']), \
                mock.patch.object(lockdown, 'get', return_value={'breakglass': [{'kind': 'bmc', 'address': '192.168.88.50', 'reachable': True}]}), \
                mock.patch.object(sfnetwork, '_guard'):
            mgmtgw.remove(self.conn, 'gabe', SUBNET)                  # reached without the private network: not this guard's to keep

    def test_bmcs_and_their_checklist(self):
        mgmtgw.add(self.conn, 'gabe', SUBNET, 'pve')
        for bad, words in (('192.168.89.9', 'not an address on'), ('192.168.88.3', 'gateway\'s own'), ('192.168.88.255', 'not an address on'), ('x', 'not an IPv4')):
            with self.assertRaisesRegex(sfnet.NetworkError, words):
                mgmtgw.set_bmc(self.conn, 'gabe', SUBNET, bad)
        mgmtgw.set_bmc(self.conn, 'gabe', SUBNET, '192.168.88.20', 'r740 idrac', '80,443,623')
        with self.assertRaises(sfnet.NetworkError):
            mgmtgw.tick(self.conn, 'gabe', SUBNET, '192.168.88.20', 'carried', True)
        mgmtgw.tick(self.conn, 'gabe', SUBNET, '192.168.88.20', 'accounts', True)
        listed = mgmtgw.listing(self.conn)
        checks = {c['item']: c for c in listed['subnets'][0]['bmcs'][0]['checklist']}
        self.assertEqual(list(checks), ['carried', 'forward', 'https', 'probe', 'acl', 'accounts', 'ipmi', 'dedicated', 'firmware'])
        self.assertEqual((checks['carried']['ok'], checks['forward']['ok'], checks['https']['ok'], checks['accounts']['ok'], checks['accounts']['by']),
                         (True, None, False, True, 'gabe'))
        alerts = mgmtgw.problems(self.conn)
        self.assertIn('mgmtgw-single:192.168.88.0/24', alerts)
        self.assertIn('mgmtgw-http:192.168.88.20', alerts)
        mgmtgw.tick(self.conn, 'gabe', SUBNET, '192.168.88.20', 'accounts', False)
        self.assertNotIn('accounts', sfnetwork.load(self.conn)['mgmt'][0]['bmcs'][0]['checks'])
        mgmtgw.remove_bmc(self.conn, 'gabe', SUBNET, '192.168.88.20')
        self.assertEqual(sfnetwork.load(self.conn)['mgmt'][0]['bmcs'], [])

    def test_a_probe_is_kept_and_counts_against_a_tick(self):
        mgmtgw.add(self.conn, 'gabe', SUBNET, 'pve')
        mgmtgw.set_bmc(self.conn, 'gabe', SUBNET, '192.168.88.20', 'idrac')
        mgmtgw.tick(self.conn, 'gabe', SUBNET, '192.168.88.20', 'ipmi', True)
        asked = []

        def fake(address, tcp, udp):
            asked.append((address, tuple(tcp), tuple(udp)))
            return {'at': 7, 'reached': True, 'asked': ['http', 'tls', 'ipmi'], 'http': 'redirect', 'tls': {'version': 'TLSv1.3', 'cipher': 'x'},
                    'redfish': None, 'ipmi': {'answers': True, 'anonymous': True, 'cipher0': False}, 'findings': []}
        got = mgmtgw.probe_bmc(self.conn, 'gabe', SUBNET, '192.168.88.20', probe=fake)
        self.assertEqual(asked, [('192.168.88.20', tuple(sfnet.GATEWAY_TCP), tuple(sfnet.GATEWAY_UDP))], 'the ports the subnet forwards')
        self.assertEqual((got['probe']['by'], got['probe']['via']), ('gabe', 'pve'))
        checks = {c['item']: c for c in mgmtgw.listing(self.conn)['subnets'][0]['bmcs'][0]['checklist']}
        self.assertEqual((checks['https']['ok'], checks['probe']['ok'], checks['ipmi']['ok'], checks['ipmi']['contradicted']), (True, True, False, True))
        self.assertIn('anonymous login', checks['ipmi']['seen'])
        alerts = mgmtgw.problems(self.conn)
        self.assertEqual(alerts['mgmtgw-ipmi:192.168.88.20'][4], 'crit')
        with self.assertRaises(LookupError):
            mgmtgw.probe_bmc(self.conn, 'gabe', SUBNET, '192.168.88.21', probe=fake)
        net = sfnetwork._network(self.conn)
        net['mgmt'][0]['active'] = None
        sfnetwork._save(self.conn, net, 'gabe')
        with self.assertRaisesRegex(sfnet.NetworkError, 'no gateway carries'):
            mgmtgw.probe_bmc(self.conn, 'gabe', SUBNET, '192.168.88.20', probe=fake)
        self.assertEqual(len(asked), 1, 'nothing is asked of a BMC there is no way to')

    def test_whether_the_controller_routes_a_subnet_on_its_link(self):
        from storageforge_index import sfcontroller
        n = network()
        rec = n['mgmt'][0]
        self.assertIsNone(mgmtgw.controller_route(n, rec, {'running': True}), 'the controller is a member host: its wg-peer step routes it')
        n['controller'] = sfcontroller.NAME
        link = {'running': True, 'version': sfcontroller.LINK_VERSION, 'routes': {SUBNET}, 'route_clash': set()}
        self.assertTrue(mgmtgw.controller_route(n, rec, link)['ok'])
        self.assertIsNone(mgmtgw.controller_route(n, rec, {**link, 'routes': set()})['ok'], 'not routed yet')
        self.assertFalse(mgmtgw.controller_route(n, rec, {**link, 'routes': set(), 'route_clash': {SUBNET}})['ok'])
        old = mgmtgw.controller_route(n, rec, {**link, 'version': 4})
        self.assertFalse(old['ok'])
        self.assertIn('earlier release', old['text'])
        self.assertIsNone(mgmtgw.controller_route(n, rec, {'running': False})['ok'])
        self.assertIsNone(mgmtgw.controller_route(n, rec, None)['ok'])
        rec['active'] = None
        self.assertIsNone(mgmtgw.controller_route(n, rec, link), 'carried by nobody: nothing to route')

    def test_the_plan_loads_the_rules_on_the_gateways_and_hubs(self):
        mgmtgw.add(self.conn, 'gabe', SUBNET, 'pve')
        mgmtgw.add(self.conn, 'gabe', SUBNET, 'nas')
        with self.assertRaises(sfnet.NetworkError):
            mgmtgw.plan(self.conn, 'gabe', '')
        made = mgmtgw.plan(self.conn, 'gabe', 10, self.open_vault)
        tasks = changes.get_plan(self.conn, made['plan_id'])['tasks']
        rules = [(t['host'], t['params'].get('scope')) for t in tasks if t['type'] == 'sfnet-rules']
        self.assertEqual(rules, [('nas', 'operators'), ('pve', 'operators')])
        self.assertTrue([t for t in tasks if t['type'] == 'wg-peer'], 'the network\'s own steps put the subnet on the peers')
        hosts = dict(mgmtgw.rule_hosts(self.conn, sfnetwork.load(self.conn)))
        self.assertEqual(hosts, {'pve': 'operators', 'nas': 'operators'}, 'no hub here has a device; each gateway gets its forward rules')
        args = steps_sfnetrules._args(self.conn, {'host': 'pve', 'params': {'state': 'present', 'rollback': '10', 'scope': 'operators'}})
        self.assertEqual(args[-3:], ['operators', SUBNET, 'sf0,eth1'], 'forwarding on the interface and the LAN leg alone')
        self.assertEqual(args[3:6], ['', '1', 'sf0'])
        self.assertEqual(steps_sfnetrules._args(self.conn, {'host': 'db', 'params': {'state': 'present', 'rollback': '10'}})[-1], '', 'no gateway, no hub: no forwarding')
        self.assertIn('sfnet-fwd-gw', base64.b64decode(args[0]).decode())

    def test_the_inventory_rows(self):
        rows = mgmtgw.inventory_rows(self.conn)
        self.assertEqual([(r['id'], r['status']) for r in rows], [('sfnet-mgmt-gateways', 'hybrid')])
        mgmtgw.add(self.conn, 'gabe', SUBNET, 'pve')
        mgmtgw.set_bmc(self.conn, 'gabe', SUBNET, '192.168.88.20')
        netdevice.add(self.conn, {'name': 'sw1', 'platform': 'routeros', 'address': '192.168.88.2'}, 'gabe')
        ids = {r['id']: r for r in mgmtgw.inventory_rows(self.conn)}
        self.assertEqual(set(ids), {'sfnet-mgmt-gateways', f'sfnet-gateway:{SUBNET}', f'mgmt-device:{SUBNET}:sw1', 'mgmt-bmc:192.168.88.20'})
        self.assertTrue(all(r['status'] == 'classical-exception' for r in ids.values()))
        self.assertEqual(ids[f'mgmt-device:{SUBNET}:sw1']['device'], 'sw1')
        self.assertIn(f'sfnet-gateway:{SUBNET}', {r['id'] for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn))})

    def test_ros_service_from(self):
        netdevice.add(self.conn, {'name': 'sw1', 'platform': 'routeros', 'address': '192.168.88.2'}, 'gabe')
        netdevice.add(self.conn, {'name': 'far', 'platform': 'routeros', 'address': '192.168.70.2'}, 'gabe')
        netdevice.add(self.conn, {'name': 'wrt', 'platform': 'openwrt', 'address': '192.168.88.9'}, 'gabe')
        with self.assertRaisesRegex(netdevice.DeviceError, 'no management subnet'):
            netdevice.service_from(self.db, self.conn, 'sw1', 'gabe')
        mgmtgw.add(self.conn, 'gabe', SUBNET, 'pve')
        mgmtgw.add(self.conn, 'gabe', SUBNET, 'nas')
        with self.assertRaisesRegex(netdevice.DeviceError, 'RouterOS'):
            netdevice.service_from(self.db, self.conn, 'wrt', 'gabe')
        with self.assertRaisesRegex(netdevice.DeviceError, 'no management subnet'):
            netdevice.service_from(self.db, self.conn, 'far', 'gabe')
        for bad in (['10.0.0.0/24'], ['1.2.3.4;reboot'], ['x'] * 9, ['0.0.0.0']):
            with self.assertRaises(netdevice.DeviceError, msg=bad):
                netdevice.service_from(self.db, self.conn, 'sw1', 'gabe', bad)
        rep = netdevice.service_from(self.db, self.conn, 'sw1', 'gabe', '192.168.88.10, 192.168.88.3')
        self.assertEqual(rep['addresses'], ['192.168.88.3/32', '192.168.88.4/32', '192.168.88.10/32'], 'both of the pair, then the break-glass, each once')
        self.assertEqual(rep['native'].splitlines()[-1], '/ip service set numbers=ssh address=192.168.88.3/32,192.168.88.4/32,192.168.88.10/32')
        self.assertEqual(len(rep['native'].splitlines()), 6)
        self.assertTrue(rep['can_apply'])
        self.assertFalse(rep['cuts_off']['cuts'], rep['cuts_off'])
        self.assertIn('through the gateway pve, from 192.168.88.3', rep['cuts_off']['why'])
        self.assertEqual(netdevice.change(self.conn, rep['id'])['status'], 'reported')
        # the session's source is not let in: the report says the timer is what takes it back
        d = netdevice.get(self.conn, 'sw1')
        stmts = rostranspiler.parse('/ip service set numbers=ssh address=192.168.88.10/32')
        self.assertTrue(netdevice.cuts_off(self.conn, d, stmts)['cuts'])
        self.assertTrue(netdevice.cuts_off(self.conn, d, rostranspiler.parse('/ip service set numbers=ssh disabled=yes'))['cuts'])
        self.assertIsNone(netdevice.services_cut(self.conn, d, rostranspiler.parse('/ip service set numbers=winbox address=192.168.88.10/32')))

    def test_routes_permissions_step_up_and_audit(self):
        for method, path, need in (('GET', '/api/sfnet/gateways', 'security.view'), ('POST', '/api/sfnet/gateways', 'security.manage'),
                                   ('POST', '/api/sfnet/gateways/remove', 'security.manage'), ('POST', '/api/sfnet/gateways/failover', 'security.manage'),
                                   ('POST', '/api/sfnet/gateways/bmc', 'security.manage'), ('POST', '/api/sfnet/gateways/plan', 'security.manage'),
                                   ('POST', '/api/devices/sw1/service-from', 'devices.apply')):
            self.assertEqual(permissions.required(method, path), need, path)
        netdevice.add(self.conn, {'name': 'sw1', 'platform': 'routeros', 'address': '192.168.88.2'}, 'gabe')
        users.create(self.conn, 'admin', PW, 'admin')
        users.create(self.conn, 'viewer', PW, 'viewer')
        app = server.create_app(server.App(self.db), 's' * 48)
        admin, viewer = app.test_client(), app.test_client()
        self.assertEqual(sign_in(viewer, 'viewer').status_code, 200)
        self.assertEqual(sign_in(admin, 'admin', fresh=False).status_code, 200)
        self.assertEqual(viewer.post('/api/sfnet/gateways', json={'subnet': SUBNET, 'gateway': 'pve'}).status_code, 403)
        stale = admin.post('/api/sfnet/gateways', json={'subnet': SUBNET, 'gateway': 'pve'})
        self.assertEqual((stale.status_code, stale.get_json().get('reauth')), (403, True), 'a fresh second factor first')
        self.assertEqual(confirm(admin).status_code, 200)
        made = admin.post('/api/sfnet/gateways', json={'subnet': SUBNET, 'gateway': 'pve'})
        self.assertEqual(made.status_code, 200, made.get_json())
        self.assertEqual(admin.post('/api/sfnet/gateways', json={'subnet': '0.0.0.0/0', 'gateway': 'nas'}).status_code, 400)
        self.assertEqual(admin.post('/api/sfnet/gateways', json={'subnet': SUBNET, 'gateway': 'nas'}).status_code, 200)
        self.assertEqual(admin.post('/api/sfnet/gateways/bmc', json={'subnet': SUBNET, 'address': '192.168.88.20', 'name': 'idrac'}).status_code, 200)
        self.assertEqual(admin.post('/api/sfnet/gateways/bmc', json={'subnet': SUBNET, 'address': '192.168.88.20', 'item': 'firmware', 'done': True}).status_code, 200)
        seen = {'at': 1, 'reached': False, 'asked': ['http', 'tls', 'ipmi'], 'http': None, 'tls': None, 'redfish': None, 'ipmi': None, 'findings': []}
        with mock.patch('storageforge_index.bmcprobe.probe', return_value=seen) as probe:
            got = admin.post('/api/sfnet/gateways/bmc', json={'subnet': SUBNET, 'address': '192.168.88.20', 'probe': True})
        self.assertEqual((got.status_code, got.get_json()['probe']['reached'], probe.call_args[0][0]), (200, False, '192.168.88.20'))
        self.assertEqual(viewer.post('/api/sfnet/gateways/bmc', json={'subnet': SUBNET, 'address': '192.168.88.20', 'probe': True}).status_code, 403)
        self.assertEqual(admin.post('/api/sfnet/gateways/failover', json={'subnet': SUBNET}).get_json()['active'], 'nas')
        self.assertEqual(admin.post('/api/sfnet/gateways/plan', json={}).status_code, 400, 'no rollback timer')
        self.assertEqual(admin.post('/api/sfnet/gateways/plan', json={'rollback': 10}).status_code, 200)
        rep = admin.post('/api/devices/sw1/service-from', json={'breakglass': ['192.168.88.10']})
        self.assertEqual(rep.status_code, 200, rep.get_json())
        self.assertEqual(admin.post('/api/devices/sw1/service-from', json={'breakglass': ['10.0.0.0/8']}).status_code, 400)
        self.assertEqual(admin.post('/api/sfnet/gateways/remove', json={'subnet': '10.9.9.0/24'}).status_code, 404)
        listed = viewer.get('/api/sfnet/gateways').get_json()
        self.assertEqual([g['host'] for g in listed['subnets'][0]['gateways']], ['pve', 'nas'])
        actions = [r[0] for r in self.conn.all("SELECT action FROM audit_log WHERE action LIKE 'sfnet.gateway.%' OR action LIKE 'sfnet.bmc.%' "
                                               "OR action = 'device.service-from' ORDER BY audit_id")]
        self.assertEqual(actions, ['sfnet.gateway.add', 'sfnet.gateway.add', 'sfnet.bmc.set', 'sfnet.bmc.check', 'sfnet.bmc.probe', 'sfnet.gateway.failover', 'sfnet.gateway.plan',
                                   'device.service-from'])


if __name__ == '__main__':
    unittest.main()
