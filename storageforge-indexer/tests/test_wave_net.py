"""The network stack of the WinBox view, end to end: NAT rules, address lists and drops by address list (steps_network.py) run
against the real nft and iptables in a network namespace of this user's own, which lives across runs as a host's firewall does,
and can be thrown away to stand for a reboot; the network language staged as plan steps (routes_network.tasks_of and
/api/dsl/stage); the parsers' rule counters; and winbox.js driven in node with a stand-in for the DOM."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import yaml

try:
    from test_network_steps import FW_STANDIN, HARNESS
except ImportError:      # run as tests.test_x from the project folder
    from tests.test_network_steps import FW_STANDIN, HARNESS
from storageforge_index import changes, steps_infra, steps_network

try:
    from test_clone import Db, blk
except ImportError:
    from tests.test_clone import Db, blk

NS_OK = bool(shutil.which('unshare') and shutil.which('nsenter') and shutil.which('nft')
             and subprocess.run(['unshare', '-rn', 'nft', 'list', 'ruleset'], capture_output=True).returncode == 0)
NETRULES = '/usr/local/sbin/storageforge-netrules'


class Namespace:
    """A network namespace that stays up between commands, entered by nsenter as its root."""

    def __init__(self):
        self.proc = subprocess.Popen(['unshare', '-rn', 'sleep', '600'], start_new_session=True)
        for _ in range(100):
            if subprocess.run(self.enter(['true']), capture_output=True).returncode == 0:
                return
            time.sleep(0.02)
        raise AssertionError('the namespace did not come up')

    def enter(self, argv):
        return ['nsenter', '-t', str(self.proc.pid), '-U', '-n', '--preserve-credentials'] + argv

    def run(self, script, env, timeout=60):
        return subprocess.run(self.enter(['bash', '-c', script]), capture_output=True, text=True, timeout=timeout, env=env)

    def close(self):
        os.killpg(self.proc.pid, signal.SIGKILL)
        self.proc.wait()


class _NetBash(unittest.TestCase):
    backend = 'nft'

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.fake, self.bin = self.d / 'fake', self.d / 'bin'
        self.fake.mkdir()
        self.bin.mkdir()
        self.fw = self.d / 'fw'
        self.env = {**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}', 'FAKE': str(self.fake), 'LOG': str(self.d / 'log'), 'SF_FW_DIR': str(self.fw),
                    'SF_NET_BACKEND': self.backend}
        self.ns = Namespace()
        self.addCleanup(lambda: self.ns.close())

    def body(self):
        return steps_network.BASH.replace(NETRULES, '$FAKE/netrules')

    def step(self, call, apply=True, timer=True):
        script = HARNESS + f'APPLY={int(apply)}\n' + (FW_STANDIN if timer else 'fw_tool() { :; }\nfw_arm() { :; }\n') + self.body() + '\n' + call + '\nexit $((PROBLEMS > 0))\n'
        return self.ns.run(script, self.env)

    def nat(self, chain='dstnat', proto='tcp', dport='', to='10.0.0.5', tport='', iface='', src='', daddr='', slist='', dlist='', state='present', roll='', apply=True):
        action = 'dst-nat' if chain == 'dstnat' else 'src-nat'
        words = [chain, action, proto, dport, to, tport, iface, src, daddr, slist, dlist, state, roll]
        return self.step('t_fw_nat ' + ' '.join(f'"{w}"' for w in words), apply)

    def sh(self, script):
        r = self.ns.run(script, self.env)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def ruleset(self):
        return self.sh('nft list ruleset')

    def undo(self):
        """What the rollback timer runs when it fires: each journalled line, last first, as storageforge-fwrules revert does."""
        lines = (self.fake / 'journal').read_text().splitlines()
        for line in reversed(lines):
            self.ns.run(line, self.env)
        (self.fake / 'journal').unlink()

    def reboot(self):
        """A fresh namespace has an empty firewall, as a host has after a reboot: then the boot unit runs storageforge-fwrules boot."""
        self.ns.close()
        self.ns = Namespace()
        prog = self.d / 'fwrules'
        # the program sets its own PATH, as systemd gives it next to none: the stand-ins of this test go in front of it
        prog.write_text(steps_infra.FWRULES.replace(NETRULES, str(self.fake / 'netrules')).replace('export LC_ALL=C PATH=', f'export LC_ALL=C PATH={self.bin}:'))
        prog.chmod(0o755)
        return self.ns.run(f'{prog} boot', self.env)


@unittest.skipUnless(NS_OK, 'needs nft, unshare and nsenter, and a user namespace')
class NatAndListsOnNftables(_NetBash):
    """Each rule is a file of its own, and the table is built whole from them and loaded in one go."""

    def test_a_forward_is_added_found_again_and_removed_for_real(self):
        r = self.nat(dport='8080', to='10.0.0.5', tport='80', iface='eth9')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('doing: NAT dstnat tcp/8080 to 10.0.0.5:80', r.stdout)
        self.assertRegex(self.ruleset(), r'iifname "eth9" tcp dport 8080 dnat ip to 10\.0\.0\.5:80 comment "sf-nat-[0-9a-f]{12}"')
        again = self.nat(dport='8080', to='10.0.0.5', tport='80', iface='eth9')
        self.assertNotIn('doing:', again.stdout)
        self.assertIn('is in place', again.stdout)
        other = self.nat(dport='8443', to='10.0.0.6', tport='443')
        self.assertEqual(other.returncode, 0, other.stdout)

        gone = self.nat(dport='8080', to='10.0.0.5', tport='80', iface='eth9', state='absent')
        self.assertIn('doing: take away NAT dstnat tcp/8080', gone.stdout)
        rs = self.ruleset()
        self.assertNotIn('dport 8080', rs, 'the rule is still loaded after it was removed')
        self.assertIn('tcp dport 8443 dnat ip to 10.0.0.6:443', rs)
        self.assertEqual(sorted(p.parent.name for p in (self.fw / 'net').rglob('*') if p.is_file()), ['nat'], 'one file left, and no backup beside it')
        self.assertIn('is not there', self.nat(dport='8080', to='10.0.0.5', tport='80', iface='eth9', state='absent').stdout)
        # and added again, it is there once
        self.nat(dport='8080', to='10.0.0.5', tport='80', iface='eth9')
        self.assertEqual(self.ruleset().count('dport 8080'), 1)

    def test_the_rollback_of_an_add_takes_only_that_rule_and_of_a_remove_puts_it_back_once(self):
        for port in ('1001', '1002', '1003'):
            self.nat(dport=port, to='10.0.0.5')
        r = self.nat(dport='1004', to='10.0.0.5', roll='5')
        self.assertIn('FW-ROLLBACK armed 5', r.stdout)
        self.assertIn('dport 1004', self.ruleset())
        self.undo()
        rs = self.ruleset()
        self.assertNotIn('dport 1004', rs)
        for port in ('1001', '1002', '1003'):
            self.assertIn(f'dport {port}', rs, 'the rollback took a forward it did not add')

        self.nat(dport='1002', to='10.0.0.5', state='absent', roll='5')
        self.assertNotIn('dport 1002', self.ruleset())
        self.undo()
        self.assertEqual(self.ruleset().count('dport 1002 '), 1, 'the rule is back, and only once')
        self.assertIn('is in place', self.nat(dport='1002', to='10.0.0.5').stdout)

    def test_nat_without_a_port_is_every_protocol_and_ranges_are_written_as_nft_takes_them(self):
        snat = self.nat(chain='srcnat', proto='', to='203.0.113.5', src='10.0.0.0/24', iface='wan0')
        self.assertEqual(snat.returncode, 0, snat.stdout + snat.stderr)
        udp = self.nat(proto='udp', to='10.0.0.7', daddr='203.0.113.5')
        self.assertEqual(udp.returncode, 0, udp.stdout + udp.stderr)
        rng = self.nat(dport='8000:8100', to='10.0.0.8')
        self.assertEqual(rng.returncode, 0, rng.stdout + rng.stderr)
        rs = self.ruleset()
        self.assertIn('oifname "wan0" ip saddr 10.0.0.0/24 snat ip to 203.0.113.5', rs)
        self.assertIn('ip daddr 203.0.113.5 meta l4proto udp dnat ip to 10.0.0.7', rs)
        self.assertIn('tcp dport 8000-8100 dnat ip to 10.0.0.8', rs)
        self.assertNotRegex(rs, r'saddr 10\.0\.0\.0/24 tcp snat')

    def test_lists_are_sets_a_drop_and_a_nat_rule_can_use(self):
        for addr in ('10.0.0.0/8', '10.1.0.0/16', '192.168.1.10-192.168.1.20', '2001:db8::/32'):
            r = self.step(f't_fw_set blocked {addr} present ""')
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        drop = self.step('t_fw_list input src blocked tcp 22 "" present ""')
        self.assertEqual(drop.returncode, 0, drop.stdout + drop.stderr)
        fwd = self.step('t_fw_list forward src blocked tcp 8080 "" present ""')
        self.assertEqual(fwd.returncode, 0, fwd.stdout + fwd.stderr)
        nat = self.nat(dport='443', to='10.0.0.5', slist='admins')        # a list nothing was added to yet is an empty set, not an error
        self.assertEqual(nat.returncode, 0, nat.stdout + nat.stderr)
        rs = self.ruleset()
        sets = self.sh('nft -j list sets inet storageforge_net')
        elems = {s['set']['name']: s['set'].get('elem', []) for s in json.loads(sets)['nftables'] if 'set' in s}
        self.assertEqual(set(elems), {'blocked_v4', 'blocked_v6', 'admins_v4', 'admins_v6'})
        self.assertEqual(len(elems['blocked_v4']), 2, 'the overlapping /16 merged into the /8')
        self.assertIn('ip saddr @blocked_v4 tcp dport 22 drop', rs)
        self.assertIn('ip6 saddr @blocked_v6 tcp dport 22 drop', rs)
        self.assertIn('ip saddr @blocked_v4 meta l4proto tcp ct original proto-dst 8080 drop', rs)
        self.assertIn('ip saddr @admins_v4 tcp dport 443 dnat ip to 10.0.0.5', rs)
        self.assertIn('is in place', self.step('t_fw_set blocked 10.1.0.0/16 present ""').stdout)

        self.step('t_fw_set blocked 192.168.1.10-192.168.1.20 absent ""')
        self.assertNotIn('192.168.1.10', self.ruleset())
        self.step('t_fw_list input src blocked tcp 22 "" absent ""')
        self.assertNotIn('dport 22 drop', self.ruleset())

    def test_a_reboot_loads_them_again_through_the_boot_unit(self):
        self.nat(dport='8080', to='10.0.0.5')
        self.step('t_fw_set blocked 198.51.100.0/24 present ""')
        self.step('t_fw_list input src blocked "" "" "" present ""')
        r = self.reboot()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        rs = self.ruleset()
        self.assertIn('tcp dport 8080 dnat ip to 10.0.0.5', rs)
        self.assertIn('elements = { 198.51.100.0/24 }', rs)
        self.assertIn('ip saddr @blocked_v4 drop', rs)

    def test_a_rule_the_firewall_refuses_changes_nothing(self):
        self.nat(dport='8080', to='10.0.0.5')
        before = self.ruleset()
        bad = self.nat(dport='9090', to='10.0.0.999')
        self.assertIn('conflict: the firewall refused NAT dstnat tcp/9090', bad.stdout)
        self.assertEqual(self.ruleset(), before)
        self.assertEqual(len(list((self.fw / 'net' / 'nat').iterdir())), 1)

    def test_a_value_that_is_not_plain_never_reaches_a_file_or_the_timer(self):
        r = self.step('t_fw_set blocked "1.2.3.4;touch $FAKE/owned" present 5')
        self.assertIn('conflict: not a plain address, port or name', r.stdout)
        self.assertFalse((self.fake / 'owned').exists())
        self.assertFalse((self.fake / 'journal').exists())
        self.assertFalse((self.fw / 'net').exists())

    def test_a_report_changes_nothing(self):
        r = self.nat(dport='8080', to='10.0.0.5', apply=False)
        self.assertIn('would: NAT dstnat tcp/8080 to 10.0.0.5', r.stdout)
        self.assertFalse((self.fw / 'net').exists())
        self.assertNotIn('storageforge_net', self.ruleset())

    def test_the_last_rule_gone_takes_the_table_with_it(self):
        self.nat(dport='8080', to='10.0.0.5')
        self.nat(dport='8080', to='10.0.0.5', state='absent')
        self.assertNotIn('storageforge_net', self.ruleset())


IPSET = r'''#!/bin/bash
# keeps each set as a file of its entries
d=$FAKE/ipset; mkdir -p "$d"
case $1 in
  restore) while read -r verb name rest; do
      case $verb in create) touch "$d/$name" ;; flush) : >"$d/$name" ;; add) echo "${rest% -exist}" >>"$d/$name" ;; esac
    done ;;
  list) [[ -e $d/$3 ]] ;;
esac
'''


@unittest.skipUnless(NS_OK and shutil.which('iptables-restore'), 'needs iptables, unshare and nsenter, and a user namespace')
class NatAndListsOnIptables(_NetBash):
    backend = 'iptables'

    def setUp(self):
        super().setUp()
        (self.bin / 'ipset').write_text(IPSET)
        (self.bin / 'ipset').chmod(0o755)

    def test_forwards_ranges_lists_and_a_reboot(self):
        r = self.nat(dport='8000:8100', to='10.0.0.5', iface='eth9')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.nat(chain='srcnat', proto='', to='203.0.113.5', src='10.0.0.0/24')
        nat = self.sh('iptables -t nat -S')
        self.assertIn('-A PREROUTING -j SF-NAT-PRE', nat)
        self.assertIn('-A POSTROUTING -j SF-NAT-POST', nat)
        self.assertRegex(nat, r'-A SF-NAT-PRE -i eth9 -p tcp -m tcp --dport 8000:8100 -m comment --comment sf-nat-\w+ -j DNAT --to-destination 10\.0\.0\.5')
        self.assertRegex(nat, r'-A SF-NAT-POST -s 10\.0\.0\.0/24 -m comment --comment sf-nat-\w+ -j SNAT --to-source 203\.0\.113\.5')
        self.assertIn('is in place', self.nat(dport='8000:8100', to='10.0.0.5', iface='eth9').stdout)

        self.step('t_fw_set blocked 198.51.100.0/24 present ""')
        self.step('t_fw_set blocked 2001:db8::/32 present ""')
        self.assertEqual((self.fake / 'ipset' / 'blocked_v4').read_text().split(), ['198.51.100.0/24'])
        self.assertEqual((self.fake / 'ipset' / 'blocked_v6').read_text().split(), ['2001:db8::/32'])

        self.nat(dport='8000:8100', to='10.0.0.5', iface='eth9', state='absent', roll='5')
        self.assertNotIn('8000:8100', self.sh('iptables -t nat -S'))
        self.undo()
        self.assertEqual(self.sh('iptables -t nat -S').count('8000:8100'), 1)

        r = self.reboot()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('--dport 8000:8100', self.sh('iptables -t nat -S'))


class Steps(Db):
    """What a plan accepts, and the script and playbook it makes."""

    def setUp(self):
        super().setUp()
        self.add('nas', {'collected_at': '2026-11-20T00:00:00+00:00', 'lsblk': blk(('sda', 'S1', 'ext4', 'r'))}, [('/', 'ext4', '/dev/sda1', 3, 'rw')])

    def norm(self, kind, **params):
        return changes.normalize({'name': 'p', 'tasks': [{'type': kind, 'host': 'nas', 'params': params}]})['tasks'][0]['params']

    def test_what_the_script_would_refuse_is_refused_when_the_plan_is_saved(self):
        ok = self.norm('fw-nat', chain='srcnat', action='src-nat', proto='', to_addr='203.0.113.5', source='10.0.0.0/24')
        self.assertEqual((ok['proto'], ok['dport']), ('', ''))
        for bad, why in ((dict(chain='dstnat', action='src-nat', to_addr='10.0.0.5'), 'takes the action dst-nat'),
                         (dict(chain='dstnat', action='dst-nat', proto='', dport='80', to_addr='10.0.0.5'), 'needs the protocol tcp or udp'),
                         (dict(chain='dstnat', action='dst-nat', dport='99999', to_addr='10.0.0.5'), 'not a port'),
                         (dict(chain='dstnat', action='dst-nat', to_addr='10.0.0.5', source='fd00::/8'), 'IPv4 only'),
                         (dict(chain='dstnat', action='dst-nat', to_addr='10.0.0.0/24'), 'is not valid'),
                         (dict(chain='dstnat', action='dst-nat', to_addr='10.0.0.5', src_list='1st'), 'is named by a letter')):
            with self.assertRaises(ValueError) as e:
                self.norm('fw-nat', **bad)
            self.assertIn(why, str(e.exception))
        self.assertEqual(self.norm('fw-set', list_name='mgmt-lan', address='10.0.0.1-10.0.0.9')['address'], '10.0.0.1-10.0.0.9')
        for name, addr in (('1st', '10.0.0.1'), ('ok', '10.0.0.9-10.0.0.1'), ('ok', '10.0.0.1-fd00::1')):
            with self.assertRaises(ValueError):
                self.norm('fw-set', list_name=name, address=addr)
        with self.assertRaises(ValueError):
            self.norm('fw-list', list_name='blocked', proto='', port='22')

    def test_the_script_and_the_playbook_parse_and_pass_shellcheck(self):
        tasks = [{'type': 'fw-nat', 'host': 'nas', 'params': {'chain': 'dstnat', 'action': 'dst-nat', 'proto': 'tcp', 'dport': '8080', 'to_addr': '10.0.0.5', 'dst_addr': '203.0.113.5', 'src_list': 'admins'}},
                 {'type': 'fw-set', 'host': 'nas', 'params': {'list_name': 'admins', 'address': '10.0.0.0/24'}},
                 {'type': 'fw-list', 'host': 'nas', 'params': {'list_name': 'blocked', 'hook': 'forward', 'proto': 'tcp', 'port': '8080'}}]
        plan = changes.normalize({'name': 'p', 'tasks': tasks})
        script = changes.script(self.conn, plan)
        self.assertRegex(script, r"run 1 nas fw-nat '[^']*' dstnat dst-nat tcp 8080 10\.0\.0\.5 '' '' '' 203\.0\.113\.5 admins '' present ''")
        self.assertEqual(subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True).returncode, 0)
        sc = shutil.which('shellcheck') or shutil.which('shellcheck', path=str(Path(os.sys.executable).parent))
        progs = [steps_network.NETRULES, script]
        if sc:
            for text in progs:
                r = subprocess.run([sc, '--severity=error', '-s', 'bash', '-'], input=text, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stdout)
            r = subprocess.run([sc, '-s', 'bash', '-'], input=steps_network.NETRULES, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)
        book = yaml.safe_load(changes.ansible(self.conn, plan))[0]['tasks']
        copies = [t for t in book if 'ansible.builtin.copy' in t and t['ansible.builtin.copy']['dest'] == NETRULES]
        self.assertTrue(copies and copies[0]['ansible.builtin.copy']['content'] == steps_network.NETRULES)
        cmds = [t['ansible.builtin.shell']['cmd'] for t in book if 'ansible.builtin.shell' in t]
        self.assertTrue(any('t_fw_list forward src blocked tcp 8080' in c for c in cmds), cmds)
        for c in cmds:
            self.assertEqual(subprocess.run(['bash', '-n'], input=c, capture_output=True, text=True).returncode, 0, c)

    def test_a_playbook_refuses_a_rollback_timer_instead_of_dropping_it(self):
        plan = changes.normalize({'name': 'p', 'tasks': [{'type': 'fw-set', 'host': 'nas', 'params': {'list_name': 'admins', 'address': '10.0.0.0/24', 'rollback': '5'}}]})
        cmd = [t for t in yaml.safe_load(changes.ansible(self.conn, plan))[0]['tasks'] if 'ansible.builtin.shell' in t][-1]['ansible.builtin.shell']['cmd']
        r = subprocess.run(['bash', '-c', cmd], capture_output=True, text=True, env={**os.environ, 'SF_FW_DIR': tempfile.mkdtemp()})
        self.assertIn('a rollback timer is not available from an Ansible export', r.stderr)


def staged(text):
    from storageforge_index import rostranspiler, routes_network
    return routes_network.tasks_of(rostranspiler.parse(text))


class DslDisabled(unittest.TestCase):
    """disabled=yes is RouterOS's own way to keep a rule and not use it, and the WinBox view's Dis button writes it."""

    def test_a_disabled_rule_parses_and_only_routeros_keeps_it(self):
        from storageforge_index import rostranspiler
        text = ('/ip firewall filter add chain=input protocol=tcp dst-port=22 action=accept\n'
                '/ip firewall filter add chain=input protocol=tcp dst-port=23 action=drop disabled=yes\n'
                '/ip firewall nat add chain=dstnat protocol=tcp dst-port=80 action=dst-nat to-addresses=10.0.0.5 disabled=yes\n'
                '/ip firewall address-list add list=blocked address=198.51.100.0/24 disabled=yes\n')
        stmts = rostranspiler.parse(text)
        self.assertEqual(len(stmts), 4)
        ros = rostranspiler.emit(stmts, 'routeros')
        self.assertEqual(ros['text'].count('disabled=yes'), 3)
        for target in ('nftables', 'iptables', 'openwrt', 'ufw'):
            got = rostranspiler.emit(stmts, target)
            blob = got['text'] + json.dumps(got['files'])
            self.assertIn('22', blob, target)
            self.assertNotIn('dport 23', blob, target)
            self.assertNotIn('198.51.100', blob, target)
            self.assertNotIn('10.0.0.5', blob, target)
            self.assertEqual([n for n in got['notes'] if 'disabled' in n], ['line 2 is disabled, so it is left out', 'line 3 is disabled, so it is left out', 'line 4 is disabled, so it is left out'], target)
        model = rostranspiler.to_model_rules(stmts)
        self.assertEqual([r['dports'] for r in model['rules']], [[22]])
        self.assertEqual(model['nat'], [])

    def test_a_disabled_rule_is_not_staged_and_the_rest_is(self):
        tasks, left = staged('/ip firewall filter add chain=input protocol=tcp dst-port=22 action=accept\n'
                             '/ip firewall filter add chain=input protocol=tcp dst-port=23 action=drop disabled=yes\n')
        self.assertEqual([(t['type'], t['params']['port']) for t in tasks], [('fw-rule', '22')])
        self.assertEqual(len(left), 1)
        self.assertIn('dst-port=23', left[0])
        self.assertIn('disabled, so not staged', left[0])


class DslStaging(unittest.TestCase):
    """Each statement becomes the steps that say all of it, or none, and then `left` says why."""

    def test_nat_keeps_every_match_or_is_not_staged(self):
        tasks, left = staged('/ip firewall nat add chain=dstnat dst-address=203.0.113.5 protocol=tcp dst-port=80,443 action=dst-nat to-addresses=10.0.0.5\n'
                             '/ip firewall nat add chain=dstnat src-address-list=admins protocol=tcp dst-port=22 action=dst-nat to-addresses=10.0.0.6\n'
                             '/ip firewall nat add chain=srcnat src-address=10.0.0.0/24 action=src-nat to-addresses=203.0.113.5\n'
                             '/ip firewall nat add chain=srcnat out-interface=wan action=masquerade\n'
                             '/ip firewall nat add chain=dstnat out-interface=wan protocol=tcp dst-port=81 action=dst-nat to-addresses=10.0.0.7\n'
                             '/ip firewall nat add chain=dstnat protocol=tcp dst-port=82 src-address=!10.0.0.0/8 action=dst-nat to-addresses=10.0.0.7\n')
        nat = [t['params'] for t in tasks]
        self.assertEqual([(p['dst_addr'], p['dport']) for p in nat[:2]], [('203.0.113.5', '80'), ('203.0.113.5', '443')])
        self.assertEqual((nat[2]['src_list'], nat[2]['dport']), ('admins', '22'))
        self.assertEqual((nat[3]['proto'], nat[3]['dport'], nat[3]['source']), ('', '', '10.0.0.0/24'))
        self.assertEqual(len(nat), 4)
        self.assertEqual(len(left), 3)
        self.assertIn('masquerade', left[0])
        self.assertIn('takes in-interface in chain dstnat', left[1])
        self.assertIn('cannot match "not" (src-address)', left[2])

    def test_lists_and_drops_by_list(self):
        tasks, left = staged('/ip firewall address-list add list=blocked address=198.51.100.0/24\n'
                             '/ip firewall address-list add list=mgmt-lan address=10.0.0.10-10.0.0.20\n'
                             '/ip firewall filter add chain=input src-address-list=blocked action=drop\n'
                             '/ip firewall filter add chain=forward src-address-list=blocked protocol=tcp dst-port=8080 action=drop\n'
                             '/ip firewall filter add chain=input src-address-list=mgmt-lan protocol=tcp dst-port=22 action=accept\n'
                             '/ip firewall filter add chain=input dst-address=10.0.0.1 protocol=tcp dst-port=22 action=accept\n')
        self.assertEqual([t['type'] for t in tasks], ['fw-set', 'fw-set', 'fw-list', 'fw-list'])
        self.assertEqual(tasks[1]['params']['address'], '10.0.0.10-10.0.0.20')
        self.assertEqual((tasks[3]['params']['hook'], tasks[3]['params']['port']), ('forward', '8080'))
        self.assertEqual(len(left), 2)
        self.assertIn('an address list is staged only in a drop', left[0])
        self.assertIn('the plan step has no dst-address', left[1])

    def test_interfaces_routes_and_dhcp_say_all_or_nothing(self):
        tasks, left = staged('/interface bridge add name=br0 mtu=9000\n'
                             '/interface bridge port add bridge=br0 interface=eth1\n'
                             '/interface bridge port add bridge=br0 interface=eth2\n'
                             '/interface bridge add name=br1 vlan-filtering=yes\n'
                             '/interface bridge port add bridge=br1 interface=eth3\n'
                             '/interface vlan add name=mgmt interface=eth0 vlan-id=20\n'
                             '/ip address add interface=mgmt address=10.20.0.2/24\n'
                             '/interface vlan add name=eth0.30 interface=eth0 vlan-id=30\n'
                             '/ip route add dst-address=10.9.0.0/16 gateway=10.0.0.1 routing-table=vpn\n'
                             '/ip route add dst-address=10.8.0.0/16 gateway=10.0.0.1 distance=5\n'
                             '/ip dhcp-client add interface=eth4 add-default-route=no\n'
                             '/ip dhcp-client add interface=eth5\n'
                             f'/interface wireguard peers add interface=wg0 public-key={"B" * 43}= endpoint-address=2001:db8::1 endpoint-port=51820 persistent-keepalive=25s\n')
        by = [(t['type'], t['params']) for t in tasks]
        self.assertEqual([k for k, _ in by], ['net-bridge', 'net-mtu', 'net-vlan', 'net-route', 'net-dhcp', 'wg-peer'])
        self.assertEqual((by[0][1]['ports'], by[1][1]['iface'], by[1][1]['mtu']), ('eth1,eth2', 'br0', '9000'))
        self.assertEqual(by[2][1]['vlan_id'], '30')
        self.assertEqual(by[3][1]['metric'], '5')
        self.assertEqual((by[5][1]['endpoint'], by[5][1]['keepalive']), ('[2001:db8::1]:51820', '25'))
        reasons = [re.search(r'\((.*)\)$', x)[1] for x in left]
        self.assertEqual(reasons, ['net-bridge makes a bridge without VLAN filtering', 'br1 is not staged, so nothing on it is',
                                   'net-vlan names the VLAN eth0.20: write name=eth0.20 to stage it', 'mgmt is not staged, so nothing on it is',
                                   'net-route writes the main table, not vpn',
                                   'net-dhcp takes the default route and the DNS servers DHCP gives: add-default-route=no and use-peer-dns=no are not plan steps'])

    def test_every_staged_step_passes_the_plans_own_checks(self):
        tasks, left = staged(f'/interface wireguard peers add interface=wg0 public-key={"B" * 43}= persistent-keepalive=soon\n')
        self.assertEqual(tasks, [])
        self.assertIn('WireGuard peer: Keepalive, seconds', left[0])


try:
    from test_security import Base as RouteBase
except ImportError:
    from tests.test_security import Base as RouteBase


class StageRoute(RouteBase):
    """/api/dsl/stage, as the WinBox view's Stage in Changes button calls it."""

    def test_the_plan_holds_every_match_and_the_answer_says_what_is_left(self):
        dsl = ('/ip firewall nat add chain=dstnat dst-address=203.0.113.5 protocol=tcp dst-port=80 action=dst-nat to-addresses=10.0.0.5\n'
               '/ip firewall nat add chain=srcnat out-interface=wan action=masquerade\n')
        got = self.client.post('/api/dsl/stage', json={'host': 'nas', 'dsl': dsl}).get_json()
        self.assertTrue(got['ok'], got)
        self.assertEqual(got['tasks'], 1)
        self.assertIn('masquerade and redirect are not plan steps', got['left'][0])
        task = changes.get_plan(self.conn, got['plan_id'])['tasks'][0]
        self.assertEqual((task['type'], task['params']['dst_addr'], task['params']['dport'], task['params']['rollback']), ('fw-nat', '203.0.113.5', '80', '10'))

    def test_a_draft_with_nothing_a_step_writes_stages_nothing_and_says_why(self):
        got = self.client.post('/api/dsl/stage', json={'host': 'nas', 'dsl': '/ip firewall filter add chain=input protocol=tcp dst-port=22 action=accept disabled=yes'}).get_json()
        self.assertEqual((got['ok'], got['tasks']), (False, 0))
        self.assertIn('disabled, so not staged', got['left'][0])
        self.assertFalse(self.conn.scalar("SELECT count(*) FROM change_plans WHERE name = 'Network: nas'"))

    def test_the_page_loads_winbox_and_it_is_served(self):
        with self.client.get('/manage') as got:
            page = got.get_data(as_text=True)
        self.assertIn('/winbox.js', page)
        self.assertIn('id="wbnav"', page)
        with self.client.get('/winbox.js') as got:
            self.assertEqual(got.status_code, 200)
            self.assertIn('async function wbApply(m)', got.get_data(as_text=True))


STATIC = Path(steps_network.__file__).parent / 'static'
# A stand-in for the DOM and the page kernel, enough for manage.js and winbox.js to run in node: elements keep their children and
# attributes, buttons keep their handlers, api() answers from RESP and writes down every call, and sfModal hands the form back.
HARNESS_JS = r'''
const vm = require('vm'), fs = require('fs');
class N {
  constructor(tag, attrs) { this.tag = tag; this.attrs = attrs || {}; this.kids = []; this.dataset = {}; this.hidden = false; this.disabled = false;
    this.classList = { toggle() {}, add() {}, remove() {} }; if (this.attrs.onclick) this.onclick = this.attrs.onclick; }
  append(...k) { for (const x of k.flat(Infinity)) if (x != null && x !== false && x !== '') this.kids.push(typeof x === 'object' ? x : String(x)); }
  replaceChildren(...k) { this.kids = []; this._text = undefined; this.append(...k); }
  addEventListener() {}
  setAttribute(k, v) { this.attrs[k] = v; }
  removeAttribute(k) { delete this.attrs[k]; }
  get textContent() { return this._text !== undefined ? this._text : this.kids.map((k) => (typeof k === 'string' ? k : k.textContent)).join(' '); }
  set textContent(v) { this._text = String(v); this.kids = []; }
  get value() { if (this._value !== undefined) return this._value; if (this.tag === 'select') { const o = this.all('option'); const s = o.find((x) => x.attrs.selected) || o[0]; return s ? String(s.attrs.value ?? '') : ''; } return String(this.attrs.value ?? ''); }
  set value(v) { this._value = v; }
  all(tag) { const out = []; const walk = (n) => { for (const k of n.kids) if (typeof k === 'object') { if (!tag || k.tag === tag) out.push(k); walk(k); } }; walk(this); return out; }
  buttons(text) { return this.all('button').filter((b) => !text || b.textContent.includes(text)); }
}
const nodes = {};
const ctx = {
  console, setTimeout, Promise, URLSearchParams, JSON,
  RESP: () => ({}), PERMS: new Set(), HASH: { legacy: false, parts: [], q: new URLSearchParams() }, CALLS: [], MODAL: null, LOADED: [],
  el: (tag, attrs, ...kids) => { const n = new N(tag, attrs); n.append(...kids); return n; },
  Option: function (text, value) { const n = new N('option', { value: value === undefined ? text : value }); n.append(text); return n; },
  $: (sel) => (nodes[sel] = nodes[sel] || new N('div', { id: sel })),
  document: { querySelectorAll: () => [], querySelector: () => null, createElementNS: (ns, tag) => new N(tag) },
  addEventListener() {}, sfOnClick: (b, fn) => { b.onclick = fn; return b; }, sfUnsaved() {}, setMe() {}, toast() {},
  sfRecall: () => '', sfStash() {}, sfParseHash: () => ctx.HASH, sfFormatHash: () => '', sfPushHash() {}, sfReplaceHash() {},
  latest: () => () => true, fmtTime: String, fmtClock: (t) => `T${t}`, follow() {}, confirmDialog: async () => true,
  sfModal: (form) => { ctx.MODAL = form; return { close() {} }; },
  loadMap: () => ctx.LOADED.push('map'), loadNetScan: () => ctx.LOADED.push('scan'),
  MP: { layers: new Set() }, MP_MODES: {},
  api: async (path, opts) => { const body = opts && opts.body ? JSON.parse(opts.body) : undefined; ctx.CALLS.push({ path, method: (opts && opts.method) || 'GET', body });
    const got = ctx.RESP(path, (opts && opts.method) || 'GET', body); return { json: async () => got }; },
};
ctx.can = (p) => ctx.PERMS.has(p);
ctx.globalThis = ctx;
vm.createContext(ctx);
const settle = async (n = 8) => { for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0)); };
ctx.settle = settle;
const submit = (vals) => { const f = ctx.MODAL; ctx.MODAL = null; f.attrs.onsubmit({ preventDefault() {} }); };
ctx.submit = submit;
(async () => {
  vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx, { filename: 'scenario.js' });   // PERMS, HASH and RESP before the page starts
  vm.runInContext(fs.readFileSync(process.argv[3], 'utf8'), ctx, { filename: 'manage.js' });
  vm.runInContext(fs.readFileSync(process.argv[4], 'utf8'), ctx, { filename: 'winbox.js' });
  vm.runInContext(fs.readFileSync(process.argv[5], 'utf8'), ctx, { filename: 'setup.js' });    // before the page's first await returns
  await settle(20);
  const out = await vm.runInContext('(async () => { ' + fs.readFileSync(process.argv[6], 'utf8') + ' })()', ctx, { filename: 'steps.js' });
  process.stdout.write(JSON.stringify(out));
})().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
'''

FLEET = {'machines': [{'name': 'nas', 'kind': 'host', 'target': 'nftables', 'label': 'Linux host'},
                      {'name': 'db', 'kind': 'host', 'target': 'nftables', 'label': 'Linux host'},
                      {'name': 'gw', 'kind': 'device', 'target': 'routeros', 'label': 'MikroTik'}], 'pending': [], 'forwards': []}


@unittest.skipUnless(shutil.which('node'), 'needs node (CI has it)')
class WinBoxInNode(unittest.TestCase):
    """winbox.js and manage.js as a browser runs them, with the page's kernel stood in for."""

    def page(self, perms, setup, steps, hash_parts=('winbox', 'firewall'), host='nas', net=None, fw=None, exp=None, stage=None):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        resp = {'fleet': FLEET, 'network': {'network': net or {'interfaces': []}}, 'firewall': {'firewall': fw or {'readable': True, 'rules': [], 'nat': []}},
                'exposure': {'hosts': [exp] if exp else []}, 'stage': stage or {'ok': True, 'plan_id': 7, 'tasks': 1, 'left': []}}
        (d / 'scenario.js').write_text(f'''
PERMS = new Set({json.dumps(sorted(perms))});
HASH = {{ legacy: false, parts: {json.dumps(list(hash_parts))}, q: new URLSearchParams({json.dumps('host=' + host)}) }};
const R = {json.dumps(resp)};
RESP = (path, method) => {{
  if (path === '/api/me') return {{ username: 'u', permissions: [...PERMS] }};
  if (path === '/api/fleet') return R.fleet;
  if (path.startsWith('/api/network')) return R.network;
  if (path.startsWith('/api/firewall')) return R.firewall;
  if (path.startsWith('/api/exposure')) return R.exposure;
  if (path === '/api/dsl/stage') return R.stage;
  if (path.endsWith('/report')) return {{ id: 3, native: '/ip firewall filter add', unsupported: [], notes: [], can_apply: true }};
  return {{}};
}};
''')
        (d / 'setup.js').write_text(setup)
        (d / 'steps.js').write_text(steps)
        (d / 'h.js').write_text(HARNESS_JS)
        r = subprocess.run(['node', str(d / 'h.js'), str(d / 'scenario.js'), str(STATIC / 'manage.js'), str(STATIC / 'winbox.js'), str(d / 'setup.js'), str(d / 'steps.js')],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    ALL = {'devices.view', 'devices.apply', 'plans.edit', 'security.view', 'map.view', 'netscan.view'}

    def test_stage_posts_once_per_click_and_another_machine_closes_the_answer(self):
        got = self.page(self.ALL, "MG.draft = '/ip firewall filter add chain=input protocol=tcp dst-port=443 action=accept\\n';", r'''
const posts = () => CALLS.filter((c) => c.path === '/api/dsl/stage').length;
const view = $('#mgview');
const before = posts();
await view.buttons('Stage in Changes')[0].onclick();
await settle();
const once = posts();
const drawn = view.textContent;
WB.sub.firewall = 'nat'; await openWinBox('firewall', false);
await openWinBox('interfaces', false);
await view.buttons('Refresh')[0].onclick(); await settle();
wbAppendStmt('ip firewall filter', 'add', { chain: 'input', protocol: 'tcp', 'dst-port': '80', action: 'accept' }); await settle();
const stale = view.textContent;
MG.target = 'db'; await openWinBox('firewall', false); await settle();
return { before, once, after: posts(), drawn, stale, drawer: WB.drawer, bodies: CALLS.filter((c) => c.path === '/api/dsl/stage').map((c) => c.body), left: view.textContent };
''', stage={'ok': True, 'plan_id': 7, 'tasks': 1, 'left': ['/ip firewall nat add action=masquerade  (masquerade and redirect are not plan steps)']})
        self.assertEqual((got['before'], got['once'], got['after']), (0, 1, 1), 'opening the view, tabs, Refresh, a new rule or another target staged the draft again')
        self.assertEqual(got['bodies'], [{'host': 'nas', 'dsl': '/ip firewall filter add chain=input protocol=tcp dst-port=443 action=accept\n'}])
        self.assertIn('Staged 1 step(s) in Change Plan "Network: nas" (#7)', got['drawn'])
        self.assertIn('Not staged: /ip firewall nat add action=masquerade  (masquerade and redirect are not plan steps)', got['drawn'])
        self.assertIn('The draft has changed since this was sent', got['stale'])
        self.assertEqual(got['drawer'], '')
        self.assertNotIn('Staged 1 step', got['left'])

    def test_stage_and_apply_are_offered_only_with_the_permission_their_route_needs(self):
        steps = "return { host: $('#mgview').buttons('Stage in Changes').length, dev: (MG.target = 'gw', await openWinBox('firewall', false), $('#mgview').buttons('Check & Apply').length) };"
        setup = "MG.draft = '/ip firewall filter add chain=input protocol=tcp dst-port=443 action=accept\\n';"
        self.assertEqual(self.page({'devices.view', 'security.view'}, setup, steps), {'host': 0, 'dev': 0})
        self.assertEqual(self.page({'devices.view', 'security.view', 'plans.edit', 'devices.apply'}, setup, steps), {'host': 1, 'dev': 1})

    def test_the_map_follows_map_view(self):
        steps = "return { loaded: LOADED, nav: $('#wbnav').textContent, view: MG.view };"
        only_map = self.page({'map.view'}, '', steps, hash_parts=('map',))
        self.assertEqual(only_map['loaded'], ['map'], 'a role with map.view and nothing else does not reach the map')
        self.assertIn('Network Map', only_map['nav'])
        no_map = self.page({'devices.view'}, '', steps, hash_parts=('map',))
        self.assertEqual(no_map['loaded'], [])
        self.assertNotIn('Network Map', no_map['nav'])

    def test_quick_firewall_stops_a_published_port_in_forward_and_lan_only_drops_the_rest(self):
        net = {'interfaces': [{'name': 'eth0', 'kind': 'ethernet', 'addresses': [{'ip': '192.168.1.10', 'prefix': 24, 'scope': 'global'}]},
                              {'name': 'docker0', 'kind': 'bridge', 'addresses': [{'ip': '172.17.0.1', 'prefix': 16, 'scope': 'global'}]}]}
        exp = {'host': 'nas', 'items': [{'kind': 'published', 'port': 8080, 'proto': 'tcp', 'container': 'web', 'level': 'any', 'addr': '0.0.0.0'},
                                        {'kind': 'listener', 'port': 5432, 'proto': 'tcp', 'level': 'any', 'process': ['postgres']}]}
        got = self.page(self.ALL, "WB.sub.firewall = 'exposure';", r'''
const view = $('#mgview');
const drops = view.buttons('Drop'), lan = view.buttons('Only 192.168.1.0/24');
await drops[0].onclick(); await settle();
await lan[1].onclick(); await settle();
return { draft: MG.draft, lanButtons: lan.length };
''', net=net, exp=exp)
        self.assertEqual(got['lanButtons'], 2)
        self.assertNotIn('172.17', got['draft'])
        tasks, left = staged(got['draft'])
        self.assertEqual(left, [])
        self.assertEqual([(t['params']['hook'], t['params']['action'], t['params']['port'], t['params']['source']) for t in tasks],
                         [('forward', 'deny', '8080', ''), ('input', 'allow', '5432', '192.168.1.0/24'), ('input', 'deny', '5432', '')])

    def test_clone_and_override_keep_the_live_rule_and_parse(self):
        fw = {'readable': True, 'backends': ['iptables'],
              'rules': [{'chain': 'DOCKER-USER', 'hook': None, 'action': 'drop', 'proto': 'tcp', 'dports': [8080], 'comment': "it's; [bad]"},
                        {'chain': 'INPUT', 'hook': 'input', 'action': 'jump:ufw-user-input', 'proto': None, 'dports': []},
                        {'chain': 'INPUT', 'hook': 'input', 'action': None, 'proto': 'tcp', 'dports': [22]},
                        {'chain': 'INPUT', 'hook': 'input', 'action': 'accept', 'proto': 'tcp', 'dports': [22], 'saddr': '10.0.0.0/8,192.168.0.0/16'},
                        {'chain': 'input', 'hook': 'input', 'action': 'accept', 'proto': 'tcp', 'dports': [9090], 'saddr': '@admins'}],
              'nat': [{'chain': 'prerouting', 'hook': 'prerouting', 'action': 'dnat', 'proto': 'tcp', 'dports': [[8000, 8100]], 'to_addr': '10.0.0.5', 'to_port': 80, 'packets': 12, 'bytes': 3400},
                      {'chain': 'postrouting', 'hook': 'postrouting', 'action': 'snat', 'to_addr': None, 'oif': 'wan0', 'dports': []}]}
        got = self.page(self.ALL, '', r'''
const view = $('#mgview');
const rows = view.all('tbody')[0].all('tr').map((tr) => tr.buttons().map((b) => b.textContent));
const filterHeads = view.all('thead')[0].textContent;
const bodyRows = view.all('tbody')[0].all('tr');
await bodyRows[0].buttons('Override')[0].onclick(); submit(); await settle();
await bodyRows[1].buttons('Clone')[0].onclick(); submit(); await settle();
await bodyRows[4].buttons('Clone')[0].onclick(); submit(); await settle();
WB.sub.firewall = 'nat'; await openWinBox('firewall', false);
const natHeads = $('#mgview').all('thead')[0].textContent, natText = $('#mgview').textContent;
const natRows = $('#mgview').all('tbody')[0].all('tr').filter((tr) => tr.buttons('Clone').length);
await natRows[0].buttons('Clone')[0].onclick(); submit(); await settle();
await natRows[1].buttons('Clone')[0].onclick(); submit(); await settle();
return { rows, filterHeads, natHeads, natText, draft: MG.draft };
''', fw=fw)
        self.assertEqual(got['rows'], [['Clone', 'Override'], ['Clone'], ['Clone'], [], ['Clone', 'Override']])
        self.assertNotIn('Hits', got['filterHeads'], 'no filter rule has a counter, so there is no Hits column')
        self.assertIn('Hits', got['natHeads'])
        self.assertIn('12 pkt', got['natText'])
        lines = got['draft'].strip().splitlines()
        self.assertEqual(len(lines), 5)
        self.assertRegex(lines[0], r'chain=forward action=accept protocol=tcp dst-port=8080 .*place-before=0')
        self.assertIn('comment="Override #0: its bad"', lines[0])
        self.assertIn('chain=input action=jump jump-target=ufw-user-input', lines[1])
        self.assertIn('src-address-list=admins', lines[2])
        self.assertRegex(lines[3], r'chain=dstnat action=dst-nat protocol=tcp .*dst-port=8000-8100 to-addresses=10\.0\.0\.5 to-ports=80')
        self.assertRegex(lines[4], r'chain=srcnat action=masquerade .*out-interface=wan0')
        from storageforge_index import rostranspiler
        self.assertEqual(len(rostranspiler.parse(got['draft'])), 5)

    def test_the_dis_button_leaves_a_draft_that_parses(self):
        got = self.page(self.ALL, "MG.draft = '/ip firewall filter add chain=input protocol=tcp dst-port=443 action=accept\\n/ip firewall filter add chain=input protocol=tcp dst-port=22 action=accept\\n';", r'''
await $('#mgview').all('button').filter((b) => b.textContent === 'Dis')[1].onclick(); await settle();
return { draft: MG.draft };
''')
        from storageforge_index import rostranspiler
        stmts = rostranspiler.parse(got['draft'])
        self.assertEqual([s.get('disabled') for s in stmts], [None, 'yes'])
        tasks, left = staged(got['draft'])
        self.assertEqual(([t['params']['port'] for t in tasks], len(left)), (['443'], 1))


class RuleCounters(unittest.TestCase):
    """The Hits column shows what the backend counted: nft's counter statement and RouterOS's bytes and packets."""

    def test_nft_counters_are_carried_and_a_rule_without_one_has_none(self):
        from storageforge_index import firewall
        doc = {'nftables': [
            {'chain': {'family': 'inet', 'table': 'f', 'name': 'input', 'type': 'filter', 'hook': 'input', 'prio': 0, 'policy': 'drop'}},
            {'rule': {'family': 'inet', 'table': 'f', 'chain': 'input', 'expr': [
                {'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}}, 'right': 22}},
                {'counter': {'packets': 12, 'bytes': 3400}}, {'accept': None}]}},
            {'rule': {'family': 'inet', 'table': 'f', 'chain': 'input', 'expr': [
                {'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}}, 'right': 80}}, {'counter': 'named'}, {'accept': None}]}}]}
        rules = firewall.parse_nft(json.dumps(doc))['rules']
        self.assertEqual([(r['dports'], r['action'], r.get('packets'), r.get('bytes')) for r in rules], [([22], 'accept', 12, 3400), ([80], 'accept', None, None)])

    @unittest.skipUnless(shutil.which('nft') and NS_OK, 'needs nft in a user namespace')
    def test_a_real_nft_counter_reads_back(self):
        from storageforge_index import firewall
        out = subprocess.run(['unshare', '-rn', 'bash', '-c', "nft add table inet f; nft add chain inet f input '{ type filter hook input priority 0; }'; "
                              "nft add rule inet f input tcp dport 22 counter accept; nft -j list ruleset"], capture_output=True, text=True).stdout
        rule = firewall.parse_nft(out)['rules'][0]
        self.assertEqual((rule['dports'], rule['packets'], rule['bytes']), ([22], 0, 0))

    def test_routeros_bytes_and_packets(self):
        from storageforge_index import routeros
        fw = routeros.firewall({'filter': [{'.id': '*1', 'chain': 'input', 'action': 'accept', 'protocol': 'tcp', 'dst-port': '22', 'bytes': '5000', 'packets': '40'},
                                           {'.id': '*2', 'chain': 'input', 'action': 'drop'}],
                                'nat': [{'.id': '*3', 'chain': 'dstnat', 'action': 'dst-nat', 'to-addresses': '10.0.0.5', 'bytes': '7', 'packets': '1'}]})
        self.assertEqual([(r.get('packets'), r.get('bytes')) for r in fw['rules']], [(40, 5000), (None, None)])
        self.assertEqual((fw['nat'][0]['packets'], fw['nat'][0]['bytes']), (1, 7))
        self.assertEqual(fw['rules'][0]['unmodelled'], [])
