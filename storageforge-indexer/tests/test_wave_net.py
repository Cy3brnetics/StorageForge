"""The network stack of the WinBox view, end to end: NAT rules, address lists and drops by address list (steps_network.py) run
against the real nft and iptables in a network namespace of this user's own, which lives across runs as a host's firewall does,
and can be thrown away to stand for a reboot; the network language staged as plan steps (routes_network.tasks_of and
/api/dsl/stage); the parsers' rule counters; and winbox.js driven in node with a stand-in for the DOM."""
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
