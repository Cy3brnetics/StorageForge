"""Access rules (accessrules.py): first match and default deny, what a rule may match on for each kind of target, shared lists, time
windows, the nftables table a StorageForge network member loads on sf0 (steps_sfnetrules.py), its counters and drop log read back, the
tables of migration 099, the routes, and the step that will not run without a rollback timer."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import dbfactory
from storageforge_index import accessrules as ar, alerts, changes, firewall, server, steps_infra, steps_sfnetrules, users
from storageforge_index.db import MIGRATIONS
from signin import sign_in

PW = 'correct horse battery staple 9'
NET = {'range': '10.203.0.0/20', 'range6': 'fd53:466e:7400::/64', 'port': 51903, 'topology': 'mesh', 'controller': 'ctl', 'members': [
    {'host': 'ctl', 'address': '10.203.0.1', 'address6': 'fd53:466e:7400::1', 'state': 'active'},
    {'host': 'nas', 'address': '10.203.0.2', 'address6': 'fd53:466e:7400::2', 'state': 'active'},
    {'host': 'pi', 'address': '10.203.0.3', 'state': 'pending'},
    {'host': 'old (revoked 10.203.0.9)', 'address': '10.203.0.9', 'state': 'revoked'}]}
LISTS = {'office': ['192.168.10.0/24', '2001:db8::/48', '10.0.0.1-10.0.0.9'], 'eu-only': ['country:DE', 'country:FR'], 'empty': []}


def rules(*raw, kind='sfnet', lists=LISTS):
    return ar.validate_rules(list(raw), kind, lists)


class Validate(unittest.TestCase):
    def bad(self, rule, kind='sfnet', text=''):
        with self.assertRaises(ar.AccessError) as cm:
            ar.validate(rule, kind, LISTS)
        self.assertIn(text, str(cm.exception))

    def test_an_allow_names_its_source_and_any_is_written_out(self):
        self.bad({'action': 'allow', 'match': {'protocol': 'tcp', 'ports': ['22']}}, text='names where it comes from')
        r = ar.validate({'action': 'allow', 'match': {'source': 'ANY', 'protocol': 'tcp', 'ports': '22'}})
        self.assertEqual(r['match'], {'source': ['any'], 'protocol': 'tcp', 'ports': ['22']})
        self.bad({'action': 'allow', 'match': {'source': ['any', '10.0.0.1']}}, text='already takes every address')
        # a deny without a source is a deny of everything that matches the rest
        self.assertEqual(ar.validate({'action': 'deny', 'match': {'protocol': 'udp'}})['match'], {'protocol': 'udp'})

    def test_tcp_udp_and_sfnet_refuse_what_only_http_has(self):
        for f, v in (('path', '/x'), ('path_exact', '/health'), ('path_regex', '^/a'), ('methods', ['GET']), ('hosts', ['a.example']),
                     ('users', ['alice']), ('groups', ['admins'])):
            for kind in ('tcp', 'udp', 'sfnet'):
                self.bad({'action': 'deny', 'match': {f: v}}, kind, 'HTTP resources only')
            self.assertIn(f, ar.validate({'action': 'deny', 'match': {f: v}}, 'http')['match'])

    def test_sfnet_has_no_geoip_crowdsec_or_login(self):
        for f, v in (('country', ['DE']), ('asn', [3320]), ('crowdsec', 'banned')):
            self.bad({'action': 'deny', 'match': {f: v}}, 'sfnet', 'SF Edge only')
            self.assertIn(f, ar.validate({'action': 'deny', 'match': {f: v}}, 'tcp')['match'])
        self.bad({'action': 'allow-no-login', 'match': {'source': ['any']}}, 'sfnet', 'needs a login')
        self.bad({'action': 'require-group', 'match': {'source': ['any']}, 'groups': ['a']}, 'tcp', 'needs a login')
        self.bad({'action': 'allow', 'match': {'source': ['@eu-only']}}, 'sfnet', 'only SF Edge can match')
        self.bad({'action': 'allow', 'match': {'source': ['member:nas']}}, 'http', 'only its rules can')
        self.bad({'action': 'allow', 'match': {'source': ['any'], 'to': ['nas']}}, 'http', 'storage network rules')

    def test_ports_days_hours_and_names(self):
        self.bad({'action': 'deny', 'match': {'ports': ['22']}}, text='protocol tcp or udp')
        self.bad({'action': 'deny', 'match': {'protocol': 'tcp', 'ports': ['70000']}}, text='not a port')
        self.bad({'action': 'deny', 'match': {'protocol': 'tcp', 'ports': ['90-80']}}, text='not a port')
        self.bad({'action': 'deny', 'match': {'days': ['someday']}}, text='not a day')
        self.bad({'action': 'deny', 'match': {'hours': '8-18'}}, text='HH:MM-HH:MM')
        self.bad({'action': 'deny', 'match': {'hours': '08:00-08:00'}}, text='empty')
        self.bad({'action': 'allow', 'match': {'source': ['@nolist']}}, text='no list named nolist')
        self.bad({'action': 'allow', 'match': {'source': ['10.0.0.300']}}, text='not an address')
        self.bad({'action': 'deny', 'match': {'nonsense': 1}}, text='does not match on nonsense')
        self.bad({'action': 'require-group', 'match': {'source': ['any']}}, 'http', 'names the Authelia groups')
        self.bad({'action': 'allow', 'match': {'source': ['any']}, 'groups': ['a']}, 'http', 'only require-group')
        self.bad({'action': 'deny', 'match': {'path_regex': '('}}, 'http', 'does not compile')
        r = ar.validate({'action': 'deny', 'match': {'protocol': 'TCP', 'ports': ['80:90', '22-22'], 'days': ['Monday', 'sat'], 'hours': '22:00-06:00'}})
        self.assertEqual(r['match'], {'protocol': 'tcp', 'ports': ['80-90', '22'], 'days': ['mon', 'sat'], 'hours': '22:00-06:00'})
        # all seven days is no condition at all
        self.assertNotIn('days', ar.validate({'action': 'deny', 'match': {'days': list(ar.DAYS)}})['match'])

    def test_lists(self):
        self.assertEqual(ar.validate_list('home-addresses', '10.0.0.0/8, 10.0.0.0/8 country:de ASN:as3320 fd00::1-fd00::9')['entries'],
                         ['10.0.0.0/8', 'country:DE', 'asn:3320', 'fd00::1-fd00::9'])
        for bad in ('Home Addresses', '-x', 'a' * 41):
            with self.assertRaises(ar.AccessError):
                ar.validate_list(bad, [])
        for bad in ('country:Germany', 'asn:x', '10.0.0.9-10.0.0.1', 'nowhere'):
            with self.assertRaises(ar.AccessError):
                ar.validate_list('x', [bad])

    def test_a_rules_position_is_in_its_error(self):
        with self.assertRaises(ar.AccessError) as cm:
            rules({'action': 'deny', 'match': {}}, {'action': 'nope'})
        self.assertTrue(str(cm.exception).startswith('rule 2:'))


class FirstMatch(unittest.TestCase):
    """A table of packets against one ordered list: the first rule that matches decides, and nothing matching is deny."""

    def test_first_match_and_default_deny(self):
        rs = rules({'action': 'deny', 'match': {'source': ['10.203.0.3'], 'protocol': 'tcp', 'ports': ['2049']}},
                   {'action': 'allow', 'match': {'source': ['10.203.0.0/24'], 'protocol': 'tcp', 'ports': ['2049', '111']}},
                   {'action': 'allow', 'match': {'source': ['@office'], 'protocol': 'tcp', 'ports': ['445', '139']}},
                   {'action': 'allow', 'match': {'source': ['10.0.0.5'], 'protocol': 'udp'}})
        table = [
            ({'source': '10.203.0.3', 'protocol': 'tcp', 'port': 2049}, 'deny', 0),        # the deny comes first, though rule 2 matches too
            ({'source': '10.203.0.4', 'protocol': 'tcp', 'port': 2049}, 'allow', 1),
            ({'source': '10.203.0.4', 'protocol': 'tcp', 'port': 111}, 'allow', 1),
            ({'source': '10.203.0.4', 'protocol': 'udp', 'port': 2049}, 'deny', None),     # nothing allows udp from there: the default
            ({'source': '192.168.10.7', 'protocol': 'tcp', 'port': 445}, 'allow', 2),       # by the list
            ({'source': '10.0.0.5', 'protocol': 'tcp', 'port': 445}, 'allow', 2),          # 10.0.0.1-10.0.0.9 is on the list too
            ({'source': '10.0.0.10', 'protocol': 'tcp', 'port': 445}, 'deny', None),
            ({'source': '2001:db8:0:1::5', 'protocol': 'tcp', 'port': 139}, 'allow', 2),
            ({'source': '10.0.0.5', 'protocol': 'udp', 'port': 53}, 'allow', 3),
            ({'source': '8.8.8.8', 'protocol': 'tcp', 'port': 22}, 'deny', None),
        ]
        for packet, action, index in table:
            got = ar.evaluate(rs, packet, LISTS)
            self.assertEqual((got['action'], got['index'], got['default']), (action, index, index is None), packet)

    def test_an_empty_list_of_rules_denies_everything(self):
        self.assertEqual(ar.evaluate([], {'source': '10.0.0.1', 'protocol': 'tcp', 'port': 22})['action'], 'deny')

    def test_time_windows(self):
        rs = rules({'action': 'allow', 'match': {'source': ['any'], 'days': ['mon', 'tue'], 'hours': '22:00-06:00'}},
                   {'action': 'allow', 'match': {'source': ['any'], 'hours': '08:00-18:00'}})
        for day, at, index in (('mon', '23:30', 0), ('tue', '05:59:59', 0), ('mon', '06:00', 0), ('mon', '06:00:01', None),
                               ('wed', '23:30', None), ('wed', '08:00', 1), ('sun', '18:00', 1), ('sun', '18:00:01', None), ('mon', None, None)):
            got = ar.evaluate(rs, {'source': '10.0.0.1', 'day': day, 'time': at})
            self.assertEqual(got['index'], index, (day, at))
        import datetime as dt
        self.assertEqual(ar.at_time(dt.datetime(2026, 12, 14, 23, 5, 9)), {'day': 'mon', 'time': '23:05:09'})

    def test_http_fields(self):
        rs = rules({'action': 'allow-no-login', 'match': {'source': ['any'], 'path_exact': '/health', 'methods': ['GET']}},
                   {'action': 'deny', 'match': {'source': ['@eu-only'], 'path': '/admin'}},
                   {'action': 'require-group', 'match': {'source': ['any'], 'hosts': ['*.example.com']}, 'groups': ['admins']},
                   {'action': 'allow', 'match': {'source': ['any'], 'users': ['alice']}}, kind='http')
        def ev(**p):
            return ar.evaluate(rs, {'source': '203.0.113.9', **p}, LISTS)
        self.assertEqual(ev(path='/health', method='GET')['action'], 'allow-no-login')
        self.assertEqual(ev(path='/health', method='POST')['action'], 'deny')                     # no host: nothing else matches
        self.assertEqual(ev(path='/admin/x', country='DE', host='a.example.com')['index'], 1)
        self.assertEqual(ev(path='/admin/x', country='US', host='a.example.com')['action'], 'login')   # require-group, not logged in yet
        self.assertEqual(ev(path='/', host='a.example.com', user='bob', groups=['staff'])['action'], 'deny')
        self.assertEqual(ev(path='/', host='a.example.com', user='bob', groups=['admins'])['action'], 'require-group')
        self.assertEqual(ev(path='/', host='other.org', user='alice')['index'], 3)
        self.assertTrue(ev(path='/', host='other.org', user='bob')['default'])
        self.assertTrue(ar.evaluate(rs, {'source': '1.2.3.4', 'path': '/admin', 'asn': 1}, LISTS)['default'])

    def test_crowdsec_and_asn(self):
        rs = rules({'action': 'deny', 'match': {'crowdsec': 'banned'}}, {'action': 'allow', 'match': {'source': ['any'], 'asn': [3320]}}, kind='tcp')
        self.assertEqual(ar.evaluate(rs, {'source': '1.2.3.4', 'crowdsec': True, 'asn': 3320})['index'], 0)
        self.assertEqual(ar.evaluate(rs, {'source': '1.2.3.4', 'crowdsec': False, 'asn': 3320})['index'], 1)
        self.assertTrue(ar.evaluate(rs, {'source': '1.2.3.4', 'asn': 1})['default'])


class Sfnet(unittest.TestCase):
    def test_storageforge_needs_its_own_rules_before_any_stored_one(self):
        rs = rules({'action': 'deny', 'match': {}})          # deny everything, first
        def ev(packet, host='nas'):
            return ar.sfnet_evaluate(NET, host, rs, packet, LISTS, ssh_port=2222)
        ssh = ev({'source': '10.203.0.1', 'protocol': 'tcp', 'port': 2222})
        self.assertEqual((ssh['action'], ssh['rule']['self']), ('allow', 'ssh'))
        self.assertEqual(ev({'source': 'fd53:466e:7400::1', 'protocol': 'tcp', 'port': 2222})['rule']['self'], 'ssh')
        self.assertEqual(ev({'source': '10.203.0.3', 'protocol': 'tcp', 'port': 2222})['action'], 'deny')          # another member is not the controller
        self.assertEqual(ev({'source': '10.203.0.3', 'protocol': 'tcp', 'port': 7843})['action'], 'deny')          # nas is not the controller
        self.assertEqual(ev({'source': '10.203.0.3', 'protocol': 'tcp', 'port': 7843}, 'ctl')['rule']['self'], 'agent')
        self.assertEqual(ev({'source': '10.203.0.3', 'protocol': 'tcp', 'port': 50000, 'state': 'established'})['rule']['self'], 'established')
        self.assertEqual(ev({'source': '10.203.0.3', 'protocol': 'icmp', 'icmp_error': True})['rule']['self'], 'icmp')
        self.assertEqual(ev({'source': '10.203.0.3', 'protocol': 'icmp'})['action'], 'deny')                       # a ping is not an error

    def test_to_and_member_sources(self):
        rs = rules({'action': 'allow', 'match': {'source': ['member:pi'], 'to': ['nas'], 'protocol': 'tcp', 'ports': ['2049']}})
        self.assertEqual(ar.sfnet_evaluate(NET, 'nas', rs, {'source': '10.203.0.3', 'protocol': 'tcp', 'port': 2049})['index'] is not None, True)
        self.assertTrue(ar.sfnet_evaluate(NET, 'ctl', rs, {'source': '10.203.0.3', 'protocol': 'tcp', 'port': 2049})['default'])
        self.assertTrue(ar.sfnet_evaluate(NET, 'nas', rs, {'source': '10.203.0.9', 'protocol': 'tcp', 'port': 2049})['default'])  # revoked

    def test_the_table(self):
        rs = rules({'action': 'deny', 'match': {'source': ['10.203.0.3'], 'protocol': 'udp'}, 'comment': 'no udp from pi'},
                   {'action': 'allow', 'match': {'source': ['@office', 'member:pi'], 'protocol': 'tcp', 'ports': ['445'], 'days': ['mon'], 'hours': '22:00-06:00'}},
                   {'action': 'allow', 'match': {'source': ['any'], 'to': ['ctl'], 'protocol': 'icmp'}})
        text = ar.sfnet_ruleset(NET, 'nas', rs, LISTS, 'sf0', 2222)
        lines = [x.strip() for x in text.splitlines()]
        self.assertIn('iifname != "sf0" return', lines)
        order = [i for i, x in enumerate(lines) if 'comment "sfnet-' in x]
        names = [re.search(r'comment "(sfnet-[^"]+)"', lines[i])[1] for i in order]
        # the members it hears from, the self rules, the stored rules for it in order, then the log and the drop
        self.assertEqual(names[:4], ['sfnet-from-ctl', 'sfnet-from-ctl', 'sfnet-from-pi', 'sfnet-self-invalid'])
        self.assertEqual(names[4:11], ['sfnet-self-established', 'sfnet-self-ssh', 'sfnet-self-ssh', 'sfnet-self-echo', 'sfnet-self-echo',
                                       'sfnet-self-icmp', 'sfnet-self-icmp'])
        self.assertEqual(names[-4:], ['sfnet-drop-log', 'sfnet-default-deny', 'sfnet-fwd-to-edge', 'sfnet-fwd-from-edge'])
        self.assertEqual(set(names[11:-4]), {f'sfnet-rule-{ar.rule_key(rs[0])}', f'sfnet-rule-{ar.rule_key(rs[1])}'})   # rule 3 is for ctl only
        self.assertIn('ip saddr { 10.203.0.1 } tcp dport { 2222 } counter accept comment "sfnet-self-ssh"', lines)
        self.assertIn('limit rate 10/minute burst 20 packets log prefix "sf-sfnet-drop " level warn comment "sfnet-drop-log"', lines)
        self.assertEqual(lines[-8:], ['counter drop comment "sfnet-default-deny"', '}', 'chain forward {', 'type filter hook forward priority -140; policy accept;',
                                      'iifname "sf0" oifname "sfe-*" counter drop comment "sfnet-fwd-to-edge"',
                                      'iifname "sfe-*" oifname "sf0" counter drop comment "sfnet-fwd-from-edge"', '}', '}'])
        self.assertIn('set l_office_v4 {', lines)
        self.assertIn('elements = { 10.0.0.1, 10.0.0.2/31, 10.0.0.4/30, 10.0.0.8/31, 192.168.10.0/24 }', lines)
        self.assertEqual(sum('meta hour' in x for x in lines), 6)          # across midnight: two windows, for the v4 list, the v6 list and pi
        self.assertNotIn('7843', text)                                      # the receiver is on the controller's member only
        self.assertIn('tcp dport { 7843 }', ar.sfnet_ruleset(NET, 'ctl', rs, LISTS))
        with self.assertRaises(ar.AccessError):
            ar.sfnet_ruleset(NET, 'old (revoked 10.203.0.9)', rs, LISTS)
        with self.assertRaises(ar.AccessError):
            ar.sfnet_ruleset(NET, 'nas', rs, {})                            # a list a rule names is gone
        with self.assertRaises(ar.AccessError):
            ar.sfnet_ruleset(NET, 'nas', rs, LISTS, 'sf0; drop')

    def test_echo_from_inside_the_range_at_ten_a_second_from_each_source(self):
        lines = [x.strip() for x in ar.sfnet_ruleset(NET, 'nas', [], LISTS).splitlines()]
        # a bucket per source address: one member pinging hard cannot use up the probes of the others (test_fwrules_v2.Echo sends them)
        self.assertIn('ip saddr { 10.203.0.0/20 } icmp type echo-request update @sfnet_echo4 { ip saddr limit rate 10/second } counter accept '
                      'comment "sfnet-self-echo"', lines)
        self.assertIn('ip6 saddr { fd53:466e:7400::/64 } icmpv6 type echo-request update @sfnet_echo6 { ip6 saddr limit rate 10/second } counter accept '
                      'comment "sfnet-self-echo"', lines)
        self.assertIn('set sfnet_echo4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 1m; }', lines)
        self.assertIn('set sfnet_echo6 { type ipv6_addr; size 65535; flags dynamic,timeout; timeout 1m; }', lines)
        self.assertFalse(any('echo-request limit rate' in x for x in lines), 'no one bucket shared by every source')
        # ahead of every stored rule, so a stored deny of icmp cannot stop the probe
        deny = rules({'action': 'deny', 'match': {'source': ['any'], 'protocol': 'icmp'}})
        got = ar.sfnet_evaluate(NET, 'nas', deny, {'source': '10.203.0.3', 'protocol': 'icmp', 'echo': True})
        self.assertEqual((got['action'], got['rule']['self']), ('allow', 'echo'))
        # an echo from outside the range, or any other ICMP from inside it, is not let in by it
        self.assertTrue(ar.sfnet_evaluate(NET, 'nas', [], {'source': '192.168.1.5', 'protocol': 'icmp', 'echo': True})['default'])
        self.assertTrue(ar.sfnet_evaluate(NET, 'nas', [], {'source': '10.203.0.3', 'protocol': 'icmp'})['default'])
        v4only = {**NET, 'range6': None}
        self.assertNotIn('icmpv6 type echo-request', ar.sfnet_ruleset(v4only, 'nas', [], LISTS))

    def test_the_forward_chain_drops_between_the_network_and_edge_both_ways(self):
        text = ar.sfnet_ruleset(NET, 'nas', [], LISTS, 'sfn1')
        fwd = text[text.index('  chain forward {'):]
        self.assertIn('type filter hook forward priority -140; policy accept;', fwd)
        # the network's own interface name, never a literal sf0
        self.assertIn('iifname "sfn1" oifname "sfe-*" counter drop comment "sfnet-fwd-to-edge"', fwd)
        self.assertIn('iifname "sfe-*" oifname "sfn1" counter drop comment "sfnet-fwd-from-edge"', fwd)
        self.assertNotIn('sf0', fwd)
        # nothing else is dropped there: forwarding between members (a hub) is not this chain's to stop
        self.assertEqual(fwd.count(' drop '), 2)
        self.assertNotIn('accept comment', fwd)

    def test_without_a_controller_member_the_ssh_rule_takes_what_it_is_given(self):
        net = {**NET, 'controller': None}
        self.assertNotIn('sfnet-self-ssh', ar.sfnet_ruleset(net, 'nas', [], LISTS))
        self.assertIn('ip saddr { 10.203.0.250 } tcp dport { 22 }', ar.sfnet_ruleset(net, 'nas', [], LISTS, controller_addresses=['10.203.0.250']))

    def test_findings(self):
        rs = rules({'action': 'allow', 'match': {'source': ['any'], 'protocol': 'tcp', 'ports': ['22']}},
                   {'action': 'deny', 'match': {}},
                   {'action': 'allow', 'match': {'source': ['@empty']}})
        codes = [(f['rule'], f['code']) for f in ar.findings('sfnet', rs, LISTS)]
        self.assertEqual(codes, [(1, 'public'), (3, 'shadowed'), (3, 'empty-list')])
        now = 1_800_000_000
        old, k = now - 40 * 86400, ar.rule_key(rs[0])
        self.assertIn((1, 'unmatched'), [(f['rule'], f['code']) for f in ar.findings('sfnet', rs, LISTS, {k: {'first_seen': old, 'last_hit': None}}, now)])
        self.assertIn((1, 'unmatched'), [(f['rule'], f['code']) for f in ar.findings('sfnet', rs, LISTS, {k: {'first_seen': old, 'last_hit': old + 86400}}, now)])
        for h in ({'first_seen': old, 'last_hit': now - 86400}, {'first_seen': now - 86400, 'last_hit': None}):
            self.assertNotIn('unmatched', [f['code'] for f in ar.findings('sfnet', rs, LISTS, {k: h}, now)])
        web = rules({'action': 'allow-no-login', 'match': {'source': ['any'], 'path': '/hooks/'}},
                    {'action': 'allow-no-login', 'match': {'source': ['any'], 'path_exact': '/health'}}, kind='http')
        self.assertEqual([(f['rule'], f['code']) for f in ar.findings('edge:files', web, LISTS) if f['code'] == 'no-login-wide'], [(1, 'no-login-wide')])
        self.assertIn('everyone on the internet', ar.findings('edge:files', web, LISTS)[0]['text'])

    def test_drop_log_lines(self):
        line = ('sf-sfnet-drop IN=sf0 OUT= MAC= SRC=10.203.0.3 DST=10.203.0.2 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=4242 DF PROTO=TCP '
                'SPT=51515 DPT=3306 WINDOW=64240 RES=0x00 SYN URGP=0')
        self.assertEqual(ar.parse_drop(line), {'iface': 'sf0', 'source': '10.203.0.3', 'dest': '10.203.0.2', 'protocol': 'tcp', 'port': 3306})
        self.assertEqual(ar.parse_drop('[12345.6789] ' + line)['port'], 3306)
        self.assertEqual(ar.parse_drop('sf-sfnet-drop IN=sf0 OUT= SRC=fd53:466e:7400::3 DST=fd53:466e:7400::2 LEN=104 PROTO=ICMPv6 TYPE=128')['port'], None)
        self.assertIsNone(ar.parse_drop('IN=eth0 SRC=1.2.3.4 DPT=22'))

    def test_counters_from_a_reading(self):
        reading = {'firewall': {'readable': True, 'chains': [{'table': ar.TABLE}], 'rules': [
            {'table': 'inet storageforge_sfnet', 'comment': 'sfnet-rule-r-1', 'packets': 3, 'bytes': 300},
            {'table': ar.TABLE, 'comment': 'sfnet-rule-r-1', 'packets': 2, 'bytes': 100},
            {'table': ar.TABLE, 'comment': 'sfnet-from-pi', 'packets': 9, 'bytes': 900},
            {'table': 'other', 'comment': 'sfnet-rule-r-1', 'packets': 50, 'bytes': 5}]}}
        self.assertEqual(ar.counters_of(reading), {'sfnet-rule-r-1': {'packets': 5, 'bytes': 400}, 'sfnet-from-pi': {'packets': 9, 'bytes': 900}})
        self.assertTrue(ar.loaded(reading))
        self.assertFalse(ar.loaded({'firewall': {'readable': True, 'chains': [], 'rules': []}}))
        self.assertIsNone(ar.loaded({'firewall': {'readable': False}}))


def nft_namespace() -> bool:
    """Whether nft can work in a network namespace of this user's own (unshare -rn), which needs no root."""
    if not (shutil.which('nft') and shutil.which('unshare')):
        return False
    return subprocess.run(['unshare', '-rn', 'nft', 'list', 'ruleset'], capture_output=True).returncode == 0


@unittest.skipUnless(nft_namespace(), 'needs nft and unshare -rn')
class NftCheck(unittest.TestCase):
    """The tables nft itself reads, in check mode and loaded for real in a namespace of the test's own, and their counters read back
    the way an infra reading reads them (nft -j, firewall.py)."""

    def nft(self, *args, text=''):
        return subprocess.run(['unshare', '-rn', 'bash', '-c', *args], input=text, capture_output=True, text=True, timeout=60)

    def every_kind_of_rule(self):
        return rules({'action': 'deny', 'match': {'source': ['10.203.0.3'], 'protocol': 'udp'}},
                     {'action': 'allow', 'match': {'source': ['@office', 'member:pi', 'fd00::1'], 'protocol': 'tcp', 'ports': ['445', '8000-8100'],
                                                   'days': ['mon', 'fri'], 'hours': '22:00-06:00'}},
                     {'action': 'allow', 'match': {'source': ['member:ctl'], 'protocol': 'udp', 'ports': ['2049']}},
                     {'action': 'allow', 'match': {'source': ['any'], 'protocol': 'icmp', 'hours': '08:00-18:00'}},
                     {'action': 'deny', 'match': {'source': ['10.0.0.0/8'], 'protocol': 'tcp'}},
                     {'action': 'allow', 'match': {'source': ['@empty']}})

    def test_every_table_passes_nft_check_mode(self):
        rs = self.every_kind_of_rule()
        for host in ('ctl', 'nas', 'pi'):
            text = ar.sfnet_ruleset(NET, host, rs, LISTS, 'sf0', 22)
            # as storageforge-fwrules loads it: the table made if missing, deleted, and written again, in one transaction
            p = self.nft('{ echo "table inet storageforge_sfnet {}"; echo "delete table inet storageforge_sfnet"; cat; } | nft -c -f -', text=text)
            self.assertEqual(p.returncode, 0, f'{host}: {p.stderr}\n{text}')

    def test_nft_refuses_a_broken_table(self):
        text = ar.sfnet_ruleset(NET, 'nas', [], LISTS).replace('counter drop comment "sfnet-default-deny"', 'counter dorp')
        self.assertNotEqual(self.nft('nft -c -f -', text=text).returncode, 0)

    def test_loaded_its_counters_read_back_as_a_reading_reads_them(self):
        rs = self.every_kind_of_rule()
        text = ar.sfnet_ruleset(NET, 'nas', rs, LISTS)
        p = self.nft('nft -f - && nft -j list table inet storageforge_sfnet', text=text)
        self.assertEqual(p.returncode, 0, p.stderr)
        model = firewall.parse_nft(p.stdout)
        got = ar.counters_of({'firewall': {'readable': True, **model}})
        want = {'sfnet-from-ctl', 'sfnet-from-pi', 'sfnet-self-invalid', 'sfnet-self-established', 'sfnet-self-ssh', 'sfnet-self-icmp',
                'sfnet-self-echo', 'sfnet-default-deny', 'sfnet-fwd-to-edge', 'sfnet-fwd-from-edge', *(f'sfnet-rule-{ar.rule_key(r)}' for r in rs[:5])}
        self.assertEqual(set(got) - {'sfnet-drop-log'}, want)
        self.assertTrue(all(c == {'packets': 0, 'bytes': 0} for c in got.values()))
        self.assertEqual([(c['table'], c['hook'], c['policy']) for c in model['chains']],
                         [('inet storageforge_sfnet', 'input', 'accept'), ('inet storageforge_sfnet', 'forward', 'accept')])
        inp = [r for r in model['rules'] if r.get('chain') == 'input']
        self.assertEqual([r['action'] for r in inp][-1], 'drop')          # the policy is accept: the drop is the last rule
        self.assertTrue(ar.loaded({'firewall': {'readable': True, **model}}))


class Tables(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)

    def test_the_two_databases_have_the_same_tables_and_columns(self):
        def shape(dialect):
            text = (Path(MIGRATIONS) / dialect / '099_access_rules.sql').read_text()
            out = {}
            for name, body in re.findall(r'CREATE TABLE (\w+) \((.*?)\n\);', text, re.S):
                out[name] = [line.split()[0] for line in body.strip().splitlines() if line.strip() and not line.strip().startswith('PRIMARY')]
            return out
        self.assertEqual(shape('sqlite'), shape('postgres'))
        self.assertEqual(sorted(shape('sqlite')), ['access_counters', 'access_lists', 'access_rules'])
        from storageforge_index import backup
        self.assertTrue({'access_lists', 'access_rules'} <= set(backup.ESSENTIAL))
        self.assertIn('access_counters', backup.REBUILDABLE)

    def test_lists_and_rules_round_trip(self):
        ar.save_list(self.conn, 'office', ['192.168.10.0/24'], 'the office', 'gabe')
        saved = ar.save_rules(self.conn, 'sfnet', [{'action': 'allow', 'match': {'source': ['@office'], 'protocol': 'tcp', 'ports': ['445']}, 'comment': 'SMB'},
                                                   {'action': 'deny', 'match': {'source': ['10.0.0.0/8']}}], 'gabe')
        self.assertEqual(ar.rules_of(self.conn, 'sfnet'), saved)
        self.assertEqual(ar.lists_of(self.conn)['office']['entries'], ['192.168.10.0/24'])
        with self.assertRaises(ar.AccessError):
            ar.delete_list(self.conn, 'office')                    # a rule names it
        with self.assertRaises(ar.AccessError):
            ar.save_rules(self.conn, 'sfnet', [{'action': 'allow', 'match': {'source': ['@nobody']}}], 'gabe')
        self.assertEqual(len(ar.rules_of(self.conn, 'sfnet')), 2)  # a refused save changes nothing
        with self.assertRaises(ar.AccessError):
            ar.save_rules(self.conn, 'nothing', [], 'gabe')
        ar.save_rules(self.conn, 'edge:files.example.com', [{'action': 'allow-no-login', 'match': {'source': ['any'], 'path_exact': '/health'}}], 'gabe')
        self.assertEqual(ar.scopes_of(self.conn), ['edge:files.example.com', 'sfnet'])
        ar.save_rules(self.conn, 'sfnet', [], 'gabe')
        self.assertTrue(ar.delete_list(self.conn, 'office'))
        self.assertFalse(ar.delete_list(self.conn, 'office'))

    def test_counters_a_hit_a_reload_and_thirty_days(self):
        t0 = 1_800_000_000
        rs = ar.save_rules(self.conn, 'sfnet', [{'action': 'allow', 'match': {'source': ['any'], 'protocol': 'tcp', 'ports': ['22']}}], 'gabe')
        k = ar.rule_key(rs[0])
        ar.record_counters(self.conn, 'sfnet', 'nas', {f'sfnet-rule-{k}': {'packets': 0, 'bytes': 0}, 'sfnet-from-pi': {'packets': 4, 'bytes': 40}}, t0)
        self.assertEqual(ar.hits(self.conn, 'sfnet')[k]['last_hit'], None)
        self.assertEqual(ar.hits(self.conn, 'sfnet')['from-pi']['last_hit'], t0)
        ar.record_counters(self.conn, 'sfnet', 'nas', {f'sfnet-rule-{k}': {'packets': 0, 'bytes': 0}}, t0 + 31 * 86400)
        f = ar.findings('sfnet', rs, {}, ar.hits(self.conn, 'sfnet'), t0 + 31 * 86400)
        self.assertIn('unmatched', [x['code'] for x in f])
        ar.record_counters(self.conn, 'sfnet', 'nas', {f'sfnet-rule-{k}': {'packets': 7, 'bytes': 70}}, t0 + 32 * 86400)
        ar.record_counters(self.conn, 'sfnet', 'nas', {f'sfnet-rule-{k}': {'packets': 2, 'bytes': 20}}, t0 + 33 * 86400)   # loaded again: a fresh start, and a hit
        self.assertEqual(ar.hits(self.conn, 'sfnet')[k]['last_hit'], t0 + 33 * 86400)
        self.assertNotIn('unmatched', [x['code'] for x in ar.findings('sfnet', rs, {}, ar.hits(self.conn, 'sfnet'), t0 + 34 * 86400)])

    def test_traffic(self):
        alerts.set_setting(self.conn, 'sfnet', NET, 'test')
        rs = ar.save_rules(self.conn, 'sfnet', [{'action': 'allow', 'match': {'source': ['member:pi'], 'protocol': 'tcp', 'ports': ['2049']}}], 'gabe')
        now = time.time()
        ar.record_counters(self.conn, 'sfnet', 'nas', {f'sfnet-rule-{ar.rule_key(rs[0])}': {'packets': 10, 'bytes': 1000},
                                                       'sfnet-from-pi': {'packets': 12, 'bytes': 1200}, 'sfnet-self-ssh': {'packets': 3, 'bytes': 30},
                                                       'sfnet-default-deny': {'packets': 2, 'bytes': 120}, 'sfnet-rule-r-gone': {'packets': 1, 'bytes': 1},
                                                       'sfnet-self-echo': {'packets': 9, 'bytes': 756}, 'sfnet-fwd-to-edge': {'packets': 5, 'bytes': 300},
                                                       'sfnet-fwd-from-edge': {'packets': 3, 'bytes': 180}}, int(now))
        for i, port in enumerate((3306, 3306, 22)):
            self.conn.execute("""INSERT INTO host_log_lines (host, at_us, priority, ident, message, collected_at, line_key)
                                 VALUES ('nas', :t, 4, 'kernel', :m, :c, :d)""",
                              {'t': int((now - 60 - i) * 1e6), 'c': int(now), 'd': f'k{i}',
                               'm': f'sf-sfnet-drop IN=sf0 OUT= SRC=10.203.0.3 DST=10.203.0.2 LEN=60 PROTO=TCP SPT=4000{i} DPT={port} SYN'})
        t = ar.traffic(self.conn, now)
        self.assertEqual(t['talk'], [{'from': 'pi', 'to': 'nas', 'packets': 12, 'bytes': 1200, 'last_hit': int(now), 'read_at': int(now)}])
        flows = {f['key']: f for f in t['flows']}
        self.assertEqual((flows[ar.rule_key(rs[0])]['rule'], flows[ar.rule_key(rs[0])]['ports']), (1, ['2049']))
        self.assertTrue(flows['default-deny']['default'])
        self.assertEqual(flows['self-ssh']['self'], 'ssh')
        self.assertTrue(flows['r-gone']['gone'])
        self.assertEqual(flows['self-echo']['self'], 'echo')
        # the forward chain's drops are what they are, not rules since taken out
        for key, edge in (('fwd-to-edge', 'to'), ('fwd-from-edge', 'from')):
            self.assertEqual((flows[key]['action'], flows[key]['edge'], flows[key].get('gone')), ('deny', edge, None))
        self.assertEqual([(d['source_member'], d['port'], d['count']) for d in t['dropped']], [('pi', 3306, 2), ('pi', 22, 1)])


class Routes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        conn = self.db.connect()
        self.db.migrate(conn)
        users.create(conn, 'admin', PW, 'admin')
        users.create(conn, 'viewer', PW, 'viewer')
        for name in ('ctl', 'nas', 'pi'):
            conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json) VALUES (:h, :h, 22, 'scan', '{}')", {'h': name})
        alerts.set_setting(conn, 'sfnet', NET, 'test')
        conn.close()
        self.web = server.create_app(server.App(self.db), 's' * 48)

    def client(self, who='admin'):
        c = self.web.test_client()
        self.assertEqual(sign_in(c, who).status_code, 200)
        return c

    def test_lists_rules_evaluate_preview_plan_and_traffic(self):
        c = self.client()
        r = c.put('/api/access-rules/lists/office', json={'entries': ['192.168.10.0/24'], 'comment': 'the office'})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(c.put('/api/access-rules/lists/Bad Name', json={'entries': []}).status_code, 400)
        body = {'rules': [{'action': 'allow', 'match': {'source': ['member:pi'], 'to': ['nas'], 'protocol': 'tcp', 'ports': ['2049']}},
                          {'action': 'allow', 'match': {'source': ['any'], 'protocol': 'icmp'}}]}
        r = c.put('/api/access-rules/rules/sfnet', json=body)
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual([f['code'] for f in r.get_json()['findings']], ['public'])
        self.assertEqual(c.put('/api/access-rules/rules/sfnet', json={'rules': [{'action': 'allow', 'match': {'source': ['any'], 'path': '/x'}}]}).status_code, 400)
        got = c.get('/api/access-rules').get_json()
        self.assertEqual((len(got['rules']), got['kind'], got['members'], got['plan_hosts']), (2, 'sfnet', ['ctl', 'nas', 'pi'], ['ctl', 'nas', 'pi']))
        self.assertEqual(got['lists'][0]['name'], 'office')
        ev = lambda p: c.post('/api/access-rules/evaluate', json={'scope': 'sfnet', 'packet': p}).get_json()      # noqa: E731
        self.assertEqual(ev({'to': 'nas', 'source': '10.203.0.3', 'protocol': 'tcp', 'port': 2049}), {'action': 'allow', 'default': False, 'self': None, 'name': None, 'rule': 1})
        self.assertEqual(ev({'to': 'nas', 'source': '10.203.0.3', 'protocol': 'tcp', 'port': 22})['default'], True)
        self.assertEqual(ev({'to': 'nas', 'source': '10.203.0.1', 'protocol': 'tcp', 'port': '22'})['self'], 'ssh')
        self.assertEqual(c.post('/api/access-rules/evaluate', json={'scope': 'sfnet', 'packet': {'to': 'nobody'}}).status_code, 400)
        draft = c.post('/api/access-rules/evaluate', json={'scope': 'edge:files', 'rules': [{'action': 'allow', 'match': {'source': ['any'], 'path': '/a'}}],
                                                          'packet': {'source': '1.2.3.4', 'path': '/a/b'}}).get_json()
        self.assertEqual((draft['action'], draft['rule']), ('allow', 1))
        pv = c.get('/api/sfnet/rules/preview?host=nas').get_json()
        self.assertIn('table inet storageforge_sfnet', pv['text'])
        self.assertEqual(pv['rules'], 2)
        self.assertEqual(c.post('/api/sfnet/rules/plan', json={}).status_code, 400)            # no rollback timer: refused
        self.assertEqual(c.post('/api/sfnet/rules/plan', json={'rollback': 0}).status_code, 400)
        made = c.post('/api/sfnet/rules/plan', json={'rollback': 10}).get_json()
        self.assertEqual(made['tasks'], 3)
        conn = self.db.connect()
        self.addCleanup(conn.close)
        plan = changes.get_plan(conn, made['plan_id'])
        self.assertEqual({(t['type'], t['params']['rollback']) for t in plan['tasks']}, {('sfnet-rules', '10')})
        self.assertEqual(c.get('/api/sfnet/traffic').status_code, 200)
        self.assertEqual(c.delete('/api/access-rules/lists/office').status_code, 200)
        self.assertEqual(c.delete('/api/access-rules/lists/office').status_code, 404)
        kinds = [r[0] for r in conn.all("SELECT action FROM audit_log WHERE action LIKE 'access.%' OR action LIKE 'sfnet.rules%' ORDER BY 1")]
        self.assertEqual(kinds, ['access.list', 'access.list.delete', 'access.rules', 'sfnet.rules.plan'])

    def test_a_viewer_reads_and_changes_nothing(self):
        c = self.client('viewer')
        self.assertEqual(c.get('/api/access-rules').status_code, 200)           # security.view, which a viewer holds, as for the firewall view
        self.assertEqual(c.get('/api/sfnet/traffic').status_code, 200)
        self.assertEqual(c.put('/api/access-rules/lists/office', json={'entries': []}).status_code, 403)
        self.assertEqual(c.put('/api/access-rules/rules/sfnet', json={'rules': []}).status_code, 403)
        self.assertEqual(c.post('/api/sfnet/rules/plan', json={'rollback': 10}).status_code, 403)


class Step(unittest.TestCase):
    """The sfnet-rules step is refused without a rollback timer: when the plan is saved, by the check, and by the script on the host."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        for name in ('ctl', 'nas', 'pi'):
            self.conn.execute(f"INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json, last_scanned_at) VALUES (:h, :h, 22, 'scan', '{{}}', {self.db.ts(':t')})",
                              {'h': name, 't': 1600000000})
        alerts.set_setting(self.conn, 'sfnet', NET, 'test')

    def plan(self, **params):
        return {'name': 'rules', 'tasks': [{'type': 'sfnet-rules', 'host': 'nas', 'params': params}]}

    def test_no_rollback_no_plan(self):
        for p in ({}, {'rollback': ''}, {'rollback': '0'}, {'rollback': '10000'}, {'state': 'absent'}):
            with self.assertRaises(ValueError, msg=p) as cm:
                changes.save_plan(self.conn, self.plan(**p), 'gabe')
            self.assertIn('rollback timer', str(cm.exception))
        with self.assertRaises(ar.AccessError):
            ar.plan(self.conn, 'gabe', '')
        self.assertTrue(changes.save_plan(self.conn, self.plan(rollback='10'), 'gabe'))

    def test_the_check_refuses_it_without_a_rollback_timer(self):
        items = lambda p: [(i['level'], i['text']) for t in changes.check(self.conn, p)['tasks'] for i in t['items']]     # noqa: E731
        bare = {'name': 'rules', 'tasks': [{'type': 'sfnet-rules', 'host': 'nas', 'params': {'state': 'present', 'rollback': ''}}]}
        self.assertTrue(any(level == 'crit' and 'rollback timer' in text for level, text in items(bare)))
        timed = changes.normalize(self.plan(rollback='10'))
        self.assertFalse([t for level, t in items(timed) if level == 'crit'])
        self.assertTrue(any('the 4 rules the network needs for itself' in t for _, t in items(timed)))

    def test_the_script_carries_the_table_and_its_sum(self):
        ar.save_rules(self.conn, 'sfnet', [{'action': 'allow', 'match': {'source': ['member:pi'], 'protocol': 'tcp', 'ports': ['2049']}}], 'gabe')
        plan = changes.normalize(self.plan(rollback='10'))
        script = changes.script(self.conn, plan)
        text, n = ar.member_ruleset(self.conn, 'nas')
        b64 = base64.b64encode(text.encode()).decode()
        self.assertIn(f"sfnet-rules 'Storage network rules (default deny)' present 10 {b64} {hashlib.sha256(text.encode()).hexdigest()} 1 '' 0 '' '' '' ''\n", script)
        self.assertIn('sfnet-set) sfnet_set', script)
        self.assertIn('rollback timer', changes.ansible(self.conn, plan))

    def test_the_fwrules_program_loads_it_again_at_boot(self):
        boot = re.search(r'^  boot\).*?;;$', steps_infra.FWRULES, re.M | re.S)[0]
        self.assertIn('sfnet_load "$DIR/sfnet.nft"', boot)


NFT_STUB = r'''echo "nft $*" >>"$LOG"
t=$FAKE/table
case "$*" in
  "-c -f -") body=$(cat); [[ $body == *BROKEN* ]] && { echo "Error: syntax error" >&2; exit 1; }; exit 0 ;;
  "-f -") body=$(cat); printf "%s\n" "$body" | sed -n "/^table inet storageforge_sfnet {$/,\$p" | tail -n +1 >"$t"; exit 0 ;;
  "list table inet storageforge_sfnet") [[ -s $t ]] && cat "$t" || exit 1 ;;
  "delete table inet storageforge_sfnet") rm -f "$t" ;;
esac
exit 0'''


class StepOnAHost(unittest.TestCase):
    """t_sfnet_rules and storageforge-fwrules in bash, against a stand-in nft that keeps the loaded table in a file: the host refuses
    without a timer, journals the way back before it loads, finds its own work again, and the way back puts the old table back."""

    HARNESS = ('set -u\nok() { echo "ok: $*"; }; conflict() { echo "conflict: $*"; PROBLEMS=$((PROBLEMS + 1)); }; info() { :; }; missing() { echo "missing: $*"; }\n'
               'act() { if ((APPLY)); then echo "doing: $*"; return 0; else echo "would: $*"; return 1; fi; }\nPROBLEMS=0 STAMP=20261212-120000\n'
               'fw_tool() { FW=$FAKE/fwrules; }\nfw_arm() { [[ -n $1 ]] || return 0; printf "%s\\n" "$2" >>"$FAKE/journal"; echo "FW-ROLLBACK armed $1"; }\n')

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.bin, self.fake = self.d / 'bin', self.d / 'fake'
        self.bin.mkdir()
        self.fake.mkdir()
        (self.bin / 'nft').write_text('#!/bin/bash\n' + NFT_STUB + '\n')
        (self.bin / 'nft').chmod(0o755)
        # the program sets its own PATH: the stand-in nft comes first in it here
        (self.fake / 'fwrules').write_text(steps_infra.FWRULES.replace('export LC_ALL=C PATH=', f'export LC_ALL=C PATH={self.bin}:', 1))
        (self.fake / 'fwrules').chmod(0o755)
        self.env = {**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}', 'FAKE': str(self.fake), 'LOG': str(self.d / 'log'), 'SF_FW_DIR': str(self.fake / 'fw')}

    def run_step(self, *words, apply=True):
        body = changes.bash_fn(steps_infra.BASH, 'fw_need_nft') + steps_sfnetrules.BASH
        call = 't_sfnet_rules ' + ' '.join(f"'{w}'" for w in words)
        script = self.HARNESS + f'APPLY={int(apply)}\n' + body + '\n' + call + '\nexit $((PROBLEMS > 0))\n'
        return subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=60, env=self.env)

    def words(self, text, roll='10', n='2'):
        return ('present', roll, base64.b64encode(text.encode()).decode(), hashlib.sha256(text.encode()).hexdigest(), n)

    def undo(self):
        for line in reversed((self.fake / 'journal').read_text().splitlines()):
            subprocess.run(['bash', '-c', line], capture_output=True, text=True, timeout=30, env=self.env)
        (self.fake / 'journal').unlink()

    def table(self):
        t = self.fake / 'table'
        return t.read_text() if t.exists() else None

    def test_refused_on_the_host_without_a_timer(self):
        text = ar.sfnet_ruleset(NET, 'nas', [], LISTS)
        for roll in ('', '0', 'x'):
            p = self.run_step(*self.words(text, roll=roll))
            self.assertIn('conflict: a change to the storage network rules needs a rollback timer', p.stdout)
            self.assertNotEqual(p.returncode, 0)
        self.assertIsNone(self.table())
        self.assertFalse((self.fake / 'journal').exists())

    def test_load_find_it_again_change_it_and_roll_back(self):
        first = ar.sfnet_ruleset(NET, 'nas', [], LISTS)
        p = self.run_step(*self.words(first), apply=False)
        self.assertIn('would: load the storage network rules', p.stdout)
        self.assertIsNone(self.table())
        p = self.run_step(*self.words(first))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn('FW-ROLLBACK armed 10', p.stdout)
        self.assertIn('sfnet-default-deny', self.table())
        self.assertEqual((self.fake / 'fw' / 'sfnet.nft').read_text(), first)
        # the journal says how back, before the table was loaded
        self.assertRegex((self.fake / 'journal').read_text(), r'fwrules sfnet-back 20261212-120000-\d+\n')
        (self.fake / 'journal').unlink()            # the next signed run confirmed it
        p = self.run_step(*self.words(first))
        self.assertIn('ok: the storage network rules are in place', p.stdout)
        self.assertNotIn('FW-ROLLBACK', p.stdout)
        second = ar.sfnet_ruleset(NET, 'nas', rules({'action': 'allow', 'match': {'source': ['any'], 'protocol': 'tcp', 'ports': ['445']}}), LISTS)
        p = self.run_step(*self.words(second))
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn('tcp dport { 445 }', self.table())
        self.undo()                                 # the timer fired: the first table is back
        self.assertEqual((self.fake / 'fw' / 'sfnet.nft').read_text(), first)
        self.assertNotIn('tcp dport { 445 }', self.table())

    def test_the_first_load_rolled_back_leaves_no_table(self):
        p = self.run_step(*self.words(ar.sfnet_ruleset(NET, 'nas', [], LISTS)))
        self.assertEqual(p.returncode, 0, p.stdout)
        self.undo()
        self.assertIsNone(self.table())
        self.assertFalse((self.fake / 'fw' / 'sfnet.nft').exists())

    def test_a_table_nft_refuses_or_that_does_not_match_its_sum_changes_nothing(self):
        bad = ar.sfnet_ruleset(NET, 'nas', [], LISTS) + '# BROKEN\n'
        p = self.run_step(*self.words(bad))
        self.assertIn('conflict: nft refuses these rules', p.stdout)
        w = list(self.words(ar.sfnet_ruleset(NET, 'nas', [], LISTS)))
        w[3] = '0' * 64
        self.assertIn('did not decode to what the controller wrote', self.run_step(*w).stdout)
        self.assertIsNone(self.table())
        self.assertFalse((self.fake / 'journal').exists())

    def test_taking_it_off_and_back(self):
        text = ar.sfnet_ruleset(NET, 'nas', [], LISTS)
        self.run_step(*self.words(text))
        (self.fake / 'journal').unlink()
        p = self.run_step('absent', '10')
        self.assertIn('doing: take the default deny off', p.stdout)
        self.assertIsNone(self.table())
        self.undo()
        self.assertIn('sfnet-default-deny', self.table())


try:
    import test_wave_keys
except ImportError:                                  # run as tests.test_accessrules
    from tests import test_wave_keys


@unittest.skipUnless(test_wave_keys.NODE, 'node is not installed')
class Page(test_wave_keys.PageCase):
    """The Rules and Traffic tabs as the browser runs sfnetrulesview.js against the real routes: the rules in order after what the
    network needs for itself, the findings, the drop log; an admin gets the editor and the plan, a viewer reads only."""

    FILES = ('locales.js', 'i18n.js', 'infraview.js', 'sfnetview.js', 'sfnetrulesview.js')
    SCRIPT = r"""
globalThis.Node = globalThis.Node || class { static [Symbol.hasInstance](x) { return !!x && typeof x === 'object' && 'nodeType' in x; } };   // infTable asks; the harness has none
setMe(await sfMe());
const rules = document.createElement('div'), traffic = document.createElement('div');
document.body.append(rules, traffic);
await sfrRules(rules);
await sfrTraffic(traffic);
const buttons = rules.querySelectorAll('button').map((b) => b.textContent);
done({ rules: rules.textContent, traffic: traffic.textContent, buttons, findings: rules.querySelectorAll('#sfr-findings li').map((li) => li.getAttribute('data-code')) });
"""

    def setUp(self):
        super().setUp()
        alerts.set_setting(self.conn, 'sfnet', NET, 'test')
        ar.save_rules(self.conn, 'sfnet', [{'action': 'allow', 'match': {'source': ['any'], 'protocol': 'tcp', 'ports': ['445']}, 'comment': 'shares for all'},
                                           {'action': 'allow', 'match': {'source': ['member:pi'], 'protocol': 'tcp', 'ports': ['2049']}, 'comment': 'nfs from pi'}], 'gabe')
        now = time.time()
        self.conn.execute("""INSERT INTO host_log_lines (host, at_us, priority, ident, message, collected_at, line_key)
                             VALUES ('nas', :t, 4, 'kernel', :m, :c, 'k1')""",
                          {'t': int((now - 60) * 1e6), 'c': int(now), 'm': 'sf-sfnet-drop IN=sf0 OUT= SRC=10.203.0.3 DST=10.203.0.2 LEN=60 PROTO=TCP SPT=40000 DPT=3306 SYN'})
        ar.record_counters(self.conn, 'sfnet', 'nas', {'sfnet-self-echo': {'packets': 9, 'bytes': 756}, 'sfnet-fwd-to-edge': {'packets': 5, 'bytes': 300},
                                                       'sfnet-fwd-from-edge': {'packets': 3, 'bytes': 180}}, int(now))

    def test_an_admin_sees_the_rules_their_findings_and_what_was_dropped(self):
        got, seen = self.page(self.client(), self.SCRIPT, self.FILES)
        rules = got['rules']
        for words in ('What the network needs for itself', 'shares for all', 'nfs from pi'):
            self.assertIn(words, rules)
        self.assertLess(rules.index('shares for all'), rules.index('nfs from pi'), 'in the order saved')
        self.assertIn('public', got['findings'])
        self.assertIn('Save the rules', got['buttons'])
        self.assertIn('Add a rule', got['buttons'])
        self.assertIn('3306', got['traffic'])
        self.assertIn('pi (10.203.0.3)', got['traffic'])
        self.assertIn('Echo requests (ping) from inside the network', rules)
        for words in ('Path probe (ping)', 'Forwarded towards the edge network (dropped)', 'Forwarded from the edge network (dropped)'):
            self.assertIn(words, got['traffic'])
        self.assertNotIn('A rule since changed or removed', got['traffic'])
        self.assertNotIn('StorageForge', rules + got['traffic'], 'the interface carries no product name')
        self.assertNotRegex(rules + got['traffic'], r'\bsfr\.[a-z_.]+', 'every key has its words')
        self.assertEqual({r['path'].split('?')[0] for r in seen}, {'/api/me', '/api/access-rules', '/api/sfnet/traffic'}, seen)

    def test_a_viewer_reads_but_is_not_offered_the_editor(self):
        got, _ = self.page(self.client('viewer'), self.SCRIPT, self.FILES)
        self.assertIn('nfs from pi', got['rules'])
        self.assertNotIn('Save the rules', got['buttons'])
        self.assertNotIn('Add a rule', got['buttons'])


if __name__ == '__main__':
    unittest.main()
