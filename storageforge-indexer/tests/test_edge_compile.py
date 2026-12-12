"""The exit's compiler (storageforge_edge/compile_nginx.py), on its text: access rules into nginx geo/map blocks with first match and
default deny, nftables, the WAF's settings, Authelia's access_control, white-label error pages. Real requests through real nginx are
in test_edge_exit_image.py; nft -c on the ruleset is in test_edge_exit.NftCheck."""
from __future__ import annotations

import json
import re
import time
import unittest

from storageforge_edge import compile_nginx as cn

NOW = int(time.time())


def res(rules, **kw):
    base = {'name': 'web', 'domain': 'web.example.test', 'protocol': 'http', 'waf_mode': 'block', 'paranoia': 1, 'login': 'none',
            'targets': [{'address': '10.99.0.2', 'port': 20000, 'site': 'home'}], 'rules': rules}
    return {**base, **kw}


def verdict_map(text: str, stem: str = 'sfe_web') -> tuple[str, list[tuple[str, str]], str]:
    m = re.search(r'map "([^"]*)" \$' + stem + r'_verdict \{\n(.*?)\n\}', text, re.S)
    assert m, text
    entries = [tuple(l.split()) for l in m.group(2).splitlines()]
    default = next(v for k, v in entries if k == 'default')
    return m.group(1), [(k.strip('";'), v.strip(';')) for k, v in entries if k != 'default'], default.strip(';')


class Verdicts(unittest.TestCase):
    def test_no_rule_is_deny_and_there_is_no_built_in_allow(self):
        text = cn.http_conf(res([]), {}, NOW)
        _, entries, default = verdict_map(text)
        self.assertEqual((entries, default), ([], 'deny'))
        self.assertNotIn(' allow;', text)
        self.assertIn('if ($sfe_web_verdict != allow) { return 403; }', text)
        for stream in (False, True):
            self.assertNotIn('allow', cn.rule_blocks('sfe_x', [], {}, stream=stream).replace('allows', ''))

    def test_first_match_in_order_with_deny_default(self):
        rules = [{'action': 'deny', 'match': {'source': ['203.0.113.0/24']}, 'close': True},
                 {'action': 'deny', 'match': {'source': ['198.51.100.0/24']}},
                 {'action': 'allow-no-login', 'match': {'source': ['any'], 'path_exact': '/health'}},
                 {'action': 'allow', 'match': {'source': ['192.0.2.0/24']}}]
        _, entries, default = verdict_map(cn.http_conf(res(rules), {}, NOW))
        self.assertEqual(entries, [('~^1', 'close'), ('~^01', 'deny'), ('~^001', 'allow'), ('~^0001', 'allow')])
        self.assertEqual(default, 'deny')
        # the regexes, tried in order on the flags as nginx does, give the first rule that matched
        def decide(flags):
            return next((v for k, v in entries if re.match(k[1:], flags)), default)
        self.assertEqual(decide('1111'), 'close')
        self.assertEqual(decide('0111'), 'deny')
        self.assertEqual(decide('0011'), 'allow')
        self.assertEqual(decide('0000'), 'deny')

    def test_close_is_444_deny_is_403_and_login_refuses_until_phase_6(self):
        text = cn.http_conf(res([{'action': 'require-group', 'match': {'source': ['any']}, 'groups': ['admins']}]), {}, NOW)
        self.assertIn('if ($sfe_web_verdict = close) { return 444; }', text)
        self.assertIn('if ($sfe_web_verdict = login) { return 403; }', text)
        _, entries, _ = verdict_map(text)
        self.assertEqual(entries, [('~^1', 'login')])

    def test_allow_is_a_sign_in_when_the_resource_has_one(self):
        self.assertEqual(cn.verdict_of({'action': 'allow', 'match': {}}, 'none'), 'allow')
        self.assertEqual(cn.verdict_of({'action': 'allow', 'match': {}}, 'authelia'), 'login')
        self.assertEqual(cn.verdict_of({'action': 'allow-no-login', 'match': {}}, 'authelia'), 'allow')
        self.assertEqual(cn.verdict_of({'action': 'allow', 'match': {'users': ['alice']}}, 'none'), 'login')
        self.assertEqual(cn.verdict_of({'action': 'deny', 'match': {}, 'close': True}, 'none'), 'close')

    def test_an_empty_list_matches_nobody_and_a_list_expands(self):
        lists = {'none': [], 'office': ['192.0.2.0/24', 'country:DE', 'asn:3320']}
        text = cn.http_conf(res([{'action': 'allow', 'match': {'source': ['@none']}},
                                 {'action': 'allow', 'match': {'source': ['@office']}}]), lists, NOW)
        expr, entries, _ = verdict_map(text)
        self.assertTrue(expr.startswith('0${'), expr)
        self.assertIn('192.0.2.0/24 1;', text)
        self.assertIn('DE 1;', text)
        self.assertIn('3320 1;', text)

    def test_a_country_or_asn_deny_fails_closed_and_an_allow_does_not(self):
        deny = cn.http_conf(res([{'action': 'deny', 'match': {'country': ['RU']}}]), {}, NOW)
        allow = cn.http_conf(res([{'action': 'allow', 'match': {'source': ['any'], 'country': ['DE']}}]), {}, NOW)
        self.assertIn('"" 1;', deny)
        self.assertNotIn('"" 1;', allow)

    def test_every_http_condition_is_compiled_none_is_left_out(self):
        rule = {'action': 'allow', 'match': {'source': ['192.0.2.0/24'], 'days': ['mon'], 'hours': '08:00-18:00', 'path': '/api/',
                                             'methods': ['GET'], 'hosts': ['web.example.test'], 'path_regex': '^/a'}}
        text = cn.http_conf(res([rule]), {}, NOW)
        for part in ('_net', '_day', '_hours', '_path', '_method', '_host', '_regex'):
            self.assertIn(f'$sfe_web_r1{part}', text, part)
        combo = re.search(r'map "([^"]*)" \$sfe_web_r1 \{', text).group(1)
        self.assertEqual(combo.count('${'), 7, 'every condition is and-ed')

    def test_a_tcp_resource_has_no_http_condition_and_closes(self):
        r = res([{'action': 'allow', 'match': {'source': ['192.0.2.0/24']}}], name='ssh', protocol='tcp', port=2222, domain=None)
        text = cn.stream_conf(r, {})
        self.assertIn('listen 2222;', text)
        self.assertIn('sfe_closed', text)
        self.assertNotIn('modsecurity', text)
        self.assertRegex(text, r'map \$sfe_ssh_verdict \$sfe_ssh_pass \{')

    def test_hours_across_midnight(self):
        rx = re.compile(cn.hours_regex('22:00-06:30'))
        for t, want in (('2026-12-12T23:15:00+01:00', True), ('2026-12-12T05:59:59+01:00', True), ('2026-12-12T06:29:59+01:00', True),
                        ('2026-12-12T06:31:00+01:00', False), ('2026-12-12T12:00:00+01:00', False), ('2026-12-12T21:59:00+01:00', False)):
            self.assertEqual(bool(rx.search(t)), want, t)


class Server(unittest.TestCase):
    def test_tls_offers_the_hybrid_group_first(self):
        self.assertTrue(cn.GROUPS.startswith('X25519MLKEM768:'))
        main = cn.main_conf()
        self.assertIn('ssl_ecdh_curve @GROUPS@;', main)
        self.assertIn('ssl_protocols TLSv1.2 TLSv1.3;', main)

    def test_https_targets_get_tls_with_hybrid_groups_and_balancing_is_passive(self):
        r = res([], protocol='https', balance='least_conn',
                targets=[{'address': '10.99.0.2', 'port': 20000, 'weight': 3, 'site': 'a'},
                         {'address': '10.99.0.3', 'port': 20000, 'backup': True, 'site': 'b'}])
        text = cn.http_conf(r, {}, NOW)
        self.assertIn('proxy_pass https://sfe_web;', text)
        self.assertIn(f'proxy_ssl_conf_command Groups {cn.GROUPS.replace("/", ":")};', text)
        self.assertIn('least_conn;', text)
        self.assertIn('server 10.99.0.2:20000 weight=3 max_fails=3 fail_timeout=30s;', text)
        self.assertIn('server 10.99.0.3:20000 weight=1 max_fails=3 fail_timeout=30s backup;', text)

    def test_no_target_is_503(self):
        self.assertIn('return 503;', cn.http_conf(res([], targets=[]), {}, NOW))

    def test_the_sign_in_headers_are_never_taken_from_the_visitor(self):
        common = cn.common_files()
        for h in ('Remote-User', 'Remote-Groups', 'Remote-Name', 'Remote-Email'):
            self.assertIn(f'proxy_set_header {h} "";', common['common/identity-off.conf'])
            self.assertRegex(common['common/identity-on.conf'], rf'proxy_set_header {h} \$sfe_[a-z]+;')
        # every server that proxies sets them one way or the other, so a visitor's own are never copied
        self.assertIn('include @CONF@/common/identity-off.conf;', cn.http_conf(res([]), {}, NOW))

    def test_default_servers_answer_nobody(self):
        main = cn.main_conf()
        self.assertIn('ssl_reject_handshake on;', main)
        self.assertIn('return 444;', main)

    def test_logs_hold_no_query_string_and_no_body(self):
        main = cn.main_conf()
        fmt = main[main.index('log_format sfe_json'):]
        fmt = fmt[:fmt.index(';\n')]
        for v in ('$request_uri', '$args', '$query_string', '$request_body', '$request '):
            self.assertNotIn(v, fmt)
        self.assertNotIn('$request_body', main)


class Waf(unittest.TestCase):
    def test_blocking_from_the_start_and_no_bodies_in_the_audit_log(self):
        text = cn.modsec_conf(res([]), NOW)
        self.assertIn('SecRuleEngine On', text)
        parts = re.search(r'SecAuditLogParts (\w+)', text).group(1)
        self.assertFalse(set(parts) & set('BCDEFGIJK'), parts)
        self.assertIn(f'Include {cn.CRS}/rules/*.conf', text)
        self.assertIn('tx.blocking_paranoia_level=1', text)

    def test_detect_mode_carries_its_end(self):
        text = cn.modsec_conf(res([], waf_mode='detect', detect_until=NOW + 3600), NOW)
        self.assertIn('SecRuleEngine DetectionOnly', text)
        self.assertIn(f'# detect-until {NOW + 3600}', text)
        self.assertIn('SecRuleEngine On', cn.modsec_conf(res([], waf_mode='detect', detect_until=NOW - 1), NOW))

    def test_exclusions_and_paranoia(self):
        text = cn.modsec_conf(res([], paranoia=3, exclusions=[942100, 941100]), NOW)
        self.assertIn('tx.blocking_paranoia_level=3', text)
        self.assertLess(text.index('SecRuleRemoveById 941100'), text.index('SecRuleRemoveById 942100'))
        self.assertGreater(text.index('SecRuleRemoveById'), text.index('rules/*.conf'))


class WhiteLabel(unittest.TestCase):
    PRODUCT = re.compile(r'storage\s*forge|sf\s*edge|sfproxy|sfedge', re.I)

    def test_no_product_name_on_any_page_a_visitor_can_see(self):
        pages = cn.error_pages('')
        self.assertEqual(sorted(int(k[7:10]) for k in pages), sorted(cn.CODES))
        for name, text in pages.items():
            self.assertNotRegex(text, self.PRODUCT, name)
            self.assertNotIn('<p></p>', text)
        for text in (cn.main_conf(), *cn.common_files().values()):
            visible = re.findall(r'return \d+ "([^"]*)"', text)
            self.assertFalse([v for v in visible if self.PRODUCT.search(v)])
        self.assertIn('server_tokens off;', cn.main_conf())

    def test_a_display_name_is_the_only_name(self):
        pages = cn.error_pages('Acme <Ltd>')
        self.assertIn('Acme &lt;Ltd&gt;', pages['errors/403.html'])
        self.assertNotRegex(pages['errors/403.html'], self.PRODUCT)


class Firewall(unittest.TestCase):
    def test_gate_is_the_union_of_allow_sources_or_open(self):
        lists = {'office': ['192.0.2.0/25', '192.0.2.128/25']}
        a = res([{'action': 'allow', 'match': {'source': ['@office']}}, {'action': 'deny', 'match': {'source': ['any']}}])
        self.assertEqual(cn.gate([a], lists), (['192.0.2.0/24'], []))
        b = res([{'action': 'allow', 'match': {'source': ['any']}}])
        self.assertIsNone(cn.gate([a, b], lists))
        c = res([{'action': 'allow', 'match': {'source': ['@de']}}])
        self.assertIsNone(cn.gate([c], {'de': ['country:DE']}), 'nftables cannot tell a country')
        self.assertEqual(cn.gate([res([])], lists), ([], []), 'nothing allowed: 443 open to nobody')

    def test_the_ruleset_is_deny_by_default_and_has_crowdsec_sets(self):
        text = cn.nft_ruleset({'iface': 'sfe-0123abcd', 'wg_port': 51820, 'gate': (['192.0.2.0/24'], []), 'stream': [('tcp', 2222)],
                               'targets': [('10.99.0.2', 20000)], 'controller': [('10.99.0.1', 8443)]})
        self.assertIn(f'table inet {cn.TABLE} {{', text)
        for chain in ('input', 'forward'):
            self.assertRegex(text, rf'chain {chain} \{{\n\t\ttype filter hook {chain} priority filter; policy drop;')
        self.assertIn('set crowdsec_v4 { type ipv4_addr; flags timeout; }', text)
        self.assertIn('ip saddr @allowed_v4 tcp dport 443 counter accept', text)
        self.assertIn('ip saddr @allowed_v4 tcp dport 2222 counter accept', text)
        self.assertIn('udp dport 51820 counter accept', text)
        self.assertIn('oifname "sfe-0123abcd" ip daddr 10.99.0.2 tcp dport 20000 counter accept', text)
        self.assertIn('oifname "sfe-0123abcd" counter name "dropped_out" drop', text)
        self.assertLess(text.index('@crowdsec_v4'), text.index('dport 80'), 'a CrowdSec ban comes before anything is let in')
        for port in (22, 8006):
            self.assertNotRegex(text, rf'dport {port}\b')

    def test_a_bad_interface_name_is_refused(self):
        with self.assertRaises(cn.CompileError):
            cn.nft_ruleset({'iface': 'eth0; flush ruleset'})


class Authelia(unittest.TestCase):
    def test_default_deny_and_a_rule_per_sign_in(self):
        r = res([{'action': 'allow', 'match': {'source': ['192.0.2.0/24'], 'path': '/api/'}},
                 {'action': 'require-group', 'match': {'source': ['any']}, 'groups': ['admins']},
                 {'action': 'allow-no-login', 'match': {'source': ['any'], 'path_exact': '/health'}}], login='authelia')
        ac = cn.authelia_access_control([r], {})
        self.assertEqual(ac['default_policy'], 'deny')
        self.assertEqual(ac['rules'][0], {'domain': ['web.example.test'], 'networks': ['192.0.2.0/24'], 'resources': ['^/api/'],
                                          'policy': 'two_factor'})
        self.assertEqual(ac['rules'][1], {'domain': ['web.example.test'], 'policy': 'two_factor', 'subject': [['group:admins']]})
        self.assertEqual(ac['rules'][2], {'domain': ['web.example.test'], 'policy': 'deny'})
        self.assertEqual(len(ac['rules']), 3, 'an allow-no-login never reaches the sign-in')
        self.assertEqual(json.loads(cn.authelia_yaml(ac).split('\n', 1)[1])['access_control'], ac)


class Findings(unittest.TestCase):
    def codes(self, rules, **kw):
        return [f['code'] for f in cn.findings(res(rules, **kw), {})]

    def test_public_wide_and_nobody(self):
        self.assertEqual(self.codes([]), ['nobody'])
        self.assertIn('public', self.codes([{'action': 'allow', 'match': {'source': ['any']}}]))
        wide = self.codes([{'action': 'allow-no-login', 'match': {'source': ['192.0.2.1']}}])
        self.assertIn('no-login-wide', wide)
        narrow = self.codes([{'action': 'allow-no-login', 'match': {'source': ['192.0.2.1'], 'path_exact': '/health'}}])
        self.assertNotIn('no-login-wide', narrow)
        self.assertIn('no-portal', self.codes([{'action': 'allow', 'match': {'source': ['192.0.2.1']}}], login='authelia'))
        self.assertIn('geo-closed', self.codes([{'action': 'deny', 'match': {'country': ['RU']}}]))

    def test_the_summary_says_public(self):
        self.assertIn('public to everyone', cn.access_summary([{'action': 'allow', 'match': {'source': ['any']}}]))
        self.assertIn('serves nobody', cn.access_summary([{'action': 'deny', 'match': {}}]))


if __name__ == '__main__':
    unittest.main()
