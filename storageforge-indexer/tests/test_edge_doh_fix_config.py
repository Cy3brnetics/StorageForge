"""The devices' encrypted DNS on the exit: nginx's DNS over TLS limits, the firewall gate when it is published, and the local
ports nothing else may take."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import json
import re
import unittest

from test_edge_devices import DeviceCase

from storageforge_edge import compile_nginx as cn, exit as ex

CLIENT = {'address': '172.29.160.1', 'range': '172.29.160.0/24'}
DNS = {'name': 'dns.edge.internal', 'cert': 'dns.edge.internal', 'public': False, 'auth': 'token'}


def passes(text: str) -> set[str]:
    m = re.search(r'map "\$\{sfe__dot_name\}\$\{sfe__dot_client\}" \$sfe__dot_pass \{\n(.*?)\n\}', text, re.S)
    return {ln.split()[0] for ln in m[1].splitlines() if ln.strip().endswith('sfe__dot;')}


class DotStream(unittest.TestCase):
    def test_an_address_holds_a_few_connections_at_most(self):
        for public in (False, True):
            text = cn.dns_stream_conf({**DNS, 'public': public}, CLIENT)
            self.assertIn('limit_conn_zone $binary_remote_addr zone=sfe__dot:1m;', text)
            self.assertIn(f'    limit_conn sfe__dot {cn.DNS_DOT_CONN};', text)
        self.assertLessEqual(cn.DNS_DOT_CONN, 32)

    def test_published_the_bare_name_passes_from_the_client_network_only(self):
        text = cn.dns_stream_conf({**DNS, 'public': True}, CLIENT)
        self.assertIn('"~^[a-z2-7]{32}\\.dns\\.edge\\.internal$" 2;', text)
        self.assertIn('"~^dns\\.edge\\.internal$" 1;', text)
        self.assertEqual(passes(text), {'21', '20', '11'}, 'outside the client network only <token>.<name> passes')
        self.assertEqual(passes(cn.dns_stream_conf(DNS, CLIENT)), {'21', '11'}, 'not published: the client network only')


class Gate(unittest.TestCase):
    def ruleset(self, public: bool):
        return cn.nft_ruleset({'iface': 'sfe-0123abcd', 'wg_port': 51820, 'gate': (['192.0.2.0/24'], []), 'stream': [('tcp', 2222)],
                               'targets': [], 'controller': [], 'dns_public': public})

    def test_published_dns_opens_443_and_853_and_the_stream_ports_keep_their_gate(self):
        text = self.ruleset(True)
        self.assertIn('\t\ttcp dport 443 counter accept\n', text)
        self.assertIn(f'\t\ttcp dport {cn.DNS_DOT_PORT} counter accept', text)
        self.assertIn('\t\tip saddr @allowed_v4 tcp dport 2222 counter accept', text)
        self.assertNotIn('\t\ttcp dport 2222 counter accept', text)
        self.assertIn('set allowed_v4 { type ipv4_addr; flags interval; auto-merge; elements = { 192.0.2.0/24 } }', text)
        closed = self.ruleset(False)
        self.assertNotIn('\t\ttcp dport 443 counter accept\n', closed)
        self.assertIn('\t\tip saddr @allowed_v4 tcp dport 443 counter accept', closed)


class Published(DeviceCase):
    def test_publishing_keeps_the_gate_in_firewall_json(self):
        self.plan('rules-set', resource='files', rules=[{'action': 'allow', 'match': {'source': ['192.0.2.0/24']}}])
        self.add()
        self.plan('dns-client-set', exit='exit1', on=True)
        before = json.loads(self.exit_files()['exit/firewall.json']['content'])['gate']
        self.assertIsNotNone(before)
        self.plan('dns-client-set', exit='exit1', publish=True, auth='token')
        fw = json.loads(self.exit_files()['exit/firewall.json']['content'])
        self.assertTrue(fw['dns_public'])
        self.assertEqual(fw['gate'], before, 'the gate stays: nft_ruleset opens 443 and 853 alone')
        text = cn.nft_ruleset({**fw, 'gate': tuple(fw['gate']), 'stream': [('tcp', 2222)]})
        self.assertIn('\t\tip saddr @allowed_v4 tcp dport 2222 counter accept', text)
        self.assertNotIn('\t\ttcp dport 2222 counter accept', text)
        self.assertIn('\t\ttcp dport 443 counter accept\n', text)


class LocalPorts(DeviceCase):
    def test_the_exits_own_local_ports_are_refused_to_resources(self):
        self.assertEqual(cn.AUDIT_PORT, ex.AUDIT_PORT)
        for port in (cn.AUDIT_PORT, cn.DNS_DOH_LOCAL, cn.DNS_DOT_LOCAL):
            self.assertIn(port, cn.RESERVED_PORTS)
            for proto in ('tcp', 'udp'):
                self.refused('resource-add', 'pick another port', name=f'r{port}{proto}', domain=f'r{port}{proto}.example.org',
                             protocol=proto, port=port)


if __name__ == '__main__':
    unittest.main()
