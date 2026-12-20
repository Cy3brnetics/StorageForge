"""What a host prints costs the controller no more than reading it (the hostinput round).

A host's scan carries YAML and JSON its tools print. An alias bomb in that YAML used to expand when the reading was walked or saved
(minutes and tens of GB from 600 bytes), deep nesting or a value of an unexpected shape made POST /api/infra/measure answer 500 with
nothing recorded, and a NaN or a 41-digit number inside the JSON reached the answers as it came.

Loader holds hostdoc's bounds; Readers each reader that took a host's YAML or JSON; MeasureRoute all of it through POST
/api/infra/measure, one section at a time beside sections that read well; Numbers the numbers inside a host's JSON and YAML and in an
agent's pushed reading, each through the route that serves it; StrictAnswers the JSON provider that never writes NaN or Infinity."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import json
import time
import unittest
from unittest import mock

import yaml

try:
    import test_infra
except ImportError:      # run as tests.test_x from the project folder
    from tests import test_infra
from storageforge_index import (agentplugins, digits, firewall, hostdoc, inframeasure, netconfig, netfacts, security, server, tbadapters,
                                tbadapters_b, tbadapters_c)
from storageforge_index.runtimes import docker, guests

QUICK = 10          # seconds: generous under CI load, and a bomb that expanded would take minutes


def bomb(levels: int = 9, *, tail: str = '') -> str:
    """A billion laughs: ten aliases of ten aliases, levels deep, about 600 bytes for nine. tail adds keys that use the last one."""
    lines = ['a0: &a0 [lol, lol, lol, lol, lol, lol, lol, lol, lol, lol]']
    lines += [f'a{i}: &a{i} [' + ', '.join([f'*a{i - 1}'] * 10) + ']' for i in range(1, levels)]
    return '\n'.join(lines) + '\n' + tail.replace('*top', f'*a{levels - 1}')


def merge_bomb(levels: int = 9) -> str:
    """The same with merge keys: each mapping merges ten copies of the one before, which PyYAML copies while it builds the document."""
    lines = ['m0: &m0 {a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7, h: 8, i: 9, j: 10}']
    lines += [f'm{i}: &m{i} {{<<: [' + ', '.join([f'*m{i - 1}'] * 10) + ']}' for i in range(1, levels)]
    return '\n'.join(lines) + '\n'


def deep_json(n: int, top: str = 'object') -> str:
    inner = '[' * n + ']' * n
    return '{"a": ' + inner + '}' if top == 'object' else '[' + inner + ']'


def deep_yaml(n: int) -> str:
    """A mapping nested n deep: the shape a reader wants at the top, too deep under it."""
    return 'network:\n' + ''.join('  ' * (i + 1) + f'k{i}:\n' for i in range(n)) + '  ' * (n + 1) + 'x: 1\n'


COMPOSE = """
x-common: &common
  restart: unless-stopped
  environment: &env
    TZ: UTC
    LANG: C.UTF-8
x-logging: &logging
  logging: {driver: json-file}
services:
  web:
    <<: [*common, *logging]
    image: nginx:1.27
    environment:
      <<: *env
      NGINX_PORT: "8080"
    volumes: [./html:/usr/share/nginx/html:ro, cache:/var/cache/nginx]
  db:
    <<: *common
    image: postgres:16
    volumes:
      - type: volume
        source: pgdata
        target: /var/lib/postgresql/data
volumes:
  cache: {}
  pgdata:
    driver: local
"""


def strict(test, r, why=''):
    """The answer, 200 and parsed as a browser parses it: NaN or Infinity fails the test."""
    test.assertEqual(r.status_code, 200, (why, r.get_data(as_text=True)[:300]))
    return json.loads(r.get_data(as_text=True), parse_constant=lambda c: test.fail(f'{why}: not JSON a browser parses: {c}'))


class Loader(unittest.TestCase):
    """hostdoc.load_yaml and load_json: a document past the bounds is refused quickly with a ValueError, and real ones load as before."""

    def refused(self, load, text):
        t = time.monotonic()
        with self.assertRaises(hostdoc.Refused) as caught:
            load(text)
        self.assertLess(time.monotonic() - t, QUICK)
        self.assertIsInstance(caught.exception, ValueError)          # what every reader of a host's document treats as could not be read
        return str(caught.exception)

    def test_an_alias_bomb_is_refused_quickly(self):
        for text in (bomb(9), bomb(30), merge_bomb(9), merge_bomb(30), bomb(9, tail='services:\n  web: {image: nginx, volumes: *top}\n')):
            self.assertIn('aliases are expanded', self.refused(hostdoc.load_yaml, text))
        self.assertLess(len(bomb(9).encode()), 650)
        # a document that holds itself has no end at all
        for text in ('&a [*a]', 'x: &a {y: *a}'):
            self.assertIn('holds itself', self.refused(hostdoc.load_yaml, text))

    def test_a_real_compose_file_with_anchors_aliases_and_merges(self):
        doc = hostdoc.load_yaml(COMPOSE)
        self.assertEqual(doc['services']['web']['restart'], 'unless-stopped')
        self.assertEqual(doc['services']['web']['logging'], {'driver': 'json-file'})
        self.assertEqual(doc['services']['web']['environment'], {'TZ': 'UTC', 'LANG': 'C.UTF-8', 'NGINX_PORT': '8080'})
        self.assertEqual(doc['services']['db']['environment'], {'TZ': 'UTC', 'LANG': 'C.UTF-8'})
        self.assertEqual(doc, yaml.safe_load(COMPOSE))
        got = docker.parse_compose('/srv/app/compose.yaml', COMPOSE)
        self.assertEqual([(s['name'], s['image'], [v['dest'] for v in s['volumes']]) for s in got['services']],
                         [('web', 'nginx:1.27', ['/usr/share/nginx/html', '/var/cache/nginx']), ('db', 'postgres:16', ['/var/lib/postgresql/data'])])
        self.assertEqual(sorted(got['volumes']), ['cache', 'pgdata'])

    def test_a_large_honest_config_loads(self):
        # 1500 services sharing anchors: tens of thousands of values once expanded, well under the bound, and read whole
        text = 'x-env: &env {TZ: UTC, LANG: C.UTF-8}\nservices:\n' + ''.join(
            f'  s{i}:\n    image: registry.example/app{i}:1.{i}\n    environment: *env\n    volumes: [/srv/s{i}:/data, logs{i}:/var/log]\n'
            f'    ports: ["{8000 + i}:80"]\n' for i in range(1500))
        doc = hostdoc.load_yaml(text)
        self.assertEqual(len(doc['services']), 1500)
        self.assertEqual(doc['services']['s1499']['environment'], {'TZ': 'UTC', 'LANG': 'C.UTF-8'})
        self.assertEqual(len(docker.parse_compose('/srv/big/compose.yaml', text)['services']), 1500)
        # and netplan's 400 interfaces, through the network scan's reader
        plan = '@@>file /etc/netplan/01.yaml\nnetwork:\n  version: 2\n  ethernets:\n' + ''.join(
            f'    eth{i}:\n      addresses: [10.{i // 250}.{i % 250}.1/24]\n      routes:\n        - {{to: 10.200.{i % 250}.0/24, via: 10.{i // 250}.{i % 250}.254, metric: {i}}}\n'
            for i in range(400))
        got = netconfig.parse_netplan(plan)
        self.assertEqual((len(got['interfaces']), got['unreadable']), (400, []))
        self.assertEqual(got['interfaces']['eth399']['routes'], [{'to': '10.200.149.0/24', 'via': '10.1.149.254', 'metric': 399}])

    def test_deep_yaml_and_deep_json_are_refused_not_raised(self):
        for text in ('[' * 5000 + ']' * 5000, deep_yaml(150), 'a: ' + '{b: ' * 300 + '1' + '}' * 300):
            self.assertIn('deeper than 100', self.refused(hostdoc.load_yaml, text))
        for text in (deep_json(200_000), deep_json(150), '{"a": ' * 500 + '1' + '}' * 500):
            self.assertIn('deeper than 100', self.refused(hostdoc.load_json, text))
        self.assertIsInstance(hostdoc.load_yaml(deep_yaml(90)), dict)
        self.assertIsInstance(hostdoc.load_json(deep_json(90)), dict)

    def test_a_value_past_what_can_be_read(self):
        self.assertIn('cannot be read', self.refused(hostdoc.load_yaml, 'mtu: ' + '9' * 5000))
        with self.assertRaises(ValueError):
            hostdoc.load_json('[' + '9' * 5000 + ']')

    def test_no_nan_or_infinity_comes_out(self):
        self.assertEqual(hostdoc.load_json('[NaN, Infinity, -Infinity, 1e400, -1e400, 1.5, 7, 12345678901234567890123]'),
                         [None, None, None, None, None, 1.5, 7, 12345678901234567890123])
        self.assertEqual(hostdoc.load_yaml('[.nan, .inf, -.inf, .NaN, 1.0e+400, 1.5, 7]'), [None, None, None, None, None, 1.5, 7])

    def test_yaml_holds_only_what_json_can(self):
        self.assertEqual(hostdoc.load_yaml('when: 2001-12-14\nat: 2001-12-14t21:59:43.10-05:00\nok: yes'),
                         {'when': '2001-12-14', 'at': '2001-12-14t21:59:43.10-05:00', 'ok': True})
        for text in ('!!binary aGVsbG8=', '!!set {a, b}', '!!omap [{a: 1}]', '!!pairs [{a: 1}]', '!!python/name:os.system'):
            with self.assertRaises(yaml.YAMLError, msg=text):
                hostdoc.load_yaml(text)

    def test_a_pushed_reading_is_bounded(self):
        got = hostdoc.bounded({'a': [float('nan'), float('inf'), 1e306, -1e12, 10 ** 41, -(10 ** 18), True, False, None, 5, -3, 0.25, 'x'],
                               'b': {'c': float('-inf'), 'd': 10 ** 18 - 1, 'e': 999999999999.5}})
        self.assertEqual(got, {'a': [None, None, None, None, None, None, True, False, None, 5, -3, 0.25, 'x'], 'b': {'c': None, 'd': 10 ** 18 - 1, 'e': 999999999999.5}})
        with self.assertRaises(hostdoc.Refused):
            hostdoc.bounded(json.loads(deep_json(5000)))

    def test_a_number_field(self):
        # an int that is not a bool, or text, within the bound the field has as text; anything else is the field's unknown
        cases = [(7, 7), ('7', 7), (True, None), (False, None), (-1, None), (7.0, None), (10 ** 12, None), (10 ** 12 - 1, 10 ** 12 - 1), (10 ** 41, None),
                 (10 ** 4000, None), ('²', None), ('٣', None), (' 7', None), (None, None), ([7], None), (float('nan'), None)]
        self.assertEqual([digits.number(v, digits.COUNT) for v, _ in cases], [want for _, want in cases])
        self.assertEqual(digits.number('x', digits.PORT, 0), 0)


class Readers(unittest.TestCase):
    """Each reader of a host's YAML or JSON, given what made it hang or raise."""

    def test_an_incus_device_list(self):
        def incus(doc: str, name='c1'):
            return [f'i\t{name},RUNNING,CONTAINER,default,,0', f'd\t{name}\t' + base64.b64encode(doc.encode()).decode()]
        t = time.monotonic()
        got = guests.parse_incus(incus(bomb(9, tail='eth0: {type: nic, source: *top}\n')) + incus('root: {type: disk, path: /, pool: default}\n', 'c2'))
        self.assertLess(time.monotonic() - t, QUICK)
        self.assertEqual([(i['name'], i['devices']) for i in got], [('c1', {}), ('c2', {'root': {'type': 'disk', 'path': '/', 'pool': 'default'}})])
        # a field is kept only from a scalar, and as text of at most 255 characters
        doc = ('eth0: {type: nic, network: [a, b], parent: {x: 1}, nictype: bridged, listen: 8080, connect: true, pool: 1.5}\n'
               f'disk1: {{type: disk, source: "{"s" * 400}"}}\n{"d" * 300}: {{type: disk}}\nbad: [x]\n')
        devices = guests.parse_incus(incus(doc))[0]['devices']
        self.assertEqual(devices['eth0'], {'type': 'nic', 'nictype': 'bridged', 'listen': '8080', 'connect': 'True', 'pool': '1.5'})
        self.assertEqual(devices['disk1']['source'], 's' * 255)
        self.assertEqual(sorted(devices), sorted(['eth0', 'disk1', 'd' * 255]))

    def test_odd_shapes_in_nfts_json(self):
        def rule(*expr):
            return {'rule': {'family': 'inet', 'table': 'f', 'chain': 'input', 'expr': list(expr)}}
        dport = {'payload': {'protocol': 'tcp', 'field': 'dport'}}
        odd = ['a chain as text', {'chain': 'input'}, {'chain': {'family': ['x'], 'table': {}, 'name': 'c', 'hook': 'input', 'type': 'filter', 'prio': 'x', 'policy': 'drop'}},
               {'rule': 'text'}, {'rule': {'family': 'inet', 'expr': 'not a list'}}, rule(5), rule('x'), rule({'jump': 'x'}), rule({'goto': ['x']}),
               rule({'match': {'left': dport, 'right': {'set': 5}, 'op': '=='}}), rule({'match': {'left': {'payload': {'field': 'saddr', 'protocol': 'ip'}}, 'right': {'range': {'a': 1}}}}),
               rule({'match': {'left': {'payload': {'field': 'saddr', 'protocol': 'ip'}}, 'right': {'prefix': 'x'}}}), rule({'match': ['x']}),
               rule({'match': {'left': {'payload': 'x', 'meta': 5, 'ct': []}, 'right': 1}}), rule({'dnat': 'x'}), rule({'redirect': None}),
               rule({'dnat': {'addr': {'map': 1}, 'port': True}}), rule({'match': {'left': dport, 'right': True}}, {'accept': None}),
               rule({'match': {'left': dport, 'right': {'set': [22, {'range': [True, 9]}]}}}, {'accept': None})]
        good = [{'chain': {'family': 'inet', 'table': 'f', 'name': 'input', 'hook': 'input', 'type': 'filter', 'prio': 0, 'policy': 'drop'}},
                rule({'match': {'left': dport, 'right': 22}}, {'accept': None})]
        fw = firewall.model({'tools': ['nft'], 'nft': json.dumps({'nftables': odd + good})})
        self.assertTrue(fw['readable'], fw['notes'])
        self.assertEqual(fw['policies'], {'input': 'drop'})
        self.assertEqual([c['prio'] for c in fw['chains']], [0, 0])
        self.assertEqual(fw['rules'][-1]['dports'], [22])
        self.assertEqual([(r['dports'], r['action']) for r in fw['rules'] if r['action'] == 'accept'], [([], 'accept'), ([], 'accept'), ([22], 'accept')])
        self.assertEqual([(n['to_addr'], n['to_port']) for n in fw['nat']], [(None, None)] * 3)

    def test_deep_json_in_each_reader(self):
        deep = deep_json(200_000, 'list')
        self.assertFalse(firewall.model({'tools': ['nft'], 'nft': deep})['readable'])
        self.assertIsNone(netfacts._json(deep))
        self.assertEqual(netfacts._lldp(deep), [])
        self.assertEqual(docker._jsonl('{"a": ' + deep + '}\n{"id": "b"}'), [{'id': 'b'}])
        self.assertIsNone(tbadapters_c.read_c(['s\t' + deep])['seal'])
        self.assertEqual(tbadapters_b.read_crowdsec(['d\t' + deep])['decisions'], [])
        self.assertEqual(docker._settings({'settings': '{"a": ' + deep + '}', 'daemonjson': '{"a": ' + deep + '}'}, 'docker')['daemon_json_read'], True)

    def test_a_toolbox_reader_that_fails_costs_its_tool_only(self):
        def boom(_sections):
            raise TypeError('a shape the reader did not expect')
        with mock.patch.dict(tbadapters.READERS, {'zz': boom}), mock.patch.object(tbadapters, 'read_cockpit', boom):
            got = tbadapters.sections_of({'tb_c': ['v\trestic\trestic 0.16.4'], 'tb_health': ['h\tgrafana\t200']})
        self.assertIsNone(got['zz'])
        self.assertIsNone(got['cockpit'])
        self.assertEqual((got['c']['versions'], got['health']), ({'restic': 'restic 0.16.4'}, {'grafana': 200}))

    def test_a_compose_file_a_host_holds(self):
        t = time.monotonic()
        got = docker.parse_compose('/srv/x/compose.yaml', bomb(9, tail='services:\n  web: {image: *top}\n'))
        self.assertLess(time.monotonic() - t, QUICK)
        self.assertIn('aliases are expanded', got['error'])
        self.assertIn('deeper than 100', docker.parse_compose('/srv/x/compose.yaml', 'services: ' + '[' * 5000 + ']' * 5000)['error'])
        # a file of a shape the reader does not expect costs that file only
        self.assertEqual(docker._compose_or_error('/srv/y/compose.yaml', 'services: {web: {volumes: 5}}')['error'], 'could not be read')

    def test_numbers_in_a_hosts_network_files(self):
        plan = '@@>file /etc/netplan/01.yaml\nnetwork:\n  ethernets:\n    eth0:\n      routes:\n        - {to: default, via: 10.0.0.1, metric: .inf}\n' \
               '        - {to: 10.1.0.0/16, via: 10.0.0.2, metric: true}\n        - {to: 10.2.0.0/16, via: 10.0.0.3, metric: 50}\n' \
               '  vlans:\n    v1: {id: true, link: eth0}\n    v2: {id: 99999999999999999999999999999999999999999, link: eth0}\n    v3: {id: 20, link: eth0}\n'
        got = netconfig.parse_netplan(plan)['interfaces']
        self.assertEqual([r['metric'] for r in got['eth0']['routes']], [None, None, 50])
        self.assertEqual([got[v]['vlan_id'] for v in ('v1', 'v2', 'v3')], [None, None, 20])
        netdev = '@@>file /etc/systemd/network/v.netdev\n[NetDev]\nName=v4\nKind=vlan\n[VLAN]\nId=²\n'
        self.assertIsNone(netconfig.parse_networkd(netdev)['interfaces']['v4']['vlan_id'])


class MeasureRoute(unittest.TestCase):
    """POST /api/infra/measure with each YAML and JSON section a host's scan carries holding an alias bomb, deep nesting or a value
    of an unexpected shape: it answers 200 in a bounded time, the reading is recorded, and only the bad section reads as could not
    be read."""

    def setUp(self):
        test_infra.ThroughTheRoutes.setUp(self)

    def measure(self, sections: dict) -> dict:
        out = ''.join(f'@@{k}\n' + '\n'.join(v) + '\n' for k, v in sections.items()) + '@@end\n'
        t = time.monotonic()
        with mock.patch('storageforge_index.deploy.run', lambda *a, **k: {'status': 'ok', 'output': out, 'run_id': 1}):
            r = self.client.post('/api/infra/measure', json={'host': 'nas'})
        self.assertLess(time.monotonic() - t, 3 * QUICK)
        self.assertTrue(strict(self, r, 'measure')['ok'])
        m = inframeasure.reading(self.conn, 'nas')
        self.assertIsNotNone(m, 'the reading was recorded')
        return m

    def yaml_sections(self, doc: str) -> dict:
        """Every YAML section of the measure holding doc, and a section beside them that reads well."""
        def lines(text):
            return text.rstrip('\n').split('\n')
        return {'tools': ['incus', 'nebula', 'tctl', 'pomerium', 'cloudflared', 'ngrok', 'wg'],
                'incus': ['i\tc1,RUNNING,CONTAINER,default,,0', 'd\tc1\t' + base64.b64encode(doc.encode()).decode(),
                          'i\tc2,RUNNING,CONTAINER,default,,0', 'd\tc2\t' + base64.b64encode(b'root: {type: disk, path: /, pool: default}\n').decode()],
                'nebula_conf': lines(doc), 'tp_conf': lines(doc), 'pomerium_conf': lines(doc), 'cloudflared': lines(doc), 'ngrok': lines(doc),
                'wireguard': [f'i\twg0\t{"A" * 43}=\t51820']}

    def assert_yaml_unread(self, m: dict, why: str):
        self.assertEqual({i['name']: i['devices'] for i in m['incus']}, {'c1': {}, 'c2': {'root': {'type': 'disk', 'path': '/', 'pool': 'default'}}}, why)
        nebula = next(o for o in m['access']['overlays'] if o['network'] == 'nebula')
        self.assertEqual(nebula.get('error'), 'not a Nebula configuration', why)
        proxies = {p['tool']: p for p in m['access']['proxies']}
        self.assertEqual((proxies['teleport'].get('error'), proxies['pomerium'].get('error')), ('not what Teleport prints', 'not a Pomerium configuration'), why)
        tunnels = {t['tool']: t for t in m['access']['tunnels']}
        self.assertEqual((tunnels['cloudflared'].get('error'), tunnels['ngrok'].get('error')), ("not this tool's configuration",) * 2, why)
        self.assertEqual([w['listen_port'] for w in m['access']['wireguard']], [51820], why)

    def test_an_alias_bomb_in_each_yaml_section(self):
        doc = bomb(9, tail='eth0: {type: nic, source: *top}\nlighthouse: {hosts: *top}\nteleport: {nodename: *top}\nroutes: *top\n'
                           'ingress: *top\ntunnels: {web: {proto: *top}}\ntunnel: *top\n')
        self.assert_yaml_unread(self.measure(self.yaml_sections(doc)), 'an alias bomb')
        self.assert_yaml_unread(self.measure(self.yaml_sections(merge_bomb(9) + 'lighthouse: {hosts: []}\nteleport: {nodename: x}\nroutes: []\n')), 'merges')

    def test_deep_nesting_in_each_yaml_section(self):
        doc = 'lighthouse: {hosts: []}\nteleport: {nodename: x}\nroutes: []\neth0: {type: nic}\n' + deep_yaml(150).replace('network:', 'tunnel:')
        self.assert_yaml_unread(self.measure(self.yaml_sections(doc)), 'deep YAML')

    def json_sections(self, deep: str, deep_list: str, very_deep: str) -> dict:
        return {'tools': ['nft', 'podman', 'tailscale', 'netbird', 'headscale', 'netclient', 'zerotier-cli', 'ziti-edge-tunnel', 'boundary', 'wg'],
                'nft': [very_deep],
                'podman': ['u\talice', '{"id":"abc123456789","name":"/web","image":"nginx","state":"running","a":' + deep_list + '}',
                           '{"id":"def123456789","name":"/db","image":"postgres","state":"running"}'],
                'tailscale_json': [deep], 'netbird_json': [deep], 'headscale_json': ['[' + deep + ']'], 'netmaker_json': ['[' + deep + ']'],
                'zt_info': [deep], 'zt_networks': ['[]'], 'ziti_status': [deep], 'boundary_targets': [deep],
                'tb_crowdsec': ['d\t[' + deep + ']', 'b\t[' + deep + ']'], 'tb_c': ['s\t' + deep, 'v\trestic\trestic 0.16.4'],
                'wireguard': [f'i\twg0\t{"A" * 43}=\t51820']}

    def assert_json_unread(self, m: dict, why: str):
        fw = m['firewall']
        self.assertEqual((fw['readable'], fw['notes']), (False, ['could not read: nftables']), why)
        self.assertEqual([c['name'] for c in m['podman_rootless'][0]['containers']], ['db'], why)
        overlays = {o['network']: o for o in m['access']['overlays']}
        for network in ('tailscale', 'netbird', 'netmaker', 'zerotier'):
            self.assertEqual(overlays[network].get('error'), 'not the JSON this tool prints', (why, network))
        proxies = {p['tool']: p for p in m['access']['proxies']}
        self.assertEqual((proxies['openziti'].get('error'), proxies['boundary'].get('error')), ('not the JSON this tool prints',) * 2, why)
        tb = m['toolbox']
        self.assertEqual((tb['crowdsec']['decisions'], tb['crowdsec']['bouncers']), ([], None), why)
        self.assertEqual((tb['c']['seal'], tb['c']['versions']), (None, {'restic': 'restic 0.16.4'}), why)
        self.assertEqual([w['listen_port'] for w in m['access']['wireguard']], [51820], why)

    def test_deep_nesting_in_each_json_section(self):
        # nesting past Python's recursion where it made the route answer 500, and just past hostdoc's bound elsewhere, where the
        # reader took it as it came
        m = self.measure(self.json_sections(deep_json(150), '[' * 150 + ']' * 150, deep_json(200_000)))
        self.assert_json_unread(m, 'deep JSON')
        # a Nebula certificate nested too deep, beside a configuration that reads well
        m = self.measure({'tools': ['nebula'], 'nebula_conf': ['lighthouse: {am_lighthouse: true, hosts: []}', 'listen: {port: 4242}'],
                          'nebula_cert': [deep_json(150)]})
        nebula = next(o for o in m['access']['overlays'] if o['network'] == 'nebula')
        self.assertEqual((nebula['role'], nebula['certificate'], nebula['port']), ('lighthouse', None, 4242))

    def test_wrong_shapes_in_each_section(self):
        nft = {'nftables': ['text', {'chain': 'input'}, {'rule': {'family': 'inet', 'table': 'f', 'chain': 'input', 'expr': [5, {'jump': 'x'}, {'match': ['x']}]}},
                            {'chain': {'family': 'inet', 'table': 'f', 'name': 'input', 'hook': 'input', 'type': 'filter', 'prio': 0, 'policy': 'drop'}},
                            {'rule': {'family': 'inet', 'table': 'f', 'chain': 'input', 'expr': [{'match': {'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}},
                                                                                                             'right': {'set': 5}}}]}},
                            {'rule': {'family': 'inet', 'table': 'f', 'chain': 'input', 'expr': [{'match': {'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}},
                                                                                                             'right': 22}}, {'accept': None}]}}]}
        m = self.measure({'tools': ['nft', 'incus'], 'nft': [json.dumps(nft)],
                          'incus': ['i\tc1,RUNNING,CONTAINER,default,,0', 'd\tc1\t' + base64.b64encode(b'eth0: [x]\nroot: {type: disk, path: [/], pool: {a: 1}}\n').decode()],
                          'tb_crowdsec': ['d\t[5, "x", {"decisions": "x"}, {"decisions": [5, {"value": "10.0.0.9", "id": 3}]}]', 'b\t5'],
                          'tb_c': ['s\t["sealed"]']})
        self.assertTrue(m['firewall']['readable'])
        self.assertEqual([r['dports'] for r in m['firewall']['rules'] if r['action'] == 'accept'], [[22]])
        self.assertEqual(m['incus'][0]['devices'], {'root': {'type': 'disk'}})
        self.assertEqual([(d['value'], d['id']) for d in m['toolbox']['crowdsec']['decisions']], [('10.0.0.9', 3)])
        self.assertEqual(m['toolbox']['crowdsec']['bouncers'], [])
        self.assertIsNone(m['toolbox']['c']['seal'])

    def test_a_toolbox_reader_that_fails(self):
        def boom(_sections):
            raise TypeError('a shape the reader did not expect')
        with mock.patch.dict(tbadapters.READERS, {'zz': boom}):
            m = self.measure({'tools': ['wg'], 'tb_c': ['v\trestic\trestic 0.16.4'], 'wireguard': [f'i\twg0\t{"A" * 43}=\t51820']})
        self.assertIsNone(m['toolbox']['zz'])
        self.assertEqual(m['toolbox']['c']['versions'], {'restic': 'restic 0.16.4'})


class Numbers(unittest.TestCase):
    """A number inside a host's JSON, in an agent's pushed reading or in the security reading's text is taken only when it is the right
    type and within its field's bound; otherwise it is the field's unknown, and each route that serves it answers strict JSON."""

    def setUp(self):
        test_infra.ThroughTheRoutes.setUp(self)

    def measure(self, sections: dict) -> dict:
        return MeasureRoute.measure(self, sections)

    def test_an_nft_counter_of_nan_or_infinity(self):
        def rule(n, counter):
            return ('{"rule": {"family": "inet", "table": "f", "chain": "input", "handle": %d, "expr": [{"match": {"op": "==", "left": {"payload": '
                    '{"protocol": "tcp", "field": "dport"}}, "right": %d}}, {"counter": %s}, {"accept": null}]}}') % (n, 1000 + n, counter)
        counters = ['{"packets": NaN, "bytes": Infinity}', '{"packets": -Infinity, "bytes": 1e400}', '{"packets": true, "bytes": %s}' % ('9' * 41),
                    '{"packets": "12", "bytes": -5}', '{"packets": 7, "bytes": 4200}']
        doc = ('{"nftables": [{"chain": {"family": "inet", "table": "f", "name": "input", "hook": "input", "type": "filter", "prio": NaN, "policy": "drop"}}, '
               + ', '.join(rule(i, c) for i, c in enumerate(counters)) + ']}')
        m = self.measure({'tools': ['nft'], 'nft': [doc]})
        self.assertEqual([(r['packets'], r['bytes']) for r in m['firewall']['rules']], [(None, None), (None, None), (None, None), (12, None), (7, 4200)])
        got = strict(self, self.client.get('/api/firewall?host=nas'), 'GET /api/firewall')
        self.assertEqual([(r['packets'], r['bytes']) for r in got['firewall']['rules']], [(None, None), (None, None), (None, None), (12, None), (7, 4200)])
        self.assertEqual([c['prio'] for c in got['firewall']['chains']], [0])
        strict(self, self.client.get('/api/exposure?host=nas'), 'GET /api/exposure')

    def test_a_crowdsec_decision_id(self):
        decisions = [{'id': int('9' * 41), 'value': '10.0.0.1'}, {'id': True, 'value': '10.0.0.2'}, {'id': '12', 'value': '10.0.0.3'},
                     {'id': -4, 'value': '10.0.0.4'}, {'id': 1.5, 'value': '10.0.0.5'}, {'id': 7, 'value': '10.0.0.6'}]
        m = self.measure({'tools': ['cscli'], 'tb_crowdsec': ['d\t' + json.dumps([{'decisions': decisions}]).replace('1.5', 'NaN')]})
        self.assertEqual([(d['value'], d['id']) for d in m['toolbox']['crowdsec']['decisions']],
                         [('10.0.0.1', None), ('10.0.0.2', None), ('10.0.0.3', 12), ('10.0.0.4', None), ('10.0.0.5', None), ('10.0.0.6', 7)])
        got = strict(self, self.client.get('/api/security/firewall/quarantine?host=nas'), 'GET /api/security/firewall/quarantine')
        self.assertEqual(len(got['bouncer']['bans']), 6)

    def test_an_agents_pushed_reading_with_nan_and_1e306(self):
        units = [x for u in ('fail2ban', 'crowdsec') for x in (f'Id={u}.service', 'LoadState=loaded', 'ActiveState=active', 'UnitFileState=enabled', '')]
        reading = self.measure({'tb_units': units, 'tb_fail2ban': ['j\tsshd', 's\tsshd\tCurrently banned:\t3', 's\tsshd\tTotal banned:\t9'],
                                'tb_crowdsec': ['n\t4']})
        reading['toolbox']['fail2ban']['jails']['sshd'].update(banned_now='@NaN@', banned_total='@BIG@')
        reading['toolbox']['crowdsec']['nft_addresses'] = '@BIG@'
        body = json.dumps({'readings': reading}).replace('"@NaN@"', 'NaN').replace('"@BIG@"', '1e306')
        self.conn.execute("""INSERT INTO agent_deliveries (host, fingerprint, counter, manifest, signature, plugins_json, updated_at)
                             VALUES ('nas', 'SHA256:nas', 1, :m, 'sig', '[]', 0)""",
                          {'m': json.dumps({'plugins': [{'name': 'toolbox'}]})})
        self.conn.execute("""INSERT INTO agent_records (host, fingerprint, counter, seq, plugin, kind, received_at, body_json)
                             VALUES ('nas', 'SHA256:nas', 1, 1, 'toolbox', 'status', :r, :b)""", {'r': int(time.time()), 'b': body})
        self.assertEqual(agentplugins.take(self.db), {'toolbox': 1})
        for path in ('/api/toolbox/installed', '/api/toolbox/installed?host=nas', '/api/toolbox/installed/nas/fail2ban/status',
                     '/api/toolbox/installed/nas/crowdsec/status'):
            body = strict(self, self.client.get(path), path)
            rows = [body['status']] if path.endswith('/status') else body['status']
            for row in rows:
                text = json.dumps(row['tiles'])
                self.assertNotIn('nan', text.lower(), path)
                self.assertNotIn('e+306', text, path)
                if row['tool'] == 'fail2ban':
                    self.assertEqual((row['metrics']['banned'], row['tiles'][-1]['value']), (0, '? banned now, ? in all'), path)
                if row['tool'] == 'crowdsec':
                    self.assertIsNone(row['metrics']['nft_addresses'], path)

    def test_chronys_offset_in_the_security_reading(self):
        def measure(offset):
            now = int(time.time())
            out = (f'@@now\n{now}\n@@uptime\n500\n@@tools\nchronyc\n@@chrony\nA,time.example,3,{now}.1,{offset},0,0,0,0,0,0,0,Normal\n'
                   '@@chrony_auth\ntime.example,NTS,1,15,256,3,0,0,8,100\n@@end\n')
            with mock.patch.object(security, '_run', lambda *a, **k: {'status': 'ok', 'output': out, 'run_id': 1}):
                self.assertTrue(strict(self, self.client.post('/api/security/measure', json={'host': 'nas'}), offset)['ok'])
            return strict(self, self.client.get('/api/security/worm/holds?host=nas'), offset)['clock']['chrony']
        for bad in ('nan', 'inf', '-inf', '1_000', '٣.5', '1e308', '9' * 400):
            self.assertIsNone(measure(bad), bad)
        self.assertEqual(measure('-0.0015')['offset_ms'], 1.5)


class StrictAnswers(unittest.TestCase):
    """The app's JSON provider dumps with allow_nan=False, and only when that refuses walks the answer and writes each NaN or infinity
    as null: a route whose answer holds one still answers JSON a browser parses."""

    def setUp(self):
        test_infra.ThroughTheRoutes.setUp(self)

    def test_a_reading_an_earlier_release_stored_with_nan(self):
        # v0.6.11 kept nft's counters as they came: a reading it stored holds NaN until the host is measured again
        fw = {'readable': True, 'backends': ['nftables'], 'policies': {}, 'chains': [], 'nat': [], 'zones': [], 'notes': [],
              'rules': [{'backend': 'nftables', 'table': 'inet f', 'chain': 'input', 'order': 1, 'action': 'accept', 'packets': float('nan'),
                         'bytes': float('inf'), 'dports': [22], 'unmodelled': []}]}
        self.conn.execute("""INSERT INTO security_measurements (host, kind, measured_at, via, data_json) VALUES ('nas', 'infra', :t, 'measure', :d)""",
                          {'t': int(time.time()), 'd': json.dumps({'firewall': fw, 'n': [float('-inf'), {float('nan'): 1}]})})
        got = strict(self, self.client.get('/api/firewall?host=nas'), 'GET /api/firewall')
        self.assertEqual((got['firewall']['rules'][0]['packets'], got['firewall']['rules'][0]['bytes'], got['firewall']['rules'][0]['dports']), (None, None, [22]))

    def test_the_walk_runs_only_when_needed_and_never_loops(self):
        app = server.create_app(server.App(self.db), 's' * 48)
        with app.app_context(), mock.patch.object(server, '_finite', wraps=server._finite) as walk:
            self.assertEqual(json.loads(app.json.dumps({'a': [1.5, 2], 'b': 'x'})), {'a': [1.5, 2], 'b': 'x'})
            self.assertEqual(walk.call_count, 0)
            self.assertEqual(json.loads(app.json.dumps({'a': [float('nan'), (float('inf'), 3)], float('nan'): 1})), {'a': [None, [None, 3]], 'null': 1})
            looped = [float('nan')]
            looped.append(looped)
            t = time.monotonic()
            with self.assertRaises(ValueError):                  # a circular reference is json's to name, as it always was
                app.json.dumps({'x': looped})
            self.assertLess(time.monotonic() - t, QUICK)


if __name__ == '__main__':
    unittest.main()
