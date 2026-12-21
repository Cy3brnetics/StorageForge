"""Monitoring on the edge controller (phase 5): a node's logs shipped in signed, bounded batches and counted once; visitors with
their country and network; the 14-day retention; bans as plans that reach every exit; the alerts and what they send."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from storageforge_edge import drops, edgeexits, edgevisitors, logship, monitor, plans, store

from edgefake import Edge

ALL = ('view', 'audit', 'change', 'settings')
NOW = 1_800_000_000


def access_line(resource='files', client='203.0.113.7', status=200, verdict='allow', path='/a?token=secret', rule_key='', t=NOW - 60,
                country='DE', asn='64500', asn_org='Example Net'):
    return {'time': time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(t)), 'resource': resource, 'client': client, 'method': 'GET',
            'host': 'files.example.org', 'path': path, 'status': status, 'bytes_in': 100, 'bytes_out': 2000, 'country': country,
            'asn': asn, 'asn_org': asn_org, 'verdict': verdict, 'rule': '1', 'rule_key': rule_key, 'request_id': 'abc',
            'upstream_time': '0.001', 'tls': 'TLSv1.3', 'group': 'X25519MLKEM768'}


def waf_line(client='198.51.100.9', blocked=True, t=NOW - 30):
    return {'time': time.strftime('%a %b %d %H:%M:%S %Y', time.gmtime(t)), 'id': 'u1', 'client': client, 'blocked': blocked,
            'method': 'POST', 'host': 'files.example.org', 'path': '/login?user=x', 'status': 403,
            'rules': [{'ruleId': '942100', 'message': 'SQL Injection Attack Detected via libinjection', 'severity': '2', 'data': 'secret'}]}


class Base(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.node = self.e.join('exit1')
        self.plan('resource-add', {'name': 'files', 'domain': 'files.example.org'})

    def plan(self, kind, params, now=None):
        with self.e.ctl.connect() as conn:
            p = plans.make(self.e.ctl, conn, kind, params, 'authelia:alice', ALL, now)
            return plans.apply(self.e.ctl, conn, p['id'], 'authelia:alice', ALL, now, reconfirm='authelia-totp')

    def ship(self, seq, lines=None, status=None, now=NOW):
        batch = {'seq': seq, 'at': now, 'lines': lines or {}, 'skipped': {}, 'status': status or {}}
        return self.e.transport('/api/v1/logs', self.node.signed('logs', now, logs=batch))

    def q(self, sql, *args):
        with self.e.ctl.connect() as conn:
            return conn.execute(sql, args).fetchall()


class Shipping(Base):
    def test_a_line_with_a_country_and_asn_is_counted_once(self):
        lines = {'access': [logship.clean('access', access_line())], 'waf': [logship.clean('waf', waf_line())]}
        with unittest.mock.patch('time.time', return_value=NOW):
            code, ans = self.ship(1, lines)
            self.assertEqual((code, ans['counted']), (200, 2))
            code, ans = self.ship(1, lines)                 # the same batch again: taken, not counted
            self.assertEqual((code, ans.get('duplicate')), (200, True))
        rows = self.q('SELECT address, country, asn, asn_name, requests, errors FROM edge_visitors WHERE address = ?', '203.0.113.7')
        self.assertEqual(rows, [('203.0.113.7', 'DE', 64500, 'Example Net', 1, 0)])
        self.assertEqual(self.q('SELECT path FROM edge_paths'), [('/a',)], 'never a query string')
        waf = self.q('SELECT resource, client, rule_id, blocked, path FROM edge_waf')
        self.assertEqual(waf, [('files', '198.51.100.9', '942100', 1, '/login')])
        self.assertNotIn('secret', json.dumps(self.q('SELECT * FROM edge_waf')))
        self.assertEqual(self.q('SELECT sum(requests), sum(waf_blocks) FROM edge_traffic'), [(1, 1)])

    def test_an_older_number_is_refused_with_the_one_expected_and_a_flood_is_slowed(self):
        with unittest.mock.patch('time.time', return_value=NOW):
            self.assertEqual(self.ship(5)[0], 200)
            code, ans = self.ship(3)
            self.assertEqual((code, ans['expected']), (409, 6))
            self.assertEqual(self.ship(6)[0], 429, 'two batches within SHIP_GAP seconds')
        with unittest.mock.patch('time.time', return_value=NOW + 5):
            self.assertEqual(self.ship(6, now=NOW + 5)[0], 200)

    def test_a_batch_out_of_bounds_is_refused(self):
        with unittest.mock.patch('time.time', return_value=NOW):
            code, _ = self.ship(1, {'access': [access_line()] * (edgevisitors.MAX_LINES + 1)})
            self.assertEqual(code, 400)
            code, _ = self.ship(1, {'shell': []})
            self.assertEqual(code, 400)

    def test_the_status_is_kept_and_shown_as_health(self):
        status = {'at': NOW, 'handshakes': [{'peer': 'nobody', 'at': NOW - 20}], 'certs': [{'domain': 'files.example.org', 'not_after': NOW + 5 * 86400}],
                  'counters': {'dropped_in': {'packets': 3, 'bytes': 180}}, 'dropped_in': [{'address': '192.0.2.1', 'packets': 3, 'bytes': 180}]}
        with unittest.mock.patch('time.time', return_value=NOW):
            self.assertEqual(self.ship(1, status=status)[0], 200)
        with self.e.ctl.connect() as conn:
            h = {n['name']: n for n in monitor.health(conn, NOW)}['exit1']
        self.assertEqual(h['handshakes'], [{'peer': '(not a node)', 'at': NOW - 20, 'age': 20}])
        self.assertEqual(h['dropped_in'][0]['address'], '192.0.2.1')

    def test_the_shipper_resends_the_same_batch_until_it_is_taken_and_reads_on_after(self):
        with tempfile.TemporaryDirectory() as d:
            logs, state = Path(d, 'logs'), Path(d, 'state')
            logs.mkdir(), state.mkdir()
            (logs / 'access.json').write_text(json.dumps(access_line()) + '\n' + '{"half": ')
            sent = []

            class Fake:
                def __init__(self, answers):
                    self.answers = answers

                def ship(self, transport, batch, now):
                    sent.append(json.loads(json.dumps(batch)))
                    return self.answers.pop(0)
            sh = logship.Shipper(state, logs, lambda: {'ok': 1}, every=0)
            self.assertFalse(sh.once(Fake([(503, {})]), None, NOW)['ok'])
            self.assertTrue(sh.once(Fake([(200, {})]), None, NOW + 1)['ok'])
            self.assertEqual(sent[0], sent[1], 'the same batch, the same number')
            self.assertEqual(sent[0]['lines']['access'][0]['path'], '/a')
            with open(logs / 'access.json', 'a') as f:      # the half line finished, and one too long
                f.write('"x"}\n' + json.dumps(access_line(path='/' + 'b' * 9000)) + '\n' + json.dumps(access_line(path='/c')) + '\n')
            sh.once(Fake([(200, {})]), None, NOW + 2)
            self.assertEqual(sent[2]['seq'], 2)
            self.assertEqual([x['path'] for x in sent[2]['lines']['access']], ['/c'])
            self.assertEqual(sent[2]['skipped']['access']['lines'], 1, 'the line that was not one is counted')
            self.assertGreater(sent[2]['skipped']['access']['bytes'], 9000, 'the line too long is counted')
            os.rename(logs / 'access.json', logs / 'access.json.2026-12-12')   # rotated: the old file is finished first
            with open(logs / 'access.json.2026-12-12', 'a') as f:
                f.write(json.dumps(access_line(path='/late')) + '\n')
            (logs / 'access.json').write_text(json.dumps(access_line(path='/new')) + '\n')
            sh.once(Fake([(200, {})]), None, NOW + 3)
            self.assertEqual([x['path'] for x in sent[3]['lines']['access']], ['/late', '/new'])

    def test_the_drop_sets_read_as_nft_lists_them(self):
        text = json.dumps({'nftables': [
            {'set': {'family': 'inet', 'name': 'drop_in_v4', 'table': 't', 'type': 'ipv4_addr', 'elem': [
                {'elem': {'val': '192.0.2.1', 'counter': {'packets': 5, 'bytes': 300}}},
                {'elem': {'val': '192.0.2.2', 'counter': {'packets': 9, 'bytes': 500}}}]}},
            {'counter': {'family': 'inet', 'name': 'dropped_in', 'table': 't', 'packets': 14, 'bytes': 800}}]})
        got = drops.read('nft', 't', run=lambda argv: (0, text) if argv[-1] in ('t', 'drop_in_v4') else (1, ''))
        self.assertEqual([d['address'] for d in got['dropped_in']], ['192.0.2.2', '192.0.2.1'])
        self.assertEqual(got['counters']['dropped_in'], {'packets': 14, 'bytes': 800})


class Retention(Base):
    def test_rows_past_the_retention_are_deleted(self):
        old, new = NOW - 15 * 86400, NOW - 86400
        with unittest.mock.patch('time.time', return_value=NOW):
            self.ship(1, {'access': [logship.clean('access', access_line(client='192.0.2.10', t=old)),
                                     logship.clean('access', access_line(client='192.0.2.11', t=new))],
                          'waf': [logship.clean('waf', waf_line(t=old))]})
        with self.e.ctl.connect() as conn, store.tx(conn):
            gone = edgevisitors.prune(conn, NOW)
        self.assertEqual(gone['edge_visitors'], 2, 'the old visitor, and the WAF-only one seen then')
        self.assertEqual(self.q('SELECT address FROM edge_visitors'), [('192.0.2.11',)])
        self.assertEqual(self.q('SELECT count(*) FROM edge_waf'), [(0,)])
        self.assertEqual(self.q('SELECT count(*) FROM edge_traffic WHERE hour < ?', NOW - 14 * 86400), [(0,)])

    def test_the_controller_loop_prunes_once_an_hour(self):
        with unittest.mock.patch('time.time', return_value=NOW):
            self.ship(1, {'access': [logship.clean('access', access_line(t=NOW - 20 * 86400))]})
        self.assertIn('pruned', monitor.tick(self.e.ctl, NOW, send=lambda *a: None))
        self.assertNotIn('pruned', monitor.tick(self.e.ctl, NOW + 60, send=lambda *a: None))
        self.assertEqual(self.q('SELECT count(*) FROM edge_visitors'), [(0,)])


class Bans(Base):
    def files(self):
        with self.e.ctl.connect() as conn:
            row = conn.execute("SELECT manifest FROM edge_bundles WHERE node = 'exit1' ORDER BY serial DESC LIMIT 1").fetchone()
        return json.loads(row[0]) if row else None

    def test_a_ban_from_the_table_is_a_plan_that_reaches_the_exits(self):
        with self.e.ctl.connect() as conn:
            p = plans.make(self.e.ctl, conn, 'ban-set', {'entries': [{'address': '203.0.113.7', 'comment': 'scanner'}]}, 'authelia:bob', ALL)
        self.assertEqual(p['changes'][0]['before'], {'entries': '(none)'})
        self.assertEqual(p['changes'][0]['after'], {'entries': ['203.0.113.7/32 (scanner)']})
        with self.e.ctl.connect() as conn:
            done = plans.apply(self.e.ctl, conn, p['id'], 'authelia:bob', ALL, reconfirm='authelia-totp')
            fw = json.loads(edgeexits.exit_files(conn, *_net(conn), 'exit1')['firewall.json']) if _net(conn)[0] else None
        self.assertEqual(done['plan']['state'], 'applied')
        if fw is not None:
            self.assertEqual(fw['banned'], ['203.0.113.7/32'])
        self.assertIn(('authelia:bob', 'ban-set', 'ok'), self.e.audit())

    def test_never_ban_and_bans_do_not_overlap_and_nothing_too_wide(self):
        self.plan('never-ban-set', {'entries': ['192.0.2.0/24']})
        with self.e.ctl.connect() as conn:
            with self.assertRaises(plans.PlanError):
                plans.make(self.e.ctl, conn, 'ban-set', {'entries': ['192.0.2.5']}, 'authelia:bob', ALL)
            with self.assertRaises(plans.PlanError):
                plans.make(self.e.ctl, conn, 'ban-set', {'entries': ['0.0.0.0/0']}, 'authelia:bob', ALL)
            with self.assertRaises(plans.PlanError) as cm:
                plans.make(self.e.ctl, conn, 'never-ban-set', {'entries': []}, 'authelia:bob', ('view', 'change'))
            self.assertEqual(cm.exception.status, 403, 'never-ban is a setting: an operator may not change it')

    def test_the_bouncer_never_bans_the_never_ban_list(self):
        from storageforge_edge import exit as exit_
        lines = exit_.bouncer_lines({'new': [{'value': '192.0.2.5', 'scope': 'Ip', 'type': 'ban'}, {'value': '198.51.100.1', 'scope': 'Ip', 'type': 'ban'}]},
                                    ['192.0.2.0/24'])
        self.assertFalse(any('192.0.2.5' in x for x in lines))
        self.assertTrue(any('198.51.100.1' in x for x in lines))


def _net(conn):
    from storageforge_edge import edgenet
    n = edgenet.load(conn)
    return n, edgenet.links(conn)


class Alerts(Base):
    def setUp(self):
        super().setUp()
        self.sent = []

    def send(self, channel, title, text, payload):
        self.sent.append((channel, title, text, payload))

    def notify_to(self):
        self.plan('alerts-set', {'webhook': 'https://hooks.example.net/x', 'thresholds': {'waf_spike_min': 3}})

    def test_alerts_open_once_are_sent_again_daily_and_clear_with_a_notice(self):
        self.notify_to()
        with self.e.ctl.connect() as conn:
            conn.execute('UPDATE edge_nodes SET last_pull = ?', (NOW - 3600,))
            out = monitor.sync(self.e.ctl, conn, NOW, self.send)
            self.assertIn('node-silent:exit1', out['opened'])
            first = len(self.sent)
            monitor.sync(self.e.ctl, conn, NOW + 60, self.send)
            self.assertEqual(len(self.sent), first, 'open, already sent: not again within the day')
            monitor.sync(self.e.ctl, conn, NOW + monitor.RENOTIFY + 120, self.send)
            self.assertEqual(len(self.sent), first + 1)
            conn.execute('UPDATE edge_nodes SET last_pull = ?', (NOW + monitor.RENOTIFY + 170,))
            out = monitor.sync(self.e.ctl, conn, NOW + monitor.RENOTIFY + 180, self.send)
        self.assertEqual(out['cleared'], ['node-silent:exit1'])
        self.assertTrue(self.sent[-1][1].startswith('Resolved: '))
        self.assertEqual(self.sent[-1][3]['state'], 'cleared')

    def test_a_waf_spike_and_an_expiring_certificate(self):
        self.notify_to()
        with unittest.mock.patch('time.time', return_value=NOW):
            self.ship(1, {'waf': [logship.clean('waf', waf_line(client=f'198.51.100.{i}')) for i in range(5)]},
                      status={'certs': [{'domain': 'files.example.org', 'not_after': NOW + 2 * 86400}], 'at': NOW})
        with self.e.ctl.connect() as conn:
            conn.execute('UPDATE edge_nodes SET last_pull = ?', (NOW,))
            keys = {a['key']: a for a in monitor.evaluate(conn, NOW)}
        self.assertIn('waf-spike:files', keys)
        self.assertIn('cert-expiring:exit1/files.example.org', keys)
        self.assertEqual(keys['cert-expiring:exit1/files.example.org']['level'], 'crit')

    def test_a_rule_that_matched_nothing_for_30_days_and_one_that_skips_the_login(self):
        rules = [{'action': 'allow-no-login', 'match': {'source': ['any'], 'path': '/api/'}},
                 {'action': 'allow', 'match': {'source': ['192.0.2.0/24']}}]
        self.plan('rules-set', {'resource': 'files', 'rules': rules}, now=NOW - 40 * 86400)
        with self.e.ctl.connect() as conn:
            conn.execute('UPDATE edge_nodes SET last_pull = ?', (NOW,))
            keys = [a['key'].split(':')[0] for a in monitor.evaluate(conn, NOW)]
        self.assertIn('rule-unmatched', keys)
        self.assertIn('no-login-wide', keys)

    def test_what_is_sent_names_no_product(self):
        self.notify_to()
        with self.e.ctl.connect() as conn:
            conn.execute('UPDATE edge_nodes SET last_pull = 0')
            monitor.sync(self.e.ctl, conn, NOW, self.send)
        self.assertTrue(self.sent)
        text = json.dumps(self.sent).lower()
        for word in ('storageforge', 'sf edge', 'sfproxy', 'sfedge'):
            self.assertNotIn(word, text)
        self.plan('brand-change', {'display_name': 'Acme Gate'})
        self.sent.clear()
        with self.e.ctl.connect() as conn:
            monitor.notify(self.e.ctl, conn, {'key': 'k', 'kind': 'test', 'subject': 's', 'level': 'note', 'title': 'Test', 'text': 't'},
                           'open', self.send)
        self.assertEqual(self.sent[0][1], 'Test · Acme Gate')

    def test_the_settings_are_checked_and_the_secrets_never_in_a_plan(self):
        for bad in ({'webhook': 'ftp://x'}, {'webhook': 'https://u:p@x.example'}, {'thresholds': {'cert_days': 0}},
                    {'thresholds': {'nope': 1}}, {'email': {'to': 'a@example.net'}}, {}):
            with self.assertRaises(monitor.MonitorError, msg=bad):
                monitor.check_settings(bad)
        monitor.set_secret(self.e.ctl, 'smtp_password', 'hunter2-long-secret')
        self.assertEqual(oct((monitor.secrets_dir(self.e.ctl) / 'smtp_password').stat().st_mode & 0o777), '0o600')
        with self.e.ctl.connect() as conn:
            dump = '\n'.join(conn.iterdump())
        self.assertNotIn('hunter2', dump)
        with self.assertRaises(monitor.MonitorError):
            monitor._allowed('127.0.0.1', 'https')
        with self.assertRaises(monitor.MonitorError):
            monitor._allowed('169.254.169.254', 'https')


class Pages(Base):
    def test_the_monitoring_routes_answer_a_viewer(self):
        with unittest.mock.patch('time.time', return_value=NOW):
            self.ship(1, {'access': [logship.clean('access', access_line())]})
        b = self.e.browser('vera', 'viewer')
        for path in ('/api/monitor', '/api/monitor/files', '/api/visitors', '/api/visitors?country=de', '/api/alerts'):
            r = b.get(path)
            self.assertEqual(r.status_code, 200, path)
        self.assertEqual(b.get('/api/monitor/nope').status_code, 404)
        self.assertEqual(self.e.browser().get('/api/visitors').status_code, 401)


import unittest.mock  # noqa: E402

if __name__ == '__main__':
    unittest.main()
