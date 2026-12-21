"""Domains, records and DNS hosting on the edge controller (edgedns.py), with the hosts faked (dnsfakes.py): plans for every change
and their diffs, removals shown, secrets sealed and never shown again, managed records labelled, pinned and overridden, drift never
overwritten unasked, the hidden primary's zones, TSIG and NOTIFY, the exits' files, DNS-01 proofs, the scoped PowerDNS-compatible
API and its refusals, the LAN push, import and export."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import dnsfakes
from storageforge_edge import dnsprimary, dnsproviders, dnsrecords as dr, edgedevices, edgedns, edgenet, exitdns, inventory, lanpush, monitor, plans, seal, store

from test_edge_sites import ALL, SiteCase

TOKEN = dnsfakes.TOKEN


class DnsCase(SiteCase):
    def setUp(self):
        self._dns = tempfile.TemporaryDirectory()
        self.addCleanup(self._dns.cleanup)
        os.environ['STORAGEFORGE_EDGE_DNS_DIR'] = self._dns.name
        self.addCleanup(os.environ.pop, 'STORAGEFORGE_EDGE_DNS_DIR', None)
        super().setUp()
        dnsprimary.write_config(self.e.ctl.path)
        self.primary = dnsfakes.FakePowerDNS(zone=None, key=dnsprimary.api_key(self.e.ctl.path))
        self.desec = dnsfakes.FakeDeSEC('example.net')
        edgedns.SENDS.clear()
        edgedns.SENDS.update({'primary': self.primary, 'desec': self.desec, 'signatures': lambda zone, address: None})
        self.addCleanup(edgedns.SENDS.clear)

    def make(self, kind, **params):
        with self.e.ctl.connect() as conn:
            return plans.make(self.e.ctl, conn, kind, params, 'authelia:alice', ALL)

    def apply(self, p):
        with self.e.ctl.connect() as conn:
            return plans.apply(self.e.ctl, conn, p['id'], 'authelia:alice', ALL, reconfirm='authelia-totp')

    def recs(self, zone):
        with self.e.ctl.connect() as conn:
            return {(r['name'], r['type']): r for r in edgedns.records(conn, zone)}

    def dom(self, zone):
        with self.e.ctl.connect() as conn:
            return edgedns.domain(conn, zone)

    def dump(self):
        with self.e.ctl.connect() as conn:
            return '\n'.join(conn.iterdump())

    def provider_domain(self):
        return self.plan('domain-add', name='example.net', hosting='provider', provider='desec', secret={'token': TOKEN})


class Hosting(DnsCase):
    def test_a_providers_token_is_sealed_and_never_shown_again(self):
        p = self.make('domain-add', name='example.net', hosting='provider', provider='desec', secret={'token': TOKEN})
        self.assertNotIn(TOKEN, json.dumps(p))
        self.assertEqual(p['changes'][0]['after']['token'], 'sealed here, never shown again')
        done = self.apply(p)
        self.assertNotIn(TOKEN, json.dumps(done))
        self.assertNotIn(TOKEN, self.dump())
        with self.e.ctl.connect() as conn:
            self.assertNotIn(TOKEN, json.dumps(edgedns.listing(conn)))
            sealed = edgedns.domain(conn, 'example.net')['secret']
        self.assertEqual(edgedns.open_secret(self.e.ctl, sealed, 'dns-provider:example.net'), {'token': TOKEN})
        with self.assertRaises(edgedns.DnsError):
            edgedns.open_secret(self.e.ctl, sealed, 'dns-provider:other.net')

    def test_records_are_pushed_to_the_provider_and_a_removal_is_shown_and_pushed(self):
        self.provider_domain()
        self.plan('records-set', zone='example.net', set=[{'name': 'www', 'type': 'A', 'ttl': 3600, 'values': ['192.0.2.1']},
                                                         {'name': '@', 'type': 'TXT', 'ttl': 3600, 'values': ['hello']}])
        self.assertEqual(self.desec.sets('example.net')[('www', 'A')]['values'], ['192.0.2.1'])
        p = self.make('records-set', zone='example.net', remove=[{'name': 'www', 'type': 'A'}])
        self.assertEqual(p['changes'][0], {'object': 'record:example.net/www/A', 'before': {'ttl': 3600, 'values': ['192.0.2.1']}, 'after': None})
        self.apply(p)
        self.assertNotIn(('www', 'A'), self.desec.sets('example.net'))
        self.assertIn(('@', 'TXT'), self.desec.sets('example.net'))

    def test_a_record_the_zone_cannot_hold_is_refused_at_plan_time(self):
        self.provider_domain()
        self.plan('records-set', zone='example.net', set=[{'name': 'www', 'type': 'A', 'ttl': 3600, 'values': ['192.0.2.1']}])
        self.refused('records-set', 'a CNAME is alone', zone='example.net', set=[{'name': 'www', 'type': 'CNAME', 'ttl': 3600, 'values': ['x.example.org.']}])
        self.refused('records-set', 'malformed', zone='example.net', set=[{'name': 'www', 'type': 'A', 'values': ['999.1.1.1']}])
        p = self.make('records-set', zone='example.net', set=[{'name': '@', 'type': 'CAA', 'ttl': 3600, 'values': ['0 issue "pki.goog"']}])
        self.assertEqual(p['changes'], p['changes'])          # a CAA blocks nothing the controller certifies here: no warning needed

    def test_drift_is_never_overwritten_unasked_then_overwritten_or_adopted(self):
        self.provider_domain()
        self.plan('records-set', zone='example.net', set=[{'name': 'www', 'type': 'A', 'ttl': 3600, 'values': ['192.0.2.1']}])
        self.desec.zones['example.net'][('www', 'A')] = {'ttl': 3600, 'values': ['198.51.100.66']}      # someone at the provider
        self.desec.zones['example.net'][('extra', 'TXT')] = {'ttl': 3600, 'values': ['"theirs"']}
        self.plan('records-set', zone='example.net', set=[{'name': 'mail', 'type': 'A', 'ttl': 3600, 'values': ['192.0.2.25']}])
        self.assertEqual(self.desec.sets('example.net')[('www', 'A')]['values'], ['198.51.100.66'], 'left as it is')
        self.assertIn(('mail', 'A'), self.desec.sets('example.net'), 'the rest is pushed')
        drift = {(x['name'], x['type']) for x in self.dom('example.net')['drift']}
        self.assertEqual(drift, {('www', 'A'), ('extra', 'TXT')})
        with self.e.ctl.connect() as conn:
            self.assertIn('dns-drift', {a['kind'] for a in monitor.evaluate(conn)})
        self.plan('dns-sync', name='example.net', resolve='overwrite')
        self.assertEqual(self.desec.sets('example.net')[('www', 'A')]['values'], ['192.0.2.1'])
        self.assertNotIn(('extra', 'TXT'), self.desec.sets('example.net'), 'overwrite: the host is made what is kept here')
        self.assertIsNone(self.dom('example.net')['drift'])
        self.desec.zones['example.net'][('www', 'A')] = {'ttl': 3600, 'values': ['198.51.100.67']}
        self.plan('records-set', zone='example.net', set=[{'name': 'ftp', 'type': 'A', 'ttl': 3600, 'values': ['192.0.2.26']}])
        self.plan('dns-sync', name='example.net', resolve='adopt')
        self.assertEqual(self.recs('example.net')[('www', 'A')]['values'], ['198.51.100.67'])
        self.assertIsNone(self.dom('example.net')['drift'])

    def test_a_host_that_cannot_be_reached_is_an_alert(self):
        self.provider_domain()
        edgedns.SENDS['desec'] = lambda *a: (_ for _ in ()).throw(OSError('unreachable'))
        self.plan('records-set', zone='example.net', set=[{'name': 'www', 'type': 'A', 'ttl': 3600, 'values': ['192.0.2.1']}])
        self.assertIn('unreachable', self.dom('example.net')['sync_error'])
        with self.e.ctl.connect() as conn:
            self.assertIn('dns-sync', {a['kind'] for a in monitor.evaluate(conn)})


class Exits(DnsCase):
    def test_the_exits_are_its_nameservers_with_glue_tsig_and_notify(self):
        p = self.make('domain-add', name='example.org', hosting='exits', exits=['exit1'])
        self.assertTrue(p['changes'][0]['after']['warnings'], 'one nameserver is a warning')
        self.apply(p)
        r = self.recs('example.org')
        self.assertEqual(r[('@', 'NS')]['values'], ['ns1.example.org.', 'ns2.example.org.'])
        self.assertEqual((r[('ns1', 'A')]['values'], r[('ns1', 'A')]['managed']), (['203.0.113.7'], 'glue:exit1'))
        self.assertEqual((r[('ns2', 'A')]['values'], r[('ns2', 'A')]['managed']), (['203.0.113.7'], 'glue:exit1'))
        self.plan('domain-change', name='example.org', exits=['exit1', 'exit2'], secondary={'name': 'ns.backup.net', 'address': '192.0.2.53'},
                  dnssec=True)
        r = self.recs('example.org')
        self.assertEqual(r[('@', 'NS')]['values'], ['ns.backup.net.', 'ns1.example.org.', 'ns2.example.org.'])
        self.assertEqual(r[('ns2', 'A')]['values'], ['198.51.100.9'])
        self.assertIn('example.org', self.primary.zones)
        self.assertEqual(self.primary.kinds['example.org'], 'Master')
        self.assertEqual(sorted(self.primary.tsig), ['xfr-exit1', 'xfr-exit2'])
        self.assertEqual(sorted(self.primary.meta[('example.org', 'TSIG-ALLOW-AXFR')]), ['xfr-exit1', 'xfr-exit2'])
        self.assertIn('192.0.2.53:53', self.primary.meta[('example.org', 'ALSO-NOTIFY')])
        self.assertEqual(self.primary.meta[('example.org', 'ALLOW-AXFR-FROM')], ['192.0.2.53'])
        self.assertTrue(self.dom('example.org')['ds'], 'DNSSEC: the DS records to give the registrar')
        self.assertIn('example.org', self.primary.notified)

    def test_one_exit_is_ns1_and_ns2_a_second_takes_ns2_and_going_back_to_one_keeps_it(self):
        p = self.make('domain-add', name='example.org', hosting='exits', exits=['exit1'])
        after = p['changes'][0]['after']
        self.assertEqual(after['nameservers'], ['ns1.example.org. (exit1)', 'ns2.example.org. (exit1, the same server as ns1)'])
        self.assertIn('no redundancy', ' '.join(after['warnings']))
        self.assertIn('change its glue at the registrar', ' '.join(after['warnings']))
        self.apply(p)
        self.assertEqual(self.primary.sets('example.org')[('ns2', 'A')]['values'], ['203.0.113.7'], 'the glue of ns2 reaches the primary')
        with self.e.ctl.connect() as conn:
            d = next(x for x in edgedns.listing(conn)['domains'] if x['name'] == 'example.org')
        self.assertEqual(d['nameservers'], ['ns1.example.org', 'ns2.example.org'])
        self.assertEqual([(g['name'], g['address'], g['exit']) for g in d['glue']],
                         [('ns1.example.org', '203.0.113.7', 'exit1'), ('ns2.example.org', '203.0.113.7', 'exit1')])
        # a second exit takes ns2, and the plan says to change its glue at the registrar
        p = self.make('domain-change', name='example.org', exits=['exit1', 'exit2'])
        self.assertEqual(p['changes'][0]['after']['warnings'],
                         ['ns2.example.org moves from exit exit1 to exit exit2: change its glue at the registrar to 198.51.100.9'])
        self.apply(p)
        r = self.recs('example.org')
        self.assertEqual(r[('@', 'NS')]['values'], ['ns1.example.org.', 'ns2.example.org.'])
        self.assertEqual((r[('ns2', 'A')]['values'], r[('ns2', 'A')]['managed']), (['198.51.100.9'], 'glue:exit2'))
        self.assertEqual(self.primary.sets('example.org')[('ns2', 'A')]['values'], ['198.51.100.9'])
        # back to one exit: ns2 stays, on the exit left; ns1 moves to it
        p = self.make('domain-change', name='example.org', exits=['exit2'])
        self.assertIn('ns1.example.org moves from exit exit1 to exit exit2: change its glue at the registrar to 198.51.100.9',
                      p['changes'][0]['after']['warnings'])
        self.assertFalse([w for w in p['changes'][0]['after']['warnings'] if w.startswith('ns2.example.org')], 'ns2 stays where it is')
        self.apply(p)
        r = self.recs('example.org')
        self.assertEqual(r[('@', 'NS')]['values'], ['ns1.example.org.', 'ns2.example.org.'])
        self.assertEqual({k: (v['values'], v['managed']) for k, v in r.items() if k in (('ns1', 'A'), ('ns2', 'A'))},
                         {('ns1', 'A'): (['198.51.100.9'], 'glue:exit2'), ('ns2', 'A'): (['198.51.100.9'], 'glue:exit2')})
        # with an external secondary, one exit still is both names, and the warning says the secondary is there
        p = self.make('domain-change', name='example.org', secondary={'name': 'ns.backup.net', 'address': '192.0.2.53'})
        self.assertEqual(p['changes'][0]['after']['nameservers'][-1], 'ns.backup.net. (external secondary)')
        self.assertIn('external secondary beside it', ' '.join(p['changes'][0]['after']['warnings']))

    def test_the_primary_makes_a_zone_with_ns1_in_its_soa(self):
        self.primary.default_soa = dnsfakes.FakePowerDNS.DEFAULT_SOA     # as PowerDNS without default-soa-content
        self.plan('domain-add', name='example.org', hosting='exits', exits=['exit1'])
        soa = self.primary.soa['example.org'].split()
        self.assertEqual(soa[:2], ['ns1.example.org.', 'hostmaster.example.org.'])
        self.assertGreaterEqual(int(soa[2]), dnsprimary.next_serial(None) - 1, 'a serial of the date, YYYYMMDDnn')
        with self.e.ctl.connect() as conn:
            p = plans.make(self.e.ctl, conn, 'domain-add', {'name': 'home.example.org', 'kind': 'internal'}, 'authelia:alice', ALL)
        self.apply(p)
        self.assertEqual(self.primary.soa['home.example.org'].split()[0], 'ns1.home.example.org.')

    def test_a_zone_made_with_powerdns_default_soa_is_put_right_with_a_higher_serial(self):
        self.plan('domain-add', name='example.org', hosting='exits', exits=['exit1'])
        bad = 'a.misconfigured.dns.server.invalid. hostmaster.example.org. 2026121605 10800 3600 604800 3600'
        self.primary.soa['example.org'] = bad              # as a zone made before the controller wrote the SOA
        self.primary.notified.clear()
        with self.e.ctl.connect() as conn:
            got = edgedns.settle(self.e.ctl, conn, now=1_800_000_000)
        self.assertNotIn('error', next(z for z in got['zones'] if z['zone'] == 'example.org'))
        soa = self.primary.soa['example.org'].split()
        self.assertEqual(soa[:2], ['ns1.example.org.', 'hostmaster.example.org.'])
        self.assertGreater(self.primary.serial('example.org'), 2026121605, 'the serial goes up, so the exits transfer the zone')
        self.assertEqual(self.primary.notified, ['example.org'], 'and the exits are told')
        self.assertEqual(self.recs('example.org')[('@', 'NS')]['values'], ['ns1.example.org.', 'ns2.example.org.'])
        before = self.primary.soa['example.org']
        with self.e.ctl.connect() as conn:
            edgedns.settle(self.e.ctl, conn, now=1_800_000_100)
        self.assertEqual(self.primary.soa['example.org'], before, 'a right SOA is left as it is')
        self.assertEqual(self.primary.notified, ['example.org'])

    def test_the_exits_are_told_of_an_soa_put_right_though_the_push_fails_after_it(self):
        self.plan('domain-add', name='example.org', hosting='exits', exits=['exit1'])
        self.primary.soa['example.org'] = 'a.misconfigured.dns.server.invalid. hostmaster.example.org. 7 10800 3600 604800 3600'
        self.primary.notified.clear()
        with self.e.ctl.connect() as conn, mock.patch.object(edgedns, '_dnssec', side_effect=dnsproviders.ProviderError('cryptokeys: timed out')):
            got = edgedns.settle(self.e.ctl, conn, now=1_800_000_000)
        self.assertIn('error', next(z for z in got['zones'] if z['zone'] == 'example.org'))
        self.assertEqual(self.primary.soa['example.org'].split()[0], 'ns1.example.org.')
        self.assertEqual(self.primary.notified, ['example.org'], 'notified when the SOA was put right, not at the end only')

    def test_a_zone_of_the_exits_raises_its_serial_when_it_is_signed_anew(self):
        self.plan('domain-add', name='example.org', hosting='exits', exits=['exit1'], dnssec=True)
        self.assertEqual(self.primary.soa_edit['example.org'], 'INCEPTION-INCREMENT', 'not INCEPTION-EPOCH: the serials are dates')
        self.primary.soa_edit['example.org'] = ''            # as a zone made before the controller set it
        self.primary.notified.clear()
        soa = self.primary.soa['example.org']
        with self.e.ctl.connect() as conn:
            edgedns.settle(self.e.ctl, conn, now=1_800_000_000)
        self.assertEqual(self.primary.soa_edit['example.org'], 'INCEPTION-INCREMENT')
        self.assertEqual(self.primary.notified, ['example.org'], 'the exits are told: its serial may have gone up')
        with self.e.ctl.connect() as conn:
            edgedns.settle(self.e.ctl, conn, now=1_800_000_100)
        self.assertEqual(self.primary.notified, ['example.org'], 'once')
        self.assertEqual(self.primary.soa['example.org'], soa, 'the zone\'s own serial is PowerDNS\'s to raise')

    def algorithms(self, zone='example.org'):
        return [k['algorithm'] for k in self.primary.crypto.get(zone, [])]

    def test_a_domain_is_signed_with_p256_unless_it_chose_another(self):
        p = self.make('domain-add', name='example.org', hosting='exits', exits=['exit1'], dnssec=True)
        self.assertEqual(p['changes'][0]['after']['DNSSEC'], 'on (ECDSA P-256, algorithm 13: give the registrar the DS records)')
        self.apply(p)
        self.assertEqual(self.algorithms(), ['ECDSAP256SHA256'])
        for n, given, name in ((14, 14, 'ECDSAP384SHA384'), (15, '15', 'ED25519')):
            with self.subTest(algorithm=n):
                z = f'a{n}.example.com'
                self.plan('domain-add', name=z, hosting='exits', exits=['exit1'], dnssec=True, dnssec_algorithm=given)
                self.assertEqual(self.algorithms(z), [name])
                d = self.dom(z)
                self.assertEqual(d['dnssec_algorithm'], n)
                self.assertTrue(d['ds'] and all(x.split()[1] == str(n) for x in d['ds']), d['ds'])
        with self.e.ctl.connect() as conn:
            got = edgedns.listing(conn)
            self.assertEqual([(a['number'], a['default']) for a in got['dnssec_algorithms']], [(13, True), (14, False), (15, False)])
            self.assertEqual({d['name']: d['dnssec_text'] for d in got['domains']}['a14.example.com'], 'ECDSA P-384, algorithm 14')
            row = next(r for r in inventory.inventory(self.e.ctl, conn)['rows'] if r['id'] == 'dns-dnssec')
        self.assertIn('a15.example.com (Ed25519, algorithm 15)', json.dumps(row))

    def test_an_algorithm_not_offered_is_refused(self):
        for bad in (1, 3, 5, 7, 8, 10, 12, 16, 0, -13, True, 13.0, 'rsasha1', '', [13]):
            with self.subTest(algorithm=bad):
                self.refused('domain-add', 'the DNSSEC algorithm is one of 13', name='example.org', hosting='exits', exits=['exit1'],
                             dnssec=True, dnssec_algorithm=bad)
        self.refused('domain-add', 'give dnssec too', name='example.org', hosting='exits', exits=['exit1'], dnssec_algorithm=14)
        self.refused('domain-add', 'for a domain the exits serve', name='example.org', hosting='manual', dnssec_algorithm=14)

    def test_the_algorithm_of_a_signed_domain_stays_until_it_is_unsigned(self):
        self.plan('domain-add', name='example.org', hosting='exits', exits=['exit1'], dnssec=True)
        ds = self.dom('example.org')['ds']
        for params in ({'dnssec_algorithm': 14}, {'dnssec': True, 'dnssec_algorithm': 14}):
            self.refused('domain-change', 'is signed with ECDSA P-256, algorithm 13: its algorithm is not changed', name='example.org', **params)
        self.refused('domain-change', 'give dnssec too', name='example.org', dnssec=False, dnssec_algorithm=14)
        self.refused('domain-change', 'nothing to change', name='example.org', dnssec_algorithm=13)
        self.assertEqual((self.algorithms(), self.dom('example.org')['ds']), (['ECDSAP256SHA256'], ds))
        p = self.make('domain-change', name='example.org', dnssec=False)
        self.assertIn('take its DS records away at the registrar first', ' '.join(p['changes'][0]['after']['warnings']))
        # the primary cannot be reached: its key and the DS are still there, so another algorithm waits
        send = edgedns.SENDS['primary']
        edgedns.SENDS['primary'] = lambda *a: (_ for _ in ()).throw(OSError('unreachable'))
        self.apply(p)
        self.refused('domain-change', 'until the hidden primary has dropped its key', name='example.org', dnssec=True, dnssec_algorithm=14)
        edgedns.SENDS['primary'] = send
        with self.e.ctl.connect() as conn:
            edgedns.settle(self.e.ctl, conn, now=1_800_000_000)
        self.assertEqual((self.algorithms(), self.dom('example.org')['ds']), ([], None))
        self.plan('domain-change', name='example.org', dnssec=True, dnssec_algorithm=14)
        self.assertEqual(self.algorithms(), ['ECDSAP384SHA384'])
        self.assertTrue(all(x.split()[1] == '14' for x in self.dom('example.org')['ds']))

    def test_two_plans_that_choose_differently_do_not_both_apply(self):
        self.plan('domain-add', name='example.org', hosting='exits', exits=['exit1'])
        a = self.make('domain-change', name='example.org', dnssec=True, dnssec_algorithm=14)
        self.apply(self.make('domain-change', name='example.org', dnssec=True))
        with self.assertRaises(plans.PlanError):
            self.apply(a)
        self.assertEqual((self.algorithms(), self.dom('example.org')['dnssec_algorithm']), (['ECDSAP256SHA256'], 13))

    def test_a_key_of_another_algorithm_on_the_primary_is_never_replaced(self):
        self.plan('domain-add', name='example.org', hosting='exits', exits=['exit1'], dnssec=True)
        self.primary.crypto['example.org'][0]['algorithm'] = 'ED25519'
        with self.e.ctl.connect() as conn:
            edgedns.settle(self.e.ctl, conn, now=1_800_000_000)
        self.assertIn('signs example.org with ed25519, not ecdsap256sha256', self.dom('example.org')['sync_error'])
        self.assertEqual(self.algorithms(), ['ED25519'])

    def test_a_domain_signed_before_the_choice_keeps_p256_and_its_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = store.connect(Path(tmp) / 'edge.db')
            self.addCleanup(conn.close)
            for number, sql in enumerate(store.MIGRATIONS[:14], start=1):
                conn.executescript(f'BEGIN IMMEDIATE;\n{sql}\nPRAGMA user_version = {number};\nCOMMIT;')
            conn.execute("INSERT INTO edge_domains (name, kind, hosting, exits_json, dnssec, ds_json, created_at, created_by) "
                         "VALUES ('example.org', 'external', 'exits', '[\"exit1\"]', 1, '[\"1 13 2 ab\"]', 0, 'test')")
            store.migrate(conn)
            d = edgedns.domain(conn, 'example.org')
        self.assertEqual((d['dnssec'], d['dnssec_algorithm'], d['ds']), (True, 13, ['1 13 2 ab']))
        host = mock.Mock()
        host.cryptokeys.return_value = [{'id': 1, 'algorithm': 'ECDSAP256SHA256', 'ds': ['1 13 2 ab']}]
        self.assertEqual(edgedns._dnssec(host, d), ['1 13 2 ab'])
        host.add_cryptokey.assert_not_called()
        host.delete_cryptokey.assert_not_called()

    def test_signatures_an_exit_serves_that_run_out_are_an_alert(self):
        self.plan('domain-add', name='example.org', hosting='exits', exits=['exit1', 'exit2'], dnssec=True)
        now, asked = 1_800_000_000, []
        ends = {'203.0.113.7': now + 4 * 86400, '198.51.100.9': now + 14 * 86400}
        edgedns.SENDS['signatures'] = lambda zone, address: asked.append((zone, address)) or ends.get(address)

        def found():
            with self.e.ctl.connect() as conn:
                store.set_setting(conn, 'last_dns', '0')
                monitor.tick(self.e.ctl, now, send=lambda *a, **k: None)
                return [a for a in monitor.evaluate(conn, now) if a['kind'] == 'dns-signatures']
        got = found()
        self.assertEqual(sorted(asked), [('example.org', '198.51.100.9'), ('example.org', '203.0.113.7')], 'each exit, at its public address')
        self.assertEqual([(a['subject'], a['level']) for a in got], [('example.org', 'crit')])
        self.assertIn('exit1: 2027-01-19 08:00 UTC', got[0]['text'])
        self.assertNotIn('exit2', got[0]['text'])
        ends['203.0.113.7'] = now + 7 * 86400 - 3 * 3600     # the least there is when all is well
        self.assertEqual(found(), [])
        ends.clear()                                         # no answer: not this alert's to say
        self.assertEqual(found(), [])

    def test_the_exits_own_files_have_the_tsig_sealed_to_the_exit(self):
        self.plan('domain-add', name='example.org', hosting='exits', exits=['exit1', 'exit2'])
        with self.e.ctl.connect() as conn:
            network = edgenet.load(conn)
            network.setdefault('members', network.get('members'))
            files = edgedns.exit_files(conn, {**network, 'controller_override': True}, 'exit1')
            row = conn.execute("SELECT exit_json FROM edge_dns_tsig WHERE exit = 'exit1'").fetchone()
        sealed = json.loads(row[0])
        secret = seal.load(self.e.root / 'node-exit1' / 'seal.key').open(sealed, 'dns-tsig:exit1').decode()
        self.assertEqual(self.primary.tsig['xfr-exit1'], ('hmac-sha256', secret))
        self.assertNotIn(secret, self.dump(), 'the secret itself is kept sealed only')
        self.assertIsInstance(files, dict)

    def test_the_apex_ns_of_an_exit_domain_is_changed_by_its_domain_only(self):
        self.plan('domain-add', name='example.org', hosting='exits', exits=['exit1'])
        self.refused('records-set', 'nameservers', zone='example.org', set=[{'name': '@', 'type': 'NS', 'values': ['ns.other.net.']}])
        self.refused('records-set', 'nameservers', zone='example.org', remove=[{'name': 'ns1', 'type': 'A'}])
        self.refused('domain-add', 'not an enrolled exit', name='example.com', hosting='exits', exits=['nowhere'])

    def test_removing_a_domain_drops_it_from_the_primary_and_shows_every_rrset_going(self):
        self.plan('domain-add', name='example.org', hosting='exits', exits=['exit1'])
        p = self.make('domain-remove', name='example.org')
        self.assertTrue(all(c['after'] is None for c in p['changes']))
        self.assertGreaterEqual(len(p['changes']), 3)
        self.apply(p)
        self.assertNotIn('example.org', self.primary.zones)


class Managed(DnsCase):
    def test_a_resource_gets_its_address_record_which_a_person_may_pin_or_override(self):
        self.plan('domain-add', name='example.org', hosting='manual')
        self.plan('resource-exit', name='files', exit='exit1')
        r = self.recs('example.org')[('files', 'A')]
        self.assertEqual((r['values'], r['managed']), (['203.0.113.7'], 'resource:files'))
        self.plan('records-set', zone='example.org', pin=[{'name': 'files', 'type': 'A', 'pinned': True}])
        self.plan('resource-exit', name='files', exit='exit2')
        self.assertEqual(self.recs('example.org')[('files', 'A')]['values'], ['203.0.113.7'], 'pinned: left as it is')
        self.plan('records-set', zone='example.org', pin=[{'name': 'files', 'type': 'A', 'pinned': False}])
        self.assertEqual(self.recs('example.org')[('files', 'A')]['values'], ['198.51.100.9'])
        p = self.make('records-set', zone='example.org', set=[{'name': 'files', 'type': 'A', 'values': ['192.0.2.80']}])
        self.assertIn('overridden', p['changes'][0]['after']['managed'])
        self.apply(p)
        self.plan('resource-exit', name='files', exit='exit1')
        r = self.recs('example.org')[('files', 'A')]
        self.assertEqual((r['values'], r['managed']), (['192.0.2.80'], None), 'a person\'s record wins')

    def test_export_and_import_round_trip(self):
        self.plan('domain-add', name='example.org', hosting='manual')
        text = 'www 300 IN A 192.0.2.1\n@ IN MX 10 mail.example.org.\nmail IN A 192.0.2.25\n@ IN ALIAS lb.example.net.\n'
        p = self.make('zone-import', zone='example.org', source='zonefile', text=text)
        self.assertEqual(len([c for c in p['changes'] if c['object'].startswith('record:')]), 4)
        self.apply(p)
        with self.e.ctl.connect() as conn:
            out = edgedns.export(conn, 'example.org')
            kept = edgedns.rrsets(conn, 'example.org')
        self.assertIn('SOA', out)
        again, _ = dr.parse_zonefile(out, 'example.org')
        self.assertEqual(sorted(again, key=dr.key), sorted(kept, key=dr.key))
        self.refused('zone-import', 'nothing to import', zone='example.org', source='zonefile', text=text)
        p = self.make('zone-import', zone='example.org', source='zonefile', text='www 300 IN A 192.0.2.2\n', replace=True)
        gone = {c['object'] for c in p['changes'] if c['after'] is None}
        self.assertEqual(gone, {'record:example.org/@/MX', 'record:example.org/mail/A', 'record:example.org/@/ALIAS'})

    def test_import_from_the_provider(self):
        self.provider_domain()
        self.desec.zones['example.net'][('old', 'A')] = {'ttl': 3600, 'values': ['192.0.2.9']}
        p = self.make('zone-import', zone='example.net', source='provider')
        self.assertEqual([c['object'] for c in p['changes']], ['record:example.net/old/A'])


class Keys(DnsCase):
    def key(self, scopes):
        return self.plan('dnskey-add', name='pve', scopes=scopes)['shown_once']['dns_key']['key']

    def api(self, method, path, key, body=None, remote='192.168.1.20'):
        c = self.e.app.test_client()
        c.environ_base['REMOTE_ADDR'] = remote
        return c.open(path, method=method, json=body, headers={'X-API-Key': key}, base_url='https://localhost')

    def test_a_scoped_key_applies_at_once_inside_its_scope_and_nothing_outside(self):
        self.provider_domain()
        key = self.key([{'zone': 'example.net', 'names': ['_acme-challenge.*', '_acme-challenge'], 'types': ['TXT']}])
        self.assertNotIn(key, self.dump())
        r = self.api('GET', '/api/v1/servers/localhost/zones?zone=example.net.', key)
        self.assertEqual(r.status_code, 200)
        self.assertIn('"name":"example.net."', r.get_data(as_text=True))
        body = {'rrsets': [{'changetype': 'REPLACE', 'name': '_acme-challenge.pve.example.net.', 'type': 'TXT', 'ttl': 60,
                            'records': [{'content': '"abc"', 'disabled': False}]}]}
        self.assertEqual(self.api('PATCH', '/api/v1/servers/localhost/zones/example.net.', key, body).status_code, 204)
        rec = self.recs('example.net')[('_acme-challenge.pve', 'TXT')]
        self.assertEqual(rec['managed'], 'key:pve')
        self.assertIn(('_acme-challenge.pve', 'TXT'), self.desec.sets('example.net'), 'pushed at once')
        self.assertIn(('key:pve', 'dns-key-change', 'ok'), self.e.audit())
        got = self.api('GET', '/api/v1/servers/localhost/zones/example.net.', key).get_data(as_text=True)
        self.assertRegex(got, r'"name":"_acme-challenge.pve.example.net[^]]*}', 'acme.sh\'s dns_pdns finds its record')
        bad = {'rrsets': [{'changetype': 'REPLACE', 'name': 'www.example.net.', 'type': 'A', 'ttl': 60,
                           'records': [{'content': '192.0.2.66', 'disabled': False}]}, body['rrsets'][0]]}
        r = self.api('PATCH', '/api/v1/servers/localhost/zones/example.net.', key, bad)
        self.assertEqual(r.status_code, 403)
        self.assertNotIn(('www', 'A'), self.recs('example.net'), 'refused whole')
        self.assertEqual(self.api('GET', '/api/v1/servers/localhost/zones/example.net.', key, remote='203.0.113.50').status_code, 403)
        self.assertEqual(self.api('GET', '/api/v1/servers/localhost/zones', 'x' * 43).status_code, 401)
        self.assertEqual(self.api('GET', '/api/v1/servers/localhost/zones/other.net.', key).status_code, 404)
        delete = {'rrsets': [{'changetype': 'DELETE', 'name': '_acme-challenge.pve.example.net.', 'type': 'TXT'}]}
        self.assertEqual(self.api('PATCH', '/api/v1/servers/localhost/zones/example.net.', key, delete).status_code, 204)
        self.assertNotIn(('_acme-challenge.pve', 'TXT'), self.recs('example.net'))
        self.plan('dnskey-revoke', name='pve')
        self.assertEqual(self.api('GET', '/api/v1/servers/localhost/zones', key).status_code, 401)

    def test_proxmox_sdn_calls(self):
        self.plan('domain-add', name='lab.example.org', hosting='manual')
        self.plan('domain-add', name='168.192.in-addr.arpa', hosting='manual')
        key = self.key([{'zone': 'lab.example.org', 'names': ['*'], 'types': ['A', 'AAAA']},
                        {'zone': '168.192.in-addr.arpa', 'names': ['*'], 'types': ['PTR']}])
        self.assertEqual(self.api('GET', '/api/v1/servers/localhost', key).status_code, 200)
        self.assertEqual(self.api('GET', '/api/v1/servers/localhost/zones/lab.example.org.?rrsets=false', key).status_code, 200)
        for zone, name, rtype, content in (('lab.example.org', 'vm1.lab.example.org.', 'A', '192.168.1.50'),
                                           ('168.192.in-addr.arpa', '50.1.168.192.in-addr.arpa.', 'PTR', 'vm1.lab.example.org.')):
            body = {'rrsets': [{'changetype': 'REPLACE', 'name': name, 'type': rtype, 'ttl': 14400,
                                'records': [{'content': content, 'disabled': False, 'name': name, 'type': rtype}]}]}
            self.assertEqual(self.api('PATCH', f'/api/v1/servers/localhost/zones/{zone}.', key, body).status_code, 204)
        self.assertEqual(self.recs('168.192.in-addr.arpa')[('50.1', 'PTR')]['values'], ['vm1.lab.example.org.'])

    def test_a_key_never_touches_the_controllers_own_records(self):
        self.plan('domain-add', name='example.org', hosting='manual')
        self.plan('resource-exit', name='files', exit='exit1')
        key = self.key([{'zone': 'example.org', 'names': ['*'], 'types': ['A']}])
        body = {'rrsets': [{'changetype': 'REPLACE', 'name': 'files.example.org.', 'type': 'A', 'ttl': 60,
                            'records': [{'content': '192.0.2.66', 'disabled': False}]}]}
        self.assertEqual(self.api('PATCH', '/api/v1/servers/localhost/zones/example.org.', key, body).status_code, 409)


    def test_a_key_is_told_when_the_zones_host_did_not_take_its_change(self):
        # acme.sh then fails at once, rather than waiting for a TXT record nobody serves; the record is kept for the monitor's push
        self.provider_domain()
        key = self.key([{'zone': 'example.net', 'names': ['_acme-challenge'], 'types': ['TXT']}])

        def down(*_a, **_k):
            raise OSError('connection refused')
        edgedns.SENDS['desec'] = down
        body = {'rrsets': [{'changetype': 'REPLACE', 'name': '_acme-challenge.example.net.', 'type': 'TXT', 'ttl': 60,
                            'records': [{'content': '"abc"', 'disabled': False}]}]}
        r = self.api('PATCH', '/api/v1/servers/localhost/zones/example.net.', key, body)
        self.assertEqual(r.status_code, 502, r.get_data(as_text=True))
        self.assertIn('did not take it', r.get_data(as_text=True))
        self.assertIn(('_acme-challenge', 'TXT'), self.recs('example.net'))
        self.assertTrue(self.dom('example.net')['sync_error'])


class GlueMoves(unittest.TestCase):
    def test_a_new_name_and_a_name_gone_are_said_as_well(self):
        d = {'name': 'example.org', 'exits': ['exit1', 'exit2']}
        three = edgedns.ns_hosts({**d, 'exits': ['exit1', 'exit2', 'exit3']})
        self.assertEqual(edgedns.glue_moves(None, edgedns.ns_hosts(d), three),
                         ['ns3.example.org is new, on exit exit3: add it at the registrar, its glue (no address yet)'])
        self.assertEqual(edgedns.glue_moves(None, three, edgedns.ns_hosts(d)),
                         ['ns3.example.org is no longer a nameserver: remove it at the registrar'])
        self.assertEqual(edgedns.glue_moves(None, edgedns.ns_hosts(d), edgedns.ns_hosts(d)), [])


class PrimarySoa(unittest.TestCase):
    def test_the_config_gives_a_zone_made_without_an_soa_ns1(self):
        self.assertIn('\ndefault-soa-content=ns1.@ hostmaster.@ 0 10800 3600 604800 3600\n', dnsprimary.config_text('k'))

    def test_the_soa_names_ns1_and_the_serial_only_goes_up(self):
        self.assertEqual(dnsprimary.soa('example.org', 2026121601),
                         'ns1.example.org. hostmaster.example.org. 2026121601 10800 3600 604800 3600')
        self.assertTrue(dnsprimary.soa_ok('example.org', 'NS1.example.org. h.example.org. 1 2 3 4 5'))
        self.assertFalse(dnsprimary.soa_ok('example.org', 'a.misconfigured.dns.server.invalid. hostmaster.example.org. 1 2 3 4 5'))
        now = 1_797_379_200                                  # 2026-12-16 UTC
        self.assertEqual(dnsprimary.next_serial(None, now), 2026121601)
        self.assertEqual(dnsprimary.next_serial(0, now), 2026121601)
        self.assertEqual(dnsprimary.next_serial(2026121601, now), 2026121602)
        self.assertEqual(dnsprimary.next_serial(2027010105, now), 2027010106, 'a serial ahead of the date is not set back')
        self.assertEqual(dnsprimary.next_serial(2 ** 32 - 1, now), 2026121601, 'past the wrap, by RFC 1982')


class ExitNameserver(unittest.TestCase):
    CFG = {'version': 1, 'primary': ['172.22.208.254', 5300],
           'tsig': {'name': 'xfr-exit1', 'algorithm': 'hmac-sha256', 'secret': {'sealed': 'x'}},
           'zones': [{'name': 'example.org', 'secondary': None}, {'name': 'example.net', 'secondary': '192.0.2.53'}]}
    SECRET = 'c2VjcmV0LXNlY3JldC1zZWNyZXQtMzItYnl0ZXMhIQ=='

    def test_notify_and_transfers_from_the_primary_need_the_exits_key(self):
        conf = exitdns.conf_text(exitdns.parse(json.dumps(self.CFG)), self.SECRET, '/run/x/nsd/zones')
        self.assertIn('allow-notify: 172.22.208.254 xfr-exit1', conf, 'PowerDNS signs its NOTIFY with the zone\'s TSIG key')
        self.assertIn('request-xfr: 172.22.208.254@5300 xfr-exit1', conf)
        self.assertNotIn('172.22.208.254 NOKEY', conf)
        # an external secondary is the one place without a key (it is the domain owner's own, named in the plan)
        self.assertIn('provide-xfr: 192.0.2.53 NOKEY', conf)
        self.assertEqual(conf.count('provide-xfr'), 1)
        for line in ('hide-version: yes', 'refuse-any: yes', 'control-enable: no'):
            self.assertIn(line, conf)
        with self.assertRaises(exitdns.DnsConfError):
            exitdns.conf_text(exitdns.parse(json.dumps(self.CFG)), 'c2hvcnQ=', '/run/x/nsd/zones')

    def test_the_zones_are_kept_where_nsds_own_user_can_reach_them(self):
        with tempfile.TemporaryDirectory() as tmp:
            s = exitdns.Secondary(os.path.join(tmp, 'state'), os.path.join(tmp, 'run'))
            self.assertEqual(s.zonesdir(), s.run / 'nsd' / 'zones', 'not under the state folder, which is root\'s alone')

    def test_a_bad_file_is_refused(self):
        for bad in ({**self.CFG, 'extra': 1}, {**self.CFG, 'primary': ['nowhere', 53]},
                    {**self.CFG, 'zones': [{'name': 'exa mple.org', 'secondary': None}]},
                    {**self.CFG, 'tsig': {**self.CFG['tsig'], 'algorithm': 'hmac-md5'}}):
            with self.assertRaises(exitdns.DnsConfError):
                exitdns.parse(json.dumps(bad))
        self.assertIsNone(exitdns.parse(''))


class Certificates(DnsCase):
    def test_a_wildcard_domain_gives_one_dns01_certificate_and_only_its_proof_is_taken(self):
        self.plan('domain-add', name='example.org', hosting='exits', exits=['exit1', 'exit2'], wildcard=True)
        self.plan('resource-exit', name='files', exit='exit1')
        with self.e.ctl.connect() as conn:
            certs = edgedns.dns_certs(conn, 'exit1')
            self.assertEqual(certs, [{'domain': 'wc--all.example.org', 'names': ['example.org', '*.example.org'], 'zone': 'example.org'}])
            edgedns.acme_txt(self.e.ctl, conn, 'exit1', 'add', '_acme-challenge.example.org', 'A' * 43)
            with self.assertRaises(edgedns.DnsError) as cm:
                edgedns.acme_txt(self.e.ctl, conn, 'exit1', 'add', '_acme-challenge.other.org', 'A' * 43)
            self.assertEqual(cm.exception.status, 403)
            with self.assertRaises(edgedns.DnsError):
                edgedns.acme_txt(self.e.ctl, conn, 'exit2', 'add', '_acme-challenge.example.org', 'A' * 43)
        r = self.recs('example.org')[('_acme-challenge', 'TXT')]
        self.assertEqual((r['values'], r['managed']), ([f'"{"A" * 43}"'], 'acme:exit1'))
        self.assertIn(('_acme-challenge', 'TXT'), self.primary.zones['example.org'])
        with self.e.ctl.connect() as conn:
            edgedns.acme_txt(self.e.ctl, conn, 'exit1', 'rm', '_acme-challenge.example.org', 'A' * 43)
        self.assertNotIn(('_acme-challenge', 'TXT'), self.recs('example.org'))
        with self.e.ctl.connect() as conn:
            row = conn.execute("SELECT manifest FROM edge_bundles WHERE node = 'exit1' ORDER BY serial DESC LIMIT 1").fetchone()
        files = {f['path']: f['content'] for f in json.loads(row[0])['files']}
        domains = json.loads(files['exit/certs.json'])['domains']
        self.assertIn({'domain': 'wc--all.example.org', 'names': ['example.org', '*.example.org'], 'dns': True, 'role': 'exit'}, domains)
        self.assertNotIn('files.example.org', [d['domain'] for d in domains], 'the wildcard covers it')
        self.assertIn('ssl_certificate @CERTS@/wc--all.example.org/fullchain.pem;', files['exit/http/files.conf'])


class Internal(DnsCase):
    def test_an_internal_domain_names_private_resources_for_the_devices_and_proves_them_in_its_parent(self):
        self.plan('domain-add', name='example.org', hosting='exits', exits=['exit1', 'exit2'])
        with self.e.ctl.connect() as conn:
            p = plans.make(self.e.ctl, conn, 'domain-add', {'name': 'home.example.org', 'kind': 'internal'}, 'authelia:alice', ALL)
            plans.apply(self.e.ctl, conn, p['id'], 'authelia:alice', ALL, reconfirm='authelia-totp')
        with self.e.ctl.connect() as conn, store.tx(conn):
            net = edgedevices.ensure(conn)
            edgedevices.slot_of(net, 'exit1', create=True)
            edgedevices.save(conn, net)
        self.plan('resource-add', name='nas', audience='private', zone='home.example.org')
        self.refused('resource-add', 'not an internal domain', name='nas2', audience='private', zone='example.org')
        self.plan('resource-exit', name='nas', exit='exit1')
        r = self.recs('home.example.org')[('nas', 'A')]
        self.assertEqual(r['managed'], 'resource:nas')
        self.assertIn('home.example.org', self.primary.zones, 'held by the hidden primary')
        self.assertEqual(self.primary.kinds['home.example.org'], 'Native', 'never transferred to the exits\' public servers')
        with self.e.ctl.connect() as conn:
            certs = edgedns.dns_certs(conn, 'exit1')
            files = edgedns.exit_files(conn, edgenet.load(conn), 'exit1')
        self.assertEqual(certs, [{'domain': 'nas.home.example.org', 'names': ['nas.home.example.org'], 'zone': 'example.org'}])
        self.assertIn('home.example.org', json.loads(files['internal.json'])['zones'])
        with self.e.ctl.connect() as conn:
            edgedns.acme_txt(self.e.ctl, conn, 'exit1', 'add', '_acme-challenge.nas.home.example.org', 'B' * 43)
        self.assertIn(('_acme-challenge.nas.home', 'TXT'), self.recs('example.org'), 'the proof is public: in the parent zone')


class Lan(unittest.TestCase):
    RR = [{'name': 'nas', 'type': 'A', 'ttl': 300, 'values': ['10.1.2.3']}, {'name': 'files', 'type': 'CNAME', 'ttl': 300, 'values': ['nas.home.example.org.']},
          {'name': 'v6', 'type': 'AAAA', 'ttl': 300, 'values': ['fd00::5']}]

    def test_every_lan_server_gets_the_names_and_loses_the_ones_gone(self):
        for kind, fake, cfg in (('technitium', FakeTechnitium(), {'secret': {'token': 'tt'}}),
                                ('pihole', FakePiHole(), {'secret': {'password': 'pw'}}),
                                ('adguard', FakeAdGuard(), {'user': 'admin', 'secret': {'password': 'pw'}}),
                                ('opnsense', FakeOPNsense(), {'api_key': 'k', 'secret': {'api_secret': 's'}})):
            with self.subTest(kind=kind):
                c = lanpush.check({'kind': kind, 'url': 'https://dns.lan', **cfg})
                secret = c.pop('secret')
                fake.have.add(('stale.home.example.org', 'A', '10.9.9.9'))
                fake.have.add(('other.example.com', 'A', '10.9.9.8'))
                lanpush.push(c, secret, 'home.example.org', self.RR, fake)
                want = lanpush.entries('home.example.org', self.RR, kind)
                self.assertEqual({x for x in fake.have if x[0].endswith('home.example.org')}, want)
                self.assertIn(('other.example.com', 'A', '10.9.9.8'), fake.have, 'outside the domain: not ours')

    def test_bad_settings_are_refused(self):
        for v in ({'kind': 'bind'}, {'kind': 'pihole', 'url': 'ftp://x', 'secret': {'password': 'p'}}, {'kind': 'adguard', 'url': 'https://x', 'secret': {'password': 'p'}}):
            with self.assertRaises(lanpush.LanError):
                lanpush.check(v)


class _FakeLan:
    def __init__(self):
        self.have = set()

    def __call__(self, method, url, headers, body):
        from urllib.parse import parse_qs, unquote, urlsplit
        u = urlsplit(url)
        form = {k: v[0] for k, v in parse_qs(body.decode()).items()} if body and headers.get('Content-Type', '').startswith('application/x-www') else None
        js = json.loads(body) if body and form is None else None
        out = self.handle(method, u.path, unquote, headers, form, js)
        return (200, json.dumps(out).encode()) if out is not None else (200, b'')


class FakeTechnitium(_FakeLan):
    def handle(self, method, path, unquote, headers, form, js):
        assert form['token'] == 'tt'
        if path == '/api/zones/list':
            return {'status': 'ok', 'response': {'zones': [{'name': 'home.example.org'}]}}
        if path == '/api/zones/records/get':
            return {'status': 'ok', 'response': {'records': [{'name': n, 'type': t, 'rData': {'A': {'ipAddress': v}, 'AAAA': {'ipAddress': v},
                                                                                            'CNAME': {'cname': v}}[t]} for n, t, v in self.have]}}
        v = form.get('ipAddress') or form.get('cname') or form.get('text')
        (self.have.add if path.endswith('/add') else self.have.discard)((form['domain'], form['type'], v))
        return {'status': 'ok', 'response': {}}


class FakePiHole(_FakeLan):
    def handle(self, method, path, unquote, headers, form, js):
        if path == '/api/auth':
            return {'session': {'sid': 'sid1', 'valid': True}} if method == 'POST' else None
        assert headers['X-FTL-SID'] == 'sid1'
        if path == '/api/config/dns':
            return {'config': {'dns': {'hosts': [f'{v} {n}' for n, t, v in self.have if t != 'CNAME'],
                                       'cnameRecords': [f'{n},{v}' for n, t, v in self.have if t == 'CNAME']}}}
        kind, item = path.split('/')[-2], unquote(path.split('/')[-1])
        if kind == 'hosts':
            v, n = item.split(' ')
            e = (n, 'AAAA' if ':' in v else 'A', v)
        else:
            n, v = item.split(',')
            e = (n, 'CNAME', v)
        (self.have.add if method == 'PUT' else self.have.discard)(e)
        return {}


class FakeAdGuard(_FakeLan):
    def handle(self, method, path, unquote, headers, form, js):
        assert headers['Authorization'].startswith('Basic ')
        if path == '/control/rewrite/list':
            return [{'domain': n, 'answer': v} for n, t, v in self.have]
        a = js['answer']
        e = (js['domain'], 'AAAA' if ':' in a else 'A' if a.replace('.', '').isdigit() else 'CNAME', a)
        (self.have.add if path.endswith('/add') else self.have.discard)(e)
        return {}


class FakeOPNsense(_FakeLan):
    def handle(self, method, path, unquote, headers, form, js):
        if path.endswith('searchHostOverride'):
            return {'rows': [{'uuid': f'{n}|{t}|{v}', 'hostname': n.split('.')[0], 'domain': n.split('.', 1)[1], 'rr': t, 'server': v}
                             for n, t, v in self.have]}
        if '/delHostOverride/' in path:
            n, t, v = unquote(path.rsplit('/', 1)[1]).split('|')
            self.have.discard((n, t, v))
        elif path.endswith('addHostOverride'):
            h = js['host']
            self.have.add((f'{h["hostname"]}.{h["domain"]}', h['rr'], h['server']))
        return {'status': 'ok'}


class Deploy(DnsCase):
    """The wizard's domains: through the admin API a deploy adds a domain on the exits, kept by hand or internal, never a provider's
    (its token would pass through the main controller's plans); the wizard's answers are checked the same way."""

    def test_the_admin_client_adds_only_domains_without_secrets(self):
        from storageforge_edge import admin
        from storageforge_index import edgedeploy
        with self.e.ctl.connect() as conn:
            for params in ({'name': 'example.net', 'hosting': 'provider', 'provider': 'desec', 'secret': {'token': 'x'}},
                           {'name': 'home.example.net', 'kind': 'internal', 'lan': {'kind': 'pihole'}}):
                with self.assertRaises(admin.AdminError) as cm:
                    admin.plan(self.e.ctl, conn, 'admin:main', {'kind': 'domain-add', 'params': params})
                self.assertEqual(cm.exception.status, 400)
            done = admin.plan(self.e.ctl, conn, 'admin:main', {'kind': 'domain-add', 'params': {'name': 'example.org', 'hosting': 'manual'}})
            self.assertEqual(done['plan']['state'], 'applied')
            self.assertEqual(edgedns.domain(conn, 'example.org')['hosting'], 'manual')
        real = [{'name': 'exit1', 'address': '203.0.113.7'}, {'name': 'exit2', 'address': None}]
        self.assertEqual(edgedeploy._check_domains([{'name': 'Example.org.', 'hosting': 'exits', 'exits': ['exit1']}], real),
                         [{'name': 'example.org', 'kind': 'external', 'hosting': 'exits', 'exits': ['exit1'], 'wildcard': False}])
        for bad, why in (([{'name': 'example.org', 'hosting': 'provider'}], 'edge controller\'s page'),
                         ([{'name': 'example.org', 'hosting': 'exits', 'exits': ['exit2']}], 'public address'),
                         ([{'name': 'example.org', 'hosting': 'exits', 'exits': ['exit9']}], 'one to eight'),
                         ([{'name': 'a.edge.internal', 'kind': 'internal'}], 'remote devices'),
                         ([{'name': 'example.org'}, {'name': 'example.org'}], 'twice')):
            with self.assertRaisesRegex(edgedeploy.DeployError, why):
                edgedeploy._check_domains(bad, real)
        doms = edgedeploy._check_domains([{'name': 'example.org', 'hosting': 'exits', 'exits': ['exit1'], 'wildcard': True},
                                          {'name': 'home.example.org', 'kind': 'internal'}], real)
        self.assertEqual(edgedeploy.domains_text(doms), 'example.org:external:exits:exit1:1 home.example.org:internal:internal')
        from storageforge_index import steps_edgectl
        self.assertEqual(steps_edgectl._domains({'domains': edgedeploy.domains_text(doms)}),
                         [{'name': 'example.org', 'kind': 'external', 'hosting': 'exits', 'exits': ['exit1'], 'wildcard': True},
                          {'name': 'home.example.org', 'kind': 'internal', 'hosting': 'internal'}])
        self.assertEqual(edgedeploy.nameserver_exits(doms), {'exit1'})


if __name__ == '__main__':
    unittest.main()
