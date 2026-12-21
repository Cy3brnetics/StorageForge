"""dnsproviders.py against fakes of each host's documented API (dnsfakes.py): the same rrsets go in and come out of each, a removal
removes, a token never shows in an error, and what a host cannot take is refused before anything is sent. PowerDNS and RFC 2136 are
tested against a real PowerDNS too (test_edge_dns_live)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import unittest

import dnsfakes
from storageforge_edge import dnsproviders as dp
from storageforge_edge import dnsrecords as dr

Z = 'example.com'


def rr(name, rtype, *values, ttl=3600):
    return dr.check_rrset(Z, name, rtype, ttl, list(values))


COMMON = [rr('www', 'A', '192.0.2.1', '192.0.2.2'), rr('www', 'AAAA', '2001:db8::1'), rr('@', 'MX', '10 mail.example.com.'),
          rr('mail', 'A', '192.0.2.25'), rr('@', 'TXT', 'v=spf1 mx -all'), rr('@', 'CAA', '0 issue "letsencrypt.org"'),
          rr('_sip._tcp', 'SRV', '10 5 5060 mail.example.com.'), rr('blog', 'CNAME', 'www.example.com.'),
          rr('_acme-challenge.pve', 'TXT', 'token-value')]


def providers():
    return {
        'pdns': (dnsfakes.FakePowerDNS(), {'url': 'https://pdns.lan:8081'}, {'api_key': dnsfakes.TOKEN}),
        'desec': (dnsfakes.FakeDeSEC(), {}, {'token': dnsfakes.TOKEN}),
        'hetzner': (dnsfakes.FakeHetzner(), {}, {'token': dnsfakes.TOKEN}),
        'cloudflare': (dnsfakes.FakeCloudflare(), {}, {'token': dnsfakes.TOKEN}),
        'ovh': (dnsfakes.FakeOVH(), {'application_key': 'app-key'}, {'application_secret': dnsfakes.FakeOVH.APP_SECRET,
                                                                     'consumer_key': dnsfakes.FakeOVH.CONSUMER}),
        'gandi': (dnsfakes.FakeGandi(), {}, {'token': dnsfakes.TOKEN}),
    }


class EveryHost(unittest.TestCase):
    def test_what_goes_in_comes_out_and_a_removal_removes(self):
        for kind, (fake, options, secret) in providers().items():
            with self.subTest(kind=kind):
                p = dp.make(kind, options, secret, send=fake)
                p.apply(Z, upsert=COMMON)
                got = {dr.key(r): r for r in p.list(Z)}
                for want in COMMON:
                    self.assertEqual(got.get(dr.key(want)), want, f'{kind} {dr.key(want)}')
                self.assertNotIn(('@', 'NS'), got)           # the host's own NS are not ours to edit
                p.apply(Z, upsert=[rr('www', 'A', '192.0.2.3')], delete=[('blog', 'CNAME')])
                got = {dr.key(r): r for r in p.list(Z)}
                self.assertEqual(got[('www', 'A')]['values'], ['192.0.2.3'])
                self.assertNotIn(('blog', 'CNAME'), got)
                self.assertIn(('mail', 'A'), got)

    def test_a_wrong_token_is_an_error_that_never_shows_the_token(self):
        for kind, (fake, options, secret) in providers().items():
            with self.subTest(kind=kind):
                bad = {k: 'wrong-' + v for k, v in secret.items()}
                p = dp.make(kind, options, bad, send=fake)
                with self.assertRaises(dp.ProviderError) as cm:
                    p.list(Z)
                for v in [*bad.values(), *secret.values()]:
                    self.assertNotIn(v, str(cm.exception))

    def test_what_a_host_cannot_take_is_refused_before_anything_is_sent(self):
        fake = dnsfakes.FakeDeSEC()
        p = dp.make('desec', {}, {'token': dnsfakes.TOKEN}, send=fake)
        with self.assertRaises(dp.ProviderError):
            p.apply(Z, upsert=[rr('www', 'A', '192.0.2.1', ttl=60)])          # deSEC's least TTL is 3600
        with self.assertRaises(dp.ProviderError):
            p.apply(Z, upsert=[rr('@', 'ALIAS', 'lb.example.net.')])
        self.assertEqual(fake.calls, [])

    def test_alias_where_the_host_has_it(self):
        fake = dnsfakes.FakeCloudflare()
        p = dp.make('cloudflare', {}, {'token': dnsfakes.TOKEN}, send=fake)
        p.apply(Z, upsert=[rr('@', 'ALIAS', 'lb.example.net.')])
        self.assertEqual(list(fake.records.values())[0]['type'], 'CNAME')
        self.assertEqual({dr.key(r) for r in p.list(Z)}, {('@', 'ALIAS')})

    def test_hetzner_walks_every_page(self):
        fake = dnsfakes.FakeHetzner()
        p = dp.make('hetzner', {}, {'token': dnsfakes.TOKEN}, send=fake)
        p.apply(Z, upsert=COMMON)
        self.assertEqual(len(p.list(Z)), len(COMMON))
        self.assertGreater(sum(1 for m, u in fake.calls if m == 'GET'), 3)

    def test_ovh_signs_each_request_and_refreshes(self):
        fake = dnsfakes.FakeOVH()
        p = dp.make('ovh', {'application_key': 'app-key'}, {'application_secret': fake.APP_SECRET, 'consumer_key': fake.CONSUMER}, send=fake)
        p.apply(Z, upsert=[rr('www', 'A', '192.0.2.1')])
        self.assertEqual(fake.refreshed, 1)


class PowerDNSExtras(unittest.TestCase):
    def test_zones_metadata_tsig_notify_and_keys(self):
        fake = dnsfakes.FakePowerDNS()
        p = dp.make('pdns', {'url': 'https://link:8082'}, {'api_key': dnsfakes.TOKEN}, send=fake)
        p.create_zone('example.org', ['ns1.example.org.', 'ns2.example.org.'])
        self.assertIn('example.org', p.zones())
        p.set_metadata('example.org', 'TSIG-ALLOW-AXFR', ['exit-a'])
        p.put_tsigkey('exit-a', 'c2VjcmV0')
        self.assertIn('exit-a', p.tsigkeys())
        p.notify('example.org')
        self.assertEqual(fake.notified, ['example.org'])
        k = p.add_cryptokey('example.org')
        self.assertTrue(k['ds'])
        self.assertEqual(k['algorithm'], 'ECDSAP256SHA256', 'the default')
        for n, name in ((14, 'ECDSAP384SHA384'), (15, 'ED25519')):
            self.assertEqual(p.add_cryptokey('example.org', n)['algorithm'], name)
        calls = len(fake.calls)
        for n in (5, 7, 8, 10, 16):
            with self.assertRaises(dp.ProviderError):
                p.add_cryptokey('example.org', n)
        self.assertEqual(len(fake.calls), calls, 'refused before anything is sent')
        p.delete_zone('example.org')
        self.assertNotIn('example.org', p.zones())

    def test_the_api_url_takes_either_form(self):
        for url in ('https://pdns.lan:8081', 'https://pdns.lan:8081/api/v1/servers/localhost'):
            p = dp.make('pdns', {'url': url}, {'api_key': 'k'})
            self.assertEqual(p.base, 'https://pdns.lan:8081/api/v1/servers/localhost')


class Checks(unittest.TestCase):
    def test_options_and_secrets_are_checked(self):
        with self.assertRaises(dp.ProviderError):
            dp.check_options('pdns', {'url': 'ftp://x'})
        with self.assertRaises(dp.ProviderError):
            dp.check_options('rfc2136', {'server': '192.0.2.53'})
        self.assertEqual(dp.check_options('rfc2136', {'server': '192.0.2.53', 'tsig_name': 'k', 'junk': 'x'}),
                         {'server': '192.0.2.53', 'tsig_name': 'k'})
        with self.assertRaises(dp.ProviderError):
            dp.check_secret('rfc2136', {'tsig_secret': 'not base64!'})
        with self.assertRaises(dp.ProviderError):
            dp.check_secret('desec', {'token': 'a\nb'})
        with self.assertRaises(dp.ProviderError):
            dp.make('nope', {}, {})

    def test_which_hosts_are_tested_for_real(self):
        self.assertEqual({k for k, v in dp.TESTED.items() if v == 'real'}, {'pdns', 'rfc2136'})
        self.assertEqual(set(dp.TESTED), set(dp.KINDS))


if __name__ == '__main__':
    unittest.main()
