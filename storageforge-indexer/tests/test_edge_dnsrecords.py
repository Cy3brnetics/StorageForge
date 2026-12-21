"""dnsrecords.py: every type checked into one canonical form, the zone's own rules, zone files in and out, and the diff."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import unittest

from storageforge_edge import dnsrecords as dr

Z = 'example.com'


def rr(name, rtype, *values, ttl=300):
    return dr.check_rrset(Z, name, rtype, ttl, list(values))


class Rrsets(unittest.TestCase):
    def test_every_type_is_kept_in_its_canonical_form(self):
        cases = [
            ('www', 'A', ['192.0.2.1'], ['192.0.2.1']),
            ('www', 'AAAA', ['2001:DB8::0:1'], ['2001:db8::1']),
            ('blog', 'CNAME', ['www'], ['www.example.com.']),
            ('@', 'ALIAS', ['lb.example.net.'], ['lb.example.net.']),
            ('@', 'MX', ['10 mail'], ['10 mail.example.com.']),
            ('@', 'TXT', ['v=spf1 -all'], ['"v=spf1 -all"']),
            ('@', 'CAA', ['0 issue "letsencrypt.org"'], ['0 issue "letsencrypt.org"']),
            ('_sip._tcp', 'SRV', ['10 5 5060 sip.example.com.'], ['10 5 5060 sip.example.com.']),
            ('sub', 'NS', ['ns1.other.net.'], ['ns1.other.net.']),
            ('host', 'SSHFP', ['4 2 ' + 'AB' * 32], ['4 2 ' + 'ab' * 32]),
            ('_443._tcp.www', 'TLSA', ['3 1 1 ' + 'cd' * 32], ['3 1 1 ' + 'cd' * 32]),
            ('www', 'HTTPS', ['1 . alpn=h2'], ['1 . alpn="h2"']),
            ('_svc', 'SVCB', ['1 svc.example.com. port=8443'], ['1 svc.example.com. port="8443"']),
        ]
        for name, rtype, typed, kept in cases:
            with self.subTest(rtype=rtype):
                got = rr(name, rtype, *typed)
                self.assertEqual(got['type'], rtype)
                self.assertEqual(got['values'], kept)
        ptr = dr.check_rrset('2.0.192.in-addr.arpa', '1', 'PTR', 300, ['www.example.com.'])
        self.assertEqual(ptr['values'], ['www.example.com.'])

    def test_names_are_relative_and_lower_case(self):
        self.assertEqual(rr('WWW.Example.COM.', 'A', '192.0.2.1')['name'], 'www')
        self.assertEqual(rr('example.com.', 'A', '192.0.2.1')['name'], '@')
        self.assertEqual(rr('*.dev', 'A', '192.0.2.1')['name'], '*.dev')
        self.assertEqual(dr.fqdn('@', Z), 'example.com.')
        self.assertEqual(dr.fqdn('www', Z), 'www.example.com.')

    def test_bad_input_is_refused_with_a_reason(self):
        for name, rtype, ttl, values in [('www', 'A', 300, ['300.1.1.1']), ('www', 'NOPE', 300, ['x']), ('www', 'A', 5, ['192.0.2.1']),
                                         ('www', 'A', 300, []), ('bad name!', 'A', 300, ['192.0.2.1']), ('www', 'MX', 300, ['mail'])]:
            with self.subTest(rtype=rtype, values=values), self.assertRaises(dr.RecordError):
                dr.check_rrset(Z, name, rtype, ttl, values)
        with self.assertRaises(dr.RecordError):
            dr.zone_name('not a zone')

    def test_a_long_txt_is_split_into_strings_of_255(self):
        got = rr('_dkim', 'TXT', 'k' * 600)
        self.assertEqual(len(got['values']), 1)
        self.assertEqual(got['values'][0].count('"'), 6)


class Zone(unittest.TestCase):
    def levels(self, rrsets, cert_names=()):
        return [(f['level'], f['type']) for f in dr.check_zone(Z, rrsets, cert_names)]

    def test_cname_is_alone_and_never_at_the_apex(self):
        self.assertIn(('crit', 'CNAME'), self.levels([rr('@', 'CNAME', 'other.net.')]))
        self.assertIn(('crit', 'CNAME'), self.levels([rr('www', 'CNAME', 'other.net.'), rr('www', 'TXT', 'x')]))
        self.assertEqual(self.levels([rr('www', 'CNAME', 'other.net.')]), [])

    def test_mx_ns_srv_targets(self):
        self.assertIn(('crit', 'MX'), self.levels([rr('@', 'MX', '10 alias'), rr('alias', 'CNAME', 'other.net.')]))
        self.assertIn(('warn', 'MX'), self.levels([rr('@', 'MX', '10 mail')]))
        self.assertEqual(self.levels([rr('@', 'MX', '10 mail'), rr('mail', 'A', '192.0.2.5')]), [])

    def test_caa_that_blocks_lets_encrypt_is_a_warning(self):
        caa = rr('@', 'CAA', '0 issue "pki.goog"')
        self.assertIn(('warn', 'CAA'), self.levels([caa], ['www.example.com']))
        ok = rr('@', 'CAA', '0 issue "letsencrypt.org"', '0 issue "pki.goog"')
        self.assertEqual(self.levels([ok], ['www.example.com']), [])
        wild = rr('@', 'CAA', '0 issue "letsencrypt.org"', '0 issuewild ";"')
        self.assertIn(('warn', 'CAA'), self.levels([wild], ['*.example.com']))


class Files(unittest.TestCase):
    TEXT = '''$ORIGIN example.com.
$TTL 3600
@ IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 3600
@ IN NS ns1.example.com.
@ 300 IN A 192.0.2.10
@ IN ALIAS lb.example.net.
www IN CNAME example.com.
@ IN MX 10 mail.example.com.
mail IN A 192.0.2.25
@ IN TXT "v=spf1 mx -all"
_sip._tcp IN SRV 10 5 5060 mail
@ IN DNSKEY 257 3 13 AAAA
'''

    def test_a_zone_file_round_trips(self):
        rrsets, notes = dr.parse_zonefile(self.TEXT, Z)
        keys = {dr.key(r) for r in rrsets}
        self.assertIn(('@', 'ALIAS'), keys)
        self.assertIn(('_sip._tcp', 'SRV'), keys)
        self.assertNotIn(('@', 'SOA'), keys)
        self.assertTrue(any('DNSKEY' in n for n in notes))
        again, _ = dr.parse_zonefile(dr.export(Z, rrsets), Z)
        self.assertEqual(sorted(again, key=dr.key), sorted(rrsets, key=dr.key))

    def test_the_diff_shows_adds_changes_and_removals(self):
        a = [rr('www', 'A', '192.0.2.1'), rr('old', 'A', '192.0.2.9')]
        b = [rr('www', 'A', '192.0.2.2'), rr('new', 'TXT', 'x')]
        d = dr.diff(a, b)
        self.assertEqual([x['name'] for x in d['add']], ['new'])
        self.assertEqual([x[1]['values'] for x in d['change']], [['192.0.2.2']])
        self.assertEqual([x['name'] for x in d['remove']], ['old'])

    def test_a_bad_zone_file_is_refused(self):
        with self.assertRaises(dr.RecordError):
            dr.parse_zonefile('this is not { a zone', Z)


if __name__ == '__main__':
    unittest.main()
