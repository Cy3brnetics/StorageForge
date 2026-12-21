"""The controller's side of encrypted DNS for remote devices, after review: the exit's authority checked and pinned before a device
is told to trust it, no second listener on 853, nothing placed under dns.<zone> once the devices' DNS answers it, the published
name's public records written by the controller, and a removed exit's settings and logs gone with it."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import datetime as dt
import ipaddress
import json
import plistlib
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from test_edge_devices import DeviceCase

from storageforge_edge import devicedns, edgedns, exitdoh


def exit_ca(name='dns.edge.internal') -> str:
    with tempfile.TemporaryDirectory() as d:
        exitdoh.ensure_cert(Path(d), name)
        return (Path(d) / exitdoh.CA_DIR / 'ca.pem').read_text()


def made_ca(name='dns.edge.internal', constraint=True, exclude_ips=True, path_length=0, critical=True) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'x')])
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + dt.timedelta(days=30))
         .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                      key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False),
                        critical=True))
    if constraint:
        ex = [x509.IPAddress(ipaddress.ip_network('0.0.0.0/0')), x509.IPAddress(ipaddress.ip_network('::/0'))] if exclude_ips else None
        b = b.add_extension(x509.NameConstraints(permitted_subtrees=[x509.DNSName(name)], excluded_subtrees=ex), critical=critical)
    return b.sign(key, hashes.SHA384()).public_bytes(serialization.Encoding.PEM).decode()


class CheckCa(unittest.TestCase):
    def test_the_exits_own_authority_passes(self):
        fp, why = devicedns.check_ca(exit_ca(), 'dns.edge.internal')
        self.assertIsNone(why)
        self.assertRegex(fp, r'^[0-9a-f]{64}$')

    def test_anything_wider_is_refused(self):
        for pem, why in ((made_ca(constraint=False), 'no name constraint'),
                         (made_ca(name='example.org'), 'does not permit dns.edge.internal'),
                         (made_ca(exclude_ips=False), 'IPv4 and IPv6'),
                         (made_ca(path_length=None), 'path length 0'),
                         (made_ca(critical=False), 'does not permit'),
                         (exit_ca() + exit_ca(), 'not one certificate')):
            fp, got = devicedns.check_ca(pem, 'dns.edge.internal')
            self.assertIsNone(fp)
            self.assertIn(why, got)
        self.assertIsNone(devicedns.check_ca(exit_ca('dns.home.example.org'), 'dns.edge.internal')[0], 'made for another name')


class Case(DeviceCase):
    def turn_on(self, **more):
        return self.plan('dns-client-set', exit='exit1', on=True, **more)

    def report(self, pem, node='exit1'):
        with self.e.ctl.connect() as conn:
            conn.execute('UPDATE edge_nodes SET status_json = ? WHERE name = ?', (json.dumps({'device_dns': {'ca': pem}}), node))
            conn.commit()

    def domain(self, name, kind='external', hosting='exits'):
        with self.e.ctl.connect() as conn:
            conn.execute('INSERT INTO edge_domains (name, kind, hosting, created_at, created_by) VALUES (?, ?, ?, 0, ?)', (name, kind, hosting, 't'))
            conn.commit()

    def records(self, zone):
        with self.e.ctl.connect() as conn:
            return {(r['name'], r['type']): r for r in edgedns.records(conn, zone)}


class Pinning(Case):
    def test_an_unconstrained_authority_never_reaches_a_device(self):
        self.add(name='first')
        self.turn_on()
        self.report(made_ca(constraint=False))
        d = self.add(make=True)['shown_once']['device']['dns']
        self.assertEqual(d['ca_pem'], '')
        self.assertIn('no name constraint', d['ca_problem'])
        kinds = [c['PayloadType'] for c in plistlib.loads(d['mobileconfig'].encode())['PayloadContent']]
        self.assertNotIn('com.apple.security.root', kinds)
        self.assertIn('no name constraint', d['linux'])

    def test_the_first_is_pinned_another_refused_until_reset(self):
        self.add(name='first')
        self.turn_on()
        a, b = exit_ca(), exit_ca()
        self.report(a)
        self.assertEqual(self.add(name='one', make=True)['shown_once']['device']['dns']['ca_pem'], a)
        self.report(b)
        d = self.add(name='two', make=True)['shown_once']['device']['dns']
        self.assertEqual(d['ca_pem'], '', 'a changed authority is what a taken-over exit would send')
        self.assertIn('another authority', d['ca_problem'])
        with self.e.ctl.connect() as conn:
            self.assertIn('another authority', devicedns.listing(conn)['exits'][0]['ca_problem'])
        done = self.plan('dns-client-set', exit='exit1', ca_reset=True)
        self.assertIn('pin reset', json.dumps(done['plan']['changes']))
        self.assertEqual(self.add(name='three', make=True)['shown_once']['device']['dns']['ca_pem'], b)
        self.refused('dns-client-set', 'changes nothing', exit='exit1', on=True)


class Port853(Case):
    def tcp_853(self):
        self.plan('resource-add', name='dot', audience='private', protocol='tcp', port=8853)
        self.plan('resource-exit', name='dot', exit='exit1')
        with self.e.ctl.connect() as conn:          # from before 853 was the devices' DNS over TLS
            conn.execute("UPDATE edge_resources SET public_port = 853 WHERE name = 'dot'")
            conn.commit()

    def test_refused_while_a_tcp_resource_holds_853_there(self):
        self.add()
        self.tcp_853()
        self.refused('dns-client-set', 'tcp 853 on exit1 is resource dot', exit='exit1', on=True)

    def test_already_on_the_bundle_leaves_the_dns_out_and_says_so(self):
        self.add()
        self.turn_on()
        self.tcp_853()
        self.plan('device-add', name='other', owner='alex', exit='exit1', make=True)
        files = self.exit_files()
        self.assertNotIn('exit/stream/_dns.conf', files)
        with self.e.ctl.connect() as conn:
            self.assertIn('resource dot', devicedns.text(conn, 'exit1')['left out'])


class Shadowed(Case):
    def setUp(self):
        super().setUp()
        self.domain('example.org', 'external', 'provider')
        self.domain('home.example.org', 'internal', 'exits')
        self.add()
        self.turn_on(zone='home.example.org')

    def test_a_resource_under_the_name_is_refused(self):
        self.refused('resource-add', 'remote devices\' DNS name', name='dns', audience='private', zone='home.example.org')
        self.refused('resource-add', 'remote devices\' DNS name', name='web', domain='a.dns.home.example.org')
        self.plan('resource-add', name='nas', audience='private', zone='home.example.org')

    def test_a_record_under_the_name_is_refused_and_not_imported(self):
        for zone, name in (('home.example.org', 'dns'), ('home.example.org', '*.dns'), ('example.org', 'dns.home')):
            self.refused('records-set', 'remote devices\' DNS name', zone=zone, set=[{'name': name, 'type': 'A', 'values': ['192.0.2.1']}])
        self.plan('records-set', zone='home.example.org', set=[{'name': 'nas', 'type': 'A', 'values': ['192.0.2.1']}])
        done = self.plan('zone-import', zone='home.example.org', source='zonefile',
                         text='$ORIGIN home.example.org.\ndns 300 IN A 192.0.2.9\nprinter 300 IN A 192.0.2.10\n')
        self.assertIn('not taken', json.dumps(done['plan']['changes']))
        self.assertNotIn(('dns', 'A'), self.records('home.example.org'))
        self.assertIn(('printer', 'A'), self.records('home.example.org'))


class PublicRecords(Case):
    def test_published_under_a_domain_the_controller_writes_its_records(self):
        self.domain('example.org')
        self.add()
        self.turn_on(zone='example.org', publish=True)
        recs = self.records('example.org')
        for n in ('dns', '*.dns'):
            self.assertEqual(recs[(n, 'A')]['values'], ['203.0.113.7'])
            self.assertEqual(recs[(n, 'A')]['managed'], 'device-dns:exit1')
        self.plan('dns-client-set', exit='exit1', log_names=True)      # its own records do not stand in its way
        self.plan('dns-client-set', exit='exit1', publish=False)
        self.assertNotIn(('dns', 'A'), self.records('example.org'), 'not published: gone')
        self.plan('dns-client-set', exit='exit1', publish=True)
        self.assertIn(('dns', 'A'), self.records('example.org'))

    def test_an_internal_zone_gets_them_in_the_external_one_above(self):
        self.domain('example.org')
        self.domain('home.example.org', 'internal', 'exits')
        self.add()
        self.turn_on(zone='home.example.org', publish=True)
        self.assertEqual(self.records('example.org')[('*.dns.home', 'A')]['values'], ['203.0.113.7'])

    def test_a_persons_record_there_is_refused(self):
        self.domain('example.org')
        self.add()
        self.plan('records-set', zone='example.org', set=[{'name': 'dns', 'type': 'A', 'values': ['192.0.2.1']}])
        self.refused('dns-client-set', 'has a record at dns.example.org', exit='exit1', on=True, zone='example.org', publish=True)

    def test_another_exit_on_the_zone_can_still_change_its_settings(self):
        self.domain('example.org')
        self.add()
        self.add(name='sam-phone', owner='sam', exit_='exit2')
        self.plan('dns-client-set', exit='exit2', on=True, zone='example.org')
        self.turn_on(zone='example.org', publish=True)
        self.assertEqual(self.records('example.org')[('dns', 'A')]['managed'], 'device-dns:exit1')
        self.plan('dns-client-set', exit='exit2', log_names=True)       # exit1's records are the controller's, not a person's
        self.plan('dns-client-set', exit='exit2', keep_days=3)
        self.refused('dns-client-set', 'published by exit exit1', exit='exit2', publish=True)


class NodeRemove(Case):
    def test_its_settings_pin_and_logs_go_with_it(self):
        self.add()
        self.turn_on(log_names=True)
        self.report(exit_ca())
        self.add(name='other', make=True)
        now = int(time.time())
        with self.e.ctl.connect() as conn:
            devicedns.take_logs(conn, 'exit1', [{'kind': 'counts', 'at': now, 'device': 'alex-phone', 'queries': 1},
                                                {'kind': 'name', 'at': now, 'device': 'alex-phone', 'name': 'nas.edge.internal'}], now)
            conn.commit()
            self.assertTrue(devicedns._pins(conn).get('exit1'))
        self.plan('node-remove', name='exit1')
        with self.e.ctl.connect() as conn:
            self.assertNotIn('exit1', devicedns._all(conn))
            self.assertNotIn('exit1', devicedns._pins(conn))
            self.assertEqual(devicedns.names(conn), [])
            self.assertEqual(devicedns.counts(conn), [])


if __name__ == '__main__':
    unittest.main()


class ResetFromTheCommandLine(DeviceCase):
    """--reset-ca is how an admin forgets a pinned authority after rebuilding an exit; without it the pin could only be cleared in
    the database."""

    def run_set(self, *extra):
        import contextlib
        import io
        from storageforge_edge import cli
        seen = []
        data = str(self.e.ctl.path)
        with mock.patch.object(cli.plans, 'make', side_effect=lambda ctl, conn, kind, p, *a: seen.append((kind, p)) or {'id': 1}), \
                mock.patch.object(cli, '_show_plan'), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(['--data', data, 'dns-client', 'set', 'exit1', *extra]), 0)
        return seen

    def test_the_flag_asks_the_plan_to_reset_the_pin(self):
        self.assertEqual(self.run_set('--reset-ca'), [('dns-client-set', {'exit': 'exit1', 'ca_reset': True})])
        self.assertEqual(self.run_set('--on'), [('dns-client-set', {'exit': 'exit1', 'on': True})])
