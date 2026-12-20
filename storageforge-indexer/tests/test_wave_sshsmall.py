"""The smaller SSH key exchange findings of the second post-quantum fix round (sshsmall, 2026-12-03).

What must hold: a key exchange refusal is charged to the deploy host only when it came from the deploy connection's own key exchange;
one address has one form, in what a host-run script compares and in what an exception may be granted to; `days` is a whole number or a
400; Check all says it has ended only once its audit entry is written and the next one is accepted; and the web shows a host or a device,
in the policy routes and in the crypto inventory, only to an account that may see that host or device."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import io
import json
import os
import subprocess
import time
import unittest
from unittest import mock

from storageforge_index import cli, cryptoinventory, deploy, pqpolicy, routes_pq, server, steps_restoretest, users, vault
from test_security import PW
from test_security import Base
from test_wave_fixsshsites import RestoreTests, Sites
from test_wave_pqssh import LINE, REFUSAL, STRICT, Db, FakeServer, Page, calls, free_port, kexinit_packet, run_page

SECRET = b'correct horse battery staple, but longer than 32'
vault.KDF_DEFAULTS = {'time_cost': 1, 'memory_kib': 8192, 'lanes': 1}   # fast Argon2id for tests


def private_pem() -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    return ed25519.Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                               serialization.NoEncryption())


class DeployRefusal(Db):
    """pm-sshseam-3: a refusal is recorded on the deploy host only when it is the deploy ssh's own: all that was said, on the host's
    port. nas is reached by the DNS name nas.lan here, where ssh's message (which names an IP) cannot be compared with the address."""

    def setUp(self):
        super().setUp()
        self.conn.execute("UPDATE hosts SET ssh_host = 'nas.lan' WHERE hostname = 'nas'")
        self.conn.execute("INSERT INTO deploy_access (host, state, updated_at) VALUES ('nas', 'ready', 1)")
        v = vault.Vault(self.db, self.conn, SECRET)
        v.init()
        with v.unlock() as u:
            u.add_key('k', private_pem())
            u.bind('k', 'nas.lan', 'root', 22, 'deploy')
            u.generate_key(deploy.SIGNING_KEY)
        for p in (mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': SECRET.decode()}),
                  mock.patch.object(vault, 'resolve_ips', return_value=set())):     # nas.lan is never looked up
            p.start()
            self.addCleanup(p.stop)

    @contextlib.contextmanager
    def ssh_says(self, out: str = '', err: str = '', rc: int = 255):
        """Transport's ssh stood in for by sh: it reads the request, prints out and err, and exits rc."""
        fake = mock.MagicMock()
        fake.return_value.argv.return_value = ['sh', '-c', 'cat >/dev/null; printf %s "$1"; printf %s "$2" >&2; exit "$3"', 'sh', out, err, str(rc)]
        with mock.patch.object(deploy, 'Transport', fake), mock.patch.object(deploy, 'ephemeral_agent'):
            yield

    def run_it(self, **kw) -> dict:
        with self.ssh_says(**kw):
            return deploy.run(self.db, 'nas', 'true', kind='shares', ref='x', mode='apply', actor='test')

    def test_the_deploy_ssh_own_refusal_on_a_dns_name_is_recorded(self):
        res = self.run_it(err=REFUSAL.format(addr='10.0.0.5') + '\n')
        self.assertIn('SSH refused: nas.lan offers no post-quantum key exchange', res['output'])
        row, = pqpolicy.offers(self.conn, 'host', 'nas')
        self.assertEqual((row['source'], row['port'], row['offered'][0]), ('ssh', 22, 'curve25519-sha256'))

    def test_an_inner_refusal_before_the_session_dropped_is_explained_not_recorded(self):
        res = self.run_it(out='storageforge-run: moving /srv/a\n', err=REFUSAL.format(addr='192.168.7.20') + '\nConnection to nas.lan closed.\n')
        self.assertIn('SSH refused: 192.168.7.20 offers no post-quantum key exchange', res['output'])
        self.assertNotIn('nas.lan offers', res['output'])
        self.assertEqual(pqpolicy.offers(self.conn, 'host', 'nas'), [])
        self.assertEqual(pqpolicy.subject_state(self.conn, 'host', 'nas')['status'], 'unknown')

    def test_an_inner_refusal_is_not_recorded_on_an_ip_addressed_host_either(self):
        self.conn.execute("UPDATE hosts SET ssh_host = '10.0.0.5' WHERE hostname = 'nas'")
        with vault.Vault(self.db, self.conn, SECRET).unlock() as u:
            u.add_key('k2', private_pem())
            u.bind('k2', '10.0.0.5', 'root', 22, 'deploy')
        res = self.run_it(out='copying\n', err=REFUSAL.format(addr='10.0.0.5') + '\n')
        self.assertIn('10.0.0.5 offers no post-quantum key exchange', res['output'])
        self.assertEqual(pqpolicy.offers(self.conn, 'host', 'nas'), [])

    def test_a_refusal_naming_another_port_is_not_this_hosts(self):
        text = deploy.ssh_failure(REFUSAL.format(addr='10.0.0.5').replace('port 22', 'port 2222'), '10.0.0.5', 22, 'nas')
        self.assertIn('offers no post-quantum key exchange', text)
        self.assertEqual(pqpolicy.offers(self.conn, 'host', 'nas'), [])
        text = deploy.ssh_failure(REFUSAL.format(addr='10.0.0.5').replace('port 22', 'port 2222'), 'nas.lan', 22, 'nas')
        self.assertEqual(pqpolicy.offers(self.conn, 'host', 'nas'), [])

    def test_a_name_counts_only_a_refusal_said_first(self):
        deploy.ssh_failure('a script line\n' + REFUSAL.format(addr='10.0.0.7'), 'nas.lan', 22, 'nas')
        self.assertEqual(pqpolicy.offers(self.conn, 'host', 'nas'), [])
        deploy.ssh_failure('\n' + REFUSAL.format(addr='10.0.0.5') + '\n', 'nas.lan', 22, 'nas')
        self.assertEqual(len(pqpolicy.offers(self.conn, 'host', 'nas')), 1)

    def test_an_inner_refusal_said_first_with_more_after_it_is_not_recorded(self):
        # the script's ssh refused first, the script went on, then the session dropped: the deploy ssh's own refusal is always all it says
        res = self.run_it(err=REFUSAL.format(addr='192.168.7.20') + '\nconflict: send to 192.168.7.20 failed\nstep 2 copying\n'
                          'Connection to nas.lan closed by remote host.\n')
        self.assertIn('SSH refused: 192.168.7.20 offers no post-quantum key exchange', res['output'])
        self.assertEqual(pqpolicy.offers(self.conn, 'host', 'nas'), [])
        self.assertFalse(deploy._ssh_to(REFUSAL.format(addr='10.0.0.5') + '\nstep 2\n', 'nas.lan', 22))
        self.assertTrue(deploy._ssh_to('\n' + REFUSAL.format(addr='10.0.0.5') + '\n\n', 'nas.lan', 22))

    def test_raw_takes_the_same_guard(self):
        def raw_says(err):
            with self.ssh_says(err=err), deploy.raw(self.db, 'nas', 'true', kind='clone') as p:
                p.stdout.read()
            return self.conn.scalar("SELECT output FROM deploy_runs WHERE kind = 'clone' ORDER BY run_id DESC LIMIT 1")
        said = raw_says('tar: reading /srv\n' + REFUSAL.format(addr='192.168.7.20') + '\n')
        self.assertIn('SSH refused: 192.168.7.20 offers', said)
        self.assertEqual(pqpolicy.offers(self.conn, 'host', 'nas'), [])
        said = raw_says(REFUSAL.format(addr='192.168.7.20') + '\nborg: Remote: connection closed\ntar: error\n')
        self.assertIn('SSH refused: 192.168.7.20 offers', said)
        self.assertEqual(pqpolicy.offers(self.conn, 'host', 'nas'), [])
        said = raw_says(REFUSAL.format(addr='10.0.0.5') + '\n')
        self.assertIn('SSH refused: nas.lan offers', said)
        self.assertEqual(len(pqpolicy.offers(self.conn, 'host', 'nas')), 1)


class AddressForms(Db):
    """pm-sshseam-6: one form per address. An address exception is refused for a spelling with a port in it or an IPv4 address written
    as only inet_aton reads it; a destination spelled either way, or with a trailing dot, finds the machine that is there and gets its
    decision. nas is at 10.0.0.5."""

    def test_grant_refuses_a_port_and_the_inet_aton_forms(self):
        for spelling in ('0x0a.0.0.5', '012.0.0.5', '10.5', '167772165', '0x0A.0.0.5.'):
            with self.subTest(spelling), self.assertRaisesRegex(ValueError, 'inet_aton reads it: grant the exception to 10.0.0.5 instead'):
                pqpolicy.grant(self.conn, 'address', spelling, 'old appliance', 'gabe')
        for spelling in ('10.0.0.5:22', 'nas.lan:22', '[fd00::6]:22', '[nas.lan]'):
            with self.subTest(spelling), self.assertRaisesRegex(ValueError, 'without a port'):
                pqpolicy.grant(self.conn, 'address', spelling, 'old appliance', 'gabe')
        for spelling in ('10.0.0.5.', ' 10.0.0.5 '):
            with self.subTest(spelling), self.assertRaisesRegex(ValueError, 'is where host nas is reached'):
                pqpolicy.grant(self.conn, 'address', spelling, 'old appliance', 'gabe')
        self.assertEqual(pqpolicy.exceptions(self.conn), [])
        self.assertEqual(pqpolicy.prefer_entries(self.conn), [])

    def test_a_trailing_dot_on_a_dns_name_is_the_same_name(self):
        self.conn.execute("UPDATE hosts SET ssh_host = 'nas.lan' WHERE hostname = 'nas'")
        for spelling in ('nas.lan.', 'NAS.lan.', 'nas.lan'):
            with self.subTest(spelling), self.assertRaisesRegex(ValueError, 'is where host nas is reached'):
                pqpolicy.grant(self.conn, 'address', spelling, 'old appliance', 'gabe')
        self.assertEqual(pqpolicy.subjects_of(self.conn, 'nas.lan.', 22), [('host', 'nas')])

    def test_a_destination_in_any_form_gets_the_decision_of_the_machine_there(self):
        spellings = ('0x0a.0.0.5', '012.0.0.5', '10.5', '167772165', '10.0.0.5.', '[10.0.0.5]')
        for spelling in spellings:
            self.assertEqual(pqpolicy.subjects_of(self.conn, spelling, 22), [('host', 'nas')], spelling)
            self.assertEqual(pqpolicy.mode_for(self.conn, spelling, port=22), 'strict', spelling)
        pqpolicy.grant(self.conn, 'host', 'nas', 'old appliance', 'gabe')
        for spelling in spellings:
            d = pqpolicy.decision_for(self.conn, spelling, port=22)
            self.assertEqual((d['mode'], d['why'], d['exception']['subject']), ('prefer', 'exception', 'nas'), spelling)
        self.assertEqual(pqpolicy.mode_for(self.conn, '10.0.0.5:22', port=22), 'strict', 'a port inside it is no address there')

    def test_a_host_stored_in_another_form_is_found_by_the_plain_one(self):
        self.conn.execute("UPDATE hosts SET ssh_host = '012.0.0.6' WHERE hostname = 'old'")
        self.conn.execute("UPDATE hosts SET ssh_host = 'PC.lan.' WHERE hostname = 'pc'")
        self.conn.execute("UPDATE hosts SET ssh_host = '[::FFFF:a00:5]' WHERE hostname = 'nas'")
        self.assertEqual(pqpolicy.subjects_of(self.conn, '10.0.0.5', 22), [('host', 'nas')])
        self.assertEqual(pqpolicy.subjects_of(self.conn, '10.0.0.6', 22), [('host', 'old')])
        self.assertEqual(pqpolicy.subjects_of(self.conn, 'pc.lan', 22), [('host', 'pc')])
        with self.assertRaisesRegex(ValueError, 'is where host old is reached'):
            pqpolicy.grant(self.conn, 'address', '10.0.0.6', 'old appliance', 'gabe')

    def test_an_address_exception_in_one_form_is_adopted_from_any_other(self):
        pqpolicy.grant(self.conn, 'address', '10.0.0.20', 'old appliance', 'gabe')
        moved = pqpolicy.adopt_address(self.conn, 'newbox', '0x0a.0.0.20')
        self.assertEqual((moved['address'], moved['host']), ('10.0.0.20', 'newbox'))
        self.assertEqual([(x['subject_type'], x['subject']) for x in pqpolicy.exceptions(self.conn)], [('host', 'newbox')])

    def test_canonical_ipv6_forms_that_begin_with_two_colons_are_taken(self):
        self.assertEqual(pqpolicy.grant(self.conn, 'address', '0:0::1', 'old appliance', 'gabe')['subject'], '::1')
        self.assertEqual(pqpolicy.grant(self.conn, 'address', '[::A00:14]', 'old appliance', 'gabe')['subject'], '::a00:14')
        self.assertEqual(dict(pqpolicy.prefer_entries(self.conn)), {'::1': None, '::a00:14': None})

    def test_an_ipv4_address_mapped_into_ipv6_is_the_ipv4_address(self):
        with self.assertRaisesRegex(ValueError, 'is where host nas is reached'):
            pqpolicy.grant(self.conn, 'address', '[::FFFF:a00:5]', 'old appliance', 'gabe')
        self.assertEqual(pqpolicy.subjects_of(self.conn, '::ffff:10.0.0.5', 22), [('host', 'nas')])
        self.assertEqual(pqpolicy.grant(self.conn, 'address', '::ffff:10.0.0.20', 'old appliance', 'gabe')['subject'], '10.0.0.20')

    def test_an_exception_granted_before_in_another_form_still_comes_off(self):
        self.conn.execute("""INSERT INTO pq_exceptions (kind, subject_type, subject, reason, granted_by, granted_at)
                             VALUES ('ssh-kex', 'address', '0x0a.0.0.5', 'from before', 'gabe', 1)""")
        self.assertEqual(pqpolicy.mode_for(self.conn, '0x0a.0.0.5', port=22), 'strict', 'it never widens host nas')
        self.assertEqual(pqpolicy.prefer_entries(self.conn), [])
        self.assertEqual(pqpolicy.revoke(self.conn, 'address', '0x0a.0.0.5')['subject'], '0x0a.0.0.5')
        self.assertEqual(pqpolicy.exceptions(self.conn), [])

    def test_an_exception_stored_in_an_old_spelling_says_it_has_no_effect_until_granted_again(self):
        # stored by a build from before addresses had one form, which took them as typed (a port in them too): each of these now matches
        # no destination (strict), and says so
        for i, (old, canon) in enumerate((('printer.lan.', 'printer.lan'), ('::ffff:a00:14', '10.0.0.20'), ('fd00:0:0::7', 'fd00::7'),
                                          ('0x0a.0.0.21', '10.0.0.21'), ('10.0.0.25:22', '10.0.0.25'), ('nas.lan:22', 'nas.lan'),
                                          ('[fd00::5]:22', 'fd00::5'))):
            self.conn.execute("""INSERT INTO pq_exceptions (kind, subject_type, subject, reason, granted_by, granted_at)
                                 VALUES ('ssh-kex', 'address', :s, 'from before', 'gabe', :i)""", {'s': old, 'i': i + 1})
            self.assertEqual(pqpolicy.mode_for(self.conn, canon), 'strict', old)
        self.conn.execute("""INSERT INTO pq_exceptions (kind, subject_type, subject, reason, granted_by, granted_at)
                             VALUES ('ssh-kex', 'address', 'Scanner.LAN', 'from before', 'gabe', 9)""")
        self.assertEqual(pqpolicy.mode_for(self.conn, 'scanner.lan'), 'prefer', 'another case is the same spelling, and still works')
        ex = {x['subject']: x for x in pqpolicy.exceptions(self.conn)}
        self.assertEqual({k: x['regrant'] for k, x in ex.items()}, {'printer.lan.': 'printer.lan', '::ffff:a00:14': '10.0.0.20',
                                                                    'fd00:0:0::7': 'fd00::7', '0x0a.0.0.21': '10.0.0.21', '10.0.0.25:22': '10.0.0.25',
                                                                    'nas.lan:22': 'nas.lan', '[fd00::5]:22': 'fd00::5', 'Scanner.LAN': None})
        self.assertEqual({k for k, x in ex.items() if x['no_effect']}, set(ex) - {'Scanner.LAN'})
        self.assertEqual(pqpolicy.prefer_names(self.conn), ['scanner.lan'], 'a stored word that matches nothing goes in no script either')
        inv = {r['id']: r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn))}
        for old, one in (('printer.lan.', 'printer.lan'), ('10.0.0.25:22', '10.0.0.25'), ('nas.lan:22', 'nas.lan'), ('[fd00::5]:22', 'fd00::5')):
            r = inv[f'ssh-kex-exception:address:{old}']
            self.assertEqual((r['status'], r['mechanism'], r['address']), ('needs-action', 'none (no effect)', old))
            self.assertIn('no effect', r['detail'])
            self.assertNotIn('first scan', r['detail'], 'adopt_address takes only the one form')
            self.assertEqual(r['action'], f'Grant the exception again to {one} (which replaces this one), or remove it.')
        self.assertEqual(inv['ssh-kex-exception:address:Scanner.LAN']['status'], 'classical-exception')
        # granting it again in its one form replaces the old spelling; removing by the plain form finds an old one too
        pqpolicy.grant(self.conn, 'address', 'printer.lan', 'from before', 'gabe')
        self.assertEqual(pqpolicy.mode_for(self.conn, 'printer.lan.'), 'prefer')
        self.assertNotIn('printer.lan.', {x['subject'] for x in pqpolicy.exceptions(self.conn)})
        pqpolicy.grant(self.conn, 'address', '10.0.0.25', 'from before', 'gabe')
        pqpolicy.grant(self.conn, 'address', '[fd00::5]', 'from before', 'gabe')
        self.assertEqual(pqpolicy.mode_for(self.conn, '10.0.0.25', port=22), 'prefer')
        left = {x['subject'] for x in pqpolicy.exceptions(self.conn)}
        self.assertTrue({'10.0.0.25', 'fd00::5'} <= left and not {'10.0.0.25:22', '[fd00::5]:22'} & left, left)
        self.assertEqual(pqpolicy.revoke(self.conn, 'address', '10.0.0.20')['subject'], '::ffff:a00:14')
        self.assertEqual(pqpolicy.revoke(self.conn, 'address', 'fd00::7')['subject'], 'fd00:0:0::7')
        self.assertEqual(pqpolicy.revoke(self.conn, 'address', 'nas.lan')['subject'], 'nas.lan:22')

    def test_a_refused_port_names_the_address_to_grant_instead(self):
        for typed, one in (('10.0.0.25:22', '10.0.0.25'), ('nas.lan:2222', 'nas.lan'), ('[fd00::6]:22', 'fd00::6'), ('[nas.lan]', 'nas.lan')):
            with self.subTest(typed), self.assertRaisesRegex(ValueError, f'without a port .*: grant it to {one}$'):
                pqpolicy.plain_address(typed)
        with self.assertRaisesRegex(ValueError, r'reached at\)$'):
            pqpolicy.plain_address('a:b:c')

    def old(self, subject: str, i: int = 1):
        self.conn.execute("""INSERT INTO pq_exceptions (kind, subject_type, subject, reason, granted_by, granted_at)
                             VALUES ('ssh-kex', 'address', :s, 'from before', 'gabe', :i)""", {'s': subject, 'i': i})

    def test_an_old_spelling_of_a_machines_address_says_to_grant_the_machine_not_the_address(self):
        # grant refuses an address a known machine is reached at, so the row never tells anyone to grant it there
        self.old('0x0a.0.0.9')
        self.old('10.0.0.5:22', 2)
        ex = {x['subject']: x for x in pqpolicy.exceptions(self.conn)}
        for stored, one, who in (('0x0a.0.0.9', '10.0.0.9', 'device sw'), ('10.0.0.5:22', '10.0.0.5', 'host nas')):
            x = ex[stored]
            self.assertEqual((x['no_effect'], x['regrant'], x['reached'], x['shared_with']), (True, None, [who], []), stored)
            self.assertEqual(x['advice'][1], f'Remove it, and grant {who} an exception by name if it should go on.')
            with self.assertRaisesRegex(ValueError, f'is where {who} is reached'):
                pqpolicy.grant(self.conn, 'address', one, 'x y z', 'gabe')
        pqpolicy.grant(self.conn, 'device', 'sw', 'RouterOS 7', 'gabe')
        inv = {r['id']: r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn))}
        r = inv['ssh-kex-exception:address:0x0a.0.0.9']
        self.assertEqual((r['status'], r['device'], r['address']), ('needs-action', 'sw', '0x0a.0.0.9'))
        self.assertNotIn('post-quantum only', r['detail'], 'device sw has an exception of its own')
        self.assertIn('10.0.0.9 is where device sw is reached', r['detail'])
        self.assertEqual(r['action'], 'Remove it, and grant device sw an exception by name if it should go on.')
        r = inv['ssh-kex-exception:address:10.0.0.5:22']
        self.assertEqual((r['host'], r['address']), ('nas', '10.0.0.5:22'))
        self.assertNotIn('device', r)
        self.assertEqual(pqpolicy.prefer_names(self.conn), ['sw', '10.0.0.9'], 'the old spellings add nothing')

    def test_an_old_spelling_beside_its_one_form_says_to_remove_it_and_one_that_is_no_address_too(self):
        self.old('10.0.0.30:22')
        self.old('10.0.0.30', 2)
        self.old('a b:x', 3)
        ex = {x['subject']: x for x in pqpolicy.exceptions(self.conn)}
        self.assertEqual((ex['10.0.0.30:22']['regrant'], ex['10.0.0.30:22']['advice'][1]), (None, 'Remove it.'))
        self.assertIn('10.0.0.30 has an exception of its own', ex['10.0.0.30:22']['advice'][0])
        self.assertEqual((ex['a b:x']['no_effect'], ex['a b:x']['regrant'], ex['a b:x']['reached']), (True, None, []))
        self.assertIn('no one address', ex['a b:x']['advice'][0])
        self.assertFalse(ex['10.0.0.30']['no_effect'])
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(cli, 'open_db', return_value=(self.db, self.conn)):
            self.assertEqual(cli.main(['crypto', 'exceptions']), 0)
        text = out.getvalue()
        self.assertIn('\n        It is written in a form no destination is matched against any more, so it has no effect: 10.0.0.30 has '
                      'an exception of its own, written in its one form, which decides. Remove it.\n', text)
        self.assertEqual(text.count('so it has no effect'), 2, text)

    def test_every_flagged_spelling_comes_off_by_its_own_name(self):
        # what exceptions() flags, the policy card's Remove sends back as it is: each comes off by that spelling, even one _subject refuses
        spellings = ('[fd00::5]:22', '10.0.0.25:22', 'nas.lan:22', '0x0a.0.0.72', 'printer.lan.', 'nas.lan:abc', '10.0.0.73:', 'a b:x')
        for i, old in enumerate(spellings):
            self.old(old, i + 1)
        self.assertEqual({x['subject'] for x in pqpolicy.exceptions(self.conn) if x['no_effect']}, set(spellings))
        for old in spellings:
            with self.subTest(old):
                self.assertEqual(pqpolicy.revoke(self.conn, 'address', old)['subject'], old)
        self.assertEqual(pqpolicy.exceptions(self.conn), [])

    def test_a_name_no_spelling_holds_is_refused_before_it_is_looked_up(self):
        # PostgreSQL refuses a NUL in a query (psycopg's DataError, which no route answers): the name is refused first, on both databases
        for t in ('address', 'host', 'device'):
            for bad in ('a\x00b', '\x00', 'nas\x00', 'a\nb', 'a\x7fb'):
                with self.subTest(t=t, bad=bad), self.assertRaisesRegex(ValueError, 'no wildcard, no space'):
                    pqpolicy.revoke(self.conn, t, bad)
        self.old('10.0.0.31:22')
        self.assertEqual(pqpolicy.revoke(self.conn, 'address', '10.0.0.31:22')['subject'], '10.0.0.31:22', 'a stored spelling still comes off')
        with self.assertRaisesRegex(ValueError, 'no wildcard, no space'):
            pqpolicy.revoke(self.conn, 'address', 'x' * 400 + ':22')       # longer than any stored spelling: _subject's check answers

    def test_removing_an_old_spelling_by_name_leaves_the_one_granted_again(self):
        self.conn.execute("""INSERT INTO pq_exceptions (kind, subject_type, subject, reason, granted_by, granted_at)
                             VALUES ('ssh-kex', 'address', 'fd00::7', 'granted again', 'gabe', 2)""")
        self.conn.execute("""INSERT INTO pq_exceptions (kind, subject_type, subject, reason, granted_by, granted_at)
                             VALUES ('ssh-kex', 'address', 'fd00:0:0::7', 'from before', 'gabe', 1)""")
        self.assertEqual(pqpolicy.revoke(self.conn, 'address', 'fd00:0:0::7')['reason'], 'from before')
        self.assertEqual(pqpolicy.exception_of(self.conn, 'address', 'fd00::7')['reason'], 'granted again')


class PreferWords(Db):
    """pm-sshseam-5: SF_KEX_PREFER carries each address in its canonical form, and as the host is stored when that is another word for
    it, so sf_kex_for on the host answers as decision_for does for the same destination."""

    def kex_for(self, prefer: str, *dests) -> list[str]:
        body = ''.join(f'sf_kex_for {d}\n' for d in dests)
        r = subprocess.run(['bash', '-c', 'set -u\n' + pqpolicy.SHELL_FN + body], capture_output=True, text=True, timeout=30,
                           env={**os.environ, 'SF_KEX_PREFER': prefer})
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.split()

    def test_an_ipv6_host_stored_uncompressed_is_prefer_from_a_host_run_script_too(self):
        self.conn.execute("UPDATE hosts SET ssh_host = 'FD00:0::6' WHERE hostname = 'old'")
        pqpolicy.grant(self.conn, 'host', 'old', 'old appliance', 'gabe')
        self.assertEqual(pqpolicy.mode_for(self.conn, 'fd00::6'), 'prefer')
        line = pqpolicy.shell_vars(self.conn)
        self.assertEqual(line, "SF_KEX_PREFER='old fd00::6 fd00:0::6'\n")
        prefer = line.split('=', 1)[1].strip().strip("'")
        self.assertEqual(self.kex_for(prefer, 'fd00::6', '[fd00::6]', 'root@FD00:0::6', 'FD00::6', 'fd00:0:0::6', 'fd00::7'),
                         ['prefer', 'prefer', 'prefer', 'prefer', 'strict', 'strict'])

    def test_the_stored_spelling_stays_out_when_a_machine_without_an_exception_shares_the_address(self):
        self.conn.execute("UPDATE hosts SET ssh_host = 'FD00:0::6' WHERE hostname = 'old'")
        self.conn.execute("UPDATE network_devices SET address = 'fd00::6'")
        pqpolicy.grant(self.conn, 'host', 'old', 'old appliance', 'gabe')
        self.assertEqual(pqpolicy.prefer_names(self.conn), ['old'])

    def test_an_inet_aton_spelling_and_a_trailing_dot_go_in_beside_the_plain_form(self):
        self.conn.execute("UPDATE hosts SET ssh_host = '012.0.0.6' WHERE hostname = 'old'")
        self.conn.execute("UPDATE hosts SET ssh_host = 'PC.lan.' WHERE hostname = 'pc'")
        pqpolicy.grant(self.conn, 'host', 'old', 'old appliance', 'gabe')
        pqpolicy.grant(self.conn, 'host', 'pc', 'old appliance', 'gabe')
        self.assertEqual(pqpolicy.prefer_names(self.conn), ['old', '10.0.0.6', '012.0.0.6', 'pc', 'pc.lan', 'pc.lan.'])


class Days(Base):
    """pm-sshseam-7: days is a whole number, as a JSON integer or a string of digits; anything else is a 400 that changes nothing."""

    def setUp(self):
        super().setUp()
        pqpolicy.forget_local()
        self.addCleanup(pqpolicy.forget_local)
        self.addCleanup(pqpolicy.bind, None)

    def post(self, days: str):
        return self.client.post('/api/crypto/ssh/exceptions', content_type='application/json',
                                data='{"type": "host", "subject": "nas", "reason": "x y z", "days": %s}' % days)

    def test_infinity_nan_true_and_fractions_are_refused(self):
        for days in ('1e309', '-1e309', 'NaN', 'Infinity', 'true', 'false', '1.9', '30.0', '"1.5"', '"1e3"', '"\u0661"', '[30]'):
            r = self.post(days)
            self.assertEqual((r.status_code, r.get_json()['error']), (400, 'days is a whole number'), days)
        self.assertEqual(pqpolicy.exceptions(self.conn), [])
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action = 'crypto.ssh_kex.exception'"), 0)

    def test_a_whole_number_or_its_digits_is_taken(self):
        for days, want in (('30', 30), ('"14"', 14), ('" 7 "', 7), ('null', None), ('""', None)):
            r = self.post(days)
            self.assertEqual(r.status_code, 201, (days, r.get_json()))
            ex = r.get_json()
            self.assertEqual(None if ex['expires_at'] is None else round((ex['expires_at'] - ex['granted_at']) / 86400), want, days)
        self.assertEqual(self.post('0').status_code, 400)
        self.assertEqual(self.post('3651').status_code, 400)
        self.assertEqual(self.post('"0000030"').status_code, 201, 'leading zeros are the same number')
        for days in ('"%s"' % ('9' * 22), '"00003651"', '10' + '0' * 30):
            r = self.post(days)
            self.assertEqual((r.status_code, r.get_json()['error']), (400, 'an exception lasts 1 to 3650 days, or until it is removed'), days[:30])
        with self.assertRaisesRegex(ValueError, '^an exception lasts 1 to 3650 days'):      # past int()'s own 4300 digits (the route's body limit is less)
            pqpolicy.grant(self.conn, 'host', 'nas', 'x y z', 'gabe', '9' * 5000)

    def test_the_grant_form_sends_what_grant_takes(self):
        def sent(typed):
            got = run_page(['hosts.view', 'settings.manage'], {'/api/crypto/ssh/host/nas': Page.REFUSED},
                           LINE.replace("value = '30'", f'value = {typed!r}'))
            grant, = [s for s in got['sent'] if s['path'] == '/api/crypto/ssh/exceptions']
            return grant['body']['days']
        self.assertEqual([sent(t) for t in ('30', ' 7 ', '', '1e309', '1.5', '9' * 22)], [30, 7, None, '1e309', '1.5', '9' * 22])
        r = self.post('"%s"' % ('9' * 22))
        self.assertEqual((r.status_code, r.get_json()['error']), (400, 'an exception lasts 1 to 3650 days, or until it is removed'))
        self.assertEqual(self.post('"1e309"').status_code, 400)


class GrantKinds(unittest.TestCase):
    """sshsmall#6: the policy card offers to grant only the kinds of machine the account may see (the route refuses the others), and an
    old spelling's row says what exceptions() advises."""
    OVERVIEW = {'policy': 'strict', 'pq_kex': list(pqpolicy.PQ_KEX), 'controller': {'pq': ['mlkem768x25519-sha256']}, 'subjects': [],
                'exceptions': [{'subject_type': 'address', 'subject': '10.0.0.5:22', 'reason': 'from before', 'granted_by': 'gabe', 'granted_at': 1,
                                'expires_at': None, 'expired': False, 'no_effect': True, 'regrant': '10.0.0.5', 'reached': [],
                                'advice': ['It is written in a form no destination is matched against any more, so it has no effect: the '
                                           'address is 10.0.0.5, which the policy alone decides (post-quantum only under strict).',
                                           'Grant the exception again to 10.0.0.5 (which replaces this one), or remove it.']}]}
    SCENARIO = """
      const card = await ctx.pqPolicyCard();
      const sel = byLabel(card, 'Kind');
      out.kinds = sel ? sel.children.map((o) => o.attrs.value) : null;
      out.buttons = buttons(card); out.text = card.textContent;
    """

    def test_only_the_kinds_the_account_may_see(self):
        def kinds(*held):
            return run_page(['security.view', 'settings.manage', *held], {'/api/crypto/ssh': self.OVERVIEW}, self.SCENARIO)['kinds']
        self.assertEqual(kinds('hosts.view', 'devices.view'), ['host', 'device', 'address'])
        self.assertEqual(kinds('hosts.view'), ['host', 'address'])
        self.assertEqual(kinds('devices.view'), ['device'])
        got = run_page(['security.view', 'settings.manage'], {'/api/crypto/ssh': self.OVERVIEW}, self.SCENARIO)
        self.assertIsNone(got['kinds'])
        self.assertNotIn('Grant exception…', got['buttons'], 'nothing it could grant')

    def test_an_old_spelling_shows_the_advice(self):
        got = run_page(['security.view', 'hosts.view'], {'/api/crypto/ssh': self.OVERVIEW}, self.SCENARIO)
        self.assertIn(' '.join(self.OVERVIEW['exceptions'][0]['advice']), got['text'])

    def test_check_now_on_a_host_takes_hosts_view(self):
        got = run_page(['scans.run'], {'/api/crypto/ssh/host/nas': Page.REFUSED}, LINE)
        self.assertNotIn('Check now', got['buttons'])
        got = run_page(['scans.run', 'hosts.view'], {'/api/crypto/ssh/host/nas': Page.REFUSED}, LINE)
        self.assertIn('Check now', got['buttons'])


class BorgRsh(Sites):
    """pm-sshseam-8: a restore test sets BORG_RSH only to sf_kex_rsh's ssh word: a Borg repository over SSH never falls back to the plain
    ssh Borg starts by default, and one written without the key exchange for its host is refused before Borg runs. So is a restic sftp:
    repository written without it, which would otherwise get restic's own plain ssh."""
    stand_in = RestoreTests.stand_in
    run_test = RestoreTests.run_test

    def test_a_local_repository_gets_no_borg_rsh(self):
        r, got, extra = self.run_test('borg', str(self.tmp / 'repo'))
        self.assertEqual(extra, [])
        self.assertTrue(got, r.stdout + r.stderr)
        self.assertEqual({a for c in got for a in c if a.startswith('BORG_RSH=')}, {'BORG_RSH='}, 'unset, not plain ssh')

    def test_an_ssh_repository_takes_the_policy_word(self):
        r, got, _ = self.run_test('borg', 'backup@old:/borg')
        self.assertEqual({a for c in got for a in c if a.startswith('BORG_RSH=')}, {'BORG_RSH=ssh -o' + STRICT})

    def test_an_ssh_repository_written_without_its_key_exchange_is_refused(self):
        self.use()
        self.stand_in('borg')
        src, key = self.tmp / 'src', self.tmp / 'key'
        src.mkdir()
        key.write_text('k')
        self.stand_in('restic')
        for tool, repo in (('borg', 'ssh://backup@old:2222/./borg'), ('borg', 'backup@old:/borg'), ('borg', '[fd00::6]:/borg'),
                           ('restic', 'sftp:backup@old:/restic'), ('restic', 'sftp://backup@old:2222//restic')):
            body = ('set -u\nAPPLY=1\n' + pqpolicy.SHELL_FN + 'ok() { :; }; info() { :; }; conflict() { echo "CONFLICT $*"; }\n'
                    + steps_restoretest.BASH.replace(steps_restoretest.RT_DIR, str(self.tmp / 'rt'))
                    + f'rt_restore_test rt1 {tool} {repo} {key} {src} {self.tmp / "scratch"} 5\n')
            r = subprocess.run(['bash', '-c', body], capture_output=True, text=True, timeout=60)
            self.assertIn('is reached over SSH, and this test was written without the key exchange for its host: plan it again', r.stdout, repo)
            self.assertEqual([c for c in calls(self.bin / 'calls') if c[0] == tool], [], repo)


class CheckAllEnds(Base):
    """pm-sshseam-9: Check all writes its audit entry, then says it is no longer running, then lets go: a client that sees running False
    finds the audit entry and may start the next one at once. The audit is made slow here, so the order shows every time."""

    def setUp(self):
        super().setUp()
        pqpolicy.forget_local()
        self.addCleanup(pqpolicy.forget_local)
        self.addCleanup(pqpolicy.bind, None)
        real = server.App.audit

        def slow(app, conn, actor, action, *a, **k):
            if action == 'crypto.ssh_kex.probe':
                time.sleep(0.2)
            return real(app, conn, actor, action, *a, **k)
        p = mock.patch.object(server.App, 'audit', slow)
        p.start()
        self.addCleanup(p.stop)

    def audits(self):
        return [(r[0], json.loads(r[1])) for r in
                self.conn.all("SELECT outcome, detail_json FROM audit_log WHERE action = 'crypto.ssh_kex.probe' ORDER BY audit_id")]

    def run_once(self, probe_many) -> dict:
        with mock.patch.object(pqpolicy, 'probe_many', probe_many):
            r = self.client.post('/api/crypto/ssh/probe', json={'all': True})
            self.assertEqual(r.status_code, 202, r.get_json())
            for _ in range(200):
                p = self.client.get('/api/crypto/ssh').get_json()['probe_all']
                if not p['running']:
                    return p
                time.sleep(0.02)
        self.fail('Check all did not end')

    def test_running_false_means_the_audit_is_written_and_the_next_one_is_taken(self):
        def quick(connect, targets, pool, deadline, state):
            state.update(done=len(targets), errors=0, skipped=0)
            return state

        def broken(*a, **k):
            raise OSError('no threads left')
        p = self.run_once(quick)
        self.assertEqual(len(self.audits()), 1, 'the audit entry is there as soon as it says it ended')
        self.assertEqual(self.audits()[-1][0], 'ok')
        self.assertIsNotNone(p['finished_at'])
        p = self.run_once(broken)              # taken at once: no 409
        self.assertEqual(p['error'], 'no threads left')
        outcome, detail = self.audits()[-1]
        self.assertEqual((outcome, detail['error']), ('failed', 'no threads left'))
        self.run_once(quick)
        self.assertEqual(len(self.audits()), 3)


class WhoSeesWhat(Base):
    """pm-sshseam-10, pm-inventory-4: the web shows a host only to hosts.view and a device only to devices.view: in one machine's state
    (the other machines at its address) and in the crypto inventory, whose summary is counted from what is shown. Host old shares
    10.0.0.6 with device sw2; device core_sw has an exception and a WireGuard peer StorageForge applied; 10.0.0.50 is an address
    exception; Base set up deploy access to nas before post-quantum signatures."""
    PEER = 'B' * 43 + '='

    def setUp(self):
        super().setUp()
        pqpolicy.forget_local()
        self.addCleanup(pqpolicy.forget_local)
        self.addCleanup(pqpolicy.bind, None)
        self.add_host('old')
        self.conn.execute("UPDATE hosts SET ssh_host = '10.0.0.6' WHERE hostname = 'old'")
        for name, addr in (('core_sw', '10.0.0.9'), ('sw2', '10.0.0.6')):
            self.conn.execute("""INSERT INTO network_devices (name, platform, address, port, transport, username, legacy, created_by, created_at)
                                 VALUES (:n, 'routeros', :a, 22, 'default', 'admin', 0, 'test', 1)""", {'n': name, 'a': addr})
        pqpolicy.record(self.conn, 'host', 'nas', 22, 'nas', ['mlkem768x25519-sha256', 'curve25519-sha256'], 'SSH-2.0-OpenSSH_10.0')
        pqpolicy.record(self.conn, 'device', 'core_sw', 22, '10.0.0.9', ['curve25519-sha256'], 'SSH-2.0-ROSSSH')
        pqpolicy.grant(self.conn, 'device', 'core_sw', 'RouterOS 7 has none', 'gabe')
        pqpolicy.grant(self.conn, 'host', 'old', 'QNAP firmware 5.1', 'gabe')
        pqpolicy.grant(self.conn, 'address', '10.0.0.50', 'not scanned yet', 'gabe')
        self.conn.execute("INSERT INTO network_changes (device, dsl, report_json, status, actor, created_at) VALUES ('core_sw', :d, '{}', 'confirmed', 'a', 1)",
                          {'d': json.dumps([f'/interface wireguard peers add interface=wg0 public-key={self.PEER} allowed-address=10.8.0.3/32'])})

    def as_role(self, *perms):
        users.save_role(self.conn, 'auditor', 'custom', ['security.view', *perms], 'test', not users_role_exists(self.conn, 'auditor'))
        if not self.conn.scalar("SELECT count(*) FROM users WHERE username = 'audit1'"):
            users.create(self.conn, 'audit1', PW, 'auditor')
        self.login('audit1')

    def inventory(self) -> tuple[dict, dict]:
        r = self.client.get('/api/crypto/inventory')
        self.assertEqual(r.status_code, 200, r.get_json())
        inv = r.get_json()
        self.assertEqual(inv['summary'], cryptoinventory.summary(inv['sections']), 'the counts are of the rows shown')
        return inv, {x['id']: x for x in cryptoinventory.rows(inv)}

    def test_security_view_alone_sees_no_host_device_or_address(self):
        self.as_role()
        inv, rows = self.inventory()
        self.assertEqual([i for i, x in rows.items() if x.get('host') or x.get('device') or x.get('address') or x.get('hosts')], [])
        for gone in ('verifier:deploy:nas', 'ssh-kex:host:nas', 'ssh-kex:device:core_sw', 'ssh-kex-exception:device:core_sw',
                     'ssh-kex-exception:host:old', 'ssh-kex-exception:address:10.0.0.50', f'device-wg-peer:core_sw:wg0:{self.PEER}'):
            self.assertNotIn(gone, rows)
        text = json.dumps(inv)
        for name in ('core_sw', 'sw2', 'QNAP', 'RouterOS', '10.0.0.50'):
            self.assertNotIn(name, text)
        self.assertIn('ssh-kex-policy', rows)
        self.assertIn('tls-clients', rows, 'the controller\'s own endpoints are no host or device')
        self.assertEqual(self.client.get('/api/crypto/ssh/host/old').status_code, 403)
        self.assertEqual(self.client.get('/api/crypto/ssh/device/sw2').status_code, 403)

    def test_hosts_view_sees_the_hosts_and_addresses_and_no_device(self):
        self.as_role('hosts.view')
        inv, rows = self.inventory()
        for there in ('verifier:deploy:nas', 'ssh-kex:host:nas', 'ssh-kex-exception:host:old', 'ssh-kex-exception:address:10.0.0.50'):
            self.assertIn(there, rows)
        self.assertEqual(rows['ssh-kex-exception:address:10.0.0.50']['address'], '10.0.0.50')
        self.assertEqual([i for i, x in rows.items() if x.get('device')], [])
        self.assertNotIn('core_sw', json.dumps(inv))
        self.assertNotIn('sw2', json.dumps(inv), 'not even as the machine old shares its address with')
        st = self.client.get('/api/crypto/ssh/host/old').get_json()
        self.assertEqual((st['shared'], st['shared_with']), ([], []))
        self.assertEqual(self.client.get('/api/crypto/ssh/device/sw2').status_code, 403)

    def test_devices_view_sees_the_devices_and_no_host(self):
        self.as_role('devices.view')
        inv, rows = self.inventory()
        for there in ('ssh-kex:device:core_sw', 'ssh-kex-exception:device:core_sw', f'device-wg-peer:core_sw:wg0:{self.PEER}'):
            self.assertIn(there, rows)
        self.assertEqual([i for i, x in rows.items() if x.get('host') or x.get('address') or x.get('hosts')], [])
        self.assertNotIn('QNAP', json.dumps(inv))
        st = self.client.get('/api/crypto/ssh/device/sw2').get_json()
        self.assertEqual((st['shared'], st['shared_with']), ([], []))
        self.assertEqual(self.client.get('/api/crypto/ssh/host/old').status_code, 403)

    def test_an_account_with_both_sees_everything_and_the_command_line_too(self):
        inv, rows = self.inventory()
        self.assertIn('ssh-kex:device:core_sw', rows)
        self.assertIn('ssh-kex-exception:address:10.0.0.50', rows)
        self.assertIn('device sw2', rows['ssh-kex-exception:host:old']['detail'])
        st = self.client.get('/api/crypto/ssh/host/old').get_json()
        self.assertEqual(st['shared_with'], ['device sw2'])
        self.assertIn('ssh-kex:device:core_sw', {x['id'] for x in cryptoinventory.rows(cryptoinventory.inventory(self.conn))})

    def installed_and_remote(self):
        """Scripts on nas allowed classical key exchange to device core_sw by name, to its address, and to old: all three exceptions
        are gone now. Remote node cabin was installed with a script from before the tunnel took post-quantum key exchange only."""
        from storageforge_index import pqallow
        pqallow.record(self.conn, 'task', 't1', 'nas', [('device', 'core_sw', None)])
        pqallow.record(self.conn, 'task', 't2', 'nas', [('address', '10.0.0.9', None)])
        pqallow.record(self.conn, 'task', 't3', 'nas', [('host', 'old', None)])
        pqpolicy.revoke(self.conn, 'device', 'core_sw')
        pqpolicy.revoke(self.conn, 'host', 'old')
        self.conn.execute("""INSERT INTO remote_nodes (name, public_key, created_at, created_by, expires_at, adopted_at, script_version)
                             VALUES ('cabin', 'ssh-ed25519 AAAA', 1, 'test', 2, 1, 0)""")

    def test_installed_scripts_to_a_device_and_remote_nodes_go_with_their_machine(self):
        self.installed_and_remote()
        self.as_role('hosts.view')
        inv, rows = self.inventory()
        self.assertIn('ssh-kex-installed:nas:old', rows)
        self.assertIn('remote-tunnel:cabin', rows)
        self.assertNotIn('core_sw', json.dumps(inv))
        self.assertNotIn('10.0.0.9', json.dumps(inv), 'the address of a device is the device')
        self.as_role('devices.view')
        inv, rows = self.inventory()
        self.assertNotIn('cabin', json.dumps(inv), 'a remote node is a host')
        self.assertEqual([i for i in rows if i.startswith('ssh-kex-installed')], [], 'scripts on host nas need hosts.view too')
        self.as_role()
        self.assertNotIn('cabin', json.dumps(self.inventory()[0]))
        self.as_role('hosts.view', 'devices.view')
        inv, rows = self.inventory()
        self.assertEqual(rows['ssh-kex-installed:nas:core_sw']['device'], 'core_sw')
        self.assertEqual(rows['ssh-kex-installed:nas:10.0.0.9']['device'], 'core_sw')
        self.assertNotIn('device', rows['ssh-kex-installed:nas:old'])
        self.assertEqual(rows['remote-tunnel:cabin']['host'], 'cabin')

    def test_granting_names_no_machine_the_account_may_not_see(self):
        def grant(t, subject):
            return self.client.post('/api/crypto/ssh/exceptions', json={'type': t, 'subject': subject, 'reason': 'x y z'})
        pqpolicy.revoke(self.conn, 'host', 'old')
        self.as_role('hosts.view', 'settings.manage')
        r = grant('address', '10.0.0.9')
        self.assertEqual(r.status_code, 400)
        self.assertNotIn('core_sw', r.get_json()['error'])
        self.assertIn('a device', r.get_json()['error'])
        self.assertIn('devices.view', r.get_json()['error'], 'it says who can grant it')
        self.assertEqual(grant('device', 'core_sw').status_code, 403)
        self.assertEqual(grant('device', 'ghost').status_code, 403, 'not "not a known device": that would tell which devices exist')
        self.assertEqual(self.client.delete('/api/crypto/ssh/exceptions/device/core_sw').status_code, 403)
        r = grant('host', 'old')
        self.assertEqual(r.status_code, 201, r.get_json())
        self.assertEqual(r.get_json()['shared_with'], [], 'device sw2 at its address is not named')
        self.assertEqual(pqpolicy.exception_of(self.conn, 'device', 'core_sw')['reason'], 'RouterOS 7 has none')
        self.as_role('devices.view', 'settings.manage')
        self.assertEqual(grant('host', 'old').status_code, 403)
        self.assertEqual(grant('address', '10.0.0.51').status_code, 403)
        self.assertEqual(self.client.delete('/api/crypto/ssh/exceptions/address/10.0.0.50').status_code, 403)
        self.as_role('hosts.view', 'devices.view', 'settings.manage')
        self.assertIn('device core_sw', grant('address', '10.0.0.9').get_json()['error'])
        self.assertEqual(grant('host', 'old').get_json()['shared_with'], ['device sw2'])
        pqpolicy.revoke(self.conn, 'host', 'old')
        self.assertEqual(self.client.post('/api/crypto/ssh/exceptions', json={'type': 'device', 'subject': 'sw2', 'reason': 'x y z'}).get_json()['shared_with'],
                         ['host old'])

    def check_now(self, t, subject):
        offer = {'offered': ['curve25519-sha256'], 'banner': 'SSH-2.0-x', 'error': None, 'pq': [], 'classical': ['curve25519-sha256']}
        with mock.patch.object(pqpolicy, 'probe', return_value=offer):
            return self.client.post('/api/crypto/ssh/probe', json={'type': t, 'subject': subject})

    def test_check_now_answers_as_the_machines_own_route_does(self):
        # old shares 10.0.0.6 with device sw2, and sw2 with host old: Check now names the other only to an account that may see it
        self.as_role('scans.run', 'hosts.view')
        r = self.check_now('host', 'old')
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual((r.get_json()['shared'], r.get_json()['shared_with']), ([], []))
        self.assertNotIn('sw2', json.dumps(r.get_json()))
        self.assertEqual(r.get_json()['exception']['reason'], 'QNAP firmware 5.1')
        r = self.check_now('device', 'sw2')
        self.assertEqual(r.status_code, 403)
        self.assertIn('devices.view', r.get_json()['error'])
        self.as_role('scans.run', 'devices.view')
        r = self.check_now('device', 'sw2')
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual((r.get_json()['shared'], r.get_json()['shared_with']), ([], []))
        self.assertNotIn('old', json.dumps({k: v for k, v in r.get_json().items() if k != 'probe'}))
        r = self.check_now('host', 'old')
        self.assertEqual(r.status_code, 403, 'a host\'s state, and its exception\'s reason, take hosts.view')
        self.assertIn('hosts.view', r.get_json()['error'])
        self.assertNotIn('QNAP', json.dumps(r.get_json()))
        self.as_role('scans.run')
        self.assertEqual(self.check_now('host', 'old').status_code, 403)
        self.as_role('scans.run', 'hosts.view', 'devices.view')
        self.assertEqual(self.check_now('host', 'old').get_json()['shared'], ['device sw2'])

    def test_a_refused_kind_says_which_view_it_takes(self):
        self.as_role('hosts.view', 'settings.manage')
        r = self.client.post('/api/crypto/ssh/exceptions', json={'type': 'device', 'subject': 'core_sw', 'reason': 'x y z'})
        self.assertEqual(r.status_code, 403)
        self.assertIn('takes devices.view', r.get_json()['error'])
        self.assertIn('takes devices.view', self.client.delete('/api/crypto/ssh/exceptions/device/core_sw').get_json()['error'])
        self.as_role('devices.view', 'settings.manage')
        r = self.client.post('/api/crypto/ssh/exceptions', json={'type': 'address', 'subject': '10.0.0.51', 'reason': 'x y z'})
        self.assertEqual(r.status_code, 403)
        self.assertIn('takes hosts.view', r.get_json()['error'])

    def test_an_old_spelling_of_a_devices_address_goes_with_the_device(self):
        self.conn.execute("""INSERT INTO pq_exceptions (kind, subject_type, subject, reason, granted_by, granted_at)
                             VALUES ('ssh-kex', 'address', '0x0a.0.0.9', 'from before', 'gabe', 1)""")
        self.as_role('hosts.view')
        inv, rows = self.inventory()
        self.assertNotIn('ssh-kex-exception:address:0x0a.0.0.9', rows)
        self.assertNotIn('0x0a.0.0.9', json.dumps(self.client.get('/api/crypto/ssh').get_json()))
        self.as_role('devices.view')
        self.assertNotIn('ssh-kex-exception:address:0x0a.0.0.9', self.inventory()[1], 'it is about an address too')
        self.as_role('hosts.view', 'devices.view')
        r = self.inventory()[1]['ssh-kex-exception:address:0x0a.0.0.9']
        self.assertEqual((r['device'], r['address'], r['action']), ('core_sw', '0x0a.0.0.9', 'Remove it, and grant device core_sw an exception by '
                                                                                               'name if it should go on.'))
        ex, = [x for x in self.client.get('/api/crypto/ssh').get_json()['exceptions'] if x['subject'] == '0x0a.0.0.9']
        self.assertEqual((ex['regrant'], ex['reached']), (None, ['device core_sw']))

    def test_an_old_spelling_of_a_devices_address_comes_off_only_with_devices_view(self):
        # listed with device core_sw (10.0.0.9), so removing it, by its own spelling or by the plain address, takes devices.view too, and
        # without it is answered as nothing there: neither its reason nor that a device is there comes back
        self.conn.execute("""INSERT INTO pq_exceptions (kind, subject_type, subject, reason, granted_by, granted_at)
                             VALUES ('ssh-kex', 'address', '0x0a.0.0.9', 'SECRET-REASON', 'gabe', 1)""")
        self.as_role('hosts.view', 'settings.manage')
        for name in ('0x0a.0.0.9', '10.0.0.9'):
            r = self.client.delete(f'/api/crypto/ssh/exceptions/address/{name}')
            self.assertEqual(r.status_code, 404, r.get_json())
            self.assertNotIn('SECRET', json.dumps(r.get_json()))
            self.assertNotIn('core_sw', json.dumps(r.get_json()))
        self.assertIn('0x0a.0.0.9', {x['subject'] for x in pqpolicy.exceptions(self.conn)}, 'it is still there')
        self.as_role('hosts.view', 'devices.view', 'settings.manage')
        r = self.client.delete('/api/crypto/ssh/exceptions/address/10.0.0.9')
        self.assertEqual((r.status_code, r.get_json()['removed']['subject']), (200, '0x0a.0.0.9'))

    def add_device(self, name, addr, port):
        self.conn.execute("""INSERT INTO network_devices (name, platform, address, port, transport, username, legacy, created_by, created_at)
                             VALUES (:n, 'routeros', :a, :p, 'default', 'admin', 0, 'test', 1)""", {'n': name, 'a': addr, 'p': port})

    def test_an_address_exception_where_a_device_was_added_later_still_decides_every_other_port(self):
        # 10.0.0.50 was granted for a host not scanned yet (port 22); device bmc is added at 10.0.0.50:2222 after. At bmc's port, and
        # in a host-run script (no port), bmc is the destination and its own decision holds; the controller's own ssh to port 22, the
        # new host's key install and first scan, still offers classical under the address's exception, and the row says so
        self.add_device('bmc', '10.0.0.50', 2222)
        self.assertIn('curve25519-sha256', pqpolicy.kex_args(self.conn, '10.0.0.50', 22)[1])
        self.assertEqual((pqpolicy.mode_for(self.conn, '10.0.0.50', port=2222), pqpolicy.mode_for(self.conn, '10.0.0.50')), ('strict', 'strict'))
        self.assertNotIn('10.0.0.50', pqpolicy.prefer_names(self.conn), 'a host-run script cannot see the port, so bmc decides there')
        ex, = [x for x in pqpolicy.exceptions(self.conn) if x['subject'] == '10.0.0.50']
        self.assertEqual((ex['no_effect'], ex['reached'], ex['advice'], ex['beside'], ex['shared_with']), (False, [], None, ['device bmc'], []))
        self.as_role('hosts.view', 'settings.manage')
        r = self.inventory()[1]['ssh-kex-exception:address:10.0.0.50']
        self.assertEqual((r['status'], r['mechanism'], r['address'], r.get('device')), ('classical-exception', 'classical after post-quantum', '10.0.0.50', None))
        self.assertIn("It becomes the host's at its first scan.", r['detail'])
        self.assertIn('One or more machines your account may not see are reached at 10.0.0.50 too', r['detail'])
        self.assertIn("This exception decides the controller's own ssh to every other port", r['detail'])
        ex, = [x for x in self.client.get('/api/crypto/ssh').get_json()['exceptions'] if x['subject'] == '10.0.0.50']
        self.assertEqual(ex['beside'], [])
        self.assertNotIn('bmc', json.dumps(self.client.get('/api/crypto/ssh').get_json()) + json.dumps(self.inventory()[0]))
        self.as_role('hosts.view', 'devices.view', 'settings.manage')
        r = self.inventory()[1]['ssh-kex-exception:address:10.0.0.50']
        self.assertIn('Device bmc is reached at 10.0.0.50 too: at its port, and in scripts that run on hosts (which cannot see a port), '
                      'its own exception decides', r['detail'])
        self.as_role('hosts.view', 'settings.manage')
        self.assertEqual(self.client.delete('/api/crypto/ssh/exceptions/address/10.0.0.50').status_code, 200, 'it is the address\'s')

    def test_an_address_exception_where_a_host_and_a_device_are_reached_names_the_host_that_takes_it(self):
        self.add_device('late_sw', '10.0.0.50', 22)
        self.add_host('h50')
        self.conn.execute("UPDATE hosts SET ssh_host = '10.0.0.50', ssh_port = 2200 WHERE hostname = 'h50'")
        self.assertEqual(pqpolicy.mode_for(self.conn, '10.0.0.50', port=22), 'strict', 'late_sw, which has no exception')
        self.as_role('hosts.view', 'devices.view')
        r = self.inventory()[1]['ssh-kex-exception:address:10.0.0.50']
        self.assertEqual((r['status'], r['address'], r.get('host'), r.get('device')), ('classical-exception', '10.0.0.50', None, None))
        self.assertNotIn("It becomes the host's at its first scan", r['detail'])
        self.assertIn('Host h50 and device late_sw are reached at 10.0.0.50 too', r['detail'])
        self.assertIn("At the next scan of host h50 it becomes that host's exception", r['detail'])
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(cli, 'open_db', return_value=(self.db, self.db.connect())):
            self.assertEqual(cli.main(['crypto', 'exceptions']), 0)
        self.assertIn('\n        Host h50 and device late_sw are reached at 10.0.0.50 too', out.getvalue())
        moved = pqpolicy.adopt_address(self.conn, 'h50', '10.0.0.50')       # as the row says, h50's next scan takes it
        self.assertEqual((moved['address'], moved['host']), ('10.0.0.50', 'h50'))

    def test_check_all_counts_only_to_an_account_that_sees_hosts_and_devices(self):
        def quick(connect, targets, pool, deadline, state):
            state.update(done=len(targets), errors=0, skipped=0)
            return state

        def ended():
            for _ in range(200):
                p = self.client.get('/api/crypto/ssh').get_json()['probe_all']
                if not p['running']:
                    return p
                time.sleep(0.02)
            self.fail('Check all did not end')
        self.as_role('scans.run', 'devices.view')
        with mock.patch.object(pqpolicy, 'probe_many', quick):
            r = self.client.post('/api/crypto/ssh/probe', json={'all': True})
            self.assertEqual(r.status_code, 202, r.get_json())
            self.assertEqual(set(r.get_json()['probe_all']), {'running', 'by', 'started_at', 'finished_at'})
            self.assertEqual(set(ended()), {'running', 'by', 'started_at', 'finished_at'})
        for perms in ((), ('hosts.view',)):
            self.as_role(*perms)
            self.assertNotIn('count', self.client.get('/api/crypto/ssh').get_json()['probe_all'], perms)
        self.as_role('hosts.view', 'devices.view')
        p = self.client.get('/api/crypto/ssh').get_json()['probe_all']
        self.assertEqual((p['count'], p['total'], p['done']), (4, 4, 4), 'hosts nas and old, devices core_sw and sw2')

    def test_the_host_key_and_certificate_rows_count_machines_only_to_an_account_that_sees_them_all(self):
        # each confirmed key is one SSH server's (a host's or a device's), and a host certificate is one host's
        for a, fp in (('10.0.0.6', 'SHA256:a'), ('10.0.0.9', 'SHA256:b'), ('nas', 'SHA256:c')):
            self.conn.execute("INSERT INTO host_key_confirmations (address, port, fingerprint, confirmed_by, confirmed_at) VALUES (:a, 22, :f, 'gabe', 1)",
                              {'a': a, 'f': fp})
        for serial, host in ((1, 'nas'), (2, 'old')):
            self.conn.execute("""INSERT INTO ssh_certificates (serial, kind, purpose, host, key_id, principals, subject_fp, issued_at, expires_at, issued_by)
                                 VALUES (:s, 'host', 'host', :h, :h, :h, 'SHA256:x', 1, :e, 'gabe')""", {'s': serial, 'h': host, 'e': int(time.time()) + 3600})
        for perms in ((), ('hosts.view',), ('devices.view',)):
            self.as_role(*perms)
            rows = self.inventory()[1]
            with self.subTest(perms=perms):
                self.assertNotIn('confirmed', rows['ssh-host-keys']['detail'])
                self.assertNotIn('certificate(s)', rows['ssh-ca']['detail'])
                self.assertNotIn('detail_unseen', rows['ssh-host-keys'])
                self.assertIn('OpenSSH has no post-quantum signature algorithm yet', rows['ssh-ca']['detail'])
        self.as_role('hosts.view', 'devices.view')
        rows = self.inventory()[1]
        self.assertIn('3 host key(s) confirmed by a person', rows['ssh-host-keys']['detail'])
        self.assertIn('2 host certificate(s)', rows['ssh-ca']['detail'])

    def test_the_tunnel_row_counts_no_node(self):
        self.installed_and_remote()
        self.as_role()
        rows = self.inventory()[1]
        self.assertNotIn('remote node(s)', rows['remote-tunnel']['detail'])
        self.assertNotIn('remote-tunnel:cabin', rows)
        self.as_role('hosts.view')
        self.assertEqual(self.inventory()[1]['remote-tunnel']['detail'], rows['remote-tunnel']['detail'], 'the same text to every account')

    def test_a_row_about_several_hosts_needs_hosts_view(self):
        inv = {'generated_at': 1, 'summary': {}, 'sections': [{'key': 'wireguard', 'title': 'WireGuard', 'rows': [
            cryptoinventory.row('sfnet-pair:a|b', 'WireGuard', 'SFNet a ↔ b', 'x', 'hybrid', peer='a ↔ b', hosts=['a', 'b']),
            cryptoinventory.row('wireguard-sfnet', 'WireGuard', 'SFNet tunnels', 'x', 'hybrid')]}]}
        got = routes_pq.visible_inventory(inv, {'security.view', 'devices.view'})
        self.assertEqual([r['id'] for r in got['sections'][0]['rows']], ['wireguard-sfnet'])
        self.assertEqual(got['summary']['hybrid'], 1)
        self.assertIs(routes_pq.visible_inventory(inv, {'security.view', 'devices.view', 'hosts.view'}), inv)


def users_role_exists(conn, name: str) -> bool:
    return bool(conn.scalar('SELECT count(*) FROM roles WHERE name = :n', {'n': name}))


class TunnelRow(Db):
    """pm-inventory-5 (the remote-tunnel row): where the tunnel is in use, the inventory reads what the running tunnel sshd offers on
    127.0.0.1, within TUNNEL_PROBE_TIMEOUT and kept TUNNEL_PROBE_TTL seconds, and an image that still takes classical key exchange is
    needs-action with the rebuild to do."""

    def setUp(self):
        super().setUp()
        cryptoinventory._tunnel_seen.update(at=None, got=None)
        self.addCleanup(cryptoinventory._tunnel_seen.update, at=None, got=None)

    def tunnel(self) -> dict:
        return next(r for r in cryptoinventory._remote_tunnel(self.conn) if r['id'] == 'remote-tunnel')

    def offering(self, names, **kw):
        srv = FakeServer(b'SSH-2.0-OpenSSH_9.6\r\n' + kexinit_packet(names), **kw)
        return srv, mock.patch.object(cryptoinventory, 'TUNNEL_PORT', srv.port)

    def test_not_in_use_it_is_not_probed(self):
        def never(*a, **k):
            raise AssertionError('no tunnel here: nothing to probe')
        with mock.patch.dict(os.environ, {}, clear=False), mock.patch.object(pqpolicy, 'probe', never):
            os.environ.pop('STORAGEFORGE_TUNNEL_KEYS', None)
            r = self.tunnel()
        self.assertEqual(r['status'], 'hybrid')
        self.assertNotIn('running tunnel', r['detail'])

    def test_an_old_image_that_takes_classical_key_exchange_is_needs_action(self):
        srv, port = self.offering(['curve25519-sha256', 'diffie-hellman-group14-sha256', 'kex-strict-s-v00@openssh.com'])
        with srv, port, mock.patch.dict(os.environ, {'STORAGEFORGE_TUNNEL_KEYS': '/run/sf-tunnel-keys'}):
            r = self.tunnel()
        self.assertEqual((r['status'], r['mechanism']), ('needs-action', 'classical only: curve25519-sha256, diffie-hellman-group14-sha256'))
        self.assertEqual(r['action'], cryptoinventory.TUNNEL_REBUILD)
        self.assertIn('docker-compose.remote.yml up -d --build', r['action'])
        cryptoinventory._tunnel_seen.update(at=None)
        srv, port = self.offering(['mlkem768x25519-sha256', 'curve25519-sha256'])
        with srv, port, mock.patch.dict(os.environ, {'STORAGEFORGE_TUNNEL_KEYS': '/run/sf-tunnel-keys'}):
            r = self.tunnel()
        self.assertEqual((r['status'], r['mechanism']), ('needs-action', 'classical too: curve25519-sha256'))

    def test_a_post_quantum_only_tunnel_says_what_it_offers_and_is_asked_again_only_after_a_while(self):
        srv, port = self.offering(['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'kex-strict-s-v00@openssh.com'])
        real, asked = pqpolicy.probe, []

        def counted(*a, **k):
            asked.append(a)
            return real(*a, **k)
        with srv, port, mock.patch.dict(os.environ, {'STORAGEFORGE_TUNNEL_KEYS': '/run/sf-tunnel-keys'}), mock.patch.object(pqpolicy, 'probe', counted):
            r = self.tunnel()
            self.assertEqual(r['status'], 'hybrid')
            self.assertIn('The running tunnel offers mlkem768x25519-sha256, sntrup761x25519-sha512.', r['detail'])
            self.assertEqual(self.tunnel()['detail'], r['detail'])
            self.assertEqual(asked, [('127.0.0.1', srv.port, cryptoinventory.TUNNEL_PROBE_TIMEOUT)], 'kept, not asked again')
            cryptoinventory._tunnel_seen['at'] -= cryptoinventory.TUNNEL_PROBE_TTL + 1
            self.tunnel()
            self.assertEqual(len(asked), 2)
        self.assertLessEqual(cryptoinventory.TUNNEL_PROBE_TIMEOUT, 2.0)

    def test_a_tunnel_that_cannot_be_read_costs_at_most_the_timeout_and_says_so(self):
        with mock.patch.object(cryptoinventory, 'TUNNEL_PORT', free_port()), \
                mock.patch.dict(os.environ, {'STORAGEFORGE_TUNNEL_KEYS': '/run/sf-tunnel-keys'}):
            r = self.tunnel()
        self.assertEqual(r['status'], 'hybrid')
        self.assertIn('The running tunnel could not be read just now', r['detail'])
        cryptoinventory._tunnel_seen.update(at=None)
        with FakeServer(b'SSH-2.0-', hold=0.8) as srv, mock.patch.object(cryptoinventory, 'TUNNEL_PORT', srv.port), \
                mock.patch.object(cryptoinventory, 'TUNNEL_PROBE_TIMEOUT', 0.3), \
                mock.patch.dict(os.environ, {'STORAGEFORGE_TUNNEL_KEYS': '/run/sf-tunnel-keys'}):
            started = time.monotonic()
            r = self.tunnel()
            self.assertLess(time.monotonic() - started, 0.7)
        self.assertIn('timed out', r['detail'])


if __name__ == '__main__':
    unittest.main()
