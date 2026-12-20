"""The post-quantum fix round for the controller's SSH key exchange decision (fixsshpolicy, 2026-12-03).

What must hold: an exception covers the one machine it was granted to, matched by address and port, and a destination several machines
share is widened only when every one of them has an exception; a host never scanned can be given an exception by its address, and it
becomes the host's at its first scan; the state a page shows comes from the port StorageForge uses; a failed `ssh -Q kex` is asked
again; Check all runs in the background, one at a time; a retired host or removed device takes its exception with it; the routes show
each subject only to those who may see it; no operator option adds a hop outside the policy; the tunnel sshd is post-quantum only."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import io
import json
import os
import shutil
import socket
import subprocess
import threading
import time
import unittest
from unittest import mock

from storageforge_index import cryptoinventory, netdevice, pqpolicy, remote, retire, routes_pq, security, steps_pqssh, users
from storageforge_index.scanner import ScanOptions, scan_host
from test_security import PW, Base
from test_wave_pqssh import OPENSSH_10, PREFER, REFUSAL, STRICT, Db, FakeServer, calls, free_port, kexinit_packet

CLASSICAL = ['curve25519-sha256', 'ecdh-sha2-nistp256']
PQ = ['mlkem768x25519-sha256', 'curve25519-sha256']


class LocalClient(Db):
    """ssh-11: only an answer from `ssh -Q kex` is kept; a failure is asked again after a few seconds, and says what went wrong."""

    def flaky(self, fail_first: int, mode: str = 'exit') -> tuple:
        """An ssh whose first fail_first `-Q kex` calls fail (an error exit, or nothing listed), then answer as OpenSSH 10.6."""
        log = self.use()
        counter = self.bin / 'asked'
        real = (self.bin / 'ssh').read_text()
        bad = 'exit 1' if mode == 'exit' else 'exit 0'
        text = real.replace('if [[ $me == ssh && ${1:-} == -Q ]]; then',
                            f'if [[ $me == ssh && ${{1:-}} == -Q ]]; then echo x >>{counter}; '
                            f'(( $(wc -l <{counter}) <= {fail_first} )) && {bad};', 1)
        self.assertNotEqual(text, real)
        (self.bin / 'ssh').write_text(text)
        pqpolicy.forget_local()
        return log, counter

    def asked(self, counter) -> int:
        return counter.read_text().count('x') if counter.exists() else 0

    def test_a_failed_answer_is_asked_again_and_says_it_could_not_run(self):
        log, counter = self.flaky(1)
        with self.assertRaisesRegex(pqpolicy.NoPQKex, r'could not run `ssh -Q kex` \(it exited with 1\)') as cm:
            pqpolicy.kex_list('strict')
        self.assertNotIn('9.0', str(cm.exception), 'not blamed on the OpenSSH version')
        self.assertEqual(pqpolicy.local_error(), 'it exited with 1')
        # within LOCAL_RETRY a burst of callers does not each start ssh
        for _ in range(5):
            with self.assertRaises(pqpolicy.NoPQKex):
                pqpolicy.kex_args(None, '10.0.0.6')
        self.assertEqual(self.asked(counter), 1)
        with mock.patch.object(pqpolicy, 'LOCAL_RETRY', 0.0):
            self.assertEqual(pqpolicy.kex_list('strict'), list(pqpolicy.PQ_KEX))
        self.assertIsNone(pqpolicy.local_error())
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.6'), ['-o', STRICT])
        self.assertEqual(self.asked(counter), 2, 'an answer is kept')
        self.assertEqual(calls(log), [])

    def test_an_empty_answer_and_a_missing_ssh_are_not_kept(self):
        _, counter = self.flaky(1, mode='empty')
        with self.assertRaisesRegex(pqpolicy.NoPQKex, 'listed no key exchange algorithm'):
            pqpolicy.kex_list('prefer')
        with mock.patch.object(pqpolicy, 'LOCAL_RETRY', 0.0):
            self.assertEqual(pqpolicy.local_kex(), frozenset(OPENSSH_10))
        pqpolicy.forget_local()
        with mock.patch.dict(os.environ, {'PATH': str(self.tmp / 'nowhere')}):
            self.assertEqual(pqpolicy.local_kex(), frozenset())
            with self.assertRaisesRegex(pqpolicy.NoPQKex, 'could not run `ssh -Q kex`'):
                pqpolicy.kex_list('strict')

    def test_an_old_openssh_that_answers_is_still_the_version_error(self):
        self.use(tuple(k for k in OPENSSH_10 if k not in pqpolicy.PQ_KEX), 'OpenSSH_8.4p1')
        with self.assertRaisesRegex(pqpolicy.NoPQKex, 'needs OpenSSH 9.0 or later'):
            pqpolicy.kex_list('strict')
        self.assertIsNone(pqpolicy.local_error())

    def inventory_row(self) -> dict:
        r, = [r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn)) if r['id'] == 'ssh-kex-controller']
        return r

    def test_the_inventory_and_the_cli_tell_the_two_apart(self):
        from storageforge_index import cli
        self.flaky(100)
        o = pqpolicy.overview(self.conn)
        self.assertEqual((o['controller']['pq'], o['controller']['error']), ([], 'it exited with 1'))
        r = self.inventory_row()
        self.assertEqual((r['status'], r['mechanism']), ('needs-action', 'could not run ssh -Q kex'))
        self.assertIn('(it exited with 1)', r['detail'])
        self.assertNotIn('9.0', r['detail'] + r['action'], 'not blamed on the OpenSSH version')
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cli.main(['--db', self.db.url, 'crypto'])
        self.assertIn("This controller's ssh offers: nothing: it could not run ssh -Q kex (it exited with 1)", out.getvalue())
        self.use(tuple(k for k in OPENSSH_10 if k not in pqpolicy.PQ_KEX), 'OpenSSH_8.4p1')
        self.assertIsNone(pqpolicy.overview(self.conn)['controller']['error'])
        r = self.inventory_row()
        self.assertEqual((r['status'], r['mechanism']), ('needs-action', 'no post-quantum key exchange'))
        self.assertIn('9.0', r['action'])
        self.use()
        r = self.inventory_row()
        self.assertEqual((r['status'], r['mechanism']), ('hybrid', ', '.join(pqpolicy.PQ_KEX)))



class CurrentPort(Db):
    """ssh-9: the state, the security check, the step's plan check and the plan item read the row on the port in use, not the lowest."""

    def step_says(self, name='nas'):
        said = []
        steps_pqssh._check(self.conn, None, {'name': name}, {'mode': 'pq-first', 'state': 'present', 'rollback': ''},
                           lambda lvl, t: said.append((lvl, t)))
        return said

    def moved(self, old_offer, new_offer):
        pqpolicy.record(self.conn, 'host', 'nas', 22, '10.0.0.5', old_offer, 'SSH-2.0-OpenSSH_old', now=1000)
        self.conn.execute("UPDATE hosts SET ssh_port = 2222 WHERE hostname = 'nas'")
        pqpolicy.record(self.conn, 'host', 'nas', 2222, '10.0.0.5', new_offer, 'SSH-2.0-OpenSSH_new', now=900)

    def test_a_stale_classical_row_on_a_lower_port_does_not_fail_the_host(self):
        self.moved(CLASSICAL, PQ)
        self.assertEqual(pqpolicy.current_offer(self.conn, 'host', 'nas')['port'], 2222, 'the port in use, though older')
        self.assertEqual(pqpolicy.subject_state(self.conn, 'host', 'nas')['status'], 'pq')
        self.assertEqual(security.ssh_pq_kex(self.conn, 'nas')[0], 'fail', 'strict: it still offers classical too')
        self.assertIn('classical key exchange too', security.ssh_pq_kex(self.conn, 'nas')[1])
        self.assertIsNone(pqpolicy.plan_item(self.conn, 'nas', 'the source'))
        self.assertFalse([t for _, t in self.step_says() if 'offered no post-quantum' in t])

    def test_a_stale_post_quantum_row_on_a_lower_port_does_not_pass_it(self):
        self.moved(PQ, CLASSICAL)
        self.assertEqual(pqpolicy.subject_state(self.conn, 'host', 'nas')['status'], 'refused')
        self.assertEqual(security.ssh_pq_kex(self.conn, 'nas')[0], 'fail')
        self.assertIn('offers only classical', security.ssh_pq_kex(self.conn, 'nas')[1])
        self.assertEqual(pqpolicy.plan_item(self.conn, 'nas', 'the source')[0], 'crit')
        self.assertTrue([t for _, t in self.step_says() if 'offered no post-quantum' in t])

    def test_no_row_on_the_port_in_use_falls_back_to_the_newest(self):
        pqpolicy.record(self.conn, 'host', 'nas', 2200, '10.0.0.5', PQ, now=1000)
        pqpolicy.record(self.conn, 'host', 'nas', 2300, '10.0.0.5', CLASSICAL, now=2000)
        self.assertEqual(pqpolicy.current_offer(self.conn, 'host', 'nas')['port'], 2300)

    def test_a_probe_on_the_port_in_use_takes_the_other_ports_away(self):
        pqpolicy.record(self.conn, 'host', 'nas', 22, '10.0.0.5', PQ, now=1000)
        with FakeServer(b'SSH-2.0-OpenSSH_8.7\r\n' + kexinit_packet(CLASSICAL)) as s:
            self.conn.execute("UPDATE hosts SET ssh_host = '127.0.0.1', ssh_port = :p WHERE hostname = 'nas'", {'p': s.port})
            st = pqpolicy.probe_subject(self.conn, 'host', 'nas', timeout=2)
        self.assertEqual(st['status'], 'refused')
        self.assertEqual([r['port'] for r in pqpolicy.offers(self.conn, 'host', 'nas')], [s.port])
        # a failed probe takes nothing away: what was read before stays until something better is known
        pqpolicy.record(self.conn, 'host', 'nas', 22, '10.0.0.5', PQ, now=1000)
        pqpolicy.probe_subject(self.conn, 'host', 'nas', timeout=1)
        self.assertEqual(sorted(r['port'] for r in pqpolicy.offers(self.conn, 'host', 'nas')), sorted([22, s.port]))



class SharedAddress(Db):
    """downgrade-2, ssh-1: one exception covers one machine. Two hosts behind one address on different ports (a and b at gw.example), and a
    host and a device at one address and port (nas and the device dev at 10.0.0.5:22)."""

    def setUp(self):
        super().setUp()
        self.use()
        for name, port in (('a', 2201), ('b', 2202)):
            self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json) VALUES (:n, 'gw.example', :p, 'scan', '{}')",
                              {'n': name, 'p': port})
        self.conn.execute("""INSERT INTO network_devices (name, platform, address, port, transport, username, legacy, created_by, created_at)
                             VALUES ('dev', 'routeros', '10.0.0.5', 22, 'default', 'admin', 0, 'test', 1)""")

    def transport(self, host, port, **kw):
        t = remote.Transport(host=host, port=port, **kw)
        self.addCleanup(t.close)
        return t.kex_opts()

    def test_an_exception_for_one_host_leaves_the_other_port_strict(self):
        pqpolicy.grant(self.conn, 'host', 'a', 'old appliance', 'gabe')
        self.assertEqual(pqpolicy.kex_args(None, 'gw.example', 2201), ['-o', PREFER])
        self.assertEqual(pqpolicy.kex_args(None, 'gw.example', 2202), ['-o', STRICT])
        self.assertEqual(self.transport('gw.example', 2202), ['-o', STRICT])
        self.assertEqual(self.transport('gw.example', 2201), ['-o', PREFER])
        # a script cannot see the port: the shared address stays out of SF_KEX_PREFER, the name goes in
        self.assertEqual(pqpolicy.prefer_names(self.conn), ['a'])
        d = pqpolicy.decision_for(self.conn, 'gw.example')
        self.assertEqual((d['mode'], d['why'], d['without']), ('strict', 'shared', ['host b']))
        ex, = pqpolicy.exceptions(self.conn)
        self.assertEqual(ex['shared_with'], ['host b'])
        self.assertEqual(pqpolicy.subject_state(self.conn, 'host', 'a')['shared_with'], ['host b'])
        self.assertIsNone(pqpolicy.subject_state(self.conn, 'host', 'b')['exception'])

    def test_both_with_an_exception_widen_the_address_until_the_earliest_expiry(self):
        now = int(time.time())
        pqpolicy.grant(self.conn, 'host', 'a', 'old appliance', 'gabe', days=10, now=now)
        pqpolicy.grant(self.conn, 'host', 'b', 'old appliance too', 'gabe', days=30, now=now)
        self.assertEqual(dict(pqpolicy.prefer_entries(self.conn)), {'a': now + 10 * 86400, 'b': now + 30 * 86400, 'gw.example': now + 10 * 86400})
        d = pqpolicy.decision_for(self.conn, 'gw.example')
        self.assertEqual((d['mode'], d['why'], d['until']), ('prefer', 'exception', now + 10 * 86400))
        pqpolicy.revoke(self.conn, 'host', 'a')
        pqpolicy.grant(self.conn, 'host', 'a', 'old appliance', 'gabe')
        self.assertEqual(pqpolicy.decision_for(self.conn, 'gw.example')['until'], now + 30 * 86400, 'None only when none has an expiry')
        self.assertEqual(pqpolicy.exceptions(self.conn)[0]['shared_with'], [])

    def test_a_host_and_a_device_on_one_address_and_port(self):
        pqpolicy.grant(self.conn, 'host', 'nas', 'QNAP firmware 5.1', 'gabe')
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.5', 22), ['-o', STRICT], 'the device at the same address has no exception')
        d = pqpolicy.decision_for(self.conn, '10.0.0.5', port=22)
        self.assertEqual((d['why'], d['without']), ('shared', ['device dev']))
        # a caller that knows the machine names it, and its own exception decides
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.5', 22, subject_type='host', subject='nas'), ['-o', PREFER])
        self.assertEqual(self.transport('10.0.0.5', 22, subject_type='host', subject='nas'), ['-o', PREFER])
        self.assertEqual(self.transport('10.0.0.5', 22, subject_type='device', subject='dev'), ['-o', STRICT])
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.9', 22), ['-o', STRICT], 'another machine keeps strict')
        st = pqpolicy.subject_state(self.conn, 'host', 'nas')
        self.assertEqual((st['shared'], st['shared_with']), (['device dev'], ['device dev']))
        self.assertNotIn('10.0.0.5', pqpolicy.prefer_names(self.conn))
        msg = pqpolicy.note_refusal(REFUSAL.format(addr='10.0.0.5'), '10.0.0.5', 22, self.conn)
        self.assertIn('10.0.0.5 port 22 is also where device dev is reached, with no exception', msg)
        # the plan check names the host, as the conf the same plan writes does: the exception reaches it, and only a script that reaches
        # that address alone stays post-quantum only (pm-sshseam-2)
        level, text = pqpolicy.plan_item(self.conn, 'nas', 'the source')
        self.assertEqual(level, 'note')
        self.assertIn('shared with device dev', text)
        self.assertIn('by that address alone', text)

    def test_the_named_callers_pass_the_machine(self):
        """runner and deploy name the host they reach: with a device at its address, the host's own exception still decides."""
        from storageforge_index import deploy, runner
        pqpolicy.grant(self.conn, 'host', 'nas', 'QNAP firmware 5.1', 'gabe')
        seen = []

        class Seen(remote.Transport):
            def __post_init__(inner):
                super().__post_init__()
                seen.append((inner.subject_type, inner.subject, inner.kex_opts()))
                raise RuntimeError('stop here')
        for mod in (runner, deploy):
            self.assertIs(getattr(mod, 'Transport'), remote.Transport)
        with mock.patch.object(runner, 'Transport', Seen), mock.patch.object(runner, 'Vault') as v:
            v.return_value.unlock.return_value.__enter__.return_value.resolve.return_value = mock.Mock(user='scan', port=22, key_id=1, fingerprint='f')
            with mock.patch.object(runner, 'ephemeral_agent'), mock.patch.object(runner, 'AuditLog'), \
                    mock.patch('storageforge_index.sshcerts.login_options'), self.assertRaises(RuntimeError):
                runner.scan_via_vault(self.db, 'nas', ScanOptions(), actor='test')
        self.assertEqual(seen, [('host', 'nas', ['-o', PREFER])])

    def test_the_key_session_callers_name_the_host(self):
        """sudo access over a vault key, a key install's login check and a key rotation log in to the host's address: each names the
        host, so with a device at that address and port its own exception decides, as on sudo access's password path."""
        from storageforge_index import access, keyinstall, rotation
        pqpolicy.grant(self.conn, 'host', 'nas', 'QNAP firmware 5.1', 'gabe')
        self.conn.execute("""INSERT INTO ssh_keys (key_uuid, name, key_type, public_key, fingerprint, comment, dek_nonce, wrapped_dek,
                             key_nonce, ciphertext, created_at, origin) VALUES ('u1', 'k', 'ssh-ed25519', 'ssh-ed25519 AAAA', 'SHA256:k', '',
                             :b, :b, :b, :b, 1, 'generated')""", {'b': b'x'})
        seen = []

        class Seen(remote.Transport):
            def __post_init__(inner):
                super().__post_init__()
                seen.append((inner.host, inner.subject, inner.kex_opts()))
                raise RuntimeError('stop here')
        v = mock.MagicMock()
        v.unlock.return_value.__enter__.return_value = v
        v.resolve.return_value = mock.Mock(user='scan', port=22, key_id=1)
        with mock.patch.object(keyinstall, 'Transport', Seen), mock.patch.object(keyinstall, 'ephemeral_agent'), \
                mock.patch.object(keyinstall, 'Vault', return_value=v), mock.patch.object(access, 'Vault', return_value=v), \
                mock.patch('storageforge_index.hostkeys.require_confirmed'):
            with self.assertRaises(RuntimeError):
                access.sudo_run(self.db, self.conn, 'nas', lambda user: 'true', 'pw')
            with self.assertRaises(RuntimeError):
                access.sudo_run(self.db, self.conn, 'nas', lambda user: 'true', 'pw', admin_user='root', admin_key='k')
            with self.assertRaises(RuntimeError):
                keyinstall.key_login_works(self.db, self.conn, 'k', 'nas', 'scan')
            with self.assertRaises(RuntimeError):
                rotation._run(v, self.conn, 'k', {'host': 'nas', 'address': '10.0.0.5', 'user': 'scan', 'port': 22}, 'true')
        self.assertEqual(seen, [('10.0.0.5', 'nas', ['-o', PREFER]), ('10.0.0.5', 'nas', ['-o', PREFER]), ('nas', 'nas', ['-o', PREFER]),
                                ('10.0.0.5', 'nas', ['-o', PREFER])])
        seen.clear()
        with mock.patch.object(keyinstall, 'Transport', Seen), mock.patch.object(keyinstall, 'ephemeral_agent'), self.assertRaises(RuntimeError):
            rotation._run(v, self.conn, 'k', {'host': 'dev', 'address': '10.0.0.5', 'user': 'admin', 'port': 22}, 'true')
        self.assertEqual(seen, [('10.0.0.5', None, ['-o', STRICT])], 'not a host: the address decides, and the device there has no exception')
        (self.bin / 'ssh-copy-id').write_text('#!/bin/sh\nexit 1\n')
        (self.bin / 'ssh-copy-id').chmod(0o755)
        with mock.patch.object(subprocess, 'run', side_effect=OSError('stop here')) as run, \
                mock.patch.object(keyinstall, 'askpass_path', return_value='/x'), self.assertRaises(OSError):
            keyinstall.install_public_key('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ9 k', '10.0.0.5', 'scan', 'pw', 22, subject='nas')
        self.assertIn(PREFER, run.call_args[0][0])


class AddressException(Db):
    """ssh-6, upgrade-5: a host StorageForge has not scanned yet takes an exception for its address, which becomes the host's at its first
    scan, with who, when, why and until kept."""

    def test_an_unknown_address_takes_an_exception_and_a_known_one_does_not(self):
        self.use()
        with self.assertRaisesRegex(ValueError, 'type address'):
            pqpolicy.grant(self.conn, 'host', '10.0.0.20', 'Debian 11 NAS', 'gabe')
        with self.assertRaisesRegex(ValueError, 'host nas is reached: grant the exception to it by name'):
            pqpolicy.grant(self.conn, 'address', '10.0.0.5', 'nas again', 'gabe')
        with self.assertRaisesRegex(ValueError, 'device sw is reached'):
            pqpolicy.grant(self.conn, 'address', '10.0.0.9', 'the switch', 'gabe')
        for bad in ('10.0.0.*', '10.0.0.0/24', 'two names'):
            with self.assertRaisesRegex(ValueError, 'no wildcard'):
                pqpolicy.grant(self.conn, 'address', bad, 'a range', 'gabe')
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.20', 22), ['-o', STRICT])
        ex = pqpolicy.grant(self.conn, 'address', '[10.0.0.20]', 'Debian 11 NAS, upgrade booked', 'gabe', days=7)
        self.assertEqual((ex['subject_type'], ex['subject']), ('address', '10.0.0.20'))
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.20', 22), ['-o', PREFER])
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.21', 22), ['-o', STRICT])
        self.assertEqual(pqpolicy.prefer_names(self.conn), ['10.0.0.20'])
        r, = [r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn)) if r['id'] == 'ssh-kex-exception:address:10.0.0.20']
        self.assertEqual(r['status'], 'classical-exception')
        self.assertIn('becomes the host', r['detail'])
        self.assertEqual(pqpolicy.revoke(self.conn, 'address', '10.0.0.20')['reason'], 'Debian 11 NAS, upgrade booked')

    def test_another_spelling_of_a_known_address_is_that_machine(self):
        """A DNS name in another case, an IPv6 address spelled otherwise: still the machine there, never an address of its own."""
        self.use()
        self.conn.execute("UPDATE hosts SET ssh_host = 'nas.lan' WHERE hostname = 'nas'")
        self.conn.execute("UPDATE hosts SET ssh_host = 'fd00:0::7' WHERE hostname = 'pc'")
        self.conn.execute("UPDATE network_devices SET address = '[FD00::9]'")
        for spelled, who in (('NAS.lan', 'host nas'), ('NAS.LAN', 'host nas'), ('fd00::7', 'host pc'), ('[FD00:0:0::7]', 'host pc'),
                             ('fd00:0::9', 'device sw')):
            with self.assertRaisesRegex(ValueError, f'{who} is reached: grant the exception to it by name'):
                pqpolicy.grant(self.conn, 'address', spelled, 'another spelling', 'gabe')
            self.assertEqual(pqpolicy.kex_args(None, spelled, 22), ['-o', STRICT], spelled)
        self.assertEqual(pqpolicy.exceptions(self.conn), [])
        pqpolicy.grant(self.conn, 'host', 'NAS.Lan', 'RHEL 8 until it is replaced', 'gabe')
        pqpolicy.grant(self.conn, 'host', 'pc', 'RHEL 8 too', 'gabe')
        for spelled in ('NAS.lan', 'nas.lan', 'fd00::7', 'FD00:0000::7'):
            self.assertEqual(pqpolicy.kex_args(None, spelled, 22), ['-o', PREFER], spelled)
        self.assertEqual(pqpolicy.kex_args(None, 'fd00::7', 2222), ['-o', STRICT], 'another port is another machine')
        ex = pqpolicy.grant(self.conn, 'address', 'FD00:0::20', 'not scanned yet', 'gabe')
        self.assertEqual(ex['subject'], 'fd00::20', 'stored in one spelling')
        self.assertEqual(pqpolicy.kex_args(None, '[fd00:0:0::20]', 22), ['-o', PREFER])
        self.assertEqual(pqpolicy.revoke(self.conn, 'address', 'fd00:0000::20')['subject'], 'fd00::20')

    def test_the_first_scan_makes_it_the_hosts(self):
        self.use()
        with FakeServer(b'SSH-2.0-OpenSSH_8.4\r\n' + kexinit_packet(CLASSICAL)) as srv:
            pqpolicy.note_refusal(REFUSAL.format(addr='127.0.0.1').replace('port 22', f'port {srv.port}'), '127.0.0.1', srv.port, self.conn)
            self.assertEqual([r['subject_type'] for r in pqpolicy.overview(self.conn)['unmatched']], ['address'])
            granted = pqpolicy.grant(self.conn, 'address', '127.0.0.1', 'Debian 11 NAS, upgrade booked', 'gabe', days=7)
            self.assertEqual(pqpolicy.kex_args(None, '127.0.0.1', srv.port), ['-o', PREFER])

            class Here(remote.Transport):          # a scan of this machine, as if over SSH to 127.0.0.1
                def argv(inner, script):
                    return ['/bin/sh', '-c', script]
            root = self.tmp / 'tree'
            root.mkdir()
            (root / 'f').write_text('x')
            t = Here(host='127.0.0.1', port=srv.port)
            self.addCleanup(t.close)
            result = scan_host(self.db, t, ScanOptions(roots=[str(root)], include_tmpfs=True), log=lambda _: None)
        name = result['host']
        moved = result['kex_exception_moved']
        self.assertEqual((moved['address'], moved['host'], moved['kept_own']), ('127.0.0.1', name, False))
        ex = pqpolicy.exception_of(self.conn, 'host', name)
        self.assertEqual({k: ex[k] for k in ('reason', 'granted_by', 'granted_at', 'expires_at')},
                         {k: granted[k] for k in ('reason', 'granted_by', 'granted_at', 'expires_at')})
        self.assertEqual([e['subject_type'] for e in pqpolicy.exceptions(self.conn)], ['host'])
        self.assertEqual(pqpolicy.moved_detail(moved)['granted_by'], 'gabe')
        self.assertEqual(pqpolicy.kex_args(None, '127.0.0.1', srv.port), ['-o', PREFER], 'still reached, now under the host')
        self.assertEqual(pqpolicy.subject_state(self.conn, 'host', name)['status'], 'exception')
        self.assertEqual(pqpolicy.overview(self.conn)['unmatched'], [])

    def test_the_step_check_says_to_grant_a_temporary_exception_first(self):
        said = []

        def check():
            said.clear()
            steps_pqssh._check(self.conn, None, {'name': 'old'}, {'mode': 'pq-only', 'state': 'present', 'rollback': '10'},
                               lambda lvl, t: said.append((lvl, t)))
            return [t for lvl, t in said if lvl == 'crit']
        self.assertEqual(check(), [], 'never probed: nothing to say')
        pqpolicy.record(self.conn, 'host', 'old', 22, '10.0.0.6', CLASSICAL, 'SSH-2.0-OpenSSH_8.7')
        crit, = check()
        self.assertIn('grant it a temporary exception first, and remove it once the step has run', crit)
        pqpolicy.grant(self.conn, 'host', 'old', 'until the ssh-pq-kex step has run', 'gabe', days=1)
        self.assertEqual(check(), [])
        pqpolicy.revoke(self.conn, 'host', 'old')
        pqpolicy.set_policy_mode(self.conn, 'prefer', 'gabe')
        self.assertEqual(check(), [])
        self.assertIn('grant a temporary exception first', pqpolicy.REMEDY)



class RetireTakesIt(Db):
    """upgrade-2: a retired host or a removed device takes its exception and probe rows with it; a later machine of that name is strict."""

    def test_a_retired_host_takes_its_exception_and_a_new_one_of_that_name_is_strict(self):
        self.use()
        pqpolicy.grant(self.conn, 'host', 'old', 'RHEL 8 until it is replaced', 'gabe')
        pqpolicy.record(self.conn, 'host', 'old', 22, '10.0.0.6', CLASSICAL)
        pqpolicy.record(self.conn, 'address', '10.0.0.6', 2222, '10.0.0.6', CLASSICAL)
        gone = retire.retire(self.conn, 'old')
        self.assertEqual({k: gone['kex_exception'][k] for k in ('reason', 'granted_by')}, {'reason': 'RHEL 8 until it is replaced', 'granted_by': 'gabe'})
        self.assertEqual(pqpolicy.exceptions(self.conn), [])
        self.assertEqual(pqpolicy.offers(self.conn, 'host', 'old') + pqpolicy.offers(self.conn, 'address', '10.0.0.6'), [])
        self.assertNotIn('old', pqpolicy.prefer_names(self.conn))
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json) VALUES ('old', '10.0.0.77', 22, 'scan', '{}')")
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.77', 22), ['-o', STRICT])
        self.assertEqual(pqpolicy.subject_state(self.conn, 'host', 'old')['status'], 'unknown')
        self.assertEqual(retire.retire(self.conn, 'pc').get('kex_exception'), None, 'nothing to say without one')

    def test_a_removed_device_takes_its_exception(self):
        self.use()
        pqpolicy.grant(self.conn, 'device', 'sw', 'RouterOS 7 has none', 'gabe')
        pqpolicy.record(self.conn, 'device', 'sw', 22, '10.0.0.9', CLASSICAL)
        res = netdevice.remove(self.conn, 'sw')
        self.assertEqual(res['kex_exception']['reason'], 'RouterOS 7 has none')
        self.assertEqual((pqpolicy.exceptions(self.conn), pqpolicy.offers(self.conn, 'device', 'sw')), ([], []))
        self.assertEqual(pqpolicy.shell_vars(self.conn), "SF_KEX_PREFER=''\n")

    def test_an_exception_left_from_before_is_marked(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'RHEL 8', 'gabe')
        self.conn.execute("DELETE FROM hosts WHERE hostname = 'old'")         # as a retire before this fix left it
        ex, = pqpolicy.exceptions(self.conn)
        self.assertTrue(ex['orphan'])

    def test_the_upgrade_ends_an_exception_left_from_before(self):
        """Migration 089 ends an exception whose host or device was retired or removed before they took it along, so a later machine of
        that name is strict; the row stays, expired, with who granted it and why. The others are untouched."""
        from storageforge_index import db as dbmod
        real = dbmod.MIGRATIONS
        old = self.tmp / 'migrations'
        shutil.copytree(real, old)
        (old / 'sqlite' / '089_remote_node_script.sql').unlink()
        d = dbmod.Database(f'sqlite:///{self.tmp}/up.db')
        c = d.connect()
        self.addCleanup(c.close)
        with mock.patch.object(dbmod, 'MIGRATIONS', old):
            d.migrate(c)
        c.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json) VALUES ('nas', '10.0.0.5', 22, 'scan', '{}')")
        c.execute("""INSERT INTO network_devices (name, platform, address, port, transport, username, legacy, created_by, created_at)
                     VALUES ('sw', 'routeros', '10.0.0.9', 22, 'default', 'admin', 1, 'test', 1)""")
        later = int(time.time()) + 86400
        for t, s, e in (('host', 'nas', None), ('host', 'Old', None), ('host', 'gone', later), ('host', 'ended', 1000),
                        ('device', 'sw', None), ('device', 'old-sw', None), ('address', '10.0.0.20', None)):
            c.execute("""INSERT INTO pq_exceptions (kind, subject_type, subject, reason, granted_by, granted_at, expires_at)
                         VALUES ('ssh-kex', :t, :s, 'RHEL 8', 'gabe', 1, :e)""", {'t': t, 's': s, 'e': e})
        self.assertEqual(d.migrate(c), ['089_remote_node_script.sql'])
        live = {(r['subject_type'], r['subject']) for r in pqpolicy.exceptions(c, include_expired=False)}
        self.assertEqual(live, {('host', 'nas'), ('device', 'sw'), ('address', '10.0.0.20')})
        ended = {r['subject']: r for r in pqpolicy.exceptions(c) if r['expired']}
        self.assertEqual(set(ended), {'Old', 'gone', 'ended', 'old-sw'})
        self.assertEqual(ended['ended']['expires_at'], 1000, 'one already over keeps its own end')
        self.assertEqual((ended['Old']['granted_by'], ended['Old']['reason']), ('gabe', 'RHEL 8'))
        c.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json) VALUES ('old', '10.0.0.77', 22, 'scan', '{}')")
        self.assertEqual(pqpolicy.decision_for(c, '10.0.0.77', port=22)['mode'], 'strict')
        self.assertIsNone(pqpolicy.exception_of(c, 'host', 'old'))
        self.assertFalse(any(r['orphan'] for r in pqpolicy.exceptions(c)))

    def test_a_removed_device_takes_the_exception_of_the_host_its_readings_made(self):
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json) VALUES ('sw', '10.0.0.9', 22, 'admin', '{}')")
        pqpolicy.grant(self.conn, 'host', 'sw', 'RouterOS 7 has none', 'gabe')
        res = netdevice.remove(self.conn, 'sw')
        self.assertEqual(res['kex_exception']['reason'], 'RouterOS 7 has none')
        self.assertEqual(pqpolicy.exceptions(self.conn), [])

    def test_a_removed_device_reports_its_own_exception_before_its_hosts(self):
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json) VALUES ('sw', '10.0.0.9', 22, 'admin', '{}')")
        pqpolicy.grant(self.conn, 'device', 'sw', 'the device itself', 'gabe')
        pqpolicy.grant(self.conn, 'host', 'sw', 'its readings host', 'gabe')
        res = netdevice.remove(self.conn, 'sw')
        self.assertEqual(res['kex_exception']['reason'], 'the device itself')
        self.assertEqual(pqpolicy.exceptions(self.conn), [])

    def test_every_table_naming_a_machine_by_subject_is_handled(self):
        tables = set()
        if self.db.dialect == 'postgres':
            cols = {}
            for table, col in self.conn.all("SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = current_schema()"):
                cols.setdefault(table, set()).add(col)
        else:
            cols = {t: {r[1] for r in self.conn.all(f"SELECT * FROM pragma_table_info('{t}')")}
                    for (t,) in self.conn.all("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")}
        for table, have in cols.items():
            if {'subject_type', 'subject'} <= have:
                tables.add(table)
        self.assertEqual(tables, {t for t, _ in retire.SUBJECT_TABLES}, 'a new table names a machine by subject: retire and netdevice.remove must handle it')



class Routes(Base):
    """web-3, ssh-13, web-4: Check all in the background, one at a time; each subject shown only to those who may see it."""

    def setUp(self):
        super().setUp()
        pqpolicy.forget_local()
        self.addCleanup(pqpolicy.forget_local)
        self.addCleanup(pqpolicy.bind, None)
        self.conn.execute("""INSERT INTO network_devices (name, platform, address, port, transport, username, legacy, created_by, created_at)
                             VALUES ('core_sw', 'routeros', '10.0.0.9', 2222, 'default', 'admin', 0, 'test', 1)""")
        pqpolicy.record(self.conn, 'device', 'core_sw', 2222, '10.0.0.9', CLASSICAL, 'SSH-2.0-ROSSSH secret-banner')
        pqpolicy.record(self.conn, 'host', 'nas', 22, 'nas', PQ, 'SSH-2.0-OpenSSH_10.0')
        pqpolicy.record(self.conn, 'address', '10.0.0.50', 22, '10.0.0.50', CLASSICAL)
        pqpolicy.grant(self.conn, 'device', 'core_sw', 'RouterOS 7 has none', 'gabe')
        # a real probe from a Check all these tests start finds nothing listening, at once
        self.conn.execute("UPDATE hosts SET ssh_host = '127.0.0.1', ssh_port = :p WHERE hostname = 'nas'", {'p': free_port()})

    def audits(self, action):
        return [(r[0], json.loads(r[1])) for r in self.conn.all('SELECT outcome, detail_json FROM audit_log WHERE action = :a ORDER BY audit_id', {'a': action})]

    def wait_done(self):
        for _ in range(200):
            p = self.client.get('/api/crypto/ssh').get_json()['probe_all']
            if p and not p['running']:
                return p
            time.sleep(0.05)
        self.fail('Check all did not end')

    def test_check_all_returns_at_once_and_runs_one_at_a_time(self):
        go, seen = threading.Event(), []

        def held(connect, targets, pool, deadline, state):
            seen.append((list(targets), pool))
            go.wait(10)
            state.update(done=len(targets), errors=0, skipped=0)
            return state
        with mock.patch.object(pqpolicy, 'probe_many', held), mock.patch.object(routes_pq, 'MAX_PROBE_ALL', 1):
            started = time.monotonic()
            r = self.client.post('/api/crypto/ssh/probe', json={'all': True})
            self.assertLess(time.monotonic() - started, 2)
            self.assertEqual(r.status_code, 202)
            self.assertEqual({k: r.get_json()['probe_all'][k] for k in ('running', 'count', 'total', 'truncated')},
                             {'running': True, 'count': 1, 'total': 2, 'truncated': 1})
            again = self.client.post('/api/crypto/ssh/probe', json={'all': True})
            self.assertEqual((again.status_code, again.headers.get('Retry-After')), (409, '30'))
            self.assertTrue(self.client.get('/api/crypto/ssh').get_json()['probe_all']['running'])
            go.set()
            p = self.wait_done()
        self.assertEqual((seen[0][0], seen[0][1]), ([('host', 'nas')], routes_pq.PROBE_ALL_POOL))
        self.assertEqual((p['done'], p['truncated']), (1, 1))
        outcome, detail = self.audits('crypto.ssh_kex.probe')[-1]
        self.assertEqual((outcome, detail['count'], detail['truncated'], detail['done']), ('ok', 1, 1, 1))
        with mock.patch.object(pqpolicy, 'probe_many', lambda c, t, p, d, state: state):
            self.assertEqual(self.client.post('/api/crypto/ssh/probe', json={'all': True}).status_code, 202, 'the next one may start')
            self.wait_done()

    def test_a_check_all_that_fails_is_still_audited_and_lets_the_next_one_run(self):
        def broken(*a, **k):
            raise OSError('no threads left')
        with mock.patch.object(pqpolicy, 'probe_many', broken):
            self.assertEqual(self.client.post('/api/crypto/ssh/probe', json={'all': True}).status_code, 202)
            p = self.wait_done()
        self.assertEqual(p['error'], 'no threads left')
        self.assertEqual(self.audits('crypto.ssh_kex.probe')[-1][0], 'failed')
        with mock.patch.object(pqpolicy, 'probe_many', lambda c, t, p, d, state: state):
            self.assertEqual(self.client.post('/api/crypto/ssh/probe', json={'all': True}).status_code, 202)
            self.wait_done()

    def test_the_pool_probes_for_real_and_keeps_to_its_deadline(self):
        self.conn.execute("UPDATE network_devices SET address = '127.0.0.1', port = :p", {'p': free_port()})
        state = pqpolicy.probe_many(self.db.connect, [('host', 'nas'), ('device', 'core_sw')], pool=2, deadline=30)
        self.assertEqual((state['done'], state['errors'], state['skipped']), (2, 2, 0))
        state = pqpolicy.probe_many(self.db.connect, [('host', 'nas')], deadline=0)
        self.assertEqual((state['done'], state['skipped']), (0, 1))

    def test_one_probe_keeps_to_one_timeout(self):
        """A server that accepts and then sends its banner a byte at a time costs the timeout, not twice it."""
        with FakeServer(b'SSH-2.0-', hold=1.2) as srv:
            started = time.monotonic()
            got = pqpolicy.probe('127.0.0.1', srv.port, timeout=0.6)
            self.assertLess(time.monotonic() - started, 1.0)
        self.assertIn('timed out', got['error'])

    def test_a_security_viewer_sees_no_host_or_device_their_role_cannot(self):
        users.save_role(self.conn, 'auditor', 'security readings only', ['security.view'], 'test', True)
        users.create(self.conn, 'audit1', PW, 'auditor')
        self.login('audit1')
        self.assertEqual(self.client.get('/api/crypto/ssh/device/core_sw').status_code, 403)
        self.assertEqual(self.client.get('/api/crypto/ssh/host/nas').status_code, 403)
        o = self.client.get('/api/crypto/ssh').get_json()
        self.assertEqual((o['subjects'], o['exceptions'], o['unmatched']), ([], [], []))
        self.assertNotIn('secret-banner', json.dumps(o))
        self.assertNotIn('10.0.0.9', json.dumps(o))
        self.assertEqual(o['policy'], 'strict', 'the policy itself is still theirs to read')
        users.save_role(self.conn, 'auditor', 'and hosts', ['security.view', 'hosts.view'], 'test', False)
        o = self.client.get('/api/crypto/ssh').get_json()
        self.assertEqual([x['subject'] for x in o['subjects']], ['nas'])
        self.assertEqual((o['exceptions'], o['unmatched']), ([], []))
        self.login('admin1')
        o = self.client.get('/api/crypto/ssh').get_json()
        self.assertEqual(sorted(x['subject'] for x in o['subjects']), ['core_sw', 'nas'])
        self.assertEqual([x['subject'] for x in o['unmatched']], ['10.0.0.50'])

    def test_check_now_reaches_only_a_known_host_or_device(self):
        """The address type is for an exception only: Check now never opens a connection to an address a caller names."""
        users.save_role(self.conn, 'scanner', 'scans only', ['scans.run'], 'test', True)
        users.create(self.conn, 'scan1', PW, 'scanner')
        self.login('scan1')

        def never(*a, **k):
            raise AssertionError('no connection may be opened')
        with mock.patch.object(pqpolicy, 'probe', never):
            for subject in ('127.0.0.1', 'example.invalid', '10.0.0.50'):
                r = self.client.post('/api/crypto/ssh/probe', json={'type': 'address', 'subject': subject})
                self.assertEqual(r.status_code, 400, (subject, r.get_json()))
            with self.assertRaisesRegex(ValueError, 'host or device'):
                pqpolicy.probe_subject(self.conn, 'address', '127.0.0.1')
        self.assertEqual([x['subject'] for x in pqpolicy.offers(self.conn) if x['subject_type'] == 'address'], ['10.0.0.50'])
        self.assertEqual(self.audits('crypto.ssh_kex.probe'), [])

    def test_removing_a_device_audits_the_exception_that_went(self):
        r = self.client.delete('/api/devices/core_sw')
        if r.get_json().get('reauth'):
            with self.client.session_transaction() as sess:
                sess['auth_at'] = time.time()
            r = self.client.delete('/api/devices/core_sw')
        self.assertEqual(r.status_code, 200, r.get_json())
        _, detail = self.audits('device.remove')[-1]
        self.assertEqual(detail['kex_exception']['reason'], 'RouterOS 7 has none')



class RefusalsExplained(Db):
    """ssh-4: deploys, raw runs, agent requests and TrueNAS runs say what to do about a key exchange refusal, and record the offer."""

    def test_a_deploy_failure_explains_the_refusal_and_records_the_offer(self):
        from storageforge_index import deploy
        said = 'storageforge-run: starting\n' + REFUSAL.format(addr='10.0.0.6') + '\n'
        text = deploy.ssh_failure(said, '10.0.0.6', 22, 'old')
        self.assertIn('10.0.0.6 offers no post-quantum key exchange', text)
        self.assertIn('grant an exception for it', text)
        self.assertNotIn('unreachable', text)
        row, = pqpolicy.offers(self.conn, 'host', 'old')
        self.assertEqual((row['source'], row['offered'][0]), ('ssh', 'curve25519-sha256'))
        # the other reasons still read ssh's last lines
        self.assertIn('different key', deploy.ssh_failure('lots of output\nHost key verification failed.\n', '10.0.0.6', 22, 'old'))
        self.assertIn('unreachable', deploy.ssh_failure('ssh: connect to host 10.0.0.6 port 22: No route to host\n', '10.0.0.6', 22, 'old'))

    def test_a_refusal_from_a_script_on_the_host_is_not_this_hosts_offer(self):
        from storageforge_index import deploy
        text = deploy.ssh_failure('copying to the backup host\n' + REFUSAL.format(addr='10.0.0.7'), '10.0.0.6', 22, 'old')
        self.assertIn('10.0.0.7 offers no post-quantum key exchange', text)
        self.assertEqual(pqpolicy.offers(self.conn, 'host', 'old'), [])

    def test_an_agent_request_keeps_the_sentence(self):
        from storageforge_index import sfagent
        self.conn.execute("UPDATE hosts SET machine_id = 'abc' WHERE hostname = 'old'")
        with mock.patch.object(sfagent, '_send', return_value=(255, b'', REFUSAL.format(addr='10.0.0.6').encode())), \
                mock.patch.object(sfagent, 'Vault'), mock.patch.object(sfagent, '_pq_signer', return_value=(None, None)), \
                mock.patch.object(sfagent, '_signer'), mock.patch.object(sfagent, 'request', return_value=b''):
            with self.assertRaises(sfagent.AgentError) as cm:
                sfagent.call(self.db, 'old', 'status')
        self.assertIn('old: status got no answer (SSH refused: 10.0.0.6 offers no post-quantum key exchange', str(cm.exception))
        self.assertNotIn('unreachable', str(cm.exception))
        self.assertEqual(len(pqpolicy.offers(self.conn, 'host', 'old')), 1)

    def test_a_truenas_run_says_it_as_a_conflict(self):
        from storageforge_index import runner, steps_truenas, vault
        self.use()
        (self.bin / 'refuse').write_text(REFUSAL.format(addr='10.0.0.6') + '\n')
        b = mock.Mock(user='root', port=22, key_id=1)
        with mock.patch.object(vault, 'Vault') as v, mock.patch.object(runner, 'ephemeral_agent'):
            v.return_value.unlock.return_value.__enter__.return_value.resolve.return_value = b
            with steps_truenas.session(self.db, self.conn, 'old') as (send, _):
                rc, out = send('true')
        self.assertEqual(rc, 255)
        self.assertIn('  conflict  10.0.0.6 offers no post-quantum key exchange', out)
        self.assertEqual(len(pqpolicy.offers(self.conn, 'host', 'old')), 1)


class NoHop(Db):
    """ssh-8, downgrade-11: no operator option adds a ProxyJump or ProxyCommand hop, whose ssh would not carry the key exchange, and a
    connection that reads ~/.ssh/config turns off the hops a config there adds. Checked against what the real ssh makes of the options."""

    FORMS = ['ProxyJump=bastion', 'proxyjump bastion', ' ProxyJump = bastion', '"ProxyJump" bastion', 'Proxy"Jump" bastion',
             '=ProxyJump bastion', 'ProxyJump\tbastion', 'PROXYCOMMAND=nc %h %p', 'ProxyCommand nc %h %p', 'ProxyJump=a@b:2,c',
             '\nProxyJump x@y', '\rProxyCommand nc', '\r\n ProxyJump x', '\t=ProxyJump x', 'ProxyJump\nx']
    FINE = ['ProxyUseFdpass=no', 'Port=2', 'User=proxyjump', 'StrictHostKeyChecking=accept-new', 'SetEnv X=ProxyJump']

    def setUp(self):
        super().setUp()
        self.ssh = shutil.which('ssh', path='/usr/bin:/bin')
        if not self.ssh:
            self.skipTest('no ssh')

    def hop_of(self, argv: list[str], config: str = '/dev/null') -> dict:
        """What the real ssh resolves proxyjump and proxycommand to for argv's options (up to the target), reading config as its
        user config."""
        words = argv[1:argv.index('--')]
        got = subprocess.run([self.ssh, '-G', '-F', config, *words, 'target'], capture_output=True, text=True, timeout=10)
        return {k: v for k, _, v in (line.partition(' ') for line in got.stdout.splitlines()) if k in ('proxyjump', 'proxycommand')}

    def test_every_form_ssh_reads_as_a_hop_is_refused(self):
        for opt in self.FORMS:
            with self.subTest(opt=opt):
                self.assertTrue(self.hop_of(['ssh', '-o', opt, '--']), f'ssh reads {opt!r} as a hop')
                self.assertIn('classical key exchange outside the post-quantum policy', remote.hop_refused(opt))
        for opt in self.FINE:
            with self.subTest(opt=opt):
                self.assertFalse(self.hop_of(['ssh', '-o', opt, '--']))
                self.assertIsNone(remote.hop_refused(opt))

    def test_a_transport_refuses_before_starting_anything(self):
        log = self.use()
        t = remote.Transport(host='10.0.0.6', extra_opts=['StrictHostKeyChecking=no', 'ProxyJump=bastion'], kex=['-o', STRICT])
        self.addCleanup(t.close)
        with self.assertRaisesRegex(remote.RemoteError, 'ProxyJump is refused'):
            t.run('true')
        self.assertEqual(calls(log), [])

    def test_the_cli_and_the_overlay_commands_refuse_it(self):
        import argparse
        import contextlib
        import io
        from storageforge_index import cli, overlaykeys
        for argv in (['scan', '--host', 'h', '--key', 'k', '--ssh-option', 'proxycommand nc %h %p'],
                     ['vault', 'send-secret', 's', '--host', 'h', '--ssh-option', 'ProxyJump=bastion']):
            err = io.StringIO()
            with self.subTest(argv=argv), contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
                cli.build_parser().parse_args(argv)
            self.assertEqual(cm.exception.code, 2)
            self.assertIn('is refused in an ssh option', err.getvalue())
        args = argparse.Namespace(host='10.0.0.6', user='root', ssh_option=['ProxyJump bastion'], key=None)
        with self.assertRaisesRegex(overlaykeys.KeyError_, 'ProxyJump is refused'):
            overlaykeys._ssh(self.conn, args)

    def test_a_hop_in_the_users_ssh_config_is_turned_off(self):
        import argparse
        from storageforge_index import overlaykeys
        config = self.tmp / 'config'
        for line in ('ProxyJump bastion', 'ProxyCommand nc %h %p'):
            config.write_text(f'Host *\n  {line}\n')
            with self.subTest(line=line):
                self.assertTrue(self.hop_of(['ssh', '--'], str(config)), 'the config adds a hop')
                t = remote.Transport(host='10.0.0.6', user='scan', kex=['-o', STRICT])
                self.addCleanup(t.close)
                self.assertEqual(self.hop_of(t.argv('true'), str(config)), {})
                args = argparse.Namespace(host='10.0.0.6', user='root', ssh_option=['ServerAliveInterval=5'], key=None)
                self.assertEqual(self.hop_of(overlaykeys._ssh(self.conn, args), str(config)), {})
        # an isolated connection reads no user config at all, and is left as it was
        t = remote.Transport(host='10.0.0.6', isolated=True, kex=['-o', STRICT])
        self.addCleanup(t.close)
        self.assertNotIn('ProxyJump=none', t.argv('true'))


class TunnelKex(unittest.TestCase):
    """downgrade-3, ssh-2, upgrade-3: the tunnel's sshd, as the container ships it and on a real sshd, takes post-quantum key exchange
    only. test_remote_nodes.Lockdown starts it; its tests are not run again here."""
    from test_remote_nodes import Lockdown as _L
    ME, setUp, free, serve, write_auth, ssh = _L.ME, _L.setUp, staticmethod(_L.free), _L.serve, _L.write_auth, _L.ssh
    del _L

    def test_the_shipped_list_is_the_policys(self):
        from test_remote_nodes import CONFIG
        lines = [ln.split()[1] for ln in CONFIG.read_text().splitlines() if ln.split()[:1] == ['KexAlgorithms']]
        self.assertEqual(lines, [','.join(pqpolicy.PQ_KEX)])
        got = subprocess.run([shutil.which('sshd'), '-T', '-f', str(self.tmp / 'cfg')], capture_output=True, text=True)
        self.assertIn(f'kexalgorithms {",".join(pqpolicy.PQ_KEX)}\n', got.stdout.lower(), got.stderr)

    def tunnel(self, kex: str) -> subprocess.CompletedProcess:
        """A reverse tunnel offering only kex, as a node's ssh would; it is stopped once it is up, or when it ends."""
        p = subprocess.Popen(self.ssh('-o', f'KexAlgorithms={kex}', '-v', '-N', '-T', '-R', f'{self.ME}:{self.listen}:127.0.0.1:{self.backend.getsockname()[1]}'),
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 8
        up = False
        while time.monotonic() < deadline and p.poll() is None and not up:
            try:
                with socket.create_connection((self.ME, self.listen), 0.3) as c:
                    up = c.recv(8).startswith(b'SSH-')
            except OSError:
                time.sleep(0.1)
        p.terminate()
        _, err = p.communicate(timeout=10)
        return up, err

    def test_a_classical_node_is_refused_and_a_post_quantum_one_is_let_in(self):
        for kex in ('curve25519-sha256', 'ecdh-sha2-nistp256', 'diffie-hellman-group14-sha256'):
            with self.subTest(kex=kex):
                up, err = self.tunnel(kex)
                self.assertFalse(up)
                self.assertIn('no matching key exchange method found', err)
        mine = set(subprocess.run(['ssh', '-Q', 'kex'], capture_output=True, text=True).stdout.split())
        for kex in [k for k in pqpolicy.PQ_KEX if k in mine] + [f'curve25519-sha256,{pqpolicy.PQ_KEX[1]}']:
            with self.subTest(kex=kex):
                up, err = self.tunnel(kex)
                self.assertTrue(up, err[-600:])
                self.assertRegex(err, r'kex: algorithm: (mlkem|sntrup)')


class OldRemoteNodes(Db):
    """downgrade-3, upgrade-3: a node installed before the tunnel took post-quantum key exchange only is listed to reinstall, on the
    remote nodes page, in `remote list` and in the crypto inventory; one installed now is not."""

    def setUp(self):
        super().setUp()
        now = int(time.time())
        for name, version, adopted in (('cabin', None, now - 86400), ('barn', 2, now - 86400), ('shed', None, None)):
            self.conn.execute("""INSERT INTO remote_nodes (name, public_key, created_at, created_by, expires_at, adopted_at, script_version)
                                 VALUES (:n, 'ssh-ed25519 AAAA', :t, 'gabe', :e, :a, :v)""",
                              {'n': name, 't': now - 90000, 'e': now - 3600, 'a': adopted, 'v': version})

    def test_the_page_and_the_cli_list_it(self):
        import contextlib
        import io
        from storageforge_index import cli, remotes
        with mock.patch.object(remotes, 'online', side_effect=lambda addr: addr == remotes.address(2)), \
                mock.patch.object(remotes, '_keys_dir', return_value=None):
            nodes = {n['name']: n for n in remotes.overview(self.conn)['nodes']}
            self.assertIn('Reinstall the remote node: its OpenSSH needs post-quantum key exchange (9.0+)', nodes['cabin']['reinstall'])
            self.assertIn('its tunnel is down', nodes['cabin']['reinstall'])
            self.assertIsNone(nodes['barn']['reinstall'], 'installed with the post-quantum script')
            self.assertIsNone(nodes['shed']['reinstall'], 'an invitation that expired unused is no node to reinstall')
            out = io.StringIO()
            with contextlib.redirect_stdout(out), mock.patch.object(cli, 'open_db', return_value=(self.db, self.conn)):
                cli.main(['remote', 'list'])
        lines = dict(line.split('\t', 1) for line in out.getvalue().splitlines())
        self.assertTrue(lines['cabin'].endswith('\t' + remotes.REINSTALL))
        self.assertNotIn('reinstall', lines['barn'])

    def test_the_inventory_lists_it(self):
        inv = {r['id']: r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn))}
        self.assertEqual(inv['remote-tunnel']['status'], 'hybrid')
        self.assertIn('takes post-quantum key exchange only', inv['remote-tunnel']['detail'])
        self.assertNotIn('remote node(s)', inv['remote-tunnel']['detail'], 'the nodes are counted by their own rows, which the web filters')
        self.assertEqual(inv['remote-tunnel:cabin']['status'], 'needs-action')
        self.assertIn('reinstall the remote node', inv['remote-tunnel:cabin']['action'].lower())
        self.assertNotIn('remote-tunnel:barn', inv)

    def test_a_node_added_now_has_the_new_script(self):
        from storageforge_index import remotes
        self.conn.execute('DELETE FROM remote_nodes')
        with mock.patch.object(remotes, 'Vault') as v, mock.patch.object(remotes, 'host_key_line', return_value='ssh-ed25519 AAAA t'), \
                mock.patch.object(remotes, 'install_script', return_value='#!'), mock.patch.object(remotes, 'AuditLog'), \
                mock.patch.object(remotes, 'sync'), mock.patch.object(remotes.deploy, 'ensure_keys', return_value=('a', 'b')), \
                mock.patch.object(remotes.deploy, 'ensure_pq_key', return_value='c'):
            v.return_value.unlock.return_value.__enter__.return_value.list_keys.return_value = [{'name': remotes.SCAN_KEY}]
            remotes.add(self.db, self.conn, 'cabin', 'forge.example.com:2222', 'gabe')
        self.assertEqual(self.conn.scalar('SELECT script_version FROM remote_nodes'), remotes.SCRIPT_VERSION)


class StartWarning(Db):
    """upgrade-6: `serve` says once, at start, that a controller whose OpenSSH has no post-quantum key exchange reaches nothing under
    the strict policy."""

    def serve_says(self) -> str:
        import contextlib
        import io
        import sys
        from storageforge_index import server

        class Stop(Exception):
            pass
        err = io.StringIO()
        with contextlib.redirect_stderr(err), mock.patch.object(server.reset, 'hold_server_lock'), \
                mock.patch.dict(sys.modules, {'waitress': mock.Mock()}), \
                mock.patch('storageforge_index.enclave_vm.from_env', side_effect=Stop):
            with self.assertRaises(Stop):
                server.serve(self.db, '127.0.0.1', 0, None)
        return err.getvalue()

    def test_an_old_openssh_is_one_clear_warning_under_strict_only(self):
        from test_wave_pqssh import OPENSSH_80
        self.use(OPENSSH_80, 'OpenSSH_8.0p1')
        said = self.serve_says()
        self.assertEqual(said.count("warning: this controller's OpenSSH offers no post-quantum key exchange"), 1, said)
        self.assertIn('refuses every SSH connection, to every host: the controller needs OpenSSH 9.0 or later', said)
        pqpolicy.set_policy_mode(self.conn, 'prefer', 'gabe')
        self.assertNotIn('post-quantum', self.serve_says())
        self.assertIsNone(pqpolicy.start_warning(self.conn))

    def test_a_current_openssh_and_one_that_could_not_be_asked(self):
        self.use()
        self.assertIsNone(pqpolicy.start_warning(self.conn))
        self.assertNotIn('post-quantum', self.serve_says())
        pqpolicy.forget_local()
        with mock.patch.dict(os.environ, {'PATH': str(self.tmp / 'nowhere')}):
            self.assertIn('could not run `ssh -Q kex`', pqpolicy.start_warning(self.conn))


if __name__ == '__main__':
    unittest.main()
