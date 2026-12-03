"""The post-quantum fix round for the controller's SSH key exchange decision (fixsshpolicy, 2026-12-03).

What must hold: an exception covers the one machine it was granted to, matched by address and port, and a destination several machines
share is widened only when every one of them has an exception; a host never scanned can be given an exception by its address, and it
becomes the host's at its first scan; the state a page shows comes from the port StorageForge uses; a failed `ssh -Q kex` is asked
again; Check all runs in the background, one at a time; a retired host or removed device takes its exception with it; the routes show
each subject only to those who may see it; no operator option adds a hop outside the policy; the tunnel sshd is post-quantum only."""
import os
import shutil
import time
import unittest
from unittest import mock

from storageforge_index import pqpolicy, security, steps_pqssh
from test_wave_pqssh import OPENSSH_10, STRICT, Db, FakeServer, calls, kexinit_packet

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


if __name__ == '__main__':
    unittest.main()
