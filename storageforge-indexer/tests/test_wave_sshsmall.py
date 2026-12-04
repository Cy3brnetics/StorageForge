"""The smaller SSH key exchange findings of the second post-quantum fix round (sshsmall, 2026-12-03).

What must hold: a key exchange refusal is charged to the deploy host only when it came from the deploy connection's own key exchange;
one address has one form, in what a host-run script compares and in what an exception may be granted to; `days` is a whole number or a
400; Check all says it has ended only once its audit entry is written and the next one is accepted; and the web shows a host or a device,
in the policy routes and in the crypto inventory, only to an account that may see that host or device."""
import contextlib
import os
import unittest
from unittest import mock

from storageforge_index import deploy, pqpolicy, vault
from test_wave_pqssh import REFUSAL, Db

SECRET = b'correct horse battery staple, but longer than 32'
vault.KDF_DEFAULTS = {'time_cost': 1, 'memory_kib': 8192, 'lanes': 1}   # fast Argon2id for tests


def private_pem() -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    return ed25519.Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                               serialization.NoEncryption())


class DeployRefusal(Db):
    """pm-sshseam-3: a refusal is recorded on the deploy host only when it is the deploy ssh's own: the first thing said, on the host's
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

    def test_raw_takes_the_same_guard(self):
        def raw_says(err):
            with self.ssh_says(err=err), deploy.raw(self.db, 'nas', 'true', kind='clone') as p:
                p.stdout.read()
            return self.conn.scalar("SELECT output FROM deploy_runs WHERE kind = 'clone' ORDER BY run_id DESC LIMIT 1")
        said = raw_says('tar: reading /srv\n' + REFUSAL.format(addr='192.168.7.20') + '\n')
        self.assertIn('SSH refused: 192.168.7.20 offers', said)
        self.assertEqual(pqpolicy.offers(self.conn, 'host', 'nas'), [])
        said = raw_says(REFUSAL.format(addr='10.0.0.5') + '\n')
        self.assertIn('SSH refused: nas.lan offers', said)
        self.assertEqual(len(pqpolicy.offers(self.conn, 'host', 'nas')), 1)


if __name__ == '__main__':
    unittest.main()
