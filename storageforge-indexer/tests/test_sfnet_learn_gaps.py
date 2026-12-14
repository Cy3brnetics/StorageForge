"""The gaps phase 9 left in the learning relay, closed: the count of ways in of a pair with both ends behind NAT (the lockdown's
safety), the controller's link and the members' probes upgraded in place, the clock-free slot rule and the direct retries of a
learning pair, and the path drill of a learning pair. The learning relay itself is test_learnfwd and test_sfnet_learn."""
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
from storageforge_index import alerts, lockdown, ringpath as rp, sfcontroller, sfnet, sfnetwork, users, vault
from test_ringpath import NET, member, net

PW = 'correct horse battery staple 9'
VAULT_SECRET = 'v' * 48
NOW = 1_800_000_000
LINK = sfcontroller.NAME


def relaying(n: dict) -> dict:
    return {**n, 'relay': {'measure': True}}


class WaysOfABothNatPair(unittest.TestCase):
    """lockdown.ways() and proven(): a pair with both ends behind NAT has no direct way in, so its ways are its relays alone."""

    def test_a_both_nat_pair_with_no_relay_has_no_way_in(self):
        n = net(member(LINK, 1, endpoint=None), member('pi', 3, endpoint='198.51.100.7', nat=True))
        self.assertFalse(lockdown.direct_way(n, 'pi'))
        self.assertEqual(lockdown.ways(n, 'pi'), 0, 'the link has no endpoint and pi only one STUN found: neither can call the other')
        self.assertEqual(lockdown.proven(n, 'pi'), 0)
        self.assertEqual(lockdown.ways(relaying(n), 'pi'), 0, 'relaying, but with no relay member: still none')

    def test_two_stun_endpoints_are_no_direct_way_either(self):
        n = net(member(LINK, 1, endpoint='203.0.113.9', nat=True), member('pi', 3, endpoint='198.51.100.7', nat=True))
        self.assertEqual(lockdown.ways(n, 'pi'), 0)

    def test_a_both_nat_pair_counts_its_relays_and_nothing_more(self):
        n = relaying(net(member(LINK, 1, endpoint=None), member('pi', 3, endpoint='198.51.100.7', nat=True),
                         member('relay1', 4, relay=True, domain='office'), member('relay2', 5, endpoint='203.0.113.12', relay=True, domain='dc2')))
        self.assertEqual(lockdown.ways(n, 'pi'), 2, 'two relays in two domains, and no direct way')
        self.assertEqual(lockdown.ways(n, 'pi', {sfnet.pair_key(LINK, 'pi')}), 2, 'relayed or not, the same two')
        allocs = [{'pair': sfnet.pair_key(LINK, 'pi'), 'relay': 'relay1', 'port': 44000, 'caller': LINK, 'callee': 'pi', 'gen': 1, 'learn': True}]
        self.assertEqual(lockdown.proven({**n, 'allocations': allocs}, 'pi'), 1, 'one relay in place, and no direct path to prove')
        self.assertEqual(lockdown.proven(n, 'pi'), 0)

    def test_one_end_that_can_be_called_keeps_the_direct_way(self):
        for name, ctl, host in (('the controller at a fixed endpoint', member(LINK, 1), member('pi', 3, endpoint='198.51.100.7', nat=True)),
                                ('the host at a fixed endpoint', member(LINK, 1, endpoint=None), member('nas', 2)),
                                ('the host behind NAT with a forwarded port', member(LINK, 1, endpoint=None),
                                 member('pi', 3, endpoint='198.51.100.7', nat=True, forwarded=True))):
            n = net(ctl, host)
            self.assertTrue(lockdown.direct_way(n, host['host']), name)
            self.assertEqual(lockdown.ways(n, host['host']), 1, name)
            self.assertEqual(lockdown.ways(n, host['host'], {sfnet.pair_key(LINK, host['host'])}), 0, f'{name}, relayed now')

    def test_the_count_agrees_with_what_choose_calls_a_learning_pair(self):
        ring = rp.sfnet_ring(NET, LINK)
        for host in ('nas', 'pi'):
            self.assertEqual(lockdown.direct_way(NET, host), not rp.learns(ring, ring['nodes'][LINK], ring['nodes'][host]), host)


class GuardOfABothNatPair(unittest.TestCase):
    """The dependency guard on a locked host whose pair with the controller has both ends behind NAT: with one relay and a single
    path acknowledged, taking the relay role away leaves it no way in at all, and is refused. Before, the guard counted a direct
    way that does not exist and let it through (two ways down to one, which one acknowledged path allows)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        users.create(self.conn, 'admin', PW, 'admin')
        for name in ('nas', 'pi', 'relay1'):
            self.conn.execute(f"INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json, last_scanned_at) VALUES (:h, :h, 22, 'scan', '{{}}', {self.db.ts(':t')})",
                              {'h': name, 't': 1600000000})
        alerts.set_setting(self.conn, 'sfnet', json.loads(json.dumps(NET)), 'test')
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': VAULT_SECRET})
        env.start()
        self.addCleanup(env.stop)
        vault.Vault(self.db, self.conn, VAULT_SECRET.encode()).init()
        sfnetwork.set_measure(self.conn, True, 'gabe')
        self.conn.execute("UPDATE hosts SET require_sfnet = 1 WHERE hostname = 'pi'")
        lockdown.acknowledge(self.conn, 'pi', 'single_path', lockdown.ACKS['single_path'].format(host='pi'), 'gabe')

    def test_the_last_relay_of_a_both_nat_pair_is_not_taken_away(self):
        n = sfnetwork.load(self.conn)
        self.assertEqual(lockdown.ways(n, 'pi'), 1, 'relay1 alone: one way in')
        with self.assertRaises(sfnet.NetworkError) as cm:
            sfnetwork.set_relay(self.conn, 'relay1', 'gabe', relay=False)
        self.assertIn('pi would have 0 ways in', str(cm.exception))
        self.assertTrue(sfnet.member(sfnetwork.load(self.conn), 'relay1')['relay'], 'the relay role is still there')

    def test_a_host_with_a_direct_way_may_still_lose_its_relay_with_one_path_acknowledged(self):
        self.conn.execute("UPDATE hosts SET require_sfnet = 0 WHERE hostname = 'pi'")
        self.conn.execute("UPDATE hosts SET require_sfnet = 1 WHERE hostname = 'nas'")
        lockdown.acknowledge(self.conn, 'nas', 'single_path', lockdown.ACKS['single_path'].format(host='nas'), 'gabe')
        self.assertEqual(lockdown.ways(sfnetwork.load(self.conn), 'nas'), 2)
        sfnetwork.set_relay(self.conn, 'relay1', 'gabe', relay=False)
        self.assertEqual(lockdown.ways(sfnetwork.load(self.conn), 'nas'), 1, 'nas has a fixed endpoint: its direct way stays')


class LinkUpgradesInPlace(unittest.TestCase):
    """The controller's link takes a new program put in place of its own file while it runs: the same process runs the new one, with
    the probe it carries. Without WireGuard here, the link only reports, which is all this needs to see which program runs."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        for sub in ('want', 'state', 'keys', 'bin'):
            (self.d / sub).mkdir()
        # a wg that is not there: the link reports and does nothing, every pass
        self.prog = self.d / 'storageforge-sfnet-link'
        self.put(sfcontroller.LINK)
        env = {**os.environ, 'SF_WG_WANT': str(self.d / 'want'), 'SF_WG_STATE': str(self.d / 'state'), 'SF_WG_DIR': str(self.d / 'keys'),
               'SF_WG_EVERY': '1', 'PATH': f'{self.d / "bin"}:/usr/bin:/bin'}
        self.p = subprocess.Popen(['bash', str(self.prog), 'run'], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: self.p.stderr.close())
        self.addCleanup(self.stop)

    def stop(self):
        if self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(10)
            except subprocess.TimeoutExpired:
                self.p.kill()

    def put(self, text: str, mode: int = 0o755):
        part = self.d / 'link.part'
        part.write_text(text)
        part.chmod(mode)
        os.replace(part, self.prog)

    def version(self) -> str | None:
        try:
            lines = (self.d / 'state' / 'sf0.state').read_text().splitlines()
        except OSError:
            return None
        return next((x[2:] for x in lines if x.startswith('v\t')), None)

    def wait(self, want: str, within: float = 15) -> bool:
        until = time.monotonic() + within
        while time.monotonic() < until:
            if self.version() == want:
                return True
            time.sleep(0.2)
        return False

    def test_a_new_program_in_place_runs_in_the_same_process(self):
        self.assertTrue(self.wait(str(sfcontroller.LINK_VERSION)), 'the link reports its version')
        self.assertEqual(sfcontroller.LINK_VERSION, 5)
        self.put(sfcontroller.LINK.replace(f'VERSION={sfcontroller.LINK_VERSION}\n', 'VERSION=97\n', 1))
        self.assertTrue(self.wait('97'), 'the new program runs: ' + (self.version() or 'no report'))
        self.assertIsNone(self.p.poll(), 'in the same process, which is still running')

    def test_a_program_bash_cannot_read_or_others_can_write_is_left_alone(self):
        self.assertTrue(self.wait(str(sfcontroller.LINK_VERSION)))
        self.put(sfcontroller.LINK.replace(f'VERSION={sfcontroller.LINK_VERSION}\n', 'VERSION=98\n', 1) + '\nif then fi\n')
        self.assertFalse(self.wait('98', 5), 'a program bash cannot read is not run')
        self.put(sfcontroller.LINK.replace(f'VERSION={sfcontroller.LINK_VERSION}\n', 'VERSION=96\n', 1), mode=0o777)
        self.assertFalse(self.wait('96', 5), 'nor one anybody may write')
        self.assertEqual(self.version(), str(sfcontroller.LINK_VERSION))
        self.assertIn('it is not taken', self.stop_and_log())

    def stop_and_log(self) -> str:
        self.stop()
        return self.p.stderr.read()


if __name__ == '__main__':
    unittest.main()
