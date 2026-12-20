"""The controller's end of an SFNet pair counts only on the link's proof, secret_installs holds only proof of keys that exist, and a
link from an earlier release says what to do (the sfnetproof round of the post-quantum work).

RealLinkProof runs the link program itself, in bash, against the stand-in wg and ip of test_wave_pqnet.LinkPsk; OldLink and
OldLinkPage read the state a link of v0.6.11 leaves, and run that link where git can show it."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import json
import os
import re
import stat
import subprocess
import time
import unittest
from pathlib import Path
from unittest import mock

try:
    import test_infra
    import test_sfcontroller
    import test_wave_keys
    import test_wave_pqnet as pqnet
except ImportError:      # run as tests.test_x from the project folder
    from tests import test_infra, test_sfcontroller, test_wave_keys, test_wave_pqnet as pqnet
from storageforge_index import cryptoinventory, inframeasure, secretstore, sfcontroller, sfnet, sfnetwork, steps_infra

key = pqnet.key
NAME = sfcontroller.NAME
REPO = Path(__file__).resolve().parents[2]


def count(conn, name=None) -> int:
    if name is None:
        return conn.scalar('SELECT count(*) FROM secret_installs')
    return conn.scalar('SELECT count(*) FROM secret_installs WHERE name = :n', {'n': name})


class PskInstallsPruned(pqnet.PskBase):
    """secret_installs holds the proof of keys that exist: a key's rows go with it, whether a renewal replaced it, its pair went or
    someone removed it, and only SFNet pair keys are kept, since nothing reads another's."""

    def given(self):
        self.plan()
        self.delivered_everywhere()

    def test_renewing_twice_keeps_two_rows_per_pair(self):
        self.given()
        self.assertEqual(count(self.conn), 6, 'three pairs, two ends each')
        for _ in range(2):
            sfnetwork.renew_psk(self.conn, 'gabe')
            self.given()
            self.assertEqual(count(self.conn), 6)
        current = {p['secret'] for p in self.pairs().values()}
        self.assertEqual({n for (n,) in self.conn.all('SELECT DISTINCT name FROM secret_installs')}, current)
        self.assertTrue(all(n.endswith('-3') for n in current))
        self.assertTrue(all(p['ok'] for p in self.pairs().values()))

    def test_a_pair_that_goes_takes_its_proof_with_it(self):
        self.given()
        sfnetwork.leave(self.conn, 'pi', 'gabe')
        self.plan()
        self.assertEqual(sorted({h for (h,) in self.conn.all('SELECT host FROM secret_installs')}), ['ctl', 'nas'])
        self.assertEqual(count(self.conn), 2)

    def test_removing_the_secret_removes_its_proof(self):
        self.given()
        name = self.pairs()[('ctl', 'nas')]['secret']
        self.assertEqual(count(self.conn, name), 2)
        secretstore.remove(self.conn, name)
        self.assertEqual((count(self.conn, name), count(self.conn)), (0, 4))

    def test_proof_an_earlier_release_left_is_swept_at_the_next_plan(self):
        self.given()
        for name in ('sfnet-psk-0123456789abcdef-1', 'wg-psk-box-wg0-1'):
            self.conn.execute("INSERT INTO secret_installs (name, host, step, installed_at) VALUES (:n, 'nas', 'wg-peer', 1)", {'n': name})
        self.assertEqual(count(self.conn), 8)
        self.assertIsNone(self.plan(), 'nothing to do but the sweep')
        self.assertEqual(count(self.conn), 6)

    def test_only_a_pair_key_is_kept_as_proof(self):
        name = 'wg-psk-box-wg0-1'
        task = {'type': 'wg-peer', 'host': 'nas', 'params': {'iface': 'wg0', 'pubkey': key(5), 'allowed': '10.8.0.2/32', 'psk': name}}
        steps_infra._psk_heard(self.db, 'nas', [task], f'storageforge-psk-set {name}\n')
        self.assertEqual(count(self.conn), 0)
        self.assertEqual(sfnetwork.record_installs(self.db, 'nas', [name], f'storageforge-psk-set {name}\n'), [])
        pair = sfnetwork.psk_secret_name('ctl\nnas', 1)
        steps_infra._psk_heard(self.db, 'nas', [{**task, 'params': {**task['params'], 'psk': pair}}], f'storageforge-psk-set {pair}\n')
        self.assertEqual(count(self.conn, pair), 1)


class RealLinkProof(test_sfcontroller.Base):
    """The link program reports the name of each key wg took from it, and when, from a file of its own beside its private key; the
    controller counts its end of a pair on that alone."""

    def setUp(self):
        super().setUp()
        self.t = self.tmp / 'link'
        (self.t / 'bin').mkdir(parents=True)
        for name, body in (('wg', pqnet.LINK_WG), ('ip', pqnet.LINK_IP)):
            (self.t / 'bin' / name).write_text(body)
            (self.t / 'bin' / name).chmod(0o755)
        self.program = self.tmp / 'storageforge-sfnet-link'
        self.program.write_text(sfcontroller.LINK)
        self.keys = self.tmp / 'keys'
        sfnetwork.create(self.conn, 'gabe')
        for i, (host, _) in enumerate(self.HOSTS, 2):
            sfnetwork.join(self.conn, host, 'gabe')
            pqnet.store(self.conn, host, [{'name': 'sf0', 'public_key': key(i), 'listen_port': 51903, 'peers': []}])
        sfnetwork.join_controller(self.conn, 'gabe')
        self.said(f'i\tsf0\t{key(1)}\t51903')
        sfnetwork.observe(self.conn)

    def link(self):
        r = subprocess.run(['bash', str(self.program), 'once'], capture_output=True, text=True,
                           env={**os.environ, 'PATH': f'{self.t / "bin"}:{os.environ["PATH"]}', 'T': str(self.t), 'LINKPUB': key(1), 'TMPDIR': str(self.t),
                                'SF_WG_DIR': str(self.keys), 'SF_WG_WANT': str(self.want), 'SF_WG_STATE': str(self.state)})
        return r.returncode, r.stdout + r.stderr

    def name(self, host, gen=1):
        return sfnetwork.psk_secret_name(sfnet.pair_key(NAME, host), gen)

    def apply(self):
        sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault)
        for host, _ in self.HOSTS:                 # each host's end proved, as its wg-peer step does
            name = sfnetwork._psk_of(self.conn)[NAME][host]
            sfnetwork.record_installs(self.db, host, [name], f'storageforge-psk-set {name}\n')

    def end(self, host):
        return next(p for p in sfnetwork.psk_pairs(self.conn) if set(p['hosts']) == {NAME, host})['ends'][NAME]

    def value(self, name, host):
        with self.open_vault() as v:
            return v.credential(name, host=host, step='wg-peer')['password']

    def failing_set(self, failing=True):
        body = pqnet.LINK_WG.replace("elif a[0] == 'set':\n", "elif a[0] == 'set' and 'preshared-key' in a: sys.exit(1)\nelif a[0] == 'set':\n", 1) if failing else pqnet.LINK_WG
        self.assertNotEqual(body, pqnet.LINK_WG) if failing else None
        (self.t / 'bin' / 'wg').write_text(body)

    def test_the_link_names_the_key_wg_took_and_only_then_the_end_holds_it(self):
        self.apply()
        self.assertIsNot(self.end('nas'), True, 'asked for, not yet taken')
        code, out = self.link()
        self.assertEqual(code, 0, out)
        report = (self.state / 'sf0.state').read_text()
        self.assertEqual(sfcontroller.report()['refs'], {key(2): (self.name('nas'), mock.ANY), key(3): (self.name('pi'), mock.ANY)})
        self.assertEqual((self.end('nas'), self.end('pi')), (True, True))
        refs = self.keys / 'sf0.psk.refs'
        self.assertEqual(stat.S_IMODE(refs.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.keys.stat().st_mode), 0o700)
        values = [self.value(self.name(h), h) for h in ('nas', 'pi')]
        for v in values:
            self.assertNotIn(v, refs.read_text() + report + out)
        self.assertIn(self.name('nas'), refs.read_text())
        # the link installed over one that kept no names: the keys on the peers are the ones named, so it names them without a set
        refs.unlink()
        before = (self.t / 'said').read_text()
        self.assertEqual(self.link()[0], 0)
        self.assertEqual((self.t / 'said').read_text(), before, 'nothing set again')
        self.assertEqual((self.end('nas'), self.end('pi')), (True, True))
        self.assertTrue(refs.exists())
        mtime = refs.stat().st_mtime_ns
        self.assertEqual(self.link()[0], 0)
        self.assertEqual(refs.stat().st_mtime_ns, mtime, 'a pass that changes nothing writes nothing beside the private key')

    def test_a_set_that_fails_leaves_the_end_unproven(self):
        self.apply()
        self.assertEqual(self.link()[0], 0)
        first = self.value(self.name('nas'), 'nas')
        sfnetwork.renew_psk(self.conn, 'gabe', 'nas')
        self.apply()
        self.failing_set()
        code, out = self.link()
        self.assertEqual(code, 1, out)
        report = (self.state / 'sf0.state').read_text()
        self.assertIn('x\ta peer could not be set', report.splitlines())
        self.assertEqual(json.loads((self.t / 'peers.json').read_text())[key(2)][1], first, 'the old key is still on the peer')
        self.assertIsNot(self.end('nas'), True)
        self.assertIs(self.end('pi'), True, 'the pair it did not touch is still held')
        self.assertNotIn(key(2), sfcontroller.report()['refs'])
        detail = sfnetwork.problems(self.conn)['sfnet-link'][3]
        self.assertIn('could not be set', detail)
        for words in ('docker compose -f docker-compose.yml -f docker-compose.sfnet.yml logs sfnet', 'journalctl -u storageforge-sfnet-link', 'network page', 'apply the controller again'):
            self.assertIn(words, detail, 'the error says what went wrong, and this says where to look and what then')
        self.failing_set(False)
        self.assertEqual(self.link()[0], 0)
        self.assertEqual(sfcontroller.report()['refs'][key(2)][0], self.name('nas', 2))
        self.assertIs(self.end('nas'), True)
        self.assertNotIn('sfnet-link', sfnetwork.problems(self.conn))

    def test_a_key_the_link_cannot_read_leaves_the_name_of_the_one_on_the_peer(self):
        self.apply()
        self.assertEqual(self.link()[0], 0)
        sfnetwork.renew_psk(self.conn, 'gabe', 'nas')
        self.apply()
        (self.want / 'sf0.psk.d' / self.name('nas', 2)).write_text('not a key\n')
        code, out = self.link()
        self.assertEqual(code, 1, out)
        self.assertIn('x\ta preshared key the controller named cannot be read here', (self.state / 'sf0.state').read_text())
        self.assertEqual(sfcontroller.report()['refs'][key(2)][0], self.name('nas', 1), 'what is on the peer, not what was asked')
        self.assertIsNot(self.end('nas'), True)
        self.assertIn(frozenset((NAME, 'nas')), {frozenset(p['hosts']) for p in sfnetwork.pairs_without_psk(self.conn)})
        row = next(r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn)) if r['id'] == f'sfnet-pair:{NAME}|nas')
        self.assertEqual(row['status'], 'needs-action')
        self.assertNotIn('Both ends hold', row['detail'])

    def test_a_member_switching_its_key_keeps_the_end_the_link_holds(self):
        """A rotation of nas: while its peers prepare, the link has both its entries; once they all hold the next key the plan
        switches it (sfnet.after_switch), and the link has the next key alone, with nas's address, before any reading of nas says it
        switched. The controller's end holds the pair's key throughout, and nothing warns of a key not yet confirmed."""
        self.apply()
        self.assertEqual(self.link()[0], 0)
        network = sfnetwork.load(self.conn)
        sfnet.rotate(network, 'nas', key(8))
        sfnetwork._save(self.conn, network, 'gabe')
        self.apply()
        self.assertEqual(self.link()[0], 0)
        self.assertEqual(sfcontroller.report()['listed'], {key(2), key(3), key(8)}, 'prepare: both of nas\'s entries')
        self.assertIs(self.end('nas'), True)
        mine = next(m for m in sfnetwork.load(self.conn)['members'] if m['host'] == NAME)
        nas = next(m for m in sfnetwork.load(self.conn)['members'] if m['host'] == 'nas')
        pqnet.store(self.conn, 'pi', [{'name': 'sf0', 'public_key': key(3), 'listen_port': 51903,
                                       'peers': [{'public_key': key(1), 'allowed_ips': [mine['address'] + '/32'], 'psk': True},
                                                 {'public_key': key(2), 'allowed_ips': [nas['address'] + '/32'], 'psk': True},
                                                 {'public_key': key(8), 'allowed_ips': [], 'psk': True}]}])
        network = sfnetwork.load(self.conn)
        _, ready = sfnet.after_switch(network, sfnetwork.seen(self.conn, network))
        self.assertEqual(ready, ['nas'], 'every peer of nas holds its next key')
        self.apply()
        self.assertNotIn(key(2), (self.want / 'sf0.want').read_text(), 'the switch asks for the next key alone')
        code, out = self.link()
        self.assertEqual(code, 0, out)
        said = sfcontroller.report()
        self.assertEqual(said['listed'], {key(3), key(8)})
        peers = {p['public_key']: p['allowed_ips'] for p in said['interfaces'][0]['peers']}
        self.assertEqual(peers[key(8)], [nas['address'] + '/32'])
        stored = next(m for m in sfnetwork.load(self.conn)['members'] if m['host'] == 'nas')
        self.assertEqual((stored['public_key'], stored['next_public_key']), (key(2), key(8)), 'no reading of nas yet')
        pair = next(p for p in sfnetwork.psk_pairs(self.conn) if set(p['hosts']) == {NAME, 'nas'})
        self.assertEqual((pair['ends'][NAME], pair['pending']), (True, False))
        self.assertNotIn('not yet confirmed', sfnetwork.problems(self.conn).get('sfnet-psk', ('', '', ''))[2])
        # the same switch where the link's set on that entry failed: the entry with the address has the old key
        sfnetwork.renew_psk(self.conn, 'gabe', 'nas')
        self.apply()
        self.failing_set()
        self.assertEqual(self.link()[0], 1)
        self.assertNotEqual(sfcontroller.report()['refs'].get(key(8), ('', 0))[0], self.name('nas', 2))
        self.assertIsNot(self.end('nas'), True)

    def test_it_reports_its_version_and_a_removed_interface_takes_the_names_with_it(self):
        self.apply()
        self.assertEqual(self.link()[0], 0)
        said = sfcontroller.report()
        self.assertEqual((said['version'], said['old']), (sfcontroller.LINK_VERSION, False))
        self.assertIsNone(sfnetwork.controller(self.conn)['remedy'])
        self.assertTrue((self.keys / 'sf0.psk.refs').exists())
        sfnetwork.leave(self.conn, NAME, 'gabe')
        sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault)
        self.assertEqual(self.link()[0], 0)
        self.assertFalse((self.keys / 'sf0.psk.refs').exists())
        self.assertEqual(sfcontroller.report()['refs'], {})


class HubLinkProof(test_sfcontroller.Base):
    """The hub topology with the controller a spoke, as join_controller makes it: the link's entry for the hub nas carries the
    whole range, not nas's /32 (sfnet.desired_peers), and is still the entry with nas's address. The controller's end of their pair
    holds the key on the same proof as in a mesh, in a steady state and through a switch of nas's key."""

    link, name, value, failing_set = RealLinkProof.link, RealLinkProof.name, RealLinkProof.value, RealLinkProof.failing_set
    end = RealLinkProof.end

    def setUp(self):
        super().setUp()
        self.t = self.tmp / 'link'
        (self.t / 'bin').mkdir(parents=True)
        for name, body in (('wg', pqnet.LINK_WG), ('ip', pqnet.LINK_IP)):
            (self.t / 'bin' / name).write_text(body)
            (self.t / 'bin' / name).chmod(0o755)
        self.program = self.tmp / 'storageforge-sfnet-link'
        self.program.write_text(sfcontroller.LINK)
        self.keys = self.tmp / 'keys'
        sfnetwork.create(self.conn, 'gabe', topology='hub')
        for i, (host, _) in enumerate(self.HOSTS, 2):
            sfnetwork.join(self.conn, host, 'gabe', hub=(host == 'nas'))
            pqnet.store(self.conn, host, [{'name': 'sf0', 'public_key': key(i), 'listen_port': 51903, 'peers': []}])
        sfnetwork.join_controller(self.conn, 'gabe')
        self.said(f'i\tsf0\t{key(1)}\t51903')
        sfnetwork.observe(self.conn)
        self.range = sfnetwork.load(self.conn)['range']

    def apply(self):
        sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault)
        for host, name in sfnetwork._psk_of(self.conn).get(NAME, {}).items():      # nas's end proved, as its wg-peer step does
            sfnetwork.record_installs(self.db, host, [name], f'storageforge-psk-set {name}\n')

    def row(self):
        return next(r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn)) if r['id'] == f'sfnet-pair:{NAME}|nas')

    def nas_reads(self):
        """A reading of nas: the hub has both spokes, each with its key."""
        mine = next(m for m in sfnetwork.load(self.conn)['members'] if m['host'] == NAME)
        pi = next(m for m in sfnetwork.load(self.conn)['members'] if m['host'] == 'pi')
        pqnet.store(self.conn, 'nas', [{'name': 'sf0', 'public_key': key(2), 'listen_port': 51903,
                                        'peers': [{'public_key': key(1), 'allowed_ips': [mine['address'] + '/32'], 'psk': True},
                                                  {'public_key': key(3), 'allowed_ips': [pi['address'] + '/32'], 'psk': True}]}])

    def switch(self):
        """nas's rotation to key(8) up to the switch: its peers hold the next key, the plan switches it, and the link has key(8)
        alone with the range, before any reading of nas says it switched."""
        network = sfnetwork.load(self.conn)
        sfnet.rotate(network, 'nas', key(8))
        sfnetwork._save(self.conn, network, 'gabe')
        self.apply()
        self.assertEqual(self.link()[0], 0)
        self.assertEqual(sfcontroller.report()['listed'], {key(2), key(8)})
        self.assertIs(self.end('nas'), True, 'prepare: both of nas\'s entries named, the range on its key')
        self.nas_reads()
        pqnet.store(self.conn, 'pi', [{'name': 'sf0', 'public_key': key(3), 'listen_port': 51903,
                                       'peers': [{'public_key': key(2), 'allowed_ips': [self.range], 'psk': True},
                                                 {'public_key': key(8), 'allowed_ips': [], 'psk': True}]}])
        network = sfnetwork.load(self.conn)
        _, ready = sfnet.after_switch(network, sfnetwork.seen(self.conn, network))
        self.assertEqual(ready, ['nas'], 'every peer of nas holds its next key')
        self.apply()
        self.assertNotIn(key(2), (self.want / 'sf0.want').read_text(), 'the switch asks for the next key alone')

    def test_the_hub_entry_carries_the_range_and_the_end_holds_the_key(self):
        self.apply()
        self.assertIsNot(self.end('nas'), True, 'asked for, not yet taken')
        code, out = self.link()
        self.assertEqual(code, 0, out)
        said = sfcontroller.report()
        self.assertEqual({p['public_key']: p['allowed_ips'] for p in said['interfaces'][0]['peers']}, {key(2): [self.range]})
        self.assertEqual(said['refs'], {key(2): (self.name('nas'), mock.ANY)})
        self.nas_reads()
        pair = next(p for p in sfnetwork.psk_pairs(self.conn) if set(p['hosts']) == {NAME, 'nas'})
        self.assertEqual((pair['ends'], pair['pending']), ({NAME: True, 'nas': True}, False))
        self.assertNotIn('not yet confirmed', sfnetwork.problems(self.conn).get('sfnet-psk', ('', '', ''))[2])
        self.assertEqual(self.row()['status'], 'hybrid')

    def test_a_switch_of_the_hubs_key_keeps_the_end(self):
        self.apply()
        self.assertEqual(self.link()[0], 0)
        self.switch()
        code, out = self.link()
        self.assertEqual(code, 0, out)
        said = sfcontroller.report()
        self.assertEqual({p['public_key']: p['allowed_ips'] for p in said['interfaces'][0]['peers']}, {key(8): [self.range]})
        stored = next(m for m in sfnetwork.load(self.conn)['members'] if m['host'] == 'nas')
        self.assertEqual((stored['public_key'], stored['next_public_key']), (key(2), key(8)), 'no reading of nas yet')
        pair = next(p for p in sfnetwork.psk_pairs(self.conn) if set(p['hosts']) == {NAME, 'nas'})
        self.assertEqual((pair['ends'][NAME], pair['pending']), (True, False))
        self.assertNotIn('not yet confirmed', sfnetwork.problems(self.conn).get('sfnet-psk', ('', '', ''))[2])
        self.assertEqual(self.row()['status'], 'hybrid')

    def test_a_set_that_fails_in_the_switch_leaves_the_end_unproven(self):
        self.apply()
        self.assertEqual(self.link()[0], 0)
        self.switch()
        sfnetwork.renew_psk(self.conn, 'gabe', 'nas')
        self.apply()
        self.failing_set()
        self.assertEqual(self.link()[0], 1)
        self.assertNotEqual(sfcontroller.report()['refs'].get(key(8), ('', 0))[0], self.name('nas', 2))
        self.assertIsNot(self.end('nas'), True)
        self.assertEqual(self.row()['status'], 'needs-action')

    def test_the_old_name_on_the_entry_with_the_range_leaves_the_end_unproven(self):
        self.apply()
        self.assertEqual(self.link()[0], 0)
        self.switch()
        self.assertEqual(self.link()[0], 0)
        sfnetwork.renew_psk(self.conn, 'gabe', 'nas')
        self.apply()
        (self.want / 'sf0.psk.d' / self.name('nas', 2)).write_text('not a key\n')
        self.assertEqual(self.link()[0], 1)
        self.assertEqual(sfcontroller.report()['refs'][key(8)][0], self.name('nas', 1), 'what is on the peer, not what was asked')
        self.assertIsNot(self.end('nas'), True)
        self.assertEqual(self.row()['status'], 'needs-action')

    def test_a_range_on_an_entry_that_is_no_members_leaves_the_end_unproven(self):
        """The range carried by a key the plan does not know as any member's: the entry with nas's address is not one checked."""
        self.apply()
        self.assertEqual(self.link()[0], 0)
        self.assertIs(self.end('nas'), True)
        stray = key(9)
        refs, listed, carries = sfnetwork._link_refs()
        with mock.patch.object(sfnetwork, '_link_refs', return_value=(refs, listed | {stray}, {self.range: {stray}})):
            self.assertIsNot(self.end('nas'), True)


class ReportDigits(test_sfcontroller.Base):
    """The link's state file is parsed as ASCII digits: a digit Python's isdigit() takes and int() refuses (a superscript) leaves the
    line out, as any other line it cannot read, and never stops the network page, its alerts or the crypto inventory."""

    def test_a_digit_int_refuses_is_a_line_left_out(self):
        good = f'k\tsf0\t{key(2)}\t1\tsfnet-psk-0123456789abcdef-1\t{int(time.time())}'
        self.said(f'i\tsf0\t{key(1)}\t51903', good, version='\u00b2')
        said = sfcontroller.report()
        self.assertEqual((said['version'], said['old'], said['running']), (None, True, True))
        self.assertIn(key(2), said['refs'])
        self.said(f'i\tsf0\t{key(1)}\t51903', f'k\tsf0\t{key(2)}\t1\tsfnet-psk-0123456789abcdef-1\t1\u00b2')
        said = sfcontroller.report()
        self.assertEqual((said['version'], said['refs']), (sfcontroller.LINK_VERSION, {}))
        (self.state / 'sf0.state').write_text(f'v\t{sfcontroller.LINK_VERSION}\nt\t\u00b2\n')
        self.assertEqual((sfcontroller.report()['running'], sfcontroller.report()['age']), (False, None))
        (self.state / 'sf0.state').write_text(f't\t{int(time.time())}\nv\t\u0662\n')       # an Arabic-Indic two
        self.assertIsNone(sfcontroller.report()['version'])
        # and the lines the host reader shares: a port or a handshake time of such digits is no number
        self.said(f'i\tsf0\t{key(1)}\t5190\u00b2', f'h\tsf0\t{key(2)}\t1\u00b2')
        (iface,) = sfcontroller.report()['interfaces']
        self.assertEqual((iface['listen_port'], iface['peers'][0]['handshake']), (None, None))

    def test_a_number_too_long_for_int_is_a_line_left_out(self):
        """int() refuses more than 4300 digits: a port or a handshake time of 5000 is read as none, and the line's peer stays."""
        long = '9' * 5000
        self.said(f'i\tsf0\t{key(1)}\t{long}', f'k\tsf0\t{key(2)}\t1\tsfnet-psk-0123456789abcdef-1\t{int(time.time())}', f'h\tsf0\t{key(2)}\t{long}',
                  f'a\tsf0\t{key(2)}\t10.203.0.2/32', 'x\tcould not bring sf0 up')
        said = sfcontroller.report()
        (iface,) = said['interfaces']
        self.assertEqual((iface['listen_port'], iface['peers'][0]['handshake'], iface['peers'][0]['allowed_ips']), (None, None, ['10.203.0.2/32']))
        self.assertIn(key(2), said['refs'])
        self.said(f'i\tsf0\t{key(1)}\t51903', f'k\tsf0\t{key(2)}\t1\tsfnet-psk-0123456789abcdef-1\t{long}', version=long)
        said = sfcontroller.report()
        self.assertEqual((said['version'], said['refs'], said['listed']), (None, {}, {key(2)}))
        # and the network page, its alerts and the inventory still answer, with the link's error raised
        sfnetwork.create(self.conn, 'gabe')
        for i, (host, _) in enumerate(self.HOSTS, 2):
            sfnetwork.join(self.conn, host, 'gabe')
            pqnet.store(self.conn, host, [{'name': 'sf0', 'public_key': key(i), 'listen_port': 51903, 'peers': []}])
        sfnetwork.join_controller(self.conn, 'gabe')
        self.said(f'i\tsf0\t{key(1)}\t51903')
        sfnetwork.observe(self.conn)
        sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault)
        self.said(f'i\tsf0\t{key(1)}\t{long}', f'k\tsf0\t{key(2)}\t1', f'h\tsf0\t{key(2)}\t{long}', 'x\tcould not bring sf0 up')
        self.assertEqual(len(sfnetwork.psk_pairs(self.conn)), 3)
        self.assertIn('could not bring sf0 up', sfnetwork.problems(self.conn)['sfnet-link'][3])
        rows = [r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn)) if r['id'].startswith('sfnet-pair:')]
        self.assertEqual(len(rows), 3)

    def test_the_page_and_the_inventory_still_answer(self):
        sfnetwork.create(self.conn, 'gabe')
        for i, (host, _) in enumerate(self.HOSTS, 2):
            sfnetwork.join(self.conn, host, 'gabe')
            pqnet.store(self.conn, host, [{'name': 'sf0', 'public_key': key(i), 'listen_port': 51903, 'peers': []}])
        sfnetwork.join_controller(self.conn, 'gabe')
        self.said(f'i\tsf0\t{key(1)}\t51903')
        sfnetwork.observe(self.conn)
        sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault)
        self.said(f'i\tsf0\t{key(1)}\t51903', f'k\tsf0\t{key(2)}\t1\tsfnet-psk-0123456789abcdef-1\t1\u00b2', version='\u00b2')
        self.assertEqual(len(sfnetwork.psk_pairs(self.conn)), 3)
        self.assertIn('sfnet-link', sfnetwork.problems(self.conn), 'a link that reports no version it can read is old')
        rows = [r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn)) if r['id'].startswith('sfnet-pair:')]
        self.assertEqual(len(rows), 3)


class ScanDigits(unittest.TestCase):
    """A host's infra scan is input from another machine: a WireGuard port or handshake time of 5000 digits, or of digits int()
    refuses, is read as none, and /api/infra/measure records the reading instead of raising."""

    def setUp(self):
        test_infra.ThroughTheRoutes.setUp(self)

    def test_long_numbers_in_a_scan(self):
        long = '9' * 5000
        lines = [f'i\tsf0\t{key(1)}\t{long}', f'h\tsf0\t{key(2)}\t{long}', f'a\tsf0\t{key(2)}\t10.203.0.2/32',
                 f'i\twg1\t{key(3)}\t5190\u00b2', f'h\twg1\t{key(4)}\t1\u00b2', f'i\twg2\t{key(5)}\t51820', f'h\twg2\t{key(6)}\t1700000000']
        out = '@@tools\nwg\n@@wireguard\n' + '\n'.join(lines) + '\n@@end\n'
        with mock.patch('storageforge_index.deploy.run', lambda *a, **k: {'status': 'ok', 'output': out, 'run_id': 1}):
            r = self.client.post('/api/infra/measure', json={'host': 'nas'})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        got = {i['name']: (i['listen_port'], [(p['public_key'], p['handshake']) for p in i['peers']])
               for i in inframeasure.reading(self.conn, 'nas')['access']['wireguard']}
        self.assertEqual(got, {'sf0': (None, [(key(2), None)]), 'wg1': (None, [(key(4), None)]), 'wg2': (51820, [(key(6), 1700000000)])})

    def test_other_digit_fields_in_a_scan(self):
        # the same scan's iptables ports and Proxmox sizes: one past int()'s limit, or not ASCII, is read as none and the rest stays
        long = '9' * 5000
        nat = ('*nat\n:PREROUTING ACCEPT [0:0]\n'
               f'-A PREROUTING -p tcp --dport 80 -j DNAT --to-destination 10.0.0.1:{long}\n'
               '-A PREROUTING -p tcp --dport 81 -j DNAT --to-destination 10.0.0.2:8\u00b2\n'
               '-A PREROUTING -p tcp --dport 82 -j DNAT --to-destination 10.0.0.3:8080\nCOMMIT\n'
               '*filter\n:INPUT ACCEPT [0:0]\n'
               f'-A INPUT -p tcp --dport {long} -j ACCEPT\n-A INPUT -p tcp --dport 2\u00b2 -j ACCEPT\n-A INPUT -p tcp --dport 443 -j ACCEPT\nCOMMIT\n')
        pve = f'pvesm\n@@proxmox_node\ns\tlocal\tdir\tactive\t{long}\t1\ns\tfast\tzfspool\tactive\t2\u00b2\t3\ns\tbig\tdir\tactive\t1000\t10\n'
        out = f'@@tools\niptables\n{pve}@@iptables\n{nat}@@end\n'
        with mock.patch('storageforge_index.deploy.run', lambda *a, **k: {'status': 'ok', 'output': out, 'run_id': 1}):
            r = self.client.post('/api/infra/measure', json={'host': 'nas'})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True)[:300])
        m = inframeasure.reading(self.conn, 'nas')
        fw = m['firewall']
        self.assertEqual([(n['to_addr'], n['to_port']) for n in fw['nat']], [('10.0.0.1', None), ('10.0.0.2', None), ('10.0.0.3', 8080)])
        self.assertEqual([r['dports'] for r in fw['rules'] if r['chain'] == 'INPUT' and r['action'] == 'accept'][-1:], [[443]])
        stores = {s['name']: s['total_kib'] for s in m['proxmox_node']['storages']}
        self.assertEqual(stores, {'local': None, 'fast': None, 'big': 1000})

    def measure(self, out: str) -> dict:
        with mock.patch('storageforge_index.deploy.run', lambda *a, **k: {'status': 'ok', 'output': out, 'run_id': 1}):
            r = self.client.post('/api/infra/measure', json={'host': 'nas'})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True)[:300])
        return inframeasure.reading(self.conn, 'nas')

    def test_every_digit_field_of_a_scan(self):
        # each section that holds a number: one of 5000 digits, or with a superscript or another script's digits (int() takes
        # Arabic-Indic ones), reads as that field's unknown (None, or 0 where the field says 0 today), and the line beside it, with
        # ASCII digits, reads as before
        long, b64 = '9' * 5000, (lambda s: base64.b64encode(s.encode()).decode())
        dom = "<domain><name>{0}</name><memory unit='KiB'>{1}</memory></domain>"
        snap = '<domainsnapshot><name>{0}</name><creationTime>{1}</creationTime></domainsnapshot>'
        pool = b64('<pool type="dir"><name>p</name><target><path>/x</path></target></pool>')
        details = ('{"id":"abc123456789","name":"/web","image":"nginx","state":"running","ports":{"80/tcp":[{"HostIp":"","HostPort":"%s"}],'
                   '"81/tcp":[{"HostPort":"8²"}],"8²/tcp":[{"HostPort":"82"}],"443/tcp":[{"HostPort":"8443"}]}}') % long
        chrony = ','.join(['t', 'A', 'ntp.example', long, '0', '0.25'] + ['x'] * 8 + ['Normal'])
        source = ','.join(['s', '^', '*', 'ntp.example', '2', '0', '377', '0', '0.5', '0', '0'])
        odd = [','.join(['s', '^', '-', f'ntp{i}.example', '2', '0', '377', '0', v, '0', '0']) for i, v in enumerate(['\u0663.\u0665', 'nan', 'inf', '1_000'])]
        sections = {
            'tools': ['ss', 'virsh', 'qm', 'podman'],
            'listeners': [f'tcp LISTEN 0 128 0.0.0.0:{long} 0.0.0.0:* users:(("a",pid=1,fd=3))',
                          'tcp LISTEN 0 128 0.0.0.0:٢٢ 0.0.0.0:* users:(("b",pid=2,fd=3))',
                          'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=3,fd=3))'],
            'storage_clients': [f'0 0 10.0.0.1:445 10.0.0.9:{long}', '0 0 10.0.0.1:445 10.0.0.9:50000'],
            'libvirt': [f'vm1\trunning\tenable\t{b64(dom.format("vm1", long))}', f'vm2\trunning\tenable\t{b64(dom.format("vm2", "1²"))}',
                        f'vm3\trunning\tenable\t{b64(dom.format("vm3", "2097152"))}'],
            'libvirt_snap': [f'vm3\ts1\t0\t{b64(snap.format("s1", long))}', f'vm3\ts2\t0\t{b64(snap.format("s2", "1²"))}',
                             f'vm3\ts3\t1\t{b64(snap.format("s3", "1700000000"))}'],
            'libvirt_pool': [f'p\t{pool}\t{b64(f"Name: p{chr(10)}State: running{chr(10)}Capacity: {long}{chr(10)}Allocation: 1²{chr(10)}Available: 1000{chr(10)}")}'],
            'proxmox': ['g\tqemu\t100\tvm100\trunning', f'c\tcores: {long}', 'c\tmemory: 2²', 'g\tqemu\t101\tvm101\trunning', 'c\tcores: 4', 'c\tmemory: 2048'],
            'podman': ['u\talice', details],
            'openvpn_pki': ['i\tV\t300101000000Z\t\t01\tclient1', 'r\tJan 01 00:00:00 2026 GMT\tFeb 01 00:00:00 2026 GMT\t2²'],
            'tb_health': [f'h\tcockpit\t{long}', 'h\tgrafana\t2²', 'h\tforgejo\t200'],
            'tb_access': [f's\tike1: #{long}, ESTABLISHED', 's\tike2: #7, ESTABLISHED', f'hs\t{long}\t3', f'ca\tSHA256:{"A" * 43}\t2²'],
            'tb_crowdsec': [f'n\t{long}', 'n\t12'],
            'tb_fail2ban': ['j\tsshd', f's\tsshd\tCurrently banned:\t{long}', 's\tsshd\tTotal banned:\t7'],
            'tb_chrony': [chrony, source, *odd, ','.join(['a', 'ntp.example', 'NTS', '1', 'x', 'x', 'x', 'x', 'x', '9²', 'x'])],
            'tb_unbound': [f'n\ttotal.num.queries={long}', 'n\ttotal.num.cachehits=\u0663\u0663', 'n\ttotal.num.cachemiss=4'],
            'tb_suricata': [f'c\t{long}', 'c\t5', 'a\t"signature":"one"\t"severity":\u0661\u0662\t"signature_id":\u0661',
                            f'a\t"signature":"two"\t"severity":2\t"signature_id":{long}', 'a\t"signature":"three"\t"severity":1\t"signature_id":2019'],
            'tb_scans': [f'i\tnginx:1\t{long}\ttrivy', 'i\tredis:7\t1700000000\tgrype'],
            'tb_api': [f'prometheus\t{long} "health":"up" 3 "health":"down"'],
            'tb_c': [f'r\t{long}\tweekly\trestic\tok\t1\t2\t3\tok', f'r\t1700000000\tnightly\trestic\tok\t{long}\t2²\t3\tok'],
        }
        m = self.measure(''.join(f'@@{k}\n' + '\n'.join(v) + '\n' for k, v in sections.items()) + '@@end\n')
        self.assertEqual([x['port'] for x in m['listeners']], [22])
        self.assertEqual(m['storage_clients'], [{'client': '10.0.0.9', 'port': 445, 'connections': 1}])
        self.assertEqual({d['name']: d['memory_mib'] for d in m['libvirt']}, {'vm1': None, 'vm2': None, 'vm3': 2048})
        self.assertEqual([(s['name'], s['created']) for s in next(d for d in m['libvirt'] if d['name'] == 'vm3')['snapshots']],
                         [('s1', None), ('s2', None), ('s3', 1700000000)])
        self.assertEqual([(p['capacity'], p['allocation'], p['available']) for p in m['libvirt_pools']], [(None, None, 1000)])
        self.assertEqual([(g['vmid'], g['cores'], g['memory_mib']) for g in m['proxmox']], [('100', None, None), ('101', 4, 2048)])
        ports = m['podman_rootless'][0]['containers'][0]['ports']
        self.assertEqual([(p['host_port'], p['port']) for p in ports], [(8443, 443)])
        pki = next(o for o in m['access']['overlays'] if o['network'] == 'openvpn')['pki']
        self.assertEqual((pki['crl']['revoked'], [c['name'] for c in pki['certificates']]), (None, ['client1']))
        tb = m['toolbox']
        self.assertEqual(tb['health'], {'cockpit': 0, 'grafana': 0, 'forgejo': 200})
        self.assertEqual([(s['name'], s['id']) for s in tb['access_a']['ike']], [('ike1', None), ('ike2', 7)])
        self.assertNotIn('headscale', tb['access_a'])
        self.assertNotIn('sshca', tb['access_a'])
        self.assertEqual(tb['crowdsec'], {'nft_addresses': 12})
        self.assertEqual(tb['fail2ban']['jails']['sshd'] | {'banned': []}, {'banned_now': None, 'banned_total': 7, 'banned': []})
        self.assertEqual((tb['chrony']['tracking']['stratum'], tb['chrony']['tracking']['offset'], tb['chrony']['sources'][0]['stratum'],
                          tb['chrony']['auth'][0]['cookies']), (None, 0.25, 2, 0))
        self.assertEqual([x['offset'] for x in tb['chrony']['sources']], [0.5, None, None, None, None])
        self.assertEqual(tb['unbound'], {'cachemiss': 4})
        self.assertEqual(tb['suricata']['count'], 5)
        self.assertEqual(tb['suricata']['alerts'], [{'signature': 'one'}, {'signature': 'two', 'severity': 2},
                                                    {'signature': 'three', 'severity': 1, 'signature_id': 2019}])
        self.assertEqual([(s['image'], s['scanned_at']) for s in tb['scans']], [('nginx:1', None), ('redis:7', 1700000000)])
        self.assertEqual(tb['api']['prometheus'], {'up': 0, 'down': 3, 'unknown': 0})
        self.assertEqual([(t['name'], t['compared'], t['differ'], t['absent']) for t in tb['c']['restore_tests']], [('nightly', 0, 0, 3)])

    def test_a_chrony_offset_that_is_not_a_decimal(self):
        # float() takes another script's digits, 'nan', 'inf' and '1_000': each reads as no offset, and the Toolbox routes that return
        # chrony's status stay JSON a browser parses (a NaN there broke the whole Toolbox page, every host's)
        from storageforge_index import tbadapters_b

        def lines(offset):
            return [','.join(['t', 'C0A80001', 'ntp.example', '2', '1700000000.0', offset] + ['0'] * 8 + ['Normal']),
                    ','.join(['s', '^', '*', 'ntp.example', '2', '6', '377', '10', offset, 'x', 'x'])]

        for bad in ('\u0663.\u0665', 'nan', 'inf', '-Infinity', '1_000', '1e3', ' 0.5', '1' * 13, '0.' + '1' * 10):
            c = tbadapters_b.read_chrony(lines(bad))
            self.assertEqual((c['tracking']['offset'], c['sources'][0]['offset']), (None, None), bad)
        # a negative offset of nine decimals, as chronyc -c prints it, is read
        c = tbadapters_b.read_chrony(lines('-0.000012345'))
        self.assertEqual((c['tracking']['offset'], c['sources'][0]['offset']), (-0.000012345, -0.000012345))
        units = ['Id=chronyd.service', 'LoadState=loaded', 'ActiveState=active', 'UnitFileState=enabled', '']
        for bad in ('nan', 'inf'):
            m = self.measure(''.join(f'@@{k}\n' + '\n'.join(v) + '\n' for k, v in {
                'tb_units': units, 'tb_versions': ['v\tchronyd\tchronyd (chrony) version 4.5'], 'tb_chrony': lines(bad)}.items()) + '@@end\n')
            self.assertIsNone(m['toolbox']['chrony']['tracking']['offset'])
            for path in ('/api/toolbox/installed', '/api/toolbox/installed?host=nas', '/api/toolbox/installed/nas/chrony/status'):
                r = self.client.get(path)
                self.assertEqual(r.status_code, 200, path)
                body = json.loads(r.get_data(as_text=True), parse_constant=lambda c: self.fail(f'{path}: not JSON: {c}'))
                self.assertIn('ntp.example, stratum 2', json.dumps(body), path)

    def test_a_chrony_offset_recorded_as_nan_before(self):
        # a reading recorded before offsets were bounded may hold a NaN: the Toolbox shows no offset, and its JSON stays parseable
        from storageforge_index import tbadapters_b
        chrony = {'tracking': {'ref': 'ntp.example', 'stratum': 2, 'offset': float('nan'), 'leap': 'Normal'}, 'sources': [], 'auth': []}
        reading = {'toolbox': {'chrony': chrony}}
        tool = tbadapters_b.Chrony.__new__(tbadapters_b.Chrony)
        self.assertEqual(tool.metrics(reading, None)['offset_ms'], 0)
        tiles = tool.more(reading, None, None)
        self.assertEqual(json.loads(json.dumps(tiles), parse_constant=lambda c: self.fail(c))[0]['value'], 'ntp.example, stratum 2')

    def test_a_count_with_a_character_strip_removes(self):
        # U+001F is taken off by str.strip() and refused by int(), and splitlines() keeps it in the line: the number read is the text
        # the bound matched (as CrowdSec, fail2ban and Suricata read theirs), so the scan is recorded with those counts and sizes, and
        # the storage beside them stays as it was
        sections = {
            'tools': ['pvesm'],
            'proxmox_node': ['s\tlocal\tdir\tactive\t\x1f1000\t10', 's\tbig\tdir\tactive\t2000\t20\x1f', 's\tfast\tdir\tactive\t3000\t30',
                             f's\tvast\tdir\tactive\t\x1f{"9" * 5000}\t1'],
            'tb_access': ['hs\t\x1f5\t3', f'ca\tSHA256:{"A" * 43}\t2\x1f'],
        }
        m = self.measure(''.join(f'@@{k}\n' + '\n'.join(v) + '\n' for k, v in sections.items()) + '@@end\n')
        self.assertEqual(m['toolbox']['access_a']['headscale'], {'online': 5, 'nodes': 3})
        self.assertEqual(m['toolbox']['access_a']['sshca']['users'], 2)
        self.assertEqual({s['name']: (s['total_kib'], s['used_kib']) for s in m['proxmox_node']['storages']},
                         {'local': (1000, 10), 'big': (2000, 20), 'fast': (3000, 30), 'vast': (None, 1)})
        # one count past its bound, with the same character, leaves the Headscale line out
        m = self.measure(f'@@tb_access\nhs\t5\t\x1f{"9" * 5000}\n@@end\n')
        self.assertNotIn('headscale', m['toolbox']['access_a'])

    def test_a_rootless_container_of_the_wrong_shape(self):
        # a rootless Podman container whose ports map holds a list of text where a bind is expected, or whose labels are a list: the
        # binds that are not a bind are skipped, a user whose containers cannot be read is recorded as such, and the scan is recorded
        good = '{"id":"abc123456789","name":"/web","image":"nginx","state":"running","ports":{"80/tcp":["x", {"HostPort":"8080"}]}}'
        bad = '{"id":"def123456789","name":"/db","image":"pg","state":"running","labels":["x"]}'
        m = self.measure(f'@@tools\npodman\n@@podman\nu\talice\n{good}\nu\tbob\n{bad}\n@@end\n')
        alice, bob = m['podman_rootless']
        self.assertEqual([(p['host_port'], p['port']) for p in alice['containers'][0]['ports']], [(8080, 80)])
        self.assertEqual((bob['user'], bob['containers'], bob['error']), ('bob', [], 'could not be read'))

    def test_nft_ports_written_as_text(self):
        # nft's JSON gives a range's ends as numbers; one given as text that is not a bounded port makes that rule's ports unknown
        def rule(handle, right):
            return {'rule': {'family': 'inet', 'table': 'filter', 'chain': 'input', 'handle': handle,
                             'expr': [{'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}}, 'right': right}}, {'accept': None}]}}
        doc = {'nftables': [{'table': {'family': 'inet', 'name': 'filter', 'handle': 1}},
                            {'chain': {'family': 'inet', 'table': 'filter', 'name': 'input', 'handle': 1, 'type': 'filter', 'hook': 'input', 'prio': 0, 'policy': 'drop'}},
                            rule(2, {'range': ['2²', 90]}), rule(3, {'set': [{'range': ['9' * 5000, 1]}, 22]}), rule(4, {'range': [True, 1]}),
                            rule(5, {'set': [[8000, '8100']]}), rule(6, {'range': [1000, 1100]})]}
        m = self.measure(f'@@tools\nnft\n@@nft\n{json.dumps(doc)}\n@@end\n')
        self.assertEqual([r['dports'] for r in m['firewall']['rules'] if r['chain'] == 'input'], [[], [], [], [[8000, 8100]], [[1000, 1100]]])

    def test_numbers_in_yaml_and_docker_sizes(self):
        # an Incus device list whose YAML holds a number past int()'s limit is read as no devices; a Docker volume size past float()'s
        # range is no size, and the volumes beside it keep theirs
        from storageforge_index.runtimes import docker, guests
        got = guests.parse_incus(['i\tc1,RUNNING,CONTAINER', 'd\tc1\t' + base64.b64encode(f'eth0:\n  type: nic\n  mtu: {"9" * 5000}\n'.encode()).decode()])
        self.assertEqual(got[0]['devices'], {})
        sizes = json.dumps([{'Name': 'a', 'Size': '9' * 400 + 'GB'}, {'Name': 'b', 'Size': '1.5GB'}, {'Name': 'c', 'Size': '1.2.3GB'}])
        eng = docker.parse_engine('@@engine\tdocker\troot\n@@volumes\n{"name":"a"}\n{"name":"b"}\n{"name":"c"}\n@@sizes\n' + sizes + '\n')
        self.assertEqual({v['name']: v['size'] for v in eng['volumes']}, {'a': None, 'b': 1500000000, 'c': None})

    def test_a_prometheus_count_or_a_docker_size_is_read_whole(self):
        # a Prometheus count and a Docker volume size are read only where the whole number is ASCII digits: none is read out of '²3',
        # 'x3', '1e3', another script's digits, '1_000' or '-5GB', and the counts and sizes beside them read as before
        from storageforge_index import tbadapters_b
        from storageforge_index.runtimes import docker
        for bad in ('\u00b23', 'x3', '1e3', '\u06633', '1_000'):
            got = tbadapters_b.read_api([f'prometheus\t {bad} "health":"up", 2 "health":"down",'])
            self.assertEqual(got['prometheus'], {'up': 0, 'down': 2, 'unknown': 0}, bad)
        got = tbadapters_b.read_api(['prometheus\t 3 "health":"up", 1 "health":"down", 4 "health":"unknown",'])      # as the scan prints it
        self.assertEqual(got['prometheus'], {'up': 3, 'down': 1, 'unknown': 4})
        sizes = {'a': '1e3GB', 'b': '\u06631.5GB', 'c': '\u00b21GB', 'd': '1_000GB', 'e': '-5GB', 'f': '1.5GB', 'g': '0B', 'h': '12.3kB',
                 'i': 'N/A', 'j': '2GiB'}
        eng = docker.parse_engine('@@engine\tdocker\troot\n@@volumes\n' + ''.join(f'{{"name":"{n}"}}\n' for n in sizes) + '@@sizes\n'
                                  + json.dumps([{'Name': n, 'Size': s} for n, s in sizes.items()]) + '\n')
        self.assertEqual({v['name']: v['size'] for v in eng['volumes']},
                         {'a': None, 'b': None, 'c': None, 'd': None, 'e': None, 'f': 1500000000, 'g': 0, 'h': 12300, 'i': None, 'j': 2 * 1024 ** 3})

    def chrony_measured(self) -> dict:
        units = ['Id=chronyd.service', 'LoadState=loaded', 'ActiveState=active', 'UnitFileState=enabled', '']
        tracking = ','.join(['t', 'C0A80001', 'ntp.example', '2', '1700000000.0', '0.25'] + ['0'] * 8 + ['Normal'])
        return self.measure(''.join(f'@@{k}\n' + '\n'.join(v) + '\n' for k, v in {
            'tb_units': units, 'tb_versions': ['v\tchronyd\tchronyd (chrony) version 4.5'], 'tb_chrony': [tracking]}.items()) + '@@end\n')

    def chrony_status(self, why) -> list[dict]:
        """chrony's status row as each Toolbox route that returns it gives it, each parsed as strict JSON."""
        rows = []
        for path in ('/api/toolbox/installed', '/api/toolbox/installed?host=nas', '/api/toolbox/installed/nas/chrony/status'):
            r = self.client.get(path)
            self.assertEqual(r.status_code, 200, (why, path))
            body = json.loads(r.get_data(as_text=True), parse_constant=lambda c: self.fail(f'{why}: {path}: not JSON: {c}'))
            rows.append(body['status'] if path.endswith('/status') else next(s for s in body['status'] if s['tool'] == 'chrony'))
        return rows

    def test_an_offset_past_its_bound_in_an_agents_pushed_reading(self):
        # an agent's pushed Toolbox reading is JSON from another machine: an offset of true, or of 1e306 (which times 1000 is an
        # infinity), is shown as no offset, and the Toolbox routes stay JSON a browser parses
        from storageforge_index import agentplugins
        reading = self.chrony_measured()
        for bad in (1e306, -1e306, 1e12, True):
            reading['toolbox']['chrony']['tracking']['offset'] = bad
            self.assertGreater(agentplugins.take_toolbox_status(self.conn, 'nas', {'readings': reading}, 1000), 0)
            for row in self.chrony_status(bad):
                self.assertEqual(row['metrics']['offset_ms'], 0, bad)
                self.assertEqual(next(x['value'] for x in row['tiles'] if x['label'] == 'In use'), 'ntp.example, stratum 2', bad)
        reading['toolbox']['chrony']['tracking']['offset'] = -0.000012345
        agentplugins.take_toolbox_status(self.conn, 'nas', {'readings': reading}, 1000)
        for row in self.chrony_status('a real offset'):
            self.assertEqual(row['metrics']['offset_ms'], -0.012)

    def test_a_status_row_an_earlier_release_wrote_with_nan(self):
        # an earlier release stored chrony's offset as NaN when a host printed 'nan', and that row stays until the host is measured
        # again: the Toolbox routes read it as none, so the page every host's Toolbox is on still loads
        self.chrony_measured()
        self.conn.execute("UPDATE toolbox_status SET metrics_json = :m, tiles_json = :t WHERE host = 'nas' AND tool_id = 'chrony'",
                          {'m': '{"sources": 0, "nts": 0, "offset_ms": NaN}',
                           't': '{"tiles": [{"label": "In use", "value": "ntp.example, stratum 2, +nan ms", "level": "ok", "n": -Infinity}], "read_at": Infinity}'})
        for row in self.chrony_status('a row with NaN'):
            self.assertIsNone(row['metrics']['offset_ms'])
            self.assertIsNone(row['read_at'])
            self.assertIsNone(row['tiles'][0]['n'])


def old_link() -> str | None:
    """The link of v0.6.11, where git can show it (not in a shallow clone)."""
    try:
        text = subprocess.run(['git', '-C', str(REPO), 'show', 'v0.6.11:storageforge-indexer/storageforge_index/sfcontroller.py'],
                              capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"^LINK = r'''(.*?)'''$", text, re.S | re.M)
    return m.group(1) if m else None


class OldLink(test_sfcontroller.Base):
    """A link from v0.6.11 refuses a want file that names a preshared key: the right refusal, and the controller says how to put it
    right (install the new link, then restart it) where the link's report alone did not."""

    def setUp(self):
        super().setUp()
        sfnetwork.create(self.conn, 'gabe')
        for i, (host, _) in enumerate(self.HOSTS, 2):
            sfnetwork.join(self.conn, host, 'gabe')
            pqnet.store(self.conn, host, [{'name': 'sf0', 'public_key': key(i), 'listen_port': 51903, 'peers': []}])
        sfnetwork.join_controller(self.conn, 'gabe')
        self.said(f'i\tsf0\t{key(1)}\t51903', version=None)       # as the link of v0.6.11 writes it: no version, no k lines
        sfnetwork.observe(self.conn)

    def check_says_what_to_do(self):
        c = sfnetwork.controller(self.conn)
        self.assertTrue(c['old'])
        self.assertIn('storageforge-index sfnet link', c['remedy'])
        self.assertIn('restart storageforge-sfnet-link', c['remedy'])
        kind, ref, title, detail, level = sfnetwork.problems(self.conn)['sfnet-link']
        self.assertEqual((kind, ref, level), ('sfnet-link', NAME, 'warn'))
        self.assertIn('earlier release', title)
        self.assertIn('storageforge-index sfnet link', detail)
        self.assertIn('restart storageforge-sfnet-link', detail)
        return c, detail

    def test_the_controller_warns_before_and_says_what_to_do_after_the_refusal(self):
        done = sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault)
        self.assertTrue((self.want / 'sf0.want').read_text().startswith('v\t2\n'))
        self.assertIn('storageforge-index sfnet link', done['warning'])
        self.said(f'x\t{sfcontroller.OLD_REFUSAL}', f'i\tsf0\t{key(1)}\t51903', version=None)
        c, detail = self.check_says_what_to_do()
        self.assertEqual(c['error'], sfcontroller.OLD_REFUSAL)
        self.assertIn(sfcontroller.OLD_REFUSAL, detail)
        self.assertFalse(any(p['ends'][NAME] is True for p in sfnetwork.psk_pairs(self.conn) if NAME in p['hosts']))
        # the inventory's row for each of the controller's pairs says to install the link, which nothing else can stand in for
        rows = [r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn)) if r['id'].startswith(f'sfnet-pair:{NAME}|')]
        self.assertEqual(len(rows), 2)
        for r in rows:
            self.assertEqual((r['status'], r['action']), ('needs-action', cryptoinventory.RELINK))
        for words in ('storageforge-index sfnet link', 'restart storageforge-sfnet-link', 'in Docker, recreate the sfnet service with the stack'):
            self.assertIn(words, rows[0]['action'], 'both ways a controller runs its link')
        # a link of this release that has not yet said it took the keys: the row says to plan and apply, as for any pair
        self.said(f'i\tsf0\t{key(1)}\t51903', *(f'k\tsf0\t{key(i)}\t1' for i in (2, 3)))
        rows = [r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn)) if r['id'].startswith(f'sfnet-pair:{NAME}|')]
        self.assertFalse(any(r['action'] == cryptoinventory.RELINK for r in rows), rows)

    def test_the_new_link_is_not_old(self):
        self.said(f'i\tsf0\t{key(1)}\t51903')
        self.assertNotIn('warning', sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault))
        self.assertFalse(sfnetwork.controller(self.conn)['old'])
        self.assertNotIn('sfnet-link', sfnetwork.problems(self.conn))
        self.said(f'i\tsf0\t{key(1)}\t51903', version=sfcontroller.LINK_VERSION + 1)
        self.assertFalse(sfnetwork.controller(self.conn)['old'], 'a newer link is not told to install an older one')

    def test_the_link_of_v0_6_11_itself(self):
        program = old_link()
        if program is None:
            self.skipTest('git cannot show v0.6.11 here (a shallow clone)')
        t = self.tmp / 'link'
        (t / 'bin').mkdir(parents=True)
        for name, body in (('wg', pqnet.LINK_WG), ('ip', pqnet.LINK_IP)):
            (t / 'bin' / name).write_text(body)
            (t / 'bin' / name).chmod(0o755)
        (self.tmp / 'old-link').write_text(program)
        sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault)
        r = subprocess.run(['bash', str(self.tmp / 'old-link'), 'once'], capture_output=True, text=True,
                           env={**os.environ, 'PATH': f'{t / "bin"}:{os.environ["PATH"]}', 'T': str(t), 'LINKPUB': key(1), 'TMPDIR': str(t),
                                'SF_WG_DIR': str(self.tmp / 'keys'), 'SF_WG_WANT': str(self.want), 'SF_WG_STATE': str(self.state)})
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(sfcontroller.report()['error'], sfcontroller.OLD_REFUSAL)
        self.check_says_what_to_do()


class OldLinkPage(test_wave_keys.SfnetDirectoryCase):
    """The network page, as the browser runs sfnetview.js against the real route: a link from an earlier release is told to be
    installed again, and the hint to apply the controller, which cannot help, is not shown while it refuses."""

    SCRIPT = r"""
globalThis.loadInfra = async () => {};
done(sfnFindings(await getJSON('/api/sfnet')).map((f) => `${f.level} ${f.text}`));
"""

    def setUp(self):
        super().setUp()
        self.want, self.state = self.tmp / 'want', self.tmp / 'state'
        self.want.mkdir()
        self.state.mkdir()
        env = mock.patch.dict(os.environ, {sfcontroller.WANT_ENV: str(self.want), sfcontroller.STATE_ENV: str(self.state)})
        env.start()
        self.addCleanup(env.stop)
        sfnetwork.join_controller(self.conn, 'admin')

    def said(self, *lines):
        (self.state / 'sf0.state').write_text('\n'.join((f't\t{int(time.time())}', *lines)) + '\n')

    def test_an_old_link_is_told_to_be_installed_again(self):
        admin = self.client()
        self.said(f'x\t{sfcontroller.OLD_REFUSAL}', f'i\tsf0\t{key(9)}\t51903')
        self.assertTrue(sfnetwork.controller(self.conn)['pending'])
        got, _ = self.page(admin, self.SCRIPT, ('infraview.js', 'sfnetview.js'))
        mine = [f for f in got if 'link' in f or 'controller' in f]
        self.assertEqual(len([f for f in mine if f.startswith('crit ')]), 1, got)
        said = next(f for f in mine if f.startswith('crit '))
        for words in ('earlier release', sfcontroller.OLD_REFUSAL, 'storageforge-index sfnet link', 'restart storageforge-sfnet-link'):
            self.assertIn(words, said)
        self.assertFalse(any('Apply it to the controller below' in f for f in got), got)
        # a link of this release that reports another problem: its words, and the hint to apply
        self.said(f'v\t{sfcontroller.LINK_VERSION}', 'x\tcould not bring sf0 up', f'i\tsf0\t{key(9)}\t51903')
        got, _ = self.page(admin, self.SCRIPT, ('infraview.js', 'sfnetview.js'))
        self.assertIn("crit The controller's link reports: could not bring sf0 up.", got)
        self.assertTrue(any('Apply it to the controller below' in f for f in got), got)
        self.assertFalse(any('earlier release' in f for f in got), got)


if __name__ == '__main__':
    unittest.main()
