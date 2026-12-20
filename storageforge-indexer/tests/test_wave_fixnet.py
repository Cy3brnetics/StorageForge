"""The fixnet round of the post-quantum work: WireGuard preshared keys that survive wg-quick (no '#' in any line it reads, and the
lines an earlier release wrote repaired), the TLS group a session is credited with only from the stack's own nginx, the default
proxy's group tuples, WireGuard peers outside SFNet and the controller's own TLS clients. Run against stand-ins, the real openssl and
a temporary database."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import json
import os
import re
import shlex
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml
from signin import sign_in

try:
    import test_routers
    import test_sfcontroller
    import test_sfnetwork
    import test_wave_pqnet as pqnet
except ImportError:      # run as tests.test_x from the project folder
    from tests import test_routers, test_sfcontroller, test_sfnetwork, test_wave_pqnet as pqnet
from storageforge_index import alerts, apiconn, changes, cryptoinventory, netdevice, rostranspiler, secretstore, server, steps_infra, tbadapters, tlspeers, users, vault
from storageforge_index.db import Database

key = pqnet.key


class Loader(yaml.SafeLoader):
    pass


Loader.add_constructor('!unsafe', lambda loader, node: loader.construct_scalar(node))
ADDR = pqnet.ADDR
# what the release before this one wrote, as wg-quick save left it on disk: cut at the '#' of ${f##*/}
OLD_LINE = 'PostUp = for f in /etc/wireguard/%i.psk/*; do [ -f "$f" ] || continue; k=${f'
OLD_WHOLE = ('PostUp = for f in /etc/wireguard/%i.psk/*; do [ -f "$f" ] || continue; k=${f##*/}; k=${k//_//}; k=${k//-/+}; '
             'wg show %i peers | grep -qxF -- "$k" && wg set %i peer "$k" preshared-key "$f"; done; true')


class WgPskLine(pqnet.PskStepBase):
    """The PostUp line of a member whose interface StorageForge made, as wg-quick reads it, and the line an earlier release wrote
    put right by the next run of the wg-peer step, even where the peer itself is settled."""

    def kept(self):
        return self.t / 'etc' / 'sf0.psk' / key(1).replace('/', '_').replace('+', '-')

    def broken_member(self, line):
        """A member that ran the earlier release: the kept key on disk, its peer holding it, and that release's line in the file."""
        (self.t / 'etc' / 'sf0.storageforge').write_text('')
        self.kept().parent.mkdir(mode=0o700, exist_ok=True)
        self.kept().write_text(self.psk + '\n')
        (self.t / 'psks').write_text(f'{key(1)}\t{self.psk}\n')
        (self.t / 'etc' / 'sf0.conf').write_text(f'[Interface]\n{line}\nPostUp = wg set %i private-key /etc/wireguard/sf0.key\n')

    def test_the_line_an_earlier_release_wrote_fails_as_wg_quick_reads_it(self):
        env = {**os.environ, 'PATH': f'{self.t / "bin"}:{os.environ["PATH"]}', 'T': str(self.t)}
        for line in (OLD_LINE, OLD_WHOLE):
            self.assertNotEqual(pqnet.wg_quick_up(f'[Interface]\n{line}\n', 'sf0', env).returncode, 0, line)

    def test_a_settled_peer_still_gets_the_line_put_right(self):
        for line in (OLD_LINE, OLD_WHOLE):
            with self.subTest(line=line[-20:]):
                self.broken_member(line)
                report = self.apply(apply=False, deliver=False)
                self.assertIn('ok: that peer is on sf0', report)
                self.assertIn('would: hand wg the kept preshared keys of sf0', report, 'a report says the line needs putting right')
                self.assertIn(line, (self.t / 'etc' / 'sf0.conf').read_text(), 'and changes nothing')
                self.assertFalse(self.program.exists())
                out = self.apply()
                self.assertIn('ok: that peer is on sf0', out)
                self.assertIn('changed: hand wg the kept preshared keys of sf0', out)
                conf = (self.t / 'etc' / 'sf0.conf').read_text()
                self.assertNotIn('#', conf)
                self.assertNotIn('%i.psk', conf)
                self.assertEqual([x for x in conf.splitlines() if x.startswith('PostUp')],
                                 [f'PostUp = {self.program} %i {self.t / "etc"}', 'PostUp = wg set %i private-key /etc/wireguard/sf0.key'])
                self.assertEqual(self.program.read_text(), steps_infra.WG_PSK_PROGRAM)
                env = {**os.environ, 'PATH': f'{self.t / "bin"}:{os.environ["PATH"]}', 'T': str(self.t)}
                before = len(self.said())
                r = pqnet.wg_quick_up(conf, 'sf0', env)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(f'set sf0 peer {key(1)} preshared-key {self.kept()}', self.said()[before:])
                self.assertEqual(self.apply().count('changed:'), 0, 'once put right, a run changes nothing')
                self.program.unlink()

    @unittest.skipUnless(shutil.which('wg-quick'), 'wg-quick is not installed here (CI has it)')
    def test_wg_quick_itself_strips_the_written_configuration(self):
        if os.geteuid() != 0 and subprocess.run(['sudo', '-n', 'true'], capture_output=True).returncode != 0:
            self.skipTest('wg-quick strip runs itself under sudo, which asks for a password here')
        self.broken_member(OLD_LINE)
        self.apply()
        conf = self.tmp / 'strip' / 'sf0.conf'
        conf.parent.mkdir(exist_ok=True)
        conf.write_text((self.t / 'etc' / 'sf0.conf').read_text())
        conf.chmod(0o600)
        r = subprocess.run(['wg-quick', 'strip', str(conf)], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('[Interface]', r.stdout)
        self.assertNotIn('PostUp', r.stdout, 'wg-quick took the PostUp lines as its own, whole')

    def test_a_program_left_by_another_release_is_written_again(self):
        self.broken_member(f'PostUp = {self.program} %i {self.t / "etc"}')
        self.program.write_text('#!/bin/sh\nexit 1\n')
        self.program.chmod(0o755)
        self.assertIn('changed: hand wg the kept preshared keys of sf0', self.apply())
        self.assertEqual(self.program.read_text(), steps_infra.WG_PSK_PROGRAM)
        self.assertEqual(stat.S_IMODE(self.program.stat().st_mode), 0o755)

    def test_the_program_passes_bash_and_shellcheck_and_keeps_the_interface_up_when_a_key_fails(self):
        f = self.tmp / 'storageforge-wg-psk'
        f.write_text(steps_infra.WG_PSK_PROGRAM)
        self.assertEqual(subprocess.run(['bash', '-n', str(f)], capture_output=True, text=True).stderr, '')
        sc = shutil.which('shellcheck') or shutil.which('shellcheck', path=str(Path(os.sys.executable).parent))
        if sc:
            r = subprocess.run([sc, '-s', 'bash', str(f)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)
            steps = changes.bash_fn(steps_infra.BASH, 'wg_psk_hook', 'wg_psk_program', 'wg_route_sweep', 't_wg_interface', 't_wg_peer')
            r = subprocess.run([sc, '-s', 'bash', '-e', 'SC2154', '-'], input=steps, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)
        # a wg that refuses the key: the hook says so and wg-quick goes on, so the interface stays up without it
        self.broken_member(f'PostUp = {self.program} %i {self.t / "etc"}')
        self.program.write_text(steps_infra.WG_PSK_PROGRAM)
        self.program.chmod(0o755)
        (self.t / 'bin' / 'wg').write_text('#!/bin/bash\ncase "$1 $3" in "show peers") echo ' + shlex.quote(key(1)) + ';; *) [ "$1" = set ] && exit 1;; esac\n')
        r = subprocess.run([str(self.program), 'sf0', str(self.t / 'etc')], capture_output=True, text=True,
                           env={**os.environ, 'PATH': f'{self.t / "bin"}:{os.environ["PATH"]}'})
        self.assertEqual(r.returncode, 0)
        self.assertIn('could not set the preshared key of peer', r.stderr)
        self.assertNotIn(self.psk, r.stdout + r.stderr)

    def test_the_playbook_puts_the_line_right_too(self):
        self.broken_member(OLD_LINE)
        (self.t / 'secrets').mkdir(mode=0o700)
        (self.t / 'secrets' / self.name).write_text(self.psk + '\n')
        book = yaml.load(changes.ansible(self.conn, changes.normalize({'name': 'p', 'tasks': [self.task]})), Loader=Loader)[0]['tasks']
        cmd = next(t['ansible.builtin.shell']['cmd'] for t in book if 'ansible.builtin.shell' in t and 't_wg_peer ' in t['ansible.builtin.shell']['cmd'])
        r = subprocess.run(['bash', '-c', cmd], capture_output=True, text=True,
                           env={**os.environ, 'PATH': f'{self.t / "bin"}:{os.environ["PATH"]}', 'T': str(self.t), 'SF_SECRET_DIR': str(self.t / 'secrets'),
                                'SF_WG_DIR': str(self.t / 'etc'), 'SF_WG_PSK_PROGRAM': str(self.program)})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('changed: hand wg the kept preshared keys of sf0', r.stdout)
        self.assertIn(f'PostUp = {self.program} %i {self.t / "etc"}', (self.t / 'etc' / 'sf0.conf').read_text())
        self.assertEqual(self.program.read_text(), steps_infra.WG_PSK_PROGRAM)


class WgInterfacePskLine(unittest.TestCase):
    """t_wg_interface on a member that keeps preshared keys: a rewritten file gets this release's line, never the old one copied."""
    SECRET = test_sfnetwork.InterfaceStep.SECRET

    def setUp(self):
        test_sfnetwork.InterfaceStep.setUp(self)
        self.program = self.tmp / 'sbin' / 'storageforge-wg-psk'
        self.program.parent.mkdir()
        self.env['SF_WG_PSK_PROGRAM'] = str(self.program)

    def run_step(self, apply=True, **params):
        plan = changes.normalize({'name': 'p', 'tasks': [{'type': 'wg-interface', 'host': 'nas', 'params': {'iface': 'sf0', 'address': '10.203.0.2/20', 'port': '51903'} | params}]})
        p = plan['tasks'][0]['params']
        body = changes.bash_fn(steps_infra.BASH, 'wg_psk_hook', 'wg_psk_program', 't_wg_interface')
        call = ' '.join(shlex.quote(str(p.get(a) or '')) for a in changes.ARGS['wg-interface'])
        act = 'act() { echo "changed: $*"; }' if apply else 'act() { echo "would: $*"; return 1; }'
        prelude = f'ok() {{ echo "ok: $*"; }}; conflict() {{ echo "conflict: $*"; }}; info() {{ echo "info: $*"; }}; {act}; try() {{ "$@"; }}; durable() {{ :; }}\n'
        ran = subprocess.run(['bash', '-c', prelude + body + f'\nt_wg_interface {call}\n'], capture_output=True, text=True, env=self.env)
        self.assertEqual(ran.stderr, '')
        return ran.stdout

    def member(self, line):
        self.etc.mkdir(mode=0o700)
        (self.etc / 'sf0.storageforge').write_text('')
        (self.etc / 'sf0.psk').mkdir(mode=0o700)
        (self.etc / 'sf0.conf').write_text(f'[Interface]\nAddress = 10.203.0.1/20\nListenPort = 51903\n{line}\nPostUp = wg set %i private-key x\n')

    def test_a_moved_interface_is_written_with_the_line_of_this_release(self):
        self.member(OLD_LINE)
        out = self.run_step()
        self.assertIn('changed: make sf0 at 10.203.0.2/20', out)
        conf = (self.etc / 'sf0.conf').read_text()
        self.assertNotIn('#', conf)
        self.assertNotIn('%i.psk', conf)
        self.assertEqual(len([x for x in conf.splitlines() if 'storageforge-wg-psk' in x]), 1, conf)
        self.assertIn(f'PostUp = {self.program} %i {self.etc}', conf)
        self.assertEqual(self.program.read_text(), steps_infra.WG_PSK_PROGRAM)
        self.assertEqual(pqnet.wg_quick_hooks(conf, 'sf0')[0], f'{self.program} sf0 {self.etc}')

    def test_an_interface_that_is_up_gets_the_line_put_right(self):
        self.member(OLD_WHOLE)
        self.run_step()                       # brought up: its file is rewritten
        conf = (self.etc / 'sf0.conf').read_text()
        (self.etc / 'sf0.conf').write_text(conf.replace(f'PostUp = {self.program} %i {self.etc}', OLD_LINE))
        out = self.run_step(apply=False)
        self.assertIn('ok: sf0 is up at 10.203.0.2/20', out)
        self.assertIn('would: hand wg the kept preshared keys of sf0', out)
        out = self.run_step()
        self.assertIn('changed: hand wg the kept preshared keys of sf0', out)
        self.assertNotIn('%i.psk', (self.etc / 'sf0.conf').read_text())
        self.assertEqual(self.run_step().strip(), 'ok: sf0 is up at 10.203.0.2/20 on port 51903, public key PUBLIC-OF-sf0')

    def test_without_kept_keys_there_is_no_line_and_no_program(self):
        self.run_step()
        self.assertNotIn('storageforge-wg-psk', (self.etc / 'sf0.conf').read_text())
        self.assertFalse(self.program.exists())


class PskProof(pqnet.PskStepBase):
    """A pair key counts as held only once the host proved wg took it: the wg-peer step's line, kept from the apply's output whatever
    the run's end. A release onto the runner's stdin (secret_deliveries) happens before any step runs, and is not proof."""

    def test_the_step_says_so_only_once_wg_has_the_key(self):
        out = self.apply()
        self.assertIn(f'storageforge-psk-set {self.name}', out.splitlines())
        (self.t / 'psks').write_text(f'{key(1)}\t{self.psk}\n')
        self.assertIn(f'storageforge-psk-set {self.name}', self.apply().splitlines(), 'an apply that finds it in place proves it too')
        self.assertNotIn('storageforge-psk-set', self.apply(apply=False, deliver=False), 'a report reads no key, and proves nothing')
        (self.t / 'psks').write_text(f'{key(1)}\t(none)\n')
        (self.t / 'bin' / 'wg').write_text(pqnet.WG_STANDIN.replace('if [ "$1" = set ]; then', 'if [ "$1" = set ]; then exit 1; fi; if false; then'))
        out = self.apply()
        self.assertIn('failed: wg set', out)
        self.assertNotIn('storageforge-psk-set', out, 'a set that failed proves nothing')

    def test_a_release_without_the_line_leaves_the_pair_pending_and_restaged(self):
        names = {h: dict(peers) for h, peers in pqnet.sfnetwork._psk_of(self.conn).items()}
        # the apply released every key (stream records that) and the readings show a key on each peer: pi's step failed, so pi kept
        # the keys it had and never said it took the new ones
        for host, peers in names.items():
            for name in peers.values():
                pqnet.secretstore.delivered(self.conn, name, host, 'wg-peer', 'plan')
                if host != 'pi':
                    pqnet.sfnetwork.record_installs(self.db, host, [name], f'noise\nstorageforge-psk-set {name}\n')
        self.settled(psk={1: True, 2: True, 3: True})
        pairs = self.pairs()
        self.assertTrue(pairs[('ctl', 'nas')]['ok'])
        self.assertEqual(pairs[('ctl', 'pi')]['ends'], {'ctl': True, 'pi': False})
        self.assertFalse(pairs[('nas', 'pi')]['ok'])
        self.assertEqual(sorted(tuple(p['hosts']) for p in pqnet.sfnetwork.pairs_without_psk(self.conn)), [('ctl', 'pi'), ('nas', 'pi')])
        again = self.plan()
        self.assertIsNotNone(again, 'the next plan sets pi again')
        self.assertEqual(sorted((t['host'], t['params']['pubkey']) for t in again['tasks'] if t['type'] == 'wg-peer'),
                         [('pi', key(1)), ('pi', key(2))])
        for name in names['pi'].values():
            pqnet.sfnetwork.record_installs(self.db, 'pi', [name], f'storageforge-psk-set {name}\n')
        self.assertTrue(all(p['ok'] for p in self.pairs().values()))
        self.assertIsNone(self.plan())

    def test_a_key_on_both_ends_that_no_apply_confirmed_reads_as_not_yet_confirmed(self):
        # as every pair reads right after the upgrade: secret_installs starts empty, and the readings show a key on each peer
        self.settled(psk={1: True, 2: True, 3: True})
        pairs = {tuple(p['hosts']): p for p in pqnet.sfnetwork.psk_pairs(self.conn)}
        self.assertTrue(all(not p['ok'] and p['pending'] for p in pairs.values()), pairs)
        self.assertEqual(pairs[('ctl', 'nas')]['unconfirmed'], ['ctl', 'nas'])
        kind, _, title, detail, level = pqnet.sfnetwork.problems(self.conn)['sfnet-psk']
        self.assertIn('not yet confirmed', title)
        self.assertNotIn('without a preshared key', title)
        self.assertIn('deploy', detail)
        rows = {r['id']: r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn)) if r['id'].startswith('sfnet-pair:')}
        self.assertTrue(rows)
        for r in rows.values():
            self.assertEqual(r['status'], 'needs-action')
            self.assertNotEqual(r['mechanism'], 'X25519 alone', r)
            self.assertIn('not yet confirmed', r['detail'])
        # one end shows no key: that pair is without one, and the warning says so
        self.read('pi', 3, {1: [pqnet.ADDR[1]], 2: [pqnet.ADDR[2]]}, {1: False, 2: True})
        pairs = {tuple(p['hosts']): p for p in pqnet.sfnetwork.psk_pairs(self.conn)}
        self.assertFalse(pairs[('ctl', 'pi')]['pending'])
        self.assertTrue(pairs[('nas', 'pi')]['pending'])
        _, _, title, _, _ = pqnet.sfnetwork.problems(self.conn)['sfnet-psk']
        self.assertIn('1 pair(s) on the storage network without a preshared key', title)
        self.assertIn('2 not yet confirmed', title)
        row = next(r for r in cryptoinventory.rows(cryptoinventory.inventory(self.conn)) if r['id'] == 'sfnet-pair:ctl|pi')
        self.assertEqual(row['mechanism'], 'X25519 alone')

    def test_the_apply_keeps_the_line_whatever_the_run_ended_with_and_only_for_its_own_keys(self):
        items = changes.deploy_items(self.db, self.conn, self.plan_, 'apply', 'gabe')
        nas = next(it for it in items if it.get('host') == 'nas' and 'script' in it)
        other = pqnet.sfnetwork.psk_secret_name('a\nb', 7)
        nas['on_fail']({'status': 'failed', 'output': f'storageforge-psk-set {self.name}\nstorageforge-psk-set {other}\n'
                                                      f'  conflict: a later step failed\n'})
        self.assertEqual(self.conn.all("SELECT name, host, step FROM secret_installs"), [(self.name, 'nas', 'wg-peer')])
        report = changes.deploy_items(self.db, self.conn, self.plan_, 'check', 'gabe')
        self.assertFalse(any('on_fail' in it for it in report), 'a report proves nothing')

    def test_a_pair_made_again_under_its_old_name_is_not_proved_by_the_old_line(self):
        pair = next(iter(pqnet.sfnetwork._psk_state(self.conn)['pairs'].values()))
        self.conn.execute("INSERT INTO secret_installs (name, host, step, installed_at) VALUES (:n, 'nas', 'wg-peer', :t)",
                          {'n': pair['secret'], 't': pair['made_at'] - 3600})
        self.assertNotIn((pair['secret'], 'nas'), pqnet.sfnetwork._psk_given(self.conn))


class LinkProof(test_sfcontroller.Base):
    """The controller's end of a pair holds the current key once its link reports that wg took it, by name, after the key was made:
    asking for it (controller/apply writes the want file) proves nothing, since the link may refuse it or stop before it."""

    def setUp(self):
        super().setUp()
        from storageforge_index import sfnetwork
        sfnetwork.create(self.conn, 'gabe')
        for i, (host, _) in enumerate(self.HOSTS, 2):
            sfnetwork.join(self.conn, host, 'gabe')
        sfnetwork.join_controller(self.conn, 'gabe')
        self.said(f'i\tsf0\t{key(1)}\t51903')
        sfnetwork.observe(self.conn)

    def link_said(self, refs, error=None, version=test_sfcontroller.sfcontroller.LINK_VERSION):
        """The link's report: each host's peer with a key set, and the name of the key it says wg took (None: it names none)."""
        lines = [f'i\tsf0\t{key(1)}\t51903']
        lines += [f'k\tsf0\t{key(i)}\t1' + (f'\t{refs[h]}\t{int(time.time())}' if refs.get(h) else '') for i, h in ((2, 'nas'), (3, 'pi'))]
        lines += [f'a\tsf0\t{key(i)}\t{self.address(h)}/32' for i, h in ((2, 'nas'), (3, 'pi'))]
        self.said(*([f'x\t{error}'] if error else []), *lines, version=version)

    def address(self, host):
        from storageforge_index import sfnetwork
        return next(m['address'] for m in sfnetwork.load(self.conn)['members'] if m['host'] == host)

    def ends(self):
        from storageforge_index import sfnetwork
        return {frozenset(p['hosts']): p for p in sfnetwork.psk_pairs(self.conn)}

    def seed(self):
        from storageforge_index import sfcontroller, sfnet, sfnetwork
        mine = next(m for m in sfnetwork.load(self.conn)['members'] if m['host'] == sfcontroller.NAME)
        self.assertEqual(mine['public_key'], key(1))
        for i, (host, _) in enumerate(self.HOSTS, 2):
            pqnet.store(self.conn, host, [{'name': 'sf0', 'public_key': key(i), 'listen_port': 51903,
                                           'peers': [{'public_key': key(1), 'allowed_ips': [mine['address'] + '/32'], 'psk': True}]}])
        sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault)
        names = {h: sfnetwork.psk_secret_name(sfnet.pair_key(sfcontroller.NAME, h), 1) for h in ('nas', 'pi')}
        for h, n in names.items():          # each host's end proved, as its wg-peer step does
            sfnetwork.record_installs(self.db, h, [n], f'storageforge-psk-set {n}\n')
        return names

    def test_a_new_key_waits_for_the_link_to_say_it_took_it(self):
        from storageforge_index import sfcontroller, sfnet, sfnetwork
        NAME = sfcontroller.NAME
        names = self.seed()
        pair = frozenset((NAME, 'nas'))
        self.link_said({})
        self.assertEqual(self.ends()[pair]['ends'][NAME], False, 'asked for, and the link has not said it took it')
        self.assertTrue(self.ends()[pair]['pending'])
        self.link_said(names)
        self.assertIs(self.ends()[pair]['ends'][NAME], True)
        sfnetwork.renew_psk(self.conn, 'gabe', 'nas')
        sfnetwork._ensure_psk(self.conn, sfnetwork.load(self.conn), 'gabe', self.open_vault)     # as the next plan does
        self.assertIs(self.ends()[pair]['ends'][NAME], False, 'the link still has the old key: pending until controller/apply')
        self.assertTrue(sfnetwork.controller(self.conn)['pending'])
        sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault)
        new = sfnetwork.psk_secret_name(sfnet.pair_key(NAME, 'nas'), 2)
        self.assertIn(new, (self.want / 'sf0.want').read_text())
        sfnetwork.record_installs(self.db, 'nas', [new], f'storageforge-psk-set {new}\n')
        self.assertIs(self.ends()[pair]['ends'][NAME], False, 'the want file names the new key, and the link has not taken it yet')
        self.link_said({**names, 'nas': new})
        self.assertIs(self.ends()[pair]['ends'][NAME], True)
        self.assertTrue(self.ends()[pair]['ok'])

    def test_a_link_that_stops_with_the_old_key_on_the_peer_does_not_hold_the_new_one(self):
        from storageforge_index import cryptoinventory as inv, sfcontroller, sfnet, sfnetwork
        NAME = sfcontroller.NAME
        names = self.seed()
        self.link_said(names)
        sfnetwork.renew_psk(self.conn, 'gabe', 'nas')
        sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault)
        new = sfnetwork.psk_secret_name(sfnet.pair_key(NAME, 'nas'), 2)
        sfnetwork.record_installs(self.db, 'nas', [new], f'storageforge-psk-set {new}\n')     # nas took its end
        # the link could not read the new key: it stopped, the old key is still on the peer and it says so
        error = 'a preshared key the controller named cannot be read here: the link needs the group of the controller'
        self.link_said(names, error=error)
        pair = self.ends()[frozenset((NAME, 'nas'))]
        self.assertIsNot(pair['ends'][NAME], True)
        self.assertIs(pair['ends']['nas'], True)
        self.assertFalse(pair['ok'])
        self.assertIn(frozenset((NAME, 'nas')), {frozenset(p['hosts']) for p in sfnetwork.pairs_without_psk(self.conn)})
        row = next(r for r in inv.rows(inv.inventory(self.conn)) if r['id'] == f'sfnet-pair:{NAME}|nas')
        self.assertEqual(row['status'], 'needs-action')
        self.assertIn('sfnet-psk', sfnetwork.problems(self.conn))
        kind, ref, title, detail, level = sfnetwork.problems(self.conn)['sfnet-link']
        self.assertEqual((kind, ref, level), ('sfnet-link', NAME, 'warn'))
        self.assertIn(error, detail)
        self.assertTrue(self.ends()[frozenset((NAME, 'pi'))]['ok'], 'the pair it did not touch is still held')

    def test_a_name_reported_from_before_the_key_was_made_proves_nothing(self):
        from storageforge_index import sfcontroller, sfnetwork
        names = self.seed()
        made = sfnetwork._psk_state(self.conn)['pairs']
        stamp = min(r['made_at'] for r in made.values()) - 3600
        self.said(f'i\tsf0\t{key(1)}\t51903', *(f'k\tsf0\t{key(i)}\t1\t{names[h]}\t{stamp}' for i, h in ((2, 'nas'), (3, 'pi'))))
        self.assertFalse(any((n, sfcontroller.NAME) in sfnetwork._psk_given(self.conn) for n in names.values()))
        # and a name reported for another peer than its pair's proves nothing either
        self.said(f'i\tsf0\t{key(1)}\t51903', f'k\tsf0\t{key(2)}\t1\t{names["pi"]}\t{int(time.time())}')
        self.assertNotIn((names['pi'], sfcontroller.NAME), sfnetwork._psk_given(self.conn))

    def test_a_member_in_rotation_holds_the_key_on_every_entry_the_link_lists(self):
        from storageforge_index import sfcontroller, sfnet, sfnetwork
        NAME = sfcontroller.NAME
        names = self.seed()
        sfnetwork.observe(self.conn)
        network = sfnetwork.load(self.conn)
        sfnet.rotate(network, 'nas', key(8))           # nas has two entries on the link now: its key, which has its address, and the next
        sfnetwork._save(self.conn, network, 'gabe')
        sfnetwork.renew_psk(self.conn, 'gabe', 'nas')
        sfnetwork._ensure_psk(self.conn, sfnetwork.load(self.conn), 'gabe', self.open_vault)
        new = sfnetwork.psk_secret_name(sfnet.pair_key(NAME, 'nas'), 2)
        sfnetwork.record_installs(self.db, 'nas', [new], f'storageforge-psk-set {new}\n')
        now = int(time.time())

        def end(*entries, carrier=2):
            """The link lists entries (key number, the name it says wg took); carrier is the entry with nas's address."""
            self.said(f'i\tsf0\t{key(1)}\t51903', f'k\tsf0\t{key(3)}\t1\t{names["pi"]}\t{now}', f'a\tsf0\t{key(3)}\t{self.address("pi")}/32',
                      *(f'k\tsf0\t{key(i)}\t1' + (f'\t{n}\t{now}' if n else '') for i, n in entries),
                      *([f'a\tsf0\t{key(carrier)}\t{self.address("nas")}/32'] if carrier else []))
            return self.ends()[frozenset((NAME, 'nas'))]['ends'][NAME]
        self.assertIsNot(end((2, None), (8, new)), True, 'the set on the entry that carries the handshake failed')
        self.assertIsNot(end((2, names['nas']), (8, new)), True, 'that entry still has the old key')
        self.assertIsNot(end((2, new), (8, None)), True, 'the entry the switch moves to has no key the link gave it')
        self.assertIs(end((2, new), (8, new)), True)
        self.assertIs(end((2, new)), True, 'the next key not yet on the link: it takes the key with its entry')
        # the switch: the plan asks for the next key alone, with the address (RealLinkProof runs it through the link itself)
        self.assertIs(end((8, new), carrier=8), True)
        self.assertIsNot(end((8, None), carrier=8), True, 'the entry with the address has no key the link gave it')
        self.assertIsNot(end((8, names['nas']), carrier=8), True, 'the entry with the address still has the old key')
        self.assertIsNot(end((8, new)), True, 'the address is on an entry the link does not list with a key')
        self.assertIsNot(end((2, new), (8, new), carrier=None), True, 'no entry carries the address: no handshake to hold it')

    def test_a_link_from_before_the_names_leaves_the_end_pending(self):
        from storageforge_index import sfcontroller
        self.seed()
        self.link_said({}, version=None)
        pair = self.ends()[frozenset((sfcontroller.NAME, 'nas'))]
        self.assertEqual((pair['ends'][sfcontroller.NAME], pair['pending']), (False, True))


class PskNotRotated(pqnet.PskBase):
    """A WireGuard preshared key is renewed as a new key with both ends staged, never rotated in place by the generic Secrets rotation,
    which would change /run on the hosts and never wg."""

    def setUp(self):
        super().setUp()
        self.plan()
        self.name = next(iter(pqnet.sfnetwork._psk_state(self.conn)['pairs'].values()))['secret']
        pqnet.secretstore.delivered(self.conn, self.name, 'nas', 'wg-peer', 'plan')
        ready = mock.patch('storageforge_index.deploy.ready', return_value=True)
        ready.start()
        self.addCleanup(ready.stop)

    def test_a_pair_key_is_marked_when_made_and_its_rotation_refused_with_the_way_to_renew_it(self):
        ss = pqnet.secretstore
        self.assertEqual(ss.meta(self.conn, self.name)['kind'], 'wireguard-psk')
        plan = ss.rotate_plan(self.conn, self.name)
        self.assertTrue(any('New preshared keys' in b and '/api/sfnet/psk' in b for b in plan['blocked']), plan['blocked'])
        before = self.value(self.name, 'nas')
        with self.open_vault() as v, mock.patch.object(ss, '_phase', side_effect=AssertionError('no host is touched')):
            got = ss.rotate(self.db, self.conn, v, self.name, 'gabe')
        self.assertFalse(got['rotated'])
        self.assertNotIn('value', got)
        self.assertEqual(self.value(self.name, 'nas'), before, 'the vault keeps the key both ends hold')
        self.assertNotIn('wireguard-psk', [k['kind'] for k in ss.kinds()], 'and nobody makes one by hand')

    def test_one_an_earlier_release_made_is_refused_too_and_a_device_peer_gets_its_own_pointer(self):
        ss = pqnet.secretstore
        self.conn.execute("UPDATE device_credentials SET secret_kind = 'wireguard' WHERE name = :n", {'n': self.name})
        self.assertTrue(any('New preshared keys' in b for b in ss.rotate_plan(self.conn, self.name)['blocked']))
        with self.open_vault() as v:
            ss.make(v, self.conn, 'wg-psk-0123456789abcdef-1', 'wireguard', policy={'hosts': ['nas'], 'steps': ['wg-peer']})
            ss.make(v, self.conn, 'my-wireguard-key', 'wireguard', policy={'hosts': ['nas'], 'steps': ['wg-peer']})
            ss.make(v, self.conn, 'wg-psk-but-not-for-wg', 'wireguard', policy={'hosts': ['nas'], 'steps': ['secret-file']})
        self.assertTrue(any('add the peer again' in b for b in ss.rotate_plan(self.conn, 'wg-psk-0123456789abcdef-1')['blocked']))
        self.assertEqual(ss.rotate_plan(self.conn, 'my-wireguard-key')['blocked'], [], 'any other WireGuard key still rotates')
        self.assertEqual(ss.rotate_plan(self.conn, 'wg-psk-but-not-for-wg')['blocked'], [])

    def test_adding_a_value_under_its_name_is_refused_too(self):
        ss = pqnet.secretstore
        users.create(self.conn, 'admin', pqnet.PW, 'admin')
        c = server.create_app(server.App(self.db), pqnet.SECRET).test_client()
        self.assertEqual(sign_in(c, 'admin').status_code, 200)
        before, kind = self.value(self.name, 'nas'), ss.meta(self.conn, self.name)
        r = c.post('/api/keys/secrets', json={'name': self.name, 'value': 'D' * 43 + '='})
        self.assertEqual(r.status_code, 400, r.get_json())
        self.assertIn('New preshared keys', r.get_json()['error'])
        self.assertEqual(self.value(self.name, 'nas'), before, 'the vault keeps the key both ends hold')
        self.assertEqual(ss.meta(self.conn, self.name), kind, 'and its mark, so the rotation stays refused')
        self.assertTrue(ss.rotate_plan(self.conn, self.name)['blocked'])
        with self.open_vault() as v:
            ss.make(v, self.conn, 'wg-psk-0123456789abcdef-1', 'wireguard', policy={'hosts': ['nas'], 'steps': ['wg-peer']})
            with self.assertRaisesRegex(ss.SecretError, 'add the peer again'):
                ss.put_given(v, self.conn, 'wg-psk-0123456789abcdef-1', 'E' * 43 + '=')     # vault secret-add, the same refusal
            ss.make(v, self.conn, 'my-wireguard-key', 'wireguard', policy={'hosts': ['nas'], 'steps': ['wg-peer']})
            ss.put_given(v, self.conn, 'my-wireguard-key', 'F' * 43 + '=')
        self.assertEqual(ss.meta(self.conn, 'my-wireguard-key')['origin'], 'given', 'any other secret is still replaced')


def nginx_group_header(port: int) -> str:
    """What the stack's nginx sends the app as X-SF-TLS-Group on a connection to this port, worked out from nginx-http.conf the way
    nginx's rewrite module runs it: the server's set and if ($server_port = N) lines in order, then the header's variable."""
    text = (pqnet.DOCKER / 'nginx-http.conf').read_text().replace('include nginx-shared.conf;', (pqnet.DOCKER / 'nginx-shared.conf').read_text())
    text = text.replace('include nginx-signin.conf;', (pqnet.DOCKER / 'nginx-signin.conf').read_text())
    text = re.sub(r'#[^\n]*', '', text)                   # with what the servers include (the group's set and if) in its place
    # the server that signs people in on this port (the published listener's, or the tailscale container's)
    blocks = [text[m.start():] for m in re.finditer(r'\bserver \{', text)]
    server = next((b for b in blocks if port in [int(p) for p in re.findall(r'^\s*listen\s+(\d+)\s+ssl;', b[:b.index('location')], re.M)]), None)
    if server is None:
        raise AssertionError(f'nginx signs nobody in on {port}')
    head = server[:server.index('location /')]
    seen = {'$ssl_curve': '<negotiated>', '$server_port': str(port)}
    for m in re.finditer(r'if \(\$server_port = (\d+)\)\s*\{([^}]*)\}|^\s*set\s+(\$\w+)\s+(\S+);', head, re.M):
        if m[1]:
            if m[1] == str(port):
                for var, value in re.findall(r'set\s+(\$\w+)\s+(\S+);', m[2]):
                    seen[var] = seen.get(value, value)
        else:
            seen[m[3]] = seen.get(m[4], m[4])
    hop = re.sub(r'#[^\n]*', '', (pqnet.DOCKER / 'nginx-app-hop.conf').read_text())      # the headers every location to the app sets
    var = dict(re.findall(r'proxy_set_header\s+(X-SF-TLS-[A-Za-z]+)\s+(\S+);', server + hop))['X-SF-TLS-Group']
    return seen.get(var, var)


class TlsHeadersTrusted(pqnet.VisibleBase):
    """X-SF-TLS-* is believed only from the stack's own nginx: a named proxy that is the peer, one hop, and the opt-in that says the
    proxy overwrites the headers. A request the tailscale sidecar relays is told apart by nginx, never by the client."""

    def test_with_no_proxy_named_a_spoofed_header_is_not_believed(self):
        for tls_headers in (False, True):
            # the sign-in's identity headers are trusted from 10.0.0.9 here (STORAGEFORGE_AUTH_TRUSTED): what is checked is the TLS headers
            client, r, last = self.login(self.app(hops=1, proxy='', tls_headers=tls_headers, auth_trusted='10.0.0.9'), '10.0.0.9')
            self.assertEqual(r.status_code, 200)
            self.assertEqual(last['detail']['tls'], 'signed in over not known (not through the proxy)')
            self.assertEqual(self.me(client, '10.0.0.9')['kind'], 'unknown')

    def test_a_named_proxy_without_the_opt_in_is_not_believed_either(self):
        client, r, last = self.login(self.app(tls_headers=False), '127.0.0.2')
        self.assertEqual(last['detail']['tls'], 'signed in over not known (not through the proxy)')
        self.assertEqual(self.me(client, '127.0.0.2')['kind'], 'unknown')

    def test_a_host_report_through_an_untrusted_proxy_records_nothing(self):
        import hashlib
        token = 'r' * 40
        pqnet.alerts.set_setting(self.conn, 'security.host:nas', {'token_sha': hashlib.sha256(token.encode()).hexdigest(), 'host': 'nas'}, 'test')
        for web, peer in ((self.app(hops=1, proxy=''), '10.0.0.9'), (self.app(tls_headers=False), '127.0.0.2')):
            r = web.test_client().post('/api/security/report', json={'lines': []}, environ_base={'REMOTE_ADDR': peer},
                                       headers={'Authorization': f'Bearer {token}', 'X-SF-TLS-Group': '0x11ec', 'X-SF-TLS-Protocol': 'TLSv1.3'})
            self.assertEqual(r.status_code, 200)
        self.assertEqual(pqnet.pqtls.hosts(self.conn), [])

    def test_the_tailnet_listener_marks_its_requests_relayed_and_the_app_says_so(self):
        self.assertEqual(nginx_group_header(8443), '<negotiated>')
        self.assertEqual(nginx_group_header(8444), 'relayed')
        compose = (pqnet.ROOT / 'docker-compose.yml').read_text()
        self.assertIn('STORAGEFORGE_TS_UPSTREAM:-https+insecure://proxy:8444}', compose)
        self.assertIn('STORAGEFORGE_TS_UPSTREAM:-https+insecure://proxy:8444}', (pqnet.DOCKER / 'tailscale' / 'entrypoint.sh').read_text())
        self.assertNotIn(':8444"', compose, '8444 is not published: only the sidecar, in the stack\'s network, reaches it')
        self.assertIn('STORAGEFORGE_PROXY_TLS_HEADERS: "${STORAGEFORGE_PROXY_TLS_HEADERS:-1}"', compose)
        client, r, last = self.login(self.app(), '127.0.0.2', group='relayed')
        self.assertEqual(last['detail']['tls'], 'signed in over not known (through the tailnet)')
        self.assertEqual(self.me(client, '127.0.0.2', 'relayed'), {'group': None, 'protocol': None, 'kind': 'unknown', 'text': 'not known (through the tailnet)'})
        self.assertEqual(self.me(client, '127.0.0.2', 'RELAYED')['kind'], 'unknown')


    def test_every_upstream_the_sidecar_is_offered_reaches_the_relayed_listener(self):
        # the default and any fallback the files suggest: an address other than proxy is reached through a port the same text
        # publishes, host:port to a port of the proxy's, and nginx must mark what arrives there relayed
        files = [pqnet.ROOT / '.env.example', pqnet.ROOT / 'docker-compose.yml', pqnet.DOCKER / 'tailscale' / 'entrypoint.sh',
                 pqnet.ROOT.parent / 'docs' / 'operations.md']
        offered = 0
        for f in files:
            text = f.read_text()
            published = {(h, int(p)): int(c) for h, p, c in re.findall(r'"([\w.]+):(\d+):(\d+)"', text)}
            for host, port in re.findall(r'https\+insecure://([\w.]+):(\d+)', text):
                offered += 1
                inside = int(port) if host == 'proxy' else published.get((host, int(port)))
                self.assertIsNotNone(inside, f'{f.name}: {host}:{port} is published nowhere it says')
                self.assertEqual(nginx_group_header(inside), 'relayed', f'{f.name} offers {host}:{port}')
        self.assertGreaterEqual(offered, 4)


class WinBoxPsk(unittest.TestCase):
    """WinBox's New WireGuard Peer, for a RouterOS device or a Linux host: a preshared key made in the vault by default and named in the
    draft by reference, put in only when the change is applied; none only as a choice, which the plan warns about; and peers without
    a key shown in the Toolbox peer table and listed in the crypto inventory."""
    PEER = 'B' * 43 + '='

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Database(f'sqlite:///{tmp.name}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': pqnet.VSECRET})
        env.start()
        self.addCleanup(env.stop)
        vault.Vault(self.db, self.conn, pqnet.VSECRET.encode()).init()
        users.create(self.conn, 'admin', pqnet.PW, 'admin')
        users.create(self.conn, 'op', pqnet.PW, 'operator')
        self.conn.execute("INSERT INTO hosts (hostname) VALUES ('box')")
        self.web = server.create_app(server.App(self.db), pqnet.SECRET)

    def stored(self):
        """A RouterOS device that has been read, as test_routers.Devices makes one."""
        d = netdevice.add(self.conn, {'name': 'gw', 'platform': 'routeros', 'address': '10.77.0.30'}, 'a')
        return d, netdevice.store(self.db, self.conn, d, test_routers.Devices.reading(self))

    def client(self, who='admin', fresh=True):
        c = self.web.test_client()
        self.assertEqual(sign_in(c, who).status_code, 200)
        if not fresh:
            with c.session_transaction() as sess:
                sess['auth_at'] = 0
        return c

    def make(self, c, machine='gw', **more):
        return c.post('/api/dsl/wg-psk', json={'machine': machine, 'iface': 'wg0', 'pubkey': self.PEER, **more})

    def peer_line(self, ref):
        return f'/interface wireguard peers add interface=wg0 public-key={self.PEER} allowed-address=10.8.0.2/32 preshared-key={ref}'

    def test_the_language_takes_a_preshared_key_only_by_its_vault_name(self):
        raw = 'C' * 43 + '='
        with self.assertRaisesRegex(rostranspiler.DslError, 'not written into a draft') as caught:
            rostranspiler.parse(self.peer_line(raw))
        self.assertNotIn(raw, str(caught.exception))
        for bad in ('vault:', 'vault:-x', 'vault:a b', 'wg-psk-1', 'vault:../x'):
            with self.assertRaises(rostranspiler.DslError, msg=bad):
                rostranspiler.parse(self.peer_line(bad))
        stmts = rostranspiler.parse(self.peer_line('vault:wg-psk-0123456789abcdef-1'))
        self.assertEqual(rostranspiler.vault_refs(stmts), ['wg-psk-0123456789abcdef-1'])
        self.assertIn('preshared-key=<hidden>', stmts[0].text())
        put = rostranspiler.resolve(stmts, {'wg-psk-0123456789abcdef-1': raw}.__getitem__)
        self.assertIn(f'preshared-key={raw}', put[0].text(redact=False))
        self.assertIn('vault:', stmts[0].text(redact=False), 'resolve gives new statements and leaves the parsed ones as they were')
        with self.assertRaisesRegex(rostranspiler.DslError, 'not a WireGuard key'):
            rostranspiler.resolve(stmts, lambda name: 'not a key; reboot')
        both = '/interface wireguard add name=wg0\n' + self.peer_line('vault:k1')
        psk = 'X' * 42 + 'Q='                   # 32 bytes: OpenWrt's uci batch takes nothing else (test_wave_devicesecrets.OpenWrtUciBatch)
        put = rostranspiler.resolve(rostranspiler.parse(both), lambda n: psk)
        self.assertIn(f'PresharedKey={psk}', rostranspiler.emit(put, 'networkd')['files']['50-wg0.netdev'])
        uci = rostranspiler.emit(rostranspiler.resolve(rostranspiler.parse(both), lambda n: psk), 'openwrt')['text']
        self.assertIn(f"preshared_key='{psk}'", uci)
        self.assertTrue(any('names a vault secret' in n for n in rostranspiler.compile_text(both, 'routeros')['notes']))

    def test_the_route_makes_the_key_for_that_machine_and_shows_it_once(self):
        self.stored()
        self.assertEqual(self.make(self.client('op')).status_code, 403, 'a vault secret takes keys.manage')
        self.assertTrue(self.make(self.client(fresh=False)).get_json().get('reauth'), 'and a fresh password')
        self.assertEqual(secretstore.listing(self.conn), [])
        self.assertEqual(self.make(self.client(), machine='nowhere').status_code, 400)
        self.assertEqual(self.make(self.client(), pubkey='nope').status_code, 400)
        r = self.make(self.client())
        self.assertEqual(r.status_code, 201, r.get_json())
        self.assertEqual(r.headers['Cache-Control'], 'no-store')
        got = r.get_json()
        name = tbadapters.wg_psk_name('gw', 'wg0', self.PEER, 1)
        self.assertEqual((got['name'], got['ref']), (name, f'vault:{name}'))
        value = got['line'].removeprefix('PresharedKey = ')
        meta = secretstore.meta(self.conn, name)
        self.assertEqual((meta['kind'], meta['policy']['hosts'], meta['policy']['steps']), ('wireguard-psk', ['gw'], ['wg-peer']))
        with vault.Vault(self.db, self.conn).unlock() as v:
            self.assertEqual(v.credential(name, host='gw', step='wg-peer')['password'], value)
            with self.assertRaises(vault.NotReleased):
                v.credential(name, host='box', step='wg-peer')
        audit = '\n'.join(str(x) for x in self.conn.all('SELECT * FROM audit_log'))
        self.assertIn(name, audit)
        self.assertNotIn(value, audit)
        self.assertTrue(secretstore.rotate_plan(self.conn, name)['blocked'], 'renewed by adding the peer again, never rotated')

    def test_a_device_change_gets_the_key_only_when_it_is_applied(self):
        self.stored()
        got = self.make(self.client()).get_json()
        value = got['line'].removeprefix('PresharedKey = ')
        missing = netdevice.report(self.db, self.conn, 'gw', self.peer_line('vault:no-such-key'), 'a')
        self.assertFalse(missing['can_apply'])
        self.assertIn('no secret named no-such-key', json.dumps(missing['unsupported']))
        rep = netdevice.report(self.db, self.conn, 'gw', self.peer_line(got['ref']), 'a')
        self.assertTrue(rep['can_apply'], rep)
        row = self.conn.all('SELECT dsl, source, report_json FROM network_changes WHERE change_id = :i', {'i': rep['id']})[0]
        self.assertIsNone(row[1], 'the source names a vault secret: kept in memory only, as one with a private key')
        self.assertNotIn(value, json.dumps([str(x) for x in row]) + json.dumps(rep))
        self.assertIn('preshared-key=<hidden>', rep['native'])
        calls = []

        class Fake:
            def __enter__(self):
                return lambda c, timeout=None: calls.append(c) or ('1' if 'count-only' in c else 'ok')

            def __exit__(self, *a):
                return False
        keep = netdevice.session
        netdevice.session = lambda *a, **k: Fake()
        try:
            # a vault that will not open stops the apply before anything is planted on the device
            with mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': 'w' * 48}):
                with self.assertRaisesRegex(netdevice.DeviceError, 'could not be read from the vault'):
                    netdevice.apply(self.db, self.conn, rep['id'], 'a', rollback=120, hold=True)
            self.assertEqual((calls, netdevice.change(self.conn, rep['id'])['status']), ([], 'reported'))
            done = netdevice.apply(self.db, self.conn, rep['id'], 'a', rollback=120, hold=True)
        finally:
            netdevice.session = keep
        self.assertEqual(done['status'], 'unconfirmed')
        sent = [c for c in calls if c.startswith('/interface wireguard peers add')]
        self.assertEqual(len(sent), 1, calls)
        self.assertIn(f'preshared-key={value}', sent[0], 'the device gets the key itself')
        rows = self.conn.all('SELECT * FROM network_changes')
        self.assertNotIn(value, json.dumps([str(x) for x in rows]))
        self.assertEqual(self.conn.scalar("SELECT host FROM secret_deliveries WHERE name = :n", {'n': got['name']}), 'gw')

    def test_a_device_peer_without_a_key_is_warned_about_in_the_report(self):
        self.stored()
        bare = f'/interface wireguard peers add interface=wg0 public-key={"C" * 43}= allowed-address=10.8.0.3/32'
        rep = netdevice.report(self.db, self.conn, 'gw', bare, 'a')
        self.assertTrue(rep['can_apply'], 'allowed, as the other end may have no way to take one')
        warned = [n for n in rep['notes'] if 'no preshared key' in n]
        self.assertEqual(len(warned), 1, rep['notes'])
        self.assertIn('X25519 alone', warned[0])
        self.assertIn('line 1', warned[0])
        row = self.conn.all('SELECT report_json FROM network_changes WHERE change_id = :i', {'i': rep['id']})[0][0]
        self.assertIn('no preshared key', row, 'the saved report says so too')
        got = self.make(self.client()).get_json()
        for quiet in (self.peer_line(got['ref']), '/interface wireguard add name=wg1 listen-port=51821'):
            rep = netdevice.report(self.db, self.conn, 'gw', quiet, 'a')
            self.assertFalse([n for n in rep['notes'] if 'no preshared key' in n], quiet)

    def test_a_linux_host_gets_it_as_its_wg_peer_steps_preshared_key(self):
        got = self.make(self.client(), machine='box').get_json()
        c = self.client()
        r = c.post('/api/dsl/stage', json={'host': 'box', 'dsl': self.peer_line(got['ref'])})
        self.assertEqual(r.status_code, 200, r.get_json())
        plan = changes.get_plan(self.conn, r.get_json()['plan_id'])
        self.assertEqual(plan['tasks'][0]['params']['psk'], got['name'])
        self.assertEqual(secretstore.plan_secrets(self.conn, plan), {'box': [(got['name'], 'wg-peer', 'file')]})
        said = [i for t in r.get_json()['check']['tasks'] for i in t['items']]
        self.assertFalse(any('X25519 alone' in i['text'] for i in said), said)
        bare = f'/interface wireguard peers add interface=wg0 public-key={"D" * 43}= allowed-address=10.8.0.3/32'
        r = c.post('/api/dsl/stage', json={'host': 'box', 'dsl': bare})
        said = [i for t in r.get_json()['check']['tasks'] for i in t['items']]
        self.assertTrue(any(i['level'] == 'warn' and "handshake is X25519 alone" in i['text'] for i in said), said)

    def test_peers_without_a_key_are_in_the_peer_table_and_the_inventory(self):
        reading = {'tools': ['wg'], 'access': {'wireguard': [{'name': 'wg0', 'public_key': 'A' * 43 + '=', 'listen_port': 51820, 'peers': [
            {'public_key': self.PEER, 'psk': True}, {'public_key': 'C' * 43 + '=', 'psk': False}, {'public_key': 'D' * 43 + '='}]}]}}
        rows = tbadapters.ADAPTERS['wireguard'].status(reading, {'host': 'box'}, None)['peers']
        self.assertEqual([p['psk'] for p in rows], [True, False, None], 'a reading from before the line is not read, never none')
        self.stored()
        for n, dsl in enumerate((f'["{self.peer_line("vault:k1").replace("vault:k1", "<hidden>")}"]',
                                 json.dumps([f'/interface wireguard peers add interface=wg0 public-key={"C" * 43}= allowed-address=10.8.0.3/32']))):
            self.conn.execute("INSERT INTO network_changes (device, dsl, report_json, status, actor, created_at) VALUES ('gw', :d, '{}', 'confirmed', 'a', :t)",
                              {'d': dsl, 't': n})
        self.conn.execute("INSERT INTO network_changes (device, dsl, report_json, status, actor, created_at) VALUES ('gw', :d, '{}', 'reported', 'a', 9)",
                          {'d': json.dumps([f'/interface wireguard peers add interface=wg0 public-key={"E" * 43}=']) })
        got = {r['id']: r for r in cryptoinventory._wireguard(self.conn) if r['id'].startswith('device-wg-peer:')}
        self.assertEqual({k: v['status'] for k, v in got.items()},
                         {f'device-wg-peer:gw:wg0:{self.PEER}': 'hybrid', f'device-wg-peer:gw:wg0:{"C" * 43}=': 'needs-action'},
                         'a change only reported, never applied, is not on the device')
        self.assertIn('X25519 alone', got[f'device-wg-peer:gw:wg0:{"C" * 43}=']['detail'])


@unittest.skipUnless(shutil.which('openssl'), 'needs openssl')
class TlsClients(unittest.TestCase):
    """The controller's own TLS clients (API connections, alert webhooks, the release check) against the real openssl s_server: the
    hybrid groups offered first, what each connection took recorded, a bounded check of each endpoint, and every endpoint in the
    crypto inventory: hybrid, classical with the endpoint named, or not checked."""

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix='fixnet-tls-'))
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=peer',
                        '-keyout', str(cls.dir / 'key.pem'), '-out', str(cls.dir / 'cert.pem')], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Database(f'sqlite:///{tmp.name}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        tlspeers._seen.clear()

    def serve(self, *flags) -> int:
        port = pqnet.free_port()
        p = subprocess.Popen(['openssl', 's_server', '-accept', f'127.0.0.1:{port}', '-cert', str(self.dir / 'cert.pem'), '-key', str(self.dir / 'key.pem'),
                              '-quiet', *flags], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: (p.kill(), p.wait()))
        for _ in range(100):
            try:
                socket.create_connection(('127.0.0.1', port), timeout=0.2).close()
                return port
            except OSError:
                time.sleep(0.05)
        self.fail('openssl s_server did not start')

    def test_the_check_tells_a_hybrid_endpoint_from_a_classical_one_and_never_waits_long(self):
        hybrid = self.serve('-tls1_3', '-groups', 'X25519MLKEM768:X25519')
        x25519 = self.serve('-tls1_3', '-groups', 'X25519')
        old = self.serve('-tls1_2')
        # the check offers what the clients offer (tlstruth): the group the server takes from that, TLS 1.2 counted as classical
        got = tlspeers.probe(f'127.0.0.1:{hybrid}')
        self.assertEqual(got[:2], (True, 'X25519MLKEM768'))
        self.assertIn('negotiates TLSv1.3, X25519MLKEM768', got[2])
        for port, why in ((x25519, 'takes no hybrid group'), (old, 'TLSv1.2 carries no hybrid group')):
            got, group, note = tlspeers.probe(f'127.0.0.1:{port}')
            self.assertEqual((got, group), (False, 'X25519'), note)
            self.assertIn(why, note)
        closed = pqnet.free_port()
        started = time.monotonic()
        self.assertEqual(tlspeers.probe(f'127.0.0.1:{closed}')[0], None)
        self.assertLess(time.monotonic() - started, tlspeers.PROBE_TIMEOUT + 2)
        for bad in ('-servername:1', 'a b:1', '127.0.0.1', '', 'x:1;reboot'):
            self.assertEqual(tlspeers.probe(bad), (None, None, 'not a host:port'), bad)

    def test_the_platform_client_offers_the_hybrids_first_and_records_what_it_took(self):
        only_pq = self.serve('-tls1_3', '-groups', 'X25519MLKEM768')
        with socket.create_connection(('127.0.0.1', only_pq), timeout=5) as raw, apiconn._context().wrap_socket(raw) as s:
            self.assertEqual(s.version(), 'TLSv1.3', 'a server that takes only the hybrid is reached: the client offers it')
        classical = self.serve('-tls1_2')
        der = ssl.PEM_cert_to_DER_cert((self.dir / 'cert.pem').read_text())
        row = {'conn_id': 7, 'kind': 'pve', 'name': 'pve1', 'base_url': f'https://127.0.0.1:{classical}', 'token_id': 'root@pam!sf',
               'cert_sha256': apiconn.fingerprint(der)}
        # a saved connection: flush() writes an API connection's record only while the connection exists
        self.conn.execute("INSERT INTO platform_connections (conn_id, kind, name, base_url, token_id, secret_name, created_at) "
                          "VALUES (7, 'pve', 'pve1', :u, 'root@pam!sf', 'platform-pve1', 1)", {'u': row['base_url']})
        client = apiconn.Client(row, 'secret-value')
        client._pinned().close()
        tlspeers.flush(self.conn)
        got = {p['peer']: p for p in tlspeers.listing(self.conn)}['api:7']
        self.assertEqual((got['what'], got['label'], got['address'], got['protocol'], got['hybrid']),
                         ('api-connection', 'pve1 (pve)', f'127.0.0.1:{classical}', 'TLSv1.2', 0), 'TLS 1.2 carries no hybrid: classical, recorded')
        inv = {r['id']: r for r in cryptoinventory._tls_clients(self.conn)}
        self.assertEqual(inv['tls-peer:api:7']['status'], 'classical-no-pq')
        self.assertIn(f'127.0.0.1:{classical}', inv['tls-peer:api:7']['detail'])
        self.assertEqual(inv['tls-clients']['status'], 'classical-no-pq')

    def test_a_webhook_and_the_release_check_are_recorded_as_themselves(self):
        port = self.serve('-tls1_3', '-groups', 'X25519MLKEM768:X25519')
        plain = alerts._CheckedHTTPS('127.0.0.1', port, timeout=5)
        self.assertEqual(plain._context.verify_mode, ssl.CERT_REQUIRED, 'the default context still checks the certificate')
        insecure = ssl.create_default_context()
        insecure.check_hostname, insecure.verify_mode = False, ssl.CERT_NONE
        for using in (None, ('self-update', 'selfupdate', 'release check (127.0.0.1)')):
            c = alerts._CheckedHTTPS('127.0.0.1', port, timeout=5, context=insecure)
            c._create_connection = socket.create_connection      # alerts refuse this container itself: the stand-in is here
            with tlspeers.using(*using) if using else contextlib.nullcontext():
                c.connect()
            c.close()
        tlspeers.flush(self.conn)
        got = {p['peer']: p for p in tlspeers.listing(self.conn)}
        self.assertEqual(set(got), {f'webhook:127.0.0.1:{port}', 'selfupdate'})
        self.assertEqual((got['selfupdate']['what'], got['selfupdate']['protocol']), ('self-update', 'TLSv1.3'))
        # TLS 1.3 with the group not named (Python before 3.15): not checked until the probe says
        expect = None if not hasattr(ssl.SSLSocket, 'group') else 1
        self.assertEqual(got['selfupdate']['hybrid'], expect)
        if expect is None:
            inv = {r['id']: r for r in cryptoinventory._tls_clients(self.conn)}
            self.assertEqual((inv['tls-peer:selfupdate']['mechanism'], inv['tls-peer:selfupdate']['status']), ('not checked', 'needs-action'))
            # a webhook's and the release check's endpoint is checked under the alerts' target rule (tlstruth): the stand-in is on
            # loopback, which they refuse, so it is not sent a handshake until that rule is set aside here
            self.assertEqual(tlspeers.tick(self.db), 0)
            self.assertTrue(all(p['note'].startswith('not an allowed destination') for p in tlspeers.listing(self.conn)))
            self.conn.execute('UPDATE tls_peers SET checked_at = NULL')
            with mock.patch.object(alerts, '_refused', lambda addr: False):
                self.assertEqual(tlspeers.tick(self.db), 2, 'the security loop checks each endpoint in use')
        inv = {r['id']: r for r in cryptoinventory._tls_clients(self.conn)}
        self.assertEqual({inv[f'tls-peer:{p}']['status'] for p in got}, {'hybrid'})
        self.assertEqual(inv['tls-clients']['status'], 'hybrid')
        # an endpoint nobody has used for 30 days is dropped
        self.conn.execute('UPDATE tls_peers SET seen_at = 1, checked_at = 1')
        tlspeers.tick(self.db)
        self.assertEqual(tlspeers.listing(self.conn), [])

    def test_offer_sets_the_groups_where_the_python_can(self):
        ctx = mock.Mock(spec=['set_groups'])
        tlspeers.offer(ctx)
        ctx.set_groups.assert_called_once_with('X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519:secp384r1:secp256r1')
        old = mock.Mock(spec=['set_ciphers'])
        self.assertIs(tlspeers.offer(old), old, 'a Python without set_groups keeps OpenSSL\'s defaults, hybrid first from 3.5')
        refused = mock.Mock(spec=['set_groups'])
        refused.set_groups.side_effect = ssl.SSLError('unknown group')
        tlspeers.offer(refused)


if __name__ == '__main__':
    unittest.main()
