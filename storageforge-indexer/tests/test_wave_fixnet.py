"""The fixnet round of the post-quantum work: WireGuard preshared keys that survive wg-quick (no '#' in any line it reads, and the
lines an earlier release wrote repaired), the TLS group a session is credited with only from the stack's own nginx, the default
proxy's group tuples, WireGuard peers outside SFNet and the controller's own TLS clients. Run against stand-ins, the real openssl and
a temporary database."""
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

try:
    import test_sfnetwork
    import test_wave_pqnet as pqnet
except ImportError:      # run as tests.test_x from the project folder
    from tests import test_sfnetwork, test_wave_pqnet as pqnet
from storageforge_index import changes, steps_infra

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
            steps = changes.bash_fn(steps_infra.BASH, 'wg_psk_hook', 'wg_psk_program', 't_wg_interface', 't_wg_peer')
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


if __name__ == '__main__':
    unittest.main()
