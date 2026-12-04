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
from unittest import mock

import yaml

try:
    import test_sfcontroller
    import test_sfnetwork
    import test_wave_pqnet as pqnet
except ImportError:      # run as tests.test_x from the project folder
    from tests import test_sfcontroller, test_sfnetwork, test_wave_pqnet as pqnet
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
    """The controller's end of a pair holds the current key once controller/apply has asked its link for it, not before."""

    def setUp(self):
        super().setUp()
        from storageforge_index import sfnetwork
        sfnetwork.create(self.conn, 'gabe')
        for i, (host, _) in enumerate(self.HOSTS, 2):
            sfnetwork.join(self.conn, host, 'gabe')
        sfnetwork.join_controller(self.conn, 'gabe')
        self.said(f'i\tsf0\t{key(1)}\t51903')
        sfnetwork.observe(self.conn)

    def test_a_new_key_waits_for_controller_apply(self):
        from storageforge_index import sfcontroller, sfnet, sfnetwork
        NAME = sfcontroller.NAME
        mine = next(m for m in sfnetwork.load(self.conn)['members'] if m['host'] == NAME)
        self.assertEqual(mine['public_key'], key(1))
        for i, (host, _) in enumerate(self.HOSTS, 2):
            pqnet.store(self.conn, host, [{'name': 'sf0', 'public_key': key(i), 'listen_port': 51903,
                                           'peers': [{'public_key': key(1), 'allowed_ips': [mine['address'] + '/32'], 'psk': True}]}])
        sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault)
        self.said(f'i\tsf0\t{key(1)}\t51903', *(f'p\tsf0\t{key(i)}\t\t' for i in (2, 3)), *(f'k\tsf0\t{key(i)}\t1' for i in (2, 3)))
        pair = frozenset((NAME, 'nas'))
        ends = {frozenset(p['hosts']): p['ends'] for p in sfnetwork.psk_pairs(self.conn)}
        self.assertIs(ends[pair][NAME], True)
        sfnetwork.renew_psk(self.conn, 'gabe', 'nas')
        sfnetwork._ensure_psk(self.conn, sfnetwork.load(self.conn), 'gabe', self.open_vault)     # as the next plan does
        ends = {frozenset(p['hosts']): p['ends'] for p in sfnetwork.psk_pairs(self.conn)}
        self.assertIs(ends[pair][NAME], False, 'the link still has the old key: pending until controller/apply')
        self.assertTrue(sfnetwork.controller(self.conn)['pending'])
        sfnetwork.apply_controller(self.conn, 'gabe', self.open_vault)
        self.assertIn(sfnetwork.psk_secret_name(sfnet.pair_key(NAME, 'nas'), 2), sfnetwork._link_refs())
        ends = {frozenset(p['hosts']): p['ends'] for p in sfnetwork.psk_pairs(self.conn)}
        self.assertIs(ends[pair][NAME], True)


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


def nginx_group_header(port: int) -> str:
    """What the stack's nginx sends the app as X-SF-TLS-Group on a connection to this port, worked out from nginx-http.conf the way
    nginx's rewrite module runs it: the server's set and if ($server_port = N) lines in order, then the header's variable."""
    text = re.sub(r'#[^\n]*', '', (pqnet.DOCKER / 'nginx-http.conf').read_text())
    server = text[text.index('server {'):]
    listens = [int(p) for p in re.findall(r'^\s*listen\s+(\d+)\s+ssl;', server, re.M)]
    if port not in listens:
        raise AssertionError(f'nginx does not listen on {port}: {listens}')
    head = server[:server.index('location /')]
    seen = {'$ssl_curve': '<negotiated>', '$server_port': str(port)}
    for m in re.finditer(r'if \(\$server_port = (\d+)\)\s*\{([^}]*)\}|^\s*set\s+(\$\w+)\s+(\S+);', head, re.M):
        if m[1]:
            if m[1] == str(port):
                for var, value in re.findall(r'set\s+(\$\w+)\s+(\S+);', m[2]):
                    seen[var] = seen.get(value, value)
        else:
            seen[m[3]] = seen.get(m[4], m[4])
    var = dict(re.findall(r'proxy_set_header\s+(X-SF-TLS-[A-Za-z]+)\s+(\S+);', server))['X-SF-TLS-Group']
    return seen.get(var, var)


class TlsHeadersTrusted(pqnet.VisibleBase):
    """X-SF-TLS-* is believed only from the stack's own nginx: a named proxy that is the peer, one hop, and the opt-in that says the
    proxy overwrites the headers. A request the tailscale sidecar relays is told apart by nginx, never by the client."""

    def test_with_no_proxy_named_a_spoofed_header_is_not_believed(self):
        for tls_headers in (False, True):
            client, r, last = self.login(self.app(hops=1, proxy='', tls_headers=tls_headers), '10.0.0.9')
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
        self.assertRegex(compose, r'STORAGEFORGE_PROXY_TLS_HEADERS: "1"')
        client, r, last = self.login(self.app(), '127.0.0.2', group='relayed')
        self.assertEqual(last['detail']['tls'], 'signed in over not known (through the tailnet)')
        self.assertEqual(self.me(client, '127.0.0.2', 'relayed'), {'group': None, 'protocol': None, 'kind': 'unknown', 'text': 'not known (through the tailnet)'})
        self.assertEqual(self.me(client, '127.0.0.2', 'RELAYED')['kind'], 'unknown')
