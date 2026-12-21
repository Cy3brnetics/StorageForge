"""The exit's plan steps on the main controller (storageforge_index/steps_edgeexit.py): edge-exit against a stand-in docker, its compose
file held to docker/edge-exit/compose.yml, edge-route and edge-cert, and edge-dnat, whose forwards never include 22 or 8006 and always
come with a rollback timer. The forwards are loaded by storageforge-fwrules through the kernel's nft only inside `unshare -rn`, a
network namespace of the test's own: this machine's firewall is never touched."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import base64
import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

from storageforge_index import changes, steps_edgeexit as se, steps_infra, steps_tunnels

from test_edge_sites import NFT

ROOT = Path(__file__).resolve().parent.parent
URL, IMG = 'https://edge.example.net:8470', 'registry.example.net/edgeexit:1'


class Dnat(unittest.TestCase):
    def test_only_80_443_and_the_wireguard_ports_are_forwarded(self):
        text = se.dnat_ruleset('vmbr0', '10.10.10.20', '53311, 53312', '203.0.113.7')
        dports = sorted(int(p) for p in re.findall(r'dport ([0-9]+)', text))
        self.assertEqual(dports, [80, 443, 53311, 53312])
        self.assertIn('table ip storageforge_edge_dnat {', text)
        self.assertIn('iifname "vmbr0" ip daddr 203.0.113.7 tcp dport 443 counter name "forwarded" dnat to 10.10.10.20:443', text)
        self.assertNotIn('ip daddr', se.dnat_ruleset('vmbr0', '10.10.10.20', '53311'), 'no public address: every address on the interface')

    def test_53_only_when_the_exit_is_a_nameserver_and_never_a_management_port(self):
        text = se.dnat_ruleset('vmbr0', '10.10.10.20', '53311', dns=True)
        self.assertEqual(sorted(int(p) for p in re.findall(r'dport ([0-9]+)', text)), [53, 53, 80, 443, 53311])
        self.assertIn('udp dport 53 counter name "forwarded" dnat to 10.10.10.20:53', text)
        self.assertIn('tcp dport 53 counter name "forwarded" dnat to 10.10.10.20:53', text)
        for never in (22, 8006, 8470, 8471):
            self.assertNotRegex(text, rf'dport {never}\b|:{never}\b')
        with self.assertRaises(se.DnatError):
            se.dnat_ruleset('vmbr0', '10.10.10.20', '53', dns=True)
        p = {'state': 'present', 'iface': 'vmbr0', 'exit': '10.10.10.20', 'wg_ports': '53311', 'rollback': '10', 'dns': 'yes'}
        changes.VALIDATE['edge-dnat'](p, 'step 1')
        self.assertIn('53 (udp and tcp', se._dnat_args(None, {'params': p})[2])
        self.assertNotRegex(se.dnat_of({**p, 'dns': 'no'}), r'dport 53\b')
        # an exit install.sh put behind the host: its bridge lets 53 through only with --exit-nameserver, which the check says
        for dns, said in (('yes', True), ('no', False)):
            notes = []
            changes.EXTRA['edge-dnat']['check'](None, None, {'name': 'pve1'}, {**p, 'dns': dns}, lambda lvl, t: notes.append(t))
            self.assertEqual(any('--exit-nameserver' in t for t in notes), said)
        for never in ('22', '8006', '8470', '8471'):
            with self.assertRaisesRegex(se.DnatError, 'never forwarded'):
                se.dnat_ruleset('vmbr0', '10.10.10.20', f'53311,{never}', dns=True)

    def test_22_and_8006_are_never_forwarded(self):
        for ports in ('22', '8006', '53311,8006', [22, 53311]):
            with self.assertRaisesRegex(se.DnatError, 'never forwarded'):
                se.dnat_ruleset('vmbr0', '10.10.10.20', ports)
        for bad in (('vmbr0; flush', '10.10.10.20', '53311'), ('vmbr0', '127.0.0.1', '53311'), ('vmbr0', 'exit.lan', '53311'),
                    ('vmbr0', '10.10.10.20', ''), ('vmbr0', '10.10.10.20', '70000'), ('vmbr0', '10.10.10.20', '53311', 'x')):
            with self.assertRaises(se.DnatError, msg=bad):
                se.dnat_ruleset(*bad)
        # every way a plan reaches the host: saved, checked, scripted
        p = {'state': 'present', 'iface': 'vmbr0', 'exit': '10.10.10.20', 'wg_ports': '8006', 'rollback': '10'}
        with self.assertRaisesRegex(ValueError, 'never forwarded'):
            changes.VALIDATE['edge-dnat'](p, 'step 1')
        said = []
        changes.EXTRA['edge-dnat']['check'](None, None, {'name': 'pve1'}, p, lambda lvl, t: said.append((lvl, t)))
        self.assertIn(('crit', 'port 8006 is never forwarded to an exit: it is the host\'s own web interface'), said)
        self.assertEqual(se._dnat_args(None, {'params': p}), ['', '', ''], 'the script gets nothing to load')

    def test_no_rollback_timer_no_plan(self):
        p = {'state': 'present', 'iface': 'vmbr0', 'exit': '10.10.10.20', 'wg_ports': '53311', 'rollback': ''}
        with self.assertRaisesRegex(ValueError, 'rollback timer'):
            changes.VALIDATE['edge-dnat'](p, 'step 1')
        said = []
        changes.EXTRA['edge-dnat']['check'](None, None, {'name': 'pve1'}, p, lambda lvl, t: said.append((lvl, t)))
        self.assertIn('crit', [lvl for lvl, _ in said])
        self.assertIn('rollback timer', changes.EXTRA['edge-dnat']['ansible']({'params': p, 'type': 'edge-dnat', 'host': 'pve1'})['ansible.builtin.shell']['cmd'])


class Compose(unittest.TestCase):
    def test_the_step_compose_is_the_repository_one_with_its_settings(self):
        mine = yaml.safe_load(se.exit_compose(URL, IMG, 53311))
        theirs = yaml.safe_load((ROOT / 'docker' / 'edge-exit' / 'compose.yml').read_text())
        self.assertEqual(sorted(mine['services']), sorted(theirs['services']))
        for svc in ('exit', 'crowdsec', 'worker'):
            a, b = mine['services'][svc], theirs['services'][svc]
            for key in ('cap_drop', 'cap_add', 'group_add', 'security_opt', 'network_mode', 'profiles', 'read_only', 'user', 'deploy',
                        'networks', 'tmpfs'):
                self.assertEqual(a.get(key), b.get(key), f'{svc}.{key}')
            if svc == 'crowdsec':
                self.assertEqual(a['healthcheck'], b['healthcheck'])
                self.assertEqual(a['restart'], 'unless-stopped')
                self.assertEqual(b['restart'], a['restart'])
                self.assertEqual(a['healthcheck']['test'][0], 'CMD-SHELL')
                self.assertIn('kill -TERM 1', a['healthcheck']['test'][1])
                self.assertEqual(a['image'], b['image'], f'{svc} is pinned to the same digest')
        e = mine['services']['exit']
        self.assertEqual(e['ports'], ['80:80/tcp', '443:443/tcp', '53311:53311/udp', '41000-41015:41000-41015/udp'])
        self.assertEqual(e['environment']['STORAGEFORGE_EDGE_RELAY_PORTS'], '16')
        self.assertIn('41000-41015:41000-41015/udp', theirs['services']['exit']['ports'], 'the repository one publishes the same relay ports')
        self.assertEqual(theirs['services']['exit']['environment']['STORAGEFORGE_EDGE_RELAY_PORTS'], '16', 'and says so')
        none = yaml.safe_load(se.exit_compose(URL, IMG, 53311, relay_ports=0))['services']['exit']
        self.assertEqual((none['ports'], none['environment']['STORAGEFORGE_EDGE_RELAY_PORTS']),
                         (['80:80/tcp', '443:443/tcp', '53311:53311/udp'], '0'))
        for bad in (-1, 1001, '16'):
            with self.assertRaises(ValueError):
                se.exit_compose(URL, IMG, 53311, relay_ports=bad)
        with self.assertRaises(ValueError):
            se.exit_compose(URL, IMG, 41003, relay_ports=16)
        self.assertEqual(se.exit_compose(URL, IMG, 53311), se.exit_compose(URL, IMG, 53311, relay_ports=16))
        dn = se.dnat_ruleset('vmbr0', '10.10.10.20', '53311', relay_ports=16)
        self.assertIn('udp dport 41000-41015 counter name "forwarded" dnat to 10.10.10.20', dn)
        self.assertNotIn('41000', se.dnat_ruleset('vmbr0', '10.10.10.20', '53311'))
        self.assertEqual(e['image'], IMG)
        self.assertEqual(sorted(e['sysctls']), sorted(theirs['services']['exit']['sysctls']))
        self.assertEqual(mine['secrets']['edge-exit-token'], {'file': '/etc/storageforge-edge-exit/token'})
        # Compose refuses a secret from the environment for a read-only service ("`file` is the sole supported option"): both take a file
        self.assertEqual(mine['secrets']['crowdsec-bouncer-key'], {'file': '/etc/storageforge-edge-exit/crowdsec-key'})
        self.assertEqual(set(theirs['secrets']['crowdsec-bouncer-key']), {'file'})
        for c in (mine, theirs):
            self.assertTrue(all(set(v) == {'file'} for v in c['secrets'].values()), c['secrets'])
        self.assertEqual(mine['networks'], theirs['networks'], 'the workers network: internal, the same addresses')
        w = mine['services']['worker']
        self.assertEqual(w['image'], se.worker_image(IMG))
        self.assertNotIn('ports', w)
        self.assertEqual(sorted(w['volumes']), ['worker-conf:/conf:ro', 'worker-data:/data'])
        self.assertEqual(se.worker_image('registry.example.net/sf/storageforge-edgeexit:1.2.3@sha256:' + 'a' * 64),
                         'registry.example.net/sf/storageforge-edgeexit:1.2.3'.replace('edgeexit', 'edgeworker'))
        self.assertNotIn('ports', mine['services']['crowdsec'])
        self.assertIn('@sha256:', mine['services']['crowdsec']['image'])
        for bad in (('http://x', IMG, 53311), (URL, 'img;rm', 53311), (URL, IMG, 22), (URL, IMG, 8006), (URL, IMG, 80)):
            with self.assertRaises(ValueError):
                se.exit_compose(*bad)


class Checks(unittest.TestCase):
    def say(self, kind, p):
        said = []
        changes.EXTRA[kind]['check'](None, None, {'name': 'vps1'}, p, lambda lvl, t: said.append((lvl, t)))
        return said

    def test_edge_exit_names_what_it_publishes_and_refuses_bad_settings(self):
        said = self.say('edge-exit', {'secret': 'exit-token', 'url': URL, 'image': IMG, 'wg_port': '53311', 'state': 'present'})
        self.assertFalse([t for lvl, t in said if lvl == 'crit'], said)
        self.assertTrue(any('publishes 80 and 443 (tcp) and 53311/udp' in t for _, t in said))
        said = self.say('edge-exit', {'secret': 'exit-token', 'url': 'http://e', 'image': IMG, 'wg_port': '22', 'state': 'present'})
        self.assertEqual(len([1 for lvl, _ in said if lvl == 'crit']), 2)
        self.assertEqual(se._exit_args(None, {'params': {'url': 'http://e', 'image': IMG, 'wg_port': 1, 'state': 'present'}}), [''])

    def test_route_and_cert_change_nothing_on_the_controller_and_check_names(self):
        self.assertTrue(any(lvl == 'crit' for lvl, _ in self.say('edge-route', {'name': 'Files!'})))
        self.assertFalse(any(lvl == 'crit' for lvl, _ in self.say('edge-route', {'name': 'files'})))
        self.assertTrue(any(lvl == 'crit' for lvl, _ in self.say('edge-cert', {'domain': 'not a domain'})))
        said = self.say('edge-cert', {'domain': 'files.example.org'})
        self.assertTrue(any('classical (ECDSA P-384)' in t for _, t in said))

    def test_no_apostrophe_in_the_script(self):
        self.assertNotIn("'", se.BASH)


@unittest.skipUnless(shutil.which('bash'), 'needs bash')
class ExitStep(unittest.TestCase):
    """t_edge_exit, t_edge_route and t_edge_cert against a stand-in docker, on a PATH with no real docker on it."""

    TOKEN = 'sfe1.' + 'A' * 43 + '.' + 'b' * 64

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        for name in ('bin', 'secrets', 'exit', 'fake', 'sys'):
            (self.d / name).mkdir()
        for tool in ('cat', 'chmod', 'mkdir', 'mv', 'rm', 'tr', 'grep', 'sleep', 'env', 'touch', 'base64', 'od', 'head', 'printf'):
            src = shutil.which(tool)
            if src:
                (self.d / 'sys' / tool).symlink_to(src)
        fake = self.d / 'fake'
        (self.d / 'bin' / 'docker').write_text(f'''#!/bin/bash
echo "docker $*" >>{fake}/calls
case "$1 $2" in
  "compose version") exit 0 ;;
  "volume inspect") [ -e {fake}/vol-$3 ] ;;
  "volume rm") rm -f {fake}/vol-$3 ;;
  compose*) case " $* " in
      *" ps "*) [ -e {fake}/running ] && echo abc123; exit 0 ;;
      *" up "*) [ -e {fake}/up-fails ] && exit 1; touch {fake}/running {fake}/vol-sf-edge-exit_state {fake}/vol-sf-edge-exit_logs ;;
      *" down "*) rm -f {fake}/running ;;
      *" exec "*" route "*) [ -e {fake}/served ] && echo "files is served (http/files.conf); certificate: issued" && exit 0; echo "files is not in the set in use"; exit 1 ;;
      *" exec "*" cert issue "*) echo "a certificate for files.example.org is in place; nginx reloaded"; exit 0 ;;
      *" exec "*) exit 0 ;;
    esac ;;
esac
''')
        (self.d / 'bin' / 'docker').chmod(0o755)

    def step(self, apply, fn, *args, docker=True):
        from test_tunnel_exposure import HARNESS
        call = fn + ' ' + ' '.join(f"'{a}'" for a in args)
        env = {'PATH': (f'{self.d}/bin:' if docker else '') + f'{self.d}/sys', 'SF_SECRET_DIR': str(self.d / 'secrets'),
               'SF_EDGE_EXIT_DIR': str(self.d / 'exit'), 'SF_TUNNEL_WAIT': '0', 'HOME': str(self.d)}
        script = HARNESS + f'APPLY={int(apply)}\n' + steps_tunnels.BASH + se.BASH + '\n' + call + '\nexit $((PROBLEMS > 0))\n'
        got = subprocess.run([shutil.which('bash'), '-c', script], capture_output=True, text=True, timeout=60, env=env)
        return got.returncode, got.stdout + got.stderr

    def calls(self):
        p = self.d / 'fake' / 'calls'
        return p.read_text() if p.exists() else ''

    def present(self, apply=True, port='53311'):
        words = se._exit_args(None, {'params': {'url': URL, 'image': IMG, 'wg_port': port, 'state': 'present'}})
        return self.step(apply, 't_edge_exit', 'exit-token', URL, IMG, port, 'present', *words)

    def test_it_runs_with_the_token_and_a_key_only_root_reads_and_a_rerun_changes_nothing(self):
        code, out = self.present()
        self.assertIn('conflict: no exit enrolment token at', out)
        (self.d / 'secrets' / 'exit-token').write_text(self.TOKEN + '\n')
        code, out = self.present(apply=False)
        self.assertIn('would: run the exit', out)
        self.assertNotIn(' up ', self.calls())
        code, out = self.present()
        self.assertEqual(code, 0, out)
        self.assertIn('ok: the exit runs here', out)
        for name in ('token', 'env', 'compose.yml'):
            self.assertEqual(stat.S_IMODE((self.d / 'exit' / name).stat().st_mode), 0o600, name)
        env = (self.d / 'exit' / 'env').read_text()
        self.assertRegex(env, r'^STORAGEFORGE_EDGE_CROWDSEC_KEY=[0-9a-f]{64}\n$')
        key = self.d / 'exit' / 'crowdsec-key'
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)
        self.assertEqual(key.read_text(), env.split('=')[1].strip(), 'the same key, as a file for the read-only exit')
        compose = (self.d / 'exit' / 'compose.yml').read_text()
        self.assertEqual(compose, se.exit_compose(URL, IMG, 53311).replace('/etc/storageforge-edge-exit', '/etc/storageforge-edge-exit'))
        for text in (compose, out, self.calls()):
            self.assertNotIn(self.TOKEN, text)
            self.assertNotIn(env.split('=')[1].strip(), text)
        self.assertIn('compose -p sf-edge-exit', self.calls())
        self.assertFalse((self.d / 'secrets' / 'exit-token').exists())
        code, out = self.present()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls().count(' up '), 1, 'a rerun with it running changes nothing')
        self.assertEqual((self.d / 'exit' / 'env').read_text(), env, 'the key is made once')

    def test_bad_settings_bring_no_compose_file(self):
        (self.d / 'secrets' / 'exit-token').write_text(self.TOKEN + '\n')
        code, out = self.present(port='22')
        self.assertIn('brings no compose file', out)
        self.assertNotIn(' up ', self.calls())

    def test_absent_keeps_the_volumes_and_purge_removes_them_after(self):
        (self.d / 'secrets' / 'exit-token').write_text(self.TOKEN + '\n')
        self.assertEqual(self.present()[0], 0)
        self.assertIn('still set up here', self.step(True, 't_edge_exit_purge', 'sf-edge-exit')[1])
        code, out = self.step(True, 't_edge_exit', 'exit-token', URL, IMG, '53311', 'absent', '')
        self.assertEqual(code, 0, out)
        self.assertFalse((self.d / 'exit' / 'env').exists())
        self.assertNotIn('volume rm', self.calls())
        code, out = self.step(True, 't_edge_exit_purge', 'sf-edge-exit')
        self.assertEqual(code, 0, out)
        self.assertIn('volume rm sf-edge-exit_state', self.calls())

    def test_route_and_cert_ask_the_exit(self):
        code, out = self.step(True, 't_edge_route', 'files')
        self.assertIn('no exit started by StorageForge is here', out)
        (self.d / 'secrets' / 'exit-token').write_text(self.TOKEN + '\n')
        self.present()
        code, out = self.step(True, 't_edge_route', 'files')
        self.assertEqual(code, 1)
        self.assertIn('conflict: files is not in the set in use', out)
        (self.d / 'fake' / 'served').touch()
        code, out = self.step(True, 't_edge_route', 'files')
        self.assertEqual(code, 0, out)
        self.assertIn('exec -T exit storageforge-edge-exit pull-once', self.calls())
        code, out = self.step(True, 't_edge_cert', 'files.example.org')
        self.assertEqual(code, 0, out)
        self.assertIn('ok: a certificate for files.example.org is in place', out)
        self.assertIn('would: ask the ACME authority', self.step(False, 't_edge_cert', 'files.example.org')[1])


@unittest.skipUnless(NFT and shutil.which('bash'), 'needs bash, unshare -rn and nft')
class DnatOnAHost(unittest.TestCase):
    """t_edge_dnat and storageforge-fwrules, with the kernel's nft, in a network namespace of the test's own."""

    HARNESS = ('set -u\nok() { echo "ok: $*"; }; conflict() { echo "conflict: $*"; PROBLEMS=$((PROBLEMS + 1)); }; info() { :; }; missing() { echo "missing: $*"; }\n'
               'act() { if ((APPLY)); then echo "doing: $*"; return 0; else echo "would: $*"; return 1; fi; }\nPROBLEMS=0 STAMP=20261212-120000\n'
               'fw_tool() { FW=$FAKE/fwrules; }\nfw_need_nft() { command -v nft >/dev/null; }\n'
               'fw_arm() { [[ -n $1 ]] || return 0; printf "%s\\n" "$2" >>"$FAKE/journal"; echo "FW-ROLLBACK armed $1"; }\n')

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.fake = self.d / 'fake'
        self.fake.mkdir()
        (self.fake / 'fwrules').write_text(steps_infra.FWRULES)
        (self.fake / 'fwrules').chmod(0o755)
        self.env = {**os.environ, 'FAKE': str(self.fake), 'SF_FW_DIR': str(self.fake / 'fw')}

    def in_ns(self, script: str) -> subprocess.CompletedProcess:
        """script, then what is loaded, in one namespace (it is gone when bash ends)."""
        return subprocess.run(['unshare', '-rn', 'bash', '-c', script + '\nrc=$?\necho ===; nft list ruleset; exit $rc'],
                              capture_output=True, text=True, timeout=60, env=self.env)

    def call(self, *words, apply=True):
        return self.HARNESS + f'APPLY={int(apply)}\n' + se.BASH + '\nt_edge_dnat ' + ' '.join(f"'{w}'" for w in words) + '\n'

    def words(self, text, roll='10'):
        return ('present', roll, base64.b64encode(text.encode()).decode(), hashlib.sha256(text.encode()).hexdigest(), 'tcp 80 and 443')

    def test_loaded_found_again_and_rolled_back_and_22_refused_on_the_host(self):
        text = se.dnat_ruleset('lo', '10.10.10.20', '53311')
        p = self.in_ns(self.call(*self.words(text)) + self.call(*self.words(text)))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn('FW-ROLLBACK armed 10', p.stdout)
        self.assertIn('ok: the forwards to the exit are in place', p.stdout.split('FW-ROLLBACK armed 10')[1])
        loaded = p.stdout.split('===')[1]
        self.assertIn('dnat to 10.10.10.20:443', loaded)
        self.assertRegex((self.fake / 'journal').read_text(), r'fwrules edgednat-back 20261212-120000-\d+\n')
        # the rollback, run as the timer would: the table goes, as there was none before
        back = (self.fake / 'journal').read_text().splitlines()[0]
        p = self.in_ns(self.call(*self.words(text)) + back)
        self.assertNotIn('storageforge_edge_dnat', p.stdout.split('===')[1])
        # a table that names 22, however it reached the host, is refused by the script and by the writer
        bad = text.replace('dport 443', 'dport 22').replace(':443', ':22')
        p = self.in_ns(self.call(*self.words(bad)))
        self.assertIn('never forwarded to an exit', p.stdout)
        self.assertNotIn('storageforge_edge_dnat', p.stdout.split('===')[1])
        Path(self.d / 'bad.nft').write_text(bad)
        p = self.in_ns(f'{self.fake}/fwrules edgednat-set {self.d}/bad.nft x')
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('never forwarded', p.stderr)

    def test_no_timer_no_change(self):
        text = se.dnat_ruleset('lo', '10.10.10.20', '53311')
        for roll in ('', '0', 'x'):
            p = self.in_ns(self.call(*self.words(text, roll=roll)))
            self.assertIn('conflict: the forwards to an exit need a rollback timer', p.stdout)
            self.assertNotIn('storageforge_edge_dnat', p.stdout.split('===')[1])


if __name__ == '__main__':
    unittest.main()
