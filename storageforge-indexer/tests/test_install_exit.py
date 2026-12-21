"""install.sh --exit: an SF Edge exit, on this machine or in an LXC container of its own on a Proxmox VE host, where the host's
firewall sends the exit its ports (docs/edge-exit.md, "Install with install.sh").

Checked: the options refused before anything is cloned; install_exit against a stand-in docker (the token file, the .env and its
CrowdSec key made once, the devices port's and a nameserver's compose files); in a container, what goes in and that the token is on no command line; on
the private bridge, the table ip storageforge_edge_dnat word for word as storageforge_edge/composefiles.py writes it, the forward
rules, the Proxmox VE firewall's rules only when that firewall is on, a re-run that changes nothing, a nameserver exit's 53 kept by
a re-run until --no-exit-nameserver; the management ports never
forwarded; the relay ports the same as the exit's compose file publishes; and nft -c on the tables, for real, in a namespace."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from storageforge_edge.composefiles import NEVER, dnat_ruleset
from test_install_lxc import Pve, nft_namespace
from test_install_tui import INSTALL, Base, git

HERE = Path(__file__).resolve().parent.parent
TOKEN = 'sfe1.' + 'Q' * 20 + 'SecretPartOfTheToken' + '.' + 'ab' * 32
INBOX = '/root/.storageforge-install'
# docker for install_exit: records its calls and environment, and says the exit is running
EXIT_DOCKER = '#!/bin/sh\necho "$*" >> "$T/calls"\nenv >> "$T/docker-env"\ncase "$*" in *" ps --status running -q exit") echo 0123abcd ;; esac\n'
LINUX = shutil.which('git') and shutil.which('sh') and os.uname().sysname == 'Linux'


def relay() -> tuple:
    """the relay ports install.sh forwards: (first, how many)"""
    text = INSTALL.read_text()
    return int(re.search(r'^EXIT_RELAY_FIRST=(\d+)', text, re.M)[1]), int(re.search(r'^EXIT_RELAY_PORTS=(\d+)', text, re.M)[1])


class RelayPorts(unittest.TestCase):
    def test_the_same_as_the_exit_publishes(self):
        first, count = relay()
        compose = (HERE / 'docker/edge-exit/compose.yml').read_text()
        self.assertIn(f'"{first}-{first + count - 1}:{first}-{first + count - 1}/udp"', compose)
        self.assertRegex(compose, rf'STORAGEFORGE_EDGE_RELAY_PORTS: "{count}"')
        never = re.search(r"^EXIT_NEVER='([0-9 ]+)'", INSTALL.read_text(), re.M)[1]
        self.assertEqual(sorted(int(p) for p in never.split()), sorted(NEVER))


@unittest.skipUnless(LINUX, 'needs git, sh and Linux')
class Options(Base):
    """refused before anything is cloned, and the token in no message"""

    def refused(self, *args, want):
        got = self.install(*args)
        self.assertEqual(got.returncode, 1, got.stdout + got.stderr)
        self.assertIn(want, got.stderr)
        self.assertNotIn('SecretPart', got.stdout + got.stderr)
        self.assertFalse(self.dir.exists(), 'nothing cloned')

    def test_refused(self):
        tok = str(self.secret_file('tok', TOKEN))
        self.refused('--exit', '--edge', want='give --edge or --exit, not both')
        self.refused('--exit-wg-port', '51820', want='are for --exit')
        self.refused('--exit-token-file', tok, want='are for --exit')
        self.refused('--exit-nameserver', want='are for --exit')
        self.refused('--exit', '--exit-wg-port', '22', want='a port from 1024 to 65535, not 22')
        for p in ('8006', '8470', '8471'):
            self.refused('--exit', '--exit-wg-port', p, want=f'{p} is a management port')
        self.refused('--exit', '--exit-wg-port', '41003', want='41003 is one of the relay ports (41000-41015)')
        self.refused('--exit', '--exit-wg-port', '80', want='a port from 1024 to 65535')
        self.refused('--exit', '--exit-wg-port', '51820', '--exit-devices-port', '51820', want="not the edge network's")
        self.refused('--exit', '--port', '9443', want='--port is for the StorageForge stack')
        self.refused('--exit', '--admin-user', 'alice', want='not an exit')
        self.refused('--exit', '--exit-token-file', str(self.secret_file('bad', 'sfe1.Secret Part with spaces')), want='not an SF Edge enrolment token')
        self.refused('--exit', '--exit-token-file', str(self.secret_file('open', TOKEN, 0o644)), want='chmod 600')
        self.refused('--exit', '--postgres', want='not an exit')
        self.refused('--exit', '--update-window', '03:00-05:00', want='--update-window is for --auto-update')
        for w in ('3-5', '03:00', '24:00-01:00', '03:00-05:60', '03:00-05:00;id'):
            self.refused('--exit', '--auto-update', '--update-window', w, want='HH:MM-HH:MM')


@unittest.skipUnless(LINUX, 'needs git, sh and Linux')
class OnThisMachine(Base):
    def setUp(self):
        super().setUp()
        ed = self.upstream / 'storageforge-indexer/docker/edge-exit'
        ed.mkdir(parents=True)
        (ed / 'compose.yml').write_text('services:\n  exit: {}\n')
        git(self.upstream, 'add', '-A')
        git(self.upstream, 'commit', '-q', '-m', 'the exit')
        (self.bin / 'docker').write_text(EXIT_DOCKER)

    def test_install_exit(self):
        tok = self.secret_file('tok', TOKEN)
        got = self.install('--exit', '--exit-token-file', str(tok), '--exit-wg-port', '51820', '--exit-devices-port', '51821', '--branch', 'main')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        ed = self.dir / 'storageforge-indexer/docker/edge-exit'
        tokf = self.dir / 'secrets/edge-exit.token'
        self.assertEqual(tokf.read_text(), TOKEN + '\n')
        self.assertEqual(tokf.stat().st_mode & 0o777, 0o600)
        envf = ed / '.env'
        self.assertEqual(envf.stat().st_mode & 0o777, 0o600)
        env = dict(x.split('=', 1) for x in envf.read_text().splitlines())
        self.assertEqual(env['STORAGEFORGE_EDGE_WG_PORT'], '51820')
        self.assertEqual(env['STORAGEFORGE_EDGE_DEVICES_PORT'], '51821')
        self.assertEqual(env['STORAGEFORGE_EDGE_TOKEN_FILE'], str(tokf))
        self.assertRegex(env['STORAGEFORGE_EDGE_CROWDSEC_KEY'], r'^[0-9a-f]{64}$')
        self.assertIn('"51821:51821/udp"', (ed / 'compose.devices.yml').read_text())
        # the CrowdSec key as a file as well, as Compose takes no other secret for the read-only exit
        keyf = self.dir / 'secrets/edge-exit.crowdsec-key'
        self.assertEqual(keyf.read_text(), env['STORAGEFORGE_EDGE_CROWDSEC_KEY'] + '\n')
        self.assertEqual(keyf.stat().st_mode & 0o777, 0o600)
        self.assertIn(f'secrets:\n  crowdsec-bouncer-key: !override\n    file: {keyf}\n', (ed / 'compose.secrets.yml').read_text())
        self.assertIn('compose -f compose.yml -f compose.secrets.yml -f compose.devices.yml --env-file .env up -d --build', self.calls())
        self.assertEqual(self.calls()[-1], 'builder prune -f')
        self.assertIn('51820/udp, 51821/udp, 41000-41015/udp', got.stdout)
        self.assertNotIn('SecretPart', self.everything_said(got))
        # again, with no token: the one there is kept, the CrowdSec key too, and the ports come from .env
        got = self.install('--exit', '--branch', 'main')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(tokf.read_text(), TOKEN + '\n')
        again = dict(x.split('=', 1) for x in envf.read_text().splitlines())
        self.assertEqual(again, env)

    def test_auto_update_installs_the_exit_s_own_timer_in_its_quiet_hours(self):
        """issue #20: the same signed-release updater as the stack, as SF Edge's exit, never ahead of its controller"""
        tok = self.secret_file('tok', TOKEN)
        got = self.install('--exit', '--exit-token-file', str(tok), '--exit-wg-port', '51820', '--branch', 'main', '--auto-update')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        app = self.dir / 'storageforge-indexer'
        service = (self.units / 'storageforge-exit-update.service').read_text().splitlines()
        for line in (f'Environment=STORAGEFORGE_DIR={app}', 'Environment=STORAGEFORGE_UPDATE_CHANNEL=main', 'Environment=STORAGEFORGE_UPDATE_ROLE=exit',
                     'Environment=STORAGEFORGE_UPDATE_WINDOW=03:00-05:00', f'Environment=STORAGEFORGE_UPDATE_SIGNERS={app}/docker/update/release_signers',
                     f'ExecStart={app}/docker/update/storageforge-update apply'):
            self.assertIn(line, service)
        self.assertEqual(service[-1], f'ExecStart={app}/docker/update/storageforge-update apply')
        self.assertNotIn('STORAGEFORGE_UPDATE_TRUST_REMOTE', '\n'.join(service))
        self.assertIn('RandomizedDelaySec=20min', (self.units / 'storageforge-exit-update.timer').read_text(), 'issue #35: the edge timer')
        self.assertFalse((self.units / 'storageforge-update.service').exists(), 'the stack\'s units are not the exit\'s')
        self.assertIn('systemctl enable --now storageforge-exit-update.timer', self.calls())
        self.assertIn('Automatic updates are on: each hour between 03:00 and 05:00, at this exit\'s own place in that window', got.stdout)
        self.assertNotIn('To upgrade later', got.stdout)
        got = self.install('--exit', '--branch', 'main', '--auto-update', '--update-window', '23:30-01:00')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('Environment=STORAGEFORGE_UPDATE_WINDOW=23:30-01:00', (self.units / 'storageforge-exit-update.service').read_text())

    def test_without_auto_update_it_says_how_to_turn_it_on(self):
        got = self.install('--exit', '--exit-token-file', str(self.secret_file('tok', TOKEN)), '--exit-wg-port', '51820', '--branch', 'main')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('--exit --auto-update', got.stdout)
        self.assertEqual(list(self.units.iterdir()), [])

    @unittest.skipUnless(shutil.which('docker') and subprocess.run(['docker', 'compose', 'version'], capture_output=True).returncode == 0,
                         'needs docker compose')
    def test_the_real_compose_file_takes_the_key_file(self):
        real = shutil.which('docker')
        tok = self.secret_file('tok', TOKEN)
        self.assertEqual(self.install('--exit', '--exit-token-file', str(tok), '--exit-wg-port', '51820', '--branch', 'main').returncode, 0)
        ed = self.dir / 'storageforge-indexer/docker/edge-exit'
        shutil.copy(HERE / 'docker/edge-exit/compose.yml', ed / 'compose.yml')
        got = subprocess.run([real, 'compose', '-f', 'compose.yml', '-f', 'compose.secrets.yml', '--env-file', '.env', 'config', '--format', 'json'],
                             cwd=ed, capture_output=True, text=True, timeout=60)
        self.assertEqual(got.returncode, 0, got.stderr)
        secret = json.loads(got.stdout)['secrets']['crowdsec-bouncer-key']
        self.assertEqual(secret.get('file'), str(self.dir / 'secrets/edge-exit.crowdsec-key'))
        self.assertNotIn('environment', secret)

    def test_a_nameserver_publishes_53_until_taken_away(self):
        ed = self.dir / 'storageforge-indexer/docker/edge-exit'
        up = 'compose -f compose.yml -f compose.secrets.yml -f compose.nameserver.yml --env-file .env up -d --build'
        got = self.install('--exit', '--exit-token-file', str(self.secret_file('tok', TOKEN)), '--exit-wg-port', '51820', '--exit-nameserver',
                           '--branch', 'main')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('    ports: ["53:5300/udp", "53:5300/tcp"]\n', (ed / 'compose.nameserver.yml').read_text())
        self.assertIn(up, self.calls())
        self.assertIn('It publishes 80/tcp, 443/tcp, 53/tcp, 53/udp and 51820/udp', got.stdout)
        self.assertIn('STORAGEFORGE_EDGE_NAMESERVER=yes', (ed / '.env').read_text().splitlines())
        # again with no option: kept
        (self.tmp / 'calls').unlink()
        self.assertEqual(self.install('--exit', '--branch', 'main').returncode, 0)
        self.assertIn(up, self.calls())
        # --no-exit-nameserver takes it away, and a re-run after that leaves it away
        for args in (('--no-exit-nameserver',), ()):
            (self.tmp / 'calls').unlink()
            got = self.install('--exit', *args, '--branch', 'main')
            self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
            self.assertFalse((ed / 'compose.nameserver.yml').exists())
            self.assertIn('compose -f compose.yml -f compose.secrets.yml --env-file .env up -d --build', self.calls())
            self.assertNotIn('53/', got.stdout)

    @unittest.skipUnless(shutil.which('docker') and subprocess.run(['docker', 'compose', 'version'], capture_output=True).returncode == 0,
                         'needs docker compose')
    def test_the_real_compose_file_takes_the_nameserver_ports(self):
        real = shutil.which('docker')
        tok = self.secret_file('tok', TOKEN)
        self.assertEqual(self.install('--exit', '--exit-token-file', str(tok), '--exit-wg-port', '51820', '--exit-nameserver', '--branch', 'main').returncode, 0)
        ed = self.dir / 'storageforge-indexer/docker/edge-exit'
        shutil.copy(HERE / 'docker/edge-exit/compose.yml', ed / 'compose.yml')
        got = subprocess.run([real, 'compose', '-f', 'compose.yml', '-f', 'compose.secrets.yml', '-f', 'compose.nameserver.yml', '--env-file', '.env',
                              'config', '--format', 'json'], cwd=ed, capture_output=True, text=True, timeout=60)
        self.assertEqual(got.returncode, 0, got.stderr)
        ports = {(p['published'], p['target'], p['protocol']) for p in json.loads(got.stdout)['services']['exit']['ports']}
        self.assertLessEqual({('53', 5300, 'udp'), ('53', 5300, 'tcp'), ('80', 80, 'tcp')}, ports)

    def test_the_first_time_needs_the_token_and_the_port(self):
        got = self.install('--exit', '--exit-wg-port', '51820', '--branch', 'main')
        self.assertEqual(got.returncode, 1)
        self.assertIn('--exit-token-file FILE is needed the first time', got.stderr)
        got = self.install('--exit', '--branch', 'main')
        self.assertEqual(got.returncode, 1)
        self.assertIn('--exit-wg-port N is needed', got.stderr)


@unittest.skipUnless(LINUX, 'needs git, sh and Linux')
class InAContainer(Pve):
    def exit(self, *more, token=True):
        args = ['--exit', '--exit-wg-port', '51820', *more]
        if token:
            args += ['--exit-token-file', str(self.secret_file('tok', TOKEN))]
        return self.install(*args)

    def test_on_a_public_address_behind_a_private_bridge_with_the_host_forwarding_its_ports(self):
        (self.tmp / 'ct-ip').write_text('10.89.0.2\n')
        got = self.exit()
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        create = next(c for c in self.pct() if c[0] == 'create')
        opts = dict(zip(create[3::2], create[4::2]))
        self.assertEqual((opts['--hostname'], opts['--memory'], opts['--unprivileged'], opts['--features']), ('sf-exit', '2048', '1', 'nesting=1,keyctl=1'))
        self.assertEqual(opts['--net0'], 'name=eth0,bridge=vmbr1,ip=10.89.0.2/24,gw=10.89.0.1', 'private: the host has a public address')
        [run] = self.inside()
        self.assertEqual(run['args'][4:], ['--branch', 'proxy', '--no-tailscale', '--exit', '--exit-wg-port', '51820'])
        self.assertIn(f'exit_token_file={INBOX}/exit-token', run['files']['answers']['text'])
        self.assertEqual(run['files']['exit-token'], {'text': TOKEN + '\n', 'mode': '0o600'})
        self.assertNotIn('SecretPart', self.every_command_line() + got.stdout + got.stderr)
        self.assertFalse((self.tmp / 'ct/105/fs' / INBOX[1:] / 'exit-token').exists(), 'taken away after the run')
        # the forwards: what the edge-dnat step would write, so it can take them over
        dnat = (self.root / 'etc/storageforge/firewall/edgednat.nft').read_text()
        self.assertEqual(dnat, dnat_ruleset('vmbr0', '10.89.0.2', [51820], '203.0.113.7', relay_ports=16))
        for p in NEVER:
            self.assertNotRegex(dnat, rf'dport {p}\b|:{p}\b')
        nft = self.nft()
        self.assertIn('table ip storageforge_edge_dnat', nft)
        self.assertLess(nft.index('nft -c -f -'), nft.rindex('nft -f -'))
        table = (self.root / 'etc/storageforge-lxc/lxc.nft').read_text()
        self.assertIn('iifname "vmbr0" oifname "vmbr1" ip daddr 10.89.0.2 tcp dport { 80, 443 } ct status dnat counter accept', table)
        self.assertIn('iifname "vmbr0" oifname "vmbr1" ip daddr 10.89.0.2 udp dport { 51820, 41000-41015 } ct status dnat counter accept', table)
        self.assertLess(table.index('ct status dnat'), table.index('iifname "vmbr0" oifname "vmbr1" counter drop'))
        loader = (self.root / 'usr/local/sbin/storageforge-lxc-firewall').read_text()
        self.assertIn('load ip storageforge_edge_dnat /etc/storageforge/firewall/edgednat.nft', loader)
        self.assertIn('wireguard', (self.root / 'etc/modules-load.d/storageforge.conf').read_text().split())
        self.assertIn('This host forwards 80/tcp, 443/tcp and 51820/udp 41000-41015/udp from 203.0.113.7 (vmbr0) to the exit at 10.89.0.2', got.stdout)
        self.assertFalse((self.root / 'etc/pve/firewall').exists(), 'the Proxmox VE firewall is off: nothing written for it')
        # again, with no token and no port: the recorded ones, the same container, nothing changed on the host
        for f in ('calls', 'nft-calls', 'pct-calls', 'inside'):
            (self.tmp / f).unlink(missing_ok=True)
        got = self.install('--exit')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertFalse([c for c in self.pct() if c[0] == 'create'])
        self.assertNotIn('nft -f -', self.nft())
        self.assertIn('Nothing was changed on the Proxmox VE host itself this time.', got.stdout)
        [run] = self.inside()
        self.assertIn('--exit-wg-port', run['args'])
        self.assertNotIn('exit-token', run['files'])
        self.assertEqual((self.root / 'etc/storageforge/firewall/edgednat.nft').read_text(), dnat)

    def test_the_devices_port_too(self):
        (self.tmp / 'ct-ip').write_text('10.89.0.2\n')
        got = self.exit('--exit-devices-port', '51900')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual((self.root / 'etc/storageforge/firewall/edgednat.nft').read_text(),
                         dnat_ruleset('vmbr0', '10.89.0.2', [51820, 51900], '203.0.113.7', relay_ports=16))
        self.assertIn('udp dport { 51820, 51900, 41000-41015 }', (self.root / 'etc/storageforge-lxc/lxc.nft').read_text())
        self.assertEqual(self.inside()[0]['args'][-2:], ['--exit-devices-port', '51900'])

    def test_a_nameserver_exit_forwards_53_until_taken_away(self):
        fw = self.root / 'etc/pve/firewall'
        fw.mkdir(parents=True)
        (fw / 'cluster.fw').write_text('[OPTIONS]\nenable: 1\n')
        (self.tmp / 'ct-ip').write_text('10.89.0.2\n')
        dnat = self.root / 'etc/storageforge/firewall/edgednat.nft'
        lxc = self.root / 'etc/storageforge-lxc/lxc.nft'
        fwd = 'iifname "vmbr0" oifname "vmbr1" ip daddr 10.89.0.2 meta l4proto { tcp, udp } th dport 53 ct status dnat counter accept'
        answers = self.tmp / 'exit.answers'
        answers.write_text('exit=yes\nexit_wg_port=51820\nexit_nameserver=yes\n')
        got = self.install('--answers', str(answers), '--non-interactive', '--exit-token-file', str(self.secret_file('tok', TOKEN)))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        # word for word what the edge-dnat step writes for a nameserver exit, so it can take the table over
        self.assertEqual(dnat.read_text(), dnat_ruleset('vmbr0', '10.89.0.2', [51820], '203.0.113.7', dns=True, relay_ports=16))
        self.assertIn(fwd, lxc.read_text())
        self.assertEqual([x.split(' # ')[0] for x in (fw / '105.fw').read_text().splitlines() if '-dport 53 ' in x],
                         ['IN ACCEPT -p udp -dport 53 -log nolog', 'IN ACCEPT -p tcp -dport 53 -log nolog'])
        self.assertEqual(self.inside()[0]['args'][-1], '--exit-nameserver')
        self.assertIn('This host forwards 80/tcp, 443/tcp, 53/tcp, 53/udp and 51820/udp 41000-41015/udp from 203.0.113.7', got.stdout)
        # a re-run with no options keeps it: the host's tables are not rewritten without it
        (self.tmp / 'inside').unlink()
        (self.tmp / 'nft-calls').unlink(missing_ok=True)
        got = self.install('--exit')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertNotIn('nft -f -', self.nft())
        self.assertIn(' and DNS, nothing else.', dnat.read_text())
        self.assertIn('--exit-nameserver', self.inside()[0]['args'])
        # --no-exit-nameserver takes 53 away everywhere, and the container is told so
        (self.tmp / 'inside').unlink()
        got = self.install('--exit', '--no-exit-nameserver')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(dnat.read_text(), dnat_ruleset('vmbr0', '10.89.0.2', [51820], '203.0.113.7', relay_ports=16))
        self.assertNotIn('dport 53', lxc.read_text())
        self.assertNotIn('-dport 53 ', (fw / '105.fw').read_text())
        self.assertIn('--no-exit-nameserver', self.inside()[0]['args'])

    def test_with_the_proxmox_firewall_on_its_rules_too_once(self):
        fw = self.root / 'etc/pve/firewall'
        fw.mkdir(parents=True)
        (fw / 'cluster.fw').write_text('[OPTIONS]\nenable: 1\n')
        (self.tmp / 'ct-ip').write_text('10.89.0.2\n')
        self.assertEqual(self.exit().returncode, 0)
        rules = (fw / '105.fw').read_text()
        self.assertEqual([x.split(' # ')[0] for x in rules.splitlines() if x.startswith('IN ')], [
            'IN ACCEPT -p tcp -dport 80 -log nolog', 'IN ACCEPT -p tcp -dport 443 -log nolog', 'IN ACCEPT -p udp -dport 51820 -log nolog',
            'IN ACCEPT -p udp -dport 41000:41015 -log nolog'])
        self.assertIn('[RULES]', rules)
        self.assertEqual((fw / 'cluster.fw').read_text(), '[OPTIONS]\nenable: 1\n', 'never turned on or off')
        # a rule of the operator's stays, and a re-run adds nothing twice
        (fw / '105.fw').write_text(rules + 'IN ACCEPT -p tcp -dport 9999 -log nolog\n')
        got = self.install('--exit')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        again = (fw / '105.fw').read_text()
        self.assertEqual(again.count('-dport 80 '), 1)
        self.assertIn('-dport 9999', again)

    def test_on_a_private_address_on_vmbr0_the_router_forwards(self):
        env = self.env(PUB='192.168.1.20', GW='192.168.1.1')
        got = subprocess.run([shutil.which('sh'), str(INSTALL), '--exit', '--exit-wg-port', '51820', '--exit-token-file', str(self.secret_file('tok', TOKEN))],
                             capture_output=True, text=True, timeout=60, env=env)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        create = next(c for c in self.pct() if c[0] == 'create')
        self.assertIn('name=eth0,bridge=vmbr0,ip=dhcp', create)
        self.assertFalse((self.root / 'etc/storageforge/firewall/edgednat.nft').exists())
        self.assertIn('The exit has its own address, 192.0.2.50: forward 80/tcp, 443/tcp and 51820/udp 41000-41015/udp to it on the router', got.stdout)

    def test_the_port_and_the_token_before_anything_changes(self):
        got = self.install('--exit', '--exit-token-file', str(self.secret_file('tok', TOKEN)))
        self.assertEqual(got.returncode, 1)
        self.assertIn('--exit-wg-port N is needed', got.stderr)
        got = self.exit(token=False)
        self.assertEqual(got.returncode, 1)
        self.assertIn('--exit-token-file FILE is needed the first time', got.stderr)
        self.assertFalse(self.pct(), 'no container')
        self.assertFalse((self.root / 'etc/network/interfaces.d/storageforge').exists(), 'no bridge')

    def test_the_edge_controller_listens_on_the_container_address(self):
        got = self.install('--edge', '--domain', 'edge.example.org')
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        create = next(c for c in self.pct() if c[0] == 'create')
        self.assertIn('sf-edge', create)
        self.assertIn('name=eth0,bridge=vmbr0,ip=dhcp', create, 'only an exit goes behind a private bridge by default')
        args = self.inside()[0]['args']
        self.assertEqual(args[args.index('--edge'):], ['--edge', '--domain', 'edge.example.org', '--bind', '192.0.2.50'])
        self.assertFalse((self.root / 'etc/storageforge/firewall/edgednat.nft').exists())


@unittest.skipUnless(nft_namespace() and LINUX, 'needs nft and unshare -rn')
class NftCheck(Pve):
    def test_the_exit_tables_are_ones_nft_takes_and_load_at_boot(self):
        (self.tmp / 'ct-ip').write_text('10.89.0.2\n')
        got = self.install('--exit', '--exit-wg-port', '51820', '--exit-devices-port', '51900', '--exit-nameserver',
                           '--exit-token-file', str(self.secret_file('tok', TOKEN)))
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn('th dport 53', (self.root / 'etc/storageforge-lxc/lxc.nft').read_text())
        for name, path in (('storageforge_lxc', 'etc/storageforge-lxc/lxc.nft'), ('storageforge_edge_dnat', 'etc/storageforge/firewall/edgednat.nft')):
            got = subprocess.run(['unshare', '-rn', 'sh', '-c', f'{{ echo "table ip {name} {{}}"; echo "delete table ip {name}"; cat; }} | nft -c -f -'],
                                 input=(self.root / path).read_text(), capture_output=True, text=True)
            self.assertEqual(got.returncode, 0, name + ': ' + got.stderr)
        loader = (self.root / 'usr/local/sbin/storageforge-lxc-firewall').read_text()
        for d in ('/etc/storageforge-lxc', '/etc/storageforge/firewall'):
            loader = loader.replace(d, str(self.root) + d)
        (self.tmp / 'loader').write_text(loader)
        got = subprocess.run(['unshare', '-rn', 'sh', '-c', 'sh "$1" && nft list tables', 'x', str(self.tmp / 'loader')], capture_output=True, text=True)
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertIn('table ip storageforge_edge_dnat', got.stdout)
        self.assertIn('table ip storageforge_lxc', got.stdout)


if __name__ == '__main__':
    unittest.main()
