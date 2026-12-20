"""The stack's tailscale container (docker/tailscale/entrypoint.sh): it joins nothing without a key, joins without taking
routes, DNS or an exit node, keeps the tailnet away from everything but the web UI, and serves the UI through the proxy."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'docker' / 'tailscale' / 'entrypoint.sh'

STUBS = {
    # makes the control socket, then lives a moment so `wait` has something to wait for. Three seconds, not one: the entrypoint
    # polls for the socket once a second, so a daemon that lived one second could be gone before the watch loop's first round
    'tailscaled': '''#!/bin/sh
echo "tailscaled $*" >> "$LOG"
for a in "$@"; do case $a in --socket=*) sock=${a#--socket=} ;; esac; done
python3 -c "import socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1])" "$sock"
sleep 3
''',
    'tailscale': '''#!/bin/sh
echo "tailscale $*" >> "$LOG"
case " $* " in *" ip "*) echo 100.64.0.9 ;; esac
case " $* " in *" up "*)
  for a in "$@"; do case $a in --auth-key=file:*) f=${a#--auth-key=file:}; echo "keyfile $(stat -c %a "$f") $(cat "$f")" >> "$LOG"; echo "$f" > "$LOG.keypath" ;; esac; done
  [ -z "${FAIL_UP:-}" ] || exit 1 ;; esac
exit 0
''',
    'nft': '#!/bin/sh\necho "nft $*" >> "$LOG"\nsed "s/^/nft< /" >> "$LOG"\n',
    'mknod': '#!/bin/sh\nexit 1\n',
}


class Entrypoint(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = self.tmp / 'bin'
        self.bin.mkdir()
        for name, body in STUBS.items():
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)
        self.log = self.tmp / 'log'
        self.log.write_text('')
        (self.tmp / 'state').mkdir()

    def run_it(self, key='', keyfile='', idle_stops=True, **env):
        if idle_stops:          # the idle loop's sleep ends the script, so a test can see it got there
            (self.bin / 'sleep').write_text('#!/bin/sh\nif [ "$1" = 3600 ]; then kill -TERM $PPID; exit 0; fi\nexec /bin/sleep "$@"\n')
            (self.bin / 'sleep').chmod(0o755)
        kf = self.tmp / 'authkey'
        kf.write_text(keyfile)
        e = {'PATH': f'{self.bin}:{os.environ["PATH"]}', 'LOG': str(self.log), 'TS_STATE_DIR': str(self.tmp / 'state'),
             'TS_SOCKET': str(self.tmp / 'ts.sock'), 'TMPDIR': str(self.tmp), 'TS_AUTHKEY_PATH': str(kf), 'STORAGEFORGE_TS_AUTHKEY': key, **env}
        r = subprocess.run(['sh', str(SCRIPT)], env=e, capture_output=True, text=True, timeout=30)
        return r, self.log.read_text()

    def test_without_a_key_it_joins_nothing(self):
        r, log = self.run_it()
        self.assertIn('not joining a tailnet', r.stdout)
        self.assertEqual(log, '', 'neither tailscaled nor any rule was started')

    def test_with_a_key_it_joins_without_routes_dns_or_firewall_takeover_and_serves_through_the_proxy(self):
        r, log = self.run_it(keyfile='tskey-auth-abc123\n')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        up = next(line for line in log.splitlines() if ' up ' in f' {line} ')
        for flag in ('--accept-dns=false', '--accept-routes=false', '--netfilter-mode=off', '--hostname=storageforge', '--auth-key=file:'):
            self.assertIn(flag, up)
        self.assertIn('keyfile 600 tskey-auth-abc123', log, 'up reads the key from a 0600 file')
        self.assertNotIn('exit-node', up)
        self.assertIn('serve --bg --https=443 https+insecure://proxy:8444', log)   # nginx's listener for the sidecar (net-6)
        self.assertNotIn('tskey', r.stdout + r.stderr, 'the key is never printed')

    def test_the_key_is_never_on_a_command_line(self):
        # ps shows any local user the argv of `up` while it waits for the control server
        for kw in ({'keyfile': 'tskey-auth-file1\n'}, {'key': 'tskey-auth-env1'}):
            self.log.write_text('')
            r, log = self.run_it(**kw)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            argv = [line for line in log.splitlines() if line.startswith(('tailscale ', 'tailscaled ', 'nft '))]
            self.assertTrue(any(' up ' in f' {line} ' for line in argv))
            self.assertNotIn('tskey', '\n'.join(argv), kw)
            self.assertIn('keyfile 600 tskey-auth-', log, kw)
            self.assertFalse(Path(Path(f'{self.log}.keypath').read_text().strip()).exists(), 'the key file is removed after up')
        self.assertNotIn('--authkey="$key"', SCRIPT.read_text())

    def test_only_the_web_ui_comes_in_from_the_tailnet(self):
        if not Path('/dev/net/tun').is_char_device():
            self.skipTest('no /dev/net/tun here: the userspace mode has no kernel interface to guard')
        _r, log = self.run_it(key='tskey-auth-x')
        table = [line[5:] for line in log.splitlines() if line.startswith('nft< ')]
        self.assertIn('table inet storageforge_tailnet {', table)
        self.assertIn('    iifname "tailscale0" ct state established,related accept', table)
        self.assertIn('    iifname "tailscale0" tcp dport 443 accept', table)
        self.assertIn('    iifname "tailscale0" drop', table)
        lines = log.splitlines()
        first_up = next(i for i, line in enumerate(lines) if ' up ' in f' {line} ')
        last_rule = max(i for i, line in enumerate(lines) if line.startswith('nft'))
        self.assertLess(last_rule, first_up, 'the table is in place before the node is on the tailnet')
        self.assertIn('TS_DEBUG_FIREWALL_MODE=nftables', SCRIPT.read_text())

    def test_without_its_firewall_table_it_does_not_join(self):
        if not Path('/dev/net/tun').is_char_device():
            self.skipTest('no /dev/net/tun here: the userspace mode has no kernel interface to guard')
        (self.bin / 'nft').write_text('#!/bin/sh\ncat >/dev/null\necho "Error: Could not process rule: Operation not permitted" >&2\nexit 1\n')
        r, log = self.run_it(key='tskey-auth-x')
        self.assertEqual(r.returncode, 1)
        self.assertIn('could not put the firewall table on tailscale0', r.stdout)
        self.assertNotIn(' up ', f' {log} ', 'never on the tailnet without the guard')

    def test_a_refused_key_stops_with_a_reason(self):
        r, _log = self.run_it(key='tskey-auth-old', FAIL_UP='1')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('could not join the tailnet', r.stdout)

    def test_left_in_a_gone_network_it_stops_to_be_restarted_in_the_new_one(self):
        # the server container was made again alone: this one's network now holds only lo and tailscale0
        dev = self.tmp / 'netdev'
        dev.write_text('Inter-|   Receive\n face |bytes\n    lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\ntailscale0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n')
        r, log = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_NETDEV=str(dev), STORAGEFORGE_TS_WATCH_EVERY='0.1')
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn('the network this was started in is gone', r.stdout)

    def test_in_the_server_network_it_keeps_running(self):
        dev = self.tmp / 'netdev'
        dev.write_text('Inter-|   Receive\n face |bytes\n    lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n  eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n')
        r, _log = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_NETDEV=str(dev), STORAGEFORGE_TS_WATCH_EVERY='0.1')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn('is gone', r.stdout)

    def test_a_bad_host_name_is_refused(self):
        r, log = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_HOSTNAME='bad;name')
        self.assertEqual(r.returncode, 2)
        self.assertNotIn('tailscaled', log)


class Compose(unittest.TestCase):
    def test_the_service_shares_the_server_network_and_holds_the_only_extra_capabilities(self):
        d = yaml.safe_load((ROOT / 'docker-compose.yml').read_text())
        ts = d['services']['tailscale']
        self.assertEqual(ts['network_mode'], 'service:storageforge')
        self.assertEqual(set(ts['cap_add']), {'NET_ADMIN', 'NET_RAW', 'MKNOD'})
        self.assertNotIn('cap_add', d['services']['storageforge'], 'the server stays without capabilities')
        self.assertIn('sf-tailscale', d['volumes'])
        self.assertTrue(any(t.startswith('/run:') for t in ts['tmpfs']), 'a writable /run on a read-only image')
        self.assertEqual(ts['image'].split(':')[1], d['services']['storageforge']['image'].split(':')[1])


class EnvExample(unittest.TestCase):
    def test_every_setting_the_compose_files_read_is_in_the_example(self):
        import re
        read = set()
        for f in ROOT.glob('docker-compose*.yml'):
            read |= set(re.findall(r'\$\{(STORAGEFORGE_[A-Z0-9_]+)', f.read_text()))
        example = set(re.findall(r'^#?(STORAGEFORGE_[A-Z0-9_]+)=', (ROOT / '.env.example').read_text(), re.M))
        self.assertEqual(read - example, set(), 'a compose setting is missing from .env.example')
        self.assertEqual(example - read, set(), '.env.example names a setting no compose file reads')


if __name__ == '__main__':
    unittest.main()
