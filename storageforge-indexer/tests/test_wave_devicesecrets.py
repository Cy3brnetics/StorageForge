"""The devicesecrets package of the post-quantum work: a device's WireGuard keys never reach a command line (RouterOS, OpenWrt,
pfSense), and the wireguard-psk kind is made only with its peer or pair."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import contextlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from signin import sign_in

try:
    import test_secretstore
except ImportError:      # run as tests.test_x from the project folder
    from tests import test_secretstore
from storageforge_index import netdevice, nettransport, rostranspiler, secretstore, server, sfnetwork, tbadapters, users, vault

PW = test_secretstore.PW
PEER = 'B' * 43 + '='
SSHD = shutil.which('sshd') or next((p for p in ('/usr/sbin/sshd', '/usr/bin/sshd') if os.path.exists(p)), None)


def wg_key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


# An ssh that answers as a device would, and writes down what it was given: its own command line, the ssh_config file -F names
# (with that file's mode and its folder's, read while it exists), and what came on its stdin.
STUB = r"""#!@PY@
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
if '-O' in args:
    sys.exit(0)
rec = {'argv': args, 'cmdline': open('/proc/self/cmdline', 'rb').read().decode('utf-8', 'replace')}
cfg = args[args.index('-F') + 1] if '-F' in args else None
line = None
if cfg and cfg != '/dev/null':
    rec['config'] = open(cfg).read()
    rec['modes'] = [os.stat(cfg).st_mode & 0o777, os.stat(os.path.dirname(cfg)).st_mode & 0o777]
    rec['config_path'] = cfg
    first = rec['config'].splitlines()[0]
    line = first.split(' ', 1)[1].replace('%%', '%') if first.startswith('RemoteCommand ') else None
rec['stdin'] = sys.stdin.read()
with open(os.path.join(here, 'log'), 'a') as f:
    f.write(json.dumps(rec) + '\n')
refuse = os.path.join(here, 'refuse')
if line is not None:
    if os.path.exists(refuse) and open(refuse).read() in line:
        print('failure: already have peer with such public key')
    elif 'count-only' in line:
        print('1')
    elif line == ':put ok':
        print('ok')
elif 'cat "$c"' in rec['stdin'] and 'echo applied' not in rec['stdin']:
    print('<pfsense><filter></filter></pfsense>')
else:
    print('planted')
    print('applied')
"""


class DeviceApply(test_secretstore.Db):
    """pm-netweb-1: netdevice.apply resolves preshared-key=vault:<name> into the key itself, and the device's other key (private-key)
    is in the line as written. Neither may be a word of the local ssh's command line, which any local user reads in /proc/<pid>/cmdline.
    The whole apply runs here, through netdevice._ssh's real DirectTransport and its run, against a stand-in ssh; subprocess.Popen
    is wrapped to write down every command line it starts."""

    def setUp(self):
        super().setUp()
        self.bin = self.tmp / 'bin'
        self.bin.mkdir()
        (self.bin / 'ssh').write_text(STUB.replace('@PY@', sys.executable))
        (self.bin / 'ssh').chmod(0o755)
        path = mock.patch.dict(os.environ, {'PATH': f'{self.bin}{os.pathsep}{os.environ["PATH"]}'})
        path.start()
        self.addCleanup(path.stop)
        self.started = []
        real = subprocess.Popen

        def popen(argv, *a, **k):
            self.started.append([str(x) for x in argv])
            return real(argv, *a, **k)
        p = mock.patch('subprocess.Popen', popen)
        p.start()
        self.addCleanup(p.stop)
        # the session's own login (a vault key in an agent) is not what is tested: the transport it builds is
        p = mock.patch.object(netdevice, 'session', self.session)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(netdevice, '_settle', lambda *a, **k: None)      # the background confirm, which would log in again later
        p.start()
        self.addCleanup(p.stop)
        self.psk = None

    @contextlib.contextmanager
    def session(self, db, conn, d, action='scan', timeout=120):
        spec = netdevice.PLATFORMS[d['platform']]
        t, run = netdevice._ssh(d, spec, False, d['address'], 'admin', d['port'] or 22, str(self.tmp / 'known_hosts'), timeout, agent_sock=str(self.tmp / 'agent'))
        t.kex = ['-o', 'KexAlgorithms=mlkem768x25519-sha256']
        try:
            yield run
        finally:
            t.close()

    def device(self, platform):
        name = f'gw-{platform}'
        netdevice.add(self.conn, {'name': name, 'platform': platform, 'address': '10.77.9.30'}, 'a')
        ref = f'wg-psk-{platform}'
        _, self.psk = secretstore.make(self.v, self.conn, ref, secretstore.WG_PSK, policy={'hosts': [vault.release_name(name)], 'steps': ['wg-peer']}, internal=True)
        return name, ref

    def log(self) -> list[dict]:
        # only the devices of this class, which have a network of their own (10.77.9.0/24): a class that ran before in this process may
        # have left a thread that still asks after its own device (netdevice._settle), and PATH gives it this ssh too
        f = self.bin / 'log'
        ran = [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []
        return [r for r in ran if any('@10.77.9.' in x for x in r['argv'])]

    def assert_off_every_command_line(self, *held):
        self.assertTrue(self.started)
        for argv in self.started:
            for word in argv:
                for v in held:
                    self.assertNotIn(v, word, f'a key is a word of {argv[:3]}...')
        for rec in self.log():
            for v in held:
                self.assertNotIn(v, rec['cmdline'], 'nor in what /proc shows of the ssh that ran')

    def apply(self, name, text):
        rep = netdevice.report(self.db, self.conn, name, text, 'a')
        self.assertTrue(rep['can_apply'], rep)
        return netdevice.apply(self.db, self.conn, rep['id'], 'a', rollback=120, hold=True)

    def test_routeros_gets_each_line_from_an_ssh_config_file_and_no_key_is_on_a_command_line(self):
        name, ref = self.device('routeros')
        private = wg_key()
        text = (f'/interface wireguard add name=wg0 listen-port=51820 private-key={private}\n'
                f'/interface wireguard peers add interface=wg0 public-key={PEER} allowed-address=10.8.0.2/32 preshared-key=vault:{ref}')
        done = self.apply(name, text)
        self.assertEqual(done['status'], 'unconfirmed', done)
        self.assert_off_every_command_line(self.psk, private)
        sent = [r for r in self.log() if 'config' in r]
        lines = [r['config'].splitlines()[0] for r in sent]
        peer = [x for x in lines if x.startswith('RemoteCommand /interface wireguard peers add')]
        self.assertEqual(len(peer), 1, lines)
        self.assertIn(f'preshared-key={self.psk}', peer[0], 'the router gets the key itself')
        self.assertTrue(any(f'private-key={private}' in x for x in lines))
        self.assertTrue(any('/system/scheduler/add' in x for x in lines), 'the rollback was planted the same way')
        for r in sent:
            self.assertEqual(r['modes'], [0o600, 0o700], 'only this account reads the file')
            self.assertTrue(r['argv'][-1].endswith('@10.77.9.30'), 'nothing after the target: the command is the file\'s')
            self.assertIn('KexAlgorithms=mlkem768x25519-sha256', r['argv'], 'the key exchange options still go')
            self.assertFalse(os.path.exists(r['config_path']), 'and the file is gone once the command has run')
        rows = json.dumps([str(x) for x in self.conn.all('SELECT * FROM network_changes')])
        self.assertNotIn(self.psk, rows)
        self.assertNotIn(private, json.dumps([str(x) for x in self.conn.all('SELECT * FROM audit_log')]))

    def test_a_line_routeros_refuses_is_still_reported_with_its_keys_hidden(self):
        name, ref = self.device('routeros')
        (self.bin / 'refuse').write_text('/interface wireguard peers add')
        done = self.apply(name, f'/interface wireguard peers add interface=wg0 public-key={PEER} allowed-address=10.8.0.2/32 preshared-key=vault:{ref}')
        self.assertFalse(done['ok'])
        self.assertEqual(done['status'], 'rolling-back')
        self.assertIn('the router refused', done['error'])
        self.assertIn('already have peer', done['error'])
        self.assertNotIn(self.psk, done['error'])
        self.assertNotIn(self.psk, json.dumps([str(x) for x in self.conn.all('SELECT * FROM network_changes')]))
        self.assert_off_every_command_line(self.psk)

    def test_openwrt_gets_its_script_on_stdin(self):
        name, ref = self.device('openwrt')
        done = self.apply(name, f'/interface wireguard peers add interface=wg0 public-key={PEER} allowed-address=10.8.0.2/32 preshared-key=vault:{ref}')
        self.assertEqual(done['status'], 'unconfirmed', done)
        self.assert_off_every_command_line(self.psk)
        fed = [r['stdin'] for r in self.log() if r['stdin']]
        self.assertTrue(any(self.psk in x and 'uci' in x for x in fed), 'the router gets the key itself, in the script on stdin')
        for r in self.log():
            self.assertEqual(r['argv'][-1], "sh -c 'sh -s'")
            self.assertTrue(r['stdin'].startswith('{\n') and r['stdin'].endswith('\n} </dev/null\n'), r['stdin'][-40:])

    def test_pfsense_sends_its_whole_config_on_stdin_too(self):
        # the merged config.xml holds the firewall's own secrets: it went as a printf word, on this command line and the firewall's
        netdevice.add(self.conn, {'name': 'fw', 'platform': 'pfsense', 'address': '10.77.9.31'}, 'a')
        compiled = netdevice.compile_for(self.conn, 'fw', '/ip firewall filter add chain=input protocol=tcp dst-port=22 action=accept')
        d = netdevice.get(self.conn, 'fw')
        with self.session(self.db, self.conn, d, 'deploy') as run:
            netdevice.PfApply(5).apply(run, compiled)
        blob = [r['stdin'] for r in self.log() if 'b64decode' in r['stdin']]
        self.assertEqual(len(blob), 1)
        sent = re.search(r"printf %s '?([A-Za-z0-9+/=]{40,})", blob[0]).group(1)
        self.assertIn('<pfsense>', base64.b64decode(sent).decode())
        self.assert_off_every_command_line(sent)

    def test_a_vault_secret_that_is_not_a_key_the_device_takes_is_named_and_nothing_is_sent(self):
        # a secret given by hand (POST /api/keys/secrets with a value) and released to the device's wg-peer use: the language takes
        # 43 characters and an '=' as a key, OpenWrt's uci batch only one of exactly 32 bytes, which this is not
        for platform, value in (('openwrt', 'X' * 43 + '='), ('routeros', 'not a key at all')):
            name = f'gw-{platform}'
            netdevice.add(self.conn, {'name': name, 'platform': platform, 'address': '10.77.9.30'}, 'a')
            secretstore.put_given(self.v, self.conn, f'given-{platform}', value, {'hosts': [vault.release_name(name)], 'steps': ['wg-peer'], 'platforms': [], 'sensitive': False})
            text = (f'/interface wireguard peers add interface=wg0 public-key={PEER} allowed-address=10.8.0.3/32\n'
                    f'/interface wireguard peers add interface=wg0 public-key={PEER} allowed-address=10.8.0.2/32 preshared-key=vault:given-{platform}')
            rep = netdevice.report(self.db, self.conn, name, text, 'a')
            self.assertTrue(rep['can_apply'], 'a report reads no secret from the vault')
            with self.assertRaises(netdevice.DeviceError, msg=platform) as caught:
                netdevice.apply(self.db, self.conn, rep['id'], 'a', rollback=120, hold=True)
            said = str(caught.exception)
            size = ' 32-byte' if platform == 'openwrt' else ''
            self.assertIn(f'line 2: preshared-key: the vault secret given-{platform} is not a{size} WireGuard key, so nothing was sent', said)
            self.assertIn('New WireGuard Peer, preshared key generate', said)
            self.assertIn('report the change again', said)
            for wrong in ('wg genpsk made', 'vault:<name>', value):
                self.assertNotIn(wrong, said, 'neither a way the language refuses, nor the value itself')
            self.assertEqual(netdevice.change(self.conn, rep['id'])['status'], 'reported')
            self.assertEqual(self.conn.all('SELECT host FROM secret_deliveries WHERE name = :n', {'n': f'given-{platform}'}), [], 'nothing was sent, so nothing is recorded as sent')
        self.assertEqual(self.started, [], 'no ssh was started')
        # a key made for the device goes, and is recorded as sent
        name, ref = self.device('openwrt')
        self.assertEqual(self.apply(name, f'/interface wireguard peers add interface=wg0 public-key={PEER} allowed-address=10.8.0.2/32 preshared-key=vault:{ref}')['status'], 'unconfirmed')
        self.assertEqual([tuple(r) for r in self.conn.all('SELECT host, step FROM secret_deliveries WHERE name = :n', {'n': ref})], [(name, 'wg-peer')])


# A uci that keeps its sections in a JSON file and writes down each call: its command line, and its stdin for `uci batch`. It takes
# what the change's script uses (add, set, add_list, batch of set lines, -q get, commit) and resolves @type[-1] as uci does.
UCI = r"""#!@PY@
import json, os, re, sys
here = os.path.dirname(os.path.abspath(__file__))
state_path = os.path.join(here, 'uci.json')
st = json.load(open(state_path)) if os.path.exists(state_path) else {'sections': {}, 'order': []}
args = [a for a in sys.argv[1:] if a != '-q']
rec = {'argv': sys.argv[1:], 'cmdline': open('/proc/self/cmdline', 'rb').read().decode('utf-8', 'replace'), 'stdin': None}

def where(ref):
    pkg, sec, *opt = ref.split('.', 2)
    m = re.fullmatch(r'@([\w-]+)\[(-?\d+)\]', sec)
    if m:
        of = [n for n in st['order'] if n.startswith(pkg + '.') and st['sections'][n]['.type'] == m[1]]
        sec = of[int(m[2])].split('.', 1)[1]
    return f'{pkg}.{sec}', (opt[0] if opt else None)

def put(ref, value, add=False):
    name, opt = where(ref)
    if opt is None:
        st['sections'].setdefault(name, {})['.type'] = value
        if name not in st['order']:
            st['order'].append(name)
        return
    sec = st['sections'][name]
    sec[opt] = (sec.get(opt) or []) + [value] if add else value

code = 0
if args[0] == 'add':
    name = f'{args[1]}.cfg{len(st["order"]):02d}'
    st['sections'][name] = {'.type': args[2]}
    st['order'].append(name)
    print(name.split('.', 1)[1])
elif args[0] in ('set', 'add_list'):
    ref, _, value = args[1].partition('=')
    put(ref, value, args[0] == 'add_list')
elif args[0] == 'batch':
    rec['stdin'] = sys.stdin.read()
    for line in rec['stdin'].splitlines():
        m = re.fullmatch(r"set ([^=]+)='([^']*)'", line)
        if m:
            put(m[1], m[2])
        else:
            print('uci: Parse error', file=sys.stderr)
elif args[0] == 'get':
    name, opt = where(args[1])
    value = st['sections'].get(name, {}).get(opt)
    if value is not None:
        print(value if isinstance(value, str) else ' '.join(value))
    code = 0 if value is not None else 1
elif args[0] == 'commit':
    st.setdefault('committed', []).append(args[1])
with open(os.path.join(here, 'log'), 'a') as f:
    f.write(json.dumps(rec) + '\n')
json.dump(st, open(state_path, 'w'))
sys.exit(code)
"""


class OpenWrtUciBatch(test_secretstore.Db):
    """devicesecrets#2: on OpenWrt a change sets each option that holds a secret (a WireGuard interface's private_key, a peer's
    preshared_key) through `uci batch` on a quoted heredoc, so no key is in a command line on the router either. The change's script
    runs here, as OpenWrtApply sends it (set -e, inside the braces sh -s reads), in POSIX sh against a uci stand-in."""

    def setUp(self):
        super().setUp()
        self.bin = self.tmp / 'bin'
        self.bin.mkdir()
        (self.bin / 'uci').write_text(UCI.replace('@PY@', sys.executable))
        (self.bin / 'uci').chmod(0o755)
        netdevice.add(self.conn, {'name': 'wrt', 'platform': 'openwrt', 'address': '10.77.9.31'}, 'a')

    def run_on_router(self, script: str) -> str:
        r = subprocess.run(['sh', '-s'], input='{\n' + script + '\n} </dev/null\n', capture_output=True, text=True, timeout=60, cwd=self.tmp,
                           env={**os.environ, 'PATH': f'{self.bin}{os.pathsep}{os.environ["PATH"]}', 'POSIXLY_CORRECT': '1'})
        return r.stdout + r.stderr

    def calls(self) -> list[dict]:
        f = self.bin / 'log'
        return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []

    def state(self) -> dict:
        return json.loads((self.bin / 'uci.json').read_text())

    def check_sh(self, script: str):
        self.assertEqual(subprocess.run(['sh', '-n'], input=script, capture_output=True, text=True).returncode, 0)
        sc = shutil.which('shellcheck') or shutil.which('shellcheck', path=str(Path(sys.executable).parent))
        if sc:
            r = subprocess.run([sc, '--severity=warning', '-s', 'sh', '-'], input=script, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)

    def test_no_key_is_an_argument_of_uci_and_the_batch_sets_them(self):
        private, psk = wg_key(), wg_key()
        text = (f'/interface wireguard add name=wg0 listen-port=51820 private-key={private}\n'
                f'/interface wireguard peers add interface=wg0 public-key={PEER} allowed-address=10.8.0.2/32,10.8.0.3/32 preshared-key=vault:k1\n'
                f'/interface wireguard peers add interface=wg0 public-key={"C" * 43}= allowed-address=10.8.0.4/32')
        compiled = netdevice.compile_for(self.conn, 'wrt', text, value_of={'k1': psk}.__getitem__)
        self.check_sh(compiled['text'])
        said = []
        netdevice.OpenWrtApply(7).apply(lambda script: said.append(self.run_on_router(script)) or said[-1], compiled)
        self.assertIn('applied', said[0])
        calls = self.calls()
        for c in calls:
            for v in (private, psk):
                self.assertNotIn(v, ' '.join(c['argv']) + c['cmdline'], c['argv'][:2])
        batches = [c['stdin'] for c in calls if c['argv'] == ['batch']]
        self.assertEqual(batches, [f"set network.wg0.private_key='{private}'\n", f"set network.@wireguard_wg0[-1].preshared_key='{psk}'\n"])
        st = self.state()
        self.assertEqual(st['sections']['network.wg0'], {'.type': 'interface', 'proto': 'wireguard', 'listen_port': '51820', 'private_key': private})
        peers = [st['sections'][n] for n in st['order'] if st['sections'][n]['.type'] == 'wireguard_wg0']
        self.assertEqual(peers, [{'.type': 'wireguard_wg0', 'public_key': PEER, 'allowed_ips': ['10.8.0.2/32', '10.8.0.3/32'], 'preshared_key': psk},
                                 {'.type': 'wireguard_wg0', 'public_key': 'C' * 43 + '=', 'allowed_ips': ['10.8.0.4/32']}],
                         'each key on its own peer, and a peer without one has none')
        self.assertEqual(st['committed'], ['network'])
        # the report shows the batch with the keys hidden, and the vault reference as it is
        shown = netdevice.compile_for(self.conn, 'wrt', text)
        self.assertIn("set network.@wireguard_wg0[-1].preshared_key='vault:k1'", shown['text'])
        self.assertNotIn(private, rostranspiler.redact_text(shown['text'], rostranspiler.parse(text)))

    def test_a_section_that_had_the_option_is_read_back_for_the_new_value(self):
        # a new key for an interface that has one: the old key is still there when uci batch took nothing, and is not taken for the new
        old = wg_key()
        for takes in (False, True):
            if not takes:      # a uci batch that takes no line, as one that could not parse it
                (self.bin / 'uci').write_text(UCI.replace('@PY@', sys.executable).replace("m = re.fullmatch(r\"set ([^=]+)='([^']*)'\", line)", 'm = None'))
            else:
                (self.bin / 'uci').write_text(UCI.replace('@PY@', sys.executable))
            (self.bin / 'uci.json').write_text(json.dumps({'sections': {'network.wg0': {'.type': 'interface', 'proto': 'wireguard', 'private_key': old}}, 'order': ['network.wg0']}))
            (self.bin / 'log').unlink(missing_ok=True)
            new = wg_key()
            compiled = netdevice.compile_for(self.conn, 'wrt', f'/interface wireguard add name=wg0 private-key={new}')
            self.check_sh(compiled['text'])
            said = []

            def run(script):
                said.append(self.run_on_router(script))
                return said[-1]
            if takes:
                netdevice.OpenWrtApply(7).apply(run, compiled)
                self.assertEqual(self.state()['sections']['network.wg0']['private_key'], new)
                self.assertEqual(self.state()['committed'], ['network'])
            else:
                with self.assertRaisesRegex(netdevice.DeviceError, '(?s)the router refused it: .*uci did not take network.wg0.private_key'):
                    netdevice.OpenWrtApply(7).apply(run, compiled)
                self.assertNotIn('commit', [c['argv'][0] for c in self.calls()], 'nothing is committed')
                self.assertEqual(self.state()['sections']['network.wg0']['private_key'], old)
            for c in self.calls():
                self.assertNotIn(new, ' '.join(c['argv']) + c['cmdline'], 'the read-back holds the key in no command line')

    def test_settings_without_a_secret_are_set_as_before(self):
        text = ('/ip firewall filter add chain=input protocol=tcp dst-port=22 in-interface=lan action=accept comment=ssh\n'
                '/ip dhcp-server lease add address=10.0.0.9 mac-address=AA:BB:CC:00:11:22 comment=nas\n'
                '/interface wireguard add name=wg1 listen-port=51821')
        compiled = netdevice.compile_for(self.conn, 'wrt', text)
        self.check_sh(compiled['text'])
        self.assertNotIn('batch', compiled['text'])
        self.assertIn('applied', self.run_on_router('set -e\n' + compiled['text'] + 'echo applied\n'))
        st = self.state()
        kinds = {st['sections'][n]['.type']: st['sections'][n] for n in st['order']}
        self.assertEqual(kinds['rule'], {'.type': 'rule', 'name': 'ssh', 'target': 'ACCEPT', 'proto': 'tcp', 'dest_port': '22', 'src': 'lan'})
        self.assertEqual(kinds['host'], {'.type': 'host', 'name': 'nas', 'mac': 'AA:BB:CC:00:11:22', 'ip': '10.0.0.9'})
        self.assertEqual(st['sections']['network.wg1'], {'.type': 'interface', 'proto': 'wireguard', 'listen_port': '51821'})
        self.assertEqual(sorted(st['committed']), ['dhcp', 'firewall', 'network'])

    def test_a_value_that_is_not_a_key_goes_nowhere(self):
        for short in ('Q' * 42 + '=', 'X' * 43 + '='):   # the language takes each as a key, and neither is 32 bytes
            self.assertTrue(rostranspiler.WGKEY.fullmatch(short))
            with self.assertRaisesRegex(rostranspiler.DslError, 'line 1: private-key: not a 32-byte WireGuard key', msg=short) as caught:
                netdevice.compile_for(self.conn, 'wrt', f'/interface wireguard add name=wg0 private-key={short}')
            said = str(caught.exception)
            self.assertNotIn(short, said)
            self.assertNotIn('private_key', said, 'the attribute the change was written with, not the UCI option')
            self.assertIn('give the private key wg genkey made', said)
            self.assertIn('A E I M Q U Y c g k o s w 0 4 8', said, 'what a 32-byte key looks like, which the value given is not')
        stmts = rostranspiler.parse(f'/interface wireguard peers add interface=wg0 public-key={PEER} preshared-key=vault:k1')
        for bad in ("A' ; reboot ; '" + 'A' * 30 + '=', 'X' * 43 + '=', 'vault:k1'):
            put = [rostranspiler.Stmt(s.path, s.verb, {**s.attrs, 'preshared-key': bad}, s.line) for s in stmts]
            if bad.startswith('vault:'):
                self.assertIn("preshared_key='vault:k1'", rostranspiler.emit(put, 'openwrt')['text'], 'a report shows the reference')
                continue
            # only a Stmt built by hand reaches this: a change names its preshared key from the vault, which netdevice checks first
            with self.assertRaisesRegex(rostranspiler.DslError, 'line 1: preshared-key: not a 32-byte WireGuard key .*: name a preshared key from the vault, as vault:<name>', msg=bad) as caught:
                rostranspiler.emit(put, 'openwrt')
            self.assertNotIn(bad, str(caught.exception))
            self.assertNotIn('wg genpsk made', str(caught.exception), 'a key written out is what the language refuses')
        self.assertEqual(self.calls(), [])


class OneTransportTwoThreads(unittest.TestCase):
    """Two commands run at once on one DirectTransport each send their own line: the ssh_config file a run writes is that run's,
    not something the transport holds between calls, so neither run sends the other's line, or finds its file gone."""

    def test_each_run_sends_its_own_line(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / 'ssh').write_text(STUB.replace('@PY@', sys.executable))
        (tmp / 'ssh').chmod(0o755)
        with mock.patch.dict(os.environ, {'PATH': f'{tmp}{os.pathsep}{os.environ["PATH"]}'}):
            t = nettransport.DirectTransport(host='10.77.9.30', user='admin', isolated=True, kex=['-o', 'KexAlgorithms=mlkem768x25519-sha256'])
            self.addCleanup(t.close)
            # both runs have written their files before either builds its command line: the order in which a race would mix them up
            both = threading.Barrier(2, timeout=10)
            real = nettransport.Transport.argv

            def argv(self, script):
                both.wait()
                return real(self, script)
            lines = [f'/interface wireguard peers set [find comment=p{i}] preshared-key={wg_key()}' for i in range(2)]
            errors = []

            def go(line):
                try:
                    t.run(line, timeout=20)
                except Exception as exc:          # noqa: BLE001 - written down for the assertion below
                    errors.append(exc)
            with mock.patch.object(nettransport.Transport, 'argv', argv):
                threads = [threading.Thread(target=go, args=(x,)) for x in lines]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join(30)
        self.assertEqual(errors, [])
        sent = [json.loads(x) for x in (tmp / 'log').read_text().splitlines()]
        got = sorted(r['config'].splitlines()[0].removeprefix('RemoteCommand ') for r in sent if 'config' in r)
        self.assertEqual(got, sorted(lines), 'each line went once, in a file of its own')
        self.assertEqual(len({r['config_path'] for r in sent}), 2)


FORCE = r"""#!/bin/sh
printf '%s\0' "$SSH_ORIGINAL_COMMAND" >> @LOG@
case $SSH_ORIGINAL_COMMAND in
"sh -c 'sh -s'") exec /bin/sh -c "$SSH_ORIGINAL_COMMAND" ;;
esac
echo ran
"""


def cmdlines_holding(value: str) -> list[str]:
    """Every process on this machine whose command line holds value, as any local user can read it."""
    out = []
    for d in os.listdir('/proc'):
        if d.isdigit():
            try:
                with open(f'/proc/{d}/cmdline', 'rb') as f:
                    if value.encode() in f.read():
                        out.append(d)
            except OSError:
                pass
    return out


@unittest.skipUnless(SSHD, 'needs sshd (CI has it)')
class RealSshd(unittest.TestCase):
    """The real OpenSSH here, both ends: an unprivileged sshd on 127.0.0.1 writes down the command each exec request carried. A RouterOS
    line, key and all, arrives byte for byte from the ssh_config file, through a ControlMaster as well; a shell device's script runs from
    stdin; and no process on this machine has the key in its command line while either runs."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        key, cls.client_key = cls.tmp / 'host_key', cls.tmp / 'client_key'
        for k in (key, cls.client_key):
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(k)], check=True)
        (cls.tmp / 'authorized').write_text((cls.tmp / 'client_key.pub').read_text())
        (cls.tmp / 'authorized').chmod(0o600)
        cls.log = cls.tmp / 'commands'
        force = cls.tmp / 'force.sh'
        force.write_text(FORCE.replace('@LOG@', str(cls.log)))
        force.chmod(0o755)
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            cls.port = s.getsockname()[1]
        conf = cls.tmp / 'sshd_config'
        conf.write_text(f'Port {cls.port}\nListenAddress 127.0.0.1\nHostKey {key}\nPidFile {cls.tmp}/pid\nAuthorizedKeysFile {cls.tmp}/authorized\n'
                        f'PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\nForceCommand {force}\n')
        cls.sshd = subprocess.Popen([SSHD, '-D', '-e', '-f', str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.addClassCleanup(cls.sshd.wait)
        cls.addClassCleanup(cls.sshd.kill)
        for _ in range(100):
            with socket.socket() as s:
                if s.connect_ex(('127.0.0.1', cls.port)) == 0:
                    return
            time.sleep(0.05)
        raise unittest.SkipTest('sshd would not start here')

    def transport(self, **kw):
        t = nettransport.DirectTransport(host='127.0.0.1', user=os.environ.get('USER') or 'root', port=self.port, key=str(self.client_key),
                                         known_hosts=str(self.tmp / 'known_hosts'), isolated=True, kex=['-o', 'KexAlgorithms=mlkem768x25519-sha256'], **kw)
        self.addCleanup(t.close)
        return t

    def started(self) -> list[bytes]:
        """The command line of each process run() starts, read from /proc as soon as it runs (Popen returns once the exec is done)."""
        seen, real = [], subprocess.Popen

        def popen(*a, **k):
            p = real(*a, **k)
            with contextlib.suppress(OSError), open(f'/proc/{p.pid}/cmdline', 'rb') as f:
                seen.append(f.read())
            return p
        patch = mock.patch('subprocess.Popen', popen)
        patch.start()
        self.addCleanup(patch.stop)
        return seen

    def received(self) -> list[str]:
        return [x.decode() for x in self.log.read_bytes().split(b'\0')[:-1]] if self.log.exists() else []

    def watch(self, value):
        """A thread that looks at every process's command line until stopped, and the list of those that held value."""
        seen, stop = [], threading.Event()

        def look():
            while not stop.is_set():
                seen.extend(cmdlines_holding(value))
                time.sleep(0.005)
        th = threading.Thread(target=look, daemon=True)
        th.start()
        self.addCleanup(th.join, 5)
        self.addCleanup(stop.set)
        return seen, stop

    def test_a_routeros_line_arrives_byte_for_byte_and_never_on_a_command_line(self):
        psk, private = wg_key(), wg_key()
        stmts = rostranspiler.resolve(rostranspiler.parse(
            f'/interface wireguard add name=wg0 private-key={private}\n'
            f'/interface wireguard peers add interface=wg0 public-key={PEER} allowed-address=10.8.0.2/32 comment="50% #1" preshared-key=vault:k'),
            lambda n: psk)
        self.assertEqual(rostranspiler.secrets_of(stmts), [private, psk])
        lines = [x for x in rostranspiler.emit(stmts, 'routeros')['text'].splitlines() if x.strip()]
        lines.append('/system/scheduler/add name=sf-1 interval=60s on-event="/system/backup/load name=sf-1 password=\\"\\""')
        before = len(self.received())
        seen, stop = self.watch(psk)
        argvs = self.started()
        t = self.transport()
        for line in lines:
            self.assertEqual(t.run(line, timeout=20).strip(), 'ran')
        stop.set()
        self.assertEqual(len(argvs), len(lines))
        self.assertFalse([a for a in argvs if psk.encode() in a or private.encode() in a], 'no ssh started had a key in its command line')
        got = self.received()[before:]
        self.assertEqual(got, lines, 'each exec request carried the line as it is, the later ones through the ControlMaster the first left')
        self.assertTrue(os.path.exists(f'{t._ctl_dir}') and os.listdir(t._ctl_dir), 'a ControlMaster is still there for the next command')
        self.assertEqual(seen, [], 'no process here had the preshared key in its command line')
        self.assertEqual(cmdlines_holding(private), [])

    def test_a_shell_device_runs_its_script_from_stdin(self):
        psk = wg_key()
        seen, stop = self.watch(psk)
        argvs = self.started()
        t = self.transport(posix=True)
        # cat reads stdin: it gets nothing, and the lines after it still run, as they did under sh -c
        out = t.run(f'set -e\nk={psk}\nsleep 0.5\ncat\necho "got ${{#k}}"\n', timeout=20)
        stop.set()
        self.assertEqual(out.strip(), 'got 44')
        self.assertEqual(self.received()[-1], "sh -c 'sh -s'")
        self.assertEqual(seen, [], 'neither this ssh nor the device\'s shell had the key in its command line')
        self.assertFalse([a for a in argvs if psk.encode() in a])
        with self.assertRaises(nettransport.RemoteError):
            t.run('exit 255', timeout=20)
        self.assertEqual(t.run('false; echo not reached', timeout=20).strip(), 'not reached', 'no set -e unless the script sets it')

    def test_a_command_that_hangs_times_out_without_its_line_in_the_error(self):
        psk = wg_key()
        t = self.transport(posix=True)
        with self.assertRaises(subprocess.TimeoutExpired) as caught:
            t.run(f'k={psk}; sleep 3', timeout=1)        # stopped at its time: ssh killed, and the master too when it holds the output open (remote.Deadline)
        self.assertNotIn(psk, str(caught.exception))


class ConfigLine(unittest.TestCase):
    """What ssh_config's RemoteCommand can carry as it is, and the words for what it cannot."""

    def test_percent_is_doubled_and_blanks_at_the_ends_go(self):
        self.assertEqual(nettransport.config_line('  /x comment="50%" '), '/x comment="50%%"')

    def test_quotes_that_do_not_pair_are_refused_in_words(self):
        for bad in ('/x comment="a', "/x name=it's", '/x a="b\\\\" c"'):
            with self.assertRaisesRegex(ValueError, 'do not pair', msg=bad):
                nettransport.config_line(bad)
        for ok in ('/x on-event="/y name=\\"\\""', '/x comment="it\'s"', "/x a=it\\'s"):
            nettransport.config_line(ok)

    def test_a_second_line_or_a_leading_equals_is_refused(self):
        for bad in ('/x\n/system/reset-configuration', '=x', ''):
            with self.assertRaises(ValueError, msg=bad):
                nettransport.config_line(bad)

    def test_a_line_ssh_reads_as_no_command_is_refused_in_words(self):
        # ssh_config takes RemoteCommand none, in any case, as none at all, and asks for a shell instead: the line would never be sent
        for bad in ('none', 'None', ' NONE ', '   '):
            with self.assertRaises(ValueError, msg=bad) as caught:
                nettransport.config_line(bad)
            self.assertRegex(str(caught.exception), 'none|blank')
        for ok in ('"none"', '/none', 'none x'):
            line = nettransport.config_line(ok)
            with tempfile.TemporaryDirectory() as d:
                Path(d, 'config').write_text(f'RemoteCommand {line}\n')
                parsed = subprocess.run(['ssh', '-G', '-F', f'{d}/config', 'r'], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=20).stdout
            self.assertIn(f'remotecommand {ok}\n', parsed, 'ssh takes the line as the command it sends')
        with self.assertRaises(ValueError):
            nettransport.DirectTransport(host='r', user='admin').run('none')


class InternalKind(test_secretstore.Db):
    """pm-coverage-2: a wireguard-psk is held to its peer or pair (rotate_plan refuses to rotate one), so one made on its own could
    never change. Only the two paths that give a peer or a pair its key make one; everyone else is told the kinds they may make."""

    def client(self):
        users.create(self.conn, 'admin', PW, 'admin')
        c = server.create_app(server.App(self.db), 's' * 48).test_client()
        self.assertEqual(sign_in(c, 'admin').status_code, 200)
        return c

    def test_the_web_refuses_the_kind_and_says_which_kinds_there_are(self):
        c = self.client()
        r = c.post('/api/keys/secrets', json={'name': 'grafana-db', 'kind': secretstore.WG_PSK, 'hosts': 'web'})
        self.assertEqual(r.status_code, 400, r.get_json())
        said = r.get_json()['error']
        self.assertIn('made with its peer', said)
        for k in secretstore.kinds():
            self.assertIn(k['kind'], said)
        self.assertNotIn('kind is one of password, token, hex, pin, wireguard, wireguard-psk', said)
        self.assertEqual(said.count(secretstore.WG_PSK), 0, 'the refusal never offers the kind it refuses')
        self.assertIsNone(secretstore.meta(self.conn, 'grafana-db'), 'nothing was made')
        self.assertEqual(c.post('/api/keys/secrets', json={'name': 'grafana-db', 'kind': 'wireguard', 'hosts': 'web'}).status_code, 201)

    def test_the_refusal_names_each_place_a_key_is_made_and_the_device_path_makes_one(self):
        c = self.client()
        said = c.post('/api/keys/secrets', json={'name': 'gw-psk', 'kind': secretstore.WG_PSK, 'hosts': 'gw'}).get_json()['error']
        for where in ('Toolbox, WireGuard, Add a peer', 'WinBox, New WireGuard Peer', 'storage network pair'):
            self.assertIn(where, said)
        # and the WinBox path it points to does make one, for a scanned host as for a device
        self.conn.execute("INSERT INTO hosts (hostname) VALUES ('gw')")
        r = c.post('/api/dsl/wg-psk', json={'machine': 'gw', 'iface': 'wg0', 'pubkey': PEER})
        self.assertEqual(r.status_code, 201, r.get_json())
        self.assertEqual(secretstore.meta(self.conn, r.get_json()['name'])['kind'], secretstore.WG_PSK)

    def test_a_key_that_cannot_be_rotated_names_the_way_to_a_new_one_for_its_machine(self):
        """devicesecrets#1: the rotation dry run and a value added under the key's name both refuse, and say how to get a new key:
        WinBox's New WireGuard Peer for a device, which there is no host to set it on; for a host, Add a peer or New WireGuard Peer."""
        c = self.client()
        self.conn.execute("INSERT INTO network_devices (name, platform, address, port, created_at) VALUES ('rtr', 'routeros', '10.0.0.9', 22, 1)")
        self.conn.execute("INSERT INTO hosts (hostname) VALUES ('gw')")
        said = {}
        for machine in ('rtr', 'gw'):
            r = c.post('/api/dsl/wg-psk', json={'machine': machine, 'iface': 'wg0', 'pubkey': PEER})
            self.assertEqual(r.status_code, 201, r.get_json())
            name = r.get_json()['name']
            r = c.get(f'/api/keys/secrets/{name}/rotate')
            self.assertEqual(r.status_code, 200, r.get_json())
            dry = r.get_json()['blocked'][0]
            r = c.post('/api/keys/secrets', json={'name': name, 'value': 'x' * 44})
            self.assertEqual(r.status_code, 400, r.get_json())
            self.assertEqual(r.get_json()['error'], dry, 'the same words for the same key')
            self.assertEqual(secretstore.meta(self.conn, name)['kind'], secretstore.WG_PSK, 'nothing replaced it')
            said[machine] = dry
        self.assertIn('WinBox (Interfaces, WireGuard, New WireGuard Peer', said['rtr'])
        self.assertIn('apply the change to the device', said['rtr'])
        for words in ('Toolbox', 'on the host'):
            self.assertNotIn(words, said['rtr'], 'a device has no host and no Toolbox')
        for words in ('Toolbox, WireGuard, Add a peer', 'WinBox, New WireGuard Peer', 'sets it on the host'):
            self.assertIn(words, said['gw'])

    def test_an_unknown_kind_lists_only_the_kinds_a_person_may_make(self):
        with self.assertRaises(secretstore.SecretError) as caught:
            secretstore.make(self.v, self.conn, 'x', 'ssh')
        self.assertNotIn(secretstore.WG_PSK, str(caught.exception))
        self.assertIn('wireguard', str(caught.exception))
        with self.assertRaises(secretstore.SecretError) as caught:
            secretstore.length_of('ssh', None)
        self.assertNotIn(secretstore.WG_PSK, str(caught.exception))

    def test_only_an_internal_caller_makes_one(self):
        with self.assertRaises(secretstore.SecretError):
            secretstore.make(self.v, self.conn, 'k', secretstore.WG_PSK)
        row, value = secretstore.make(self.v, self.conn, 'k', secretstore.WG_PSK, internal=True)
        self.assertEqual((row['kind'], len(base64.b64decode(value))), (secretstore.WG_PSK, 32))

    def test_a_toolbox_peer_still_gets_its_key(self):
        peer = 'B' * 43 + '='
        got, old = tbadapters._make_peer_psk(self.conn, 'web', {'iface': 'wg0', 'pubkey': peer}, lambda: vault.Vault(self.db, self.conn).unlock())
        self.assertEqual(old, [])
        self.assertEqual(secretstore.meta(self.conn, got['name'])['kind'], secretstore.WG_PSK)
        self.assertEqual(len(base64.b64decode(got['value'])), 32)

    def test_a_pair_on_the_storageforge_network_still_gets_its_key(self):
        pair = sfnetwork.sfnet.pair_key('web', 'nas')
        with mock.patch.object(sfnetwork.sfnet, 'pairs', return_value={pair}):
            done = sfnetwork._ensure_psk(self.conn, {'members': []}, 'gabe', lambda: vault.Vault(self.db, self.conn).unlock())
        self.assertEqual(done, [pair])
        name = sfnetwork._psk_state(self.conn)['pairs'][pair]['secret']
        self.assertEqual(secretstore.meta(self.conn, name)['kind'], secretstore.WG_PSK)


if __name__ == '__main__':
    unittest.main()
