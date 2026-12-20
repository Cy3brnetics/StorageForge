"""Lockdown, enforce and the UI lock, for real in Docker (docs/superpowers/specs/2026-12-12-ring-relay-lockdown-design.md, phase 7).

LockdownInDocker: a controller container (ctl) and a host (nas) joined by the kernel's WireGuard on sf0, a LAN client (x) and a
break-glass machine (bg) on the same Docker network. nas runs sshd and a TLS panel on 8006 (pveproxy by name), storageforge-fwrules as
the plan installs it, and stand-ins for systemd-run and systemctl that run the rollback for real after its minutes (a test minute is
MINUTE seconds). The mgmt-lockdown step runs over SSH from ctl over sf0, as a plan's step does; the confirm is
lockdown.confirm_sequence with its run, probe and LAN connect done from ctl (SSH over sf0, a new connection and a TLS handshake over
sf0, a connection from ctl's LAN address). The scenarios:

  1. enforce with a good confirm: a new LAN SSH times out, SSH and the 8006 panel over sf0 work, an SSH session x opened over the LAN
     before keeps going, and the exposure check (the host's own network and infrastructure readings, run in nas) rates both vpn;
  2. sf0 broken before the confirm: nothing is confirmed, and the timer takes the enforce back;
  3. a table that does not drop (an accept put ahead of its drop): the negative test connects, the plan fails and it is taken back;
  4. the container restarted inside the window: boot takes the enforce back;
  5. the lifeline at 1 minute: with sf0 dead, SSH opens from ctl's LAN address and the break-glass address only, and the next reading
     is a critical finding;
  6. lock-off at the console: the LAN answers again, and the next reading says the host was unlocked locally (critical);
  7. the off plan (lockdown.off_plan's step, confirmed over sf0) gives the LAN its SSH back.

UiLockInDocker: the controller's link (sfcontroller.LINK, as root with NET_ADMIN) in a container of its own (ui) with a listener on
the UI's port, an operator device (op) that reaches it over WireGuard, and x on the LAN. lockdown.ui_start writes the want file the
link reads; the link loads table inet storageforge_ui; op reaches the port over sf0 and x does not; without the confirm the link
takes the table away at the deadline by itself and x reaches the port again; confirmed from op's address once the link saw it there,
the table outlives its deadline, and ui_off takes it away. The link killed outright (SIGKILL) inside the window takes nothing away, and
the kernel ends the lock at its deadline all the same: x reaches the port again with no link running, and the link started again takes
the inert table away. Where Docker's userland proxy (a docker-proxy process, as Docker starts one) holds the UI's port and no DNAT rule
forwards it, the lock is refused with that reason; with a DNAT rule for the port it is offered again.

What it does not cover, and why: there is no systemd in a container, so the rollback timers are the stand-ins above (they do run the
revert), and the lifeline is run by hand where its timer would run it; the plans are not saved or deployed through changes.py (their
steps and the confirm sequence are run as changes.py runs them); the UI lock's routes and their step-up are covered by
test_lockdown_ui, and the stock Docker stack (whose proxy publishes the UI from a namespace of its own, so the lock is not offered
there) is not built. The docker-proxy here is a stand-in with Docker's arguments, not Docker's own: the real one, and a link run on a
Docker host with the port published both ways, were run by hand on a VM (CHANGELOG, 7B).

    STORAGEFORGE_TEST_LOCKDOWN_DOCKER=1 python -m unittest test_lockdown_docker

Needs Docker, the kernel's WireGuard module, and alpine:3 here (no image is pulled). It builds lock-p7-node:1 with apk, runs
containers named lock-p7-* on the network lock-p7-lan (10.231.77.0/24) and removes all of them by name afterwards, the image too. About
four and a half minutes. STORAGEFORGE_TEST_LOCKDOWN_PREFIX (lock-p7) and STORAGEFORGE_TEST_LOCKDOWN_OCTET (77) name and place them
otherwise, so that two runs on one Docker host do not take each other's containers.
"""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import inspect
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from storageforge_index import (changes, exposure, inframeasure, lockdown, netfacts, sfcontroller, sfnet, sfnetdevices, sfnetwork,
                                steps_infra, steps_lockdown)

import dbfactory
import test_lockdown as tl

ON = os.environ.get('STORAGEFORGE_TEST_LOCKDOWN_DOCKER') == '1'
PREFIX = os.environ.get('STORAGEFORGE_TEST_LOCKDOWN_PREFIX') or 'lock-p7'
OCTET = int(os.environ.get('STORAGEFORGE_TEST_LOCKDOWN_OCTET') or 77)
IMAGE = f'{PREFIX}-node:1'
BASE = 'alpine:3'
PACKAGES = 'bash coreutils iproute2 iputils nftables wireguard-tools-wg openssh python3 openssl procps'
NET, SUBNET = f'{PREFIX}-lan', f'10.231.{OCTET}.0/24'
IP = {n: f'10.231.{OCTET}.{i}' for n, i in (('ctl', 10), ('nas', 20), ('x', 30), ('bg', 40), ('ui', 50), ('op', 60))}
WG = {'ctl': '10.203.0.1', 'nas': '10.203.0.2', 'ui': '10.203.0.1', 'op': '10.203.15.193'}
OPS = ['10.203.15.193', '10.203.15.194']
PORT = 51903
MINUTE = 6                      # seconds in a test minute, for the rollback timers
FW = '/usr/local/sbin/storageforge-fwrules'
SSH = 'ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR'

# systemd-run and systemctl, as far as storageforge-fwrules uses them: a timer is a background sleep of its minutes (MINUTE seconds
# each, from /etc/sf-test-minute) that then runs its command; list-timers lists those alive; stop ends one. A restart of the container
# ends them all, as a reboot ends a transient timer.
SYSTEMD_RUN = r'''#!/bin/bash
echo "systemd-run $*" >>/var/log/stubs.log
unit= mins=1
while (($#)); do
  case $1 in --unit=*) unit=${1#--unit=} ;; --on-active=*) mins=${1#--on-active=}; mins=${mins%min} ;; --*) ;; *) break ;; esac
  shift
done
m=$(cat /etc/sf-test-minute 2>/dev/null || echo 60)
mkdir -p /run/stub
( sleep $((mins * m)); rm -f "/run/stub/$unit.pid"; echo "timer $unit fired" >>/var/log/stubs.log; "$@" >>/var/log/stubs.log 2>&1 ) </dev/null >/dev/null 2>&1 &
echo $! >"/run/stub/$unit.pid"
'''
SYSTEMCTL = r'''#!/bin/bash
echo "systemctl $*" >>/var/log/stubs.log
case $1 in
  list-timers) for f in /run/stub/*.pid; do [ -e "$f" ] || continue; p=$(cat "$f"); kill -0 "$p" 2>/dev/null && { b=${f##*/}; echo "- - - - ${b%.pid}.timer"; }; done ;;
  stop) u=${2%.timer}; f=/run/stub/$u.pid
        if [ -e "$f" ]; then p=$(cat "$f"); pkill -P "$p" 2>/dev/null; kill "$p" 2>/dev/null; rm -f "$f"; fi ;;
esac
exit 0
'''
# a panel on 8006 that does TLS, named pveproxy so the lockdown and the exposure check take it for Proxmox's
PANEL = r'''
import socket, ssl, threading
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/srv/panel.crt', '/srv/panel.key')
def serve(c):
    try:
        with ctx.wrap_socket(c, server_side=True) as t:
            t.settimeout(5)
            t.recv(10)
    except OSError:
        pass
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0', 8006)); s.listen(50)
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
'''
# a TCP listener standing for the web UI's front on 8443, and another port beside it
LISTEN = r'''
import socket, sys, threading
def serve(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0', port)); s.listen(50)
    while True:
        c, _ = s.accept(); c.close()
ports = [int(p) for p in sys.argv[1:]]
for p in ports[1:]:
    threading.Thread(target=serve, args=(p,), daemon=True).start()
serve(ports[0])
'''
# what the controller runs for the confirm's probe and negative test, as lockdown has them
CONNECT = ('import socket, ssl, sys\nLAN_TIMEOUT = 5.0\n' + inspect.getsource(lockdown._lan_connects) + inspect.getsource(lockdown._answers)
           + 'if sys.argv[1] == "lan":\n    print(_lan_connects(sys.argv[2], int(sys.argv[3]), sys.argv[4] or None, float(sys.argv[5])))\n'
           'else:\n    try:\n        _answers(sys.argv[2], int(sys.argv[3]), sys.argv[4] == "1")\n        print("ok")\n'
           '    except OSError as exc:\n        print("error: %s" % exc)\n')
SFNET = ('table inet storageforge_sfnet {\n  chain input {\n    type filter hook input priority -140; policy accept;\n'
         '    iifname "sf0" tcp dport { 22, 8006 } counter accept comment "sfnet-self-admin"\n  }\n}\n')
BOOT = '#!/bin/bash\nrm -rf /run/stub\n[ -x /usr/local/sbin/storageforge-fwrules ] && /usr/local/sbin/storageforge-fwrules boot\n[ -x /node-up ] && /node-up\necho booted\n'
ENTRY = ['/bin/bash', '-c', '[ -x /boot.sh ] && /boot.sh >>/var/log/boot.log 2>&1; exec sleep infinity']


def name(node: str) -> str:
    return f'{PREFIX}-{node}'


def docker(*args, check=True, timeout=180, input=None) -> subprocess.CompletedProcess:
    p = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout, input=input)
    if check and p.returncode:
        raise AssertionError(f'docker {" ".join(args[:4])}: {p.stdout}{p.stderr}')
    return p


def sh(node: str, script: str, check=True, input=None, timeout=180) -> subprocess.CompletedProcess:
    return docker('exec', '-i', name(node), '/bin/bash', '-c', script, check=check, input=input, timeout=timeout)


def put(node: str, path: str, text: str, mode: str = '0644') -> None:
    sh(node, f'mkdir -p "$(dirname {path})" && cat >{path} && chmod {mode} {path}', input=text)


def ready() -> str | None:
    if not ON:
        return 'set STORAGEFORGE_TEST_LOCKDOWN_DOCKER=1 to run it'
    if not shutil.which('docker'):
        return 'needs docker'
    if not os.path.exists('/sys/module/wireguard'):
        return 'needs the kernel\'s WireGuard module'
    return None


def image() -> None:
    _BUILT.append(1)
    if subprocess.run(['docker', 'image', 'inspect', IMAGE], capture_output=True, timeout=60).returncode == 0:
        return
    if subprocess.run(['docker', 'image', 'inspect', BASE], capture_output=True, timeout=60).returncode:
        raise unittest.SkipTest(f'neither {IMAGE} nor {BASE} is here, and this test pulls no image')
    docker('build', '-q', '-t', IMAGE, '-', input=f'FROM {BASE}\nRUN apk add --no-cache {PACKAGES}\n', timeout=600)


_USERS = set()
_BUILT = []


def start(nodes) -> None:
    """The network once, then each node: NET_ADMIN and NET_RAW beside Docker's default capabilities, and the boot script run at each
    start of the container (a restart is the host's reboot)."""
    if docker('network', 'inspect', NET, check=False).returncode:
        docker('network', 'create', '--subnet', SUBNET, NET)
    for n in nodes:
        subprocess.run(['docker', 'rm', '-f', name(n)], capture_output=True, timeout=60)
        docker('run', '-d', '--name', name(n), '--hostname', n, '--network', NET, '--ip', IP[n], '--cap-add', 'NET_ADMIN', '--cap-add', 'NET_RAW',
               '--entrypoint', ENTRY[0], IMAGE, *ENTRY[1:])
        _USERS.add(n)


def remove(nodes) -> None:
    for n in nodes:
        subprocess.run(['docker', 'rm', '-f', name(n)], capture_output=True, timeout=60)
        _USERS.discard(n)


def tearDownModule():
    """The network and the image, once both classes are done (each class removes its own containers)."""
    if _BUILT:
        for n in ('ctl', 'nas', 'x', 'bg', 'ui', 'op'):
            subprocess.run(['docker', 'rm', '-f', name(n)], capture_output=True, timeout=60)
        subprocess.run(['docker', 'network', 'rm', NET], capture_output=True, timeout=60)
        subprocess.run(['docker', 'rmi', '-f', IMAGE], capture_output=True, timeout=120)


def keys(node: str) -> str:
    sh(node, 'umask 077; mkdir -p /root/.wg; [ -s /root/.wg/key ] || wg genkey >/root/.wg/key')
    return sh(node, 'wg pubkey </root/.wg/key').stdout.strip()


def connect(node: str, address: str, port: int, source: str = '', timeout: float = 3.0) -> str:
    """A new TCP connection from node, as lockdown._lan_connects makes it: connected, timeout or inconclusive."""
    return sh(node, f'python3 /srv/connect.py lan {address} {port} "{source}" {timeout}').stdout.strip()


def wait_for(what, timeout: float, every: float = 1.0):
    end = time.time() + timeout
    while True:
        got = what()
        if got or time.time() > end:
            return got
        time.sleep(every)


@unittest.skipIf(ready(), ready() or '')
class LockdownInDocker(tl.Base):
    NODES = ('ctl', 'nas', 'x', 'bg')

    @classmethod
    def setUpClass(cls):
        image()
        start(cls.NODES)
        cls.addClassCleanup(remove, cls.NODES)
        for n in cls.NODES:
            put(n, '/srv/connect.py', CONNECT)
        cls.pub = {n: keys(n) for n in ('ctl', 'nas')}
        # nas: storageforge-fwrules, the stand-ins, sshd and the panel, all brought up again by its boot
        put('nas', FW, steps_infra.FWRULES, '0755')
        put('nas', '/usr/local/bin/systemd-run', SYSTEMD_RUN, '0755')
        put('nas', '/usr/local/bin/systemctl', SYSTEMCTL, '0755')
        put('nas', '/etc/sf-test-minute', f'{MINUTE}\n')
        sh('nas', 'mkdir -p /run/systemd/system')         # where the step looks for systemd: the stand-ins above answer for it
        put('nas', '/srv/panel.py', PANEL)
        put('nas', '/srv/sfnet.nft', SFNET)
        sh('nas', 'cd /srv && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=nas -days 2 '
                  '-keyout panel.key -out panel.crt >/dev/null 2>&1 && ln -sf python3 /usr/bin/pveproxy')
        sh('nas', 'ssh-keygen -A >/dev/null; echo "root:$(head -c 18 /dev/urandom | base64)" | chpasswd >/dev/null 2>&1; mkdir -p /root/.ssh; '
                  'printf "PermitRootLogin prohibit-password\\nUseDNS no\\n" >/etc/ssh/sshd_config.d/lock.conf')
        for n in ('ctl', 'x', 'bg'):
            sh(n, 'mkdir -p /root/.ssh && ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_ed25519')
            sh('nas', 'cat >>/root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys', input=sh(n, 'cat /root/.ssh/id_ed25519.pub').stdout)
        up = {n: (f'#!/bin/bash\nip link del sf0 2>/dev/null\nip link add sf0 type wireguard\n'
                  f'wg set sf0 private-key /root/.wg/key listen-port {PORT} peer {cls.pub[o]} endpoint {IP[o]}:{PORT} allowed-ips {WG[o]}/32 persistent-keepalive 5\n'
                  f'ip addr add {WG[n]}/20 dev sf0\nip link set sf0 up\n')
              for n, o in (('ctl', 'nas'), ('nas', 'ctl'))}
        up['nas'] += 'pgrep -x sshd >/dev/null || /usr/sbin/sshd\npgrep -f /srv/panel.py >/dev/null || { nohup pveproxy /srv/panel.py >/dev/null 2>&1 & }\n'
        for n in ('ctl', 'nas'):
            put(n, '/node-up', up[n], '0755')
            put(n, '/boot.sh', BOOT, '0755')
            sh(n, '/node-up')
        assert wait_for(lambda: sh('ctl', f'ping -c 1 -W 1 {WG["nas"]}', check=False).returncode == 0, 20), 'sf0 between ctl and nas'

    def setUp(self):
        super().setUp()
        # the database: nas at its address on the Docker LAN, reached over sf0 at 10.203.0.2, the controller's LAN address ctl's
        self.conn.execute("UPDATE hosts SET ip_address = :a, ssh_host = :a WHERE hostname = 'nas'", {'a': IP['nas']})
        self.route['nas'] = WG['nas']
        p = mock.patch('storageforge_index.security.controller_ips', lambda conn, host: [IP['ctl']])
        p.start()
        self.addCleanup(p.stop)
        # nas as a plan finds it: no lockdown, no timer, the storage network rules loaded with their admin rule; sf0 up both ends
        sh('nas', 'for f in /run/stub/*.pid; do [ -e "$f" ] && { pkill -P "$(cat $f)"; kill "$(cat $f)"; rm -f "$f"; }; done; '
                  'nft delete table inet storageforge_lockdown 2>/dev/null; nft delete table inet storageforge_sfnet 2>/dev/null; '
                  'rm -rf /etc/storageforge /var/lib/storageforge /etc/systemd/system/storageforge-lifeline.* /usr/local/sbin/storageforge-lifeline; '
                  f': >/var/log/stubs.log; {FW} sfnet-set /srv/sfnet.nft s1 >/dev/null; true')
        for n in ('ctl', 'nas'):
            sh(n, 'ip link show sf0 >/dev/null 2>&1 && ip link show sf0 | grep -q UP || /node-up')
        sh('x', 'pkill ssh; rm -f /tmp/session.log; true')
        self.assertTrue(wait_for(lambda: self.over_sf0('true').returncode == 0, 20), 'SSH over sf0 before the test')

    # ── as the controller does it ──

    def over_sf0(self, script: str, timeout: int = 60) -> subprocess.CompletedProcess:
        return sh('ctl', f'{SSH} root@{WG["nas"]} bash -s', check=False, input=script, timeout=timeout)

    def run_script(self, script: str, ref: str) -> dict:
        """deploy.run(require_sfnet=True), for the confirm: the script over SSH to nas's storage network address, nothing else."""
        r = self.over_sf0(script)
        return {'status': 'ok' if r.returncode == 0 else 'error', 'output': r.stdout + r.stderr}

    def probe(self, address, port, tls):
        got = sh('ctl', f'python3 /srv/connect.py probe {address} {port} {1 if tls else 0}').stdout.strip()
        if got != 'ok':
            raise OSError(got)

    def lan_connect(self, address, port, source, timeout):
        return connect('ctl', address, port, source or '', timeout)

    def confirm(self, mode: str = 'enforce') -> dict:
        self.recorded = []
        return lockdown.confirm_sequence(self.db, 'nas', mode, '22,8006', name='Lockdown enforce', actor='gabe', run=self.run_script,
                                         probe=self.probe, lan_connect=self.lan_connect, record=lambda lines, ok: self.recorded.append((list(lines), ok)))

    def step(self, mode: str = 'enforce', roll: int = 10, params: dict | None = None, lifeline=None) -> str:
        """The mgmt-lockdown step as a plan runs it: its bash and arguments, over SSH from ctl to nas over sf0."""
        p = params or {'mode': mode, 'iface': 'sf0', 'ports': '22,8006', 'exempt': '', 'rollback': str(roll), 'sshport': '22', 'lifeline_from': ''}
        words = steps_lockdown._args(None, {'host': 'nas', 'params': p})
        if lifeline:
            words[4:8] = lifeline
        body = changes.bash_fn(steps_infra.BASH, 'fw_need_nft') + steps_lockdown.BASH
        harness = ('set -u\nok() { echo "ok: $*"; }; conflict() { echo "conflict: $*"; PROBLEMS=$((PROBLEMS + 1)); }; info() { echo "info: $*"; }\n'
                   'act() { echo "doing: $*"; }\nmissing() { echo "missing: $*"; }\npkg_add() { return 1; }\nPROBLEMS=0 APPLY=1\n'
                   f'fw_tool() {{ FW={FW}; }}\n')
        words = [p['mode'], str(p.get('rollback') or roll), p.get('iface') or 'sf0'] + words
        r = self.over_sf0(harness + body + '\nt_mgmt_lockdown ' + ' '.join(f"'{w}'" for w in words) + '\nexit $((PROBLEMS > 0))\n')
        return r.stdout + r.stderr

    def table(self) -> str:
        return sh('nas', 'nft list table inet storageforge_lockdown 2>/dev/null || true').stdout

    def lan_ssh(self, node: str = 'x') -> str:
        """A new SSH connection to nas's LAN address: 'ok', or what stopped it."""
        r = sh(node, f'{SSH} root@{IP["nas"]} echo ok', check=False, timeout=30)
        return r.stdout.strip() or ('timeout' if 'timed out' in r.stderr else r.stderr.strip()[-80:])

    def reading(self) -> tuple[dict, dict]:
        """nas's own infrastructure and network readings, run in it as the controller runs them, parsed by the controller's code."""
        infra = inframeasure.parse(sh('nas', 'bash -s', input=inframeasure.script(), timeout=120).stdout)
        net = netfacts.parse(sh('nas', 'bash -s', input=netfacts.SCRIPT, timeout=120).stdout)
        return infra, net

    def enforced(self, roll: int = 10, lifeline=None) -> str:
        out = self.step('enforce', roll, lifeline=lifeline)
        self.assertNotIn('conflict', out)
        self.assertIn('LOCK-ROLLBACK armed', out)
        self.assertRegex(self.table(), r'drop comment "mgmt-lockdown"')
        return out

    def done(self, out: str) -> None:
        """What changes.py does once the sequence confirmed the step: the mode the step said is the host's (enforce sets
        require_sfnet, absent clears it)."""
        changes.EXTRA['mgmt-lockdown']['on_confirmed'](self.db, 'nas', [], out)

    # ── the scenarios ──

    def test_1_enforce_with_a_good_confirm(self):
        self.assertEqual((self.lan_ssh(), connect('x', IP['nas'], 8006)), ('ok', 'connected'), 'before: the LAN reaches both')
        docker('exec', '-d', name('x'), '/bin/bash', '-c', f'{SSH} root@{IP["nas"]} "while :; do echo tick; sleep 1; done" >/tmp/session.log 2>&1')
        self.assertTrue(wait_for(lambda: 'tick' in sh('x', 'cat /tmp/session.log', check=False).stdout, 15), 'the LAN session is open')
        self.enforced()
        got = self.confirm()
        self.assertEqual((got['confirmed'], got['failed']), (True, False), got['lines'])
        self.assertIn('timed out within 5 s, as it should', ' '.join(got['lines']))
        self.assertEqual(sh('nas', 'ls /etc/storageforge/firewall/').stdout.count('pending.sf-lock-rollback'), 0, 'confirmed: no timer left')
        self.assertEqual(self.lan_ssh(), 'timeout', 'a new SSH over the LAN is dropped')
        self.assertEqual(connect('x', IP['nas'], 8006), 'timeout')
        self.assertEqual(self.over_sf0('echo ok').stdout.strip(), 'ok', 'SSH over sf0')
        self.probe(WG['nas'], 8006, True)                # the panel over sf0, with its TLS handshake
        seen = len(sh('x', 'cat /tmp/session.log').stdout.split())
        time.sleep(3)
        self.assertGreater(len(sh('x', 'cat /tmp/session.log').stdout.split()), seen + 1, 'the session opened before the enforce goes on')
        # the exposure check, from what nas itself reports
        infra, net = self.reading()
        report = exposure.host_report(net, infra, [], 'nas')
        levels = {i['port']: i['level'] for i in report['items'] if i['proto'] == 'tcp' and i['port'] in (22, 8006)}
        self.assertEqual(levels, {22: 'vpn', 8006: 'vpn'}, report['items'])
        self.assertEqual(lockdown.verify(self.conn, 'nas', infra, report)['ok'], True)
        sh('x', 'pkill ssh; true')

    def test_2_sf0_broken_before_the_confirm_the_timer_reverts(self):
        self.enforced(roll=2)
        sh('ctl', 'ip link set sf0 down')
        try:
            got = self.confirm()
        finally:
            sh('ctl', '/node-up')
        self.assertEqual((got['confirmed'], got['failed']), (False, False))
        self.assertEqual(got['text'], lockdown.NOT_REACHED.format(host='nas'))
        self.assertRegex(self.table(), r'drop comment "mgmt-lockdown"', 'still armed: the timer has it')
        self.assertTrue(wait_for(lambda: self.table() == '', 2 * MINUTE + 20), 'the timer took it back')
        self.assertIn('timer sf-lock-rollback fired', sh('nas', 'cat /var/log/stubs.log').stdout)
        self.assertEqual(self.lan_ssh(), 'ok')

    def test_3_a_table_that_does_not_drop_fails_the_negative_test(self):
        self.enforced()
        sh('nas', 'nft insert rule inet storageforge_lockdown input tcp dport 22 accept')
        got = self.confirm()
        self.assertEqual((got['confirmed'], got['failed']), (False, True), got['lines'])
        self.assertIn('still answers SSH at its LAN address', got['text'])
        self.assertIn('It was taken back over the private network', got['text'])
        self.assertEqual(self.table(), '')
        self.assertEqual(self.lan_ssh(), 'ok')

    def test_4_a_restart_inside_the_window_takes_it_back(self):
        self.enforced()
        docker('restart', '-t', '1', name('nas'))
        self.assertTrue(wait_for(lambda: sh('nas', 'grep -c booted /var/log/boot.log', check=False).stdout.strip() not in ('', '0'), 30))
        self.assertIn('FW-ROLLBACK reverted', sh('nas', 'cat /var/log/boot.log').stdout)
        self.assertEqual(self.table(), '')
        self.assertIn('storageforge_sfnet', sh('nas', 'nft list tables').stdout, 'the storage network rules stay')
        self.assertTrue(wait_for(lambda: self.lan_ssh() == 'ok', 20))
        sh('nas', ': >/var/log/boot.log')

    def test_5_the_lifeline_opens_ssh_to_the_controller_and_break_glass_only(self):
        sources = f'{IP["ctl"]},{IP["bg"]}'
        conf = f'iface sf0\ncontroller {self.pub["ctl"]} {WG["ctl"]}\nminutes 1\nclose 10\nfresh 180\n'
        life = [steps_lockdown._b64(x) for x in (steps_lockdown.LIFELINE_PROGRAM, conf, steps_lockdown.LIFELINE_UNIT, steps_lockdown.LIFELINE_TIMER)]
        p = {'mode': 'enforce', 'iface': 'sf0', 'ports': '22,8006', 'exempt': '', 'rollback': '10', 'sshport': '22', 'lifeline_from': sources}
        out = self.step(params=p, lifeline=life)
        self.assertNotIn('conflict', out)
        self.assertIn('the lifeline checks every minute', out)
        self.assertEqual(self.confirm()['confirmed'], True)
        self.done(out)
        lockdown.note_event(self.conn, 'nas', 'verify', None)
        self.assertEqual(sh('nas', 'storageforge-lifeline run 2>&1').stdout.strip(), '', 'the pair works: nothing to do')
        sh('ctl', 'ip link set sf0 down')          # sf0 dead (no relay carries this pair)
        try:
            # its timer runs it every minute; here every 5 s, until the minute without a handshake is up
            opened = wait_for(lambda: 'LIFELINE open no-handshake' in sh('nas', 'storageforge-lifeline run 2>&1').stdout, 200, every=5)
            self.assertTrue(opened, 'the lifeline opened')
            got = {'ctl ssh': self.lan_ssh('ctl'), 'break-glass ssh': self.lan_ssh('bg'), 'other ssh': self.lan_ssh('x'),
                   'ctl panel': connect('ctl', IP['nas'], 8006, IP['ctl'])}
            self.assertEqual(got, {'ctl ssh': 'ok', 'break-glass ssh': 'ok', 'other ssh': 'timeout', 'ctl panel': 'timeout'})
            infra, _net = self.reading()
            self.assertEqual(infra['lockdown']['lifeline']['open']['reason'], 'no-handshake')
            hs = int(sh('nas', 'wg show sf0 latest-handshakes').stdout.split()[1])
            self.assertGreaterEqual(infra['lockdown']['lifeline']['open']['opened_at'] - hs, 60, 'a minute without a handshake, not less')
            with mock.patch('storageforge_index.exposure.host_report', lambda *a, **k: {'read': False}), \
                    mock.patch('storageforge_index.netfacts.reading', lambda conn, host: {}), \
                    mock.patch('storageforge_index.workloads.containers_of', lambda conn, host: []):
                self.assertIn('lifeline-opened', lockdown.heard(self.db, self.conn, 'nas', infra))
            self.conn.execute("INSERT INTO security_measurements (host, kind, measured_at, via, data_json) VALUES ('nas', 'infra', :t, 'controller', :d)",
                              {'t': int(time.time()), 'd': json.dumps(infra)})
            self.assertEqual(lockdown.problems(self.conn)['lockdown-lifeline:nas'][4], 'crit')
        finally:
            sh('ctl', '/node-up')
        self.assertTrue(wait_for(lambda: self.over_sf0('true').returncode == 0, 20))

    def test_6_lock_off_at_the_console(self):
        out = self.enforced()
        self.assertEqual(self.confirm()['confirmed'], True)
        self.done(out)
        lockdown.note_event(self.conn, 'nas', 'verify', None)
        self.assertEqual(self.lan_ssh(), 'timeout')
        self.assertIn('LOCKDOWN off', sh('nas', f'{FW} lock-off').stdout)      # at the console (docker exec is the console here)
        self.assertEqual(self.table(), '')
        self.assertEqual(self.lan_ssh(), 'ok')
        infra, _net = self.reading()
        self.assertTrue(infra['fwrules']['local_off'])
        with mock.patch('storageforge_index.exposure.host_report', lambda *a, **k: {'read': False}), \
                mock.patch('storageforge_index.netfacts.reading', lambda conn, host: {}), \
                mock.patch('storageforge_index.workloads.containers_of', lambda conn, host: []):
            self.assertIn('local-off', lockdown.heard(self.db, self.conn, 'nas', infra))
        found = {f['key']: f for f in lockdown.host_findings(self.conn, 'nas', reading=infra)}
        self.assertEqual(found['lockdown-local-off:nas']['level'], 'crit')
        self.assertIn('nas', lockdown.locked_hosts(self.conn), 'kept to the private network until an off plan')

    def test_7_the_off_plan_gives_the_lan_its_ssh_back(self):
        out = self.enforced()
        self.assertEqual(self.confirm()['confirmed'], True)
        self.done(out)
        self.assertEqual(self.conn.scalar("SELECT require_sfnet FROM hosts WHERE hostname = 'nas'"), 1)
        self.assertEqual(self.lan_ssh(), 'timeout')
        made = lockdown.off_plan(self.conn, ['nas'], 10, actor='gabe', reach=lambda conn, h: WG['nas'])
        tasks = [t for t in changes.get_plan(self.conn, made['plan_id'])['tasks'] if t['host'] == 'nas' and t['type'] == 'mgmt-lockdown']
        self.assertEqual([t['params']['mode'] for t in tasks], ['absent'])
        self.assertEqual(lockdown.confirm_kind(self.conn, 'nas', tasks), 'absent')
        out = self.step(params=tasks[0]['params'])
        self.assertNotIn('conflict', out)
        self.assertIn('LOCK-ROLLBACK armed', out)
        self.assertEqual(self.table(), '')
        got = self.confirm('absent')
        self.assertEqual(got['confirmed'], True, got['lines'])
        self.done(out)
        self.assertEqual(self.conn.scalar("SELECT require_sfnet FROM hosts WHERE hostname = 'nas'"), 0)
        self.assertEqual(self.lan_ssh(), 'ok')
        self.assertEqual(connect('x', IP['nas'], 8006), 'connected')
        self.assertNotIn('pending.sf-lock-rollback', sh('nas', 'ls /etc/storageforge/firewall/').stdout)


@unittest.skipIf(ready(), ready() or '')
class UiLockInDocker(unittest.TestCase):
    NODES = ('ui', 'op', 'x')

    @classmethod
    def setUpClass(cls):
        image()
        start(cls.NODES)
        cls.addClassCleanup(remove, cls.NODES)
        for n in cls.NODES:
            put(n, '/srv/connect.py', CONNECT)
        put('ui', '/usr/local/sbin/storageforge-sfnet-link', sfcontroller.LINK, '0755')
        put('ui', '/srv/listen.py', LISTEN)
        docker('exec', '-d', name('ui'), 'python3', '/srv/listen.py', '8443', '9000')
        cls.op_pub = keys('op')
        cls.want = ('v\t1\n' f'i\tsf0\t{WG["ui"]}/20\t{PORT}\n' f'p\t{cls.op_pub}\t{OPS[0]}/32\t-\t-\n')
        sh('ui', 'mkdir -p /run/storageforge-sfnet/want /run/storageforge-sfnet/state && cat >/run/storageforge-sfnet/want/sf0.want', input=cls.want)
        cls.link_up()
        assert wait_for(lambda: sh('ui', 'wg show sf0 public-key', check=False).stdout.strip(), 20), sh('ui', 'cat /var/log/link.log', check=False).stdout
        cls.ui_pub = sh('ui', 'wg show sf0 public-key').stdout.strip()
        sh('op', f'ip link add sf0 type wireguard && wg set sf0 private-key /root/.wg/key peer {cls.ui_pub} endpoint {IP["ui"]}:{PORT} '
                 f'allowed-ips {WG["ui"]}/32 persistent-keepalive 5 && ip addr add {OPS[0]}/32 dev sf0 && ip link set sf0 up && ip route add {WG["ui"]}/32 dev sf0')
        assert wait_for(lambda: connect('op', WG['ui'], 8443) == 'connected', 20), 'op reaches the UI over sf0'

    @staticmethod
    def link_up() -> None:
        if sh('ui', 'pgrep -f "[s]torageforge-sfnet-link run" >/dev/null', check=False).returncode:
            docker('exec', '-d', name('ui'), '/bin/bash', '-c', 'SF_WG_EVERY=1 storageforge-sfnet-link run >>/var/log/link.log 2>&1')

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, f'{self.tmp}/t.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        (self.tmp / 'link').mkdir()
        env = mock.patch.dict(os.environ, {sfcontroller.WANT_ENV: str(self.tmp / 'link'), sfcontroller.STATE_ENV: str(self.tmp / 'link'),
                                           'STORAGEFORGE_HTTPS_PORT': '8443'})
        env.start()
        self.addCleanup(env.stop)
        me = {'host': sfcontroller.NAME, 'address': WG['ui'], 'public_key': self.ui_pub, 'next_public_key': None, 'endpoint': None, 'hub': True,
              'state': 'active', 'rotation': None}
        self.net = {'range': '10.203.0.0/20', 'port': PORT, 'topology': 'mesh', 'controller': sfcontroller.NAME, 'members': [me],
                    'devices': [{'id': 1, 'name': 'laptop', 'public_key': self.op_pub, 'address_a': OPS[0], 'address_b': OPS[1],
                                 'hub_a': sfcontroller.NAME, 'hub_b': sfcontroller.NAME, 'revoked': None, 'suspended': None}]}
        peers = [{'host': 'op', 'public_key': self.op_pub, 'allowed': [f'{OPS[0]}/32'], 'endpoint': None, 'keepalive': None}]
        for p in (mock.patch.object(sfnetwork, 'load', lambda conn: self.net),
                  mock.patch.object(sfnetdevices, 'fresh_handshake', lambda conn, now=None: True),
                  mock.patch.object(sfnetwork, '_controller_want', lambda network, readings, psk=None, ui=None: sfcontroller.want(network, me, peers, ui=ui))):
            p.start()
            self.addCleanup(p.stop)
        self.push(sfcontroller.want(self.net, me, peers))
        self.assertTrue(wait_for(lambda: self.report()['ui'] == {'seq': None, 'state': 'off', 'seen': [], 'dropped': 0}, 15), self.report())

    def tearDown(self):
        sh('ui', 'cat >/run/storageforge-sfnet/want/sf0.want', input=self.want)
        self.link_up()

    def push(self, text: str | None = None) -> None:
        """The want file the controller wrote, where the link reads it (the shared volume of the Docker stack)."""
        if text is not None:
            sfcontroller.write(text)
        sh('ui', 'cat >/run/storageforge-sfnet/want/sf0.want.part && mv -f /run/storageforge-sfnet/want/sf0.want.part /run/storageforge-sfnet/want/sf0.want',
           input=sfcontroller.wanted())

    def report(self) -> dict:
        """What the link last said, read by the controller's own sfcontroller.report()."""
        (self.tmp / 'link' / 'sf0.state').write_text(sh('ui', 'cat /run/storageforge-sfnet/state/sf0.state', check=False).stdout)
        return sfcontroller.report()

    def table(self) -> str:
        return sh('ui', 'nft list table inet storageforge_ui 2>/dev/null || true').stdout

    def state_is(self, state: str, seq: int) -> bool:
        ui = self.report().get('ui') or {}
        return ui.get('state') == state and ui.get('seq') == seq

    def test_the_link_drops_the_table_at_the_deadline_without_the_confirm(self):
        r = self.report()
        self.assertEqual((r['running'], r['version'], 8443 in r['listening']), (True, sfcontroller.LINK_VERSION, True), 'the link runs where the UI listens')
        self.assertEqual(lockdown.ui_refusals(self.conn, self.net, r), [])
        self.assertEqual(connect('x', IP['ui'], 8443), 'connected', 'before: the LAN reaches the UI')
        # a window that ends 20 s from now
        got = lockdown.ui_start(self.conn, 'gabe', 1, report=r, now=time.time() - 40)
        self.push()
        deadline = got['deadline']
        self.assertTrue(wait_for(lambda: self.state_is('window', 1), 10), self.report())
        self.assertIn('drop comment "storageforge-ui"', self.table())
        self.assertEqual((connect('op', WG['ui'], 8443), connect('x', IP['ui'], 8443), connect('x', IP['ui'], 9000)),
                         ('connected', 'timeout', 'connected'), 'op over sf0 only; the other port untouched')
        # nobody confirms: at the deadline the link takes the table away by itself
        self.assertTrue(wait_for(lambda: self.state_is('expired', 1), deadline - time.time() + 15), self.report())
        self.assertGreaterEqual(time.time(), deadline)
        self.assertEqual(self.table(), '')
        self.assertEqual(connect('x', IP['ui'], 8443), 'connected', 'the LAN reaches the UI again')
        self.assertEqual(lockdown.ui_state(self.conn, self.report())['phase'], 'expired')

    def test_confirmed_from_the_operator_device_it_outlives_its_deadline_and_the_off_takes_it_away(self):
        got = lockdown.ui_start(self.conn, 'gabe', 1, report=self.report(), now=time.time() - 40)
        self.push()
        self.assertTrue(wait_for(lambda: self.state_is('window', 1), 10))
        # the LAN's address is no operator device; op's address is, once the link's table saw it over sf0
        with self.assertRaisesRegex(lockdown.LockdownError, 'not an operator device'):
            lockdown.ui_confirm(self.conn, 'gabe', IP['x'], report=self.report, wait=0)
        self.assertEqual(connect('op', WG['ui'], 8443), 'connected')
        done = lockdown.ui_confirm(self.conn, 'gabe', OPS[0], report=self.report, wait=8, sleep=lambda s: time.sleep(1))
        self.assertEqual(done['phase'], 'locked')
        self.push()
        self.assertTrue(wait_for(lambda: self.state_is('locked', 1), 10), self.report())
        time.sleep(max(0, got['deadline'] - time.time()) + 4)
        self.assertIn('drop comment "storageforge-ui"', self.table(), 'confirmed: past its deadline it stays')
        self.assertEqual(connect('x', IP['ui'], 8443), 'timeout')
        lockdown.ui_off(self.conn, 'gabe')
        self.push()
        self.assertTrue(wait_for(lambda: self.table() == '', 10))
        self.assertEqual(connect('x', IP['ui'], 8443), 'connected')

    def test_killed_outright_inside_the_window_the_kernel_ends_the_lock_at_its_deadline(self):
        got = lockdown.ui_start(self.conn, 'gabe', 1, report=self.report(), now=time.time() - 40)
        self.push()
        deadline = got['deadline']
        self.assertTrue(wait_for(lambda: self.state_is('window', 1), 10), self.report())
        self.assertRegex(self.table(), r'elements = \{ 8443 timeout ')
        # SIGKILL: no trap runs, so the link takes nothing away
        sh('ui', 'pkill -KILL -f "[s]torageforge-sfnet-link run"; sleep 0.5; ! pgrep -f "[s]torageforge-sfnet-link run"')
        self.assertEqual(connect('x', IP['ui'], 8443), 'timeout', 'before its deadline the lock holds')
        self.assertEqual(connect('op', WG['ui'], 8443), 'connected')
        time.sleep(max(0.0, deadline - time.time()) + 2)
        self.assertEqual(sh('ui', 'pgrep -f "[s]torageforge-sfnet-link run" || echo none').stdout.strip(), 'none')
        self.assertIn('table inet storageforge_ui', self.table(), 'the table is still there ...')
        self.assertNotIn('8443', sh('ui', 'nft list set inet storageforge_ui armed').stdout, '... with the port timed out of armed')
        self.assertEqual(connect('x', IP['ui'], 8443), 'connected', 'the LAN reaches the UI again, with no link running')
        self.link_up()
        self.assertTrue(wait_for(lambda: self.table() == '', 10), 'started again, the link takes the inert table away')
        self.assertTrue(wait_for(lambda: self.state_is('expired', 1), 10), self.report())

    def test_where_only_the_userland_proxy_carries_the_port_the_lock_is_refused(self):
        # a stand-in for docker-proxy, with Docker's own arguments, holding 8445 (the UI's port for this test)
        put('ui', '/srv/fakeproxy.py', 'import socket, time\ns = socket.socket(); s.bind(("0.0.0.0", 8445)); s.listen(5)\ntime.sleep(900)\n')
        sh('ui', 'nohup bash -c \'exec -a /usr/bin/docker-proxy python3 /srv/fakeproxy.py -proto tcp -host-ip 0.0.0.0 -host-port 8445 '
                 '-container-ip 172.18.0.3 -container-port 8443 -use-listen-fd\' >/dev/null 2>&1 &')
        self.addCleanup(sh, 'ui', 'pkill -f "^/usr/bin/[d]ocker-proxy" ; nft delete table ip sftest_dnat 2>/dev/null; true', check=False)
        with mock.patch.dict(os.environ, {'STORAGEFORGE_HTTPS_PORT': '8445'}):
            self.assertTrue(wait_for(lambda: {8445} <= self.report()['userland'] & self.report()['listening'], 10), self.report())
            r = self.report()
            self.assertEqual([x['code'] for x in lockdown.ui_refusals(self.conn, self.net, r)], ['userland-proxy'])
            with self.assertRaisesRegex(lockdown.LockdownError, 'userland proxy'):
                lockdown.ui_start(self.conn, 'gabe', 1, report=r)
            # Docker's own DNAT rule for the port beside it: connections from outside keep their source, and the lock is offered
            sh('ui', 'nft -f -', input='table ip sftest_dnat {\n chain pre {\n  type nat hook prerouting priority -100;\n'
                                       f'  tcp dport 8445 dnat to {IP["ui"]}:8443\n }}\n}}\n')
            self.assertTrue(wait_for(lambda: 8445 in self.report()['forwarded'], 10), self.report())
            self.assertEqual(lockdown.ui_refusals(self.conn, self.net, self.report()), [])


if __name__ == '__main__':
    unittest.main()
