"""Post-quantum SSH key exchange wherever StorageForge opens SSH (the pqssh package of the post-quantum wave, 2026-12-03).

What must hold: one policy decides the KexAlgorithms of every ssh the controller starts and of every ssh a generated script starts on a
host; strict (the default) offers post-quantum key exchange only, prefer and an exception add classical after it, and nothing ever falls
back by itself. The probe reads a server's offer without logging in and refuses whatever a server sends that is not an SSH KEXINIT. The
ssh-pq-kex step makes a real sshd offer post-quantum key exchange and puts everything back when anything goes wrong. The routes, the CLI
and the page show and change it with a fresh password and step-up.

The controller's builders run with a stand-in ssh that records its argv; the probe, the refusal and the step run against the real sshd
and ssh of this machine (OpenSSH 10.6) where one can be started unprivileged."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import argparse
import contextlib
import getpass
import io
import json
import os
import random
import re
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

import dbfactory
from storageforge_index import (access, changes, cli, console, hostkeys, keyinstall, moves, nettransport, overlaykeys, pqpolicy, pqsign, preflight,
                                remote, remotes, secplus, security, steps_pqssh, users, vault, webauthn)
from storageforge_index.remote import RemoteError
from test_security import PW, Base

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / 'storageforge_index'
STATIC = PKG / 'static'
SSHD = shutil.which('sshd') or '/usr/sbin/sshd'
ME = getpass.getuser()
SHELLCHECK = shutil.which('shellcheck') or shutil.which('shellcheck', path=str(Path(sys.executable).parent))

# `ssh -Q kex` of two OpenSSH releases, in their own order (not the policy's). 8.0 had the withdrawn sntrup4591761 variant, which is
# not on the policy's list: a host offering only that has no post-quantum key exchange StorageForge uses.
OPENSSH_80 = ('diffie-hellman-group1-sha1', 'diffie-hellman-group14-sha1', 'diffie-hellman-group14-sha256', 'diffie-hellman-group16-sha512',
              'diffie-hellman-group18-sha512', 'diffie-hellman-group-exchange-sha1', 'diffie-hellman-group-exchange-sha256', 'ecdh-sha2-nistp256',
              'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521', 'curve25519-sha256', 'curve25519-sha256@libssh.org', 'sntrup4591761x25519-sha512@tinyssh.org')
OPENSSH_10 = ('diffie-hellman-group1-sha1', 'diffie-hellman-group14-sha1', 'diffie-hellman-group14-sha256', 'diffie-hellman-group16-sha512',
              'diffie-hellman-group18-sha512', 'diffie-hellman-group-exchange-sha1', 'diffie-hellman-group-exchange-sha256', 'ecdh-sha2-nistp256',
              'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521', 'curve25519-sha256', 'curve25519-sha256@libssh.org', 'sntrup761x25519-sha512',
              'sntrup761x25519-sha512@openssh.com', 'mlkem768x25519-sha256', 'mlkem768nistp256-sha256')
STRICT = 'KexAlgorithms=' + ','.join(pqpolicy.PQ_KEX)
PREFER = 'KexAlgorithms=' + ','.join(pqpolicy.PQ_KEX + pqpolicy.CLASSICAL_KEX)
PREFER_LEGACY = PREFER + ',' + ','.join(nettransport.LEGACY_KEX)
REFUSAL = ('Unable to negotiate with {addr} port 22: no matching key exchange method found. Their offer: '
           'curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group14-sha256,kex-strict-s-v00@openssh.com')


def public_line() -> str:
    key = ed25519.Ed25519PrivateKey.generate().public_key()
    return key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode() + ' test'


def stand_ins(bin_dir: Path, kex=OPENSSH_10, version='OpenSSH_10.6p2, OpenSSL 3.5.7 1 Jul 2026') -> Path:
    """ssh, scp, sshfs and ssh-copy-id that answer -Q kex and -V as the given OpenSSH would, write every other call's argv to bin/calls (one
    call a line, the words split by \\x1f), and fail with what bin/refuse holds when it exists, as ssh refusing over key exchange does."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    log, refuse = bin_dir / 'calls', bin_dir / 'refuse'
    (bin_dir / 'ssh').write_text(f"""#!/bin/bash
me=${{0##*/}}
if [[ $me == ssh && ${{1:-}} == -Q ]]; then printf '%s\\n' {' '.join(kex)}; exit 0; fi
if [[ $me == ssh && ${{1:-}} == -V ]]; then echo {shlex.quote(version)} >&2; exit 0; fi
{{ printf '%s' "$me"; printf '\\037%s' "$@"; printf '\\n'; }} >>{shlex.quote(str(log))}
if [[ -e {shlex.quote(str(refuse))} ]]; then cat {shlex.quote(str(refuse))} >&2; exit 255; fi
exit 0
""")
    (bin_dir / 'ssh').chmod(0o755)
    for other in ('scp', 'sshfs', 'ssh-copy-id'):
        target = bin_dir / other
        if not target.exists():
            target.symlink_to(bin_dir / 'ssh')
    return log


def calls(log: Path) -> list[list[str]]:
    return [line.split('\x1f') for line in log.read_text().splitlines()] if log.exists() else []


def kex_of(argv: list[str]) -> list[str]:
    """Every KexAlgorithms value in an argv, in order: ssh keeps the first."""
    out = []
    for i, a in enumerate(argv):
        if a == '-o' and i + 1 < len(argv) and argv[i + 1].startswith('KexAlgorithms='):
            out.append(argv[i + 1])
        elif a.startswith('-oKexAlgorithms='):
            out.append(a[2:])
    return out


def free_port() -> int:
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def name_list(s: bytes) -> bytes:
    return struct.pack('>I', len(s)) + s


def kexinit_packet(names, kind: int = 20) -> bytes:
    """An SSH binary packet holding a KEXINIT that offers names for key exchange, padded as RFC 4253 says."""
    payload = (bytes([kind]) + os.urandom(16) + name_list(','.join(names).encode()) + name_list(b'ssh-ed25519')
               + name_list(b'aes256-gcm@openssh.com') * 2 + name_list(b'hmac-sha2-256') * 2 + name_list(b'none') * 2 + name_list(b'') * 2
               + b'\x00' + b'\x00' * 4)
    pad = 8 - (5 + len(payload)) % 8
    pad += 8 if pad < 4 else 0
    body = bytes([pad]) + payload + b'\x00' * pad
    return struct.pack('>I', len(body)) + body


class FakeServer(threading.Thread):
    """One connection on 127.0.0.1: reads what the client sends first, sends `data`, waits `hold` seconds, and closes."""

    def __init__(self, data: bytes, hold: float = 0.0):
        super().__init__(daemon=True)
        self.data, self.hold, self.heard = data, hold, b''
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]

    def run(self):
        try:
            c, _ = self.sock.accept()
        except OSError:
            return
        with c:
            c.settimeout(2)
            try:
                self.heard = c.recv(64)
            except OSError:
                pass
            with contextlib.suppress(OSError):
                c.sendall(self.data)
            time.sleep(self.hold)
        self.sock.close()

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        with contextlib.suppress(OSError):
            self.sock.close()
        self.join(5)


class Db(unittest.TestCase):
    """A database with two hosts and a legacy network device, the policy bound to it as a server binds it, and ssh read again for each
    test. nas is at 10.0.0.5, old at 10.0.0.6, the switch sw at 10.0.0.9: none of them is ever connected to."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = mock.patch.dict(os.environ, {'XDG_RUNTIME_DIR': str(self.tmp), 'STORAGEFORGE_RUNTIME_DIR': str(self.tmp)})
        env.start()
        self.addCleanup(env.stop)
        self.db = dbfactory.make(self, self.tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        for name, addr in (('nas', '10.0.0.5'), ('old', '10.0.0.6'), ('pc', '10.0.0.7')):
            self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json) VALUES (:n, :a, 22, 'scan', '{}')", {'n': name, 'a': addr})
        self.conn.execute("""INSERT INTO network_devices (name, platform, address, port, transport, username, legacy, created_by, created_at)
                             VALUES ('sw', 'routeros', '10.0.0.9', 22, 'default', 'admin', 1, 'test', 1)""")
        pqpolicy.forget_local()
        self.addCleanup(pqpolicy.forget_local)
        pqpolicy.bind(self.db)
        self.addCleanup(pqpolicy.bind, None)

    def use(self, kex=OPENSSH_10, version='OpenSSH_10.6p2, OpenSSL 3.5.7 1 Jul 2026') -> Path:
        """The stand-ins first on PATH; returns their log."""
        self.bin = self.tmp / 'bin'
        if self.bin.exists():
            shutil.rmtree(self.bin)
        log = stand_ins(self.bin, kex, version)
        p = mock.patch.dict(os.environ, {'PATH': f'{self.bin}:{os.environ["PATH"]}'})
        p.start()
        self.addCleanup(p.stop)
        pqpolicy.forget_local()
        return log


# ── pqssh-policy ─────────────────────────────────────────────────────
class Policy(Db):
    def test_the_lists_follow_the_policy_order_and_the_local_client(self):
        self.assertEqual(pqpolicy.kex_list('strict', OPENSSH_10), list(pqpolicy.PQ_KEX))
        self.assertEqual(pqpolicy.kex_list('prefer', OPENSSH_10), list(pqpolicy.PQ_KEX + pqpolicy.CLASSICAL_KEX))
        # an OpenSSH 9.0 to 9.8 has sntrup761 and no ML-KEM: only what it knows, still in the policy's order
        nine = [k for k in OPENSSH_10 if not k.startswith('mlkem')]
        self.assertEqual(pqpolicy.kex_list('strict', nine), ['sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com'])
        self.assertNotIn('diffie-hellman-group14-sha1', pqpolicy.kex_list('prefer', OPENSSH_10), 'sha1 groups only for a legacy device')
        with self.assertRaisesRegex(pqpolicy.NoPQKex, 'OpenSSH 9.0 or later'):
            pqpolicy.kex_list('strict', OPENSSH_80)
        self.assertEqual(pqpolicy.kex_list('prefer', OPENSSH_80)[0], 'curve25519-sha256', 'prefer still connects, with classical only')
        with self.assertRaises(ValueError):
            pqpolicy.kex_list('classical', OPENSSH_10)

    def test_the_local_client_is_asked_once_per_process(self):
        log = self.use()
        counter = self.bin / 'asked'
        text = (self.bin / 'ssh').read_text().replace('-Q ]]; then', f'-Q ]]; then echo x >>{counter};', 1)
        (self.bin / 'ssh').write_text(text)
        for _ in range(3):
            self.assertEqual(pqpolicy.local_kex(), frozenset(OPENSSH_10))
        self.assertEqual(counter.read_text().count('x'), 1)
        pqpolicy.forget_local()
        pqpolicy.local_kex()
        self.assertEqual(counter.read_text().count('x'), 2)
        self.assertEqual(calls(log), [])

    def test_strict_is_the_default_and_unreadable_is_strict(self):
        self.assertEqual(pqpolicy.policy_mode(self.conn), 'strict')
        self.use()
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.6'), ['-o', STRICT])
        pqpolicy.bind(None)            # no database to read: strict, never classical
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.6'), ['-o', STRICT])

        class Broken:
            def connect(self):
                raise OSError('gone')
        pqpolicy.bind(Broken())
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.6'), ['-o', STRICT])
        with self.assertRaises(ValueError):
            pqpolicy.set_policy_mode(self.conn, 'off', 'test')

    def test_an_exception_is_one_known_machine_with_a_reason(self):
        self.use()
        for bad, why in (('*', 'no wildcard'), ('10.0.0.*', 'no wildcard'), ('old box', 'no wildcard'), ('ghost', 'not a known host')):
            with self.assertRaisesRegex(ValueError, why):
                pqpolicy.grant(self.conn, 'host', bad, 'old appliance', 'gabe')
        with self.assertRaisesRegex(ValueError, 'needs a reason'):
            pqpolicy.grant(self.conn, 'host', 'old', '  ', 'gabe')
        with self.assertRaisesRegex(ValueError, '1 to 3650 days'):
            pqpolicy.grant(self.conn, 'host', 'old', 'RHEL 8 until March', 'gabe', days=0)
        ex = pqpolicy.grant(self.conn, 'host', '10.0.0.6', 'RHEL 8 until March', 'gabe', days=30, now=1_000_000)
        self.assertEqual((ex['subject'], ex['reason'], ex['granted_by'], ex['expires_at']), ('old', 'RHEL 8 until March', 'gabe', 1_000_000 + 30 * 86400))
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.6'), ['-o', STRICT], 'expired by now: strict again')
        pqpolicy.grant(self.conn, 'host', 'old', 'RHEL 8, no end date yet', 'gabe')
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.6'), ['-o', PREFER])
        self.assertEqual(pqpolicy.kex_args(None, 'old'), ['-o', PREFER], 'by its name too')
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.5'), ['-o', STRICT], 'another host keeps strict')
        self.assertEqual(len(pqpolicy.exceptions(self.conn)), 1, 'granting again replaces')
        self.assertEqual(pqpolicy.revoke(self.conn, 'host', 'old')['reason'], 'RHEL 8, no end date yet')
        self.assertIsNone(pqpolicy.revoke(self.conn, 'host', 'old'))
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.6'), ['-o', STRICT])

    def test_prefer_widens_every_destination(self):
        self.use()
        pqpolicy.set_policy_mode(self.conn, 'prefer', 'gabe')
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.5'), ['-o', PREFER])
        self.assertEqual(pqpolicy.prefer_names(self.conn), ['*'])
        self.assertEqual(pqpolicy.kex_args(None, '10.0.0.9', extra=nettransport.LEGACY_KEX), ['-o', PREFER_LEGACY])

    def test_what_a_script_is_told(self):
        self.assertEqual(pqpolicy.shell_vars(self.conn), "SF_KEX_PREFER=''\n")
        pqpolicy.grant(self.conn, 'host', 'old', 'appliance', 'gabe')
        pqpolicy.grant(self.conn, 'device', 'sw', 'RouterOS 7 has none', 'gabe')
        self.assertEqual(pqpolicy.shell_vars(self.conn), "SF_KEX_PREFER='sw 10.0.0.9 old 10.0.0.6'\n")
        self.assertEqual(pqpolicy.script_mode(self.conn, 'host', 'old'), 'prefer')
        self.assertEqual(pqpolicy.script_mode(self.conn, 'host', 'nas'), 'strict')


# ── pqssh-sites: the controller ──────────────────────────────────────
class ControllerSites(Db):
    """Every builder of an ssh the controller starts, through its own entry point, with a stand-in ssh that records its argv."""

    def setUp(self):
        super().setUp()
        self.log = self.use()
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': 'a pqssh test secret, thrown away with its database'})
        env.start()
        self.addCleanup(env.stop)
        vault.Vault(self.db, self.conn, vault.secret_from_env()).init()
        p = mock.patch.object(hostkeys, 'require_confirmed', lambda *a, **k: None)      # a person compared the key (access's password path)
        p.start()
        self.addCleanup(p.stop)

    def connect(self, name: str) -> dict[str, list[str]]:
        """{site: the KexAlgorithms values of the ssh it started} for each builder, aimed at host `name`."""
        addr = self.conn.scalar('SELECT ssh_host FROM hosts WHERE hostname = :h', {'h': name})
        got = {}

        def run(site, fn):
            before = len(calls(self.log))
            try:
                argv = fn()
            except (RemoteError, ValueError, keyinstall.InstallError, hostkeys.HostKeyNeeded):
                argv = None             # the stand-in logs in nowhere: what was started is what counts
            started = [c for c in calls(self.log)[before:] if '-O' not in c]
            got[site] = [k for c in started for k in kex_of(c)] if argv is None or not isinstance(argv, list) else kex_of(argv)

        def transport():
            t = remote.Transport(host=addr, user='scan')
            try:
                t.run('true')
            finally:
                t.close()
        run('remote.Transport', transport)
        run('hostkeys.offered', lambda: hostkeys.offered(addr, 22))
        run('preflight.auth_methods', lambda: preflight.auth_methods(addr, 22))
        run('keyinstall.install_public_key', lambda: keyinstall.install_public_key(public_line(), addr, 'root', 'pw'))
        run('access.sudo_run', lambda: access.sudo_run(self.db, self.conn, name, lambda user: 'true', 'pw', admin_user='root'))
        run('console._ssh_argv', lambda: console._ssh_argv('/run/agent.sock', 'scan', addr, 22, addr))
        args = argparse.Namespace(host=addr, user='root', ssh_option=['KexAlgorithms=curve25519-sha256'], key=None)
        run('overlaykeys._ssh', lambda: overlaykeys._ssh(self.conn, args)[:4])     # the user's own option comes after: ssh keeps the first
        return got

    def assert_all(self, got, want):
        for site, values in got.items():
            self.assertEqual(values, [want], site)

    def test_strict_every_site_offers_post_quantum_only(self):
        self.assert_all(self.connect('old'), STRICT)

    def test_prefer_every_site_offers_post_quantum_first_then_classical(self):
        pqpolicy.set_policy_mode(self.conn, 'prefer', 'gabe')
        self.assert_all(self.connect('old'), PREFER)

    def test_an_exception_widens_its_own_host_only(self):
        pqpolicy.grant(self.conn, 'host', 'old', 'Debian 11 NAS, upgrade booked', 'gabe')
        self.assert_all(self.connect('old'), PREFER)
        self.assert_all(self.connect('nas'), STRICT)

    def test_the_users_own_option_cannot_widen_it(self):
        args = argparse.Namespace(host='10.0.0.6', user='root', ssh_option=['KexAlgorithms=curve25519-sha256'], key=None)
        self.assertEqual(kex_of(overlaykeys._ssh(self.conn, args)), [STRICT, 'KexAlgorithms=curve25519-sha256'])
        t = remote.Transport(host='10.0.0.6', extra_opts=['KexAlgorithms=curve25519-sha256'])
        self.addCleanup(t.close)
        self.assertEqual(kex_of(t.argv('true'))[0], STRICT)

    def test_a_controller_without_post_quantum_connects_nowhere(self):
        self.log = self.use(OPENSSH_80, 'OpenSSH_8.0p1, OpenSSL 1.1.1k')
        with self.assertRaisesRegex(pqpolicy.NoPQKex, 'needs OpenSSH 9.0 or later'):
            remote.Transport(host='10.0.0.6').run('true')
        got = self.connect('old')
        self.assertEqual([c for c in calls(self.log) if '-O' not in c], [], f'no ssh was started at all: {got}')
        pqpolicy.set_policy_mode(self.conn, 'prefer', 'gabe')       # prefer: classical only, and it connects
        got = self.connect('old')
        self.assertTrue(all(v and v[0].startswith('KexAlgorithms=curve25519-sha256,') for v in got.values()), got)

    def test_a_device_gets_the_legacy_groups_only_where_classical_is_allowed(self):
        def device():
            before = len(calls(self.log))
            with self.assertRaises(RemoteError):
                nettransport.NetworkTransport('10.0.0.9', 'admin', 'routeros', legacy=True, connect_timeout=2)
            return [k for c in calls(self.log)[before:] for k in kex_of(c)]
        self.assertEqual(device(), [STRICT])
        pqpolicy.grant(self.conn, 'device', 'sw', 'RouterOS 7 offers no post-quantum key exchange', 'gabe')
        self.assertEqual(device(), [PREFER_LEGACY])
        pqpolicy.revoke(self.conn, 'device', 'sw')
        pqpolicy.set_policy_mode(self.conn, 'prefer', 'gabe')
        self.assertEqual(device(), [PREFER_LEGACY])


class SiteGuard(unittest.TestCase):
    """Every place in storageforge_index (every module, subpackages too) that starts ssh, scp, sftp, sshfs, ssh-copy-id or ssh-keyscan,
    in Python argv or in generated bash (or has rsync, Borg, restic or git start ssh for it at a literal host:path, user@$H:path too, or an
    ssh:// or sftp: repository), is one of these, each with how it takes the policy. A repository or destination that is only known at run
    time ($repo, "$url") is beyond a look at the source, and so is a name for ssh that starts nothing by itself (SSH = 'ssh' is a label
    until something runs it, which is then the site). A new site fails here until it takes the policy and is added. Each occurrence on a
    line is matched on its own: a covered ssh does not cover another one beside it."""
    BIN = r'(ssh|scp|sftp|sshfs|ssh-copy-id|ssh-keyscan)'
    # what follows ssh in a sentence, not in a command: "ssh to the host", "ssh itself", "rclone serve sftp key_exchange option"
    PROSE = ('to|is|are|was|or|and|has|have|had|itself|of|with|the|a|an|as|on|at|in|for|from|by|here|there|its|can|cannot|could|would|will|'
             'may|must|does|did|offers|takes|tries|reads|runs|says|said|asks|ask|names|signs|starts|through|instead|client|binary|alias|line|'
             'command|option|options|program|process|calls|missing|refused|refuse|verified|failed|timed|finished|else|over|reaches|keeps|knows|'
             'stream|arguments|key_exchange|remote|reload|config|then|that|which|when|where|while|only|not|uses|they')
    HOST = r"""(?:[\w.@-]|\$\{?\w+\}?(?!\w)|\{[\w.]+\}|\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.%\w]*\])+"""     # nas, $U@$H, {host}, root@[fd00::5]
    # git's options that take a value as the next word, before the URL: git clone -b main nas:/srv/repo.git (not -u, which is
    # push's --set-upstream: git push -u origin HEAD:main names a refspec)
    GITVAL = (r"""(?:-[bocj]|--(?:branch|origin|depth|config|reference(?:-if-able)?|separate-git-dir|upload-pack|receive-pack|template|"""
              r"""shallow-since|shallow-exclude|jobs|server-option|push-option|bundle-uri|deepen|negotiation-tip|exec|name))""")
    GITOPTS = rf"""(?:\s+(?:{GITVAL}\s+[^-\s]\S*|-\S+))*"""
    # git's URL: the first word after the options, with push's --repo= too; a host:path whose quote closes before the colon too
    GITURL = rf"""\s+(?:--repo=)?["']?(?:(?:git\+)?ssh://|{HOST}["']?:(?![\s:]|//|$))"""
    FOUND = re.compile(rf"""(?:(?<![\w\])])\[|(?<!\.get)\(|,|^)\s*f?['"](?:[^'"\s]*/)?{BIN}['"]\s*[,\])+]"""   # a quoted element anywhere in a list, tuple or call, a path too
                       rf"""|which\(\s*['"]{BIN}['"]"""                                                     # shutil.which('ssh')
                       rf"""|(?:\$\w+|\$\{{\w+\}}|\{{[^{{}}]*\}}|(?<![\w.-])(?:/[\w.-]+)*/s?bin)/{BIN}(?=[\s"']|$)"""   # /usr/bin/ssh, "$dir/ssh", {p}/ssh
                       # bash: ssh and any word or --. A word of prose after it ("ssh to the host", "its ssh program adds") is prose,
                       # unless an argument follows it (a quoted or $ word, an option, a host:path: scp a "$H":b), or one word and the end
                       # of the command; STARTS below takes the start of a command
                       rf"""|(?<![\w./$=-])(?<!serve )(?<!reload ){BIN}\s+(?!(?:{PROSE})(?![@\w.-])"""
                       r"""(?!\s+(?:["'$~/-]|[^\s:'"]*:[^\s:'"]|[\w.-]+\s*[;|&])))"""
                       r"""(?:--(?=\s)|[\w"'$\{\[~./@%-])"""
                       r"""|-e\s+["']?ssh\b|--rsh(?:=|\s+)["']?ssh\b|GIT_SSH_COMMAND=["']?ssh\b|\bGIT_SSH=|core\.sshCommand="""   # rsync -e or --rsh, git's ssh
                       r"""|\b(?:RSYNC_RSH|BORG_RSH)=|sftp\.command|--sftp-ssh|\bprogram=ssh\b"""         # rsync, Borg, restic and rclone start it
                       r"""|\bautossh\b"""                                                                 # autossh starts ssh itself
                       # and what starts ssh with no ssh word: rsync to a host:path with no -e, Borg or restic at an SSH repository (in its
                       # argument or its variable), git at an scp-like host:path or ssh:// URL. A host is a run of name characters and $var
                       # or ${var} pieces: nas, user@nas, "$USER@$H", an f-string's f'{user}@{host}:/dst/' too. An option's value is a word
                       # that does not start with -, so a run of options splits only one way and no line takes exponential time (a line
                       # with many rsync, Borg or git words takes time that grows with the square of its words: each reads to the end)
                       rf"""|\brsync\b(?!.*(?:\s-e\s|--rsh|RSYNC_RSH)).*?\s(?:f?["'])?{HOST}["']?:(?![\s:]|//|$)"""
                       rf"""|\b(?:borg|restic)\b.*?(?:\bsftp:[^\s,'"]|\bssh://|\s(?:f?["'])?{HOST}["']?:/)"""
                       rf"""|\b(?:BORG_REPO|RESTIC_REPOSITORY)(?:=|['"]\]?\s*[:=]\s*f?)["']?(?:sftp:|ssh://|{HOST}:/)"""   # env={'BORG_REPO': ...} too
                       # git: clone takes -u (its --upload-pack) with a value, where push's -u is --set-upstream; remote add's -t and -m
                       # take one too (a value that does not start with -, so -t -t -t splits one way). The words before the subcommand
                       # take no other git word, which starts its own match, so a git word tries only the subcommands up to the next
                       rf"""|\bgit\b(?:(?!\bgit\b)[^;|&#])*?\s(?:clone(?:\s+(?:-u\s+[^-\s]\S*|{GITVAL}\s+[^-\s]\S*|-\S+))*"""
                       rf"""|(?:fetch|pull|push|ls-remote|submodule\s+add){GITOPTS}"""
                       rf"""|remote\s+(?:add|set-url)(?:\s+(?:-[tm]\s+[^-\s]\S*|-[-\w=]+))*\s+[^-\s]\S*{GITOPTS}){GITURL}"""
                       rf"""|\bgit\b(?:(?!\bgit\b)[^;|&#])*?\sarchive\s.*?--remote(?:=|\s+)["']?(?:(?:git\+)?ssh://|{HOST}["']?:(?![\s:]|//|$))"""
                       # and git as argv: ['git', 'clone', 'nas:/srv/r.git'], its URL the first element after the options (an option's value
                       # starts with no space and is no quoted option, an f-string one too, so the spaces and the elements split one way; the
                       # elements before the subcommand take no other 'git' that could start its own match, one with a comma after it, so a
                       # 'git' element tries only the subcommands up to the next, while os.path.join(d, 'git') or 'git' + d is still read past)
                       rf"""|['"]git['"]\s*,(?:(?!['"]git['"]\s*,)[^\]\n])*?['"](?:clone|fetch|pull|push|ls-remote)['"]\s*,"""
                       rf"""(?:\s*['"]{GITVAL}['"]\s*,\s*(?!f?['"]-)[^,\]\s][^,\]]*,|\s*f?['"]-[^'"]*['"]\s*,)*\s*f?['"](?:(?:git\+)?ssh://|{HOST}:(?![\s:'"]|//))"""
                       # a quoted ssh as a command word ("ssh" -p 22 "$H"), at the start of a Python string or line of one (\n) too,
                       # or after a word that runs the command (timeout 5, env, nohup); and ssh found by which and run: $(which ssh) "$H"
                       # (time -p, xargs -0, env A=1, timeout -k 2 5, sudo -u x, exec -a x: with their options); a word of prose after it is an argument when a
                       # $word, path, option or host:path follows it ("scp" a "$H":b), not a quoted word: ('ssh' or 'monitoring')
                       rf"""|(?:^|[;|&(`!{{"']|\\n|\$\(|\b(?:then|do|else|if|while|until|exec|sudo|command|nohup|env|time|xargs"""
                       rf"""|timeout(?:\s+(?:-[ks]\s+[^-\s]\S*|-\S+))*\s+[\w.]+)(?:\s+(?:-[ugCa]\s+(?!\w+=)[^-\s]\S*|-\S+|\w+=\S*))*\s)\s*["']{BIN}["']\s+"""
                       rf"""(?!(?:{PROSE}|if|not)(?![@\w.-])(?!\s+(?:["']?[$~/-]|[^\s:'"]*:[^\s:'"])))[^\s#=!<>,:)\]}}]"""
                       rf"""|\$\(\s*which\s+{BIN}\s*\)|`\s*which\s+{BIN}\s*`"""
                       rf"""|\bos\.(?:exec|spawn|popen|system)\w*\(.*?(?<![\w-]){BIN}(?![\w-])"""         # os.execvp('ssh', ...)
                       rf"""|\bsubprocess\.\w+\(.*?['"/\s]{BIN}(?![\w-])"""                                # subprocess.run('ssh host true', ...)
                       r"""|command -v ssh\)""")
    # at the start of a command, ssh and a word of prose is a site unless more prose or the end of a clause follows: "ssh remote uptime",
    # "ssh config" (a host named config), but not "ssh runs it with" or "(ssh missing, ...)"
    STARTS = re.compile(rf"""(?:^|[;|&(`]|\$\(|\b(?:then|do|else)\s)\s*(?P<site>{BIN}\s+(?:{PROSE})(?![@\w.-])"""
                        rf"""(?!\s*[,.:)]|\s+(?:{PROSE}|it)(?![@\w.-])))""")
    COMMENT = re.compile(r'(?:^|\s)#(?![!{]).*$')     # a comment, Python's or bash's, says how; it starts nothing
    COVERED = {
        'access.py': [r"\['ssh', .*\*kex, "],                                                  # kex = pqpolicy.kex_args(conn, host, port, ...)
        'accessproxies.py': [r"_target\(None, None, None, 'ssh', None\)"],                     # a kind of target, by name
        'agentplugins.py': [r"\('health', 'ssh'\): agentwatch\.take_ssh"],                      # a reading's kind
        'agentwatch.py': [r"kind IN \('health', 'ssh'\)"],
        'apidockhand.py': [r"'seen_by': \[('api', )?'ssh'\]"], 'apitruenas.py': [r"else \['ssh'\]", r"'seen_by': \['api', 'ssh'\]"],   # a label: what the scan saw
        'apipangolin.py': [r"'seen_by': \['api', 'ssh'\]"],
        'apiviews.py': [r"'seen_by': \[('api', )?'ssh'\]"], 'apixo.py': [r"'seen_by': \[('api', )?'ssh'\]"],
        'backfind.py': [r"'gs', 'sftp', 'rclone'"],                                            # restic's repository kinds
        'backuptools.py': [r"\['ssh'\] \+ \(\[word\(job\.get\('repo_kex'\)",                   # the Python mirror of BK_SSH
                           r"\['sftp', '--path=/'",                                             # Kopia: its ssh program (below) adds BK_KEX
                           r"--ssh-command=\{p\[\"kopia\"\]\}/ssh",
                           r"'rclone\.program=ssh', '-o', 'rclone\.args=' \+ ' '\.join\(ssh_words\(job, p\)",   # ssh_words starts with word()
                           r'rclone\.program=ssh -o "rclone\.args=\$\{BK_SSH\[\*\]:1\}',
                           r'export BORG_RSH="\$\{BK_SSH\[\*\]\}"',                              # BK_SSH starts with BK_KEX
                           r'local f=\$BK_KOPIA/ssh', r'BK_STORAGE=\(sftp --path=/ .*--ssh-command=\$BK_KOPIA/ssh',
                           r'exec ssh "\$\{w\[@\]\}"'],                                         # w starts with BK_KEX
        'cli.py': [r"print\('    ssh -L 8442:",                                  # break-glass: a person's own ssh, to the socket
                   r"help='(extra ssh -o option|an ssh -o option)", r'pipe it to: ssh admin@host',     # help text
                   r'could not run ssh -Q kex'],                                               # a message: ssh -Q kex failed
        'cloudinit_keys.py': [r'spacewalk ssh ssh_authorized_keys'],                           # cloud-init's module names
        'cryptoinventory.py': [r'ssh -Q kex', r"\('ssh', 'SSH'\)", r'served as sftp \'$'],         # its row says ssh -Q kex failed; a section
        'console.py': [r"\['ssh', '-F', '/dev/null', '-tt', '-p', str\(port\), \*kex", r"kind (not )?in \('ssh', 'serial'\)",
                       r"Session\(owner, host, 'ssh', "],                                       # a session's kind
        'deploy.py': [r'ssh -V'],                                                               # the version, no connection
        'gitrepos.py': [r'"\$sfssh/ssh"', r'GIT_SSH_COMMAND="\$sfssh/ssh"'],                    # its own wrapper: sf_kex_opt for each remote
        'hostkeys.py': [r"\['ssh', .*\*kex"],
        'hostusers.py': [r"'polkitd', 'ssh', 'sshd'"],                                          # a Linux group's name
        'infragraph.py': [r"\('ssh', link\.get\('ssh'\)"],
        'jobs.py': [r'ssh -G'],                                                                 # reads ssh's config, connects nowhere
        'jobscript.py': [r'"\$\{SSHO\[@\]\}"', r'\$\{SSHO\[\*\]\}', r'"\$\{COMP_SSHO\[@\]\}"',  # both start with kex_for's word
                         r'"\$\(command -v ssh\)" "\$\{SSHO\[\*\]\}"', r'-e "ssh \$\{SSHO\[\*\]\}"',
                         r'GIT_SSH_COMMAND="ssh \$\{SSHO\[\*\]\}"'],
        'breakglass.py': [r'ssh -L 8442:'],                                                     # the docstring: a person's own ssh, to the socket
        'keyinstall.py': [r"\['ssh-copy-id', .*\*kex", r"if not shutil\.which\('ssh-copy-id'\)"],   # is it there
        'mgmtgw.py': [r"'www-ssl', 'ssh'\)"],                                                 # RouterOS's /ip service names (ros-service-from)
        'moves.py': [r'ssh "\$kex"', r'"ssh \$kex ', r'ssh-copy-id \$\{S_SRC_LOGIN', r'sudo ssh-copy-id',      # advice to a person
                     r'"\$\(command -v ssh\)" "\$\{kex:\+\$kex \}"',
                     r"in words: 'restic backup01:/srv"],                                   # a docstring's example of a repository
        'nettransport.py': [r"\['ssh', '-Q', kind\]", r'"""ssh -o values', r'"""ssh -tt, for a device',
                            r"argv = \['ssh', '-F', '/dev/null', '-tt'",                        # argv\[1:1\] = kex, from pqpolicy.kex_args
                            r'with no terminal: ssh admin@router'],                            # a docstring's example of a device command
        'overlaykeys.py': [r"\['ssh', \*pqpolicy\.kex_args"],
        'pqpolicy.py': [r'ssh -Q kex', r'ssh -V'],
        'pqsign.py': [r'(state|kind) in \("ssh", "pq"\)'],                                      # a verifier's state
        'preflight.py': [r'ssh -V', r"\['ssh', .*\*kex"],
        'rclone.py': [r"'storj', 'sftp', 'webdav'", r'help backend sftp 2>'],                  # rclone's backends; its help on one
        'receiving.py': [r'btrfs send \| ssh -i <key>', r'need ssh "the OpenSSH client"'],    # the module's docstring; is it there
        'reinstall.py': [r"need_tuple\('sshfs'\)"],                                             # a package name
        'remote.py': [r"return \['ssh', '-p', str\(port\)", r'ssh -V',                    # argv() adds kex_opts(); close() is -O exit
                      r"'smbfs', 'sshfs', 'fuse\.sshfs'", r"f'ssh \{self\.target\}",   # file system kinds; what failed
                      r'rclone sshfs mount\.davfs'],                                            # the commands a scan looks for
        'remotes.py': [r'exec \$\(command -v ssh\) .* \$KEX ', r'ok "ssh client: \$\(command -v ssh\)"'],
        'reset.py': [r"for d in \('ssh', 'home'"],                                              # a data folder
        'rostranspiler.py': [r"'ftp', 'ssh', 'telnet'"],                                       # RouterOS's /ip service names
        'runner.py': [r'ssh -o IdentityAgent=<sock>'],                                          # docstring
        'sfagent.py': [r'──ssh storageforge-agentctl@host──►'],                               # the module docstring's picture
        'scriptkit.py': [r'ssh "\$kex"', r'ssh -o ControlPath="\$CTL/s" -O exit', r'ssh "\$\{SSHO\[@\]\}"', r'scp -q "\$KEX"',
                         r'\[ssh arguments\.\.\.\]', r"'sshfs': \('sshfs', "],                   # a usage line; a package name
        'server.py': [r'^\s*ssh-copy-id the public key, then'],                                  # a docstring's list of steps
        'share_rclone.py': [r"SERVE_AS = \('webdav', 'sftp'"],
        'share_sftp.py': [r'/usr/bin/sshfs -f -F \$dir/', r'need_cmd sshfs "sshfs" sshfs fuse-sshfs sshfs sshfs'],   # is it there
        'shares.py': [r"in \('nfs', 'smb', 'sshfs', 'rclone'\)"],                               # a mount's kind
        'steps_archive.py': [r'ssh "\$kex"'],
        'steps_dockerd.py': [r"'smbfs', '9p', 'sshfs', 'fuse\.sshfs'"],
        'steps_pqssh.py': [r'ssh -Q kex', r'ssh -V'],
        'steps_restoretest.py': [r'export BORG_RSH=\$rsh',                                     # only when rsh is set: sf_kex_rsh's ssh word
                                 r'over SSH \(restic sftp:, Borg ssh://', r"placeholder='/srv/backup/restic or sftp:"],   # a docstring; a placeholder
        'steps_tailscale.py': [r"'accept_routes', 'ssh', 'state'", r"F\('ssh', 'bool', 'Tailscale SSH'\)"],   # Tailscale's ssh option
        'preupdate.py': [r'rsync -aHAXx --numeric-ids --delete \$\{prev:',                  # a copy of / to a local folder: no remote end
                         r'rsync -aHx --numeric-ids --dry-run --stats \$\{prev:'],           # its estimate, local too
        'tasks.py': [r'"ssh \$kex -p '],
        'tbadapters.py': [r"f'ssh -L "], 'toolbox.py': [r'\(ssh -L '],                         # text shown to a person
    }

    def scan(self, sources) -> tuple[list, dict]:
        """(stray sites, the covered patterns seen per file) for (name, text) pairs."""
        seen = {f: set() for f in self.COVERED}
        stray = []
        for name, text in sources:
            pats = self.COVERED.get(name, [])
            for n, line in enumerate(text.splitlines(), 1):
                if not any(w in line for w in ('ssh', 'scp', 'sftp', '_RSH=', 'GIT_SSH', 'rsync', 'borg', 'restic', 'BORG_REPO', 'RESTIC_REPOSITORY',
                                               'git')):      # what FOUND looks for holds one
                    continue
                bare = self.COMMENT.sub('', line)
                found = {m.start(): (m.end(), m.group(0)) for m in self.FOUND.finditer(bare)}
                for m in self.STARTS.finditer(bare):
                    found.setdefault(m.start('site'), (m.end('site'), m.group('site')))
                for start, (end, said) in sorted(found.items()):
                    # covered only by a pattern whose match takes in this occurrence
                    hit = [p for p in pats if any(x.start() < end and start < x.end() for x in re.finditer(p, line))]
                    if hit:
                        seen[name].update(hit)
                    else:
                        stray.append(f'{name}:{n}: {said!r} in {line.strip()[:160]}')
        return stray, seen

    def test_every_ssh_site_takes_the_policy(self):
        stray, seen = self.scan((path.relative_to(PKG).as_posix(), path.read_text()) for path in sorted(PKG.rglob('*.py')))
        self.assertEqual(stray, [], 'an ssh site the policy (pqpolicy) does not cover: give it kex_args or sf_kex_opt, then list it here')
        unused = [f'{f}: {p}' for f, ps in self.COVERED.items() for p in ps if p not in seen[f]]
        self.assertEqual(unused, [], 'a covered site that is no longer there: take it off the list')

    def test_the_ways_of_starting_ssh_it_finds(self):
        # ssh-10: each of these starts ssh (or names it to start), and none takes the policy
        for line in ("argv = ['ssh']", "argv = ('ssh', '-p', str(port), host)", "    'ssh', '-p', str(port), host]", "cmd = ['sudo', 'ssh', '-T', h]",
                     "exe = shutil.which('ssh')", "found = shutil.which('ssh-keyscan')", 'rsync -a -e ssh src/ "$H:dst/"', "rsync -e 'ssh -i k' a b",
                     'GIT_SSH_COMMAND=ssh git fetch', 'sftp -b - "$H"', 'ssh-keyscan -p 22 "$H"', 'ssh root@$HOST true', "['scp', '-q', a, b]",
                     # pm-sshseam-8: and these, which it missed before
                     'ssh nas uptime', 'ssh -- "$HOST" true', 'ssh uses true', 'ssh they "$H"', "argv = ('ssh', host, 'true')", 'x = ["env", "ssh", host]',
                     "subprocess.run(['/usr/bin/ssh', '-p', port, host, cmd])", "os.execvp('ssh', argv)", "cmd = f'ssh {host} true'",
                     'RSYNC_RSH=ssh rsync -a src/ "$H:dst/"', 'BORG_RSH=${rsh:-ssh} borg list', "restic -o sftp.command='ssh nas -s sftp' snapshots",
                     "rclone --sftp-ssh 'ssh x' lsd r:", 'restic -o rclone.program=ssh -o rclone.args=nas', '/usr/local/bin/ssh -T "$H"',
                     'GIT_SSH_COMMAND="$dir/ssh" git fetch', "subprocess.Popen('ssh nas true', shell=True)", "os.system('scp a nas:b')",
                     "subprocess.check_call(cmd + ['ssh'])", 'sshfs nas:/srv /mnt', 'BORG_RSH="$mine" borg list', 'export RSYNC_RSH=$x',
                     # and these, which the first widening missed: other ways of naming ssh, a path at the end of the line, a host that is
                     # also a word of prose, and what starts ssh with no ssh word at all
                     'rsync -a --rsh=ssh src/ "$H:dst/"', "rsync -a --rsh 'ssh -p 2' a b", 'export GIT_SSH=/usr/bin/ssh', 'GIT_SSH=$w git fetch',
                     'git -c core.sshCommand=ssh fetch', 'autossh -M 0 -N "$H"', 'x=/usr/bin/ssh', 'ssh remote uptime', 'ssh config',
                     'out=$(ssh remote uptime)', 'scp a "$H":b', 'ssh to "$H" true', 'ssh is nas:true', 'rsync -a src/ "$H:dst/"',
                     'rsync -a src/ nas:/dst/', 'restic -r "sftp:$H:/repo" snapshots', 'borg list "$H:/repo"', 'borg list ssh://nas/./repo',
                     # sshsmall#7: a login in the host, a repository in its variable, a quoted ssh as the command, ssh found by which, git's own ssh
                     'rsync -a src/ "$USER@$H:dst/"', 'rsync -a src/ "${U}@${H}:dst/"', 'rsync -a src/ backup@nas:/dst/', 'borg list "$USER@$H:/repo"',
                     'RESTIC_REPOSITORY=sftp:nas:/x restic snapshots', 'export BORG_REPO="ssh://nas/./repo"', 'BORG_REPO=$U@$H:/repo borg list',
                     'export RESTIC_REPOSITORY="sftp:$H:/r"', '"ssh" -p 22 "$H" true', "'scp' -q a \"$H\":b", 'if "ssh" "$H" true; then',
                     '$(which ssh) "$H" true', 'out=$("$(which ssh)" -T "$H")', '`which ssh` -T "$H"', 'git clone nas:/srv/repo.git',
                     'git clone --mirror "$USER@$H:/srv/repo.git" d', 'git -C "$d" fetch backup@nas:repo.git', 'git pull ssh://nas/srv/repo.git',
                     'git push "$H:/srv/repo.git" HEAD', 'git remote add backup nas:/srv/repo.git', 'git remote set-url origin git+ssh://nas/r',
                     # and these, which that missed: git with an option that takes a value before the URL, git's other ways to a remote,
                     # a quoted ssh in a Python string or after a word that runs the command, and a host that is an f-string piece
                     'git clone --depth 1 nas:/srv/repo.git d', 'git clone -b main nas:/srv/repo.git d', 'git clone -o up nas:/srv/repo.git',
                     'git clone --filter=blob:none nas:/srv/repo.git', 'git ls-remote nas:/srv/repo.git', 'git archive --remote=nas:/x HEAD',
                     'git archive --remote "$H:/x" HEAD', 'git submodule add nas:/x', 'git submodule add -b main "$H:/x" sub',
                     "lines.append('\"ssh\" -p 22 \"$H\" true')", "cmd = f'\"ssh\" -T {h}'", 'timeout 5 "ssh" nas', 'env "ssh" nas',
                     'nohup "ssh" nas true', 'time "ssh" nas true', 'out += \'\\n"ssh" -T "$H"\'', '{ "ssh" nas true; }', "f'rsync -a src/ {host}:dst/'",
                     "f'git clone {host}:/srv/r.git'", "f'borg list {user}@{host}:/repo'", "f'rsync -a src/ {self.host}:dst/'",
                     # and these, which that missed: git as argv, remote add's -t and -m, push's --repo=, clone's -u, a host:path whose
                     # quote closes before the colon or whose host is a bracketed IPv6 literal, a repository in a Python environment, and a
                     # quoted ssh after a word that runs it with its options, or with a word of prose and then an argument
                     "['git', 'clone', 'nas:/srv/r.git']", "['git', '-C', d, 'fetch', '--depth', '1', f'{host}:/r']", "['git', 'pull', 'ssh://nas/r']",
                     'git remote add -t main b nas:/srv/r.git', 'git remote add -m main b nas:/srv/r.git', 'git push --repo=nas:/r',
                     'git clone -u /usr/bin/git-upload-pack nas:/r', 'rsync -a src/ "$H":/dst/', 'rsync -a src/ "root@[fd00::5]:/dst/"',
                     'borg list "$H":/repo', 'git clone "$H":/r d', "env = {'BORG_REPO': 'nas:/repo'}", "env['RESTIC_REPOSITORY'] = 'sftp:nas:/r'",
                     "os.environ['BORG_REPO'] = f'{host}:/repo'", 'time -p "ssh" nas', 'xargs "ssh" nas', 'xargs -0 "scp" -q', 'env A=1 "ssh" nas',
                     'timeout -k 2 5 "ssh" nas', '"scp" a "$H":b',
                     # and these, which that missed: rsync and Borg as argv with an f-string host:path, and a quoted ssh after sudo or
                     # exec with an option that takes a value
                     "subprocess.run(['rsync', '-a', src, f'{host}:{dst}'])", "['rsync', '-a', 'src/', f'{user}@{host}:/dst/']",
                     "['borg', 'list', f'{host}:/repo']", 'sudo -u x "ssh" nas', 'exec -a x "ssh" nas', 'sudo -u "$U" -g g "ssh" nas',
                     'env -u HOME "ssh" nas',
                     # and these, which that missed: git as argv with an f-string option before the URL; and git with another git word
                     # between it and the subcommand (the guard reads from the last one)
                     "['git', 'clone', f'--depth={depth}', f'{host}:/r', d]", "['git', 'fetch', '--depth', '1', f'--branch={b}', 'nas:/r']",
                     "['git', 'clone', '-c', f'-x', 'nas:/r']", 'git -C /srv/git clone nas:/r', "['git', '-C', 'git', 'clone', 'nas:/r']",
                     'git -C git archive --remote=nas:/x HEAD',
                     # and these, which that lost: a quoted git between git and the subcommand that starts no match of its own
                     # (no comma after it), as a work tree in a directory named git
                     "['git', '-C', os.path.join(base, 'git'), 'clone', 'nas:/r']", "['git', '-C', str(root / 'git'), 'clone', f'{host}:/r']",
                     "['git', '-C', cfg.get('git'), 'clone', 'nas:/r']", "['git', '-C', 'git' + d, 'clone', 'nas:/r']"):
            with self.subTest(line=line):
                stray, _ = self.scan([('new.py', line), ('sub/new.py', line)])
                self.assertEqual({x.split(':')[0] for x in stray}, {'new.py', 'sub/new.py'}, stray)
        # a covered ssh covers itself, not another one beside it on the line
        stray, _ = self.scan([('moves.py', 'ssh "$kex" -p 22 a; ssh -o BatchMode=yes b')])
        self.assertEqual(stray, ["moves.py:1: 'ssh -' in ssh \"$kex\" -p 22 a; ssh -o BatchMode=yes b"])
        self.assertEqual(self.scan([('moves.py', 'ssh "$kex" -p 22 a')])[0], [])
        # and what only names it is not a site
        for line in ("return saved['ssh']", "kind == 'ssh'", "'ssh': ssh_status", 'echo "use ssh to log in"', "s = body.get('ssh')",
                     'x = 1  # then ssh nas uptime', 'rclone serve sftp --stdio "$R"', 'systemctl reload ssh 2>/dev/null', 'ssh-keygen -l -f k',
                     "subprocess.run(['ssh-keygen', '-Y', 'verify'])", "'/api/crypto/ssh'", 'help="NFS/SMB/rclone/sshfs mounts"',
                     'ssh runs it with the prompt', 'ssh signs with the key', '(ssh missing, a timeout)', 'its ssh program adds at each call',
                     'kind is ssh or serial', 'rsync -a "$cur/" "$want/"', 'rsync --server --sender . src/', "if 'rsync failed' in output:",
                     'rsync -a rsync://nas/mod/ d/', 'rsync -a nas::mod/ d/', 'borg list /srv/repo', 'restic -r s3:bucket/x snapshots',
                     "so its ssh uses OpenSSH's default", "what its ssh uses'", 'so any ssh they run takes',
                     # sshsmall#7: a name for ssh is no site (SSH = 'ssh' only labels it), nor git to a local, https or named remote, a
                     # refspec, a repository variable at a local path, a quoted ssh compared or in prose, or which asking only whether it is there
                     "SSH = 'ssh'", 'git clone https://forge/x.git d', 'git fetch origin', 'git push origin HEAD:main', 'git clone /srv/repo.git d',
                     'git remote add origin https://forge/x.git', 'BORG_REPO=/srv/borg borg list', 'export RESTIC_REPOSITORY="$repo"',
                     'RESTIC_REPOSITORY=s3:bucket/x restic snapshots', "if kind == 'ssh':", '"ssh" is the kind', "'ssh' in kinds",
                     "if 'ssh' == kind:", "if 'ssh' != kind:",
                     'which ssh >/dev/null || exit 1', 'rsync -a "$USER/" "$want/"',
                     # nor git to a refspec after an option that takes no value, nor a quoted ssh that is a dict key or in prose, nor
                     # rsync between f-string paths (a quoted ssh in a list or tuple is found: it reads as argv, so a kind there is covered)
                     'git push -u origin HEAD:main', 'git fetch --prune origin', 'git fetch -j 4 origin', "x = {'ssh': 1, 'sftp': 2}",
                     'f"{kind!r}: \'ssh\' is the kind"', "'\"ssh\" is the kind'", "f'rsync -a {src}/ {dst}/'",
                     # nor git as argv to a named remote, a refspec, or a local path, nor git's -u, -t or -m where they take no URL after
                     "['git', 'push', 'origin', 'HEAD:main']", "['git', 'push', '-u', 'origin', 'HEAD:main']", "['git', 'fetch', '-j', '4', 'origin']",
                     "['git', 'log', '--format=%H:%s']", "['git', 'show', 'HEAD:path']", "subprocess.run(['git', 'push', remote, 'HEAD:main'])",
                     "['git', 'clone', '/srv/r.git', d]", 'git push -u /srv/repo HEAD:main', 'git remote add -t main origin https://forge/x.git',
                     "env = {'BORG_REPO': '/srv/borg'}", "if 'rsync' in out and d[0]:", 'rsync -a "$src/" "[$dst]/"',
                     "by its agent's mode ('ssh' or 'monitoring')", '"ssh" or "serial"'):
            with self.subTest(line=line):
                self.assertEqual(self.scan([('new.py', line)])[0], [])

    def test_a_long_line_that_starts_nothing_is_read_in_time(self):
        # each line has many words that two pieces of the pattern could both take (an option and its value, an option alone): when
        # whitespace or an option could be split more than one way, a line with no site behind it took time that doubled with every
        # word, so one such line would hang this guard. Read in a child, so a slow pattern fails here instead of hanging the run
        n = 200
        lines = ["cmd = ['git', 'fetch', " + "'--depth', '1', " * n + "remote]", "cmd = ['git', 'fetch', " + "'--depth', " * n + "remote]",
                 "cmd = ['git', 'clone', " + "'-c', " * n + "x]", 'git remote add ' + '-t ' * n + 'x', 'git clone ' + '-u ' * n + 'x',
                 'git fetch ' + '--depth ' * n + 'x', 'timeout ' + '-k ' * n + '5 x', 'sudo ' + '-u ' * n + 'x', 'sudo ' + '-u A=1 ' * n + 'x',
                 'exec ' + '-a -a ' * n + 'x', 'env ' + 'A=1 ' * n + 'x', 'rsync a ' + '${a}.' * n + ' x', 'ssh ' + 'to ' * n,
                 # and many git words with a subcommand after each: when the words between git and its subcommand could take another
                 # git, each git tried every later subcommand and from each read to the end of the line, in time that grew with the
                 # cube of the words (a line of 400 took more than 20 s)
                 'git ' + 'fetch --depth git --depth ' * 2 * n, "['git', " + "'fetch', '--depth', 'git', '--depth', " * 2 * n + ']',
                 'git ' + 'clone -b git -b ' * 2 * n, 'git archive --remote x ' * 2 * n,
                 # and a quoted git that starts no match (no comma after it), which the words before the subcommand may take
                 "['git', " + "'fetch', '--depth', f('git'), '--depth', " * 2 * n + ']']
        child = ('import json, re, sys\n'
                 'found, starts, lines = json.load(sys.stdin)\n'
                 'for line in lines:\n'
                 '    list(re.compile(found).finditer(line)), list(re.compile(starts).finditer(line))\n')
        began = time.monotonic()
        try:
            subprocess.run([sys.executable, '-I', '-c', child], input=json.dumps([self.FOUND.pattern, self.STARTS.pattern, lines]), text=True,
                           check=True, timeout=20)
        except subprocess.TimeoutExpired:
            self.fail('SiteGuard took more than 20 s over a few long lines with no site: a piece of FOUND or STARTS backtracks')
        self.assertLess(time.monotonic() - began, 20)


# ── pqssh-sites: scripts that run on a host ──────────────────────────
class HostScripts(Db):
    """sf_kex_opt, sf_kex_for and kex_for as a host runs them, against stand-in ssh binaries of OpenSSH 8.0 and 10.6."""

    def sh(self, body: str, kex=OPENSSH_10, version='OpenSSH_10.6p2, OpenSSL 3.5.7 1 Jul 2026', env=None):
        bin_dir = self.tmp / f'bin-{len(kex)}'
        if not bin_dir.exists():
            stand_ins(bin_dir, kex, version)
        return subprocess.run(['bash', '-c', 'set -u\n' + pqpolicy.SHELL_FN + pqpolicy.KEX_FOR + body], capture_output=True, text=True, timeout=30,
                              env={'PATH': f'{bin_dir}:/usr/bin:/bin', **(env or {})})

    def test_a_new_openssh_gets_the_policy_list_in_the_policy_order(self):
        got = self.sh('sf_kex_opt strict; sf_kex_opt prefer; sf_kex_opt prefer diffie-hellman-group14-sha1 no-such-kex')
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(got.stdout.split(), ['-o' + STRICT, '-o' + PREFER, '-o' + PREFER + ',diffie-hellman-group14-sha1'])

    def test_an_old_openssh_stops_a_strict_ssh_and_says_how_to_fix_it(self):
        old = ('OpenSSH_8.0p1, OpenSSL 1.1.1k  FIPS 25 Mar 2021')
        got = self.sh('sf_kex_opt strict', OPENSSH_80, old)
        self.assertEqual((got.returncode, got.stdout), (1, ''))
        self.assertIn('this host has no post-quantum SSH key exchange (OpenSSH_8.0p1', got.stderr)
        self.assertIn('upgrade OpenSSH here to 9.0 or later', got.stderr)
        got = self.sh('sf_kex_opt prefer', OPENSSH_80, old)
        self.assertEqual(got.stdout.strip(), '-oKexAlgorithms=' + ','.join(pqpolicy.CLASSICAL_KEX))
        # storageforge-job: the word ssh refuses to start with, never an empty one
        got = self.sh('kex_for strict', OPENSSH_80, old)
        self.assertEqual(got.stdout.strip(), pqpolicy.REFUSED_WORD)
        real = shutil.which('ssh', path='/usr/bin:/bin:/usr/sbin')
        if real:
            r = subprocess.run([real, '-F', '/dev/null', '-G', pqpolicy.REFUSED_WORD, 'example.invalid'], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(r.returncode, 0, 'the real ssh refuses the word')
            self.assertIn('KexAlgorithms', r.stderr)

    def test_the_destination_decides_strict_or_prefer(self):
        body = 'for d in nas scan@old storageforge-deploy@10.0.0.6 "[10.0.0.6]" 10.0.0.66; do sf_kex_for "$d"; done'
        self.assertEqual(self.sh(body).stdout.split(), ['strict'] * 5, 'unset: everything is strict')
        self.assertEqual(self.sh(body, env={'SF_KEX_PREFER': 'old 10.0.0.6'}).stdout.split(), ['strict', 'prefer', 'prefer', 'prefer', 'strict'])
        self.assertEqual(self.sh(body, env={'SF_KEX_PREFER': '*'}).stdout.split(), ['prefer'] * 5)

    def test_the_functions_pass_shellcheck(self):
        f = self.tmp / 'fn.sh'
        f.write_text('#!/bin/bash\n' + pqpolicy.SHELL_FN + pqpolicy.KEX_FOR + 'sf_kex_opt "$(sf_kex_for "$1")"; kex_for strict\n')
        self.assertEqual(subprocess.run(['bash', '-n', str(f)]).returncode, 0)
        if SHELLCHECK:
            r = subprocess.run([SHELLCHECK, '-S', 'warning', '-s', 'bash', str(f)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)

    def test_a_move_script_carries_the_decision_for_each_source(self):
        pqpolicy.grant(self.conn, 'host', 'pc', 'NAS appliance with OpenSSH 8.4', 'gabe')
        plan = moves.normalize({'name': 'p', 'steps': [{'id': 1, 'method': 'copy', 'src': {'host': 'pc', 'path': '/mnt/docs'},
                                                         'dst': {'host': 'nas', 'path': '/mnt/backup/docs'}},
                                                        {'id': 2, 'method': 'copy', 'src': {'host': 'old', 'path': '/srv/a'},
                                                         'dst': {'host': 'nas', 'path': '/mnt/backup/a'}}]})
        text = moves.script(self.conn, plan)
        self.assertEqual(text.count('sf_kex_opt() {'), 1, 'defined once')
        self.assertIn("SF_KEX_PREFER='pc 10.0.0.7'\n", text)
        f = self.tmp / 'move.sh'
        f.write_text(text)
        self.assertEqual(subprocess.run(['bash', '-n', str(f)]).returncode, 0)
        if SHELLCHECK:          # errors only: the move script's own style warnings are older than this, and the functions pass warnings (above)
            r = subprocess.run([SHELLCHECK, '-S', 'error', '-s', 'bash', str(f)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout[-2000:])
        # the decision as the script itself makes it, for each source login it names
        logins = re.findall(r'S_SRC_LOGIN=\(([^)]*)\)', text)
        self.assertTrue(logins, 'the script names its sources')
        prefer = re.search(r'^SF_KEX_PREFER=.*$', text, re.M).group(0)
        got = self.sh(f'{prefer}\nS_SRC_LOGIN=({logins[0]})\nfor l in "${{S_SRC_LOGIN[@]}}"; do sf_kex_for "$l"; done')
        self.assertEqual(got.stdout.split(), ['prefer', 'strict'], logins)

    def test_the_remote_node_tunnel_needs_post_quantum(self):
        text = remotes.install_script('n1', 1, ('sf.example', 2222), 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOe', 'PRIVATE', 'ssh-ed25519 AAAAC3Nz x',
                                      'ssh-ed25519 AAAAC3Nz s', 'ssh-ed25519 AAAAC3Nz d', 1900000000,
                                      pqsign.public_line(pqsign.LocalSigner.from_seed(bytes(32)).public, 'storageforge:deploy-signing-mldsa87'))
        self.assertEqual(text.count('sf_kex_opt() {'), 1)
        self.assertIn('if KEX=$(sf_kex_opt strict); then', text)
        self.assertRegex(text, r'exec \$\(command -v ssh\) .* \$KEX -o BatchMode=yes')
        f = self.tmp / 'remote.sh'
        f.write_text(text)
        self.assertEqual(subprocess.run(['bash', '-n', str(f)]).returncode, 0)
        if SHELLCHECK:
            r = subprocess.run([SHELLCHECK, '-S', 'warning', '-s', 'bash', str(f)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout[-2000:])


class PlanChecks(Db):
    """A job's hosts that offer classical key exchange only are named at plan time, before an installed script refuses at its first ssh."""

    def items(self):
        plan = moves.normalize({'name': 'p', 'steps': [{'id': 1, 'method': 'copy', 'src': {'host': 'old', 'path': '/srv/a'},
                                                         'dst': {'host': 'nas', 'path': '/mnt/backup/a'}}]})
        return [(x['level'], x['text']) for x in moves.check(self.conn, plan)['steps'][0]['items'] if 'key exchange' in x['text']]

    def test_classical_only_is_critical_under_strict_and_less_otherwise(self):
        self.assertEqual(self.items(), [], 'never probed: nothing to say')
        pqpolicy.record(self.conn, 'host', 'old', 22, '10.0.0.6', ['curve25519-sha256', 'ecdh-sha2-nistp256'], 'SSH-2.0-OpenSSH_8.0')
        (level, text), = self.items()
        self.assertEqual(level, 'crit')
        self.assertEqual(text, 'the source old offers no post-quantum key exchange (offer: curve25519-sha256,ecdh-sha2-nistp256). ' + pqpolicy.REMEDY)
        pqpolicy.grant(self.conn, 'host', 'old', 'replaced in January', 'gabe')
        self.assertEqual(self.items(), [('note', 'the source old offers classical key exchange only: used under the exception gabe granted: replaced in January')])
        pqpolicy.revoke(self.conn, 'host', 'old')
        pqpolicy.set_policy_mode(self.conn, 'prefer', 'gabe')
        self.assertEqual([lvl for lvl, _ in self.items()], ['warn'])
        pqpolicy.record(self.conn, 'host', 'old', 22, '10.0.0.6', ['mlkem768x25519-sha256', 'curve25519-sha256'], 'SSH-2.0-OpenSSH_10.0')
        self.assertEqual(self.items(), [])


# ── pqssh-probe ──────────────────────────────────────────────────────
class Probe(unittest.TestCase):
    """The probe against a Python server that sends what it is told: everything a host sends is a claim."""

    def probe(self, data: bytes, hold: float = 0.0, timeout: float = 2.0) -> tuple[dict, bytes]:
        with FakeServer(data, hold) as s:
            start = time.monotonic()
            got = pqpolicy.probe('127.0.0.1', s.port, timeout)
            self.took = time.monotonic() - start
        return got, s.heard

    def test_a_post_quantum_offer_after_lines_before_the_banner(self):
        names = ['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'curve25519-sha256', 'ext-info-s', 'kex-strict-s-v00@openssh.com']
        got, heard = self.probe(b'Welcome to the lab\r\nno login here\r\nSSH-2.0-OpenSSH_10.0\r\n' + kexinit_packet(names))
        self.assertEqual(heard, b'SSH-2.0-StorageForge_probe\r\n')
        self.assertEqual(got, {'banner': 'SSH-2.0-OpenSSH_10.0', 'offered': names, 'pq': names[:2], 'error': None})

    def test_a_classical_offer(self):
        got, _ = self.probe(b'SSH-2.0-dropbear_2022.83\r\n' + kexinit_packet(['curve25519-sha256', 'diffie-hellman-group14-sha256']))
        self.assertEqual((got['offered'], got['pq'], got['error']), (['curve25519-sha256', 'diffie-hellman-group14-sha256'], [], None))

    def test_names_that_are_not_algorithm_names_are_dropped(self):
        got, _ = self.probe(b'SSH-2.0-x\r\n' + kexinit_packet(['$(reboot)', 'Curve25519-SHA256', 'a' * 65, '<b>', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512']))
        self.assertEqual(got['offered'], ['sntrup761x25519-sha512'])

    def test_refusals(self):
        long_line = b'x' * 300 + b'\r\n'
        cases = {
            'longer than 255 bytes': long_line + b'SSH-2.0-x\r\n',
            'within the first 8 KiB': b'hello\r\n' * 2000,
            'does not speak SSH 2': b'SSH-1.5-old\r\n',
            'characters it may not': b'SSH-2.0-x\x01y\r\n' + kexinit_packet(['curve25519-sha256']),
            'claims 1000000 bytes': b'SSH-2.0-x\r\n' + struct.pack('>I', 1_000_000) + b'\x04' * 64,
            'claims 2 bytes': b'SSH-2.0-x\r\n' + struct.pack('>I', 2) + b'\x00\x00',
            'closed the connection': b'SSH-2.0-x\r\n' + struct.pack('>I', 500) + b'\x04' + b'\x14' * 50,
            'not a key exchange offer': b'SSH-2.0-x\r\n' + kexinit_packet(['curve25519-sha256'], kind=21),
            'impossible padding': b'SSH-2.0-x\r\n' + struct.pack('>I', 40) + b'\xff' + b'\x14' * 39,
            'before it said SSH': b'HTTP/1.1 400 Bad Request\r\n\r\n',
        }
        for why, data in cases.items():
            with self.subTest(why):
                got, _ = self.probe(data)
                self.assertIn(why, got['error'])
                self.assertEqual((got['offered'], got['pq']), ([], []))

    def test_a_truncated_name_list_and_garbage_in_it(self):
        body = bytes([20]) + b'\x00' * 16 + struct.pack('>I', 5000) + b'curve25519-sha256'
        with self.assertRaisesRegex(pqpolicy.ProbeError, 'truncated'):
            pqpolicy.parse_kexinit(body)
        with self.assertRaisesRegex(pqpolicy.ProbeError, 'not ASCII'):
            pqpolicy.parse_kexinit(bytes([20]) + b'\x00' * 16 + name_list('curve25519-sha256,mlém'.encode()))
        rnd = random.Random(4253)
        for _ in range(3000):           # whatever comes, a ProbeError or a list of clean names, never anything else
            data = bytes([20]) + bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 80)))
            try:
                names = pqpolicy.parse_kexinit(data)
            except pqpolicy.ProbeError:
                continue
            self.assertTrue(all(pqpolicy.NAME_RE.fullmatch(n) for n in names), names)

    def test_a_silent_server_and_a_closed_port_end_in_time(self):
        got, _ = self.probe(b'', hold=1.5, timeout=0.5)
        self.assertLess(self.took, 2)
        self.assertIn('timed out', got['error'])
        got = pqpolicy.probe('127.0.0.1', free_port(), 1)
        self.assertTrue(got['error'])
        self.assertEqual(got['offered'], [])


class ProbeStored(Db):
    def test_check_now_stores_it_and_the_state_follows(self):
        with FakeServer(b'SSH-2.0-OpenSSH_8.7\r\n' + kexinit_packet(['curve25519-sha256', 'ecdh-sha2-nistp256'])) as s:
            self.conn.execute("UPDATE hosts SET ssh_host = '127.0.0.1', ssh_port = :p WHERE hostname = 'old'", {'p': s.port})
            st = pqpolicy.probe_subject(self.conn, 'host', 'old', timeout=2)
        self.assertEqual((st['status'], st['kex'], st['offer']['banner']), ('refused', None, 'SSH-2.0-OpenSSH_8.7'))
        pqpolicy.grant(self.conn, 'host', 'old', 'RHEL 9 until the step runs', 'gabe')
        st = pqpolicy.subject_state(self.conn, 'host', 'old')
        self.assertEqual((st['status'], st['kex'], st['exception']['reason']), ('exception', 'curve25519-sha256', 'RHEL 9 until the step runs'))
        o = pqpolicy.overview(self.conn)
        self.assertEqual({(x['subject'], x['status']) for x in o['subjects']}, {('nas', 'unknown'), ('old', 'exception'), ('pc', 'unknown'), ('sw', 'unknown')})


# ── pqssh-errors ─────────────────────────────────────────────────────
class Refusals(Db):
    def test_the_refusal_is_explained_and_its_offer_recorded(self):
        msg = pqpolicy.note_refusal(REFUSAL.format(addr='10.0.0.6'), '10.0.0.6', 22, self.conn)
        self.assertEqual(msg, '10.0.0.6 offers no post-quantum key exchange (offer: curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,'
                              'diffie-hellman-group14-sha256). Upgrade OpenSSH on it (9.0+ offers sntrup761x25519, '
                              '9.9+ mlkem768x25519), or grant an exception for it (by its address, for a host not scanned yet). On RHEL 9 '
                              'the ssh-pq-kex step can enable sntrup761: grant a temporary exception first so the step can reach it, and '
                              'remove it once the step has run.')
        row, = pqpolicy.offers(self.conn, 'host', 'old')
        self.assertEqual((row['source'], row['classical'][:2], row['pq']), ('ssh', ['curve25519-sha256', 'curve25519-sha256@libssh.org'], []))
        self.assertEqual(pqpolicy.subject_state(self.conn, 'host', 'old')['status'], 'refused')
        self.assertIsNone(pqpolicy.note_refusal('Permission denied (publickey).', '10.0.0.6', 22, self.conn), 'another error is left as it is')
        hostile = 'Unable to negotiate with 10.0.0.6 port 22: no matching key exchange method found. Their offer: $(id),<script>,curve25519-sha256'
        self.assertIn('(offer: curve25519-sha256)', pqpolicy.note_refusal(hostile, '10.0.0.6', 22, self.conn))
        # a host that offers post-quantum key exchange this client does not know: the fix is on this side
        mine = pqpolicy.explain('Unable to negotiate with 10.0.0.6 port 22: no matching key exchange method found. Their offer: mlkem768x25519-sha256')
        self.assertIn('offers post-quantum key exchange (mlkem768x25519-sha256), but none this OpenSSH knows', mine)

    def test_a_scan_and_a_device_say_what_to_do(self):
        self.use()
        (self.bin / 'refuse').write_text(REFUSAL.format(addr='10.0.0.6') + '\n')
        with self.assertRaisesRegex(RemoteError, r'^10\.0\.0\.6 offers no post-quantum key exchange \(offer: curve25519-sha256,'):
            remote.Transport(host='10.0.0.6', user='scan').run('true')
        # a device's offer is long, and the refusal starts before it
        offer = ','.join(OPENSSH_80[:12]) + ',' + ','.join(f'x{n}-sha1@example.com' for n in range(30))
        (self.bin / 'refuse').write_text(f'Unable to negotiate with 10.0.0.9 port 22: no matching key exchange method found. Their offer: {offer}\n')
        with self.assertRaisesRegex(RemoteError, r'^10\.0\.0\.9 offers no post-quantum key exchange \(offer: diffie-hellman-group1-sha1,'):
            nettransport.NetworkTransport('10.0.0.9', 'admin', 'routeros', connect_timeout=2)
        self.assertEqual(pqpolicy.offers(self.conn, 'device', 'sw')[0]['offered'][0], 'diffie-hellman-group1-sha1')


# ── against the real sshd and ssh of this machine ────────────────────
class LocalSshd:
    """An unprivileged sshd on 127.0.0.1 with a throwaway host key, its files under etc. Logs in nobody."""

    def __init__(self, case, root: Path, include: bool = True, head: str = '', tail: str = ''):
        self.etc = root / 'etc'
        (self.etc / 'sshd_config.d').mkdir(parents=True, exist_ok=True)
        if not (self.etc / 'ssh_host_ed25519_key').exists():
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(self.etc / 'ssh_host_ed25519_key')], check=True)
        self.port = free_port()
        inc = f'Include {self.etc}/sshd_config.d/*.conf\n' if include else ''
        self.config = self.etc / 'sshd_config'
        self.config.write_text(f'{head}{inc}Port {self.port}\nListenAddress 127.0.0.1\nHostKey {self.etc}/ssh_host_ed25519_key\n'
                               f'PidFile {self.etc}/pid\nUsePAM no\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n'
                               f'AuthorizedKeysFile none\nLogLevel ERROR\n{tail}')
        self.proc = subprocess.Popen([SSHD, '-D', '-e', '-f', str(self.config)], stderr=subprocess.DEVNULL)
        case.addCleanup(self.stop)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                case.skipTest('sshd would not start here')
            with socket.socket() as s:
                if s.connect_ex(('127.0.0.1', self.port)) == 0:
                    return
            time.sleep(0.05)
        case.skipTest('sshd did not listen')

    def stop(self):
        with contextlib.suppress(OSError, ValueError):
            os.kill(int((self.etc / 'pid').read_text()), 15)
        self.proc.kill()
        self.proc.wait()

    def offered(self, until=None) -> list[str]:
        """What it offers now, without the strict-kex and extension markers. until: wait for that list (after a reload)."""
        for _ in range(100):
            got = pqpolicy.probe('127.0.0.1', self.port, 2)
            names = [n for n in got['offered'] if not pqpolicy.PSEUDO_KEX.match(n)]
            if until is None or names == until:
                return names
            time.sleep(0.1)
        return names


def real_ssh_kex() -> list[str]:
    real = shutil.which('ssh', path='/usr/bin:/bin:/usr/sbin')
    return subprocess.run([real, '-Q', 'kex'], capture_output=True, text=True).stdout.split() if real else []


class RealSshd(Db):
    """The probe and a refusal, with the real sshd and ssh."""

    def setUp(self):
        super().setUp()
        if not os.path.exists(SSHD):
            self.skipTest('no sshd')
        pqpolicy.forget_local()

    def test_the_probe_reads_what_a_real_sshd_offers(self):
        d = LocalSshd(self, self.tmp / 'a')
        got = pqpolicy.probe('127.0.0.1', d.port)
        self.assertIsNone(got['error'])
        self.assertTrue(got['banner'].startswith('SSH-2.0-OpenSSH_'), got['banner'])
        self.assertEqual(got['pq'][0], 'mlkem768x25519-sha256', 'OpenSSH 10 offers ML-KEM first')
        d2 = LocalSshd(self, self.tmp / 'b', tail='KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n')
        self.assertEqual(d2.offered(), ['curve25519-sha256', 'ecdh-sha2-nistp256'])

    def test_a_real_refusal_is_explained_and_recorded_and_post_quantum_negotiates(self):
        d = LocalSshd(self, self.tmp / 'a', tail='KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n')
        self.conn.execute("UPDATE hosts SET ssh_host = '127.0.0.1', ssh_port = :p WHERE hostname = 'old'", {'p': d.port})
        t = remote.Transport(host='127.0.0.1', port=d.port, user=ME, isolated=True, known_hosts=str(self.tmp / 'kh'))
        self.addCleanup(t.close)
        with self.assertRaises(RemoteError) as caught:
            t.run('true', timeout=20)
        self.assertEqual(str(caught.exception), '127.0.0.1 offers no post-quantum key exchange (offer: curve25519-sha256,ecdh-sha2-nistp256). '
                                                + pqpolicy.REMEDY)
        row, = pqpolicy.offers(self.conn, 'host', 'old')
        self.assertEqual((row['source'], row['classical']), ('ssh', ['curve25519-sha256', 'ecdh-sha2-nistp256']))
        # an sshd that offers post-quantum key exchange: the strict client gets past the key exchange, to a login it does not have
        pq = LocalSshd(self, self.tmp / 'b')
        t2 = remote.Transport(host='127.0.0.1', port=pq.port, user=ME, isolated=True, known_hosts=str(self.tmp / 'kh2'))
        self.addCleanup(t2.close)
        with self.assertRaises(RemoteError) as caught:
            t2.run('true', timeout=20)
        self.assertIn('Permission denied', str(caught.exception))
        self.assertNotIn('key exchange', str(caught.exception))


# ── pqssh-sshd-step ──────────────────────────────────────────────────
HARNESS = r'''
set -euo pipefail
ok() { echo "ok: $*"; }; missing() { echo "missing: $*"; }; conflict() { echo "conflict: $*"; PROBLEMS=$((PROBLEMS + 1)); }
info() { echo "info: $*"; }; doing() { echo "doing: $*"; }
act() { if ((APPLY)); then echo "doing: $*"; return 0; else echo "would: $*"; return 1; fi; }
try() { "$@" || { conflict "failed: $*"; return 1; }; }
durable() { :; }; fw_tool() { :; }; fw_arm() { echo "armed $1: $2"; }
PROBLEMS=0 STAMP=20261203-120000
'''


class SshdStep(unittest.TestCase):
    """t_ssh_pq_kex against a real sshd: sshd -t and sshd -T are the real ones (through a wrapper that names its config), reloading is SIGHUP
    to it, and the offer is read back with the probe."""

    def setUp(self):
        if not os.path.exists(SSHD):
            self.skipTest('no sshd')
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = self.tmp / 'bin'
        self.bin.mkdir()
        self.pq = [k for k in pqpolicy.PQ_KEX if k in real_ssh_kex()]
        if not self.pq:
            self.skipTest('this OpenSSH has no post-quantum key exchange')

    def start(self, **kw):
        self.d = LocalSshd(self, self.tmp, **kw)
        etc = self.d.etc
        (self.bin / 'sshd').write_text(f'#!/bin/bash\nif [[ -e {self.tmp}/reject && " $* " == *" -t "* ]]; then echo "{etc}/sshd_config: terminating, 1 bad configuration options" >&2; exit 255; fi\n'
                                       f'exec {SSHD} -f {etc}/sshd_config "$@"\n')
        (self.bin / 'systemctl').write_text(f'#!/bin/bash\necho "systemctl $*" >>{self.tmp}/calls\n[[ "$*" == "reload sshd" ]] && exec kill -HUP "$(cat {etc}/pid)"\nexit 1\n')
        for name in ('sshd', 'systemctl'):
            (self.bin / name).chmod(0o755)
        self.before = self.d.offered()
        return self.d

    def step(self, apply=True, mode='pq-only', state='present', roll=''):
        task = changes.normalize({'name': 'p', 'tasks': [{'type': 'ssh-pq-kex', 'host': 'lab', 'params': {'mode': mode, 'state': state, 'rollback': roll}}]})['tasks'][0]
        words = [str(task['params'][a]) for a in changes.ARGS['ssh-pq-kex']]
        got = subprocess.run(['bash', '-c', HARNESS + f'APPLY={int(apply)}\n' + steps_pqssh.BASH + '\nt_ssh_pq_kex ' + ' '.join(shlex.quote(w) for w in words)
                              + '\nexit $((PROBLEMS > 0))\n'], capture_output=True, text=True, timeout=60,
                             env={**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}', 'SF_SSH_DIR': str(self.d.etc), 'SF_PQKEX_STATE': str(self.tmp / 'state')})
        return got.returncode, got.stdout + got.stderr

    @property
    def dropin(self) -> Path:
        return self.d.etc / 'sshd_config.d' / '10-storageforge-pq-kex.conf'

    def effective(self) -> str:
        out = subprocess.run([str(self.bin / 'sshd'), '-T'], capture_output=True, text=True).stdout
        return next(line.split()[1] for line in out.splitlines() if line.lower().startswith('kexalgorithms '))     # 10.6 writes KexAlgorithms

    def reloads(self) -> int:
        f = self.tmp / 'calls'
        return f.read_text().count('reload sshd') if f.exists() else 0

    def test_pq_only_report_apply_and_again(self):
        self.start()
        self.assertTrue(set(self.before) - set(pqpolicy.PQ_KEX), 'a default sshd offers classical too')
        code, out = self.step(apply=False)
        self.assertEqual(code, 0, out)
        self.assertIn(f'would: make sshd offer pq-only key exchange: {",".join(self.pq)}', out)
        self.assertEqual((self.dropin.exists(), self.reloads()), (False, 0), 'a report changes nothing')
        code, out = self.step()
        self.assertEqual(code, 0, out)
        self.assertIn(f'ok: sshd offers pq-only key exchange: {",".join(self.pq)}', out)
        self.assertIn(f'KexAlgorithms {",".join(self.pq)}\n', self.dropin.read_text())
        self.assertEqual(self.effective(), ','.join(self.pq))
        self.assertEqual(self.d.offered(until=self.pq), self.pq, 'the running sshd offers it after the reload')
        # a client with classical key exchange only is turned away
        r = subprocess.run(['ssh', '-F', '/dev/null', '-o', 'KexAlgorithms=curve25519-sha256', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5',
                            '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null', '-p', str(self.d.port), '127.0.0.1', 'true'],
                           capture_output=True, text=True, timeout=20)
        self.assertIn('no matching key exchange method found', r.stderr)
        code, out = self.step()
        self.assertIn('ok: sshd offers pq-only key exchange', out)
        self.assertEqual(self.reloads(), 1, 'a second run changes nothing and reloads nothing')
        self.assertFalse((self.tmp / 'state').exists() and any((self.tmp / 'state').iterdir()), 'no copy is kept without a rollback timer')

    def test_pq_first_keeps_the_classical_ones_after_and_absent_takes_it_away(self):
        self.start()
        before = self.effective()
        code, out = self.step(mode='pq-first')
        self.assertEqual(code, 0, out)
        want = self.pq + [k for k in before.split(',') if k not in pqpolicy.PQ_KEX and k not in self.pq]
        self.assertEqual(self.effective(), ','.join(want))
        code, out = self.step(mode='pq-only')         # from pq-first: the list it had before the step is in the drop-in
        self.assertEqual((code, self.effective()), (0, ','.join(self.pq)), out)
        code, out = self.step(mode='pq-first')
        self.assertEqual((code, self.effective()), (0, ','.join(want)), out)
        code, out = self.step(state='absent')
        self.assertEqual(code, 0, out)
        self.assertFalse(self.dropin.exists())
        self.assertEqual(self.effective(), before)
        self.assertEqual(self.d.offered(until=self.before), self.before)
        code, out = self.step(state='absent')
        self.assertIn('ok: sshd has no key exchange setting from StorageForge', out)

    def test_a_drop_in_without_its_before_line_is_worked_out_again(self):
        # bash-5: a hand-made drop-in (or one an earlier version marked "before: none") does not say what sshd offered before it
        self.start()
        before = self.effective()
        want = self.pq + [k for k in before.split(',') if k not in pqpolicy.PQ_KEX and k not in self.pq]
        for header in ('', '# before: none\n'):
            with self.subTest(header=header):
                self.dropin.write_text(f'{header}KexAlgorithms {",".join(self.pq)}\n')
                for _ in range(2):
                    code, out = self.step(mode='pq-first')
                    self.assertEqual((code, self.effective()), (0, ','.join(want)), out)
                    self.assertIn(f'ok: sshd offers pq-first key exchange: {",".join(want)}', out)
                    self.assertIn(f'# before: {before}\n', self.dropin.read_text())
                    self.assertNotIn('none', self.dropin.read_text())
        # pq-only from such a drop-in records the list too, so a later pq-first has it
        self.dropin.write_text(f'KexAlgorithms {",".join(self.pq)}\n')
        code, out = self.step()
        self.assertEqual((code, self.effective()), (0, ','.join(self.pq)), out)
        self.assertIn(f'# before: {before}\n', self.dropin.read_text())
        # where sshd -T cannot answer without it, pq-first refuses and changes nothing
        self.dropin.write_text(f'KexAlgorithms {",".join(self.pq)}\n')
        wrapper = (self.bin / 'sshd').read_text()
        (self.bin / 'sshd').write_text(wrapper.replace('exec ', 'if [[ " $* " == *" -T -f "* ]]; then exit 255; fi\nexec ', 1))
        code, out = self.step(mode='pq-first')
        self.assertEqual(code, 1, out)
        self.assertIn('does not say what sshd offered before it, and sshd -T without it gives nothing', out)
        self.assertEqual(self.dropin.read_text(), f'KexAlgorithms {",".join(self.pq)}\n')
        # a before line naming something this OpenSSH does not know never reaches KexAlgorithms
        (self.bin / 'sshd').write_text(wrapper)
        self.dropin.write_text(f'# before: curve25519-sha256,bogus-kex@example.com\nKexAlgorithms {",".join(self.pq)}\n')
        code, out = self.step(mode='pq-first')
        self.assertEqual((code, self.effective()), (0, ','.join(self.pq + ['curve25519-sha256'])), out)

    def test_an_sshd_config_without_the_include_gets_one_at_the_top(self):
        self.start(include=False)
        rest = self.d.config.read_text()
        code, out = self.step()
        self.assertEqual(code, 0, out)
        self.assertIn('and Include sshd_config.d at the top of', out)
        self.assertEqual(self.d.config.read_text(), f'Include {self.d.etc}/sshd_config.d/*.conf\n' + rest)
        self.assertEqual(self.effective(), ','.join(self.pq))

    def test_a_host_without_post_quantum_is_refused_and_left_alone(self):
        self.start()
        stand_ins(self.bin, OPENSSH_80, 'OpenSSH_8.0p1, OpenSSL 1.1.1k  FIPS 25 Mar 2021')
        main = self.d.config.read_text()
        code, out = self.step()
        self.assertEqual(code, 1)
        self.assertIn('conflict: this host has no post-quantum key exchange (OpenSSH_8.0p1', out)
        self.assertIn('Nothing is changed', out)
        self.assertEqual((self.dropin.exists(), self.d.config.read_text(), self.reloads()), (False, main, 0))

    def test_a_rejected_change_and_an_overruled_one_are_put_back(self):
        self.start()
        main = self.d.config.read_text()
        (self.tmp / 'reject').touch()
        code, out = self.step()
        self.assertEqual(code, 1)
        self.assertIn('conflict: sshd -t rejected it, so everything was put back', out)
        # the files as they were, and the running sshd offering what it did (putting back reloads it, with the same files)
        self.assertEqual((self.dropin.exists(), self.d.config.read_text(), self.d.offered(until=self.before)), (False, main, self.before))
        (self.tmp / 'reject').unlink()
        self.d.stop()
        # an earlier KexAlgorithms line wins over the drop-in: sshd -T says so, and nothing is kept
        self.start(head='KexAlgorithms curve25519-sha256\n')
        main = self.d.config.read_text()
        code, out = self.step()
        self.assertEqual(code, 1)
        self.assertIn('an earlier line of its configuration wins. Everything was put back', out)
        self.assertEqual((self.dropin.exists(), self.d.config.read_text(), self.d.offered(until=['curve25519-sha256'])), (False, main, ['curve25519-sha256']))

    def test_the_rollback_timer_puts_it_back(self):
        self.start()
        code, out = self.step(roll='10')
        self.assertEqual(code, 0, out)
        armed = re.search(r'armed 10: sh (\S+/restore\.sh)', out)
        self.assertTrue(armed, out)
        self.assertTrue(self.dropin.exists())
        r = subprocess.run(['sh', armed.group(1)], capture_output=True, text=True, env={**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}'})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.dropin.exists(), 'the timer took the drop-in away')
        self.assertEqual(self.d.offered(until=self.before), self.before)

    def test_the_step_passes_bash_n_and_shellcheck_and_warns_at_plan_time(self):
        f = self.tmp / 'step.sh'
        f.write_text('#!/bin/bash\n' + HARNESS + 'APPLY=1\n' + steps_pqssh.BASH + '\nt_ssh_pq_kex pq-only present 10\n')
        self.assertEqual(subprocess.run(['bash', '-n', str(f)]).returncode, 0)
        if SHELLCHECK:
            r = subprocess.run([SHELLCHECK, '-S', 'warning', '-s', 'bash', str(f)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)
        said = []
        steps_pqssh._check(None, None, {'name': 'lab'}, {'mode': 'pq-only', 'state': 'present', 'rollback': ''}, lambda lvl, t: said.append((lvl, t)))
        self.assertIn(('warn', 'pq-only refuses every client without post-quantum key exchange: paramiko-based tools, PuTTY before 0.78, OpenSSH clients '
                               'before 9.0 and many appliances can no longer log in. Stage a rollback timer to be safe'), said)
        self.assertIn('PuTTY before 0.78', changes.TYPES['ssh-pq-kex']['help'])


# ── pqssh-check-and-ui: the security check ───────────────────────────
class SecurityCheck(Db):
    def test_the_check_reads_the_probe_and_names_the_step(self):
        self.assertEqual(security.ssh_pq_kex(self.conn, 'old')[0], 'unknown')
        pqpolicy.record(self.conn, 'host', 'old', 22, '10.0.0.6', ['curve25519-sha256'], 'SSH-2.0-OpenSSH_8.0')
        result, detail = security.ssh_pq_kex(self.conn, 'old')
        self.assertEqual(result, 'fail')
        self.assertIn('ssh-pq-kex step', detail)
        pqpolicy.record(self.conn, 'host', 'old', 22, '10.0.0.6', ['mlkem768x25519-sha256', 'curve25519-sha256', 'kex-strict-s-v00@openssh.com'])
        result, detail = security.ssh_pq_kex(self.conn, 'old')
        self.assertEqual(result, 'fail', 'strict: classical is still offered')
        self.assertIn('ssh-pq-kex step (pq-only)', detail)
        pqpolicy.set_policy_mode(self.conn, 'prefer', 'gabe')
        self.assertEqual(security.ssh_pq_kex(self.conn, 'old'), ('pass', 'offers mlkem768x25519-sha256'))
        pqpolicy.set_policy_mode(self.conn, 'strict', 'gabe')
        pqpolicy.record(self.conn, 'host', 'old', 22, '10.0.0.6', ['mlkem768x25519-sha256', 'ext-info-s'])
        self.assertEqual(security.ssh_pq_kex(self.conn, 'old')[0], 'pass')

    def test_it_counts_in_the_standard_and_a_reconverge_stages_the_step(self):
        pqpolicy.record(self.conn, 'host', 'old', 22, '10.0.0.6', ['curve25519-sha256'], 'SSH-2.0-OpenSSH_8.0')
        with mock.patch.object(security, 'measurement', return_value={'measured_at': 1}):
            status = security.compliance_status(self.conn, 'old', 'nist-800-53')
            row, = [c for c in status['checks'] if c['id'] == 'ssh_pq_kex']
            self.assertEqual((row['result'], row['control']), ('fail', 'SC-8(1), SC-13'))
            tasks, _ = secplus.reconverge_tasks(self.conn, 'old', 'nist-800-53', only={'ssh_pq_kex'})
        self.assertEqual(tasks, [{'type': 'ssh-pq-kex', 'host': 'old', 'params': {'mode': 'pq-only', 'state': 'present', 'rollback': '10'}, 'note': 'nist-800-53: ssh_pq_kex'}])


# ── pqssh-check-and-ui: the routes ───────────────────────────────────
class Routes(Base):
    """/api/crypto/ssh through the Flask test client, signed in as admin1 unless a test says otherwise."""

    def setUp(self):
        super().setUp()
        pqpolicy.forget_local()
        self.addCleanup(pqpolicy.forget_local)
        self.addCleanup(pqpolicy.bind, None)
        self.conn.execute("""INSERT INTO network_devices (name, platform, address, port, transport, username, legacy, created_by, created_at)
                             VALUES ('sw', 'routeros', '10.0.0.9', 22, 'default', 'admin', 0, 'test', 1)""")

    def audits(self, action):
        return [json.loads(r[0]) for r in self.conn.all('SELECT detail_json FROM audit_log WHERE action = :a ORDER BY audit_id', {'a': action})]

    def test_the_policy_takes_an_admin_a_fresh_password_and_a_touch(self):
        r = self.client.get('/api/crypto/ssh')
        self.assertEqual((r.status_code, r.get_json()['policy'], r.get_json()['pq_kex']), (200, 'strict', list(pqpolicy.PQ_KEX)))
        self.assertEqual(self.client.put('/api/crypto/ssh/policy', json={'mode': 'never'}).status_code, 400)
        r = self.client.put('/api/crypto/ssh/policy', json={'mode': 'prefer'})
        self.assertEqual((r.status_code, r.get_json()), (200, {'policy': 'prefer'}))
        self.assertEqual(pqpolicy.policy_mode(self.conn), 'prefer')
        self.assertEqual(self.audits('crypto.ssh_kex.policy'), [{'from': 'strict', 'to': 'prefer'}])
        with self.client.session_transaction() as s:
            s['auth_at'] = 0
        r = self.client.put('/api/crypto/ssh/policy', json={'mode': 'strict'})
        self.assertEqual((r.status_code, r.get_json().get('reauth')), (403, True))
        with self.client.session_transaction() as s:
            s['auth_at'] = time.time()
        webauthn.add_key(self.conn, 'admin1', {'credential_id': webauthn.b64u(b'k1'), 'public_key': webauthn.b64u(b'p' * 65), 'sign_count': 0}, 'YubiKey')
        r = self.client.put('/api/crypto/ssh/policy', json={'mode': 'strict'})
        self.assertEqual((r.status_code, r.get_json().get('webauthn')), (403, True))
        self.assertEqual(pqpolicy.policy_mode(self.conn), 'prefer', 'nothing changed without the touch')
        with self.client.session_transaction() as s:
            s['webauthn_at'] = time.time()
        self.assertEqual(self.client.put('/api/crypto/ssh/policy', json={'mode': 'strict'}).status_code, 200)

    def test_exceptions_are_granted_and_removed_with_their_reason(self):
        for body, why in (({'type': 'host', 'subject': '*', 'reason': 'all of them'}, 'no wildcard'), ({'type': 'host', 'subject': 'nas'}, 'needs a reason'),
                          ({'type': 'vm', 'subject': 'nas', 'reason': 'x y z'}, 'host or device'), ({'type': 'host', 'subject': 'ghost', 'reason': 'x y z'}, 'not a known')):
            r = self.client.post('/api/crypto/ssh/exceptions', json=body)
            self.assertEqual(r.status_code, 400, body)
            self.assertIn(why, r.get_json()['error'])
        r = self.client.post('/api/crypto/ssh/exceptions', json={'type': 'host', 'subject': 'nas', 'reason': 'QNAP firmware 5.1', 'days': 14})
        self.assertEqual(r.status_code, 201, r.get_json())
        self.assertEqual((r.get_json()['subject'], r.get_json()['granted_by']), ('nas', 'web:admin1'))
        self.assertEqual(self.audits('crypto.ssh_kex.exception')[0]['reason'], 'QNAP firmware 5.1')
        st = self.client.get('/api/crypto/ssh/host/nas').get_json()
        self.assertEqual(st['exception']['reason'], 'QNAP firmware 5.1')
        self.assertEqual(self.client.post('/api/crypto/ssh/exceptions', json={'type': 'device', 'subject': 'sw', 'reason': 'RouterOS 7'}).status_code, 201)
        self.assertEqual(self.client.get('/api/crypto/ssh/device/sw').get_json()['exception']['reason'], 'RouterOS 7')
        self.assertEqual(self.client.get('/api/crypto/ssh/host/ghost').status_code, 400)
        r = self.client.delete('/api/crypto/ssh/exceptions/host/nas')
        self.assertEqual((r.status_code, r.get_json()['removed']['reason']), (200, 'QNAP firmware 5.1'))
        self.assertEqual(self.audits('crypto.ssh_kex.exception_removed')[0]['reason'], 'QNAP firmware 5.1')
        self.assertEqual(self.client.delete('/api/crypto/ssh/exceptions/host/nas').status_code, 404)
        self.assertEqual(self.client.delete('/api/crypto/ssh/exceptions/vm/nas').status_code, 400)
        with self.client.session_transaction() as s:
            s['auth_at'] = 0
        self.assertEqual(self.client.delete('/api/crypto/ssh/exceptions/device/sw').status_code, 403)
        self.assertEqual(self.client.post('/api/crypto/ssh/exceptions', json={'type': 'host', 'subject': 'nas', 'reason': 'again'}).status_code, 403)

    def test_check_now_reads_the_offer(self):
        with FakeServer(b'SSH-2.0-OpenSSH_10.0\r\n' + kexinit_packet(['mlkem768x25519-sha256', 'curve25519-sha256'])) as s:
            self.conn.execute("UPDATE hosts SET ssh_host = '127.0.0.1', ssh_port = :p WHERE hostname = 'nas'", {'p': s.port})
            r = self.client.post('/api/crypto/ssh/probe', json={'type': 'host', 'subject': 'nas'})
        self.assertEqual(r.status_code, 200, r.get_json())
        got = r.get_json()
        self.assertEqual((got['status'], got['kex'], got['still_classical'], got['probe']['banner']), ('pq', 'mlkem768x25519-sha256', True, 'SSH-2.0-OpenSSH_10.0'))
        self.assertEqual(self.audits('crypto.ssh_kex.probe')[0]['pq'], ['mlkem768x25519-sha256'])
        overview = self.client.get('/api/crypto/ssh').get_json()
        self.assertIn({'subject': 'nas', 'status': 'pq'}, [{k: x[k] for k in ('subject', 'status')} for x in overview['subjects']])
        self.conn.execute("UPDATE hosts SET ssh_host = '127.0.0.1', ssh_port = :p WHERE hostname = 'nas'", {'p': free_port()})
        self.conn.execute("UPDATE network_devices SET address = '127.0.0.1', port = :p", {'p': free_port()})
        r = self.client.post('/api/crypto/ssh/probe', json={'all': True})      # in the background now (fixsshpolicy, web-3)
        self.assertEqual(r.status_code, 202)
        for _ in range(100):
            p = self.client.get('/api/crypto/ssh').get_json()['probe_all']
            if not p['running']:
                break
            time.sleep(0.1)
        self.assertEqual((p['count'], p['done'], p['errors']), (2, 2, 2))
        rows = {(x['subject'], x['port']) for x in pqpolicy.offers(self.conn)}
        self.assertTrue({'nas', 'sw'} <= {n for n, _ in rows}, rows)

    def test_who_may_do_what(self):
        users.create(self.conn, 'viewer1', PW, 'viewer')
        users.create(self.conn, 'oper1', PW, 'operator')
        users.create(self.conn, 'search1', PW, 'search')
        self.login('search1')
        self.assertEqual(self.client.get('/api/crypto/ssh').status_code, 403)
        self.assertEqual(self.client.get('/api/crypto/ssh/host/nas').status_code, 403)
        self.login('viewer1')
        self.assertEqual(self.client.get('/api/crypto/ssh').status_code, 200)
        self.assertEqual(self.client.get('/api/crypto/ssh/host/nas').status_code, 200)
        self.assertEqual(self.client.post('/api/crypto/ssh/probe', json={'type': 'host', 'subject': 'nas'}).status_code, 403)
        self.login('oper1')
        for method, path, body in (('put', '/api/crypto/ssh/policy', {'mode': 'prefer'}),
                                   ('post', '/api/crypto/ssh/exceptions', {'type': 'host', 'subject': 'nas', 'reason': 'mine'}),
                                   ('delete', '/api/crypto/ssh/exceptions/host/nas', None)):
            r = getattr(self.client, method)(path, json=body) if body else getattr(self.client, method)(path)
            self.assertEqual(r.status_code, 403, path)
        self.assertEqual(pqpolicy.policy_mode(self.conn), 'strict')


# ── pqssh-check-and-ui: the CLI ──────────────────────────────────────
class Cli(Base):
    def setUp(self):
        super().setUp()
        self.addCleanup(pqpolicy.bind, None)

    def crypto(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(['--db', self.db.url, 'crypto', *argv])
        return rc, out.getvalue() + err.getvalue()

    def test_policy_exceptions_and_probe_from_the_shell(self):
        self.assertEqual(self.crypto('ssh-policy'), (0, 'SSH key exchange policy: strict\n'))
        rc, out = self.crypto('ssh-policy', 'prefer')
        self.assertEqual((rc, out), (0, 'SSH key exchange policy: prefer (was strict)\n'))
        self.assertEqual(pqpolicy.policy_mode(self.conn), 'prefer')
        rc, out = self.crypto('exceptions', 'add', 'nas', '--reason', 'Synology DSM 7.1', '--days', '30')
        self.assertEqual(rc, 0, out)
        self.assertIn('host nas: classical key exchange allowed', out)
        self.assertEqual(self.crypto('exceptions', 'add', '*', '--reason', 'all')[0], 2)
        rc, out = self.crypto('exceptions')
        self.assertIn('Synology DSM 7.1', out)
        self.assertEqual(self.crypto('exceptions', 'remove', 'nas')[0], 0)
        self.assertEqual(self.crypto('exceptions', 'remove', 'nas')[0], 1)
        actions = [r[0] for r in self.conn.all("SELECT action FROM audit_log WHERE action LIKE 'crypto.%' ORDER BY audit_id")]
        self.assertEqual(actions, ['crypto.ssh_kex.policy', 'crypto.ssh_kex.exception', 'crypto.ssh_kex.exception_removed'])
        self.crypto('ssh-policy', 'strict')
        with FakeServer(b'SSH-2.0-OpenSSH_8.0\r\n' + kexinit_packet(['curve25519-sha256'])) as s:
            self.conn.execute("UPDATE hosts SET ssh_host = '127.0.0.1', ssh_port = :p WHERE hostname = 'nas'", {'p': s.port})
            rc, out = self.crypto('probe', 'nas')
        self.assertEqual(rc, 1, 'refused: exit 1')
        self.assertRegex(out, r'host\s+nas\s+classical only: refused \(no exception\)')
        rc, out = self.crypto('status')
        self.assertEqual(rc, 1)
        self.assertIn('SSH key exchange policy: strict', out)
        self.assertEqual(self.crypto('probe')[0], 2, 'a name or --all')


# ── pqssh-check-and-ui: the page, under node ─────────────────────────
PAGE_HARNESS = r"""
const fs = require('fs'), vm = require('vm');
const [kernelPath, pagePath, configPath] = process.argv.slice(2);
const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
class Node_ {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.attrs = {}; this.style = {}; this.listeners = {}; this.className = ''; this._text = ''; this._value = undefined; this.parent = null; }
  get value() {
    if (this._value !== undefined) return this._value;
    if (this.tagName === 'SELECT') { const o = this.children.find((c) => c.tagName === 'OPTION'); return o ? o.value : ''; }
    return this.attrs.value !== undefined ? this.attrs.value : '';
  }
  set value(v) { this._value = String(v); }
  append(...kids) { for (const k of kids) { const n = typeof k === 'string' ? Object.assign(new Node_('#text'), { _text: k }) : k; n.parent = this; this.children.push(n); } }
  after(n) { const p = this.parent; n.parent = p; p.children.splice(p.children.indexOf(this) + 1, 0, n); }
  remove() { if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this); this.parent = null; }
  replaceChildren(...kids) { this.children = []; this._text = ''; this.append(...kids); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] ?? null; }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(t, f) { (this.listeners[t] ||= []).push(f); }
  fire(t) { return Promise.all((this.listeners[t] || []).map((f) => f({ type: t, target: this, stopPropagation() {}, preventDefault() {} }))); }
  querySelector(sel) { return this.all().slice(1).find((n) => sel.startsWith('.') && n.className.split(' ').includes(sel.slice(1))) || null; }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(''); }
  set textContent(v) { this.children = []; this._text = String(v); }
  all() { return [this, ...this.children.flatMap((c) => c.all())]; }
}
function Option(text, value) { const o = new Node_('option'); o.append(text); o.attrs.value = value; return o; }
const sent = [];
const held = new Set(config.held);
const queue = JSON.parse(JSON.stringify(config.answers));
const ctx = {
  console, document: { createElement: (t) => new Node_(t) }, Option, btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
  atob: (s) => Buffer.from(s, 'base64').toString('binary'), Uint8Array, String, JSON, Promise, Number, Object,
  navigator: { credentials: { get: async (o) => { sent.push({ path: 'navigator.credentials.get', method: 'TOUCH', body: { challenge: o.publicKey.challenge.length } });
    const b = new Uint8Array([1, 2, 3]).buffer; return { rawId: b, response: { clientDataJSON: b, authenticatorData: b, signature: b } }; } } },
  api: async (path, opts = {}) => {
    sent.push({ path, method: opts.method || 'GET', body: opts.body ? JSON.parse(opts.body) : null });
    const key = `${opts.method || 'GET'} ${path}`;
    let a = queue[key] !== undefined ? queue[key] : queue[path];
    if (Array.isArray(a)) a = a.length > 1 ? a.shift() : a[0];
    if (a && a.__error) { const e = new Error(a.__error); e.status = a.status || 400; e.body = a.body || null; throw e; }
    return { json: async () => (a === undefined ? { ok: true } : a) };
  },
  can: (p) => held.has(p), sfOnClick: (b, fn) => { b.addEventListener('click', fn); return b; },
  fmtDate: (t) => (t ? new Date(t * 1000).toISOString().slice(0, 10) : ''), confirmDialog: async () => true,
};
vm.createContext(ctx);
const kernel = fs.readFileSync(kernelPath, 'utf8');
const start = kernel.indexOf('function sfNode(');
vm.runInContext(kernel.slice(start, kernel.indexOf('\n}\n', start) + 3), ctx);
vm.runInContext(fs.readFileSync(pagePath, 'utf8'), ctx, { filename: 'pqsshview.js' });
const settle = () => new Promise((ok) => setTimeout(ok, 0));
const byText = (root, tag, t) => root.all().filter((n) => n.tagName === tag && n.textContent === t);
const byLabel = (root, l) => root.all().find((n) => n.attrs['aria-label'] === l);
const buttons = (root) => root.all().filter((n) => n.tagName === 'BUTTON').map((n) => n.textContent);
(async () => {
  const out = {};
  await (new Function('ctx', 'out', 'settle', 'byText', 'byLabel', 'buttons', `return (async () => { ${config.scenario} })();`))(ctx, out, settle, byText, byLabel, buttons);
  out.sent = sent;
  process.stdout.write(JSON.stringify(out));
})().catch((e) => { console.error(e.stack); process.exit(1); });
"""


def run_page(held, answers, scenario):
    node = shutil.which('node')
    if not node:
        raise unittest.SkipTest('node is not installed')
    with tempfile.TemporaryDirectory() as tmp:
        js, cfg = Path(tmp) / 'harness.js', Path(tmp) / 'config.json'
        js.write_text(PAGE_HARNESS)
        cfg.write_text(json.dumps({'held': held, 'answers': answers, 'scenario': scenario}))
        got = subprocess.run([node, str(js), str(STATIC / 'kernel.js'), str(STATIC / 'pqsshview.js'), str(cfg)], capture_output=True, text=True, timeout=30)
    if got.returncode:
        raise AssertionError(got.stderr)
    return json.loads(got.stdout)


LINE = """
  const box = ctx.pqKexLine('host', 'nas'); await settle(); await settle();
  out.text = box.all()[1].textContent; out.cls = box.all()[1].className; out.buttons = buttons(box);
  if (out.buttons.includes('Grant exception')) {
    await byText(box, 'BUTTON', 'Grant exception')[0].fire('click');
    byLabel(box, 'Reason').value = 'QNAP firmware 5.1'; byLabel(box, 'Days until it expires').value = '30';
    await byText(box, 'BUTTON', 'Grant')[0].fire('click'); await settle();
  }
  if (out.buttons.includes('Check now')) { await byText(box, 'BUTTON', 'Check now')[0].fire('click'); await settle(); out.after = box.textContent; }
"""


class Page(unittest.TestCase):
    """pqsshview.js as a browser runs it: the line on a host's panel and the policy card, with api() answered here."""
    REFUSED = {'subject_type': 'host', 'subject': 'nas', 'policy': 'strict', 'status': 'refused', 'kex': None, 'exception': None, 'still_classical': True,
               'offer': {'offered': ['curve25519-sha256'], 'pq': [], 'classical': ['curve25519-sha256'], 'error': None}}
    PQ = {**REFUSED, 'status': 'pq', 'kex': 'mlkem768x25519-sha256', 'still_classical': False, 'offer': {'offered': ['mlkem768x25519-sha256'], 'pq': ['mlkem768x25519-sha256'], 'classical': []}}

    def test_a_refused_host_offers_check_now_and_grant_exception_to_an_admin(self):
        got = run_page(['hosts.view', 'scans.run', 'settings.manage'],
                       {'/api/crypto/ssh/host/nas': self.REFUSED, '/api/crypto/ssh/probe': {**self.PQ, 'probe': {'error': None}}}, LINE)
        self.assertEqual(got['text'], 'Key exchange: classical only: refused (no exception)')
        self.assertIn('st-failed', got['cls'])
        self.assertEqual(got['buttons'], ['Check now', 'Grant exception'])
        grant, = [s for s in got['sent'] if s['path'] == '/api/crypto/ssh/exceptions']
        self.assertEqual((grant['method'], grant['body']), ('POST', {'type': 'host', 'subject': 'nas', 'reason': 'QNAP firmware 5.1', 'days': 30}))
        probe, = [s for s in got['sent'] if s['path'] == '/api/crypto/ssh/probe']
        self.assertEqual(probe['body'], {'type': 'host', 'subject': 'nas'})
        self.assertIn('Key exchange: post-quantum (mlkem768x25519-sha256)', got['after'])

    def test_a_viewer_sees_the_line_and_no_buttons(self):
        got = run_page(['hosts.view'], {'/api/crypto/ssh/host/nas': self.PQ}, LINE)
        self.assertEqual((got['text'], got['buttons']), ('Key exchange: post-quantum (mlkem768x25519-sha256)', []))
        ex = {**self.REFUSED, 'status': 'exception', 'kex': 'curve25519-sha256',
              'exception': {'granted_by': 'web:gabe', 'granted_at': 1764720000, 'expires_at': None, 'reason': 'QNAP <b>firmware</b>'}}
        got = run_page(['hosts.view', 'settings.manage'], {'/api/crypto/ssh/host/nas': ex}, LINE)
        self.assertEqual(got['text'], 'Key exchange: classical only (curve25519-sha256): exception granted by web:gabe on 2025-12-03: QNAP <b>firmware</b>')
        self.assertEqual(got['buttons'], [], 'it has its exception already')

    def test_the_policy_card_saves_with_a_touch_and_removes_an_exception(self):
        overview = {'policy': 'strict', 'pq_kex': list(pqpolicy.PQ_KEX), 'controller': {'pq': ['mlkem768x25519-sha256']},
                    'exceptions': [{'subject_type': 'device', 'subject': 'sw', 'reason': 'RouterOS 7', 'granted_by': 'web:gabe', 'granted_at': 1764720000,
                                    'expires_at': 1764720000 + 86400, 'expired': False}],
                    'subjects': [{'status': 'pq'}, {'status': 'refused'}, {'status': 'refused'}]}
        scenario = """
          let reloads = 0;
          const card = await ctx.pqPolicyCard(() => { reloads += 1; });
          out.text = card.textContent; out.buttons = buttons(card);
          const sel = byLabel(card, 'SSH key exchange policy'); sel.value = 'prefer';
          await byText(card, 'BUTTON', 'Save policy')[0].fire('click'); await settle();
          await byText(card, 'BUTTON', 'Remove')[0].fire('click'); await settle();
          out.reloads = reloads;
          const ro = await ctx.pqPolicyCard();
          out.readonly = ro ? buttons(ro) : null;
        """
        answers = {'/api/crypto/ssh': overview, 'PUT /api/crypto/ssh/policy': [{'__error': 'touch your security key first', 'status': 403, 'body': {'webauthn': True}}, {'policy': 'prefer'}],
                   '/api/security/webauthn/assert/begin': {'challenge': 'AAAA', 'allowCredentials': [{'id': 'AQID', 'type': 'public-key'}]}}
        got = run_page(['security.view', 'settings.manage', 'hosts.view', 'devices.view'], answers, scenario)
        self.assertIn('1 post-quantum · 2 classical only: refused (no exception)', got['text'])
        self.assertIn('RouterOS 7', got['text'])
        self.assertEqual(got['buttons'], ['Save policy', 'Remove', 'Grant exception…'])
        order = [(s['method'], s['path']) for s in got['sent']]
        self.assertEqual(order[1:7], [('PUT', '/api/crypto/ssh/policy'), ('POST', '/api/security/webauthn/assert/begin'), ('TOUCH', 'navigator.credentials.get'),
                                      ('POST', '/api/security/webauthn/assert/finish'), ('PUT', '/api/crypto/ssh/policy'), ('DELETE', '/api/crypto/ssh/exceptions/device/sw')])
        self.assertEqual(got['sent'][5]['body'], {'mode': 'prefer'})
        self.assertEqual(got['reloads'], 2)
        self.assertEqual(run_page(['security.view'], {'/api/crypto/ssh': overview}, scenario.replace("await byText(card, 'BUTTON', 'Save policy')[0].fire('click'); await settle();", '')
                                  .replace("await byText(card, 'BUTTON', 'Remove')[0].fire('click'); await settle();", ''))['buttons'], [])
        self.assertIsNone(run_page([], {}, 'out.card = await ctx.pqPolicyCard();')['card'], 'nothing without security.view')


if __name__ == '__main__':
    unittest.main()
