"""Consoles: a terminal in the browser on a host or VM, over SSH by LAN or Tailscale, or its serial console through
its libvirt host, plus the command that opens its graphical console in virt-viewer.

Who: the console.open permission (admins only, as built in), with the password typed in the last few minutes for each
session. A session belongs to the account that opened it: nobody else can read it or type into it, admins included.

What is kept: every session is in the audit log when it opens and when it ends (who, host, kind, route, address, how
long, bytes each way, why it ended). With recording on (off unless an admin turns it on), the whole session is kept as an
asciicast v2 file, input and output with their timing, for console.recordings to list and download. A recording holds
whatever was typed, passwords included, and says so where it is turned on.

How: ssh (or virsh console) runs on a pseudo-terminal of its own here. The browser long-polls for output and posts what
is typed: no WebSocket, so it works with the plain HTTP server and any proxy in front of it. Keys come from the vault, by
a binding that allows "console", through a private agent that is torn down once the login is made. Only a host key a
scan already confirmed is accepted: over Tailscale the key of the host's LAN address is checked (HostKeyAlias).
"""
from __future__ import annotations

import errno
import fcntl
import ipaddress
import json
import os
import pty
import re
import secrets
import signal
import struct
import subprocess
import termios
import threading
import time
from collections import deque
from pathlib import Path

MAX_SESSIONS = 4              # per person: one admin with four consoles open does not lock the others out
MAX_ALL_SESSIONS = 16         # in all: each open console holds a server thread while it waits for output
IDLE = 15 * 60                # a session nobody typed into or read from for this long is closed
MAX_LIFE = 8 * 3600
BUFFER = 1 << 20              # output kept for a reader that fell behind
WAIT = 20                     # how long one output request waits for something to send
AGENT_HOLD = 60               # the private agent lives this long after ssh starts: enough to log in, then gone
SETTINGS_KEY = 'console'
DEFAULTS = {'record': False, 'keep_days': 90}
VM = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.+-]{0,63}')      # never a leading dash: virsh would read the name as an option
_REGISTRY: dict[str, 'Session'] = {}
_LOCK = threading.Lock()


class ConsoleError(RuntimeError):
    pass


# ── where a host can be reached ──────────────────────────────────────
def routes(conn, host: str) -> list[dict]:
    """The addresses a console can use: the LAN address the host is scanned at, and its address on each private network a scan
    saw it on, named for that network (overlays.network_of): Tailscale on tailscale0, NetBird on wt0, the StorageForge network on
    sf0. An address in 100.64.0.0/10 on an interface that says nothing is 'overlay', a private network, and no longer Tailscale."""
    from . import overlays, readings
    from .db import loads
    row = conn.all('SELECT host_id, ssh_host, ssh_port FROM hosts WHERE lower(hostname) = lower(:h)', {'h': host})
    if not row:
        raise LookupError(f'{host} has not been scanned')
    hid, lan, port = row[0]
    out = [{'route': 'lan', 'label': 'LAN', 'address': lan, 'port': port or 22}] if lan else []
    net = loads(conn.scalar('SELECT data_json FROM host_network WHERE host_id = :h', {'h': hid}) or '{}') or {}
    # what each tool on the host said is its own interface and address: Nebula's interface can have any name, and Netmaker's too
    infra = readings.data(conn, host, 'infra') or {}
    access = infra.get('access') if isinstance(infra, dict) else None
    known = overlays.interfaces_of(access.get('overlays') if isinstance(access, dict) else None)
    for iface in net.get('interfaces') or []:
        for a in iface.get('addresses') or []:
            try:
                ip = ipaddress.ip_address(a.get('ip') or '')
            except ValueError:
                continue
            network = overlays.network_of(iface.get('name'), str(ip), known)
            # one route per network: a host's second address on the same one reaches the same sshd
            if ip.version == 4 and network and not any(r['address'] == str(ip) or r['route'] == network for r in out):
                out.append({'route': network, 'label': overlays.label(network), 'address': str(ip), 'port': port or 22})
    # The StorageForge network is offered by what the index holds, not by an interface's name: only where this controller and the
    # host are members that confirm each other by key, and then first, so it is what a console uses unless another is chosen.
    # (The bridge of the StorageForge containers is also called sf0 on the machine that runs them.)
    from . import sfnetwork
    out = [r for r in out if r['route'] != 'storageforge']
    try:
        ours = sfnetwork.route(conn, host)
    except Exception:
        ours = None
    if ours:
        out.insert(0, {'route': 'storageforge', 'label': overlays.label('storageforge'), 'address': ours, 'port': port or 22})
    # the host's other verified paths (hostpaths.py), after these; the key checked is still the one pinned for its own address
    from . import hostpaths
    have = {r['address'] for r in out}
    for p in hostpaths.ordered([hostpaths._row(r) for r in hostpaths.stored(conn, hid) if r['kind'] != 'sfnet' and r['verified']]):
        if p.address not in have:
            out.append({'route': f'path-{p.path_id}', 'label': p.label, 'address': p.address, 'port': port or 22, 'dial_port': p.port})
            have.add(p.address)
    if conn.scalar('SELECT require_sfnet FROM hosts WHERE host_id = :h', {'h': hid}):
        # under lockdown: the private network only, and break-glass where its recorded method applies: the LAN address while the
        # host's lifeline is open (it opened SSH to the controller's LAN address by itself). A hypervisor console is the serial kind.
        lan_route = next((r for r in out if r['route'] == 'lan'), None)
        out = [r for r in out if r['route'] == 'storageforge']
        from . import lockdown
        if lan_route and lockdown.lifeline_open(conn, host):
            out.append({**lan_route, 'route': 'breakglass', 'label': 'Break-glass (lifeline)', 'breakglass': 'lifeline'})
    return out


def _own_address(conn, host: str) -> str | None:
    """The address the host's key is pinned under, whichever route carries the console."""
    return conn.scalar('SELECT ssh_host FROM hosts WHERE lower(hostname) = lower(:h)', {'h': host})


def serial_via(conn, host: str) -> dict | None:
    """Where the serial console of a VM is reached: its scanned libvirt, Proxmox, Incus or Xen host, or this machine
    when the VM is one of its own libvirt domains or Incus instances. None when no hypervisor knows it."""
    from . import digits, inframeasure
    from .clone import _libvirt_home
    from .moves import host_slug
    if not VM.fullmatch(host):
        return None
    kvm = _libvirt_home(conn, host)
    if kvm:
        return {'via': 'host', 'host': kvm}
    want = (host.lower(), host_slug(host))
    for (h,) in conn.all('SELECT hostname FROM hosts'):
        r = inframeasure.reading(conn, h) or {}
        for g in r.get('proxmox') or []:
            if g.get('kind') not in (None, 'qemu'):
                continue
            if (g.get('name') or '').lower() in want:
                vmid = digits.number(g.get('vmid'), digits.COUNT)
                if vmid and vmid > 0:
                    return {'via': 'proxmox', 'host': h, 'vmid': vmid}
        for i in r.get('incus') or []:
            name = i.get('name') or ''
            if name.lower() in want and VM.fullmatch(name):
                return {'via': 'incus', 'host': h, 'name': name}
        for x in r.get('xen') or []:
            name = x.get('name') or ''
            if name.lower() in want and VM.fullmatch(name):
                return {'via': 'xen', 'host': h, 'name': name}
    try:
        p = subprocess.run(['virsh', '-c', 'qemu:///system', 'domstate', '--domain', host], capture_output=True, text=True, timeout=10)
        if p.returncode == 0:
            return {'via': 'local', 'host': None, 'state': p.stdout.strip()}
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        p = subprocess.run(['incus', 'info', host], capture_output=True, text=True, timeout=10)
        if p.returncode == 0:
            return {'via': 'local-incus', 'host': None}
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def _serial_cmd(via: dict, host: str) -> list[str]:
    """The hypervisor command that attaches to a guest's serial console, after name/vmid checks."""
    kind = via['via']
    if kind in ('host', 'local'):
        if not VM.fullmatch(host):
            raise ConsoleError('invalid VM name')
        return ['virsh', '-c', 'qemu:///system', 'console', '--force', '--domain', host]
    if kind == 'proxmox':
        vmid = via.get('vmid')
        if not isinstance(vmid, int) or isinstance(vmid, bool) or vmid <= 0:
            raise ConsoleError('invalid Proxmox VMID')
        return ['qm', 'terminal', str(vmid), '-iface', 'serial0']
    name = via.get('name') or host
    if not VM.fullmatch(name):
        raise ConsoleError('invalid guest name')
    if kind in ('incus', 'local-incus'):
        return ['incus', 'console', name]
    if kind == 'xen':
        return ['xl', 'console', name]
    raise ConsoleError(f'unsupported serial console route: {kind}')


def viewer(conn, host: str) -> dict | None:
    """The command that opens a VM's graphical console in virt-viewer (or Remote Viewer), through SSH to its libvirt
    host: SPICE or VNC as the VM has it, at native speed, with the clipboard and resizing the browser cannot match."""
    s = serial_via(conn, host)
    if not s or s['via'] not in ('host', 'local'):
        return None
    if s['via'] == 'local':
        return {'uri': 'qemu:///system', 'vm': host, 'command': f'virt-viewer --connect qemu:///system {host}',
                'note': 'the VM runs on the machine the controller runs on: run this there, or over SSH to it with -X'}
    rows = conn.all('SELECT ssh_host, ssh_user, ssh_port FROM hosts WHERE lower(hostname) = lower(:h)', {'h': s['host']})
    addr, user, port = rows[0] if rows else (s['host'], None, 22)
    where = f'{user + "@" if user else ""}{addr}' + (f':{port}' if port and port != 22 else '')
    uri = f'qemu+ssh://{where}/system'
    return {'uri': uri, 'vm': host, 'command': f'virt-viewer --connect {uri} {host}',
            'note': f'your own SSH login to {s["host"]} is used, and it needs access to libvirt there'}


# ── settings and recordings ──────────────────────────────────────────
def settings(conn) -> dict:
    from .alerts import get_setting
    got = get_setting(conn, SETTINGS_KEY) or {}
    return {**DEFAULTS, **{k: got[k] for k in DEFAULTS if k in got}}


def save_settings(conn, body: dict, actor: str) -> dict:
    from .alerts import set_setting
    s = settings(conn)
    if 'record' in body:
        s['record'] = bool(body['record'])
    if 'keep_days' in body:
        s['keep_days'] = max(1, min(int(body['keep_days']), 3650))
    set_setting(conn, SETTINGS_KEY, s, actor)
    return s


def recordings_dir() -> Path:
    from .runner import data_dir
    d = data_dir() / 'console-recordings'
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def recordings(conn) -> list[dict]:
    prune(conn)
    out = []
    for f in sorted(recordings_dir().glob('*.cast'), reverse=True):
        try:
            head = json.loads(f.open().readline())
        except (OSError, ValueError):
            continue
        out.append({'name': f.name, 'bytes': f.stat().st_size, 'started': head.get('timestamp'), 'host': (head.get('sf') or {}).get('host'),
                    'user': (head.get('sf') or {}).get('user'), 'kind': (head.get('sf') or {}).get('kind'), 'title': head.get('title')})
    return out


def recording_path(name: str) -> Path:
    if not re.fullmatch(r'[0-9]{8}-[0-9]{6}-[a-f0-9]{12}-[A-Za-z0-9_.+-]{1,64}\.cast', name):
        raise LookupError('no such recording')
    p = recordings_dir() / name
    if not p.is_file():
        raise LookupError('no such recording')
    return p


def prune(conn):
    cut = time.time() - settings(conn)['keep_days'] * 86400
    for f in recordings_dir().glob('*.cast'):
        try:
            if f.stat().st_mtime < cut:
                f.unlink()
        except OSError:
            pass


# ── a session ────────────────────────────────────────────────────────
class Session:
    def __init__(self, owner: str, host: str, kind: str, route: str, address: str | None, cols: int, rows: int):
        self.id = secrets.token_hex(12)
        self.owner, self.host, self.kind, self.route, self.address = owner, host, kind, route, address
        self.cols, self.rows = cols, rows
        self.started = self.active = time.time()
        self.proc = None
        self.fd = None
        self.out: deque = deque()      # (seq, bytes)
        self.size = 0
        self.seq = 0
        self.cond = threading.Condition()
        self.closed = None             # why it ended, once it has
        self.bytes_in = self.bytes_out = 0
        self.rec = None
        self.rec_name = None
        self._audit = None
        self._on_close = None          # what turns off again what was turned on for this session (agentconsole.py)

    # what goes to the browser
    def _push(self, data: bytes):
        with self.cond:
            self.seq += 1
            self.out.append((self.seq, data))
            self.size += len(data)
            while self.size > BUFFER and len(self.out) > 1:
                self.size -= len(self.out.popleft()[1])
            self.bytes_out += len(data)
            self.cond.notify_all()
        self._record('o', data)

    def read_after(self, after: int, wait: float = WAIT) -> dict:
        self.active = time.time()
        deadline = time.time() + wait
        with self.cond:
            while not self.closed and (not self.out or self.out[-1][0] <= after):
                left = deadline - time.time()
                if left <= 0:
                    break
                self.cond.wait(left)
            chunks = [d for s, d in self.out if s > after]
            gap = bool(self.out) and self.out[0][0] > after + 1 and after > 0      # the reader fell behind the buffer
            return {'data': b''.join(chunks), 'next': self.seq, 'closed': self.closed, 'gap': gap}

    def write(self, data: bytes):
        if self.closed or self.fd is None:
            raise ConsoleError('this console has ended')
        self.active = time.time()
        self.bytes_in += len(data)
        self._record('i', data)
        view = memoryview(data)
        while view:
            try:
                n = os.write(self.fd, view)
            except OSError as exc:
                if exc.errno == errno.EAGAIN:
                    time.sleep(0.01)
                    continue
                raise ConsoleError('the console is not taking input') from exc
            view = view[n:]

    def resize(self, cols: int, rows: int):
        self.cols, self.rows = cols, rows
        if self.fd is not None and not self.closed:
            fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack('HHHH', rows, cols, 0, 0))
            if self.proc and self.proc.poll() is None:
                os.kill(self.proc.pid, signal.SIGWINCH)     # it has no controlling terminal, so it is told directly
        if self.rec:
            self._event('r', f'{cols}x{rows}')

    # recording: asciicast v2, one JSON event per line
    def _start_recording(self, conn, title: str):
        if not settings(conn)['record']:
            return
        prune(conn)
        self.rec_name = f'{time.strftime("%Y%m%d-%H%M%S")}-{self.id[:12]}-{self.host}.cast'
        fd = os.open(recordings_dir() / self.rec_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        self.rec = os.fdopen(fd, 'w', encoding='utf-8')
        self.rec.write(json.dumps({'version': 2, 'width': self.cols, 'height': self.rows, 'timestamp': int(self.started), 'title': title,
                                   'env': {'TERM': 'xterm-256color'},
                                   'sf': {'host': self.host, 'user': self.owner, 'kind': self.kind, 'route': self.route, 'address': self.address}}) + '\n')
        self.rec.flush()

    def _event(self, code: str, text: str):
        try:
            self.rec.write(json.dumps([round(time.time() - self.started, 6), code, text]) + '\n')
            self.rec.flush()
        except (OSError, ValueError):
            pass

    def _record(self, code: str, data: bytes):
        if self.rec:
            self._event(code, data.decode('utf-8', errors='replace'))

    # the process
    def spawn(self, argv: list[str], env: dict):
        master, slave = pty.openpty()
        fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack('HHHH', self.rows, self.cols, 0, 0))
        try:
            self.proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, env=env, start_new_session=True, close_fds=True)
        finally:
            os.close(slave)
        self.fd = master
        threading.Thread(target=self._pump, name=f'console-{self.id[:6]}', daemon=True).start()

    def _pump(self):
        head = bytearray()          # the start of what ssh said: where a refusal to connect is
        while True:
            try:
                data = os.read(self.fd, 65536)
            except OSError:
                data = b''
            if not data:
                break
            if len(head) < 4096:
                head += data[:4096 - len(head)]
            self._push(data)
        code = self.proc.wait() if self.proc else None
        if code == 255 and self.kind in ('ssh', 'serial'):
            from . import pqpolicy          # ssh refused over key exchange: the terminal says what to do, and the offer is recorded
            msg = pqpolicy.note_refusal(head.decode('utf-8', 'replace'), self.address, getattr(self, 'kex_port', None))
            if msg:
                self._push(f'\r\n{msg}\r\n'.encode())
                self.close(msg[:300])
                return
        self.close('ended' if code == 0 else f'ended (exit {code})')

    def close(self, reason: str):
        with self.cond:
            if self.closed:
                return
            self.closed = reason
            self.cond.notify_all()
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGHUP)
                self.proc.wait(timeout=3)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except OSError:
                    pass
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
        if self.rec:
            self._event('x', reason)
            self.rec.close()
            if self._audit is None and self.rec_name:      # it never opened: nothing to keep
                (recordings_dir() / self.rec_name).unlink(missing_ok=True)
                self.rec_name = None
        with _LOCK:
            _REGISTRY.pop(self.id, None)
        if self._on_close:
            done, self._on_close = self._on_close, None
            threading.Thread(target=done, name=f'console-close-{self.id[:6]}', daemon=True).start()
        if self._audit:
            self._audit('console.close', {'reason': reason, 'seconds': int(time.time() - self.started),
                                          'bytes_in': self.bytes_in, 'bytes_out': self.bytes_out, 'recording': self.rec_name})

    def info(self) -> dict:
        return {'id': self.id, 'host': self.host, 'kind': self.kind, 'route': self.route, 'address': self.address,
                'started': int(self.started), 'recording': self.rec_name, 'closed': self.closed}


def _ssh_argv(sock: str, user: str, address: str, port: int, alias: str, remote: list[str] | None = None, options: list[str] | None = None,
              kex: list[str] | None = None) -> list[str]:
    from .runner import known_hosts_path
    if kex is None:                         # the policy's key exchange for the address (pqpolicy.kex_args): never classical by default
        from . import pqpolicy
        kex = pqpolicy.kex_args(None, address, port)
    argv = ['ssh', '-F', '/dev/null', '-tt', '-p', str(port), *kex,
            '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-o', 'ServerAliveInterval=30', '-o', 'ServerAliveCountMax=4',
            # only a host key a scan already confirmed; over Tailscale, the key of the LAN address is the one checked
            '-o', 'StrictHostKeyChecking=yes', '-o', f'UserKnownHostsFile={known_hosts_path()}', '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', f'HostKeyAlias={alias}',
            '-o', f'IdentityAgent={sock}', '-o', 'IdentitiesOnly=no', '-o', 'PasswordAuthentication=no', '-o', 'KbdInteractiveAuthentication=no',
            # nothing of this machine goes along: no agent, no X11, no ports
            '-o', 'ForwardAgent=no', '-o', 'ForwardX11=no', '-o', 'ClearAllForwardings=yes',
            *(x for o in options or [] for x in ('-o', o)),          # CertificateFile, where the host is given certificates (sshcerts.py)
            '-o', 'SetEnv=TERM=xterm-256color', '--', f'{user}@{address}']
    return argv + (remote or [])


def open_session(db, conn, *, owner: str, host: str, kind: str, route: str, cols: int, rows: int, audit, user: str | None = None) -> Session:
    """audit(action, detail): writes to the audit log as the owner, against host."""
    from .remote import child_env
    from .runner import ephemeral_agent
    from .vault import NoBinding, Vault, VaultError
    if kind not in ('ssh', 'serial'):
        raise ValueError('kind is ssh or serial')
    cols, rows = max(20, min(int(cols), 500)), max(5, min(int(rows), 200))
    with _LOCK:
        open_now = [s for s in _REGISTRY.values() if not s.closed]
        if sum(1 for s in open_now if s.owner == owner) >= MAX_SESSIONS:
            raise ConsoleError(f'you have {MAX_SESSIONS} consoles open already: close one first')
        if len(open_now) >= MAX_ALL_SESSIONS:
            raise ConsoleError(f'{MAX_ALL_SESSIONS} consoles are open on this server already: try again when one closes')
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'TERM': 'xterm-256color', 'LANG': os.environ.get('LANG', 'C.UTF-8')}

    if kind == 'ssh':
        rs = routes(conn, host)
        if route == 'auto':
            # the StorageForge network when it answers, and the address scans use when it does not
            from . import sfnetwork
            usable = [r for r in rs if r['route'] != 'storageforge' or sfnetwork.via(conn, host)]
            pick = usable[0] if usable else None
        else:
            pick = next((r for r in rs if r['route'] == route), None)
        if not pick:
            raise ConsoleError(f'{host} has no {route} address in its last scan' if route != 'auto' else f'{host} has no address to reach')
        lan = _own_address(conn, host) or pick['address']
        s = Session(owner, host, 'ssh', pick['route'], pick['address'], cols, rows)
        from .remote import known_hosts_name
        # the name the key was pinned under: with another port than 22 that is [address]:port, and ssh looks an alias up as it is written
        target, alias, port, remote_cmd = pick['address'], known_hosts_name(lan, pick['port']), pick['port'], None
        bind_for, dial = lan, pick.get('dial_port')
    else:
        via = serial_via(conn, host)
        if not via:
            raise ConsoleError(f'{host} is no VM a scanned hypervisor or this machine runs')
        s = Session(owner, host, 'serial', via['via'], via['host'], cols, rows)
        serial_cmd = _serial_cmd(via, host)
        if via['via'] in ('local', 'local-incus'):
            target, dial = None, None
        else:
            r = routes(conn, via['host'])
            if not r:
                raise ConsoleError(f'{via["host"]} has no address to reach')
            from .remote import known_hosts_name
            lan = _own_address(conn, via['host']) or r[0]['address']
            target, alias, port, bind_for = r[0]['address'], known_hosts_name(lan, r[0]['port']), r[0]['port'], lan
            dial = r[0].get('dial_port')
            remote_cmd = serial_cmd

    def audited(action, detail):
        audit(action, {'session': s.id, 'kind': s.kind, 'route': s.route, 'address': s.address, **detail})
    s._audit = audited
    s._start_recording(conn, f'{host} ({s.kind}, {s.route})')

    if kind == 'serial' and target is None:
        s.spawn(serial_cmd, {**child_env(), **env})
    else:
        from . import agentmonitor
        monitoring = kind == 'ssh' and agentmonitor.monitoring_only(conn, host)
        try:
            from . import sshcerts
            from .vault import AuditLog
            if monitoring:
                # a monitoring-only host: SSH turned on for this session through storageforge-agentctl, off again when it ends
                b, cert, key = _monitoring_login(db, s, host, user, owner)
            else:
                with Vault(db, conn).unlock() as vault:
                    b = vault.resolve(bind_for, 'console')
                    # five minutes long and for this user on this host: only the login has to fall inside it
                    cert = sshcerts.login_line(vault, conn, address=bind_for, user=b.user, key_name=b.key_name, purpose='console', actor=f'web:{owner}',
                                               audit=lambda outcome, detail: AuditLog(db, conn, vault.audit_key).append(f'web:{owner}', 'ssh.certificate', outcome, bind_for, b.fingerprint, detail))
                    key = vault.decrypt_key(b.key_id, 'console')
        except NoBinding as exc:
            s._audit = None
            s.close('no console key')
            # the web UI does it now: the command alone sent people into the container as root, where it cannot reach the database
            why = str(exc).split('. Add one with')[0]
            raise ConsoleError(f'{why}. Allow it in Keys → Bindings (Console: on), or bind a key there with Web console ticked; or run '
                               'storageforge-index vault bind --actions console --key <name> --host <host> --user <user>') from None
        except VaultError as exc:
            s._audit = None
            s.close('vault locked')
            raise ConsoleError(str(exc)) from None
        from . import pqpolicy
        try:      # decided for the host the console is for (or the libvirt host a serial console goes through), with its exception
            named = pqpolicy.host_named(conn, host if kind == 'ssh' else via['host'])
            kex = pqpolicy.kex_args(conn, host if kind == 'ssh' else via['host'], port, subject_type='host' if named else None, subject=named)
        except pqpolicy.NoPQKex as exc:
            s._audit = None
            s.close('no post-quantum key exchange')
            raise ConsoleError(str(exc)) from None
        s.kex_port = b.port or port
        started = threading.Event()
        failed: list = []

        def hold_agent():
            try:
                with sshcerts.certificate_file(cert) as option, ephemeral_agent(key, ttl=AGENT_HOLD) as sock:
                    s.spawn(_ssh_argv(str(sock), b.user, target, dial or b.port or port, alias, remote_cmd, [option] if option else None, kex), env)
                    started.set()
                    deadline = time.time() + AGENT_HOLD
                    while time.time() < deadline and not s.closed:
                        time.sleep(1)
            except Exception as exc:          # VaultError and OSError: the console says why, and the audit log too
                failed.append(str(exc))
                started.set()
        threading.Thread(target=hold_agent, name=f'console-agent-{s.id[:6]}', daemon=True).start()
        started.wait(15)
        if failed or s.proc is None:
            s._audit = None      # it never opened: the caller logs the failed open
            s.close('could not start')
            raise ConsoleError(f'could not start ssh: {failed[0] if failed else "timed out"}')
    with _LOCK:
        _REGISTRY[s.id] = s
    audited('console.open', {'recording': s.rec_name, 'cols': cols, 'rows': rows})
    return s


def _monitoring_login(db, s: 'Session', host: str, user: str | None, owner: str):
    """(login, certificate, key) for a console on a monitoring-only host: a key made for this session, put in place by
    storageforge-agentctl as an account the host's admin listed, and taken out again when the session closes."""
    from types import SimpleNamespace
    from . import agentconsole
    if not user or not re.fullmatch(r'[A-Za-z0-9._-]{1,32}', user) or user.startswith('-'):
        s._audit = None
        s.close('no account named')
        raise ConsoleError(f'{host} is monitoring only: name the account to log in as, one its admin listed in /etc/storageforge-agent/console_users. '
                           'SSH is turned on for this session alone, through storageforge-agentctl, and off again after')
    try:
        gid, key = agentconsole.grant(db, host, user, f'web:{owner}')
    except agentconsole.ConsoleGrantError as exc:
        s._audit = None
        s.close('SSH could not be turned on')
        raise ConsoleError(f'SSH could not be turned on for this session: {exc}') from None
    s._on_close = lambda: agentconsole.close(db, host, gid, f'the session ended ({s.closed})')
    s.grant = gid
    return SimpleNamespace(user=user, port=None, fingerprint=None), None, key


def get(sid: str, owner: str) -> Session:
    """A session of this account. Another account's, admins' included, is not found."""
    with _LOCK:
        s = _REGISTRY.get(sid)
    if not s or s.owner != owner:
        raise LookupError('no such console')
    return s


def mine(owner: str) -> list[dict]:
    with _LOCK:
        return [s.info() for s in _REGISTRY.values() if s.owner == owner and not s.closed]


def reap():
    """Close sessions idle too long or open too long. The server calls it every half minute."""
    now = time.time()
    with _LOCK:
        all_ = list(_REGISTRY.values())
    for s in all_:
        if now - s.active > IDLE:
            s.close(f'idle for {IDLE // 60} minutes')
        elif now - s.started > MAX_LIFE:
            s.close(f'open for {MAX_LIFE // 3600} hours')


def close_all(reason: str = 'the server stopped'):
    with _LOCK:
        all_ = list(_REGISTRY.values())
    for s in all_:
        s.close(reason)
