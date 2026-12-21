"""Agentless SSH transport and the read-only commands it runs on a target host.

Nothing is installed remotely. Commands go through the system OpenSSH client
with key authentication (BatchMode, so it never prompts), and one multiplexed
master connection (ControlMaster) carries the inventory probe, the parallel
per-mount `find` streams and the optional checksum pass.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import datetime as dt
from collections import deque
from dataclasses import asdict, dataclass, field

from . import backfind, names, snapfind
from .paths import is_under  # noqa: F401  (re-exported: many modules import it from here)
from .backfind import BACKFIND
from .snapfind import SNAPFIND
from .sshwire import fingerprint_of_blob
from .stream import FIND_FORMAT

PSEUDO_FS = frozenset({
    'proc', 'sysfs', 'devtmpfs', 'devpts', 'securityfs', 'cgroup', 'cgroup2', 'pstore', 'efivarfs',
    'bpf', 'debugfs', 'tracefs', 'configfs', 'fusectl', 'hugetlbfs', 'mqueue', 'autofs', 'binfmt_misc',
    'rpc_pipefs', 'nsfs', 'selinuxfs', 'nfsd', 'squashfs', 'overlay', 'fuse.portal', 'fuse.gvfsd-fuse',
    'fuse.lxcfs', 'ramfs', 'zram',
})
TMP_FS = frozenset({'tmpfs'})
NETWORK_FS = frozenset({
    'nfs', 'nfs4', 'cifs', 'smb3', 'smbfs', 'sshfs', 'fuse.sshfs', 'fuse.rclone', 'rclone', 'davfs',
    'fuse.s3fs', 'fuse.gcsfuse', 'glusterfs', 'fuse.glusterfs', 'ceph', 'fuse.ceph', '9p', 'afs',
    'lustre', 'beegfs', 'fuse.juicefs',
})
DEFAULT_EXCLUDE_PATHS = ('/proc', '/sys', '/dev', '/run')
RECORD_PRUNED = frozenset({'.git'})        # pruned names whose own entry is still indexed
DEFAULT_EXCLUDE_NAMES = ('.git', 'node_modules', '.Trash', '.Trash-*', '__pycache__', '.snapshots', '.zfs')


def child_env() -> dict:
    """The environment for ssh and local shells: ours without STORAGEFORGE_*, so a vault or session secret given as an
    environment variable never reaches a child process (or a ProxyCommand in someone's ssh config)."""
    return {k: v for k, v in os.environ.items() if not k.startswith('STORAGEFORGE_')}


def key_fingerprint(b64: str) -> str | None:
    """OpenSSH's SHA256:… fingerprint of a base64 public key blob."""
    try:
        blob = base64.b64decode(b64, validate=True)
    except ValueError:
        return None
    return fingerprint_of_blob(blob)


def known_hosts_name(host: str, port: int | None) -> str:
    addr = host.strip('[]')
    return addr if port in (None, 22) else f'[{addr}]:{port}'


def known_host_entries(host: str, port: int | None = 22, known_hosts: str | None = None, *, raise_errors: bool = False) -> list[tuple[str, str]]:
    """The keys known_hosts pins for host:port, as (type, base64) in the file's order: the one reader of `ssh-keygen -F`. Comments and
    marker lines (@cert-authority, @revoked) are not pins and are skipped; what follows the key on its line is dropped. Without known_hosts,
    ssh-keygen reads ~/.ssh/known_hosts. Empty when nothing is pinned or the file is missing, and when ssh-keygen cannot run or hangs
    unless raise_errors (then OSError or TimeoutExpired)."""
    argv = ['ssh-keygen', '-F', known_hosts_name(host, port)] + (['-f', known_hosts] if known_hosts else [])
    try:
        out = subprocess.run(argv, capture_output=True, text=True, timeout=10, env=child_env()).stdout
    except (OSError, subprocess.TimeoutExpired):
        if raise_errors:
            raise
        return []
    found = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and not line.startswith('#') and not parts[0].startswith('@'):   # comments, @cert-authority, @revoked
            found.append((parts[1], parts[2]))
    return found


def known_host_keys(host: str, port: int | None = 22, known_hosts: str | None = None) -> list[str]:
    """Fingerprints of the keys known_hosts holds for host:port (none: never connected)."""
    return sorted({fp for _, b64 in known_host_entries(host, port, known_hosts) if (fp := key_fingerprint(b64))})


# What a host may send back for one inventory, Docker or git survey (the file index streams separately). A host that was
# taken over could otherwise print until the StorageForge container runs out of memory.
MAX_REMOTE_OUTPUT = 64 << 20


def read_capped(proc: subprocess.Popen, what: str, limit: int = MAX_REMOTE_OUTPUT) -> bytes:
    """proc's stdout, at most limit bytes: beyond that the process is killed and RemoteError raised."""
    chunks, size = [], 0
    while chunk := proc.stdout.read(1 << 20):
        size += len(chunk)
        if size > limit:
            proc.kill()
            raise RemoteError(f'{what}: the host sent more than {limit >> 20} MiB; refused')
        chunks.append(chunk)
    return b''.join(chunks)


class RemoteError(RuntimeError):
    pass


NO_LAN = 'this host takes administration over the private network only'


class NoManagementPath(RemoteError):
    """A host under lockdown (hosts.require_sfnet, lockdown.py) is reached over the storage network alone, and that path is not
    there now: no connection to its LAN address is ever made instead. hostpaths records it as a finding (lockdown.no_path)."""


# ssh starts the hop to a ProxyJump or ProxyCommand host as a command of its own, which gets none of this command line's options: that
# hop would negotiate OpenSSH's default key exchange, classical included, outside the policy and with no exception. So no operator
# option may add one, and a connection that may read ~/.ssh/config turns off any hop the user's config adds.
HOP_KEYWORDS = ('proxyjump', 'proxycommand')
NO_HOP = ['-o', 'ProxyJump=none', '-o', 'ProxyCommand=none']


def hop_refused(opt) -> str | None:
    """Why an -o option is refused, or None. ssh reads the keyword case-insensitively, before '=' or whitespace, with quotes
    anywhere in it and a leading '=' or whitespace dropped (its WHITESPACE: space, tab, CR and LF), so this reads it the same way."""
    word = re.match(r'[^\s=]*', str(opt).replace('"', '').lstrip(' \t\r\n=')).group(0).lower()
    if word not in HOP_KEYWORDS:
        return None
    name = 'ProxyJump' if word == 'proxyjump' else 'ProxyCommand'
    return (f'{name} is refused in an ssh option: ssh starts the hop to the jump host without this connection\'s key exchange '
            'options, so that hop would use classical key exchange outside the post-quantum policy. Connect to the host directly')


def refuse_hops(opts) -> None:
    """RemoteError for the first ssh option that would add a hop."""
    for opt in opts or []:
        if why := hop_refused(opt):
            raise RemoteError(why)


def glob_escape(path: str) -> str:
    """Escape a literal path for find's -path, which treats it as a glob."""
    return re.sub(r'([\[\]*?\\])', r'\\\1', path)


# Set once by whatever opens the index (sfnetwork.carry): (address, port) -> the host's address on StorageForge's own network when
# a connection from here can go over it, or None. Every Transport asks it, so scans, deploys, key work and plan runs all take the
# encrypted path without each naming it. Nothing here trusts the answer: the host key checked is still the one pinned for the host.
PATH_OF = None


class CommandTimeout(subprocess.TimeoutExpired):
    """A command that did not end within its time: said in words, not with ssh's whole command line."""

    def __init__(self, cmd, timeout: float, target: str):
        super().__init__(cmd, timeout)
        self.target = target

    def __str__(self) -> str:
        who = 'this machine' if self.target is None else f'ssh {self.target}'
        return f'{who}: no answer within {self.timeout:g} s (the command was stopped)'


MASTER_GRACE = 3      # seconds after a timeout's kill before the master connection is stopped too (Deadline)


class Deadline:
    """The end of one command's time, and what it takes to really end it. Killing ssh is not enough over the master connection:
    the master holds the command's output open while the host's side runs, and a read or a close of it waits for that side to end,
    which for a command that hangs on the host is never (the owner's scan of 10.42.0.100, 2026-12-15: "Reading the host" for 279
    minutes). So stop() kills the command and, when the caller has not called done() a moment later, stops the master too: the
    host's side gets its hangup, the reads their end, and the next command opens a new master. Other commands riding on the same
    master end with it, as on a lost connection. A local command runs in a session of its own, and its whole group is killed.

    timeout: seconds of wall time, or None for no limit (stop() is then the caller's, for a stall). The caller calls done() once it
    has closed the command's pipes and waited for it, on every way out."""

    def __init__(self, t: 'Transport', proc, timeout: float | None):
        self.t, self.proc = t, proc
        self.local = getattr(t, 'local', False) is True      # run() and stream() start a local command in a session of its own
        self.lock = threading.Lock()                          # stop() never signals once done() has begun: its pid may be reused
        self.expired, self.ended = threading.Event(), threading.Event()
        self.timer = threading.Timer(timeout, self.stop) if timeout else None
        if self.timer:
            self.timer.daemon = True
            self.timer.start()

    def stop(self) -> None:
        with self.lock:
            if self.expired.is_set() or self.ended.is_set():
                return
            self.expired.set()
            try:
                if self.local:              # the whole group, also once the shell is gone and a child of it holds the output
                    os.killpg(self.proc.pid, 9)
                else:
                    self.proc.kill()
            except (ProcessLookupError, PermissionError, OSError):
                pass
        if not self.local:
            threading.Thread(target=self._grace, daemon=True).start()

    def _grace(self) -> None:
        stop = getattr(self.t, '_stop_master', None)
        if not self.ended.wait(MASTER_GRACE) and stop:
            stop()

    def raise_if(self, expired: bool, what: str, timeout: float | None) -> None:
        """The command was stopped for its time before it ended (expired, as read right after its wait), so what it sent is not all."""
        if expired:
            raise CommandTimeout(what, timeout or 0, None if self.local else getattr(self.t, 'target', None))

    def done(self) -> None:
        with self.lock:
            self.ended.set()
        if self.timer:
            self.timer.cancel()


@dataclass
class Transport:
    host: str
    user: str | None = None
    key: str | None = None
    port: int = 22
    local: bool = False
    connect_timeout: int = 10
    extra_opts: list[str] = field(default_factory=list)
    agent_sock: str | None = None      # vault-managed ephemeral agent
    known_hosts: str | None = None     # persistent known_hosts (trust on first use)
    isolated: bool = False             # ignore ~/.ssh/config so only vault settings apply
    strict: bool = False               # only a host key already in known_hosts (password flows); else trust on first use
    signing: object = None             # scansign.Signing: every payload signed on the host and checked before it is used
    via: str | None = None             # the address the connection is made to instead (a private network carries it); host is still what is checked
    via_port: int | None = None        # the port at via, when it is not port (hostpaths: a path of its own)
    direct: bool = False               # hostpaths chose the path: PATH_OF is not asked
    kex: list[str] | None = None       # ['-o', 'KexAlgorithms=...'] a caller decided; None: pqpolicy decides for host (the bound database)
    kex_extra: tuple = ()              # classical algorithms beyond pqpolicy.CLASSICAL_KEX this destination may use in prefer mode
    subject_type: str | None = None    # host or device: the machine this is, when the caller knows it, so its own exception decides
    subject: str | None = None         # (else pqpolicy matches host and port to the machines there)
    require_sfnet: bool = False        # a host under lockdown: only over the storage network (via); never a LAN argv (NoManagementPath)

    def __post_init__(self):
        ctl_base = '/tmp' if os.path.isdir('/tmp') and os.access('/tmp', os.W_OK) else None
        self._ctl_dir = None if self.local else tempfile.mkdtemp(prefix='sfidx-ssh-', dir=ctl_base)
        if PATH_OF is not None and not self.local and self.via is None and not self.direct and self.known_hosts:
            try:
                via = PATH_OF(self.host, self.port)
                # only for a host whose key is pinned: over another path nothing is trusted on first use
                self.via = via if via and known_host_keys(self.host, self.port, self.known_hosts) else None
            except Exception:
                self.via = None        # the other path is an extra: nothing about it may stop a connection

    @property
    def target(self) -> str:
        return f'{self.user}@{self.host}' if self.user else self.host

    def _base(self) -> list[str]:
        port = self.via_port if self.via and self.via_port else self.port         # another path may listen on a port of its own
        return ['ssh', '-p', str(port), '-o', f'ControlPath={self._ctl_dir}/%C']

    def kex_opts(self) -> list[str]:
        """The key exchange this connection may use, decided once per Transport by pqpolicy (strict: post-quantum only, unless host has
        an exception). Raises pqpolicy.NoPQKex, a RemoteError, rather than connect with less."""
        if self.kex is None:
            from . import pqpolicy
            self.kex = pqpolicy.kex_args(None, self.host, self.port, subject_type=self.subject_type, subject=self.subject, extra=self.kex_extra)
        return list(self.kex)

    def refuse_lan(self) -> None:
        """NoManagementPath when this connection would go to the host's own (LAN) address while it takes administration over the
        storage network only: with require_sfnet a Transport is made only with via, the storage network address."""
        if self.require_sfnet and not self.local and not self.via:
            raise NoManagementPath(f'{self.host}: {NO_LAN}, and no storage network address was given for this connection')

    def argv(self, script: str) -> list[str]:
        if self.local:
            return ['/bin/sh', '-c', script]
        self.refuse_lan()
        refuse_hops(self.extra_opts)
        argv = self._base() + self.kex_opts() + ([] if self.isolated else NO_HOP) + [
            '-T', '-o', 'BatchMode=yes', '-o', f'ConnectTimeout={self.connect_timeout}',
            '-o', 'ServerAliveInterval=30', '-o', 'ServerAliveCountMax=4',
            # ssh keeps the first value it is given: over another address only the pinned key, never one taken on first use
            '-o', 'StrictHostKeyChecking=' + ('yes' if self.strict or self.via else 'accept-new'),
            '-o', 'ControlMaster=auto', '-o', 'ControlPersist=120',
        ]
        if self.isolated:
            argv[1:1] = ['-F', '/dev/null']
        if self.known_hosts:
            argv += ['-o', f'UserKnownHostsFile={self.known_hosts}', '-o', 'GlobalKnownHostsFile=/dev/null']
        if self.agent_sock:
            argv += ['-o', f'IdentityAgent={self.agent_sock}', '-o', 'IdentitiesOnly=no',
                     '-o', 'PasswordAuthentication=no', '-o', 'KbdInteractiveAuthentication=no']
        elif self.key:
            argv += ['-i', os.path.expanduser(self.key), '-o', 'IdentitiesOnly=yes']
        if self.via:
            # made to the other address, and the key must be the one known_hosts holds for the host itself
            argv += ['-o', f'HostName={self.via}', '-o', f'HostKeyAlias={known_hosts_name(self.host, self.port)}', '-o', 'StrictHostKeyChecking=yes']
        for opt in self.extra_opts:
            argv += ['-o', opt]
        # The login shell might be fish or csh; always hand the script to POSIX sh.
        return argv + ['--', self.target, 'sh -c ' + shlex.quote(script)]      # --: a target is never an option

    def open(self, timeout: int | None = None) -> None:
        """The master connection alone (-N: no command), which every command after it rides on. Raises RemoteError as run() does,
        before anything ran on the host: what hostpaths tries one path after another with."""
        if self.local:
            return
        argv = self.argv('true')
        i = argv.index('--')
        argv = argv[:i] + ['-N', '-f'] + argv[i:i + 2]        # -f: into the background once logged in, as the master
        with tempfile.TemporaryFile() as err:                  # a file, not a pipe: the master keeps it open
            try:
                rc = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err, env=self.env(),
                                    timeout=timeout or self.connect_timeout + 20).returncode
            except subprocess.TimeoutExpired:
                raise RemoteError(f'ssh {self.target}: Connection timed out before logging in') from None
            err.seek(0)
            said = ' '.join(err.read().decode('utf-8', 'replace').strip().splitlines()[-5:]).strip()
        if rc != 0:
            from . import pqpolicy
            raise RemoteError(pqpolicy.note_refusal(said, self.host, self.port, subject_type=self.subject_type, subject=self.subject)
                              or f'ssh {self.target}: {said or "connection failed"}')

    def host_keys(self) -> list[str]:
        """SHA-256 fingerprints of the host keys ssh verified for this address (known_hosts): what the machine
        proved by holding the private keys, unlike anything it prints about itself. ['local'] for local scans."""
        return ['local'] if self.local else known_host_keys(self.host, self.port, self.known_hosts)

    def env(self) -> dict:
        return child_env()

    def run(self, script: str, timeout: int = 120, stdin: str | bytes | None = None) -> str:
        """stdin: what the command reads on its standard input, written by a thread of its own: the way for anything that must stay off
        every command line. Without it the command reads nothing."""
        sig = None if self.local else self.signing
        if sig:
            nonce = sig.nonce()
            script = sig.wrap(script, nonce)
        argv = self.argv(script)
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=self.local,
                                stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE, env=self.env())
        feed = None
        if stdin is not None:
            feed = threading.Thread(target=_feed, args=(proc.stdin, stdin.encode() if isinstance(stdin, str) else stdin), daemon=True)
            feed.start()
        # armed until every pipe is closed: a run that fails on the way (its output over the cap) can wait on a close as long
        deadline = Deadline(self, proc, timeout)
        err = StderrTail(proc.stderr)
        try:
            try:
                out = read_capped(proc, f'ssh {self.target}')
                rc = proc.wait()
                timed_out = deadline.expired.is_set()     # its time was up before it ended, not while its pipes were being closed
            finally:
                err.join(5)
                if feed:
                    feed.join(5)
                proc.stdout.close()
                proc.stderr.close()   # waits for err's read: the master's copy of stderr ends only when it does (Deadline)
                if proc.poll() is None:
                    proc.kill()
                proc.wait()           # a run that failed on the way (output over its cap) leaves no zombie
        finally:
            deadline.done()
        if timed_out:
            raise CommandTimeout(argv, timeout, None if self.local else self.target)
        if rc == 255 and not self.local:
            said = " ".join(err.tail).strip()
            from . import pqpolicy             # a refusal over key exchange says what to do, and the host's offer is recorded
            raise RemoteError(pqpolicy.note_refusal(said, self.host, self.port, subject_type=self.subject_type, subject=self.subject)
                              or f'ssh {self.target}: {said or "connection failed"}')
        if sig:                                       # before any of it is used: a payload that fails this raises
            sig.check(nonce, hashlib.sha256(out).hexdigest(), err.tail, f'a scan command on {self.target}')
        return out.decode('utf-8', 'replace')

    def stream(self, script: str, stdin: bool = False) -> subprocess.Popen:
        """A command whose output is read as it comes. With signing on, the caller hashes what it reads (scansign.HashingReader)
        and calls check_stream() before it uses any of it."""
        sig, nonce = (None if self.local else self.signing), None
        if sig:
            nonce = sig.nonce()
            script = sig.wrap(script, nonce)
        proc = subprocess.Popen(self.argv(script), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=child_env(), start_new_session=self.local,
                                stdin=subprocess.PIPE if stdin else subprocess.DEVNULL, bufsize=1 << 20)
        proc.sf_nonce = nonce
        return proc

    def check_stream(self, proc, digest: str, stderr_tail, what: str):
        """Raises scansign.BadSignature when a streamed payload must not be used. Nothing to check when signing is off."""
        if self.signing and getattr(proc, 'sf_nonce', None):
            self.signing.check(proc.sf_nonce, digest, stderr_tail, what)

    def _control(self, command: str) -> subprocess.CompletedProcess | None:
        """A control command (-O) to this transport's master connection, if there is one."""
        if not self._ctl_dir:
            return None
        # %C hashes the HostName: the master over another path is found only with the options it was opened with
        argv = self._base() + (['-o', f'HostName={self.via}'] if self.via else []) + ['-O', command, self.target]
        if self.isolated:
            argv[1:1] = ['-F', '/dev/null']
        try:
            return subprocess.run(argv, capture_output=True, text=True, errors='replace', env=child_env(), timeout=10)
        except (subprocess.TimeoutExpired, OSError, ValueError):
            return None

    def _stop_master(self) -> None:
        """Ends the master connection now. -O exit alone waits for the commands riding on it to end, which is what a command that
        hangs on the host never does: the master is killed, by the pid it says it has (-O check, "Master running (pid=N)")."""
        if not self._ctl_dir:
            return
        r = self._control('check')
        said = ''.join(x for x in (getattr(r, 'stderr', None), getattr(r, 'stdout', None)) if isinstance(x, str))
        m = re.search(r'Master running \(pid=(\d+)\)', said)
        self._control('exit')
        if m and self._is_master(int(m.group(1))):     # still there (busy), and still ours: never a pid reused since
            try:
                os.kill(int(m.group(1)), 15)
            except (ProcessLookupError, PermissionError):
                pass

    def _is_master(self, pid: int) -> bool:
        """pid is this transport's master: its title names our control folder ("ssh: /tmp/sfidx-ssh-.../HASH [mux]")."""
        try:
            with open(f'/proc/{pid}/cmdline', 'rb') as f:
                said = f.read()
            return bool(self._ctl_dir) and (self._ctl_dir + '/').encode() in said and b'[mux]' in said     # not a client of it
        except OSError:
            return False

    def close(self):
        if self._ctl_dir:
            self._stop_master()
            shutil.rmtree(self._ctl_dir, ignore_errors=True)
            self._ctl_dir = None


def _feed(pipe, data: bytes) -> None:
    """Writes data to a child's stdin and closes it, so the child sees its end. A child that ends without reading it all is
    no error here: its exit status and its output say what happened."""
    try:
        pipe.write(data)
    except OSError:
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass


class StderrTail(threading.Thread):
    """Drains a stderr pipe so the remote process never blocks, keeping a count, the last lines and the first
    directories find could not read."""

    def __init__(self, pipe, keep: int = 5, keep_denied: int = 300):
        super().__init__(daemon=True)
        self.pipe, self.count, self.tail = pipe, 0, deque(maxlen=keep)
        self.denied, self.denied_count, self.keep_denied = [], 0, keep_denied
        self.start()

    def run(self):
        for line in iter(lambda: self.pipe.readline(1 << 16), b''):     # a line without an end is read in pieces
            self.count += 1
            text = line.decode('utf-8', 'replace').rstrip()
            self.tail.append(text)
            m = DENIED.match(text)
            if m:
                self.denied_count += 1
                if len(self.denied) < self.keep_denied:
                    self.denied.append(m.group(1))


# find: '/srv/x': Permission denied   (LC_ALL=C quotes; UTF-8 locales use ‘ ’)
DENIED = re.compile(r"^\S*find: ['‘](.*)['’]: Permission denied$")


# Read-only scan access (storageforge_index.access): private copies of find and sha256sum carrying
# CAP_DAC_READ_SEARCH, executable only by the storageforge-scan group. Used when present, plain tools otherwise.
READONLY_DIR = '/usr/local/lib/storageforge'


def _tool(name: str) -> str:
    t = f'{READONLY_DIR}/{name}'           # used only if it runs: a capability the kernel refuses would break every scan
    probe = f'{t} / -maxdepth 0' if name == 'find' else f'{t} /dev/null'
    return f'"$({probe} >/dev/null 2>&1 && echo {t} || echo {name})"'


NICE = "$(command -v ionice >/dev/null 2>&1 && echo 'ionice -c3') nice -n 10 "


# Trees of many subvolumes that belong to a tool, not to anyone's files. Writable, so the read-only test can't catch them.
BTRFS_PRUNE_PATHS = ('*/docker/btrfs', '*/containers/storage/btrfs', '*/timeshift-btrfs')
# Run by find on a subvolume's top folder (inode 256). Pruned unless it is known to be writable: a read-only subvolume is
# a snapshot, and a host without btrfs-progs walks what it always did. find's capabilities do not pass to this child.
BTRFS_IS_SNAPSHOT = """case $(btrfs property get -ts -- "$1" ro 2>/dev/null) in ro=false) exit 1 ;; esac"""


def find_command(root: str, prune_paths, prune_names, nice: bool = True, btrfs: bool = False) -> str:
    q = shlex.quote
    # .git is still pruned (its objects are noise), but the .git entry itself is recorded: it marks a repository
    keep = [n for n in prune_names if n in RECORD_PRUNED]
    tests = [f'-path {q(glob_escape(p))}' for p in prune_paths] + [f'-name {q(n)}' for n in prune_names if n not in keep]
    marks = ''.join(f"\\( -name {q(n)} -printf '{FIND_FORMAT}' -prune \\) -o " for n in keep)
    prune = marks + (f"\\( {' -o '.join(tests)} \\) -prune -o " if tests else '')
    # -P (default) never follows symlinks, so symlink loops cannot recurse; -xdev stays on one
    # filesystem and every other mount point below the root is pruned explicitly, which also
    # stops same-device bind mounts from being walked twice. Every btrfs subvolume has its own device number, so -xdev
    # would also stop at a nested one and lose its files, so a walk on btrfs relies on those explicit prunes alone
    # (-fstype can't guard it: find matches device numbers against the mount table, and a subvolume's never match).
    stay = '-xdev '
    if btrfs:
        stay = ''
        prune = ("\\( " + ' -o '.join(f'-path {q(p)}' for p in BTRFS_PRUNE_PATHS) + " \\) -prune -o "
                 f"\\( -inum 256 ! -path {q(glob_escape(root))} "
                 f"-exec sh -c {q(BTRFS_IS_SNAPSHOT)} sh {{}} \\; -prune \\) -o ") + prune
    return f"LC_ALL=C {NICE if nice else ''}{_tool('find')} -P {q(root)} {stay}{prune}-printf '{FIND_FORMAT}'"


def checksum_command(nice: bool = True) -> str:
    return f"LC_ALL=C {NICE if nice else ''}xargs -0 -r {_tool('sha256sum')} -z --"


# Sets $platform to "<name> <version>" on a host that is a storage or virtualization appliance. Reads only what any user can.
PLATFORM = r"""platform=; if [ -x /usr/bin/pveversion ]; then platform="proxmox $(pveversion 2>/dev/null | sed -n 's|^pve-manager/\([0-9.]*\).*|\1|p')"
  elif [ -x /usr/bin/midclt ] && [ -r /etc/version ]; then platform="truenas $(head -n 1 /etc/version)"
  elif [ -r /etc/xensource-inventory ]; then platform="$(. /etc/os-release 2>/dev/null; [ "$NAME" = XCP-ng ] && echo xcp-ng || echo xenserver) $(. /etc/os-release 2>/dev/null; echo "$VERSION_ID")"; fi"""

# Setup scripts stop here before changing anything, on an appliance deploys can't last on. preflight.APPLIANCES says why.
REFUSE_APPLIANCE = PLATFORM + r"""
case "$platform" in truenas*|xcp-ng*|xenserver*) echo "${platform%% *} manages this system itself and an upgrade replaces it, so nothing can be deployed here. Scans still work." >&2; exit 3 ;; esac
"""

# True on a Proxmox host with its paid repository on, as every new install has. Without a subscription apt-get update gets a 401.
# pre-update snapshot hooks StorageForge did not write (preupdate.py): a hand-made apt Pre-Invoke, snap-pac, timeshift-autosnap. One
# "OTHER path" line each. A hook a package owns in /usr/share/libalpm/hooks counts only while no file of its name in /etc/pacman.d/hooks
# overrides it. Files ending in .disabled are skipped, as apt and pacman skip them.
OTHER_HOOKS_SH = r"""for f in /etc/apt/apt.conf.d/* /etc/pacman.d/hooks/*.hook /usr/share/libalpm/hooks/*.hook; do
  case $f in */80storageforge-preupdate|*/00-storageforge-preupdate.hook|*/99-storageforge-preupdate-post.hook|*.disabled) continue ;; esac
  case $f in /usr/share/libalpm/hooks/*) [ -e "/etc/pacman.d/hooks/${f##*/}" ] && continue ;; esac
  [ -f "$f" ] && grep -qsE 'Pre-Invoke|PreTransaction' "$f" && grep -qsiE 'snapshot|snapper|snap-pac|timeshift|lvcreate|zfs +snap|btrfs +sub' "$f" && echo "OTHER $f"
done"""
PVE_ENTERPRISE = r"""{ for f in /etc/apt/sources.list.d/*.sources; do [ -r "$f" ] && grep -qs '^URIs:.*enterprise\.proxmox\.com/debian/pve' "$f" && ! grep -qsi '^Enabled: *no' "$f" && break; f=; done; [ -n "$f" ]; }"""

INVENTORY_SCRIPT = r"""
PATH="$PATH:/usr/sbin:/sbin"    # zpool and lvs live here, and Debian leaves these off an ordinary user's PATH
echo '@@hostname'; hostname -f 2>/dev/null || hostname 2>/dev/null || uname -n
echo '@@machineid'; cat /etc/machine-id 2>/dev/null || cat /var/lib/dbus/machine-id 2>/dev/null
echo '@@ip'; hostname -I 2>/dev/null || ip -o -4 addr show scope global 2>/dev/null | awk '{print $4}'
echo '@@os'; (. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME"); uname -srm
echo '@@lsblk'
lsblk -J -b -o NAME,PATH,SIZE,TYPE,FSTYPE,MOUNTPOINT,LABEL,UUID,PARTLABEL,SERIAL,MODEL,TRAN,ROTA,PTTYPE,START,LOG-SEC,PHY-SEC 2>/dev/null \
  || lsblk -J -b -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,LABEL,UUID,SERIAL,MODEL,TRAN,ROTA 2>/dev/null
echo '@@zpool'; zpool status -P 2>/dev/null
echo '@@zfsprops'; command -v zfs >/dev/null 2>&1 && zfs get -H -s local -t filesystem -o name,property,value recordsize,compression,sync,atime,xattr,acltype,dnodesize,logbias,primarycache,copies,quota,reservation 2>/dev/null
echo '@@lvs'; lvs --reportformat json --units b --nosuffix -o vg_name,lv_name,segtype,lv_size,data_stripes,lv_health_status,copy_percent 2>/dev/null
# SIZE and USED call statfs, which never returns on a hard NFS mount whose server is gone. Bounded, then without them.
bounded() { if command -v timeout >/dev/null 2>&1; then timeout -k 2 20 "$@"; else "$@"; fi; }
echo '@@findmnt'; bounded findmnt -J -b -l -o TARGET,SOURCE,FSTYPE,SIZE,USED,OPTIONS,MAJ:MIN,FSROOT 2>/dev/null \
  || findmnt -J -b -l -o TARGET,SOURCE,FSTYPE,OPTIONS,MAJ:MIN,FSROOT 2>/dev/null
echo '@@mountinfo'; cat /proc/self/mountinfo 2>/dev/null
echo '@@df'; bounded df -B1 -P 2>/dev/null || df -B1 -P -l 2>/dev/null
echo '@@mergerfs'; for p in $(pgrep -x mergerfs 2>/dev/null); do xargs -0 </proc/$p/cmdline; done; awk '$1 !~ /^#/ && $3 ~ /mergerfs/ {print $1, $2}' /etc/fstab 2>/dev/null
echo '@@fstabverify'; command -v findmnt >/dev/null 2>&1 && LC_ALL=C bounded findmnt --verify --tab-file /etc/fstab 2>&1 | head -n 200
echo '@@btrfs'; for d in /sys/fs/btrfs/*-*/; do [ -d "$d" ] || continue; printf '%s\t%s\t%s\t%s\t%s\n' "$(basename "$d")" "$(ls -d "$d"allocation/data/*/ 2>/dev/null | xargs -rn1 basename | paste -sd, -)" "$(ls -d "$d"allocation/metadata/*/ 2>/dev/null | xargs -rn1 basename | paste -sd, -)" "$(cat "$d"label 2>/dev/null)" "$(a="$d"allocation; v() { cat "$@" 2>/dev/null | awk '{s+=$1} END {printf "%.0f", s}'; }; printf 'dev=%s alloc=%s datat=%s datau=%s metat=%s metau=%s rsv=%s missing=%s op=%s' "$(cat "$d"devices/*/size 2>/dev/null | awk '{s+=$1*512} END {printf "%.0f", s}')" "$(v "$a"/*/disk_total)" "$(v "$a"/data/total_bytes)" "$(v "$a"/data/bytes_used)" "$(v "$a"/metadata/total_bytes)" "$(v "$a"/metadata/bytes_used)" "$(v "$a"/global_rsv_size)" "$(v "$d"devinfo/*/missing)" "$(cat "$d"exclusive_operation 2>/dev/null)")"; done
echo '@@jobs'; for f in /var/lib/storageforge/jobs/*/runs.jsonl /var/lib/storageforge/jobs/*/state.json; do [ -r "$f" ] && tail -n 50 "$f"; done
echo '@@clamav'; [ -r /var/lib/storageforge/clamav/last.tsv ] && head -n 5001 /var/lib/storageforge/clamav/last.tsv
echo '@@secevents'; [ -r /var/lib/storageforge/security/events.tsv ] && tail -n 500 /var/lib/storageforge/security/events.tsv
echo '@@tasks'; for f in /var/lib/storageforge/tasks/*.last /var/lib/storageforge/tasks/runs.jsonl; do [ -r "$f" ] && tail -n 50 "$f"; done
for t in /etc/systemd/system/sf-task-*.timer; do [ -e "$t" ] && echo "TASK-TIMER $(basename "$t") $(systemctl is-enabled "$(basename "$t")" 2>/dev/null)"; done
echo '@@schedules'; for f in /var/lib/storageforge/scheduler/*/runs.jsonl; do [ -r "$f" ] && tail -n 50 "$f"; done
echo '@@runs'; [ -r /var/lib/storageforge/run/runs.jsonl ] && tail -n 100 /var/lib/storageforge/run/runs.jsonl
echo '@@preupdate'; [ -r /var/lib/storageforge/preupdate/records.jsonl ] && tail -n 400 /var/lib/storageforge/preupdate/records.jsonl
for f in /usr/local/sbin/sf-preupdate /etc/storageforge/preupdate.conf /etc/apt/apt.conf.d/80storageforge-preupdate /etc/pacman.d/hooks/00-storageforge-preupdate.hook /etc/sudoers.d/storageforge-preupdate; do [ -e "$f" ] && echo "HAVE $f"; done
@@OTHER_HOOKS@@
echo '@@moves'; for f in /var/lib/storageforge/moves/*/*; do [ -r "$f" ] && printf '%s\t%s\n' "${f#/var/lib/storageforge/moves/}" "$(head -c 200 "$f" | head -n 1)"; done
echo '@@health'; cat /var/lib/storageforge/health/report 2>/dev/null
echo '@@snapshots'; command -v zfs >/dev/null 2>&1 && zfs list -H -p -t snapshot -o name,creation 2>/dev/null | awk -F'[@\t]' '{c[$1]++; if ($3 > m[$1]) m[$1] = $3} END {for (d in c) print "zfs\t" d "\t" c[d] "\t" m[d]}'
for f in /etc/snapper/configs/*; do [ -e "$f" ] && printf 'snapper\t%s\t%s\n' "$(basename "$f")" "$(sed -n 's/^SUBVOLUME="\(.*\)"$/\1/p' "$f" 2>/dev/null)"; done
[ -e /etc/timeshift/timeshift.json ] && printf 'tool\ttimeshift\n'
[ -e /etc/btrbk/btrbk.conf ] && printf 'tool\tbtrbk\n'
[ -r /etc/sanoid/sanoid.conf ] && sed -n 's/^\[\([^]]*\)\]$/sanoid\t\1/p' /etc/sanoid/sanoid.conf
echo '@@managed'; for f in /var/lib/storageforge/managed/*.sha256; do [ -r "$f" ] || continue; echo "## $(basename "$f" .sha256)"; sha256sum -c "$f" 2>&1 | tail -n 300; done
for f in /var/lib/storageforge/managed/*.lines; do [ -r "$f" ] || continue; echo "## $(basename "$f" .lines)"; while IFS= read -r l; do if grep -Fxq -- "$l" /etc/fstab 2>/dev/null; then echo "LINE-OK $l"; else echo "LINE-MISSING $l"; fi; done <"$f"; done
for t in /etc/systemd/system/sf-job-*.timer; do [ -e "$t" ] && echo "TIMER $(basename "$t") $(systemctl is-enabled "$(basename "$t")" 2>/dev/null)"; done
echo '@@ids'; getent passwd 2>/dev/null | awk -F: '$3>=1000 && $3<60000 {print "u " $1 " " $3}'; getent group 2>/dev/null | awk -F: '$3>=1000 && $3<60000 {print "g " $1 " " $3}'
echo '@@nfs'; cat /var/lib/nfs/etab 2>/dev/null || cat /etc/exports /etc/exports.d/*.exports 2>/dev/null
echo '@@smb'; if command -v smbd >/dev/null 2>&1 || [ -f /etc/samba/smb.conf ]; then
  pgrep -x smbd >/dev/null 2>&1 && echo '# smbd running'; testparm -s 2>/dev/null || cat /etc/samba/smb.conf 2>/dev/null; fi
echo '@@configs'; for f in /etc/fstab /etc/crypttab /etc/mdadm.conf /etc/mdadm/mdadm.conf /etc/exports /etc/exports.d/*.exports /etc/samba/*.conf /etc/hosts /etc/timezone /etc/locale.conf /etc/vconsole.conf /etc/sysctl.d/*.conf /etc/udev/rules.d/*.rules; do
  [ -f "$f" ] || continue; if [ -r "$f" ]; then printf '%s\t' "$f"; head -c 262144 "$f" | base64 | tr -d '\n'; echo; else printf '%s\t!\n' "$f"; fi; done
echo '@@authkeys'; getent passwd 2>/dev/null | awk -F: '$3==0 || ($3>=1000 && $3<60000) {print $1 ":" $6}' | while IFS=: read -r u h; do
  if [ -e "$h" ] && [ ! -x "$h" ] || { [ -d "$h/.ssh" ] && [ ! -x "$h/.ssh" ]; }; then printf '!\t%s\n' "$u"; continue; fi
  for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
    [ -e "$f" ] || continue; if [ -r "$f" ]; then head -c 262144 "$f" | awk -v u="$u" '!/^[ \t]*#/ { for (i = 1; i < NF; i++) if ($i ~ /^(ssh-|ecdsa-|sk-)/) { c = ""; for (j = i + 2; j <= NF; j++) c = c " " $j; o = ""; for (j = 1; j < i; j++) o = o " " $j; gsub(/="[^"]*"/, "", o); gsub(/^ +/, "", o); print u "\t" $(i + 1) "\t" c "\t" o; break } }'
    else printf '!\t%s\n' "$u"; fi
  done
done
echo '@@accounts'; getent passwd 2>/dev/null | awk -F: '$3>=1000 && $3<60000 {print "u\t" $1 "\t" $3 "\t" $4 "\t" $6 "\t" $7}'
getent group 2>/dev/null | awk -F: '$4!="" || ($3>=1000 && $3<60000) {print "g\t" $1 "\t" $3 "\t" $4}'
echo '@@packages'; (PATH="$PATH:/usr/sbin:/sbin"; for m in apt-get dnf yum zypper pacman; do command -v "$m" >/dev/null 2>&1 && { echo "pm $m"; break; }; done
  for c in exportfs smbd mount.nfs mount.cifs rsync rsnapshot git btrfs bash sudo rclone sshfs mount.davfs targetcli iscsiadm nvme nbd-server nbd-client glusterd mount.glusterfs virsh virtiofsd; do command -v "$c" >/dev/null 2>&1 && echo "have $c"; done
  echo 'probed 1'; if [ -d /run/systemd/system ]; then echo 'init systemd'; else echo 'init other'; fi
  v=$(ssh -V 2>&1 | sed -n 's/^OpenSSH_\([0-9]*\.[0-9]*\).*/\1/p'); [ -n "$v" ] && echo "openssh $v"
  @@PLATFORM@@; [ -n "$platform" ] && echo "platform $platform"
  c=$(systemd-detect-virt -c 2>/dev/null); case "$c" in ''|none) c=$(head -c 40 /run/systemd/container 2>/dev/null) ;; esac
  case "$c" in ''|none) ;; *) echo "container $c" | tr -cd 'A-Za-z0-9 _.-\n' ;; esac
  @@PVE_ENTERPRISE@@ && echo 'pve_enterprise yes')
echo '@@pkglist'; (PATH="$PATH:/usr/sbin:/sbin"; . /etc/os-release 2>/dev/null; printf 'distro\t%s\t%s\t%s\n' "${ID:-}" "${VERSION_ID:-}" "${ID_LIKE:-}"
  # how packages get on: an image with layers (rpm-ostree, bootc), transactional (a read-only root, changed by snapshot), read-only (the vendor's image)
  mode=normal; [ -e /run/ostree-booted ] && mode=image
  command -v transactional-update >/dev/null 2>&1 && findmnt -no OPTIONS / 2>/dev/null | grep -qE '(^|,)ro(,|$)' && mode=transactional
  case "${ID:-}" in steamos|ubuntu-core) mode=readonly ;; esac
  echo "mode $mode"
  if [ "$mode" = image ]; then echo 'pm rpm-ostree'; command -v rpm-ostree >/dev/null 2>&1 && bounded rpm-ostree status --json 2>/dev/null | head -c 262144 | base64 | tr -d '\n' | awk '{print "O\t" $0}'
  elif command -v apt-mark >/dev/null 2>&1 && command -v dpkg-query >/dev/null 2>&1; then echo 'pm apt-get'; bounded apt-mark showmanual 2>/dev/null | awk '{print "m\t" $0}'
    bounded apt-mark showhold 2>/dev/null | awk '{print "h\t" $0}'
    bounded dpkg-query -W -f='${binary:Package}\t${Version}\n' 2>/dev/null | awk -F'\t' '$2 ~ /~bpo/ {print "b\t" $1}'
    bounded apt list --installed 2>/dev/null | awk -F/ '/,local\]/ {print "o\t" $1}'
  elif command -v pacman >/dev/null 2>&1; then echo 'pm pacman'; bounded pacman -Qqe 2>/dev/null | awk '{print "m\t" $0}'; bounded pacman -Qm 2>/dev/null | awk '{print "o\t" $1 "\t" $2}'
    ls -1 /var/cache/pacman/pkg/*.pkg.tar.* 2>/dev/null | sed -n 's|.*/\([^/]*\)-[^-]*-[^-]*-[^-]*\.pkg\.tar\..*|c\t\1|p' | head -n 500
    sed -n 's|.*archive\.archlinux\.org/repos/\([0-9]\{4\}/[0-9]\{2\}/[0-9]\{2\}\).*|L\t\1|p' /etc/pacman.d/mirrorlist 2>/dev/null | head -n 1
    for d in /var/cache/yay/* "$HOME"/.cache/yay/* /var/cache/paru/*; do [ -d "$d/.git" ] && printf 'A\t%s\t%s\n' "${d##*/}" "$(git -C "$d" rev-parse HEAD 2>/dev/null)"; done | head -n 200
  elif command -v zypper >/dev/null 2>&1; then echo 'pm zypper'; bounded rpm -qa --qf '%{NAME}\n' 2>/dev/null | awk '{print "a\t" $0}'
    [ -r /var/lib/zypp/AutoInstalled ] && grep -v '^#' /var/lib/zypp/AutoInstalled | awk '{print "x\t" $0}'
  elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then m=dnf; command -v dnf >/dev/null 2>&1 || m=yum; echo "pm $m"
    # -C: from the cache only, never the network. Then the history, then every package as a last resort
    o=$(bounded "$m" -q -C repoquery --userinstalled --qf '%{name}\n' 2>/dev/null); [ -n "$o" ] && printf '%s\n' "$o" | awk '{print "m\t" $0}' \
      || { o=$(bounded "$m" -q history userinstalled 2>/dev/null); [ -n "$o" ] && printf '%s\n' "$o" | awk '{print "v\t" $0}'; } \
      || bounded rpm -qa --qf '%{NAME}\n' 2>/dev/null | awk '{print "a\t" $0}'
  elif command -v apt-get >/dev/null 2>&1 && command -v rpm >/dev/null 2>&1; then echo 'pm apt-rpm'; bounded rpm -qa --qf '%{NAME}\n' 2>/dev/null | awk '{print "a\t" $0}'
  elif [ -r /etc/apk/world ]; then echo 'pm apk'; awk '{print "m\t" $0}' /etc/apk/world
  fi
  command -v flatpak >/dev/null 2>&1 && bounded flatpak list --app --columns=application,origin 2>/dev/null | awk '{print "f\t" $0}'
  command -v snap >/dev/null 2>&1 && bounded snap list 2>/dev/null | awk 'NR > 1 && $1 != "" {print "s\t" $1 "\t" $NF}'
  for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do [ -r "$f" ] && awk -v f="$f" '$1 ~ /^deb(-src)?$/ {for (i = 2; i <= NF; i++) if ($i ~ /:\/\//) {print "r\t" f "\t" $i; break}}' "$f"; done
  for f in /etc/apt/sources.list.d/*.sources; do [ -r "$f" ] && awk -v f="$f" 'tolower($1) == "uris:" {for (i = 2; i <= NF; i++) print "r\t" f "\t" $i}' "$f"; done
  for f in /etc/apt/mirrors/*.list; do [ -r "$f" ] && awk -v f="$f" '$1 ~ /:\/\// {print "r\t" f "\t" $1}' "$f"; done
  for f in /etc/yum.repos.d/*.repo /etc/zypp/repos.d/*.repo; do [ -r "$f" ] && awk -F= -v f="$f" 'function out(i) {if (e) for (i = 1; i <= n; i++) print "r\t" f "\t" u[i]; n = 0; e = 1}
    /^\[/ {out()} tolower($1) ~ /^ *enabled *$/ && $2 ~ /^ *0/ {e = 0} tolower($1) ~ /^ *(baseurl|metalink|mirrorlist) *$/ {v = $0; sub(/^[^=]*= */, "", v); u[++n] = v} END {out()}' "$f"; done
  [ -r /etc/pacman.conf ] && awk '/^\[/ {s = $0; gsub(/[][]/, "", s)} s != "options" && /^ *(Server|Include) *=/ {v = $0; sub(/^[^=]*= */, "", v); print "r\t" s "\t" v}' /etc/pacman.conf
  [ -r /etc/apk/repositories ] && grep -v '^ *#' /etc/apk/repositories | awk '{print "r\t/etc/apk/repositories\t" $0}'
  printf 'arch\t%s\n' "$(uname -m)"
  # the x86-64 level this CPU runs (glibc 2.33 and later say), to check packages built for a newer one against
  for l in /lib64/ld-linux-x86-64.so.2 /usr/lib/ld-linux-x86-64.so.2 /lib/ld-linux-x86-64.so.2; do
    [ -x "$l" ] && { "$l" --help 2>/dev/null | sed -n 's/^ *x86-64-v\([0-9]\) (supported.*/cpu\t\1/p' | sort | tail -n 1; break; }
  done
  echo 'complete') | head -n 30000
echo '@@services'; if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then echo 'init systemd'
  systemctl list-unit-files --state=enabled --no-legend --no-pager --type=service,socket,timer,path 2>/dev/null | head -n 2000 | awk 'NF >= 2 {print "e\t" $1 "\t" $3}'
elif command -v rc-update >/dev/null 2>&1; then echo 'init openrc'
  rc-update show 2>/dev/null | head -n 2000 | awk -F'|' '{gsub(/ /, "", $1); n = split($2, r, " "); for (i = 1; i <= n; i++) print "o\t" $1 "\t" r[i]}'
fi
echo '@@access'; if [ -x /usr/local/lib/storageforge/find ]; then echo capability; else echo user; fi; id -un 2>/dev/null
echo '@@snapjobs'
@@SNAPFIND@@
echo '@@backupjobs'
@@BACKFIND@@
echo '@@end'
""".replace('@@SNAPFIND@@', SNAPFIND).replace('@@BACKFIND@@', BACKFIND).replace('@@PLATFORM@@', PLATFORM).replace('@@PVE_ENTERPRISE@@', PVE_ENTERPRISE).replace('@@OTHER_HOOKS@@', OTHER_HOOKS_SH)


@dataclass
class MountInfo:
    target: str
    source: str
    fstype: str
    options: str = ''
    majmin: str = ''
    fsroot: str = '/'
    total: int | None = None
    used: int | None = None


@dataclass
class HostInventory:
    hostname: str
    ip: str | None
    os_info: str | None
    mounts: list[MountInfo]
    lsblk: dict | None
    zpool_status: str
    df: str
    lvs: str = ''     # empty unless the scan user may run lvs; lsblk alone still shows LVM RAID legs
    access: str = ''  # 'capability' once read-only scan access is set up, else 'user'
    user: str = ''
    nfs: str = ''     # /var/lib/nfs/etab (live exports) or /etc/exports
    btrfs: str = ''   # per filesystem: uuid, data and metadata profiles, label (from /sys/fs/btrfs)
    smb: str = ''     # testparm -s or smb.conf
    jobs: str = ''    # run lines of StorageForge jobs (the fallback when a run could not report)
    clamav: str = ''  # the last ClamAV result of a deployed scan (clamav.py)
    secevents: str = ''  # what the sentinel on this host saw, if it could not report it (security.py)
    tasks: str = ''   # run lines / status of storage tasks
    schedules: str = ''  # run lines of StorageForge unified scheduler tasks
    runs: str = ''    # nonces and exit codes of StorageForge deploy runs
    preupdate: str = ''  # pre-update snapshot records and which of its files are installed (preupdate.py)
    managed: str = '' # sha256sum -c of what deploys wrote, StorageForge fstab lines, job timers (drift)
    ids: str = ''     # users and groups with UID/GID >= 1000 (NFS ownership check)
    packages: str = ''  # the package manager, and which NFS, SMB, rsync and rsnapshot programs are installed (what a deploy would add)
    machine_id: str = ''  # /etc/machine-id: signed into deploy requests (self-reported, so never used as identity)
    configs: dict | None = None  # fstab, crypttab, mdadm, exports, Samba files with passwords removed (hostconfig.py)
    accounts: str = ''  # local users and groups, no passwords (what a rebuild recreates so files keep their owners)
    moves: str = ''     # <plan>/<step>.done and .cutover from move scripts run by hand
    health: dict | None = None     # disk health from the root-owned collector, if installed (health.py)
    snapshots: dict | None = None  # ZFS snapshot counts and snapper configs
    authkeys: dict | None = None   # fingerprints in accounts' authorized_keys (authkeys.py); None from older scans
    snapjobs: list | None = None   # rsnapshot and snapper jobs on the host, whoever set them up (snapfind.py)
    backupjobs: list | None = None  # restic, Borg and Kopia backups on the host, whoever set them up, redacted there (backfind.py)
    zfs_props: str = ''            # ZFS properties set on purpose, not inherited: name, property, value per line
    pkglist: dict | None = None    # distro, packages installed on purpose, Flatpak and Snap apps, package sources (pkglist.py)
    services: dict | None = None   # the init system and what it starts: enabled systemd units, OpenRC services by runlevel
    fstab_verify: str = ''         # what findmnt --verify says of /etc/fstab (an alert when it finds errors)

    def to_json(self) -> str:
        return json.dumps({
            'collected_at': dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds'),
            'lsblk': self.lsblk, 'zpool_status': self.zpool_status, 'zfs_props': self.zfs_props, 'df': self.df, 'lvs': self.lvs, 'access': self.access, 'scan_user': self.user, 'nfs': self.nfs, 'smb': self.smb, 'btrfs': self.btrfs,
            'jobs': self.jobs, 'tasks': self.tasks, 'schedules': self.schedules, 'runs': self.runs, 'preupdate': self.preupdate, 'managed': self.managed, 'ids': self.ids, 'packages': self.packages,
            'configs': self.configs, 'accounts': self.accounts, 'authkeys': self.authkeys, 'moves': self.moves, 'health': self.health, 'snapshots': self.snapshots, 'snapjobs': self.snapjobs, 'backupjobs': self.backupjobs,
            'pkglist': self.pkglist, 'services': self.services, 'fstab_verify': self.fstab_verify, 'mounts': [asdict(m) for m in self.mounts],
        })


# the section headers the inventory script prints: a line of a file it shows (fstab, exports, a job log) can start
# with @@ too, and must stay in its section
SECTIONS = frozenset(re.findall(r"echo '@@(\w+)'", INVENTORY_SCRIPT))


def parse_sections(text: str) -> dict[str, str]:
    """Sections up to @@end. One cut short (the output stopped before the next header) is left out."""
    out, cur, buf = {}, None, []
    for line in text.splitlines():
        if line.startswith('@@') and line[2:].strip() in SECTIONS:
            if cur:
                out[cur] = '\n'.join(buf)
            cur, buf = line[2:].strip(), []
        else:
            buf.append(line)
    return out


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def unoctal(s: str) -> str:
    """Decode the \\NNN octal escapes that fstab, mountinfo and findmnt write for spaces and other bytes."""
    return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), s)


def parse_findmnt(text: str) -> list[MountInfo]:
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    out = []

    def walk(items):
        for fs in items if isinstance(items, list) else []:
            if not isinstance(fs, dict):
                continue
            out.append(MountInfo(target=fs.get('target') or '', source=fs.get('source') or '',
                                 fstype=fs.get('fstype') or '', options=fs.get('options') or '',
                                 majmin=fs.get('maj:min') or '', fsroot=fs.get('fsroot') or '/',
                                 total=_int(fs.get('size')), used=_int(fs.get('used'))))
            walk(fs.get('children'))
    if not isinstance(data, dict):          # null or a list: no reading, and /proc/self/mountinfo is read instead (found by test_props_parsers)
        return []
    walk(data.get('filesystems'))
    return [m for m in out if m.target]


def apply_mergerfs(mounts: list[MountInfo], text: str):
    """The kernel's source for mergerfs says only 1:2. Its command line and fstab both end in branches, then mount point."""
    branches = {}
    for line in text.splitlines():
        words = line.split()
        if len(words) >= 2:
            branches.setdefault(words[-1].replace('\\040', ' '), words[-2].replace('\\040', ' '))
    for m in mounts:
        if m.fstype == 'fuse.mergerfs' and m.target in branches:
            m.source = branches[m.target]


def _df_sizes(df_text: str) -> dict:
    sizes = {}
    for line in df_text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 6:
            sizes[' '.join(parts[5:])] = (_int(parts[1]), _int(parts[2]))
    return sizes


def fill_sizes(mounts: list[MountInfo], df_text: str) -> None:
    """A findmnt that had to skip sizes, because a network mount stopped answering: local ones still come from df."""
    sizes = _df_sizes(df_text)
    for m in mounts:
        if m.total is None and m.target in sizes:
            m.total, m.used = sizes[m.target]


def parse_mountinfo(text: str, df_text: str = '') -> list[MountInfo]:
    sizes = _df_sizes(df_text)
    out = []
    for line in text.splitlines():
        left, sep, right = line.partition(' - ')
        if not sep:
            continue
        a, b = left.split(), right.split()
        if len(a) < 6 or len(b) < 2:
            continue
        target = unoctal(a[4])
        total, used = sizes.get(target, (None, None))
        # the mount's own options, then the filesystem's (subvolid=, compress=, vers=), as findmnt shows them
        opts = list(dict.fromkeys(a[5].split(',') + (b[2].split(',') if len(b) > 2 else [])))
        out.append(MountInfo(target=target, source=unoctal(b[1]), fstype=b[0], options=','.join(opts),
                             majmin=a[2], fsroot=unoctal(a[3]), total=total, used=used))
    return out


def collect_inventory(t: Transport) -> HostInventory:
    return inventory_of(parse_sections(t.run(INVENTORY_SCRIPT, timeout=90)), t.host, local=t.local)


def inventory_of(sec: dict[str, str], host: str, local: bool = False) -> HostInventory:
    """The inventory from the scan's sections: the SSH scan's, or the agent's scan plugin's, which writes the sections it can read
    from files in the same form (agentscan.py)."""
    def lines(key):
        return [l.strip() for l in sec.get(key, '').splitlines() if l.strip()]

    hostname = (lines('hostname') or [host])[0]
    ips = ' '.join(lines('ip')).split()
    ip = ips[0].split('/')[0] if ips else (None if local else host)
    try:
        lsblk = json.loads(sec['lsblk']) if sec.get('lsblk', '').strip() else None
    except ValueError:
        lsblk = None
    mounts = parse_findmnt(sec.get('findmnt', '')) or parse_mountinfo(sec.get('mountinfo', ''), sec.get('df', ''))
    fill_sizes(mounts, sec.get('df', ''))
    if not mounts:
        raise RemoteError(f'{host}: could not read the mount table (findmnt and /proc/self/mountinfo both failed)')
    apply_mergerfs(mounts, sec.get('mergerfs', ''))
    access, user = (lines('access') + ['', ''])[:2]
    from .health import parse_report, parse_snapshots
    from .authkeys import parse as parse_authkeys
    from .hostconfig import parse_configs
    from . import pkglist, steps_services
    return HostInventory(hostname, ip, ' · '.join(lines('os')) or None, mounts, lsblk,   # optional fields by name: order-proof
                         sec.get('zpool', '').strip(), sec.get('df', '').strip(), lvs=sec.get('lvs', '').strip(), zfs_props=sec.get('zfsprops', '').strip(),
                         access=access, user=user, nfs=sec.get('nfs', '').strip(), smb=sec.get('smb', '').strip(),
                         btrfs=sec.get('btrfs', '').strip(), jobs=sec.get('jobs', '').strip(), clamav=sec.get('clamav', '').strip(), secevents=sec.get('secevents', '').strip(),
                         tasks=sec.get('tasks', '').strip(), schedules=sec.get('schedules', '').strip(),
                         runs=sec.get('runs', '').strip(), preupdate=sec.get('preupdate', '').strip(), fstab_verify=sec.get('fstabverify', '').strip(),
                         managed=sec.get('managed', '').strip(), ids=sec.get('ids', '').strip(),
                         packages=sec.get('packages', '').strip(), moves=sec.get('moves', '').strip(),
                         health=parse_report(sec.get('health', '')), snapshots=parse_snapshots(sec.get('snapshots', '')),
                         snapjobs=snapfind.parse(sec.get('snapjobs', '')),
                         backupjobs=backfind.parse(sec.get('backupjobs', '')),
                         configs=parse_configs(sec['configs']) if 'configs' in sec else None,
                         accounts=sec.get('accounts', '').strip(),
                         authkeys=parse_authkeys(sec['authkeys']) if 'authkeys' in sec else None,
                         pkglist=pkglist.parse(sec['pkglist']) if 'pkglist' in sec else None,
                         services=steps_services.parse(sec['services']) if 'services' in sec else None,
                         machine_id=next((m for m in lines('machineid') if names.HEX32.fullmatch(m)), ''))
