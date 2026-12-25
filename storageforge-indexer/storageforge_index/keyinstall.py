"""Install a vault public key on a host with ssh-copy-id, using the host's password once.

Only the public key is written to a file. The password travels to ssh through the askpass helper's environment, never
argv or disk, and ssh tries it exactly once. Host keys are trusted on first use into the vault's known_hosts, the same
file scans use, so a later scan fails if the host key changes.
"""
from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from . import errlog, hostid
from .remote import RemoteError, Transport
from .runner import ephemeral_agent, known_hosts_path, runtime_dir
from .vault import AuditLog, Vault, VaultError

TIMEOUT = 60
HOST = hostid.HOST_RE
USER = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}')


class InstallError(RuntimeError):
    pass


def askpass_path() -> str:
    beside = Path(sys.executable).parent / 'storageforge-askpass'      # in a virtualenv that is not activated, only there
    path = shutil.which('storageforge-askpass') or (str(beside) if os.access(beside, os.X_OK) else None)
    if not path:
        raise InstallError('storageforge-askpass is not on PATH or beside this Python; install the package (pip install .)')
    return path


# ssh tries the password once and nothing else; each caller keeps its own host key and timeout options
PASSWORD_AUTH_OPTS = ['-o', 'PubkeyAuthentication=no', '-o', 'PreferredAuthentications=password,keyboard-interactive',
                      '-o', 'NumberOfPasswordPrompts=1']


def askpass_env(password: str) -> dict:
    """The four variables that make ssh ask the askpass helper, which answers with password. The caller merges them into its
    own environment: the transports start from child_env(), keyinstall and access from a bare PATH and throwaway HOME."""
    return {'SSH_ASKPASS': askpass_path(), 'SSH_ASKPASS_REQUIRE': 'force', 'DISPLAY': 'none',
            'STORAGEFORGE_ASKPASS_SECRET': password}


@contextlib.contextmanager
def key_session(v: Vault, key_id: int, task: str, host: str, user: str, port: int, ttl: int, *, subject: str | None = None, conn=None):
    """Log in to user@host with the vault key key_id and yield the Transport, for rotation, key install and sudo access. The key
    goes only into an ephemeral agent of its own for ttl seconds (task is what the key enclave counts it under), ssh reads no
    ~/.ssh/config (isolated) and takes only a host key already in the vault's known_hosts (strict: a login here never pins one),
    and the connection is closed when the block ends. The caller looks the key up and says which key is missing, runs its command
    (t.run, or subprocess on t.argv with sudo's password on stdin, never on a command line) and maps the errors. subject: the host's
    stored name, when the caller knows it, so its own exception decides the key exchange rather than whatever shares its address.
    conn: the index, so a scanned host is reached over its paths (hostpaths.py); without it, host alone."""
    from . import hostpaths
    with ephemeral_agent(v.decrypt_key(key_id, task), ttl=ttl) as sock:
        t = hostpaths.open_transport(conn, Transport, host=host, port=port, what=task, audit=AuditLog(v.db, conn, v.audit_key) if conn is not None else None, log=errlog.say,
                                     user=user, agent_sock=sock, known_hosts=str(known_hosts_path()),
                                     isolated=True, connect_timeout=10, strict=True, subject_type='host' if subject else None, subject=subject)
        try:
            yield t
        finally:
            t.close()


def refuse_locked(conn, host: str, port: int) -> None:
    """A host under lockdown (hosts.require_sfnet) takes administration over the storage network only: a key is installed there with
    the password at its storage network address, never at an address it is known by on the LAN (ValueError)."""
    from . import hostpaths
    from .remote import NO_LAN
    exact, loose = hostpaths._hosts(conn, host, port)
    locked = sorted({r['hostname'] for r in [*exact, *loose] if r['require_sfnet']})
    if locked:
        raise ValueError(f'{host} is {", ".join(locked)}: {NO_LAN}. Install the key at its private network address')


def validate(host: str, user: str, port: int) -> None:
    if not HOST.fullmatch(host) or host.startswith('-'):
        raise ValueError('host must be a hostname or IP address')
    if not USER.fullmatch(user):
        raise ValueError('user must be a plain login name')
    if not 1 <= port <= 65535:
        raise ValueError('port must be between 1 and 65535')


def key_login_works(db, conn, key_name: str, host: str, user: str, port: int = 22) -> bool:
    """Try a key-only login through an ephemeral agent, the same way scans connect, but only to a host key that is
    already in known_hosts (confirmed by a person, or pinned by a scan)."""
    validate(host, user, port)
    with Vault(db, conn).unlock() as v:
        key_id = conn.scalar('SELECT key_id FROM ssh_keys WHERE name = :n', {'n': key_name})
        if key_id is None:
            raise VaultError(f'No key named {key_name}')
        from .pqpolicy import host_named
        with key_session(v, key_id, 'access', host, user, port, ttl=60, subject=host_named(conn, host), conn=conn) as t:     # strict: never pins a host key
            try:
                return t.run('true', timeout=30) is not None
            except (RemoteError, subprocess.TimeoutExpired):
                return False


FROM_ENV = 'STORAGEFORGE_SSH_FROM'       # the addresses or networks the controller logs in from, as hosts see them: from= on every key line


def restricted_line(public_line: str) -> str:
    """The authorized_keys line for a vault key: `restrict` (no port, agent or X11 forwarding, no ~/.ssh/rc) and `pty` back on for
    the console; `from=` when STORAGEFORGE_SSH_FROM names where the controller comes from. A command can still be run: scans are
    commands. Options already on the line are kept off: this is the line as StorageForge means it."""
    import ipaddress
    parts = public_line.strip().split()
    i = next((n for n, p in enumerate(parts) if p.startswith(('ssh-', 'ecdsa-', 'sk-'))), None)
    if i is None or len(parts) < i + 2:
        raise ValueError('not an OpenSSH public key line')
    opts = ['restrict', 'pty']
    nets = []
    for item in (os.environ.get(FROM_ENV) or '').replace(' ', ',').split(','):
        if item:
            try:
                nets.append(str(ipaddress.ip_network(item, strict=False)))
            except ValueError:
                raise ValueError(f'{FROM_ENV}: {item[:60]} is not an address or network') from None
    if nets:
        opts.append(f'from="{",".join(nets)}"')
    return ' '.join([','.join(opts), *parts[i:]])


def install_public_key(public_line: str, host: str, user: str, password: str, port: int = 22, subject: str | None = None) -> dict:
    validate(host, user, port)
    if not password:
        raise ValueError('the host password is required to install the key')
    if not shutil.which('ssh-copy-id'):
        raise InstallError('ssh-copy-id is not installed (package openssh-client)')
    from . import pqpolicy              # ssh-copy-id hands every -o to its ssh
    try:
        kex = pqpolicy.kex_args(None, host, port, subject_type='host' if subject else None, subject=subject)
    except pqpolicy.NoPQKex as exc:
        raise InstallError(str(exc)) from None
    work = Path(tempfile.mkdtemp(prefix='copy-id-', dir=runtime_dir()))
    try:
        pub = work / 'key.pub'
        pub.write_text(restricted_line(public_line) + '\n')   # ssh-copy-id -f appends the file as it is, options and all
        (work / '.ssh').mkdir(mode=0o700)       # ssh-copy-id makes its scratch dir under ~/.ssh; HOME is this dir
        argv = ['ssh-copy-id', '-f', '-i', str(pub), '-p', str(port), *kex,
                '-o', 'StrictHostKeyChecking=yes',      # the caller made sure a person confirmed this key
                '-o', f'UserKnownHostsFile={known_hosts_path()}', '-o', 'GlobalKnownHostsFile=/dev/null',
                *PASSWORD_AUTH_OPTS, '-o', 'ConnectTimeout=10',
                f'{user}@{host}']
        env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': str(work), **askpass_env(password)}
        try:   # no stdin and a new session (no controlling tty), so ssh can only ask the askpass helper
            p = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                               timeout=TIMEOUT, start_new_session=True)
        except subprocess.TimeoutExpired:
            raise InstallError(f'ssh-copy-id timed out after {TIMEOUT}s') from None
    finally:
        shutil.rmtree(work, ignore_errors=True)
    out = (p.stdout + p.stderr).strip()
    if p.returncode != 0:
        refused = pqpolicy.note_refusal(out, host, port)
        if refused:
            raise InstallError(refused)
        lines = [re.sub(r'^\S*ssh-copy-id: (ERROR: )?', '', l) for l in out.splitlines()
                 if l.strip() and not re.match(r'^\S*ssh-copy-id: INFO', l)]
        reason = next((l for l in reversed(lines) if 'denied' in l.lower() or 'error' in l.lower()), lines[-1] if lines else '')
        if 'timed out' in reason.lower():
            reason += (' · nothing answered on that port. If this is the machine running the controller, its firewall is'
                       ' probably dropping connections from the Docker network (with ufw: sudo ufw allow in on br-sforge to'
                       ' any port 22 proto tcp); otherwise check sshd, the address and any VPN routes.')
        raise InstallError(f'ssh-copy-id failed (exit {p.returncode}): {reason}')
    added = re.search(r'Number of key\(s\) added:\s*(\d+)', out)
    return {'host': host, 'user': user, 'port': port, 'keys_added': int(added.group(1)) if added else None}


NOT_VERIFIED = ('ssh-copy-id finished, but logging in with the key still fails. Check that the host allows public key login and that '
                '~/.ssh is not group- or world-writable.')


def install_vault_key(db, conn, key_name: str, host: str, user: str, password: str, port: int = 22, *, bind: str | None, actor: str,
                      audit) -> dict:
    """Keys -> Install and the Setup page's servers in bulk (hostbatch.py), one host: the vault key key_name on user@host with the host's
    password, used once, then the key login proved, then (bind: the actions, such as 'scan' or 'scan,checksum') bound for those. A host
    whose key already logs in gets no second line. Leaves the host as the one route always did: one restricted line in authorized_keys,
    its key confirmed (hostkeys.require_confirmed raises HostKeyNeeded before anything connects), one binding gaining the actions asked
    for and never losing any. audit(actor, action, outcome, host, detail) writes ssh.copy-id, vault.bind and vault.bind.actions, never the
    password. Raises ValueError for a bad host, user or port or a host under lockdown, InstallError when the install or the proof failed
    (audited first). Returns {host, user, port, keys_added, verified, binding_id?, actions?}."""
    from . import hostkeys, pqpolicy
    from .vault import fingerprint
    validate(host, user, port)
    refuse_locked(conn, host, port)             # under lockdown: its private network address only (lockdown.py)
    v = Vault(db, conn)
    public = v.public_key(key_name)
    detail = {'key': key_name, 'user': user, 'port': port}
    try:
        # First: even the key-only probe would pin whatever key the host shows, so a person checks it before anything connects (and the
        # password goes only to that key)
        hostkeys.require_confirmed(conn, host, port)
        if key_login_works(db, conn, key_name, host, user, port):      # already installed: no duplicate line
            res = {'host': host, 'user': user, 'port': port, 'keys_added': 0, 'verified': True}
        else:
            res = install_public_key(public, host, user, password, port, subject=pqpolicy.host_named(conn, host))
            res['verified'] = key_login_works(db, conn, key_name, host, user, port)
    except InstallError as exc:
        audit(actor, 'ssh.copy-id', 'failed', host, detail | {'error': str(exc)})
        raise
    finally:
        del password
    audit(actor, 'ssh.copy-id', 'ok' if res['verified'] else 'failed', host,
          detail | {'fingerprint': fingerprint(public), 'keys_added': res['keys_added'], 'verified': res['verified']})
    if not res['verified']:
        raise InstallError(NOT_VERIFIED)
    if bind:
        existing = next((b for b in v.bindings() if b['key'] == key_name and b['pattern'] == host and b['user'] == user), None)
        if existing:                                 # installed again with more ticked: the binding gains it, never loses any
            res['binding_id'] = existing['binding_id']
            have = existing['actions'].split(',')
            more = ','.join(have + [a for a in bind.split(',') if a not in have])
            if more != existing['actions'] and 'deploy' not in have:
                v.set_actions(existing['binding_id'], more)
                audit(actor, 'vault.bind.actions', 'ok', host, detail | {'binding_id': existing['binding_id'], 'was': existing['actions'], 'actions': more})
            res['actions'] = more
        else:
            res['binding_id'] = v.bind(key_name, host, user, port, bind)
            res['actions'] = bind
            audit(actor, 'vault.bind', 'ok', host, detail | {'binding_id': res['binding_id'], 'actions': bind})
    return res
