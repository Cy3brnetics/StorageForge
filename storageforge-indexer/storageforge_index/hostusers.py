"""Host accounts in bulk: one list of Linux accounts (and their Samba passwords) kept the same on every enrolled host it names.

    host_users rows ──► one signed sync script per host (the list, as bash arrays: signed, never stored, only its hash)
                    ──► passwords, when some are being set, on the runner's stdin (SF-HOSTUSERS 1 · PW name base64 · END)
                        and given back once, as a CSV, to whoever asked. No password is kept: not in the database, the script,
                        the run output or the audit log.

On a host, StorageForge changes only an account it owns there: /var/lib/storageforge/hostusers/NAME lists what it did, and
`created UID` in it, written only when its useradd made the account, is what lets it change or delete one (and only while the UID is
still that). `home-made PATH` is written only when that useradd made the home folder too: a home that was already there (a shared NFS
home, someone's old data, a mount point) is never deleted, and neither is one that is now a mount point, has a mount inside it, or is
on a network file system. The groups, Samba entry and lock it added are listed too; a Samba entry only when its smbpasswd -a made it.
An account that was there before StorageForge is a conflict and is not changed at all (password, Samba password, groups, shell, full
name, lock): only adopting it, a separate action that takes hosts.command and is audited, lets a host take it over (`adopted UID` in
its mark), and an adopted account is still never deleted. An adoption is of the UID the row had then, on the hosts it was on then
(adopt_uid, adopt_hosts): a row moved to another UID or other hosts adopts nothing new until it is adopted again, and someone without
hosts.command who moves it undoes the adoption. Once adopted on a host, the account is StorageForge's there like one it made: whoever
may change an unprivileged account may change it (password included). A group already named like a new account is a conflict too
(useradd would make it the account's own group), and a system account (UID under 1000) or a reserved name is never touched: the
script refuses reserved names itself, whatever row it is given. A UID is kept the same on every host, so files on shared folders belong to the same person everywhere: a host where that
UID is taken, or where the account has another UID, says so and skips that account.

Privilege is judged on the host, on the account as the list asks for it: unless the last person to change a row (or set its password)
also had hosts.command, a host makes or changes an account only when it shows that the account, once synced (its name, UID, primary
group, the groups it is in and the groups the list adds), would be unprivileged: UID 1000 or more, in no privileged group and no system
group (GID under 1000, but for `users`), and named by no sudo, doas or polkit rule (directly or through a group). It checks before
changing anything; what it cannot check counts as privileged. Otherwise the host reports a conflict and skips the account. Removing an
account is judged the same way. A run started by someone without hosts.command carries every row as if saved without it, and adopts
nothing.
"""
from __future__ import annotations

import base64
import csv
import io
import json
import re
import secrets
import shlex
import string
import time

from .db import Conn

KIND = 'hostusers'
USERNAME = re.compile(r'[a-z_][a-z0-9_-]{0,31}')
GROUP = re.compile(r'[a-z_][a-z0-9_-]{0,31}')
FULL_NAME = re.compile(r"[A-Za-z0-9 .'_-]{0,64}")
SHELLS = ('/bin/bash', '/bin/sh', '/usr/bin/zsh', '/usr/bin/fish', '/usr/sbin/nologin')
FIRST_UID, LAST_UID = 3000, 59999
MIN_PASSWORD = 12
PASSWORD_LENGTH = 20
# letters and digits, without the ones people misread: a CSV handed to someone is typed in by hand as often as pasted
ALPHABET = ''.join(c for c in string.ascii_letters + string.digits if c not in 'Il1O0o')
# groups that make an account root, or close to it, or let it read what is not its own (keys, memory, terminals, logs): putting someone
# in one takes hosts.command, as raw commands do. The hosts go further: there any group with a GID under 1000 (but `users`) counts.
PRIVILEGED_GROUPS = frozenset({
    'root', 'sudo', 'wheel', 'admin', 'adm', 'docker', 'lxd', 'incus', 'incus-admin', 'libvirt', 'libvirt-qemu', 'kvm', 'disk', 'shadow',
    'systemd-journal', 'staff', 'storageforge', 'storageforge-deploy', 'kmem', 'mem', 'ssl-cert', 'ssh_keys', 'tty', 'utmp', 'crontab',
    'cron', 'sys', 'bin', 'daemon', 'lp', 'lpadmin', 'mail', 'man', 'news', 'uucp', 'proxy', 'www-data', 'backup', 'operator', 'list',
    'irc', 'src', 'gnats', 'nogroup', 'nobody', 'sambashare', 'input', 'video', 'render', 'audio', 'plugdev', 'netdev', 'dialout',
    'floppy', 'cdrom', 'tape', 'voice', 'fax', 'dip', 'sgx', 'tss', 'systemd-network', 'systemd-resolve', 'systemd-timesync',
    'systemd-coredump', 'messagebus', 'polkitd', 'ssh', 'sshd', 'bluetooth', 'scanner', 'lock', 'audit', 'dbus', 'games', 'ftp',
    'postdrop', 'postfix', 'sasl', 'shutdown', 'halt', 'sync', 'wireshark', 'pcap', 'tcpdump', 'vboxusers', 'podman', 'containerd',
    'microk8s', 'lxc', 'qemu', 'haclient', 'ceph', 'mysql', 'postgres', 'redis', 'syslog', 'log', 'admins', 'sysadmin'})
# names that are the system's own, a package's or StorageForge's: never made, changed or removed from here. Any name of a known system
# group above, any name that starts with _ or systemd-, and these. A host refuses every account under UID 1000 besides.
RESERVED = frozenset({
    'root', 'daemon', 'bin', 'sys', 'sync', 'games', 'man', 'lp', 'mail', 'news', 'uucp', 'proxy', 'www-data', 'backup', 'list', 'irc',
    'gnats', 'nobody', 'nfsnobody', 'messagebus', 'sshd', 'polkitd', 'adm', 'halt', 'shutdown', 'operator', 'ftp', 'storageforge',
    'storageforge-deploy', 'storageforge-agent', 'storageforge-agentctl', 'sfshare', 'postgres', 'mysql', 'mariadb', 'redis', 'mongodb',
    'memcache', 'memcached', 'rabbitmq', 'elasticsearch', 'nginx', 'apache', 'httpd', 'lighttpd', 'caddy', 'haproxy', 'squid', 'bind',
    'named', 'dnsmasq', 'unbound', 'avahi', 'avahi-autoipd', 'colord', 'cups', 'cups-pk-helper', 'saned', 'pulse', 'rtkit', 'geoclue',
    'gdm', 'lightdm', 'sddm', 'usbmux', 'uuidd', 'tcpdump', 'tss', 'landscape', 'pollinate', 'fwupd-refresh', 'dhcpcd', 'chrony',
    'ntp', 'ntpsec', 'postfix', 'exim', 'Debian-exim', 'dovecot', 'dovenull', 'clamav', 'opendkim', 'snmp', 'zabbix', 'nagios',
    'prometheus', 'grafana', 'influxdb', 'docker', 'dockremap', 'containerd', 'libvirt-qemu', 'libvirt-dnsmasq', 'qemu', 'lxd',
    'syslog', 'statd', 'rpc', 'rpcuser', 'nslcd', 'sssd', 'kernoops', 'whoopsie', 'speech-dispatcher', 'hplip', 'nm-openvpn',
    'nm-openconnect', 'ubuntu', 'debian', 'pi', 'admin', 'user', 'guest', 'vagrant', 'ec2-user', 'centos', 'fedora', 'alpine',
    'cloud-user', 'core', 'git', 'gitlab-runner', 'jenkins', 'nut', 'tor', 'debian-tor', 'debian-transmission', 'plex', 'jellyfin',
    'emby', 'minecraft', 'ollama', 'nvidia-persistenced', 'sambashare', 'nogroup', 'users'})


def reserved(name: str) -> bool:
    return name in RESERVED or name in PRIVILEGED_GROUPS or name.startswith(('_', 'systemd-', 'storageforge'))


class HostUserError(ValueError):
    pass


# ── the list ─────────────────────────────────────────────────────────
def _str_list(raw) -> list[str]:
    """A JSON list of strings as it is stored; anything else (not JSON, a string, an object, a list with something other than
    strings in it) is an empty list. It names where an account may be adopted, so what cannot be read adopts nothing."""
    try:
        v = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
    except ValueError:
        return []
    return list(v) if isinstance(v, list) and all(isinstance(x, str) for x in v) else []


def _row(r: dict) -> dict:
    return {'username': r['username'], 'uid': r['uid'], 'full_name': r['full_name'], 'shell': r['shell'],
            'groups': json.loads(r['groups_json'] or '[]'), 'hosts': json.loads(r['hosts_json'] or '[]'),
            'samba': bool(r['samba']), 'locked': bool(r['locked']), 'remove_home': bool(r['remove_home']),
            'host_command': bool(r['host_command']), 'adopt': bool(r.get('adopt') or 0), 'adopt_uid': r.get('adopt_uid'),
            'adopt_hosts': _str_list(r.get('adopt_hosts_json')),
            'created_by': r['created_by'], 'created_at': r['created_at'], 'updated_by': r['updated_by'], 'updated_at': r['updated_at'],
            'password_changed_at': r['password_changed_at'], 'removed_at': r['removed_at']}


def listing(conn: Conn, removed: bool = False) -> list[dict]:
    rows = conn.dicts('SELECT * FROM host_users ORDER BY username')
    return [_row(r) for r in rows if removed or r['removed_at'] is None]


def get(conn: Conn, username: str) -> dict:
    r = conn.one('SELECT * FROM host_users WHERE username = :u', {'u': username})
    if not r or r['removed_at'] is not None:
        raise LookupError(f'no host user {username}')
    return _row(r)


def enrolled_hosts(conn: Conn) -> list[str]:
    """Hosts a signed sync can reach: set up for deploys, and not monitoring-only (agentmonitor)."""
    from . import deploy
    from .agentmonitor import refusal
    return [a['host'] for a in deploy.access(conn) if a['state'] == 'ready' and not refusal(conn, a['host'], 'host users')]


def _groups(value) -> list[str]:
    raw = value if isinstance(value, list) else re.split(r'[\s,]+', str(value or ''))
    out = []
    for g in raw:
        g = str(g).strip()
        if not g:
            continue
        if not GROUP.fullmatch(g):
            raise HostUserError(f'{g!r} is not a group name (lower case letters, digits, _ and -, up to 32)')
        if g not in out:
            out.append(g)
    if len(out) > 32:
        raise HostUserError('at most 32 groups')
    return out


def _hosts(conn: Conn, value) -> list[str]:
    raw = value if isinstance(value, list) else re.split(r'[\s,]+', str(value or ''))
    want = [str(h).strip() for h in raw if str(h).strip()]
    known = set(enrolled_hosts(conn))
    out = []
    for h in want:
        if h not in known:
            raise HostUserError(f'{h} is not a host set up for deploys')
        if h not in out:
            out.append(h)
    return out


def privileged(groups) -> list[str]:
    return sorted(set(groups) & PRIVILEGED_GROUPS)


def _check(conn: Conn, body: dict, current: dict | None) -> dict:
    """The fields of a create (current None) or an edit, checked; an edit keeps what the body leaves out."""
    cur = current or {}
    out = {}
    if current is None:
        name = str(body.get('username') or '').strip()
        if not USERNAME.fullmatch(name):
            raise HostUserError('a username is lower case letters, digits, _ and -, starts with a letter or _, up to 32')
        if reserved(name):
            raise HostUserError(f'{name} is a system, package or StorageForge account or group name, and is not managed here')
        out['username'] = name
    if 'uid' in body or current is None:
        uid = body.get('uid')
        if uid in (None, ''):
            uid = cur.get('uid') if current else None
        else:
            try:
                uid = int(uid)
            except (TypeError, ValueError):
                raise HostUserError('the UID is a number') from None
            if not 1000 <= uid <= LAST_UID:
                raise HostUserError(f'the UID is between 1000 and {LAST_UID}')
        out['uid'] = uid
    if 'full_name' in body:
        fn = str(body.get('full_name') or '').strip()
        if not FULL_NAME.fullmatch(fn):
            raise HostUserError("a full name is letters, digits, spaces and . ' _ -, up to 64")
        out['full_name'] = fn
    if 'shell' in body:
        sh = str(body.get('shell') or '/bin/bash')
        if sh not in SHELLS:
            raise HostUserError(f'the shell is one of {", ".join(SHELLS)}')
        out['shell'] = sh
    if 'groups' in body:
        out['groups'] = _groups(body['groups'])
    if 'hosts' in body:
        out['hosts'] = _hosts(conn, body['hosts'])
    for k in ('samba', 'locked', 'remove_home'):
        if k in body:
            out[k] = bool(body[k])
    return out


def _free_uid(conn: Conn) -> int:
    taken = {r[0] for r in conn.all('SELECT uid FROM host_users WHERE uid IS NOT NULL')}
    return next(u for u in range(FIRST_UID, LAST_UID + 1) if u not in taken)


def _uid_clash(conn: Conn, uid: int | None, name: str):
    if uid is None:
        return
    other = conn.scalar('SELECT username FROM host_users WHERE uid = :i AND username <> :u', {'i': uid, 'u': name})
    if other:
        raise HostUserError(f'UID {uid} is already {other}\'s')


def create(conn: Conn, body: dict, by: str, host_command: bool = False) -> dict:
    """host_command: whoever adds it also has hosts.command, so the account is made even where the host shows it would be privileged.
    Without it a host makes or changes it only where it shows it would not be. An account of that name that was on a host before is
    never taken over by this: that is adopt()."""
    f = _check(conn, body, None)
    name = f['username']
    old = conn.one('SELECT removed_at FROM host_users WHERE username = :u', {'u': name})
    if old and old['removed_at'] is None:
        raise HostUserError(f'{name} is already in the list')
    uid = f['uid'] if f.get('uid') is not None else _free_uid(conn)
    _uid_clash(conn, uid, name)
    now = int(time.time())
    params = {'u': name, 'i': uid, 'fn': f.get('full_name', ''), 'sh': f.get('shell', '/bin/bash'),
              'g': json.dumps(f.get('groups', [])), 'h': json.dumps(f.get('hosts', [])), 'sm': int(f.get('samba', False)),
              'lk': int(f.get('locked', False)), 'hc': int(bool(host_command)), 'by': by, 't': now}
    if old:      # made again after it was removed: the row comes back as new
        conn.execute("""UPDATE host_users SET uid = :i, full_name = :fn, shell = :sh, groups_json = :g, hosts_json = :h, samba = :sm,
                        locked = :lk, remove_home = 0, host_command = :hc, adopt = 0, adopt_uid = NULL, adopt_hosts_json = '[]', created_by = :by, created_at = :t, updated_by = :by, updated_at = :t,
                        password_changed_at = NULL, removed_at = NULL WHERE username = :u""", params)
    else:
        conn.execute("""INSERT INTO host_users (username, uid, full_name, shell, groups_json, hosts_json, samba, locked, host_command,
                                                created_by, created_at, updated_by, updated_at)
                        VALUES (:u, :i, :fn, :sh, :g, :h, :sm, :lk, :hc, :by, :t, :by, :t)""", params)
    return get(conn, name)


def update(conn: Conn, name: str, body: dict, by: str, host_command: bool = False) -> dict:
    """Any change is judged anew: without host_command the account is changed only on hosts that show it unprivileged."""
    cur = get(conn, name)
    f = _check(conn, body, cur)
    if 'uid' in f:
        _uid_clash(conn, f['uid'], name)
    merged = {**cur, **f}
    # an adoption is of one UID on the hosts it was made for; who moves the row to another UID or other hosts without hosts.command
    # undoes it, so a later run (whoever starts it) cannot take over someone else's account for them
    moved = merged['uid'] != cur['uid'] or set(merged['hosts']) != set(cur['hosts'])
    keep_adopt = cur['adopt'] and (host_command or not moved)
    conn.execute("""UPDATE host_users SET uid = :i, full_name = :fn, shell = :sh, groups_json = :g, hosts_json = :h, samba = :sm,
                    locked = :lk, host_command = :hc, adopt = :ad, updated_by = :by, updated_at = :t WHERE username = :u""",
                 {'u': name, 'i': merged['uid'], 'fn': merged['full_name'], 'sh': merged['shell'], 'g': json.dumps(merged['groups']),
                  'h': json.dumps(merged['hosts']), 'sm': int(merged['samba']), 'lk': int(merged['locked']),
                  'hc': int(bool(host_command)), 'ad': int(bool(keep_adopt)), 'by': by,
                  't': int(time.time())})
    return get(conn, name)


def adopt(conn: Conn, name: str, by: str) -> dict:
    """Accounts of this name that were on a host before StorageForge (same name, same UID) are taken over by the next run: their
    password, groups, shell, full name, lock and Samba entry are then StorageForge's to set. The caller has checked hosts.command and
    audits it. An adopted account is still never deleted from here."""
    cur = get(conn, name)
    if cur['uid'] is None:
        raise HostUserError(f'{name} has no UID: an account is adopted by its name and UID')
    hosts = targets(conn, [cur]).get(name, [])
    conn.execute("""UPDATE host_users SET adopt = 1, adopt_uid = :i, adopt_hosts_json = :h, host_command = 1, updated_by = :by,
                    updated_at = :t WHERE username = :u""", {'u': name, 'i': cur['uid'], 'h': json.dumps(hosts), 'by': by, 't': int(time.time())})
    return get(conn, name)


def adopts_on(r: dict, host: str) -> bool:
    """Whether host may adopt the row's account: adopted with this very UID, for this very host."""
    hosts = r.get('adopt_hosts')
    hosts = hosts if isinstance(hosts, list) and all(isinstance(x, str) for x in hosts) else []
    return bool(r.get('adopt')) and r.get('uid') is not None and r.get('adopt_uid') == r['uid'] and host in hosts


def remove(conn: Conn, name: str, remove_home: bool, by: str, host_command: bool = False) -> None:
    """host_command: as for a change. Without it a host removes the account only where it shows it unprivileged."""
    get(conn, name)
    now = int(time.time())
    conn.execute("""UPDATE host_users SET removed_at = :t, remove_home = :rh, host_command = :hc, updated_by = :by, updated_at = :t
                    WHERE username = :u""", {'u': name, 'rh': int(remove_home), 'hc': int(bool(host_command)), 'by': by, 't': now})


def forget(conn: Conn, name: str) -> None:
    """A removed account leaves the list for good: later syncs no longer take it off hosts."""
    if not conn.one('SELECT 1 AS x FROM host_users WHERE username = :u AND removed_at IS NOT NULL', {'u': name}):
        raise LookupError(f'{name} is not a removed host user')
    conn.execute('DELETE FROM host_users WHERE username = :u', {'u': name})


def mark_passwords(conn: Conn, names: list[str]) -> None:
    now = int(time.time())
    for n in names:
        conn.execute('UPDATE host_users SET password_changed_at = :t WHERE username = :u', {'u': n, 't': now})


def judge(conn: Conn, names: list[str], host_command: bool) -> None:
    """Before a password is sent: setting one is a change like any other, so without host_command it is set (and the account touched)
    only on hosts that show the account unprivileged. Called before the script is made, which carries the flag."""
    for n in names:
        conn.execute('UPDATE host_users SET host_command = :hc WHERE username = :u', {'u': n, 'hc': int(bool(host_command))})


# ── passwords ────────────────────────────────────────────────────────
def generate_password(length: int = PASSWORD_LENGTH) -> str:
    """Letters and digits (~110 bits at 20), with at least one of each kind, so a host's password rules take it."""
    while True:
        pw = ''.join(secrets.choice(ALPHABET) for _ in range(length))
        if any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw):
            return pw


def check_password(pw: str) -> str:
    if len(pw) < MIN_PASSWORD:
        raise HostUserError(f'a password is at least {MIN_PASSWORD} characters')
    if len(pw) > 256 or any(c in pw for c in '\n\r\0'):
        raise HostUserError('a password is one line of at most 256 characters')
    return pw


def payload(passwords: dict[str, str]) -> bytes:
    """What the sync script reads on stdin in an apply: the mark, PW NAME BASE64 per account, END."""
    lines = ['SF-HOSTUSERS 1'] + [f'PW {n} ' + base64.b64encode(p.encode()).decode() for n, p in passwords.items()]
    return ('\n'.join(lines) + '\nEND\n').encode()


def _cell(v: str) -> str:
    """A spreadsheet runs a cell that starts with = + - @ as a formula: such a value is written as text."""
    v = str(v)
    return "'" + v if v[:1] in ('=', '+', '-', '@', '\t', '\r') else v


def csv_text(rows: list[dict], passwords: dict[str, str], hosts_of: dict[str, list[str]], at: int | None = None) -> str:
    at = int(time.time()) if at is None else at
    stamp = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(at))
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator='\r\n')
    w.writerow(['username', 'password', 'full_name', 'uid', 'samba', 'hosts', 'changed_at'])
    for r in rows:
        if r['username'] in passwords:
            w.writerow([_cell(r['username']), _cell(passwords[r['username']]), _cell(r['full_name']), r['uid'] or '',
                        'yes' if r['samba'] else 'no', _cell(' '.join(hosts_of.get(r['username'], []))), stamp])
    return buf.getvalue()


# ── on the hosts ─────────────────────────────────────────────────────
def targets(conn: Conn, rows: list[dict] | None = None) -> dict[str, list[str]]:
    """username -> the enrolled hosts it belongs on (an empty hosts list: all of them). Removed accounts belong nowhere."""
    every = enrolled_hosts(conn)
    rows = listing(conn) if rows is None else rows
    return {r['username']: [h for h in every if not r['hosts'] or h in r['hosts']] for r in rows if r['removed_at'] is None}


SYNC_BODY = r'''
APPLY=0
for a in "$@"; do [[ $a == --apply ]] && APPLY=1; done
MODE=$( ((APPLY)) && echo apply || echo report )
# The signed runner runs this under sudo, which resets the environment, so on a host these are always the defaults. Tests point them
# at stand-ins whatever user runs them (root too), so a test never reads or writes this machine's own.
MARKS=${SF_HOSTUSERS_MARKS:-/var/lib/storageforge/hostusers}
SUDOERS=${SF_HOSTUSERS_SUDOERS:-/etc/sudoers /etc/sudoers.d}
DOAS=${SF_HOSTUSERS_DOAS:-/etc/doas.conf /etc/doas.d}
POLKIT=${SF_HOSTUSERS_POLKIT:-/etc/polkit-1/rules.d /usr/share/polkit-1/rules.d /etc/polkit-1/localauthority /etc/polkit-1/localauthority.conf.d /var/lib/polkit-1/localauthority}
NSSWITCH=${SF_HOSTUSERS_NSSWITCH:-/etc/nsswitch.conf}
HOME_BASE=${SF_HOSTUSERS_HOME_BASE:-$(useradd -D 2>/dev/null | sed -n 's/^HOME=//p')}
HOME_BASE=${HOME_BASE:-/home}; HOME_BASE=${HOME_BASE%/}
SYSTEM_GROUPS_OK=' users '      # the one group under GID 1000 that gives nothing: every other one counts as privileged
# file systems a home on which is never deleted from here: shared or network ones, where another host's (or person's) data may be
NET_FS=' nfs nfs4 cifs smb3 smbfs ncpfs ceph cephfs glusterfs fuse.glusterfs fuse.sshfs fuse.rclone fuse.s3fs fuse.cephfs 9p virtiofs lustre afs openafs davfs gpfs ocfs2 gfs2 beegfs moosefs fuse.moosefs orangefs '
TODAY=$(( $(date +%s) / 86400 ))
PROBLEMS=0
ok() { printf '  ok        %s\n' "$*"; }
missing() { printf '  missing   %s\n' "$*"; }
doing() { printf '  ->        %s\n' "$*"; }
info() { printf '  info      %s\n' "$*"; }
conflict() { printf '  conflict  %s\n' "$*"; PROBLEMS=$((PROBLEMS + 1)); }
section() { printf '\n== %s ==\n' "$*"; }
joined() { local IFS=';'; printf '%s' "$*" | sed 's/;/, /g'; }

declare -A PW=()
if ((APPLY)) && [[ ! -t 0 ]] && IFS= read -r -t 10 line && [[ $line == "SF-HOSTUSERS 1" ]]; then
  while IFS=" " read -r -t 10 tag name b64; do
    [[ $tag == END ]] && break
    [[ $tag == PW && $name =~ ^[a-z_][a-z0-9_-]{0,31}$ && $b64 =~ ^[A-Za-z0-9+/]+=*$ ]] || { conflict "a password on stdin was not in the expected form: skipped"; continue; }
    PW[$name]=$b64
  done
fi
line='' b64=''

HAS_SMB=0; command -v smbpasswd >/dev/null 2>&1 && command -v pdbedit >/dev/null 2>&1 && HAS_SMB=1
smb_known() { ((HAS_SMB)) && pdbedit -L 2>/dev/null | cut -d: -f1 | grep -qx "$1"; }
smb_disabled() { pdbedit -L -v -u "$1" 2>/dev/null | sed -n 's/^Account Flags:[[:space:]]*\[\(.*\)\].*/\1/p' | grep -q D; }
mark_has() { [[ -f $MARKS/$1 ]] && grep -qx "$2" "$MARKS/$1"; }
mark_add() { ((APPLY)) || return 0; (umask 077; mkdir -p "$MARKS"); mark_has "$1" "$2" || printf '%s\n' "$2" >>"$MARKS/$1"; }
mark_del() { [[ -f $MARKS/$1 ]] || return 0; ((APPLY)) || return 0; grep -vx "$2" "$MARKS/$1" >"$MARKS/$1.new"; mv -f "$MARKS/$1.new" "$MARKS/$1"; }
mark_drop() { ((APPLY)) || return 0; rm -f -- "${MARKS:?}/${1:?}"; }
made_here() { mark_has "$1" "created $2"; }      # StorageForge's useradd made it, with this UID: the only account it may delete
pw_locked() { local st; st=$(passwd -S "$1" 2>/dev/null | awk '{print $2}'); [[ $st == L || $st == LK ]]; }
expired() { local e; e=$(getent shadow "$1" 2>/dev/null | cut -d: -f8); [[ $e =~ ^[0-9]+$ ]] && ((e <= TODAY)); }
owned() { made_here "$1" "$2" || mark_has "$1" "adopted $2"; }      # made here, or adopted on purpose: the only accounts changed

# Prints why u's home h must be kept, and is true; false only when it may go with userdel -r: StorageForge's useradd made that very
# folder (home-made in the mark), it is a real folder (no link) owned by the account, it is not a mount point, nothing is mounted inside
# it, and the file system it is on is not a shared or network one. What cannot be checked keeps it.
home_kept() {
  local u=$1 h=$2 uid=$3 m t fs best='' bestfs=''
  [[ -n $h && $h == /* ]] || { echo "its home is not a full path"; return 0; }
  mark_has "$u" "home-made $h" || { echo "StorageForge did not make $h"; return 0; }
  [[ -L $h ]] && { echo "$h is a symbolic link"; return 0; }
  [[ -d $h ]] || { echo "$h is not a folder"; return 0; }
  [[ $(realpath -e -- "$h" 2>/dev/null) == "$h" ]] || { echo "$h leads somewhere else"; return 0; }
  [[ $(stat -c %u -- "$h" 2>/dev/null) == "$uid" ]] || { echo "$h is not owned by UID $uid"; return 0; }
  m=$(findmnt -rn -o TARGET,FSTYPE 2>/dev/null) && [[ -n $m ]] || { echo "the mounts cannot be read (findmnt)"; return 0; }
  while read -r t fs; do
    t=$(printf '%b' "$t")       # findmnt -r writes a space as \x20
    [[ $t == "$h" ]] && { echo "$h is a mount point"; return 0; }
    [[ $t == "$h"/* ]] && { echo "$t is mounted inside $h"; return 0; }
    if [[ $t == / || $h == "$t"/* ]] && ((${#t} >= ${#best})); then best=$t bestfs=$fs; fi
  done <<<"$m"
  [[ -n $bestfs ]] || { echo "the file system of $h cannot be told"; return 0; }
  [[ $NET_FS == *" $bestfs "* || $bestfs == fuse* ]] && { echo "$h is on $bestfs, a shared or network file system"; return 0; }
  if command -v mountpoint >/dev/null 2>&1 && mountpoint -q -- "$h" 2>/dev/null; then echo "$h is a mount point"; return 0; fi
  return 1
}

# Prints why u, as the list asks for it, would be privileged on this host, and is true; it is false only when the host shows it would
# not be. What is judged is the state asked for, before anything changes: the name, the UID the list gives it, its primary group (for an
# account still to be made: the group named after it), the groups it is in now and the groups the list adds. Each is checked against
# the privileged groups, every sudo rule (by name, #UID, %group, %#GID), every doas rule (by name, UID, :group, :GID) and every polkit
# rule or authority file that names it or one of its groups. What cannot be checked is not taken as safe: a rule file that cannot be
# read, a doas line that cannot be parsed, an include of a file not checked here, a netgroup or non-Unix group, sudo rules from LDAP or
# sssd, a rule naming a GID no group has yet (a group made here could get it), or a UID that is not known yet.
RE_INCLUDE='^[[:space:]]*[#@]include(dir)?[[:space:]]+([^[:space:]]+)' RE_COMMENT='^[[:space:]]*#' RE_UIDSPEC='^[[:space:]]*#[0-9]'
rule_files() {      # the files under the paths given: a folder's files (polkit's, at any depth), a file as it is
  local p
  for p in "$@"; do
    if [[ -d $p ]]; then find "$p" -type f 2>/dev/null | LC_ALL=C sort
    elif [[ -e $p ]]; then printf '%s\n' "$p"; fi
  done
}
# a GID no group here has, when the account would be in a group still to be made (privileged_want's newgid): that group could get it
new_gid_named() { [[ $1 =~ ^[0-9]+$ ]] && ((newgid)) && ! getent group "$1" >/dev/null 2>&1; }
privileged_want() {
  local u=$1 uid=$2 want=$3 exists=0 g f x t ident line i
  local -a names=() gids=() added=() sudo_toks=() doas_toks=() pk_toks=() w=()
  local newgid=0
  [[ $uid =~ ^[0-9]+$ ]] || { echo "its UID is not known before it is made"; return 0; }
  ((uid < 1000)) && { echo "UID $uid"; return 0; }
  if id "$u" >/dev/null 2>&1; then
    exists=1
    x=$(id -nG "$u" 2>/dev/null) || { echo "its groups cannot be read"; return 0; }
    read -r -a names <<<"$x"
    g=$(getent passwd "$u" | cut -d: -f4); [[ -n $g ]] && x=$(getent group "$g" | cut -d: -f1) && [[ -n $x ]] && names+=("$x")
  else
    names=("$u")      # useradd puts it in the group named after it (-g NAME, or -U makes it)
  fi
  IFS=, read -r -a added <<<"$want"
  for g in "${added[@]}"; do [[ -n $g ]] && names+=("$g"); done
  for g in "${names[@]}"; do
    [[ " $PRIV_GROUPS " == *" $g "* ]] && { echo "it would be in group $g"; return 0; }
    x=$(getent group "$g" 2>/dev/null | cut -d: -f3)
    if [[ -n $x ]]; then
      [[ $x =~ ^[0-9]+$ ]] || { echo "group $g has no GID that can be read"; return 0; }
      ((x < 1000)) && [[ $SYSTEM_GROUPS_OK != *" $g "* ]] && { echo "it would be in system group $g (GID $x)"; return 0; }
      gids+=("$x")
    else newgid=1; fi
  done
  sudo_toks=("$u" "#$uid") doas_toks=("$u" "$uid") pk_toks=("$u" "unix-user:$u" "unix-user:$uid")
  for g in "${names[@]}"; do sudo_toks+=("%$g" "%:$g") doas_toks+=(":$g") pk_toks+=("$g" "unix-group:$g" "unix-netgroup:$g"); done
  for x in "${gids[@]}"; do sudo_toks+=("%#$x" "%:#$x") doas_toks+=(":$x"); done

  # sudo: rules from LDAP or sssd cannot be read here
  if [[ -r $NSSWITCH ]]; then
    x=$(sed -n 's/^[[:space:]]*sudoers:[[:space:]]*//p' "$NSSWITCH" | tr -s ' \t' ' ')
    for t in $x; do [[ $t == files ]] || { echo "sudo rules also come from $t, which is not checked here"; return 0; }; done
  fi
  while IFS= read -r f; do
    [[ -r $f ]] || { echo "$f cannot be read"; return 0; }
    while IFS= read -r line || [[ -n $line ]]; do
      if [[ $line =~ $RE_INCLUDE ]]; then
        t=${BASH_REMATCH[2]}
        [[ " $SUDOERS " == *" ${t%/} "* ]] || { echo "$f includes $t, which is not checked here"; return 0; }
        continue
      fi
      [[ $line =~ $RE_COMMENT && ! $line =~ $RE_UIDSPEC ]] && continue      # a comment; #1000 is a UID
      line=${line%%[[:space:]]#[!0-9]*}
      [[ $line =~ ^[[:space:]]*ALL[[:space:]] ]] && { echo "$f gives everyone a rule"; return 0; }
      [[ $line =~ ^[[:space:]]*Defaults ]] && continue
      for t in $(tr -s ' \t,=():!' '\n' <<<"$line"); do
        for x in "${sudo_toks[@]}"; do [[ $t == "$x" ]] && { echo "$f names $x"; return 0; }; done
        [[ $t == +[A-Za-z_]* ]] && { echo "$f names netgroup $t, which is not checked here"; return 0; }
        [[ $t == %:* ]] && { echo "$f names non-Unix group $t, which is not checked here"; return 0; }
        [[ $t == %#* ]] && new_gid_named "${t#%#}" && { echo "$f names GID ${t#%#}, which a group made here could get"; return 0; }
      done
    done <"$f"
  done < <(rule_files $SUDOERS)

  # doas: permit [options] identity [as target] [cmd ...], identity a name, a UID, :group or :GID. Its own parser: a line that is not
  # in that form counts as privileged.
  while IFS= read -r f; do
    [[ -r $f ]] || { echo "$f cannot be read"; return 0; }
    x=
    while IFS= read -r line || [[ -n $line ]]; do
      line=${line%%#*}
      if [[ $line == *\\ ]]; then x+="${line%\\} "; continue; fi
      line="$x$line" x=
      read -r -a w <<<"$line" || true
      ((${#w[@]})) || continue
      [[ ${w[0]} == deny ]] && continue
      [[ ${w[0]} == permit ]] || { echo "$f has a line that cannot be parsed here"; return 0; }
      i=1
      while ((i < ${#w[@]})); do
        case ${w[i]} in
          nopass|nolog|persist|keepenv) i=$((i + 1)) ;;
          setenv) i=$((i + 1)); while ((i < ${#w[@]})) && [[ ${w[i]} != *\} ]]; do i=$((i + 1)); done; i=$((i + 1)) ;;
          setenv\{*) while ((i < ${#w[@]})) && [[ ${w[i]} != *\} ]]; do i=$((i + 1)); done; i=$((i + 1)) ;;
          *) break ;;
        esac
      done
      ident=${w[i]:-}; ident=${ident//\"/}
      [[ -n $ident ]] || { echo "$f has a line that cannot be parsed here"; return 0; }
      for t in "${doas_toks[@]}"; do [[ $ident == "$t" ]] && { echo "$f permits $ident"; return 0; }; done
      [[ $ident == :* ]] && new_gid_named "${ident#:}" && { echo "$f permits GID ${ident#:}, which a group made here could get"; return 0; }
    done <"$f"
  done < <(rule_files $DOAS)

  # polkit: a rule or authority file that names it or one of its groups (unix-user:, unix-group:, or a quoted name in a .rules file)
  while IFS= read -r f; do
    [[ -r $f ]] || { echo "$f cannot be read"; return 0; }
    while IFS= read -r t; do
      t=${t//\"/}; t=${t//\'/}
      for x in "${pk_toks[@]}"; do [[ $t == "$x" ]] && { echo "polkit: $f names $x"; return 0; }; done
    done < <(grep -oE "\"[^\"]*\"|'[^']*'|unix-(user|group|netgroup):[^;,[:space:]\"']+" "$f" 2>/dev/null | tr ';,' '\n\n')
  done < <(rule_files $POLKIT)

  if ((exists)) && command -v sudo >/dev/null 2>&1; then     # what sudo itself makes of it now, plugins included
    x=$(sudo -n -l -U "$u" 2>&1)
    [[ $x == *"is not allowed to run sudo"* ]] || { echo "sudo -l lists rules for it"; return 0; }
  fi
  return 1
}

set_pw() {      # the value goes from the array through printf (a builtin) into a pipe: it is on no command line and nothing prints it
  local u=$1 pw had=0
  pw=$(printf '%s' "${PW[$u]}" | base64 -d) || { conflict "$u: could not read its new password"; return 1; }
  if printf '%s:%s\n' "$u" "$pw" | chpasswd; then ok "$u: password set"; else conflict "$u: chpasswd failed"; pw=; return 1; fi
  if [[ $2 == 1 ]]; then
    if ((HAS_SMB)); then
      smb_known "$u" && had=1       # smbpasswd -a also changes an entry that is there: only one it makes is StorageForge's to remove
      if printf '%s\n%s\n' "$pw" "$pw" | smbpasswd -s -a "$u" >/dev/null; then
        if ((had)); then ok "$u: Samba password set (its Samba account was there before: never removed from here)"
        else ok "$u: Samba account made"; mark_add "$u" samba; fi
      else conflict "$u: smbpasswd failed"; fi
    else info "$u: Samba is not installed here, so there is no Samba password to set"; fi
  fi
  pw=
}

echo "host users · $MODE on $(uname -n)"
nologin=/usr/sbin/nologin; [[ -x $nologin ]] || nologin=/sbin/nologin
for i in "${!U_NAME[@]}"; do
  u=${U_NAME[$i]} uid=${U_UID[$i]} gecos=${U_GECOS[$i]} sh=${U_SHELL[$i]} groups=${U_GROUPS[$i]} smb=${U_SAMBA[$i]}
  lock=${U_LOCKED[$i]} want=${U_STATE[$i]} rmhome=${U_RMHOME[$i]} hostcmd=${U_HOSTCMD[$i]} adopt=${U_ADOPT[$i]:-0}
  section "$u ($want)"
  # the API refuses these names; a row that came in some other way (a restored backup) is refused here too: the deploy user, the
  # system's, a package's, a system group's
  if [[ " $RESERVED_NAMES $PRIV_GROUPS " == *" $u "* || $u == _* || $u == systemd-* || $u == storageforge* ]]; then
    conflict "$u is a reserved name (system, package or StorageForge): not touched"; continue
  fi
  [[ $sh == /usr/sbin/nologin ]] && sh=$nologin
  if id "$u" >/dev/null 2>&1; then cur_uid=$(id -u "$u"); else cur_uid=; fi
  if [[ -n $cur_uid ]] && ((cur_uid < 1000)); then conflict "$u is a system account here (UID $cur_uid): not touched"; continue; fi

  if [[ $want == absent ]]; then
    [[ -z $cur_uid ]] && { ok "$u is not here"; [[ -f $MARKS/$u ]] && mark_drop "$u"; continue; }
    if ! made_here "$u" "$cur_uid"; then
      if [[ -f $MARKS/$u ]] && grep -q '^created ' "$MARKS/$u"; then
        info "$u has UID $cur_uid here, not the UID StorageForge made it with: kept (remove it by hand if it should go)"
      else info "$u was here before StorageForge managed it: kept (remove it by hand if it should go)"; fi
      continue
    fi
    if [[ -n $uid && $cur_uid != "$uid" ]]; then info "$u has UID $cur_uid here, not $uid: kept (remove it by hand if it should go)"; continue; fi
    if [[ $hostcmd != 1 ]] && why=$(privileged_want "$u" "$cur_uid" ""); then
      conflict "$u is privileged here ($why): not removed (that takes the hosts.command permission: someone with it removes it again)"
      continue
    fi
    home=$(getent passwd "$u" | cut -d: -f6) rm_home=0
    if [[ $rmhome == 1 ]]; then
      if why=$(home_kept "$u" "$home" "$cur_uid"); then info "$u: home folder kept: $why"; else rm_home=1; fi
    fi
    if ((APPLY)); then
      if mark_has "$u" samba && smb_known "$u"; then doing "smbpasswd -x $u"; smbpasswd -x "$u" >/dev/null || conflict "$u: smbpasswd -x failed"; fi
      pkill -KILL -u "$u" 2>/dev/null || true
      if ((rm_home)); then doing "userdel -r $u"; err=$(userdel -r "$u" 2>&1); rc=$?
      else doing "userdel $u (home kept)"; err=$(userdel "$u" 2>&1); rc=$?; fi
      [[ -n $err ]] && printf '%s\n' "$err" | sed 's/^/  userdel:  /'
      if id "$u" >/dev/null 2>&1; then conflict "$u: userdel failed (exit $rc)"
      else
        mark_drop "$u"
        if ((rc)); then conflict "$u removed, but userdel ended with exit $rc (12: its home or mail was not all removed)"; else ok "$u removed"; fi
      fi
    else
      missing "$u is still here (apply removes it$( ((rm_home)) && echo ' and its home folder'))"
    fi
    continue
  fi

  if [[ -z $cur_uid ]]; then
    if [[ -n $uid ]] && getent passwd "$uid" >/dev/null 2>&1; then
      conflict "UID $uid is already $(getent passwd "$uid" | cut -d: -f1) here: $u not made (give it another UID)"; continue
    fi
    if x=$(getent group "$u" 2>/dev/null); then      # useradd would make that group, someone else's or the system's, this account's own
      conflict "a group named $u is already here (GID $(cut -d: -f3 <<<"$x")): $u not made (give the account another name)"; continue
    fi
    if [[ $hostcmd != 1 ]] && why=$(privileged_want "$u" "$uid" "$groups"); then
      conflict "$u would be privileged here ($why): not made (that takes the hosts.command permission: someone with it saves the account again)"
      continue
    fi
    if ((APPLY)); then
      doing "useradd $u${uid:+ (UID $uid)}"
      home=$HOME_BASE/$u home_was=0
      [[ -e $home || -L $home ]] && home_was=1      # a shared home, someone's old data, a mount point: used, never made or deleted here
      if ((home_was)); then mk=(-M -d "$home"); else mk=(-m -d "$home"); fi
      if useradd "${mk[@]}" ${uid:+-u "$uid"} -U -s "$sh" -c "$gecos" "$u"; then
        # a fresh mark: whatever an earlier one listed was about an account of that name that is gone
        (umask 077; mkdir -p "$MARKS"; printf 'created %s\n' "$(id -u "$u")" >"$MARKS/$u"
         if ((!home_was)) && [[ -d $home && ! -L $home ]]; then printf 'home-made %s\n' "$home" >>"$MARKS/$u"; fi)
        ok "$u made (UID $(id -u "$u"))"
        ((home_was)) && info "$u: its home folder $home was already here: used as it is, and never deleted from here"
        [[ -n ${PW[$u]+x} ]] || { passwd -l "$u" >/dev/null 2>&1; info "$u has no password yet: it cannot sign in with one until a password is set"; }
      else conflict "$u: useradd failed"; continue; fi
    else
      missing "$u is not here${uid:+ (would be UID $uid)}"
    fi
  else
    if [[ -n $uid && $cur_uid != "$uid" ]]; then
      conflict "$u has UID $cur_uid here, not $uid: not changed (files on shared folders would look like someone else's; renumber it by hand, or give the list its UID)"
      continue
    fi
    mine=0; owned "$u" "$cur_uid" && mine=1
    if ((!mine)) && [[ $adopt != 1 ]]; then
      conflict "$u was here before StorageForge (UID $cur_uid): not changed: its password, groups, shell, full name, lock and Samba stay as they are (someone with hosts.command can adopt it, or give the list another name)"
      continue
    fi
    if [[ $hostcmd != 1 ]] && why=$(privileged_want "$u" "${uid:-$cur_uid}" "$groups"); then
      conflict "$u is privileged here, or would be once changed ($why): not changed (that takes the hosts.command permission: someone with it saves the account again)"
      continue
    fi
    if ((!mine)); then
      if ((APPLY)); then
        # a fresh mark: an account made by hand is StorageForge's from now on, but was never made by it (so never deleted)
        (umask 077; mkdir -p "$MARKS"; printf 'adopted %s\n' "$cur_uid" >"$MARKS/$u"); ok "$u adopted (UID $cur_uid; it was here before StorageForge: never deleted from here)"
      else missing "$u was here before StorageForge: apply adopts it (UID $cur_uid)"; fi
    fi
    ok "$u is here (UID $cur_uid)"
    cur_sh=$(getent passwd "$u" | cut -d: -f7)
    if [[ $cur_sh != "$sh" ]]; then
      if ((APPLY)); then doing "usermod -s $sh $u"; usermod -s "$sh" "$u" || conflict "$u: could not change its shell"; else missing "$u: shell $cur_sh, wants $sh"; fi
    fi
    cur_gecos=$(getent passwd "$u" | cut -d: -f5)
    if [[ $cur_gecos != "$gecos" ]]; then
      if ((APPLY)); then usermod -c "$gecos" "$u" && ok "$u: full name set" || conflict "$u: could not set its full name"; else missing "$u: full name differs"; fi
    fi
  fi
  ((APPLY)) || id "$u" >/dev/null 2>&1 || { [[ -n $groups ]] && info "$u would join: ${groups//,/ }"; continue; }
  id "$u" >/dev/null 2>&1 || continue

  IFS=, read -r -a want_groups <<<"$groups"
  member=" $(id -nG "$u" 2>/dev/null) "
  for g in "${want_groups[@]}"; do
    [[ -z $g ]] && continue
    if ! getent group "$g" >/dev/null 2>&1; then
      if ((APPLY)); then
        if [[ $g == sfshare ]] && ! getent group 2900 >/dev/null 2>&1; then doing "groupadd -g 2900 sfshare"; groupadd -g 2900 sfshare
        else doing "groupadd $g"; groupadd "$g"; fi || { conflict "could not make group $g"; continue; }
      else missing "group $g (apply makes it)"; continue; fi
    fi
    if [[ $member == *" $g "* ]]; then ok "$u is in $g"
    elif ((APPLY)); then doing "usermod -aG $g $u"; usermod -aG "$g" "$u" && mark_add "$u" "group $g" || conflict "$u: could not join $g"
    else missing "$u is not in $g"; fi
  done
  if [[ -f $MARKS/$u ]]; then      # groups StorageForge added before and the list no longer has
    while read -r tag g; do
      [[ $tag == group && -n $g && ",$groups," != *",$g,"* ]] || continue
      if [[ $member == *" $g "* ]]; then
        if ((APPLY)); then doing "gpasswd -d $u $g"; gpasswd -d "$u" "$g" >/dev/null && mark_del "$u" "group $g" || conflict "$u: could not leave $g"
        else missing "$u is still in $g (StorageForge added it; the list no longer has it)"; fi
      else mark_del "$u" "group $g"; fi
    done < <(cat -- "$MARKS/$u")
  fi

  [[ -n ${PW[$u]+x} ]] && set_pw "$u" "$smb"
  if [[ $smb == 1 ]]; then
    if ! ((HAS_SMB)); then info "$u: Samba is not installed here"
    elif smb_known "$u"; then ok "$u has a Samba account"
    elif [[ -z ${PW[$u]+x} ]]; then missing "$u has no Samba account yet: set its password (or rotate) to make one"; fi
  elif mark_has "$u" samba && smb_known "$u"; then
    if ((APPLY)); then doing "smbpasswd -x $u"; smbpasswd -x "$u" >/dev/null && mark_del "$u" samba || conflict "$u: smbpasswd -x failed"
    else missing "$u still has the Samba account StorageForge made"; fi
  fi

  # locked: no password sign-in, an expired account (so its SSH keys stop too) and a disabled Samba entry. All three are checked on
  # every run, and whichever drifted is put back (a password set above is locked again here).
  if [[ $lock == 1 ]]; then
    drift=()
    pw_locked "$u" || drift+=("password sign-in is open")
    expired "$u" || drift+=("the account has not expired")
    [[ -n ${PW[$u]+x} ]] && drift+=("a password was just set")
    smb_on=0; smb_known "$u" && ! smb_disabled "$u" && smb_on=1
    ((smb_on)) && drift+=("its Samba account is enabled")
    if ((${#drift[@]} == 0)); then ok "$u is locked"
    elif ((APPLY)); then
      doing "lock $u: $(joined "${drift[@]}")"
      if usermod -L -e 1 "$u"; then
        mark_add "$u" locked
        if ((smb_on)); then smbpasswd -d "$u" >/dev/null || conflict "$u: could not disable its Samba account"; fi
        { pw_locked "$u" && expired "$u"; } || conflict "$u: still not locked after usermod -L -e 1"
      else conflict "$u: could not lock it"; fi
    else missing "$u is not locked: $(joined "${drift[@]}")"; fi
  elif mark_has "$u" locked; then
    if ((APPLY)); then
      doing "usermod -U -e '' $u"
      usermod -e '' "$u" || conflict "$u: could not take its expiry off"
      usermod -U "$u" >/dev/null 2>&1 || info "$u has no password to unlock: set one"
      smb_known "$u" && smbpasswd -e "$u" >/dev/null
      mark_del "$u" locked
    else missing "$u is locked (StorageForge locked it; the list no longer does)"; fi
  fi
done
PW=()
echo
if ((PROBLEMS)); then echo "$PROBLEMS problem(s)"; exit 1; fi
'''


def sync_script(conn: Conn, host: str, rows: list[dict] | None = None) -> str:
    """The bash script that makes host's accounts match the list: present where the account belongs on host, absent elsewhere."""
    rows = listing(conn, removed=True) if rows is None else rows
    where = targets(conn, rows)
    q = shlex.quote
    cols = {k: [] for k in ('NAME', 'UID', 'GECOS', 'SHELL', 'GROUPS', 'SAMBA', 'LOCKED', 'STATE', 'RMHOME', 'HOSTCMD', 'ADOPT')}
    for r in rows:
        present = r['removed_at'] is None and host in where.get(r['username'], [])
        for k, v in (('NAME', r['username']), ('UID', r['uid'] or ''), ('GECOS', r['full_name']), ('SHELL', r['shell']),
                     ('GROUPS', ','.join(r['groups'])), ('SAMBA', int(r['samba'])), ('LOCKED', int(r['locked'])),
                     ('STATE', 'present' if present else 'absent'), ('RMHOME', int(r['remove_home'])),
                     ('HOSTCMD', int(r['host_command'])), ('ADOPT', int(adopts_on(r, host)))):
            cols[k].append(q(str(v)))
    header = ('#!/usr/bin/env bash\n'
              '# Written by StorageForge: the host accounts list (hostusers.py). Passwords come on stdin, never in this script.\n'
              'set -u\nexport LC_ALL=C\n'
              f'PRIV_GROUPS={q(" ".join(sorted(PRIVILEGED_GROUPS)))}\n'
              f'RESERVED_NAMES={q(" ".join(sorted(RESERVED)))}\n'
              + ''.join(f'U_{k}=({" ".join(v)})\n' for k, v in cols.items()))
    return header + SYNC_BODY


def deploy_items(conn: Conn, mode: str, passwords: dict[str, str] | None = None, host_command: bool = True) -> list[dict]:
    """One signed run per enrolled host. passwords go to each host the account belongs on, on stdin, in an apply only.
    host_command: whoever starts the run has it. Without it every row goes as if saved without it (a host changes, makes or removes
    an account only where it shows it unprivileged) and nothing is adopted, whoever saved the row."""
    rows = listing(conn, removed=True)
    if not host_command:
        rows = [{**r, 'host_command': False, 'adopt': False} for r in rows]
    where = targets(conn, rows)
    args = ['--apply'] if mode == 'apply' else []
    items = []
    for h in enrolled_hosts(conn):
        it = {'host': h, 'script': sync_script(conn, h, rows), 'args': args, 'kind': KIND, 'ref': 'all', 'mode': mode, 'phase': 0,
              'timeout': 600}
        mine = {n: p for n, p in (passwords or {}).items() if h in where.get(n, [])}
        if mode == 'apply' and mine:
            it['data'] = payload(mine)
        items.append(it)
    return items
