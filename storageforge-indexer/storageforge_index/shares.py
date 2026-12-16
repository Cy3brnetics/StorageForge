"""Deploy NFS and SMB servers from a host's design, and mount the shares on client hosts.

Exports added in the topology view (or the planner) live in the host's saved design. The scan reports the shares a
host already serves; the ones you add are what this deploys. script() writes one Bash script per server, in the
style of storage-setup.sh: a read-only report by default, --apply to make it so, --host to run it elsewhere.

Scans report the host's package manager and which NFS and SMB programs it has, so the share check can say what a deploy
would install. The script looks again when it runs, on the host itself, and that decides what it installs.

Server side: installs the NFS server or Samba if missing, writes StorageForge's own files
(/etc/exports.d/storageforge.exports, /etc/samba/storageforge.conf, included once from smb.conf), labels SMB paths
for SELinux, opens the firewall (firewalld or ufw) for the clients, and starts the services.
Client side, for each "mount on" entry: installs the mount helper, appends an fstab line (automount, nofail,
_netdev, plus any options the design sets) after a backup, keeps SMB credentials in a 0600 file, and mounts it. Lines
it did not write are not edited: a different fstab line for the same mount point is a conflict to fix by hand.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import shlex

from . import netshares, oldshares, pqpolicy, site
from .db import Conn, loads
from .moves import _subtree_sql, find_host, host_slug, hosts, mount_of
from .payloads import is_designed, share_key
from .scriptkit import CIFS_KERNEL, FSTAB_ERRORS, HELPERS, KEX_SSH_FN, PACKAGES, REMOTE, comments, host_name, one_line, package_check
from .when import now_text
from . import secretstore

SMB_NAME = re.compile(r'[A-Za-z0-9_.$-]{1,80}')
NFS_DEFAULT = 'rw,sync,no_subtree_check'
NFS_CLIENT = re.compile(r'[A-Za-z0-9.*?:/@_\[\]-]{1,255}')
NFS_OPTION = re.compile(r'rw|ro|sync|async|(no_)?subtree_check|(no_)?root_squash|(no_)?all_squash|anon(uid|gid)=\d{1,10}'
                        r'|secure|insecure|(no_)?wdelay|(no)?crossmnt|nohide|hide|fsid=[A-Za-z0-9-]{1,40}|sec=[a-z0-9:]{1,40}'
                        r'|mp|mountpoint(=/[^,\s()"]*)?|insecure_locks|no_auth_nlm|(no_)?pnfs|(no_)?acl')
# presets offered by the topology editor for one client rule
NFS_PRESETS = {'read-only': 'ro,sync,no_subtree_check', 'read-write': 'rw,sync,no_subtree_check',
               'read-write, root not squashed': 'rw,sync,no_subtree_check,no_root_squash',
               'all users as one owner': 'rw,sync,no_subtree_check,all_squash,anonuid=1000,anongid=1000'}


# ── share settings beyond who may connect. Each reaches a config file or fstab as text, so each is held to a pattern. ──
SMB_USER = re.compile(r'[@+&]{0,2}[A-Za-z0-9_][A-Za-z0-9_.\\-]{0,63}')
SMB_HOST = re.compile(r'[A-Za-z0-9.:/_-]{1,255}')
SMB_MASK = re.compile(r'0?[0-7]{3,4}')
SMB_ACCOUNT = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]{0,31}')
SMB_CRED_USER = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.\\-]{0,63}')
SMB_COMMENT = re.compile(r'[^\x00-\x1f\x7f%]{0,200}')
SMB_VETO = re.compile(r'[^\x00-\x1f\x7f/%]{1,100}')
SNAP_PREFIX = re.compile(r'[A-Za-z0-9_.-]{1,40}')
MOUNT_OPTS = re.compile(r'[A-Za-z0-9_=,.:/@+-]{0,400}')
MANAGED_OPTS = ('credentials=', 'username=', 'password=', 'x-systemd.automount', 'x-systemd.idle-timeout=', '_netdev')
SMB_ENCRYPT = ('', 'desired', 'required')
SMB_SHADOW = {'zfs': '.zfs/snapshot', 'btrfs': '.snapshots'}
SMB_MOUNT_FIELDS = [
    netshares.Field('secret', 'secret', 'Vault secret',
                    help='vault secret holding username=/password= lines, or just the password when Samba user is set'),
    netshares.Field('user', 'text', 'Samba user', placeholder='alice',
                    help='needed when the vault secret holds only the password'),
]
SMB_FIELDS = [
    netshares.Field('comment', 'text', 'Comment', 'Shown to clients browsing the server.', placeholder='Family photos'),
    netshares.Field('browseable', 'bool', 'Browseable', 'List this share when clients browse the server.', default=True),
    netshares.Field('guest', 'bool', 'Allow guest access', 'Anyone who can reach this host can connect without a password.', default=False),
    netshares.Field('write_list', 'text', 'Write list', 'Users or @groups allowed to write even on a read-only share.', placeholder='alice @admins'),
    netshares.Field('read_list', 'text', 'Read list', 'Users or @groups restricted to read-only access.', placeholder='bob @viewers'),
    netshares.Field('create_mask', 'text', 'File mode (create mask)', 'Octal permissions for new files.', placeholder='0664'),
    netshares.Field('dir_mask', 'text', 'Folder mode (directory mask)', 'Octal permissions for new folders.', placeholder='0775'),
    netshares.Field('force_user', 'text', 'Force user', 'Unix user that owns all operations on this share.', placeholder='media'),
    netshares.Field('force_group', 'text', 'Force group', 'Unix group that owns all operations on this share.', placeholder='media'),
    netshares.Field('inherit_perms', 'bool', 'Inherit permissions', 'New files inherit permissions from their parent folder.', default=False),
    netshares.Field('inherit_acls', 'bool', 'Inherit ACLs', 'New files inherit POSIX ACLs from their parent folder.', default=False),
    netshares.Field('hosts_deny', 'text', 'Hosts deny', 'Hosts or subnets denied access (space separated).', placeholder='192.168.1.50'),
    netshares.Field('encrypt', 'choice', 'SMB encryption', 'Require or prefer SMB3 transport encryption.', options=SMB_ENCRYPT, default=''),
    netshares.Field('max_connections', 'int', 'Max connections', 'Maximum simultaneous connections (1–65535).', options=(1, 65535), placeholder='0'),
    netshares.Field('veto', 'text', 'Hidden file patterns (veto files)', 'Space-separated patterns hidden from clients.', placeholder='._* .DS_Store Thumbs.db'),
    netshares.Field('shadow_copy', 'choice', 'Previous versions (snapshots)', 'Expose ZFS or Btrfs snapshots as Windows Previous Versions.', options=('', 'zfs', 'btrfs'), default=''),
    netshares.Field('shadow_prefix', 'text', 'Snapshot prefix', 'Prefix used by snapshot tasks (default: daily).', placeholder='daily'),
    netshares.Field('recycle', 'bool', 'Recycle bin (.recycle)', 'Move deleted files into .recycle instead of deleting them.', default=False),
    netshares.Field('mac', 'bool', 'macOS support (VFS fruit)', 'Enable catia, fruit and streams_xattr VFS modules for macOS clients.', default=False),
]


def normalize_smb_mount(s: dict) -> dict:
    """Validate and clean per-mount SMB credentials settings ({secret, user})."""
    ms = netshares.clean(SMB_MOUNT_FIELDS, s or {})
    if ms.get('user') and not SMB_CRED_USER.fullmatch(ms['user']):
        raise ValueError(f'Samba user {ms["user"]!r} is not a valid username')
    return ms


def smb_lines(e: dict) -> list[str]:
    """The lines of an SMB share's settings in smb.conf. Raises ValueError for a value that does not fit its pattern."""
    s = e.get('smb') or {}
    out, vfs = [], []

    def users(key):
        v = ' '.join(str(s.get(key) or '').split())
        bad = [u for u in v.split() if not SMB_USER.fullmatch(u)]
        if bad:
            raise ValueError(f'{", ".join(bad)} is not a Samba user or @group')
        return v

    def text(key, rx, what):
        v = str(s.get(key) or '').strip()
        if v and not rx.fullmatch(v):
            raise ValueError(f'{what} {v!r} is not valid')
        return v
    if v := text('comment', SMB_COMMENT, 'comment'):
        out.append(f'comment = {v}')
    if s.get('browseable') is False:
        out.append('browseable = no')
    if s.get('guest'):
        out.append('guest ok = yes')
    if v := users('write_list'):
        out.append(f'write list = {v}')
    if v := users('read_list'):
        out.append(f'read list = {v}')
    if v := text('create_mask', SMB_MASK, 'file mode'):
        out.append(f'create mask = {v}')
    if v := text('dir_mask', SMB_MASK, 'folder mode'):
        out.append(f'directory mask = {v}')
    if v := text('force_user', SMB_ACCOUNT, 'force user'):
        out.append(f'force user = {v}')
    if v := text('force_group', SMB_ACCOUNT, 'force group'):
        out.append(f'force group = {v}')
    if s.get('inherit_perms'):
        out.append('inherit permissions = yes')
    if s.get('inherit_acls'):
        out.append('inherit acls = yes')
    if v := ' '.join(str(s.get('hosts_deny') or '').split()):
        if not all(SMB_HOST.fullmatch(x) for x in v.split()):
            raise ValueError(f'hosts deny {v!r} is not a list of hosts or subnets')
        out.append(f'hosts deny = {v}')
    enc = str(s.get('encrypt') or '')
    if enc not in SMB_ENCRYPT:
        raise ValueError('encryption is desired or required')
    if enc:
        out.append(f'smb encrypt = {enc}')
    if s.get('max_connections'):
        out.append(f'max connections = {_whole(s["max_connections"], "max connections", 1, 65535)}')
    raw_veto = s.get('veto') or []
    if isinstance(raw_veto, str):
        raw_veto = raw_veto.split()
    veto = [x for x in (str(v).strip() for v in raw_veto) if x]
    for x in veto:
        if not SMB_VETO.fullmatch(x):
            raise ValueError(f'hidden file pattern {x!r} cannot hold / or %')
    if veto:
        out += ['veto files = /' + '/'.join(veto) + '/', 'delete veto files = yes']
    shadow = str(s.get('shadow_copy') or '')
    if shadow and shadow not in SMB_SHADOW:
        raise ValueError('previous versions come from zfs or btrfs snapshots')
    if shadow:
        vfs.append('shadow_copy2')
    if s.get('recycle'):
        vfs.append('recycle')
    if s.get('mac'):
        vfs += ['catia', 'fruit', 'streams_xattr']
    if vfs:
        out.append('vfs objects = ' + ' '.join(vfs))
    if shadow:
        prefix = text('shadow_prefix', SNAP_PREFIX, 'snapshot prefix') or 'daily'
        # the names storage task snapshot blocks give: <prefix>-2026-10-30_023000
        out += [f'shadow:snapdir = {SMB_SHADOW[shadow]}', f'shadow:format = {prefix}-%Y-%m-%d_%H%M%S', 'shadow:sort = desc', 'shadow:localtime = yes']
    if s.get('recycle'):
        out += ['recycle:repository = .recycle/%U', 'recycle:keeptree = yes', 'recycle:versions = yes', 'recycle:touch = yes']
    return out


def _whole(v, what: str, lo: int, hi: int) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise ValueError(f'{what} must be a whole number') from None
    if not lo <= n <= hi:
        raise ValueError(f'{what} must be between {lo} and {hi}')
    return n


def client_options(m: dict, drv=None) -> tuple[str, bool]:
    """(extra fstab options, automount) for one client mount. The script adds the ones it manages itself. drv: the share's driver,
    whose check_options refuses what it cannot take (the API save, the design check and the script all come through here)."""
    opts = ','.join(o for o in (x.strip() for x in str(m.get('options') or '').split(',')) if o)
    if not MOUNT_OPTS.fullmatch(opts):
        raise ValueError(f'mount options {opts!r} hold characters fstab cannot take')
    taken = [o for o in opts.split(',') if o.startswith(MANAGED_OPTS)]
    if taken:
        raise ValueError(f'{", ".join(taken)} is set for you: use the automount and idle fields, or leave it out')
    if drv is not None and hasattr(drv, 'check_options'):
        drv.check_options([o for o in opts.split(',') if o])
    idle = m.get('idle_min')
    if idle:
        opts = ','.join(x for x in (opts, f'x-systemd.idle-timeout={_whole(idle, "idle minutes", 1, 10080)}min') if x)
    return opts, m.get('automount') is not False


_PROTO_ALIASES = {'GLUSTERFS': 'GLUSTER', 'NVME-OF': 'NVME'}


def proto(e: dict) -> str:
    p = str(e.get('protocol') or e.get('proto') or '').upper()
    if p.startswith(('SMB', 'CIFS')):
        return 'SMB'
    if p.startswith('NFS'):
        return 'NFS'
    return _PROTO_ALIASES.get(p, p)


def protocols() -> tuple[str, ...]:
    """Every protocol a share can be deployed with: NFS, SMB, and the drivers netshares.py has (SFTP, S3, ...)."""
    netshares.load_all()
    return ('NFS', 'SMB', *netshares.keys())


def deployable(e: dict) -> bool:
    return proto(e) in protocols()


def design_exports(conn: Conn, host: str) -> list[dict]:
    from .graph import stored_blueprint
    bp = stored_blueprint(conn, host)
    if not bp:
        raise LookupError(f'{host} has no saved design: add exports in the topology view and save it')
    out = []
    for e in bp.get('exports') or []:
        if not is_designed(e) or not deployable(e):
            continue
        rules = [{'clients': str(r.get('clients') or '').strip(), 'options': str(r.get('options') or '').strip()}
                 for r in e.get('rules') or [] if str(r.get('clients') or '').strip()]
        if not rules and str(e.get('clients') or '').strip():          # one rule, as designs had before rules
            rules = [{'clients': str(e.get('clients')).strip(), 'options': str(e.get('options') or '').strip()}]
        out.append({'deployed': bool(e.get('fromScan')), 'proto': proto(e), 'name': str(e.get('name') or '').strip(), 'path': str(e.get('path') or '').rstrip('/') or '/',
                    'clients': ' '.join(r['clients'] for r in rules) or str(e.get('clients') or '').strip(),
                    'options': str(e.get('options') or '').strip(), 'rules': rules,
                    'mounts': [_client_mount(m) for m in e.get('mounts') or [] if m.get('host') and m.get('path')],
                    **_settings(e), **({'takeover': _takeover(e['takeover'])} if e.get('takeover') else {}),
                    **({'settings': e['settings']} if e.get('settings') and netshares.driver(proto(e)) else {})})
    return out


def _takeover(t: dict) -> dict:
    """The share in the host's own config (/etc/exports, smb.conf) a designed share replaces: deploying comments it out."""
    p = proto(t)
    return {'proto': p, 'path': str(t.get('path') or '').rstrip('/') or '/', 'name': str(t.get('name') or '').strip()}


def _client_mount(m: dict) -> dict:
    # settings only when set: a share's hash stays what it was at its last deploy unless something changed
    return {'host': str(m.get('host') or '').strip(), 'path': str(m.get('path') or '').strip(),
            **{k: m[k] for k in ('options', 'idle_min') if m.get(k)}, **({'automount': False} if m.get('automount') is False else {}),
            **({'settings': m['settings']} if m.get('settings') else {})}


def _settings(e: dict) -> dict:
    smb = {k: v for k, v in (e.get('smb') or {}).items() if (v is False if k == 'browseable' else bool(v))}
    return {**({'smb': smb} if smb else {}), **({'nfs_version': 3} if str(e.get('protocol') or '').upper() == 'NFSV3' else {})}


def nfs_options(opts: str) -> str:
    """Checked export options, with sync and no_subtree_check added unless the rule says otherwise."""
    parts = [o.strip() for o in (opts or 'rw').split(',') if o.strip()]
    bad = [o for o in parts if not NFS_OPTION.fullmatch(o)]
    if bad:
        raise ValueError(f'unknown NFS export option(s): {", ".join(bad)}')
    if not {'sync', 'async'} & set(parts):
        parts.append('sync')
    if not {'subtree_check', 'no_subtree_check'} & set(parts):
        parts.append('no_subtree_check')
    return ','.join(parts)


def nfs_rules(e: dict) -> str:
    """The client part of an /etc/exports line: client1(opts1) client2(opts2) ..."""
    out = []
    for r in e['rules']:
        opts = nfs_options(r['options'] or e['options'] or NFS_DEFAULT)
        for c in r['clients'].split():
            if not NFS_CLIENT.fullmatch(c):
                raise ValueError(f'{c!r} is not a host, subnet, wildcard or @netgroup')
            out.append(f'{c}({opts})')
    return ' '.join(out)


def _ids(inv: dict) -> tuple[dict, dict] | None:
    text = inv.get('ids')
    if not text:
        return None
    by_uid, by_name = {}, {}
    for line in text.splitlines():
        kind, _, rest = line.partition(' ')
        name, _, num = rest.partition(' ')
        if kind == 'u' and num.isdigit():
            by_uid[int(num)], by_name[name] = name, int(num)
    return by_uid, by_name


def id_check(conn: Conn, srv: dict, e: dict, clients: list[dict]) -> list[tuple[str, str]]:
    """NFS (sec=sys) trusts numeric UIDs: the owners of an export's files should have the same UID on each client."""
    if all('all_squash' in (r['options'] or '').split(',') for r in e['rules']) and e['rules']:
        return [('ok', 'all users are mapped to one owner (all_squash): user IDs do not need to match')]
    inv = lambda h: loads(conn.scalar('SELECT inventory_json FROM hosts WHERE host_id = :h', {'h': h['id']})) or {}   # noqa: E731
    mine = _ids(inv(srv))
    if mine is None:
        return [('note', f'rescan {srv["name"]} to check user IDs against the clients')]
    m = mount_of(srv, e['path'])
    if not m or m['state'] != 'indexed':
        return []
    where, params = _subtree_sql(e['path'], m['target'])
    owners = conn.all(f"""SELECT f.owner_uid, count(*) FROM file_records f WHERE {where} AND f.owner_uid >= 1000
                         GROUP BY f.owner_uid ORDER BY 2 DESC LIMIT 8""", {'m': m['id'], **params})
    out = []
    for c in clients:
        theirs = _ids(inv(c))
        if theirs is None:
            out.append(('note', f'rescan {c["name"]} to check its user IDs'))
            continue
        for uid, n in owners:
            name = mine[0].get(uid)
            if name is None:
                out.append(('note', f'{n:,} files are owned by UID {uid}, which has no user on {srv["name"]}'))
            elif name not in theirs[1]:
                out.append(('warn', f'{name} (UID {uid}, owns {n:,} files) has no account on {c["name"]}: they show up there as '
                                    f'{theirs[0].get(uid, "UID " + str(uid))}'))
            elif theirs[1][name] != uid:
                out.append(('warn', f'{name} is UID {uid} on {srv["name"]} but {theirs[1][name]} on {c["name"]}: files they '
                                    f'write from {c["name"]} belong to {mine[0].get(theirs[1][name], "UID " + str(theirs[1][name]))} '
                                    f'on the server (usermod -u, or all_squash)'))
        if owners and not any(x[0] == 'warn' and c['name'] in x[1] for x in out):
            out.append(('ok', f'user IDs of the file owners match on {c["name"]}'))
    return out


def check(conn: Conn, host: str) -> dict:
    from .graph import stored_blueprint
    hs = hosts(conn)
    srv = find_host(hs, host)
    if not srv:
        raise LookupError(f'{host} has not been scanned')
    exports = design_exports(conn, srv['name'])
    items = check_exports(conn, hs, srv, exports)
    bp = stored_blueprint(conn, srv['name']) or {}
    for raw in bp.get('exports') or []:
        if is_designed(raw) and not deployable(raw):
            items.append({'export': -1, 'level': 'warn',
                          'text': f'{raw.get("protocol") or raw.get("proto") or "unknown"} {raw.get("name") or raw.get("path") or ""}: protocol is not deployable'})
    for r in oldshares.queued(bp):
        files = ', '.join(dict.fromkeys(e['file'] for e in r.get('edits') or []))
        where = f'from the host\'s own {files}' if files else \
            f': the deploy writes the controller\'s own {oldshares.OWN_SMB if r["protocol"] == "SMB" else oldshares.OWN_NFS} again without it'
        items.append({'export': -1, 'level': 'note', 'text': f'deploying removes the old share {r["protocol"]} '
                      f'{r["name"] if r["protocol"] == "SMB" else r["path"]}{" for " + ", ".join(r["clients"]) if r.get("clients") else ""}'
                      f'{" " if files else ""}{where} (after a backup)'})
    try:                                                          # a share in the controller's own file this design does not hold
        old = oldshares.listing(conn, srv['name'])['shares']
    except Exception:                                             # noqa: BLE001 - a warning, never a reason the check fails
        old = []
    for x in old:
        if x.get('own_file') and not x['queued']:
            items.append({'export': -1, 'level': 'warn', 'text': f'{x["protocol"]} {x["name"] if x["protocol"] == "SMB" else x["path"]} '
                          f'is in the controller\'s own {x["own_file"]} but not in this design (an earlier setup wrote it, or it was '
                          f'taken out of the design since): deploying {srv["name"]}\'s shares removes it. Edit it to take it over and '
                          f'keep it, or Remove it'})
    return {'host': srv['name'], 'address': srv['ssh_host'], 'exports': exports, 'items': items,
            'crit': sum(1 for x in items if x['level'] == 'crit'), 'warn': sum(1 for x in items if x['level'] == 'warn')}


OVERLAY_PREF = ('storageforge', 'tailscale', 'netbird', 'wireguard', 'nebula', 'zerotier', 'openvpn', 'ipsec', 'overlay')


def _host_overlays(conn: Conn, h: dict) -> dict[str, str]:
    """Overlay networks a scanned host is on: {network_key: ipv4_address}."""
    from . import overlays, readings, sfnet, sfnetwork
    out: dict[str, str] = {}
    net = loads(conn.scalar('SELECT data_json FROM host_network WHERE host_id = :h', {'h': h['id']}) or '{}') or {}
    infra = readings.data(conn, h['name'], 'infra') or {}
    access = infra.get('access') if isinstance(infra, dict) else None
    known = overlays.interfaces_of(access.get('overlays') if isinstance(access, dict) else None)
    for iface in net.get('interfaces') or []:
        for a in iface.get('addresses') or []:
            try:
                ip = ipaddress.ip_address(a.get('ip') or '')
            except ValueError:
                continue
            network = overlays.network_of(iface.get('name'), str(ip), known)
            if ip.version == 4 and network and network not in out:
                out[network] = str(ip)
    out.pop('storageforge', None)
    try:
        sf = sfnetwork.load(conn)
        m = sfnet.member(sf, h['name']) if sf else None
        if m and m.get('state') == 'active' and m.get('address'):
            out['storageforge'] = str(m['address'])
    except Exception:
        pass
    return out


def server_address_for(conn: Conn, srv: dict, ch: dict | None) -> tuple[str, str | None, str | None]:
    """The IP/host `ch` should use to reach `srv`, plus ('storageforge', client_sf0_ip) when routed over sfnet.
    When either host is a remote node (127.77.x.y tunnel) or the client is reached via an overlay (e.g. Tailscale 100.64.0.0/10)
    while the server is on a LAN IP, bulk share traffic always uses a dedicated storage network (sf0) tunnel rather than
    Tailscale/other third-party overlays. Returns ('', None, None) if both hosts are not yet on sfnet so deploy_items() sets it up."""
    from . import overlays, remotes, sfnet, sfnetwork
    srv_tunnel = remotes.is_tunnel(srv.get('ssh_host'))
    ch_tunnel = bool(ch and remotes.is_tunnel(ch.get('ssh_host')))
    ch_overlay = bool(ch and overlays.network_of(None, ch.get('ssh_host')))
    srv_overlay = bool(overlays.network_of(None, srv.get('ssh_host')))
    if not (srv_tunnel or ch_tunnel or (ch_overlay and not srv_overlay)):
        return srv['ssh_host'], None, None
    if not ch:
        return ('' if srv_tunnel else srv['ssh_host']), None, None
    try:
        sf = sfnetwork.load(conn)
        if sf:
            ms, mc = sfnet.member(sf, srv['name']), sfnet.member(sf, ch['name'])
            if ms and mc and ms.get('state') != 'revoked' and mc.get('state') != 'revoked' and ms.get('address'):
                return str(ms['address']), 'storageforge', str(mc.get('address') or '')
    except Exception:
        pass
    return '', None, None


def check_exports(conn: Conn, hs: dict, srv: dict, exports: list[dict], only: int | None = None) -> list[dict]:
    """Check a server's exports against the index: the folder, the protocol settings, and each client mount point.
    only: check just that export (the others are still compared against it)."""
    from .fsmap import NETWORK_KINDS, SYSTEM_DIRS, designed_mounts, mount_kind, path_info, remote_of, same_host
    items = []
    say = lambda i, level, text: items.append({'export': i, 'level': level, 'text': text})   # noqa: E731
    others = [d for d in designed_mounts(conn) if not same_host(d['server'], srv['name'])]
    srv = with_keys(conn, srv)          # drivers pin the server's SSH host keys (SFTP)
    for i, e in enumerate(exports):
        if only is not None and i != only:
            continue
        if not e['path'].startswith('/') or '\n' in e['path'] or '"' in e['path']:
            say(i, 'crit', f'{e["path"]!r} is not a usable absolute path')
            continue
        info = path_info(conn, srv, e['path'])
        m = info['mount']
        if e['path'] == '/' or any(e['path'] == d or e['path'].startswith(d + '/') for d in ('/proc', '/sys', '/dev', '/run')):
            say(i, 'crit', f'{e["path"]} is a system path: share a data folder instead')
        elif e['path'] in SYSTEM_DIRS:
            say(i, 'warn', f'{e["path"]} is a system folder: clients could change files the OS depends on')
        if not m:
            say(i, 'warn', f'{e["path"]} is not on a scanned mount')
        elif m['kind'] in ('nfs', 'smb', 'sshfs', 'rclone'):
            r = m['remote'] or {}
            say(i, 'crit', f'{e["path"]} is itself a {m["kind"].upper()} mount from {r.get("server", "another host")}: '
                           f'share it from that host instead of re-exporting it')
        elif m['kind'] == 'virtual':
            say(i, 'crit', f'{e["path"]} is on {m["fstype"]}, which is not stored on a disk')
        else:
            say(i, 'ok' if m['target'] != '/' else 'warn',
                f'{e["path"]} is on {m["target"]} ({m["fstype"]}{", " + m["source"] if m["source"] else ""})'
                + ('' if m['target'] != '/' else ': the system disk; a data disk is safer'))
            if info['exists'] is False:
                say(i, 'warn', f'{e["path"]} is not in the index: create it (or rescan) before deploying')
            elif info['entries'] == 0:
                say(i, 'note', f'{e["path"]} is empty in the index')
        for j, o in enumerate(exports):          # duplicates and nesting among this server's shares
            if j == i:
                continue
            if o['proto'] == e['proto'] == 'SMB' and o['name'].lower() == e['name'].lower() and e['name']:
                say(i, 'crit', f'another SMB share on {srv["name"]} is already called {e["name"]}')
            elif o['proto'] == e['proto'] and o['path'] == e['path']:
                say(i, 'crit', f'{e["path"]} is already shared over {e["proto"]} from this host')
            elif o['proto'] == e['proto'] == 'NFS' and (o['path'].startswith(e['path'].rstrip('/') + '/')
                                                        or e['path'].startswith(o['path'].rstrip('/') + '/')):
                say(i, 'warn', f'nested NFS exports ({e["path"]} and {o["path"]}): clients may see different options '
                               f'depending on the path they mount; one export is simpler')
        below = [x for x in info['mounts_below'] if x['kind'] == 'local']
        if below and e['proto'] == 'NFS':
            opts = re.split(r'[ ,]+', ' '.join(r['options'] or e['options'] or '' for r in e['rules']))
            names = ', '.join(x['target'] for x in below[:4]) + (' …' if len(below) > 4 else '')
            if 'crossmnt' in opts or 'nohide' in opts:
                say(i, 'ok', f'filesystems mounted inside ({names}) are visible through crossmnt')
            else:
                say(i, 'warn', f'{names} {"is a separate filesystem" if len(below) == 1 else "are separate filesystems"} '
                               f'inside {e["path"]}: clients see empty folders there unless you add crossmnt to the options')
        elif below:
            say(i, 'note', f'{len(below)} filesystem(s) mounted inside are shared too (Samba follows mounts)')
        drv = netshares.driver(e['proto'])
        need = 'NFS server' if e['proto'] == 'NFS' else 'Samba' if e['proto'] == 'SMB' else drv.needs_server if drv else ''
        if need:
            say(i, *package_check(conn, srv, need))
        if drv:
            try:
                drv.check(conn, hs, srv, e, lambda level, text, i=i: say(i, level, text))
            except ValueError as exc:
                say(i, 'crit', str(exc))
            st = e.get('settings') or {}
            for f in drv.fields:
                if f.kind == 'secret' and st.get(f.name) and secretstore.held_as(conn, str(st[f.name])) != 'secret':
                    say(i, 'warn', f'vault secret {st[f.name]!r} ({f.label}) is not in the vault yet')
        elif e['proto'] == 'NFS':
            if not e['clients']:
                say(i, 'crit', 'NFS needs clients: a subnet like 10.42.0.0/24, or host names. "*" would export to everyone')
            elif '*' in e['clients'].split():
                say(i, 'warn', 'exported to every host that can reach it ("*")')
            try:
                for r in e['rules']:
                    o = nfs_options(r['options'] or e['options'] or NFS_DEFAULT)
                    say(i, 'note', f'{r["clients"]}: {o}')
                    words = o.split(',')
                    if 'no_root_squash' in words:
                        say(i, 'warn', f'root on {r["clients"]} is root on this share (no_root_squash)')
                    if 'async' in words:
                        say(i, 'warn', f'async for {r["clients"]}: the server answers before writes reach the disk, so a crash can lose them')
                    if 'insecure' in words:
                        say(i, 'note', f'insecure for {r["clients"]}: any local user there can connect, from any port')
                    if any(x.startswith('sec=krb5') for x in words):
                        say(i, 'note', f'{r["clients"]} needs Kerberos set up on the server and client: the controller does not do that')
                nfs_rules(e)
            except ValueError as exc:
                say(i, 'crit', str(exc))
            if e.get('nfs_version') == 3:
                say(i, 'note', 'NFSv3 also needs mountd and statd through the firewall: ufw is only opened for 2049 and 111')
            clients = [ch for ch in (find_host(hs, mt['host']) for mt in e['mounts']) if ch and ch['id'] != srv['id']]
            for level, text in id_check(conn, srv, e, clients):
                say(i, level, text)
        else:
            if not SMB_NAME.fullmatch(e['name'] or ''):
                say(i, 'crit', 'an SMB share needs a name of letters, digits, . _ - (e.g. media)')
            users = [u for u in e['clients'].split() if not re.match(r'^[\d.:/]+$', u)]
            say(i, 'note', f'Samba accounts needed: {", ".join(users)} (smbpasswd -a <user> on {srv["name"]})' if users
                else 'no valid users set: any Samba account can connect; set clients to user names or @groups to restrict')
            try:
                smb_lines(e)
            except ValueError as exc:
                say(i, 'crit', str(exc))
            st = e.get('smb') or {}
            if st.get('guest'):
                say(i, 'warn', 'guest access: anyone who can reach this host can connect without a password')
            if st.get('shadow_copy') and m and str(m.get('fstype') or '').lower() != st['shadow_copy']:
                say(i, 'crit', f'previous versions read {st["shadow_copy"]} snapshots, but {e["path"]} is on {m["fstype"]}')
            elif st.get('shadow_copy'):
                say(i, 'note', f'previous versions show {st.get("shadow_prefix") or "daily"}-* snapshots: a storage task has to take them')
            if st.get('recycle'):
                say(i, 'note', 'deleted files go to .recycle in the share and take up space until something clears it (Prune old files, in Tasks)')
            if st.get('mac'):
                say(i, 'note', 'macOS support needs the Samba VFS modules (samba-vfs-modules on Debian and Ubuntu)')
        seen = set()
        for mt in e['mounts']:
            ch = find_host(hs, mt['host'])
            target = mt['path'].rstrip('/') or '/'
            try:
                extra, _auto = client_options(mt, drv)
                if 'soft' in extra.split(','):
                    say(i, 'warn', f'soft mount on {mt["host"]}:{target}: programs get errors when the server is slow, and writes can be lost')
                if e['proto'] == 'NFS' and any(x.startswith('vers=') for x in extra.split(',')) and e.get('nfs_version') == 3:
                    say(i, 'note', f'{mt["host"]}:{target} sets vers= itself: the share is also marked NFSv3')
            except ValueError as exc:
                say(i, 'crit', f'{mt["host"]}:{target}: {exc}')
            if not ch:
                say(i, 'crit', f'client {mt["host"]} has not been scanned')
                continue
            if ch['id'] == srv['id']:
                say(i, 'warn', f'{mt["host"]} is the server itself: use a bind mount or a symlink instead')
                continue
            if not target.startswith('/'):
                say(i, 'crit', f'mount point {mt["path"]!r} on {ch["name"]} must be absolute')
                continue
            if (ch['id'], target) in seen:
                say(i, 'crit', f'{ch["name"]}:{target} is listed twice')
                continue
            seen.add((ch['id'], target))
            where = f'{ch["name"]}:{target}'
            addr, ov_net, _ = server_address_for(conn, srv, ch)
            if ov_net:
                from . import overlays
                say(i, 'note', f'{ch["name"]} reaches {srv["name"]} over {overlays.label(ov_net)} ({addr})')
                if e['proto'] == 'GLUSTER' and addr != srv['ssh_host']:
                    say(i, 'warn', f'GlusterFS volfiles advertise brick address {srv["ssh_host"]}: {ch["name"]} also needs a route to {srv["ssh_host"]} (e.g. a {overlays.label(ov_net)} subnet route) to reach the bricks')
            elif not addr:
                say(i, 'note', f'{ch["name"]} will use a dedicated storage network (sf0) tunnel to {srv["name"]}: deploying this share will automatically set up sf0 between them')
            need = 'NFS client' if e['proto'] == 'NFS' else 'SMB client' if e['proto'] == 'SMB' else drv.needs_client if drv else ''
            if need:
                say(i, *package_check(conn, ch, need))
            if drv:
                try:
                    drv.check_mount(conn, srv, e, mt, ch, lambda level, text, i=i: say(i, level, text))
                except ValueError as exc:
                    say(i, 'crit', f'{ch["name"]}:{target}: {exc}')
                mst = mt.get('settings') or {}
                for f in drv.mount_fields:
                    if f.kind == 'secret' and mst.get(f.name) and secretstore.held_as(conn, str(mst[f.name])) != 'secret':
                        say(i, 'warn', f'{where}: vault secret {mst[f.name]!r} ({f.label}) is not in the vault yet')
            elif e['proto'] == 'SMB':
                sec = (mt.get('settings') or {}).get('secret')
                if sec:
                    if secretstore.held_as(conn, sec) == 'secret':
                        say(i, 'ok', f'{where} uses vault secret {sec}')
                    else:
                        say(i, 'crit', f'{where}: vault secret {sec!r} is not in the vault')
            if target in SYSTEM_DIRS:
                say(i, 'crit', f'{where} is a system folder: mounting over it hides what the OS keeps there')
                continue
            used = next((x for x in ch['mounts'] if x['target'] == target and x['state'] != 'gone'), None)
            info_c = path_info(conn, ch, target)
            parent = info_c['mount']
            clash = [d for d in others if same_host(d['host'], ch['name']) and d['target'] == target]
            if clash:
                d = clash[0]
                say(i, 'crit', f'{where} is already the mount point of {d["proto"]} {d["name"] or d["path"]} from {d["server"]}')
            if used:
                r = remote_of(used)
                ukind = mount_kind(used)
                srv_addrs = {a for a in (srv['ssh_host'], addr) if a}
                same_srv = bool(r and (same_host(r['server'], srv['name']) or r['server'] in srv_addrs))
                if not same_srv and ukind == 'virtfs' and e['proto'] == 'VIRTIOFS' and used.get('source') == f'sf-{e["name"]}':
                    same_srv = True
                if same_srv:
                    say(i, 'ok', f'{where} already mounts this server ({used["source"]})')
                elif ukind in NETWORK_KINDS:
                    say(i, 'crit', f'{where} already mounts {used["source"]} ({used["fstype"]}): pick another folder')
                else:
                    say(i, 'crit', f'{where} is where {used["source"] or used["fstype"]} ({used["fstype"]}) is mounted: '
                                   f'mounting the share there would hide that disk')
                continue
            if parent and parent['kind'] in NETWORK_KINDS:
                say(i, 'crit', f'{where} is inside the network mount {parent["target"]} ({parent["source"]}): '
                               f'mount shares on a local folder')
                continue
            if info_c['entries']:
                say(i, 'warn', f'{where} holds {info_c["entries"]:,} entries in the index: they are hidden while the share '
                               f'is mounted there (pick an empty folder)')
            elif info_c['exists'] is False:
                say(i, 'ok', f'mounts on {where} (the folder is created)')
            else:
                say(i, 'ok', f'mounts on {where}' + (f' (on {parent["target"]})' if parent and parent['target'] != '/' else ''))
            already = [x for x in ch['mounts'] if x['target'] != target and (remote_of(x) or {}).get('server') in
                       (srv['name'], srv['ssh_host']) and ((remote_of(x) or {}).get('path') == e['path']
                                                           or (remote_of(x) or {}).get('share', '').lower() == e['name'].lower())]
            if already:
                say(i, 'note', f'{ch["name"]} already mounts this share at {already[0]["target"]}')
    return items


def normalize_export(body: dict) -> dict:
    """A share from the wizard, in the design's shape. Raises ValueError for what cannot be saved at all."""
    from .moves import _path
    p = proto(body)
    if p not in protocols():
        raise ValueError(f'protocol is one of {", ".join(protocols())}')
    drv = netshares.driver(p)
    protocol = drv.key if drv else str(body.get('protocol') or ('NFSv4.2' if p == 'NFS' else 'SMB3'))
    path = _path(body.get('path'), 'the shared folder')
    name = str(body.get('name') or '').strip() or (path.rsplit('/', 1)[-1] or 'share')
    if len(name) > 80 or '\n' in name:
        raise ValueError('the share name is too long')
    rules = [{'clients': ' '.join(str(r.get('clients') or '').split()), 'options': str(r.get('options') or '').replace(' ', '')}
             for r in body.get('rules') or [] if str(r.get('clients') or '').strip()]
    if not rules and str(body.get('clients') or '').strip():      # one rule, as designs had before rules (design_exports reads them so too)
        rules = [{'clients': ' '.join(str(body['clients']).split()), 'options': str(body.get('options') or '').replace(' ', '')}]
    mounts = []
    for m in body.get('mounts') or []:
        if not str(m.get('host') or '').strip():
            continue
        mt = {'host': host_name(m['host'], 'a client host'), 'path': _path(m.get('path'), f'the mount point on {m["host"]}'),
              **{k: m[k] for k in ('options', 'idle_min') if m.get(k)}, **({'automount': False} if m.get('automount') is False else {})}
        client_options(mt, drv)
        if drv:
            ms = drv.normalize_mount(m.get('settings') or {})
            if ms:
                mt['settings'] = ms
        elif p == 'SMB':
            ms = normalize_smb_mount(m.get('settings') or {})
            if ms:
                mt['settings'] = ms
        mounts.append(mt)
    out = {'protocol': protocol, 'name': name, 'path': path, 'mounts': mounts}
    if drv:          # who may connect is the driver's to read (subnets, accounts, initiators); its own settings are checked by it
        out.update(clients=' '.join(str(body.get('clients') or '').split()), options='')
        st = drv.normalize(body.get('settings') or {})
        if st:
            out['settings'] = st
    elif p == 'NFS':
        out.update(rules=rules, clients=' '.join(r['clients'] for r in rules), options='')
    else:
        out.update(clients=' '.join(str(body.get('clients') or '').split()), options=str(body.get('options') or '').strip())
        smb = _settings(body).get('smb')
        if smb:
            smb_lines({'smb': smb})
            out['smb'] = smb
    return out


def _as_checked(e: dict) -> dict:
    return {'deployed': False, 'proto': proto(e), 'name': e['name'], 'path': e['path'].rstrip('/') or '/',
            'clients': e.get('clients') or '', 'options': e.get('options') or '', 'rules': e.get('rules') or [],
            'mounts': e['mounts'], **_settings(e), **({'settings': e['settings']} if e.get('settings') else {})}


def _designed_index(exports: list[dict], was: dict, host: str) -> int:
    """Where a share the viewer was looking at sits in the saved design. The topology shows the scan merged with the
    design, in another order, and a rescan can reorder it: only the share's identity means the same thing in both."""
    key = share_key(was)
    for i, e in enumerate(exports):
        if is_designed(e) and share_key(e) == key:
            return i
    raise LookupError(f'{host} has no designed share {was.get("name") or was.get("path")}: it may have changed, reload and try again')


def validate(conn: Conn, host: str, body: dict, index: int | None = None, was: dict | None = None, takeover: bool = False) -> dict:
    """Check one share before it is saved: the draft takes the place of the share was, or export #index, in the
    design (or is added)."""
    hs = hosts(conn)
    srv = find_host(hs, host)
    if not srv:
        raise LookupError(f'{host} has not been scanned')
    e = normalize_export(body)
    try:
        exports = design_exports(conn, srv['name'])
    except LookupError:
        exports = []
    from .graph import stored_blueprint
    raw = (stored_blueprint(conn, srv['name']) or {}).get('exports') or []
    target = None if takeover else was or (raw[index] if index is not None and 0 <= index < len(raw) else None)
    # design_exports skips scanned/other shares: find the slot by what the share is
    pos = next((k for k, x in enumerate(exports) if target and share_key(x) == share_key(target)), None)
    if pos is None:
        exports.append(_as_checked(e))
        pos = len(exports) - 1
    else:
        exports[pos] = _as_checked(e)
    items = check_exports(conn, hs, srv, exports, only=pos)
    if takeover and was:
        items.append({'export': pos, 'level': 'note', 'text': f'deploying moves this share out of the host\'s own '
                      f'{"smb.conf" if proto(was) == "SMB" else "exports"} (its lines are commented out, after a backup) into the controller\'s own file'})
    else:
        took = {share_key(x['takeover']) for x in exports if x.get('takeover')} | {share_key(x) for x in oldshares.queued(stored_blueprint(conn, srv['name']))}
        for x in raw:
            if not is_designed(x) and x.get('fromScan') and share_key(x) == share_key(e) and share_key(x) not in took:
                items.append({'export': pos, 'level': 'crit', 'text': f'{srv["name"]} already shares this in its own config: '
                              'open that share with Edit to take it over, so it is not shared twice'})
    return {'host': srv['name'], 'export': e, 'items': [{'level': x['level'], 'text': x['text']} for x in items],
            'crit': sum(1 for x in items if x['level'] == 'crit'), 'warn': sum(1 for x in items if x['level'] == 'warn')}


def save_export(db, conn: Conn, host: str, body: dict, index: int | None, actor: str, was: dict | None = None,
                takeover: bool = False) -> dict:
    """Add the share to the host's saved design (starting one from the scan if there is none), or replace the share
    was (or #index). takeover: was is a share the scan found in the host's own config; the design takes its place, and
    deploying comments it out there (bug report 2026-11-10: Edit on it showed only text)."""
    from . import blueprint, graph
    hs = hosts(conn)
    srv = find_host(hs, host)
    if not srv:
        raise LookupError(f'{host} has not been scanned')
    e = normalize_export(body)
    e['designed'] = True
    bp = graph.stored_blueprint(conn, srv['name']) or blueprint.from_index(conn, srv['name'])
    exports = bp.setdefault('exports', [])
    if takeover:
        if not was or proto(was) not in ('NFS', 'SMB'):
            raise ValueError('taking over a share needs the NFS or SMB share the scan found')
        key = share_key(was)
        if any(is_designed(x) and share_key(x.get('takeover') or x) == key for x in exports):
            raise ValueError(f'{srv["name"]} already has this share in its design: edit that one instead')
        index = next((i for i, x in enumerate(exports) if not is_designed(x) and share_key(x) == key), None)
        e['takeover'] = _takeover(was)
        oldshares.drop_for_takeover(bp, was)     # taken over instead of removed
        if index is not None and share_key(e) == key:     # on the host already, as the scan found it; a new path or name is not yet
            e['fromScan'] = True
        if index is None:                       # a design saved before the scan found it: the share joins the list
            exports.append(e)
            index = len(exports) - 1
        else:
            exports[index] = e
        if any(i != index and is_designed(x) and share_key(x) == share_key(e) for i, x in enumerate(exports)):
            raise ValueError(f'{srv["name"]} already has this share in its design: edit that one instead')
    elif was:
        index = _designed_index(exports, was, srv['name'])
    if not takeover and any(i != index and is_designed(x) and share_key(x) == share_key(e) for i, x in enumerate(exports)):
        raise ValueError(f'{srv["name"]} already has this share in its design: edit that one instead')    # merging would drop one
    if takeover:
        pass
    elif index is not None:
        if not 0 <= index < len(exports):
            raise LookupError(f'{srv["name"]} has no share #{index}')
        old = exports[index]
        if old.get('fromScan'):                 # editing a share the scan found: keep it marked as deployed
            e['fromScan'] = True
        exports[index] = {**{k: v for k, v in old.items() if k not in ('rules', 'clients', 'options', 'mounts', 'smb', 'settings')}, **e}
    else:
        exports.append(e)
        index = len(exports) - 1
    bp.setdefault('metadata', {})['host'] = (bp.get('metadata') or {}).get('host') or srv['name']
    graph.store_blueprint(conn, bp)
    graph.rebuild_host(db, conn, srv['name'])
    return {'host': srv['name'], 'index': index, 'export': exports[index]}


def remove_export(db, conn: Conn, host: str, index: int, was: dict | None = None, actor: str = '') -> dict:
    """Take a share out of the design. One the host still serves, as the last scan found it in its own config (taken over, or written by
    an earlier deploy), is also queued for removal there (oldshares.py), so the next shares deploy takes it off the host: without that
    the design forgets it, the host keeps serving it, and with no other share in the design there is no deploy to run at all."""
    from . import graph, oldshares
    bp = graph.stored_blueprint(conn, host)
    exports = (bp or {}).get('exports') or []
    if was:
        index = _designed_index(exports, was, host)
    if not 0 <= index < len(exports):
        raise LookupError(f'{host} has no share #{index}')
    if not is_designed(exports[index]):
        raise ValueError('this share was found by the scan: remove it on the host, the next scan drops it')
    gone = exports.pop(index)
    graph.store_blueprint(conn, bp)
    name = bp['metadata']['host']
    graph.rebuild_host(db, conn, name)
    # the share as the host has it: a taken-over one under its old name, else its own
    on_host = gone['takeover'] if isinstance(gone.get('takeover'), dict) else gone
    key = {'protocol': on_host.get('protocol') or on_host.get('proto') or gone.get('protocol'), 'name': on_host.get('name'), 'path': on_host.get('path')}
    out = {'removed': gone, 'queued': [], 'note': ''}
    try:
        found = next((s for s in oldshares.listing(conn, name)['shares'] if share_key(s) == share_key(key)), None)
    except LookupError:
        found = None                                   # a planned host: nothing is on it yet
    if found and not found['queued']:
        if found['removable']:
            out['queued'] = oldshares.queue(db, conn, name, [{k: found[k] for k in ('protocol', 'name', 'path')}], actor or 'web')['queued']
        else:
            out['note'] = f'it stays on {name}: {found["reason"]}'
    return out


@site.stamped
def script(conn: Conn, host: str, prev_clients: list[str] | None = None, allows: dict | None = None) -> str:
    """prev_clients: hosts the last deployment mounted shares on; they run the cleanup even when the design dropped them. allows: when
    given, what each client's mounts allow of classical key exchange ({('share', server, client): destinations}, pqallow), for the caller
    to record once a client has run it, or to merge when the script is handed out. Writing it records nothing."""
    c = check(conn, host)
    hs = hosts(conn)
    q = shlex.quote
    e_arrays = {k: [] for k in ('E_PROTO', 'E_NAME', 'E_PATH', 'E_CLIENTS', 'E_OPTS', 'E_RULES', 'E_SMB', 'E_TAKE', 'E_PARAM')}
    c_arrays = {k: [] for k in ('C_HOST', 'C_TARGET', 'C_PROTO', 'C_ADDR', 'C_SOURCE', 'C_NAME', 'C_FS', 'C_OPTS', 'C_AUTO', 'C_SET', 'C_PARAM')}
    lines, peers = [], []
    srv = with_keys(conn, find_host(hs, c['host']))
    allowed: dict[str, list] = {}

    def kex_param(e: dict, mt: dict) -> dict:
        """For a driver whose client reaches the server over SSH (drv.ssh_kex(e)): the key exchange to it, decided now for the server
        (strict, prefer, prefer@UNTIL), with whether the client can end a prefer by its own clock. What allows classical is recorded."""
        drv = netshares.driver(e['proto'])
        if not (srv and getattr(drv, 'ssh_kex', None) and drv.ssh_kex(e)):
            return {}
        d = pqpolicy.host_decision(conn, subject_type='host', subject=srv['name'])
        if d['mode'] == 'prefer':
            ch = find_host(hs, mt['host'])
            dest = ['host', srv['name'], d['until']] + ([] if drv.kex_clock else [False])
            allowed.setdefault(ch['name'] if ch else mt['host'], []).append(dest)
        return {'kex': pqpolicy.mode_word(d['mode'], d['until'])}
    for e in c['exports']:
        drv = netshares.driver(e['proto'])
        eff_clients, extra_ips = e['clients'], []
        if srv and eff_clients and '*' not in eff_clients.split():
            toks = eff_clients.split()
            for mt in e['mounts']:
                ch = find_host(hs, mt['host'])
                _, _, co_ip = server_address_for(conn, srv, ch)
                if co_ip and co_ip not in toks:
                    toks.append(co_ip)
                    extra_ips.append(co_ip)
            eff_clients = ' '.join(toks)
        eff_rules = list(e.get('rules') or [])
        if extra_ips:
            eff_rules.append({'clients': ' '.join(extra_ips), 'options': e.get('options') or ''})
        e_eff = {**e, 'clients': eff_clients, 'rules': eff_rules}
        for k, v in (('E_PROTO', e['proto']), ('E_NAME', e['name'] or e['path']), ('E_PATH', e['path']),
                     ('E_CLIENTS', eff_clients), ('E_OPTS', e['options'] or (NFS_DEFAULT if e['proto'] == 'NFS' else 'rw')),
                     ('E_RULES', nfs_rules(e_eff) if e['proto'] == 'NFS' and eff_clients else ''),
                     ('E_SMB', '\n'.join('   ' + x for x in smb_lines(e_eff)) if e['proto'] == 'SMB' else ''),
                     ('E_TAKE', _take_ref(e.get('takeover'))),
                     ('E_PARAM', netshares.params_blob(drv.server_params(e_eff, srv, hs)) if drv else '')):
            e_arrays[k].append(v)
        for p in (drv.peer_hosts(e) if drv else []):
            ph = find_host(hs, p)
            peers.append((host_slug(ph['name'] if ph else p), str(len(e_arrays['E_PROTO']) - 1)))
        lines.append(f'#   {e["proto"]} {e["name"] if e["proto"] == "SMB" else e["path"]}  ({e["path"]} → {e["clients"] or "anyone"})'
                     + (f'  taken over from the host\'s {"smb.conf" if e["takeover"]["proto"] == "SMB" else "exports"}' if e.get('takeover') else ''))
        for mt in e['mounts']:
            ch = find_host(hs, mt['host'])
            addr = (server_address_for(conn, srv, ch)[0] if srv else '') or c['address']
            src = (drv.client_source(e, addr) if drv else f'{addr}:{e["path"]}' if e['proto'] == 'NFS'
                   else f'//{addr}/{e["name"]}')
            extra, auto = client_options(mt, drv)
            v3 = e.get('nfs_version') == 3
            if v3 and 'vers=' not in extra:
                extra = ','.join(x for x in ('vers=3', extra) if x)
            smb_p = {k: (mt.get('settings') or {})[k] for k in ('secret', 'user') if (mt.get('settings') or {}).get(k)} if e['proto'] == 'SMB' else {}
            for k, v in (('C_HOST', host_slug(ch['name'] if ch else mt['host'])), ('C_TARGET', mt['path']),
                         ('C_PROTO', e['proto']), ('C_ADDR', addr), ('C_SOURCE', src), ('C_NAME', e['name'] or 'share'),
                         ('C_FS', drv.key.lower() if drv else 'nfs' if v3 else 'nfs4'), ('C_OPTS', extra), ('C_AUTO', '1' if auto else '0'),
                         ('C_SET', '1' if extra or not auto else '0'),
                         ('C_PARAM', netshares.params_blob({**drv.client_params(e, mt, srv, hs), **kex_param(e, mt)}) if drv
                                     else netshares.params_blob(smb_p) if smb_p else '')):
                c_arrays[k].append(v)
            lines.append(f'#       mounted on {mt["host"]}:{mt["path"]}')
    problems = [f'#   {x["level"].upper()}: {x["text"]}' for x in c['items'] if x['level'] in ('crit', 'warn')]
    decl = '\n'.join(f'{k}=({" ".join(q(v) for v in vs)})' for k, vs in {**e_arrays, **c_arrays}.items())
    from .graph import stored_blueprint
    rm_decl, rm_lines = oldshares.script_parts(stored_blueprint(conn, c['host']))     # old shares to take out of the host's own config
    lines += rm_lines
    if srv and allows is not None:      # what the client mounts of this server's shares allow of classical key exchange, as they are written
        mounted = {(find_host(hs, mt['host']) or {}).get('name') or mt['host'] for e in c['exports'] for mt in e['mounts']}
        for client in mounted | {(find_host(hs, h) or {}).get('name') or h for h in prev_clients or []} | set(allowed):
            allows[('share', srv['name'], client)] = allowed.get(client, [])
    return (SHARES_HEAD.format(host=one_line(c['host']), slug=host_slug(c['host']), date=now_text(),
                               shares=comments(lines, '#   (no exports in the design)'), problems=comments(problems, '#   none'))
            + f'SERVER={q(host_slug(c["host"]))}\nSERVER_ADDR={q(c["address"])}\n{decl}\n{rm_decl}'
            + f'PREV_CLIENTS=({" ".join(q(host_slug(h)) for h in prev_clients or [])})\n'
            + f'P_HOST=({" ".join(q(h) for h, _ in peers)})\nP_IDX=({" ".join(q(i) for _, i in peers)})\n'
            + pqpolicy.shell_vars(conn)      # which servers an sshfs client may reach with classical key exchange too
            + SHARES_BODY_1 + HELPERS + KEX_SSH_FN + SHARES_BODY_2 + REMOTE
            + SHARES_BODY_3.replace('@@PACKAGES@@\n', PACKAGES + CIFS_KERNEL)
                           .replace('@@REMOVE_OLD@@\n', oldshares.BASH)
                           .replace('@@SECRETS@@\n', secretstore.BASH)
                           .replace('@@FSTAB_ERRORS@@\n', FSTAB_ERRORS)
                           .replace('@@DRIVERS@@\n', netshares.BASH + ''.join(netshares.DRIVERS[k].bash for k in netshares.keys()))
                           .replace('@@DRIVER_KEYS@@', ' '.join(netshares.keys())))


def with_keys(conn: Conn, srv: dict | None) -> dict | None:
    """The host with the SSH host keys StorageForge pinned for it, as a list of 'type base64'."""
    if not srv:
        return srv
    raw = conn.scalar('SELECT host_keys FROM hosts WHERE host_id = :h', {'h': srv['id']})
    return {**srv, 'host_keys': (json.loads(raw) if isinstance(raw, str) else raw) or []}


def _take_ref(t: dict | None) -> str:
    """NFS|/path or SMB|name: what take_over looks for in the host's own config."""
    if not t:
        return ''
    ref = t['name'] if t['proto'] == 'SMB' else t['path']
    if '\n' in ref or not ref:
        raise ValueError(f'cannot take over a share called {ref!r}')
    return f'{t["proto"]}|{ref}'


def deploy_items(db, conn: Conn, host: str, mode: str, actor: str) -> list[dict]:
    """deploy.start_group items: the server, then every client it mounts on now or did at the last deployment."""
    from . import deploy
    c = check(conn, host)
    srv, hs = c['host'], hosts(conn)
    prev = next((d['detail'].get('clients') or [] for d in deploy.deployed(conn, host=srv, kind='shares') if d['ref'] == srv), [])
    clients = sorted({ch['name'] for ch in (find_host(hs, mt['host']) for e in c['exports'] for mt in e['mounts'])
                      if ch and ch['name'] != srv})
    if mode == 'apply':     # an /etc/exports line with no host is every host, and the firewall step would open to any source
        bare = [e['path'] for e in c['exports'] if e['proto'] == 'NFS' and not e['clients']]
        if bare:
            raise ValueError(f'the NFS share(s) {", ".join(bare)} name no clients: add the hosts or subnets that mount them, or "*" for every host')
    from . import sfnet, sfnetwork
    srv_h = find_host(hs, srv)
    need_sfnet: list[str] = []
    gluster_extra: dict[str, list[str]] = {}
    has_gluster_remote = False
    if srv_h:
        try:
            srv_ip = ipaddress.ip_address(srv_h.get('ssh_host') or '')
            srv_cidr = f'{srv_ip}/32' if srv_ip.version == 4 and not srv_ip.is_loopback else None
        except ValueError:
            srv_cidr = None
        for e in c['exports']:
            if e['proto'] != 'GLUSTER':
                continue
            for mt in e['mounts']:
                ch = find_host(hs, mt['host'])
                if not ch:
                    continue
                addr, ov_net, _ = server_address_for(conn, srv_h, ch)
                if (not addr or ov_net == 'storageforge') and srv_cidr:
                    has_gluster_remote = True
                    gluster_extra.setdefault(srv, [])
                    if srv_cidr not in gluster_extra[srv]:
                        gluster_extra[srv].append(srv_cidr)
        sf_now = sfnetwork.load(conn)
        m_srv_now = sfnet.member(sf_now, srv) if sf_now else None
        missing_extra = bool(has_gluster_remote and srv_cidr and srv_cidr not in ((m_srv_now or {}).get('extra_allowed') or []))
        for ch_name in clients:
            ch = find_host(hs, ch_name)
            if not ch:
                continue
            addr, ov_net, _ = server_address_for(conn, srv_h, ch)
            if not addr or (ov_net == 'storageforge' and (missing_extra or not sfnetwork.pair_ready(conn, srv, ch['name']))):
                need_sfnet.append(ch['name'])
    if need_sfnet and mode == 'apply':
        sfnetwork.ensure_members(conn, [srv, *need_sfnet], actor, extra_allowed=gluster_extra)
    allows: dict = {}
    from .graph import stored_blueprint
    ran = oldshares.for_hash(stored_blueprint(conn, srv))     # the old shares this script removes: once the server ran it, they leave the design
    text = script(conn, srv, prev, allows=allows)
    digest = design_hash(conn, srv, ran)

    peers = sorted(set(clients) | (set(prev) - {srv}))     # the clients need the server, not each other
    sha = hashlib.sha256(text.encode()).hexdigest()[:16]   # as deploy.run records it: every host gets this same script
    # The design counts as deployed only once the server and every client have run this script to the end: a client that failed,
    # or a dropped client whose cleanup failed, keeps it pending so the next apply runs them again. Asked of the runs themselves, so
    # a retry that runs only the hosts left still completes it.

    def done_for(who: str | None):
        def done(res):
            from . import pqallow
            with deploy.hook_conn(db) as c1:      # this host's mounts are what the script wrote, whatever the other hosts did
                pqallow.installed(c1, allows, who or srv, res['status'])
            if res['status'] != 'ok':       # steps left: the next apply must still see this design as not deployed
                return
            if who is None and ran:
                with deploy.hook_conn(db) as c1:
                    oldshares.prune(c1, srv, ran)
            c2 = db.connect()
            try:
                for h in [srv, *peers]:
                    if h == (who or srv):
                        continue
                    last = c2.all("""SELECT status FROM deploy_runs WHERE host = :h AND kind = 'shares' AND ref = :r AND mode = 'apply'
                                     AND script_sha = :sha ORDER BY run_id DESC LIMIT 1""", {'h': h, 'r': srv, 'sha': sha})
                    if not last or last[0][0] != 'ok':
                        return
                deploy.mark_deployed(c2, srv, 'shares', srv, digest, {'clients': clients}, actor)
            finally:
                c2.close()
        return done
    args = ['--apply'] if mode == 'apply' else []
    wants = share_secrets(conn, c, hs) if mode == 'apply' else {}
    token = secretstore.presented_token() if wants else None

    def carried(h):           # the vault secrets this host's side of the shares needs, on the runner's stdin, in an apply only
        w = wants.get(h)
        return {'args': ['--secrets-stdin'], 'data': secretstore.stream(db, h, w, token)} if w else {'args': [], 'data': None}
    s0 = carried(srv)
    peer_names = sorted({ph['name'] for e in c['exports'] if netshares.driver(e['proto'])
                         for ph in (find_host(hs, p) for p in netshares.driver(e['proto']).peer_hosts(e)) if ph and ph['name'] != srv})
    items: list[dict] = []
    if need_sfnet:
        sf_hosts = [srv, *need_sfnet]
        if mode == 'apply':
            sf_work = lambda c_work, out_work, _h=sf_hosts: sfnetwork.bootstrap_hosts(db, c_work, _h, actor, out_work)
        else:
            def sf_work(c_work, out_work, _h=sf_hosts):
                out_work.append(f'== Storage network (sf0) setup for {", ".join(_h)} ==\n')
                out_work.append(f'  missing   no direct path between {srv} and {", ".join(need_sfnet)}: apply will automatically create/join sfnet and configure sf0 peers\n')
                return 0
        items.append({'host': f'sfnet:{srv}', 'work': sf_work, 'kind': 'shares', 'ref': srv, 'mode': mode, 'phase': -2})
    items += [{'host': p, 'script': text, 'args': args + ['--only', 'server'] + carried(p)['args'], 'kind': 'shares', 'ref': srv, 'mode': mode,
               'phase': -1, **({'data': carried(p)['data']} if carried(p)['data'] else {})} for p in peer_names]
    items += [{'host': srv, 'script': text, 'args': args + ['--only', 'server'] + s0['args'], 'kind': 'shares', 'ref': srv, 'mode': mode, 'phase': 0,
              **({'data': s0['data']} if s0['data'] else {}), **({'on_ok': done_for(None)} if mode == 'apply' else {})}]
    for h in peers:
        sh = carried(h)
        items.append({'host': h, 'script': text, 'args': args + ['--only', 'clients'] + sh['args'], 'kind': 'shares', 'ref': srv, 'mode': mode, 'phase': 1,
                      **({'data': sh['data']} if sh['data'] else {}), **({'on_ok': done_for(h)} if mode == 'apply' else {})})
    return items


SHARE_USER = 'sfshare'
SHARE_ID = 2900

FIX_PERMS_BODY = r'''
APPLY=0
for a in "$@"; do [[ $a == --apply ]] && APPLY=1; done
MODE=$( ((APPLY)) && echo apply || echo report )
ME=$(uname -n | cut -d. -f1 | tr '[:upper:]' '[:lower:]')
PROBLEMS=0
ok() { printf '  ok        %s\n' "$*"; }
missing() { printf '  missing   %s\n' "$*"; }
doing() { printf '  ->        %s\n' "$*"; }
info() { printf '  info      %s\n' "$*"; }
conflict() { printf '  conflict  %s\n' "$*"; PROBLEMS=$((PROBLEMS + 1)); }
section() { printf '\n== %s ==\n' "$*"; }

echo "fix share permissions for $SERVER · $MODE on $(uname -n)"
section "Shared account $SHARE_USER (UID/GID $SHARE_ID)"
if getent group "$SHARE_USER" >/dev/null 2>&1; then
  cur_gid=$(getent group "$SHARE_USER" | cut -d: -f3)
  ok "group $SHARE_USER exists (GID $cur_gid)"
  [[ $cur_gid == "$SHARE_ID" ]] || info "group $SHARE_USER has GID $cur_gid (expected $SHARE_ID): ensure all hosts use the same GID"
elif ((APPLY)); then
  if getent group "$SHARE_ID" >/dev/null 2>&1; then
    doing "groupadd -r $SHARE_USER (GID $SHARE_ID already in use)"
    groupadd -r "$SHARE_USER" || conflict "could not create group $SHARE_USER"
  else
    doing "groupadd -g $SHARE_ID $SHARE_USER"
    groupadd -g "$SHARE_ID" "$SHARE_USER" || conflict "could not create group $SHARE_USER"
  fi
  getent group "$SHARE_USER" >/dev/null 2>&1 && ok "group $SHARE_USER created"
else
  missing "group $SHARE_USER (GID $SHARE_ID)"
fi

nologin=/usr/sbin/nologin; [[ -x $nologin ]] || nologin=/sbin/nologin; [[ -x $nologin ]] || nologin=/bin/false
if id "$SHARE_USER" >/dev/null 2>&1; then
  ok "user $SHARE_USER exists (UID $(id -u "$SHARE_USER"))"
elif ((APPLY)); then
  if getent passwd "$SHARE_ID" >/dev/null 2>&1; then
    doing "useradd -r -M -g $SHARE_USER -s $nologin $SHARE_USER"
    useradd -r -M -g "$SHARE_USER" -s "$nologin" "$SHARE_USER" || conflict "could not create user $SHARE_USER"
  else
    doing "useradd -u $SHARE_ID -g $SHARE_USER -M -s $nologin $SHARE_USER"
    useradd -u "$SHARE_ID" -g "$SHARE_USER" -M -s "$nologin" "$SHARE_USER" || conflict "could not create user $SHARE_USER"
  fi
  id "$SHARE_USER" >/dev/null 2>&1 && ok "user $SHARE_USER created"
else
  missing "user $SHARE_USER (UID $SHARE_ID)"
fi

added_any=0
while IFS=: read -r u _ uid _ _ _ sh; do
  [[ $uid =~ ^[0-9]+$ ]] && ((uid >= 1000 && uid < 60000)) || continue
  [[ $u == "$SHARE_USER" || $u == nobody || $u == nfsnobody || $sh == *nologin || $sh == */false ]] && continue
  if id -nG "$u" 2>/dev/null | tr ' ' '\n' | grep -qx "$SHARE_USER"; then
    ok "user $u is in group $SHARE_USER"
  elif ((APPLY)); then
    doing "usermod -aG $SHARE_USER $u"
    usermod -aG "$SHARE_USER" "$u" && added_any=1 || conflict "could not add $u to $SHARE_USER"
  else
    missing "user $u is not in group $SHARE_USER"
  fi
done < /etc/passwd
((added_any)) && info "existing login shells need a new login (or 'newgrp $SHARE_USER') to pick up the new group"

if [[ $ME == "$SERVER" ]]; then
  for p in "${SHARE_PATHS[@]}"; do
    section "Server folder permissions: $p"
    if [[ ! -d $p ]]; then missing "$p does not exist yet (deploy the share first)"; continue; fi
    if ((APPLY)); then
      owner=$(stat -c '%U:%G' "$p" 2>/dev/null || echo "")
      if [[ $owner == "root:root" ]]; then
        doing "chown -R $SHARE_USER:$SHARE_USER $p"
        chown -R "$SHARE_USER:$SHARE_USER" "$p" || conflict "chown failed on $p"
      else
        doing "chgrp -R $SHARE_USER $p"
        chgrp -R "$SHARE_USER" "$p" || conflict "chgrp failed on $p"
      fi
      doing "chmod -R g+rwX and setgid directories on $p"
      chmod -R g+rwX "$p" || conflict "chmod failed on $p"
      find "$p" -type d -exec chmod g+s {} + 2>/dev/null || true
      if command -v setfacl >/dev/null 2>&1; then
        doing "setfacl default group:$SHARE_USER:rwX on $p"
        setfacl -R -m "g:$SHARE_USER:rwX" -m "d:g:$SHARE_USER:rwX" "$p" 2>/dev/null || true
      fi
      ok "permissions set on $p (group $SHARE_USER, setgid)"
    else
      cur=$(stat -c '%U:%G %a' "$p" 2>/dev/null || echo "unknown")
      info "$p is currently $cur (apply sets group $SHARE_USER, g+rwX, setgid dirs, default ACL)"
    fi
  done
fi
echo
if ((PROBLEMS)); then echo "$PROBLEMS problem(s)"; exit 1; fi
'''


def fix_perms_script(conn: Conn, host: str) -> str:
    """Bash script that creates the shared sfshare (UID/GID 2900) account on server + clients, adds login users to it,
    and applies group-writable + setgid + default ACL permissions on the server's exported share folders."""
    c = check(conn, host)
    q = shlex.quote
    paths = sorted({e['path'] for e in c['exports'] if e.get('path')})
    header = (
        '#!/usr/bin/env bash\n'
        '# Written by StorageForge: unified share user/group (sfshare, UID/GID 2900) and folder permissions.\n'
        'set -u\n'
        f'SERVER={q(host_slug(c["host"]))}\n'
        f'SHARE_USER={q(SHARE_USER)}\n'
        f'SHARE_ID={SHARE_ID}\n'
        f'SHARE_PATHS=({" ".join(q(p) for p in paths)})\n'
    )
    return header + FIX_PERMS_BODY


def fix_perms_items(db, conn: Conn, host: str, mode: str, actor: str) -> list[dict]:
    """deploy.start_group items to create sfshare (2900:2900) on the server and all its share clients and fix folder perms."""
    c = check(conn, host)
    srv, hs = c['host'], hosts(conn)
    clients = sorted({ch['name'] for ch in (find_host(hs, mt['host']) for e in c['exports'] for mt in e['mounts'])
                      if ch and ch['name'] != srv})
    text = fix_perms_script(conn, srv)
    args = ['--apply'] if mode == 'apply' else []
    items = [{'host': srv, 'script': text, 'args': args, 'kind': 'shares', 'ref': srv, 'mode': mode, 'phase': 0}]
    for h in clients:
        items.append({'host': h, 'script': text, 'args': args, 'kind': 'shares', 'ref': srv, 'mode': mode, 'phase': 1})
    return items


def share_secrets(conn: Conn, c: dict, hs: dict | None = None) -> dict[str, list[tuple[str, str]]]:
    """host -> [(vault secret, step)] the deploy brings it: the server's for each share a driver serves, a client's for each mount.
    The step names the protocol (share-sftp, ...), which a secret's policy can name to be released for it alone."""
    hs = hs or hosts(conn)
    out: dict[str, list] = {}

    def want(host, names, step):
        got = out.setdefault(host, [])
        for n in names:
            if not netshares.SECRET_NAME.fullmatch(str(n)):
                raise ValueError(f'{n!r} is not the name of a vault secret')
            if (n, step) not in got:
                got.append((n, step))
    for e in c['exports']:
        drv = netshares.driver(e['proto'])
        if not drv:
            if e['proto'] == 'SMB':
                for mt in e['mounts']:
                    ch = find_host(hs, mt['host'])
                    sec = (mt.get('settings') or {}).get('secret') or (mt.get('params') or {}).get('secret') or (e.get('params') or {}).get('secret')
                    if ch and sec:
                        want(ch['name'], [sec], 'share-smb')
            continue
        step = f'share-{drv.key.lower()}'
        want(c['host'], drv.server_secrets(e), step)
        for mt in e['mounts']:
            ch = find_host(hs, mt['host'])
            if ch:
                want(ch['name'], drv.client_secrets(e, mt), step)
    return {h: w for h, w in out.items() if w}


def design_hash(conn: Conn, host: str, ran: list[dict] | None = None) -> str | None:
    """A fingerprint of the host's designed shares: a deployment whose hash differs has changes not deployed yet. Old shares queued
    for removal from the host's own config count too, until a deploy has run them (ran: the ones it carried, as after it)."""
    from .graph import stored_blueprint
    try:   # whether a scan has found a share yet is not the design: saving the design after that scan must not ask for a deploy
        exports = [{**e, 'deployed': False} for e in design_exports(conn, host)]
        removals = oldshares.for_hash(stored_blueprint(conn, host), ran)
        body = {'exports': exports, 'remove_old': removals} if removals else exports     # with none, the hash it always had
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]
    except LookupError:
        return None


def designed_hosts(conn: Conn) -> list[str]:
    """The scanned hosts with shares (NFS, SMB and the driver protocols) in their saved design: what can be deployed, whichever view is open."""
    scanned = hosts(conn)
    out = []
    for host, body in conn.all('SELECT hostname, body_json FROM host_storage_designs'):
        exports = (json.loads(body) or {}).get('exports') or []
        if find_host(scanned, host) and (any(is_designed(e) and deployable(e) for e in exports) or oldshares.queued(json.loads(body))):
            out.append(host)
    return out


def in_sync(conn: Conn, host: str) -> bool:
    """Was exactly this design deployed? True before the rescan that finds the shares has ended."""
    from . import deploy
    now = design_hash(conn, host)
    return bool(now) and any(d['ref'] == host and d['hash'] == now for d in deploy.deployed(conn, host=host, kind='shares'))


SHARES_HEAD = r"""#!/usr/bin/env bash
# shares-{slug}.sh — StorageForge share deployment for {host}, generated {date}.
#
# Shares from the saved design:
{shares}
#
# What StorageForge flagged when this was generated:
{problems}
#
#   ./shares-{slug}.sh            report: packages, config files, services, firewall, client mounts (read-only)
#   sudo ./shares-{slug}.sh --apply   install what is missing, write StorageForge's config files, start services,
#                                     open the firewall, add client fstab lines and mount
#   --only server|clients        one side only        --host [user@]host   run on that machine instead
#
# Run it on the server and on each client (or from here with --host). It writes only its own files
# (/etc/exports.d/storageforge.exports, /etc/samba/storageforge.conf, /etc/samba/credentials/*) and appends to
# smb.conf (one include line) and fstab (after a backup). The only existing lines it edits are fstab lines it
# wrote itself, when the design sets options for that mount, and, after a backup, the lines of a share the design
# takes over (commented out) or removes from the host's own exports or smb.conf (matched on their exact content).
set -euo pipefail

"""

SHARES_BODY_1 = r"""
MODE=report; ONLY=; HOST=; ARGS=("$@")
while (($#)); do
  case $1 in
    --report) MODE=report ;; --apply) MODE=apply ;;
    --only) ONLY=${2:?--only server or clients}; shift ;;
    --host) HOST=${2:?--host needs [user@]host}; shift ;;
    --forward-agent) FWD_AGENT=1 ;;
    --secrets-stdin) SECRETS_STDIN=1 ;;   # a signed run: the vault secrets this host's shares need follow on stdin (secretstore.py)
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
  shift
done
"""

SHARES_BODY_2 = r"""
"""

SHARES_BODY_3 = r"""
set -f          # client lists hold "*" and @groups: split them on spaces, never glob them
ME=$(host_slug "$(uname -n)")
APPLY=0; [[ $MODE == apply ]] && APPLY=1
if ((APPLY)) && [[ $EUID -ne 0 ]]; then echo "--apply needs root: sudo $0 ${ARGS[*]}" >&2; exit 1; fi
STAMP=$(date +%Y%m%d-%H%M%S)

@@PACKAGES@@
@@SECRETS@@
backup() { [[ ! -e $1 || -e $1.storageforge-$STAMP ]] || cp -a -- "$1" "$1.storageforge-$STAMP"; }   # the first of a run is the file as it was
own_file() { # path content -> StorageForge's own file: written whole (after a backup) when it differs
  if [[ -e $1 && $(cat "$1") == "$2" ]]; then ok "$1"; return 1; fi
  if ((APPLY)); then     # scans check its checksum. Swapped in whole, so a crash leaves the old file or the new one
    mkdir -p "$(dirname "$1")"; backup "$1"
    if printf '%s\n' "$2" >"$1.storageforge-new" && chmod 0644 "$1.storageforge-new" && durable "$1.storageforge-new" && mv -f -- "$1.storageforge-new" "$1"; then
      durable "$(dirname "$1")"; doing "wrote $1"; return 0
    fi
    rm -f -- "$1.storageforge-new"; conflict "could not write $1"; return 1
  else
    missing "$1 $([[ -e $1 ]] && echo '(differs)')"
    if [[ -e $1 ]] && command -v diff >/dev/null; then diff -u "$1" <(printf '%s\n' "$2") | sed -n '3,40p' | sed 's/^/            /' || true; fi
    return 1
  fi
}
unit_of() { # unit... -> the first that is installed. On disk: a package installed a moment ago may not have reached systemd yet.
  local u d
  for u; do for d in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system; do [[ -e $d/$u.service ]] && { echo "$u"; return 0; }; done; done
  echo "$1"; return 1
}
service_on() { # unit...
  local u; u=$(unit_of "$@") || true
  if systemctl is-active -q "$u" && systemctl is-enabled -q "$u" 2>/dev/null; then ok "$u running and enabled"; return 0; fi
  if ((!APPLY)); then missing "$u not running/enabled"; return 0; fi
  doing "systemctl enable --now $u"
  reload_systemd || return 0
  systemctl enable --now "$u" 2>&1 || conflict "could not start $u: $(systemctl status "$u" --no-pager -n 3 2>&1 | tail -n 3 | tr '\n' ' ')"
}
reexport() {
  local o; doing "exportfs -ra"
  o=$(exportfs -ra 2>&1) || conflict "exportfs -ra failed: $o"
  [[ -z $o ]] || info "$o"
}
cidrs() { tr ' ' '\n' <<<"$1" | grep -E '^[0-9.:]+(/[0-9]+)?$' || true; }
ufw_allow() { # LABEL PORTS PROTO CLIENTS -> each port open in ufw to each client (addresses and subnets; none: any). Used by open_fw and netshares.open_port.
  local label=$1 ports=$2 proto=$3 from p c; from=$(cidrs "$4"); [[ -n $from ]] || from=any
  for c in $from; do for p in $ports; do
    if ufw status | grep -E "^$p/$proto +ALLOW +(IN +)?$([[ $c == any ]] && echo Anywhere || echo "${c//./\\.}")" >/dev/null; then ok "ufw allows $p/$proto from $c"
    elif ((APPLY)); then doing "ufw allow from $c to any port $p proto $proto"; ufw allow from "$c" to any port "$p" proto "$proto" >/dev/null
    else missing "ufw does not allow $p/$proto from $c ($label)"; fi
  done; done
}
open_fw() { # label tcp-ports clients firewalld-services...
  local label=$1 ports=$2 clients=$3; shift 3
  if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    local s; for s; do
      if firewall-cmd --query-service="$s" >/dev/null 2>&1; then ok "firewalld allows $s"
      elif ((APPLY)); then doing "firewalld: allow $s"; firewall-cmd -q --permanent --add-service="$s"; firewall-cmd -q --reload
      else missing "firewalld does not allow $s"; fi
    done
  elif command -v ufw >/dev/null && ufw status 2>/dev/null | grep '^Status: active' >/dev/null; then
    ufw_allow "$label" "$ports" tcp "$clients"
  else info "no active firewalld or ufw: nothing to open for $label"; fi
}

# Taking over a share the host's own config holds (Edit on a share the scan found): its line in /etc/exports or
# /etc/exports.d, or its [section] in smb.conf, is commented out after a backup, and StorageForge's own file serves it from
# now on, so it is never exported twice. Nothing is deleted; a rerun finds nothing left and says so.
TOOK_NFS=0 TOOK_SMB=0
take_file() { # file awk-program: comment out what the program marks, or say what it would
  local f=$1 new shown; new=$(mktemp)
  awk -v mark="# taken over by StorageForge $STAMP: " "$2" "$f" >"$new" || true
  if cmp -s "$f" "$new"; then rm -f "$new"; return 1; fi
  shown=$(diff "$f" "$new" | sed -n 's/^< /            /p' | head -n 20 || true)
  if ((APPLY)); then
    backup "$f"; cat "$new" >"$f"; durable "$f"
    doing "commented out in $f (the backup is $f.storageforge-$STAMP):"
  else
    missing "would comment out in $f:"
  fi
  rm -f "$new"
  printf '%s\n' "$shown"
  return 0
}
take_nfs() { # path
  local f files=() found=0
  [[ -f /etc/exports ]] && files+=(/etc/exports)
  while IFS= read -r -d '' f; do [[ $f == /etc/exports.d/storageforge.exports ]] || files+=("$f"); done \
    < <(find /etc/exports.d -maxdepth 1 -type f -name '*.exports' -print0 2>/dev/null | sort -z)
  for f in "${files[@]}"; do
    # the export's path is its first field, quoted or with \040 for a space; a line ending in \ goes on, so that goes too
    P=$1 take_file "$f" '
      cont { print mark $0; cont = ($0 ~ /\\$/); next }
      { l = $0; sub(/^[ \t]+/, "", l)
        if (l != "" && l !~ /^#/) {
          if (substr(l, 1, 1) == "\"") { p = substr(l, 2); p = substr(p, 1, index(p, "\"") - 1) } else { p = l; sub(/[ \t].*/, "", p) }
          gsub(/\\040/, " ", p); sub(/\/+$/, "", p); if (p == "") p = "/"
          if (p == ENVIRON["P"]) { print mark $0; cont = ($0 ~ /\\$/); next }
        }
        print }' && { found=1; TOOK_NFS=1; }
  done
  ((found)) || ok "$1 is not in the host's own exports any more"
  return 0
}
take_smb() { # share name
  local f prog
  prog='/^[ \t]*\[/ { h = $0; sub(/^[ \t]*\[[ \t]*/, "", h); sub(/[ \t]*\][ \t]*$/, "", h); insec = (tolower(h) == tolower(ENVIRON["N"])) }
        insec { print mark $0; next } { print }'
  if [[ -f /etc/samba/smb.conf ]] && N=$1 take_file /etc/samba/smb.conf "$prog"; then TOOK_SMB=1
  else ok "[$1] is not in smb.conf any more"; fi
  while IFS= read -r -d '' f; do   # a file smb.conf includes is the operator's: say so, never edit it
    [[ $f == /etc/samba/smb.conf || $f == /etc/samba/storageforge.conf ]] && continue
    if N=$1 awk '/^[ \t]*\[/ { h = $0; sub(/^[ \t]*\[[ \t]*/, "", h); sub(/[ \t]*\][ \t]*$/, "", h); if (tolower(h) == tolower(ENVIRON["N"])) f = 1 } END { exit !f }' "$f"; then
      conflict "[$1] is also in $f, which StorageForge does not edit: take it out there, or it is shared twice"
    fi
  done < <(find /etc/samba -maxdepth 1 -type f -name '*.conf' -print0 2>/dev/null)
  return 0
}
take_over() {
  local i k any=0
  for i in "${!E_TAKE[@]}"; do [[ -n ${E_TAKE[$i]} ]] && any=1; done
  ((any)) || return 0
  section "shares taken over from the host's own config"
  for i in "${!E_TAKE[@]}"; do k=${E_TAKE[$i]}
    case $k in NFS\|*) take_nfs "${k#NFS|}" ;; SMB\|*) take_smb "${k#SMB|}" ;; esac
  done
}
@@REMOVE_OLD@@

server_nfs() {
  local i body="# StorageForge NFS exports for $(uname -n). Written by shares-$SERVER.sh; edit the design, not this file."
  if [[ " ${E_PROTO[*]} " != *" NFS "* ]]; then      # no NFS shares left: empty StorageForge's exports, if there are any
    if [[ -s /etc/exports.d/storageforge.exports ]] && grep -qv '^#' /etc/exports.d/storageforge.exports; then
      section "NFS server"; own_file /etc/exports.d/storageforge.exports "$body" && ((APPLY)) && reexport
    fi
    return 0
  fi
  section "NFS server"
  for i in "${!E_PROTO[@]}"; do [[ ${E_PROTO[$i]} == NFS ]] || continue
    if [[ -d ${E_PATH[$i]} ]]; then ok "${E_PATH[$i]} exists"
    elif ((APPLY)); then doing "mkdir -p ${E_PATH[$i]}"; mkdir -p "${E_PATH[$i]}"; else missing "${E_PATH[$i]}"; fi
    local line rules=${E_RULES[$i]} id; line=$(printf '"%s"' "${E_PATH[$i]}")
    # A FUSE filesystem (mergerfs) has no device number for NFS to name it by: without an fsid clients get "No such file"
    if [[ $(stat -f -c %T "${E_PATH[$i]}" 2>/dev/null) == fuse* && $rules != *fsid=* ]]; then
      id=$(( $(cksum <<<"${E_PATH[$i]}" | cut -d' ' -f1) % 2147483646 + 1 ))
      rules=${rules//)/,fsid=$id)}
      info "${E_PATH[$i]} is on FUSE: exported with fsid=$id"
    fi
    line+=" $rules"
    body+=$'\n'"$line"
  done
  need_cmd exportfs "NFS server" nfs-kernel-server nfs-utils nfs-utils nfs-kernel-server || return 0
  if own_file /etc/exports.d/storageforge.exports "$body" || ((TOOK_NFS)); then ((APPLY)) && reexport; fi
  service_on nfs-server nfs-kernel-server
  local nclients=(); for i in "${!E_PROTO[@]}"; do [[ ${E_PROTO[$i]} == NFS ]] && nclients+=("${E_CLIENTS[$i]}"); done
  open_fw NFS "2049 111" "${nclients[*]}" nfs mountd rpc-bind
  if command -v exportfs >/dev/null; then
    for i in "${!E_PROTO[@]}"; do [[ ${E_PROTO[$i]} == NFS ]] || continue
      if exportfs -s 2>/dev/null | grep -F "${E_PATH[$i]}" >/dev/null; then ok "exported: ${E_PATH[$i]}"; elif ((!APPLY)); then missing "not exported yet: ${E_PATH[$i]}"; else conflict "${E_PATH[$i]} is not exported after exportfs -ra"; fi
    done
  fi
}
server_smb() {
  local i body="# StorageForge Samba shares for $(uname -n). Written by shares-$SERVER.sh; edit the design, not this file."
  if [[ " ${E_PROTO[*]} " != *" SMB "* ]]; then
    if [[ -s /etc/samba/storageforge.conf ]] && grep -q '^\[' /etc/samba/storageforge.conf; then
      section "SMB server (Samba)"; own_file /etc/samba/storageforge.conf "$body" && ((APPLY)) && { systemctl reload "$(unit_of smb smbd)" 2>/dev/null || true; }
    fi
    return 0
  fi
  section "SMB server (Samba)"
  for i in "${!E_PROTO[@]}"; do [[ ${E_PROTO[$i]} == SMB ]] || continue
    local users=() hostsallow=() c
    for c in ${E_CLIENTS[$i]}; do if [[ $c =~ ^[0-9.:]+(/[0-9]+)?$ ]]; then hostsallow+=("$c"); else users+=("$c"); fi; done
    body+=$'\n'"[${E_NAME[$i]}]"$'\n'"   path = ${E_PATH[$i]}"
    [[ ${E_SMB[$i]} == *"browseable = "* ]] || body+=$'\n'"   browseable = yes"
    body+=$'\n'"   read only = $([[ ,${E_OPTS[$i]}, == *,ro,* ]] && echo yes || echo no)"
    ((${#users[@]})) && body+=$'\n'"   valid users = ${users[*]}"
    ((${#hostsallow[@]})) && body+=$'\n'"   hosts allow = ${hostsallow[*]} 127.0.0.1"
    [[ -z ${E_SMB[$i]} ]] || body+=$'\n'"${E_SMB[$i]}"
    if [[ -d ${E_PATH[$i]} ]]; then ok "${E_PATH[$i]} exists"
    elif ((APPLY)); then doing "mkdir -p ${E_PATH[$i]}"; mkdir -p "${E_PATH[$i]}"; else missing "${E_PATH[$i]}"; fi
  done
  need_cmd smbd "Samba" samba samba samba samba || return 0
  local changed=$TOOK_SMB; own_file /etc/samba/storageforge.conf "$body" && changed=1
  local inc='include = /etc/samba/storageforge.conf'
  if [[ ! -e /etc/samba/smb.conf ]]; then
    if ((APPLY)); then printf '[global]\n   workgroup = WORKGROUP\n   server role = standalone server\n   map to guest = never\n\n%s\n' "$inc" >/etc/samba/smb.conf; doing "wrote a minimal /etc/samba/smb.conf"; changed=1
    else missing "/etc/samba/smb.conf"; fi
  elif grep -qF "$inc" /etc/samba/smb.conf; then ok "smb.conf includes storageforge.conf"
  elif ((APPLY)); then backup /etc/samba/smb.conf; printf '\n# added by StorageForge\n%s\n' "$inc" >>/etc/samba/smb.conf; doing "appended the include to smb.conf"; changed=1
  else missing "smb.conf does not include storageforge.conf yet"; fi
  if command -v testparm >/dev/null && [[ -e /etc/samba/smb.conf ]]; then
    if testparm -s >/dev/null 2>&1; then ok "testparm: config is valid"; else conflict "testparm rejects the config: testparm -s"; fi
  fi
  if [[ $(cat /sys/fs/selinux/enforce 2>/dev/null) == 1 ]]; then     # getenforce is not on every image
    for i in "${!E_PROTO[@]}"; do [[ ${E_PROTO[$i]} == SMB ]] || continue
      selinux_parents "${E_PATH[$i]}"
      if ls -Zd "${E_PATH[$i]}" 2>/dev/null | grep samba_share_t >/dev/null; then ok "SELinux: ${E_PATH[$i]} is samba_share_t"
      elif ((APPLY)); then doing "SELinux: label ${E_PATH[$i]} samba_share_t"
        if command -v semanage >/dev/null; then semanage fcontext -a -t samba_share_t "${E_PATH[$i]}(/.*)?" 2>/dev/null || true; relabel_tree "${E_PATH[$i]}"
        else skip=(); while IFS= read -r d; do skip+=(! -path "$d"); done < <(other_fs_dirs "${E_PATH[$i]}"); find "${E_PATH[$i]}" -xdev ${skip[@]+"${skip[@]}"} -exec chcon -h -t samba_share_t {} +; fi
      else missing "SELinux would block Samba from ${E_PATH[$i]} (needs samba_share_t)"; fi
    done
  fi
  service_on smb smbd
  ((APPLY && changed)) && systemctl reload "$(unit_of smb smbd)" 2>/dev/null || true
  local sclients=(); for i in "${!E_PROTO[@]}"; do [[ ${E_PROTO[$i]} == SMB ]] && sclients+=("${E_CLIENTS[$i]}"); done
  open_fw SMB "445 139" "${sclients[*]}" samba
  if command -v pdbedit >/dev/null; then
    local known u; known=$(pdbedit -L 2>/dev/null | cut -d: -f1)
    for i in "${!E_PROTO[@]}"; do [[ ${E_PROTO[$i]} == SMB ]] || continue
      for u in ${E_CLIENTS[$i]}; do [[ $u == @* || $u =~ ^[0-9.:/]+$ ]] && continue
        if grep -qx "$u" <<<"$known"; then ok "Samba account $u"; else missing "Samba account $u: sudo smbpasswd -a $u (sets its SMB password)"; fi
      done
    done
  fi
}

selinux_parents() { # smbd walks every folder above a share, and can't enter one with no label: BAD_NETWORK_NAME for clients
  local p=$1
  no_label() { case $(ls -Zd "$1" 2>/dev/null | awk '{print $1}') in '?'|*:unlabeled_t:*) return 0 ;; *) return 1 ;; esac; }   # ls shows a btrfs subvolume's root with no label as "?"
  while p=$(dirname "$p"); [[ $p != / ]]; do
    no_label "$p" || continue
    if ((!APPLY)); then missing "SELinux would block Samba from walking through $p (no label)"; continue; fi
    doing "SELinux: label $p, a folder above the share"
    restorecon "$p" 2>/dev/null || true
    no_label "$p" && { chcon -t samba_share_t "$p" || conflict "could not label $p"; }
  done
  return 0
}

mount_share() { # a mount left from before its server was rebuilt answers "stale file handle" until it is let go
  local err; err=$(timeout -k 2 60 mount "$1" 2>&1) && return 0
  printf '%s\n' "$err"
  [[ $err == *[Ss]tale* ]] || return 1
  doing "let go of the stale mount at $1"
  umount -l "$1" && timeout -k 2 60 mount "$1"
}
# findmnt --verify judges the whole fstab, and a line someone else wrote (a USB disk that is unplugged, say) makes it fail
# before this script adds anything. So only errors the edit brought are its fault: the ones there before are reported, the
# file is put back on new ones, and either way the reason findmnt gave is printed.
@@FSTAB_ERRORS@@
fstab_before() { local fstab=${SF_FSTAB:-/etc/fstab}; FSTAB_PREV=$(mktemp); cp -a "$fstab" "$FSTAB_PREV"; FSTAB_ERRS=$([[ $fstab == /etc/fstab ]] && fstab_errors || true); }
fstab_after() { # what was added, for the message
  local fstab=${SF_FSTAB:-/etc/fstab} old
  if [[ $fstab != /etc/fstab ]]; then rm -f "$FSTAB_PREV"; return 0; fi
  fstab_judge "$FSTAB_PREV" "$FSTAB_ERRS"
  if [[ $FSTAB_CHECK == none ]]; then    # a network mount that does not answer kept findmnt from checking even the other lines
    cat "$FSTAB_PREV" >"$fstab"; durable "$fstab"; rm -f "$FSTAB_PREV"
    conflict "findmnt --verify did not finish in ${SF_VERIFY_WAIT:-20} s, a mount in $fstab does not answer: $1 could not be checked, so $fstab was put back as it was. Unmount what does not answer, then rerun"
    return 1
  fi
  [[ $FSTAB_CHECK == full ]] || info "findmnt --verify did not finish in ${SF_VERIFY_WAIT:-20} s, a mount in $fstab does not answer: the lines of what is mounted from the network were left out of the check"
  if [[ -n $FSTAB_ADDED ]]; then
    cat "$FSTAB_PREV" >"$fstab"; durable "$fstab"; rm -f "$FSTAB_PREV"
    conflict "findmnt --verify rejects $1, so $fstab was put back as it was:"
    while IFS= read -r old; do info "$old"; done <<<"$FSTAB_ADDED"
    return 1
  fi
  rm -f "$FSTAB_PREV"
  if [[ -n $FSTAB_BEFORE ]]; then
    info "findmnt --verify already complained about other lines of $fstab (left alone):"
    while IFS= read -r old; do info "  $old"; done <<<"$FSTAB_BEFORE"
  fi
  return 0
}
client_mount() { # index into C_*
  local i=$1 t=${C_TARGET[$1]} line auto= extra=${C_OPTS[$1]:+,${C_OPTS[$1]}} fstab=${SF_FSTAB:-/etc/fstab} cred_dir=${SF_SMB_CRED_DIR:-/etc/samba/credentials}
  [[ ${C_AUTO[$i]} == 1 ]] && auto=,x-systemd.automount
  section "mount ${C_SOURCE[$i]} at $t"
  if [[ ${C_PROTO[$i]} == NFS ]]; then
    need_cmd mount.nfs "NFS client" nfs-common nfs-utils nfs-utils nfs-client || return 0
    # Idle mounts let go, so a server that dies later gives an error on the next access and not a process stuck for good
    [[ -n $auto && $extra != *x-systemd.idle-timeout=* ]] && extra+=,x-systemd.idle-timeout=10min
    line="${C_SOURCE[$i]// /\\040} ${t// /\\040} ${C_FS[$i]} _netdev,nofail$auto,x-systemd.mount-timeout=30$extra 0 0"
  else
    need_cmd mount.cifs "SMB client" cifs-utils cifs-utils cifs-utils cifs-utils || return 0
    cifs_kernel || return 0
    local cred=$cred_dir/$SERVER-${C_NAME[$i]} who=${SUDO_USER:-root} ssec=$(par secret "${C_PARAM[$i]}") suser=$(par user "${C_PARAM[$i]}")
    if [[ -n $ssec ]]; then
      # secret() reads /run/storageforge/secrets (or SF_SECRET_DIR for non-root tests)
      local sfile; sfile=$(secret "$ssec")
      if ((APPLY)) && [[ -n $sfile ]]; then
        mkdir -p "$cred_dir"; chmod 700 "$cred_dir"
        local tmp; tmp=$(umask 077; mktemp "$cred_dir/.sf-cred.XXXXXX")
        if grep -q '^username=' "$sfile" && grep -q '^password=' "$sfile"; then
          cat "$sfile" >"$tmp"
        elif [[ -n $suser ]]; then
          printf 'username=%s\npassword=%s\n' "$suser" "$(cat "$sfile")" >"$tmp"
        else
          rm -f "$tmp"
          conflict "vault secret $ssec needs username=/password= lines (or a share user param) for $cred"; return 0
        fi
        if [[ -s $cred ]] && cmp -s "$tmp" "$cred"; then
          rm -f "$tmp"; ok "credentials $cred"
        else
          mv -f "$tmp" "$cred"; chmod 600 "$cred"
          doing "wrote $cred (0600) from vault secret $ssec"
        fi
      elif ((APPLY)); then
        if [[ -s $cred ]]; then ok "credentials $cred"
        else conflict "vault secret $ssec was not delivered for $cred"; return 0; fi
      elif [[ -s $cred ]]; then ok "credentials $cred"
      else missing "credentials $cred (will be written from vault secret $ssec on --apply)"; return 0; fi
    elif [[ -s $cred ]]; then ok "credentials $cred"
    elif ((APPLY)) && [[ -t 0 ]]; then
      local u p; read -r -p "  Samba user for ${C_SOURCE[$i]}: " u; read -r -s -p "  password: " p; echo
      mkdir -p "$cred_dir"; chmod 700 "$cred_dir"
      ( umask 077; printf 'username=%s\npassword=%s\n' "$u" "$p" >"$cred" ); unset p; doing "wrote $cred (0600)"
    else missing "credentials $cred (--apply asks for them, or attach a vault secret / write username=/password= lines, chmod 600)"; return 0; fi
    line="${C_SOURCE[$i]// /\\040} ${t// /\\040} cifs credentials=$cred,uid=$(id -u "$who"),gid=$(id -g "$who"),iocharset=utf8,_netdev,nofail$auto$extra 0 0"
  fi
  # rec: the line /etc/fstab holds for this share after the run, which later scans look for (drift)
  local have rec=$line; have=$(awk -v t="${t// /\\040}" '!/^[[:space:]]*#/ && $2 == t' "$fstab")
  if [[ $have == "$line" ]]; then ok "fstab line"
  elif [[ -n $have && $(awk '{print $1, $3}' <<<"$have") == "$(awk '{print $1, $3}' <<<"$line")" ]]; then
    # a line this script wrote, for a share whose design sets options: the design decides. Otherwise it is left alone.
    if [[ ${C_SET[$i]} == 1 ]] && grep -qxF "# storageforge share $SERVER:$t" "$fstab"; then
      if ((APPLY)); then
        backup "$fstab"; fstab_before
        MARK="# storageforge share $SERVER:$t" LINE=$line awk 'next_one { print ENVIRON["LINE"]; next_one = 0; next } $0 == ENVIRON["MARK"] { next_one = 1 } { print }' "$fstab" >"$fstab.storageforge-new" \
          && cat "$fstab.storageforge-new" >"$fstab" && rm -f "$fstab.storageforge-new" && durable "$fstab"
        fstab_after "the new options for $t" || return 1
        reload_systemd; doing "new options in $fstab: they apply the next time $t is mounted"
      else missing "fstab options differ: $line"; fi
    else ok "fstab line (its own options kept)"; rec=$have; fi
  elif [[ -n $have ]] && grep -qxF "# storageforge share $SERVER:$t" "$fstab"; then
    if ((APPLY)); then
      backup "$fstab"; fstab_before
      MARK="# storageforge share $SERVER:$t" LINE=$line awk 'next_one { print ENVIRON["LINE"]; next_one = 0; next } $0 == ENVIRON["MARK"] { next_one = 1 } { print }' "$fstab" >"$fstab.storageforge-new" \
        && cat "$fstab.storageforge-new" >"$fstab" && rm -f "$fstab.storageforge-new" && durable "$fstab"
      fstab_after "the updated line for $t" || return 1
      reload_systemd; doing "updated $fstab for $t"
    else missing "fstab source differs: $line"; fi
  elif [[ -n $have ]]; then conflict "fstab already has a different line for $t: $have"; rec=
  elif ((APPLY)); then
    backup "$fstab"; fstab_before; mkdir -p "$t"; printf '# storageforge share %s:%s\n%s\n' "$SERVER" "$t" "$line" >>"$fstab"; durable "$fstab"
    fstab_after "the line for $t" || return 1
    doing "appended to $fstab"
    reload_systemd
  else missing "fstab: $line"; fi
  if timeout -k 2 10 mountpoint -q "$t"; then ok "mounted"; elif ((APPLY)); then doing "mount $t"; mount_share "$t" && ok "mounted" || conflict "mount $t failed"
  else missing "not mounted"; fi
  [[ -n $rec ]] && WANT_LINES+=("$rec")
  return 0
}
client_cleanup() { # StorageForge's fstab lines for this server that the design no longer has
  local fstab=${SF_FSTAB:-/etc/fstab} cred_dir=${SF_SMB_CRED_DIR:-/etc/samba/credentials}
  local keep=" " i t line marker removed=0
  for i in "${!C_HOST[@]}"; do [[ ${C_HOST[$i]} == "$ME" ]] && keep+="${C_TARGET[$i]} "; done
  section "shares from $SERVER no longer in the design"
  while IFS= read -r marker; do
    t=${marker#"# storageforge share $SERVER:"}
    [[ $keep == *" $t "* ]] && continue
    removed=1
    line=$(awk -v m="$marker" 'found { print; exit } $0 == m { found = 1 }' "$fstab")
    if ((!APPLY)); then missing "would unmount $t and remove its fstab line: $line"; continue; fi
    if mountpoint -q "$t"; then
      systemctl stop "$(systemd-escape -p --suffix=automount "$t")" 2>/dev/null || true
      umount "$t" 2>/dev/null || { conflict "$t is in use: not removed (close what uses it, then deploy again)"; continue; }
    fi
    systemctl stop "$(systemd-escape -p --suffix=automount "$t")" 2>/dev/null || true
    backup "$fstab"
    awk -v m="$marker" 'skip { skip = 0; next } $0 == m { skip = 1; next } { print }' "$fstab" >"$fstab.storageforge-new" \
      && cat "$fstab.storageforge-new" >"$fstab" && rm -f "$fstab.storageforge-new" && durable "$fstab"
    reload_systemd
    if [[ $line =~ credentials=([^,[:space:]]+) ]]; then
      local cf=${BASH_REMATCH[1]} still=0 j
      if [[ $cf == "$cred_dir/"* ]]; then
        awk -v pat="credentials=$cf" '
          /^[[:space:]]*#/ { next }
          {
            s = $0
            while ((p = index(s, pat)) > 0) {
              c = substr(s, p + length(pat), 1)
              if (c == "" || c == "," || c == " " || c == "\t") { exit 0 }
              s = substr(s, p + 1)
            }
          }
          END { exit 1 }
        ' "$fstab" && still=1
        if ((!still)); then
          for j in "${!C_HOST[@]}"; do
            if [[ ${C_HOST[$j]} == "$ME" && ${C_PROTO[$j]} == SMB && "$cred_dir/$SERVER-${C_NAME[$j]}" == "$cf" ]]; then
              still=1; break
            fi
          done
        fi
        ((still)) || rm -f -- "$cf"
      fi
    fi
    rmdir -- "$t" 2>/dev/null || true
    doing "unmounted $t and removed its fstab line (backup: $fstab.storageforge-$STAMP)"
  done < <(grep -F "# storageforge share $SERVER:" "$fstab" 2>/dev/null || true)
  ((removed)) || ok "nothing to remove"
}
record_managed() { # what this run wrote, for drift checks in later scans
  ((APPLY)) || return 0
  local d=/var/lib/storageforge/managed f files=()
  mkdir -p "$d"; chmod 0755 "$d"
  if [[ $ME == "$SERVER" ]]; then
    for f in /etc/exports.d/storageforge.exports /etc/samba/storageforge.conf ${MANAGED_FILES[@]+"${MANAGED_FILES[@]}"}; do [[ -r $f ]] && files+=("$f"); done
    if ((${#files[@]})); then sha256sum "${files[@]}" >"$d/shares-$SERVER.sha256"; chmod 0644 "$d/shares-$SERVER.sha256"; fi
  fi
  if ((${#WANT_LINES[@]})); then printf '%s\n' "${WANT_LINES[@]}" >"$d/shares-$SERVER.lines"; chmod 0644 "$d/shares-$SERVER.lines"
  else rm -f "$d/shares-$SERVER.lines"; fi
}
WANT_LINES=()
@@DRIVERS@@
DRIVER_KEYS=(@@DRIVER_KEYS@@)

echo "${H}shares for $SERVER${N0} · $MODE on $(uname -n)"
if [[ $ONLY != clients ]]; then
  if [[ $ME == "$SERVER" ]]; then
    remove_old; take_over; server_nfs; server_smb
    for k in ${DRIVER_KEYS[@]+"${DRIVER_KEYS[@]}"}; do "server_${k,,}" || true; done
  elif [[ " ${P_HOST[*]} " == *" $ME "* ]]; then      # a peer of a share on $SERVER (a GlusterFS brick): its part, before the server
    for i in "${!P_HOST[@]}"; do [[ ${P_HOST[$i]} == "$ME" ]] || continue
      k=${E_PROTO[${P_IDX[$i]}]}; declare -F "peer_${k,,}" >/dev/null && { "peer_${k,,}" "${P_IDX[$i]}" || true; }
    done
  else section "server"; skip "the shares are served by $SERVER: ./$(basename "$0") --host <user>@$SERVER_ADDR ${ARGS[*]}"; fi
fi
if [[ $ONLY != server ]]; then
  _ORIG_SERVER_ADDR=$SERVER_ADDR
  for i in "${!C_HOST[@]}"; do
    SERVER_ADDR=${C_ADDR[$i]:-$_ORIG_SERVER_ADDR}
    if [[ ${C_HOST[$i]} != "$ME" ]]; then section "mount ${C_SOURCE[$i]} at ${C_TARGET[$i]}"; skip "client ${C_HOST[$i]}: run this script there (or --host)"
    elif [[ ${C_PROTO[$i]} == NFS || ${C_PROTO[$i]} == SMB ]]; then client_mount "$i" || true
    else "client_${C_PROTO[$i],,}" "$i" || true; fi
  done
  SERVER_ADDR=$_ORIG_SERVER_ADDR
  if [[ " ${C_HOST[*]} ${PREV_CLIENTS[*]} " == *" $ME "* ]]; then
    client_cleanup || true
    driver_units_cleanup || true
    for k in ${DRIVER_KEYS[@]+"${DRIVER_KEYS[@]}"}; do "cleanup_${k,,}" || true; done
  fi
fi
record_managed
echo
if ((PROBLEMS)); then echo "${R}$PROBLEMS problem(s)${N0}"; exit 1; fi
finished
"""
