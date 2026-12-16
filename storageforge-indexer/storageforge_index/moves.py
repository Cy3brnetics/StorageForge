"""Data move plans: rsync steps between folders on scanned hosts, checked against the index, run by a generated script.

A plan is a list of steps. Each step takes one folder (src host + path) to another (dst host + path) with a method:

  copy       rsync the folder across; the source is left alone
  move       copy, then --verify, then --cutover renames the source to <name>.migrated-<date> (never deletes) and,
             on the same host, leaves a symlink at the old path so nothing that used it breaks
  mirror     a copy that keeps running: --install writes a systemd timer (optionally with --delete-after)
  rsnapshot  rotating hard-linked snapshots of the source under dst: --install writes an rsnapshot config and timers
  git        a bare archive copy of a repository (git clone --mirror), refreshed by --run and, after --install,
             on a timer; every branch and tag, nothing deleted from the archive unless the source deleted it
  backup     restic, Borg or Kopia snapshots of the source into a repository (a folder of this host, a folder of another
             StorageForge host, or a backend such as S3), deployed as a job only: its key comes from the vault, so the
             downloadable script lists it and runs nothing (design 2026-11-27-backup-tools-design)

StorageForge never moves data itself. check() answers what it can from the index without touching any host (sizes,
free space on the destination mount, unmounted planned mounts, unreadable folders, files already there, loops) and
script() writes a Bash script in the style of storage-setup.sh: read-only report by default, explicit modes for
everything that changes a disk, only-adds, resumable, runnable here or on another machine with --host.
"""
from __future__ import annotations

import json
import ipaddress
import posixpath
import re
import shlex

from . import backuptools, hostid, planstore, pqpolicy, site
from .db import Conn
from .paths import deepest, is_under
from .scriptkit import CODEC_EXT, COMPRESS_KIT, HELPERS, KEX_SSH_FN, KEX_SSH_PATH, REMOTE, STREAM_CODECS, codec_tool, comments, host_name, one_line, package_check
from .when import now_text

METHODS = ('copy', 'move', 'mirror', 'rsnapshot', 'git', 'archive', 'backup')
ARCHIVE_CODECS = STREAM_CODECS
COMPRESS_ON = ('source', 'destination', 'worker')
WIRE_COMPRESS = ('', 'zstd', 'max')
SCHEDULES = ('hourly', 'daily', 'weekly', 'monthly')
LOCAL_MBPS, NET_MBPS = 400, 110            # rough MB/s for the time estimate: disk to disk, and gigabit
PATH_RE = re.compile(r'/[^\0\n]*')
LOGIN_RE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}@[A-Za-z0-9_.:\[\]%-]{1,253}')
EXCLUDE_RE = re.compile(r'[^\0\n]{1,400}')
CALENDAR_RE = re.compile(r'[A-Za-z0-9*][A-Za-z0-9*,./:~ -]{0,79}')      # systemd OnCalendar; checked again on the host
WINDOW_RE = re.compile(r'([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d')
ROUTE_VIAS = ('lan', 'mesh')
PEER_VIAS = ('', 'sfnet')            # peer_via: how the job reaches the other host; sfnet: at its storage network address (lockdown.py)
ADDRESS_RE = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?')
IFACE_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}')     # what the kernel allows: tailscale0, ztabcdef12, wt0
TRANSPORTS = ('rsync', 'btrfs', 'zfs')
HASHES = ('sha256', 'blake3')
TAKEOVER_RE = re.compile(r'x-bk-[0-9a-f]{12}')      # the imported backup a backup step takes over (backadopt.job_key)


def slug(text: str) -> str:
    return re.sub(r'[^a-z0-9_-]+', '-', text.lower()).strip('-') or 'plan'


host_slug = hostid.short           # same rule as storage-setup.sh: short hostname, lowercase


def _path(p, what) -> str:
    p = str(p or '').strip()
    if not PATH_RE.fullmatch(p) or '/../' in p + '/' or '/./' in p + '/':
        raise ValueError(f'{what} must be an absolute path without .. or line breaks')
    return posixpath.normpath(p)


def archive_path(src_path: str, dst_path: str, codec: str = 'zstd-ultra') -> str:
    """Resolve the output archive file path for an archive step."""
    ext = CODEC_EXT.get(codec, '.tar.zst')
    if dst_path.lower().endswith(('.tar.zst', '.tzst', '.tar.xz', '.txz')):
        return dst_path
    base = posixpath.basename(src_path.rstrip('/')) or 'archive'
    return posixpath.join(dst_path, base + ext)


# The Moves form writes these to stop containers around a copy: a fixed verb and a checked name, so they are not raw commands
PLAIN_HOOK = re.compile(r'docker compose -p [A-Za-z0-9][A-Za-z0-9_.-]* (stop|start)')


def has_raw_hooks(plan: dict) -> bool:
    """Pre or post commands other than those: they run as root on a host, so they take hosts.command."""
    return any(not PLAIN_HOOK.fullmatch(c) for s in plan.get('steps') or [] for o in (s.get('options') or {}, s)
               for k in ('pre', 'post') for c in o.get(k) or [])


def _only(names, i: int, method: str) -> list[str]:
    """A copy step can take chosen files from directly in its source folder instead of all of it."""
    names = [str(n) for n in names or []]
    if not names:
        return []
    if method != 'copy':
        raise ValueError(f'step {i}: only a copy can take chosen files')
    if len(names) > 1000 or any(not n or n in ('.', '..') or len(n) > 255 or '/' in n or '\n' in n or '\0' in n for n in names):
        raise ValueError(f'step {i}: chosen files must be up to 1000 plain file names')
    return sorted(set(names))


def only_filters(names: list[str]) -> list[str]:
    """rsync arguments that send just these names. rsync reads a backslash as an escape only in a pattern that has
    wildcards, so a name is escaped only if it has some: they must match themselves."""
    if not names:
        return []
    literal = (re.sub(r'([*?[\\])', r'\\\1', n) if re.search(r'[*?[]', n) else n for n in names)
    return [*(f'--include=/{n}' for n in literal), '--exclude=*']


def _route(r, i: int) -> dict:
    via, addr, iface = str(r.get('via') or ''), str(r.get('address') or '').strip(), str(r.get('iface') or '').strip()
    if via not in ROUTE_VIAS:
        raise ValueError(f'step {i}: a route is {" or ".join(ROUTE_VIAS)}')
    try:
        ipaddress.ip_address(addr)
    except ValueError:
        if not ADDRESS_RE.fullmatch(addr):
            raise ValueError(f'step {i}: route address must be a hostname or IP address') from None
    if iface and not IFACE_RE.fullmatch(iface):
        raise ValueError(f'step {i}: route interface must be an interface name such as tailscale0')
    return {'via': via, 'address': addr, 'iface': iface or None}


def _whole(value, what: str, i: int, low: int, high: int) -> int:
    try:
        return max(low, min(int(value), high))
    except (TypeError, ValueError):
        raise ValueError(f'step {i}: {what} must be a whole number') from None


def _engine(o: dict, i: int, method: str, excludes: list, snapshot: bool) -> dict:
    """The sync engine's options, for deployed jobs. Only what is switched on is kept: a plan that uses none of them
    fingerprints as it did before they existed, so deployed plans do not all turn up as changed."""
    out = {}
    routes = [_route(r, i) for r in o.get('routes') or []]
    if len(routes) > 4:
        raise ValueError(f'step {i}: up to 4 routes')
    if routes:
        out['routes'] = routes
    via = str(o.get('peer_via') or '')
    if via not in PEER_VIAS:
        raise ValueError(f'step {i}: the peer is reached at its own address, or over the storage network (sfnet)')
    if via:                     # only when set, so a plan saved before keeps its hash
        out['peer_via'] = via
    transport = o.get('transport') or 'rsync'
    if transport not in TRANSPORTS:
        raise ValueError(f'step {i}: transport must be one of {", ".join(TRANSPORTS)}')
    if transport != 'rsync':
        if method != 'mirror':
            raise ValueError(f'step {i}: only mirror steps can use {transport} snapshot streams')
        if excludes or snapshot or o.get('dedup'):
            raise ValueError(f'step {i}: a snapshot stream sends the whole subvolume or dataset: it takes no excludes, '
                             'snapshot-first or file dedup')
        out['transport'] = transport
    if o.get('dedup'):
        if method not in ('copy', 'move', 'mirror'):
            raise ValueError(f'step {i}: file dedup is for copy, move and mirror (rsnapshot already links, git packs)')
        algo = o.get('hash') or 'sha256'
        if algo not in HASHES:
            raise ValueError(f'step {i}: hash must be one of {", ".join(HASHES)}')
        out.update(dedup=True, hash=algo, dedup_hardlink=bool(o.get('dedup_hardlink')),
                   dedup_min_kb=_whole(o.get('dedup_min_kb') or 1024, 'the smallest file to dedup', i, 1, 1 << 30))
    if o.get('preflight'):
        out.update(preflight=True, reserve_gb=_whole(o.get('reserve_gb') if o.get('reserve_gb') not in (None, '') else 1, 'the space to keep free', i, 0, 100_000))
    if o.get('extent_dedup'):
        if o['extent_dedup'] not in ('weekly', 'monthly'):
            raise ValueError(f'step {i}: extent dedup runs weekly or monthly')
        if method in ('git', 'archive') or transport != 'rsync':
            raise ValueError(f'step {i}: extent dedup needs writable files: not git/compressed archives or snapshot streams')
        out['extent_dedup'] = o['extent_dedup']
    if o.get('compress'):
        comp = str(o['compress']).strip()
        if comp not in ('zstd', 'max'):
            raise ValueError(f'step {i}: wire compression must be zstd or max')
        if method not in ('copy', 'move', 'mirror'):
            raise ValueError(f'step {i}: wire compression is for copy, move and mirror steps (archive already compresses)')
        out['compress'] = comp
    if method == 'archive':
        codec = str(o.get('archive_codec') or 'zstd-ultra').strip()
        if codec not in ARCHIVE_CODECS:
            raise ValueError(f'step {i}: archive_codec must be one of {", ".join(ARCHIVE_CODECS)}')
        out['archive_codec'] = codec
        comp_on = str(o.get('compress_on') or 'source').strip()
        if comp_on not in COMPRESS_ON:
            raise ValueError(f'step {i}: compress_on must be one of {", ".join(COMPRESS_ON)}')
        out['compress_on'] = comp_on
        if comp_on == 'worker':
            comp_host = host_name(o.get('compress_host') or '', f'step {i}: the remote compression host')
            out['compress_host'] = comp_host
            comp_login = str(o.get('compress_login') or '').strip()
            if comp_login:
                if not LOGIN_RE.fullmatch(comp_login):
                    raise ValueError(f'step {i}: compression host login must look like user@host')
                out['compress_login'] = comp_login
    return out


def _backup_dst(src: dict, dst: dict, o: dict, i: int) -> dict:
    """A backup step's repository end: a folder of the source host (local, the host filled in when none was given), a folder of another
    host (host), or the source host alone (backend), whose repository is the backend address in the options."""
    kind = o.get('repo_kind') or 'local'
    if kind not in backuptools.KINDS:
        raise ValueError(f'step {i}: repository kind must be one of {", ".join(backuptools.KINDS)}')
    if kind == 'backend':
        return {'host': src.get('host')}
    if kind == 'local':
        return {**dst, 'host': dst.get('host') or src.get('host'), 'path': dst.get('path')}
    return {**dst, 'path': dst.get('path')}


def _backup(step: dict, o: dict, i: int):
    """A backup step's own options, checked by the adapter's one validation (backuptools.validate) and kept in the step's options beside
    the shared ones (schedule, window, bandwidth, hooks, snapshot, one_fs, routes). Only a backup step has them, so every other step
    normalises as before and keeps its plan_hash. The plan holds the names of vault secrets, never a value."""
    so, kind = step['options'], o.get('repo_kind') or 'local'
    if so.get('extent_dedup') or so.get('preflight'):
        raise ValueError(f'step {i}: a backup step writes into its repository, not files beside the source: it takes no extent dedup '
                         'and no room check')
    same = host_slug(step['src']['host']) == host_slug(step['dst']['host'])
    if kind == 'local' and not same:
        raise ValueError(f'step {i}: a repository of this host is a folder on {step["src"]["host"]}: for a folder on '
                         f'{step["dst"]["host"]}, make it a repository on another managed host')
    if kind == 'host' and same:
        raise ValueError(f'step {i}: the repository host is the host backed up: make it a repository of this host')
    # the job's id and the host names its snapshots carry come at deploy, from the index (jobs.specs): stand-ins here
    try:
        j = backuptools.validate({
            'id': 'p0-s', 'host': 'h', 'tool': o.get('tool'), 'kind': kind, 'src': step['src']['path'], 'key_secret': o.get('key_secret'),
            'key_file': o.get('key_file'),
            'repo': step['dst'].get('path'), 'repo_host': 'h', 'backend': o.get('backend'), 'where': o.get('backend_where'),
            'credentials': o.get('credentials'), 'keep': o.get('keep'), 'prune': o.get('prune'), 'check': o.get('check'),
            'check_data': o.get('check_data'), 'compression': o.get('compression'), 'excludes': step['excludes'],
            'one_fs': so['one_fs'], 'append_only': o.get('append_only'), 'key_mode': o.get('key_mode')})
    except ValueError as exc:
        raise ValueError(f'step {i}: {exc}') from None
    takeover = str(o.get('takeover') or '')
    if takeover and not TAKEOVER_RE.fullmatch(takeover):
        raise ValueError(f'step {i}: a backup taken over names the imported backup it takes over, x-bk- and its id')
    if j.get('key_file') and not takeover:
        raise ValueError(f'step {i}: the host\'s own password file is for a backup taken over from that host: name the repository key '
                         'as a vault secret')
    if j['key_mode'] == 'run' and so['schedule'] not in SCHEDULES:
        from .scheduler import next_run, validate_cron
        if not validate_cron(so['schedule']):
            raise ValueError(f'step {i}: a key released at each run is started by the controller, which reads hourly, daily, weekly, '
                             'monthly or a five-field cron expression such as "30 2 * * *", not a systemd calendar time')
        try:
            next_run(so['schedule'])
        except ValueError as exc:
            raise ValueError(f'step {i}: backup schedule has no occurrence: {so["schedule"]}') from exc
    so.update(checksum=False, src_login=None, verify=None, keep=j['keep'],
              tool=j['tool'], repo_kind=kind, backend=j['backend'], backend_where=j['where'], credentials=j['credentials'],
              key_secret=j['key_secret'], key_mode=j['key_mode'], prune=j['prune'], check=j['check'], check_data=j['check_data'],
              compression=j['compression'], append_only=j['append_only'], offsite=kind == 'backend' and o.get('offsite', True) is not False)
    if takeover:        # only when set, so every step saved before keeps its plan_hash (BK-13)
        so['takeover'] = takeover
    if j.get('key_file'):
        so['key_file'] = j['key_file']


def retention_deletes(plan: dict) -> bool:
    """Whether a backup step of this plan forgets snapshots by its retention once deployed, which takes deploy.destructive. A plan that
    does not normalise deletes nothing: its deploy is refused with the reason."""
    try:
        steps = normalize(plan)['steps']
    except ValueError:
        return False
    return any(s['method'] == 'backup' and not backuptools.keeps_all(s['options']) for s in steps)


def backup_place(s: dict) -> str:
    """Where a normalised backup step keeps its repository, in words: 'restic backup01:/srv/backup/photos', 'restic s3:bucket/prefix'."""
    o = s['options']
    if o['repo_kind'] == 'backend':
        return f'{o["tool"]} {o["backend"]}:{o["backend_where"]}'
    return f'{o["tool"]} {s["dst"]["host"]}:{s["dst"]["path"]}'


def normalize(body: dict) -> dict:
    """Validate a plan from the UI or CLI and fill defaults. Raises ValueError with a readable reason."""
    name = str(body.get('name') or '').strip()
    if not name or len(name) > 80 or '\n' in name:
        raise ValueError('give the plan a name (up to 80 characters)')
    steps = []
    for i, s in enumerate(body.get('steps') or [], 1):
        method = s.get('method') or 'copy'
        if method not in METHODS:
            raise ValueError(f'step {i}: method must be one of {", ".join(METHODS)}')
        src, dst = s.get('src') or {}, s.get('dst') or {}
        if method == 'backup':          # its destination is the repository: on the source host but for the host kind, no folder for a backend
            dst = _backup_dst(src, dst, s.get('options') or {}, i)
        if not src.get('host') or not dst.get('host'):
            raise ValueError(f'step {i}: pick a source and a destination host')
        src_host, dst_host = host_name(src['host'], f'step {i}: the source host'), host_name(dst['host'], f'step {i}: the destination host')
        o = s.get('options') or {}
        login = str(o.get('src_login') or '').strip()
        if login and not LOGIN_RE.fullmatch(login):
            raise ValueError(f'step {i}: source login must look like user@host')
        excludes = [str(x).strip() for x in s.get('excludes') or [] if str(x).strip()]
        if any(not EXCLUDE_RE.fullmatch(x) for x in excludes):
            raise ValueError(f'step {i}: exclude patterns cannot contain line breaks')
        keep = {k: max(0, min(int((o.get('keep') or {}).get(k, d)), 999))
                for k, d in (('hourly', 0), ('daily', 7), ('weekly', 4), ('monthly', 6))}
        bw, bwn = o.get('bwlimit'), o.get('bwlimit_night')
        schedule = str(o.get('schedule') or 'daily').strip()
        if schedule not in SCHEDULES and not CALENDAR_RE.fullmatch(schedule):
            raise ValueError(f'step {i}: schedule must be hourly, daily, weekly, monthly or a systemd calendar time '
                             f'such as "*-*-* 02:30" or "Sun 03:00"')
        windows = {}
        for k in ('window', 'night'):
            w = str(o.get(k) or '').replace(' ', '')
            if w and not WINDOW_RE.fullmatch(w):
                raise ValueError(f'step {i}: {k} must look like 01:00-06:00')
            windows[k] = w or None
        hooks = {}
        for k in ('pre', 'post'):
            cmds = [str(c).strip() for c in o.get(k) or [] if str(c).strip()]
            if len(cmds) > 10 or any(len(c) > 500 or '\n' in c or '\0' in c for c in cmds):
                raise ValueError(f'step {i}: up to 10 {k} commands, one line each')
            hooks[k] = cmds
        only = _only(s.get('only'), i, method)
        if s.get('single_file'):
            if method != 'mirror' or any(o.get(k) for k in ('delete', 'dirs_only', 'dedup', 'extent_dedup', 'snapshot')) or only or excludes or o.get('transport', 'rsync') != 'rsync':
                raise ValueError(f'step {i}: a single file needs a regular rsync mirror without folder options')
            for side in (src, dst):
                path = _path(side.get('path'), f'step {i} file')
                if path == '/' or '\r' in path or side['path'] != path:
                    raise ValueError(f'step {i}: specify the exact absolute file path on each host')
        steps.append({
            'id': str(s.get('id') or f's{i}'), 'method': method, 'note': one_line(s.get('note') or '')[:300],
            'src': {'host': src_host, 'path': _path(src.get('path'), f'step {i} source')},
            'dst': {'host': dst_host, **({'path': _path(dst.get('path'), f'step {i} destination')} if 'path' in dst or method != 'backup' else {})},
            'excludes': excludes,
            **({'only': only} if only else {}),
            **({'single_file': True} if s.get('single_file') else {}),
            'options': {'checksum': bool(o.get('checksum')), 'delete': bool(o.get('delete')) and method == 'mirror',
                        'remote_sudo': o.get('remote_sudo', True) is not False, 'one_fs': o.get('one_fs', True) is not False,
                        'link_back': o.get('link_back', True) is not False and method == 'move',
                        'bwlimit': int(bw) if bw not in (None, '', 0, '0') else None, 'src_login': login or None,
                        'schedule': schedule, 'keep': keep,
                        # deployed jobs only (the downloadable script ignores these)
                        'bwlimit_night': int(bwn) if bwn not in (None, '', 0, '0') else None,
                        'window': windows['window'], 'night': windows['night'] or ('22:00-07:00' if bwn else None),
                        'pre': hooks['pre'], 'post': hooks['post'], 'snapshot': bool(o.get('snapshot')),
                        'verify': o.get('verify') if o.get('verify') in ('weekly', 'monthly') else None,
                        **_engine(o, i, method, excludes, bool(o.get('snapshot'))),
                        # only when on, so a plan saved before these existed keeps its hash. dirs_only: folders with their owners and
                        # modes and nothing in them; keep_replaced: a file the copy would overwrite is kept as <name>.sf-replaced-<date>
                        **({'dirs_only': True} if o.get('dirs_only') and method in ('copy', 'mirror') else {}),
                        **({'keep_replaced': True} if o.get('keep_replaced') and method in ('copy', 'mirror', 'move') else {})},
        })
        if method == 'backup':
            _backup(steps[-1], o, i)
    return {'name': name, 'notes': str(body.get('notes') or '')[:2000], 'steps': steps,
            'net_mbps': max(1, min(int(body.get('net_mbps') or NET_MBPS), 100_000))}


# ── what the index knows ───────────────────────────────────────────────
def hosts(conn: Conn) -> dict:
    out = {}
    for hid, name, ssh_host, ssh_user, ssh_port, ip in conn.all(
            'SELECT host_id, hostname, ssh_host, ssh_user, ssh_port, ip_address FROM hosts'):
        mounts = conn.dicts("""SELECT mount_id AS id, mount_point AS target, source, filesystem_type AS fstype, total_bytes AS total,
                                used_bytes AS used, scan_state AS state, mount_options AS options FROM mounts
                             WHERE host_id = :h AND scan_state <> 'gone'""", {'h': hid})
        out[name] = {'id': hid, 'name': name, 'ssh_host': ssh_host or ip or name, 'ssh_user': ssh_user,
                     'ssh_port': ssh_port or 22, 'mounts': mounts}
    return out


def peer_address(conn: Conn, h: dict, options: dict) -> str | None:
    """Where a job reaches the other host h: its storage network address when the step says peer_via sfnet and h is an active member,
    None otherwise (its own address). Its host key is still the one pinned for it."""
    if (options or {}).get('peer_via') != 'sfnet' or not h:
        return None
    from . import sfnet, sfnetwork
    network = sfnetwork.load(conn)
    m = sfnet.member(network, h['name']) if network else None
    return m['address'] if m and m.get('state') == 'active' else None


def _peer_via_item(conn: Conn, sh: dict, dh: dict) -> tuple[str, str]:
    """What a step with peer_via sfnet does: sh is the host reached, dh the one reaching it. The job tries the storage network address
    first and the host's own address after it (jobs._peer_routes), so a member gone from the network is a warning, not a failure."""
    a = peer_address(conn, sh, {'peer_via': 'sfnet'})
    if not a:
        return 'warn', f'{sh["name"]} is no active member of the storage network: the job reaches it at its own address, {sh["ssh_host"]}, until it is'
    from . import sfnet, sfnetwork
    if not sfnet.member(sfnetwork.load(conn), dh['name']):
        return 'warn', f'{dh["name"]} is no member of the storage network: it tries {sh["name"]} at {a} and then at its own address, {sh["ssh_host"]}'
    return 'note', (f'{dh["name"]} reaches {sh["name"]} over the storage network, at {a}, and at its own address ({sh["ssh_host"]}) when that does '
                    'not answer; its host key is the one pinned for it either way')


def set_peer_via(conn: Conn, plan_id: int, step_id: str, via: str, actor: str) -> int:
    """Point one step's job at the other host's storage network address (via 'sfnet') or back at its own (''). The plan is deployed
    again to take it."""
    plan = get_plan(conn, plan_id)
    if via not in PEER_VIAS:
        raise ValueError('peer_via is sfnet or empty')
    steps = plan.get('steps') or []
    hit = next((s for s in steps if str(s.get('id')) == str(step_id)), None)
    if hit is None:
        raise LookupError(f'move plan #{plan_id} has no step {step_id}')
    o = hit.setdefault('options', {})
    if via:
        o['peer_via'] = via
    else:
        o.pop('peer_via', None)
    body = {k: v for k, v in plan.items() if k not in ('id', 'updated_at', 'progress', 'deployed_at')}
    return save_plan(conn, body, actor, plan_id)


def find_host(hs: dict, name: str):
    n = (name or '').lower()
    return next((h for k, h in hs.items() if k.lower() == n or host_slug(k) == host_slug(n)
                 or (h['ssh_host'] or '').lower() == n), None)


_under = is_under


def mount_of(host: dict, path: str):
    return deepest((m for m in host['mounts'] if m['state'] in ('indexed', 'skipped')), path, key=lambda m: m['target'])


def _subtree_sql(path: str, mount_target: str) -> tuple[str, dict]:
    if path == mount_target:
        return 'f.mount_id = :m', {}
    # A prefix test, not a range: PostgreSQL orders text by the database collation, where '/' and '0' do not sort
    # the way bytes do, so a path >= lo AND path < hi range would leave descendants out.
    return ('f.dir_id IN (SELECT dir_id FROM directories WHERE mount_id = :m AND (path = :p OR substr(path, 1, :n) = :lo))',
            {'p': path, 'lo': path + '/', 'n': len(path) + 1})


def indexed_file(conn: Conn, mount: dict, path: str):
    return conn.execute('''SELECT f.file_size_bytes, f.modified_at, f.is_directory, f.is_symlink
                           FROM file_records f JOIN directories d ON d.dir_id = f.dir_id
                           WHERE d.mount_id = :m AND d.path = :p AND f.filename = :n''',
                        {'m': mount['id'], 'p': posixpath.dirname(path), 'n': posixpath.basename(path)}).fetchone()


def subtree(conn: Conn, mount: dict, path: str) -> dict:
    where, p = _subtree_sql(path, mount['target'])
    n, size, files = conn.all(f"""SELECT count(*), coalesce(sum(f.file_size_bytes), 0), coalesce(sum(CASE WHEN f.is_directory THEN 0 ELSE 1 END), 0)
                                  FROM file_records f WHERE {where}""", {'m': mount['id'], **p})[0]
    # the index has a row per name, so a file with hard links counts once per link (rsnapshot backups: 277 GiB of names
    # on a Pi using 146 GiB). Nothing on one filesystem takes more room to copy than the filesystem uses
    used = mount.get('used') or 0
    return {'entries': n, 'bytes': min(size, used) if used else size, 'files': files}


def first_level(conn: Conn, m: dict, path: str) -> dict[str, dict]:
    """The folders directly under path on an indexed mount, {name: {name, bytes, entries}}: one pass over the subtree, rolled up to
    the first level, and the folders at path that hold nothing. For Moves (browse) and the file map (fsmap.browse)."""
    where, p = _subtree_sql(path, m['target'])
    base = path.rstrip('/') + '/'
    children: dict[str, dict] = {}
    # grouped by dir_id before the join (one dir_id per path on a mount): half the time of joining every row first, 2.5 s
    # instead of 5.3 s for a 2.5M-row root filesystem, long enough that the browser's request was dropped on the way
    for parent, size, n in conn.all(f"""SELECT d.path, s.b, s.n FROM (SELECT f.dir_id, coalesce(sum(f.file_size_bytes), 0) AS b, count(*) AS n
                                        FROM file_records f WHERE {where} GROUP BY f.dir_id) s JOIN directories d ON d.dir_id = s.dir_id""",
                                    {'m': m['id'], **p}):
        if parent == path or not parent.startswith(base):
            continue
        first = parent[len(base):].split('/', 1)[0]
        c = children.setdefault(first, {'name': first, 'bytes': 0, 'entries': 0})
        c['bytes'] += size
        c['entries'] += n
    for (name,) in conn.all("""SELECT f.filename FROM file_records f JOIN directories d ON d.dir_id = f.dir_id
                               WHERE d.mount_id = :m AND d.path = :p AND f.is_directory""", {'m': m['id'], 'p': path}):
        children.setdefault(name, {'name': name, 'bytes': 0, 'entries': 0})
    return children


def browse(conn: Conn, host_name: str, path: str = '/') -> dict:
    """Subfolders of path on a host, with indexed sizes: one pass over the subtree, rolled up to the first level."""
    hs = hosts(conn)
    h = find_host(hs, host_name)
    if not h:
        raise ValueError(f'{host_name} has not been scanned')
    path = _path(path or '/', 'path')
    m = mount_of(h, path)
    children = first_level(conn, m, path) if m and m['state'] == 'indexed' else {}
    for mm in h['mounts']:                                  # mounts directly below: their own filesystems
        rel = mm['target'][len(path.rstrip('/')) + 1:] if _under(mm['target'], path) and mm['target'] != path else ''
        if rel and '/' not in rel and mm['state'] != 'gone':
            children[rel] = {'name': rel, 'bytes': mm['used'] or 0, 'entries': None, 'mount': mm['fstype']}
    here = subtree(conn, m, path) if m and m['state'] == 'indexed' else None
    return {'host': h['name'], 'path': path, 'mount': m and m['target'], 'indexed': bool(m and m['state'] == 'indexed'),
            'size': here, 'dirs': sorted(children.values(), key=lambda c: c['name'].lower())}


def _planned_mounts(conn: Conn, host: str) -> list[str]:
    from .graph import stored_blueprint
    from .payloads import node_from_blueprint
    bp = stored_blueprint(conn, host)
    return [m['target'] for m in node_from_blueprint(bp)['mounts'] if str(m.get('target', '')).startswith('/')] if bp else []


def _relset(conn: Conn, mount: dict, path: str, limit: int):
    where, p = _subtree_sql(path, mount['target'])
    rows = conn.execute(f"""SELECT d.path, f.filename, f.file_size_bytes FROM file_records f JOIN directories d ON d.dir_id = f.dir_id
                            WHERE {where} AND NOT f.is_directory LIMIT :lim""", {'m': mount['id'], **p, 'lim': limit + 1}).fetchall()
    if len(rows) > limit:
        return None
    cut = len(path.rstrip('/'))
    return {(posixpath.join(par, fn)[cut:], size) for par, fn, size in rows}


def check(conn: Conn, plan: dict, compare_limit: int = 300_000, others: bool = True) -> dict:
    """Everything the index can say about a plan before anything runs. Levels: ok, note, warn, crit. others: also what deploying its
    jobs does to the other jobs on their hosts (jobs.other_job_items; jobs.specs, which that reads, leaves it out)."""
    hs = hosts(conn)
    out, space = [], {}
    moved_away: list[tuple[str, str]] = []
    for i, s in enumerate(plan['steps'], 1):
        if s['method'] == 'backup':
            out.append(_check_backup(conn, hs, plan, s, i))
            continue
        items, info = [], {'step': i, 'id': s['id']}
        say = lambda level, text: items.append({'level': level, 'text': text})   # noqa: E731
        sh, dh = find_host(hs, s['src']['host']), find_host(hs, s['dst']['host'])
        src, dst = s['src']['path'], s['dst']['path']
        if not sh:
            say('crit', f'source host {s["src"]["host"]} has not been scanned')
        if not dh:
            say('crit', f'destination host {s["dst"]["host"]} has not been scanned')
        if not (sh and dh):
            out.append({**info, 'items': items})
            continue
        same_host = sh['id'] == dh['id']
        info.update(runner=dh['name'], same_host=same_host)
        o = s['options']
        arch_dst = archive_path(src, dst, o.get('archive_codec') or 'zstd-ultra') if s['method'] == 'archive' else dst
        comp_on = (o.get('compress_on') or 'source') if s['method'] == 'archive' else ''
        wh = find_host(hs, o.get('compress_host') or '') if (s['method'] == 'archive' and comp_on == 'worker') else None
        if s['method'] == 'archive':
            arc_tool = codec_tool(o.get('archive_codec'))
            if comp_on == 'worker':
                if not wh:
                    say('crit', f'remote compression host {o.get("compress_host")} has not been scanned')
                else:
                    say(*package_check(conn, wh, arc_tool))
                    comp_login = o.get('compress_login') or f'{wh["ssh_user"] or "root"}@{wh["ssh_host"]}'
                    info['compress_host'] = wh['name']
                    info['compress_login'] = comp_login
            elif same_host or comp_on == 'destination':
                say(*package_check(conn, dh, arc_tool))
            else:
                say(*package_check(conn, sh, arc_tool))
        elif s['method'] != 'git':
            say(*package_check(conn, dh, 'rsync'))
            if not same_host:
                say(*package_check(conn, sh, 'rsync'))
            if o.get('compress'):
                say(*package_check(conn, dh, 'zstd'))
                if not same_host:
                    say(*package_check(conn, sh, 'zstd'))
            if s['method'] == 'rsnapshot':
                say(*package_check(conn, dh, 'rsnapshot'))
        else:
            say(*package_check(conn, dh, 'git'))
            if not same_host:
                say(*package_check(conn, sh, 'git'))
        if o.get('dedup'):
            say(*package_check(conn, dh, 'python3'))
            if not same_host:
                say(*package_check(conn, sh, 'python3'))
        if o.get('extent_dedup'):
            say(*package_check(conn, dh, 'duperemove'))
        reached = ([('the source', sh)] if not same_host else []) + ([('the compression host', wh)] if wh else [])
        for role, h0 in reached:                         # the job's ssh to each takes the key exchange policy (pqpolicy)
            if (said := pqpolicy.plan_item(conn, h0['name'], role)):
                say(*said)
        if not same_host and not o.get('routes') and (sh['ssh_host'] or '').startswith('127.77.'):
            say('crit', f'{sh["name"]} is a remote node, reachable only from the controller through its tunnel, so {dh["name"]} '
                        'cannot pull from it: add a route, such as a mesh address')
        if o.get('routes') and same_host:
            say('note', 'source and destination are the same host: the routes are not used')
        if o.get('peer_via') == 'sfnet' and not same_host:
            say(*_peer_via_item(conn, sh, dh))
        if o.get('transport') == 'btrfs':
            say(*package_check(conn, dh, 'btrfs-progs'))
        if o.get('transport'):
            for side, h0, p0 in (('source', sh, src), ('destination', dh, dst)):
                fs = (mount_of(h0, p0) or {}).get('fstype')
                if fs and fs != o['transport']:
                    say('crit', f'the {side} {p0} is on {fs}: a {o["transport"]} stream needs {o["transport"]} on both sides')
            say('note', f'{src} must be the root of its own {"subvolume" if o["transport"] == "btrfs" else "dataset"}: '
                        'only a whole one can be sent, and the run refuses anything else')
        if same_host and s['method'] == 'archive':
            if arch_dst == src or _under(arch_dst, src):
                say('crit', f'archive destination {arch_dst} cannot be the same as {src} or inside it')
        elif same_host and (_under(dst, src) or _under(src, dst)):
            say('crit', 'source and destination overlap: one is inside the other, so rsync would copy into itself')
        for h0, p0 in moved_away:
            if h0 == sh['name'] and _under(src, p0):
                say('warn', f'an earlier move step renames {p0} at cutover; run this step before that cutover')
        sm = mount_of(sh, src)
        size = None
        if s['method'] == 'git':
            repo = conn.all('SELECT bare, branch, head_subject, refs, size_kb FROM git_repos WHERE host_id = :h AND path = :p',
                            {'h': sh['id'], 'p': src})
            if not repo:
                say('warn', f'{src} is not a git repository the last scan of {sh["name"]} found')
            else:
                bare, branch, subject, refs, kb = repo[0]
                size = {'bytes': (kb or 0) * 1024, 'files': refs or 0, 'entries': refs or 0}
                info['src'] = {'mount': sm and sm['target'], 'fstype': sm and sm['fstype'], **size}
                say('ok', f'{"bare " if bare else ""}repository · {branch or "detached"} · {refs or 0} branches and tags · '
                          f'{_fmt(size["bytes"])}' + (f' · last: {subject}' if subject else ''))
            if not dst.endswith('.git'):
                say('note', 'bare archives are usually named <name>.git')
            sm = None
        elif not sm:
            say('warn', f'{src} is not on a scanned mount of {sh["name"]}; size unknown')
        elif sm['state'] != 'indexed':
            say('warn', f'{sm["target"]} on {sh["name"]} was not indexed (skipped); size unknown')
        else:
            if s.get('single_file'):
                row = indexed_file(conn, sm, src)
                if row and (row[2] or row[3]):
                    say('crit', f'{src} must be a regular file')
                size = {'entries': int(bool(row)), 'files': int(bool(row)), 'bytes': (row[0] or 0) if row else 0}
            else:
                size = subtree(conn, sm, src)
            if s.get('only'):                 # just the chosen files, which must be directly in the folder
                rows = conn.all('''SELECT f.filename, f.file_size_bytes FROM file_records f JOIN directories d ON d.dir_id = f.dir_id
                                   WHERE d.mount_id = :m AND d.path = :p AND NOT f.is_directory''', {'m': sm['id'], 'p': src})
                have = {n: b or 0 for n, b in rows if n in set(s['only'])}
                gone = [n for n in s['only'] if n not in have]
                if gone:
                    say('warn', f'not in the index under {src}: {", ".join(gone[:5])}' + (f' and {len(gone) - 5} more' if len(gone) > 5 else ''))
                size = {'entries': len(have), 'files': len(have), 'bytes': sum(have.values())}
            info['src'] = {'mount': sm['target'], 'fstype': sm['fstype'], **size}
            if not size['entries']:
                say('warn', f'{src} is not in the index: it may not exist, or the last scan could not read it')
            else:
                say('ok', f'{size["files"]:,} files, {_fmt(size["bytes"])} to transfer')
            nested = [m['target'] for m in sh['mounts'] if m['target'] != sm['target'] and _under(m['target'], src)
                      and m['state'] != 'gone']
            if nested:
                say('note', 'other filesystems mounted inside the source are left out (one filesystem only): '
                            + ', '.join(nested[:5]) + (' …' if len(nested) > 5 else '') if s['options']['one_fs']
                    else 'mounts inside the source are included: ' + ', '.join(nested[:5]))
            denied = conn.scalar("""SELECT count(*) FROM scan_denied d WHERE d.scan_id = (SELECT max(scan_id) FROM scans
                                    WHERE host_id = :h AND status <> 'running') AND (d.path = :p OR d.path LIKE :like)""",
                                 {'h': sh['id'], 'p': src, 'like': src.rstrip('/') + '/%'})
            if denied:
                say('warn', f'{denied} folder(s) inside the source were unreadable to the scan user; the copy needs root '
                            f'on {sh["name"]}' + ('' if same_host else ' (keep "sudo rsync on the source" on)'))
        dm = mount_of(dh, dst)
        planned = [t for t in _planned_mounts(conn, dh['name']) if _under(dst, t)]
        planned_mp = max(planned, key=len, default=None)
        info['dst'] = {'mount': dm and dm['target'], 'planned_mount': None}
        if planned_mp and (not dm or len(planned_mp) > len(dm['target'])):
            info['dst']['planned_mount'] = planned_mp
            say('warn', f'{planned_mp} is a planned mount that is not mounted yet: set it up first (planner script or '
                        f'storage-setup.sh --setup); the script refuses to write to {dm["target"] if dm else "/"} instead')
        elif dm:
            free = (dm['total'] or 0) - (dm['used'] or 0) if dm['total'] else None
            info['dst'].update(fstype=dm['fstype'], free=free)
            if s['method'] == 'rsnapshot' and dm['fstype'] in ('vfat', 'msdos', 'exfat', 'fuse.exfat', 'cifs', 'smb3'):
                say('crit', f'{dst} is on {dm["fstype"]}, which has no hard links: each rsnapshot snapshot would be a full copy. Use ext4 or xfs there, or a mirror step.')
            elif s['method'] == 'rsnapshot' and same_host and dm['fstype'] == 'btrfs' and mount_of(sh, src) == dm:
                say('note', 'source and destination share one btrfs volume: snapper is instant and takes less room (Deploy > New snapshot job).')
            if dm['target'] == '/' and dst.startswith(('/mnt/', '/media/', '/srv/')):
                say('warn', f'{dst} is on the root filesystem of {dh["name"]}. If a disk should be mounted there, '
                            'mount it first')
            if size and s['method'] != 'rsnapshot':
                key = (dh['name'], dm['target'])
                space.setdefault(key, {'host': dh['name'], 'mount': dm['target'], 'free': free, 'need': 0, 'steps': []})
                need_bytes = max(1, int(size['bytes'] * 0.5)) if s['method'] == 'archive' and size['bytes'] else size['bytes']
                space[key]['need'] += need_bytes
                space[key]['steps'].append(i)
            if sm and same_host and dm['target'] == sm['target'] and s['method'] in ('copy', 'move'):
                if s['method'] == 'move':
                    say('note', 'same filesystem: rsync copies every byte, where a plain mv would be instant')
                elif dm['fstype'] in ('btrfs', 'xfs'):
                    say('note', f'same {dm["fstype"]} filesystem: rsync copies every byte, where '
                                'cp -a --reflink=always would share the data instantly')
            if s['method'] == 'archive':
                info['archive_dst'] = arch_dst
                target_row = indexed_file(conn, dm, arch_dst)
                if target_row:
                    say('warn', f'{arch_dst} already exists in the index; --run refuses to overwrite an existing archive unless removed first')
                say('note', f'lossless {o.get("archive_codec") or "zstd-ultra"} archive -> {arch_dst} (verified round-trip + .sha256)')
            elif s.get('single_file'):
                target = indexed_file(conn, dm, dst)
                if target and (target[2] or target[3]):
                    say('crit', f'{dst} must be a regular file')
            elif size and sm and dm['state'] == 'indexed' and size['files']:
                there = subtree(conn, dm, dst)
                if there['files']:
                    a, b = (None, None) if s.get('only') else (_relset(conn, sm, src, compare_limit), _relset(conn, dm, dst, compare_limit))
                    if a is not None and b is not None:
                        same = a & b
                        say('note', f'{len(same):,} of the files are already at the destination with the same size; '
                                    f'rsync skips those' if same else
                            f'the destination already holds {there["files"]:,} other files; they are kept'
                            + (' (mirror with --delete would remove them)' if s['options']['delete'] else ''))
                        info['already_there'] = len(same)
        else:
            say('crit', f'{dst} is not under any mount of {dh["name"]}')
        if size:
            mbps = LOCAL_MBPS if same_host else min(plan.get('net_mbps') or NET_MBPS, (s['options']['bwlimit'] or 1e12) / 1000)
            wire_factor = 0.45 if (not same_host and ((s['method'] == 'archive' and comp_on == 'source') or o.get('compress') == 'max')) else 0.6 if (not same_host and o.get('compress') == 'zstd') else 1.0
            info['eta_s'] = int((size['bytes'] * wire_factor) / (mbps * 1e6)) + size['files'] // 2000
        if not same_host and o.get('compress'):
            say('note', f'lossless wire compression ({o["compress"]}) compresses data on {sh["name"]} before sending over the network')
        if s['method'] == 'archive':
            codec_lbl = o.get('archive_codec') or 'zstd-ultra'
            if comp_on == 'worker' and wh:
                say('note', f'CPU-offloaded compression via remote agent {wh["name"]} ({info["compress_login"]}): {codec_lbl} + round-trip check run in RAM on {wh["name"]}, sparing {sh["name"]}{"" if same_host else " and " + dh["name"]} CPU')
            elif same_host:
                say('note', f'compresses locally on {dh["name"]} under idle CPU/IO priority (choose Remote compression agent to offload CPU to another host)')
            elif comp_on == 'destination':
                say('note', f'receiver-side compression: {sh["name"]} streams raw tar (zero compression CPU/RAM on {sh["name"]}) and {dh["name"]} runs {codec_lbl}')
            else:
                say('note', f'sender-side compression: {sh["name"]} runs {codec_lbl} before crossing the wire (faster network transfer, zero compression CPU on {dh["name"]})')
        if not same_host:
            login = s['options']['src_login'] or f'{sh["ssh_user"] or "root"}@{peer_address(conn, sh, o) or sh["ssh_host"]}'
            info['src_login'] = login
            say('note', f'runs on {dh["name"]} and pulls from {login} over SSH'
                        + (' (git reads the repository as that user)' if s['method'] == 'git'
                           else f' (raw tar stream from {sh["name"]})' if (s['method'] == 'archive' and comp_on != 'source')
                           else f' (compressed on {sh["name"]} before crossing the wire)' if s['method'] == 'archive'
                           else ' with sudo rsync there' if s['options']['remote_sudo'] else ''))
        from .runtimes.docker import users_of
        for side, h0, p0 in (('source', sh, src), ('destination', dh, dst)):
            users = [u for u in users_of(conn, h0['name'], p0) if u['state'] == 'running']
            if users:
                names = sorted({u['container'] for u in users})
                stacks = sorted({u['stack'] for u in users if u['stack']})
                say('warn' if s['method'] in ('move', 'copy') else 'note',
                    f'{len(names)} running container(s) use the {side}: {", ".join(names[:6])}{" …" if len(names) > 6 else ""}. '
                    + ('Stop them first (' + ', '.join(f'docker compose -p {x} stop' for x in stacks[:3]) + ')' if stacks
                       else 'Stop them first') + ', or files can change while rsync copies' + (' and the cutover breaks them'
                                                                                               if s['method'] == 'move' and side == 'source' else ''))
        if s['method'] == 'move':
            moved_away.append((sh['name'], src))
        out.append({**info, 'items': items})
    for sp in space.values():
        if sp['free'] is None:
            continue
        if sp['need'] > sp['free'] * 0.95:
            for st in out:
                if st['step'] in sp['steps']:
                    st['items'].append({'level': 'crit', 'text': f'{sp["mount"]} on {sp["host"]} has {_fmt(sp["free"])} free; '
                                        f'step(s) {", ".join(map(str, sp["steps"]))} need {_fmt(sp["need"])}'})
        elif sp['need'] > sp['free'] * 0.8:
            for st in out:
                if st['step'] in sp['steps']:
                    st['items'].append({'level': 'warn', 'text': f'{sp["mount"]} on {sp["host"]} will be over 80% full'})
    from .jobs import other_job_items       # deploying the jobs rewrites the confs of the other jobs on their hosts
    for sid, item in (other_job_items(conn, plan, {'steps': out}) if others else ()):
        st = next((x for x in out if x.get('id') == sid), None)
        if st is not None:
            st['items'].append(item)
    levels = [it['level'] for st in out for it in st['items']]
    return {'steps': out, 'space': list(space.values()), 'crit': levels.count('crit'), 'warn': levels.count('warn'),
            'bytes': sum((st.get('src') or {}).get('bytes', 0) for st in out),
            'eta_s': sum(st.get('eta_s', 0) for st in out)}


TOOL_LABEL = {'restic': 'restic', 'borg': 'Borg', 'kopia': 'Kopia'}
RUN_KEY_WARNING = ('Released at each run: the repository key never stays on {host}. The controller starts every backup of this job itself, so '
                   'backups stop while the controller is down or its vault is locked, and start again when it is back. Keep a copy of the key '
                   'somewhere else: without it nobody can read these backups, the controller included.')


def backup_form() -> dict:
    """What the Moves page's backup form offers, from the adapter's tables (backuptools.py), so the page and the check never differ: the
    tools, the backends each reaches, the credential names a backend may set, the compression of each tool, and the reasons a choice is
    greyed. No value of anything."""
    bt = backuptools
    return {'tools': list(bt.TOOLS), 'labels': TOOL_LABEL, 'kinds': list(bt.KINDS), 'backends': {t: list(b) for t, b in bt.BACKENDS.items()},
            'credentials': {f'{t}:{b}': list(v) for (t, b), v in bt.CREDENTIALS.items()}, 'max_credentials': bt.MAX_CREDENTIALS,
            'compression': {t: list(c) for t, c in bt.COMPRESSION.items()}, 'keep': list(bt.KEEP), 'keep_max': bt.KEEP_MAX,
            'prunes': list(bt.PRUNES), 'checks': list(bt.CHECKS), 'schedules': list(SCHEDULES),
            'why': {'borg_backend': bt.BORG_BACKEND, 'kopia_append_only': bt.KOPIA_APPEND_ONLY, 'append_only_kind': bt.APPEND_ONLY_KIND},
            'run_warning': RUN_KEY_WARNING}


def tool_version(conn: Conn, host: str, tool: str) -> tuple[bool, str | None]:
    """(whether the host's last infrastructure reading lists its programs, the version line of this tool there or None). The Toolbox's
    reading prints restic version, borg --version and kopia --version (tbadapters_c.BODY)."""
    from . import readings
    c = ((readings.data(conn, host, 'infra') or {}).get('toolbox') or {}).get('c')
    if not isinstance(c, dict):
        return False, None
    return True, (c.get('versions') or {}).get(tool) or None


def _say_tool(conn: Conn, h: dict, tool: str, o: dict, say, holds: str = '') -> str | None:
    """The check of a backup tool on a host, from its last reading: installed and of a version a backup job runs, or the Toolbox's install
    offered as a fix. The deploy never installs a backup tool by itself (the design's question 5). Gives the version line when it passes."""
    label, fix = TOOL_LABEL[tool], {'toolbox': tool, 'host': h['name']}
    read, line = tool_version(conn, h['name'], tool)
    if not read:
        say('warn', f'The controller has no reading of the programs on {h["name"]}{holds}, so it cannot tell whether {label} is installed: take an '
                    f'infrastructure reading of {h["name"]}, or install {label} from the Toolbox', fix)
        return None
    if not line:
        say('crit', f'{label} is not installed on {h["name"]}{holds}: install it from the Toolbox', fix)
        return None
    why = backuptools.version_refusal(tool, line, o.get('backend'), o['repo_kind'])
    if why:
        say('crit', f'{h["name"]}: {why}', fix)
        return None
    say('ok', f'{line} on {h["name"]}')
    return line


def _check_backup(conn: Conn, hs: dict, plan: dict, s: dict, i: int) -> dict:
    """What the index, the hosts' readings and the vault say about a backup step (design 2026-11-27-backup-tools-design, The step, Check).
    It runs on the host that holds the folder. An item may carry a fix, {toolbox, host}, which the Moves page offers as a button that
    stages the Toolbox's install."""
    from . import deploy, secretstore, vault
    items, info = [], {'step': i, 'id': s['id']}

    def say(level, text, fix=None):
        items.append({'level': level, 'text': text, **({'fix': fix} if fix else {})})

    o, src, tool, kind = s['options'], s['src']['path'], s['options']['tool'], s['options']['repo_kind']
    sh = find_host(hs, s['src']['host'])
    if not sh:
        say('crit', f'source host {s["src"]["host"]} has not been scanned')
        return {**info, 'items': items}
    info.update(runner=sh['name'], same_host=kind != 'host', repository=backup_place(s))
    if tool == 'kopia' and (o.get('bwlimit') or o.get('bwlimit_night')):
        say('crit', 'Kopia has no upload bandwidth-limit flag: clear the bandwidth limit on this step')
    if tool == 'borg' and 0 < int(o.get('check_data') or 0) < 100:
        say('warn', 'Borg checks either metadata only (0%) or 100% of repository data (--verify-data): check_data > 0 reads 100%')
    runner_line = _say_tool(conn, sh, tool, o, say)
    size, sm = None, mount_of(sh, src)
    if not sm:
        say('warn', f'{src} is not on a scanned mount of {sh["name"]}; size unknown')
    elif sm['state'] != 'indexed':
        say('warn', f'{sm["target"]} on {sh["name"]} was not indexed (skipped); size unknown')
    else:
        size = subtree(conn, sm, src)
        info['src'] = {'mount': sm['target'], 'fstype': sm['fstype'], **size}
        if not size['entries']:
            say('warn', f'{src} is not in the index: it may not exist, or the last scan could not read it')
        else:
            say('ok', f'{size["files"]:,} files, {_fmt(size["bytes"])} to back up')
    if sm:
        nested = [m['target'] for m in sh['mounts'] if m['target'] != sm['target'] and _under(m['target'], src)
                  and m['state'] != 'gone']
        if nested:
            say('note', 'other filesystems mounted inside the source are left out (one filesystem only): '
                        + ', '.join(nested[:5]) + (' …' if len(nested) > 5 else '') if o['one_fs']
                else 'mounts inside the source are included: ' + ', '.join(nested[:5]))
    if kind == 'backend':
        say('note', 'an object lock or bucket versioning on the backend protects the repository from a host that was taken over; '
                    'the controller does not set it')
        if o['backend'] == 'rclone':        # restic and Kopia start rclone on the runner for an rclone remote
            say(*package_check(conn, sh, 'rclone'))
    else:
        rh = sh if kind == 'local' else find_host(hs, s['dst']['host'])
        repo = s['dst']['path']
        if not rh:
            say('crit', f'repository host {s["dst"]["host"]} has not been scanned')
        else:
            if kind == 'host':
                info['repository_host'] = rh['name']
                if not deploy.ready(conn, rh['name']):
                    say('crit', f'{rh["name"]} is not set up for deploys: set up deploy access there first, so the job\'s key can be put on it')
                if (said := pqpolicy.plan_item(conn, rh['name'], 'the repository host')):    # the job's ssh to it (pqpolicy)
                    say(*said)
                from .jobs import pinned_key
                if not pinned_key(rh):
                    say('crit', f'the controller holds no pinned SSH host key of {rh["name"]}: scan it, so the job reaches that host and no other')
                if tool == 'borg':
                    line = _say_tool(conn, rh, 'borg', o, say, ', which holds the repository')
                    mine, theirs = (backuptools.parse_version('borg', x or '') for x in (runner_line, line))
                    if mine and theirs and mine[0] != theirs[0]:
                        say('crit', f'Borg {".".join(map(str, mine))} on {sh["name"]} and {".".join(map(str, theirs))} on {rh["name"]}: '
                                    'the repository host runs the same major version', {'toolbox': 'borg', 'host': rh['name']})
                else:
                    say(*package_check(conn, rh, 'rclone'))
                    if o['append_only'] and not backuptools.keeps_all(o):     # the retention job runs restic there
                        _say_tool(conn, rh, tool, o, say, ', which runs the retention')
                if not o.get('routes') and (rh['ssh_host'] or '').startswith('127.77.'):
                    say('crit', f'{rh["name"]} is a remote node, reachable only from the controller through its tunnel, so {sh["name"]} '
                                'cannot reach it: add a route, such as a mesh address')
                if o.get('peer_via') == 'sfnet':
                    say(*_peer_via_item(conn, rh, sh))
            dm = mount_of(rh, repo)
            planned = max((t for t in _planned_mounts(conn, rh['name']) if _under(repo, t)), key=len, default=None)
            info['dst'] = {'mount': dm and dm['target'], 'planned_mount': None}
            if planned and (not dm or len(planned) > len(dm['target'])):
                info['dst']['planned_mount'] = planned
                say('warn', f'{planned} is a planned mount that is not mounted yet: the job waits for it and never writes to '
                            f'{dm["target"] if dm else "/"} instead; set it up first')
            elif dm:
                free = (dm['total'] or 0) - (dm['used'] or 0) if dm['total'] else None
                info['dst'].update(fstype=dm['fstype'], free=free)
                if size and size['bytes'] and free is not None and free < size['bytes'] * 1.2:
                    say('warn', f'{dm["target"]} on {rh["name"]} has {_fmt(free)} free: a first backup of {src} ({_fmt(size["bytes"])}) '
                                'can take about as much, and more while it runs')
                if kind == 'local' and sm and dm['target'] == sm['target']:
                    say('warn', f'{repo} is on {dm["target"]}, the filesystem of {src}: a repository on the source\'s own disk dies with it')
            else:
                say('crit', f'{repo} is not under any mount of {rh["name"]}')
    retain_host = s['dst']['host'] if o['append_only'] and not backuptools.keeps_all(o) else None
    if o['append_only']:
        say('note', f'append-only: {sh["name"]} cannot delete its own backups, so a host that is taken over cannot either; '
                    + (f'retention runs on {retain_host}, which holds the repository key too' if retain_host else 'and this step keeps every snapshot'))
    wanted = ([('the repository key', o['key_secret'])] if o['key_secret'] else []) + [(f'the credential {c["env"]}', c['secret']) for c in o['credentials']]
    if o.get('key_file'):
        say('note', f'the repository key stays in {o["key_file"]}, {sh["name"]}\'s own password file: the controller never reads it, and the '
                    'deploy checks that it is there and that only root can read it')
    if o.get('takeover'):
        from . import backtakeover
        say(*backtakeover.check_line(conn, plan.get('id'), s['id'], sh['name'], o['takeover']))
    for what, name in wanted:
        m = secretstore.meta(conn, name)
        if m is None:
            say('crit', f'vault secret {name}, {what}, is not in the vault: add it under Keys > Secrets')
            continue
        policy = m['policy'] or {}
        if policy.get('steps') and 'backup' not in policy['steps']:
            say('crit', f'vault secret {name} is released only for the steps {", ".join(policy["steps"])}: its policy has to name the step '
                        'backup, or the deploy is refused')
        if policy.get('hosts') and vault.release_name(sh['name']) not in policy['hosts']:
            say('crit', f'vault secret {name} is released only for {", ".join(policy["hosts"])}: its policy has to name {sh["name"]}, '
                        'or the deploy is refused')
        if retain_host and name == o['key_secret'] and policy.get('hosts') and vault.release_name(retain_host) not in policy['hosts']:
            say('crit', f'vault secret {name} is released only for {", ".join(policy["hosts"])}: its policy has to name {retain_host}, '
                        'whose retention job holds the repository key too, or the deploy is refused')
        if o['key_mode'] == 'run' and policy.get('sensitive'):     # the key and every credential are released at each run
            say('crit', f'vault secret {name}, {what}, is marked sensitive: a sensitive secret needs a person\'s step-up at each release, '
                        'and a scheduled run has nobody to give it')
    retention = backuptools.retention_sentence({'keep': o['keep'], 'src': src, 'prune': o['prune']})
    if backuptools.keeps_all(o):
        say('note', retention)
    else:
        say('warn', retention)
        if tool == 'kopia':
            say('note', 'Kopia applies its retention after each snapshot')
    if o['key_mode'] == 'run':
        say('warn', RUN_KEY_WARNING.format(host=sh['name']))
        from . import backupjobs
        per = backupjobs.period(o['schedule'])
        if per < backupjobs.RATE_SECONDS:
            n = len(wanted)
            say('warn', f'"{o["schedule"]}" runs more often than every {backupjobs.RATE_SECONDS // 3600} hours, and each run releases '
                        f'{"the repository key" if n == 1 else f"the repository key and {n - 1} credential(s)"} from the vault, about '
                        f'{86400 // per * n} releases a day, each written into the audit log: the key enclave allows 600 releases an '
                        'hour across every secret, shared with every deploy, so a schedule this often uses that up sooner')
        say('note', 'scheduled runs act as the person who deploys this plan, recorded as schedule:<name>; when that person can no '
                    'longer deploy (account removed, disabled or without deploy.apply), the job stops with an alert rather than run as '
                    'nobody. The controller reads the schedule in UTC')
    if tool == 'borg':
        place = backup_place(s)
        if any(t is not s and t['method'] == 'backup' and t['options']['tool'] == 'borg' and backup_place(t) == place for t in plan['steps']):
            say('warn', f'another Borg step of this plan uses {place}: two Borg jobs on one repository wait for each other and rebuild each '
                        "other's cache. Give each its own repository")
    return {**info, 'items': items}


def _fmt(n) -> str:
    n = float(n or 0)
    for u in ('B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'):
        if n < 1024 or u == 'PiB':
            return f'{n:.0f} {u}' if u == 'B' else f'{n:.1f} {u}'
        n /= 1024


# ── storage ────────────────────────────────────────────────────────────
def _deployed_at(marks: list[dict], plan_id: int, body: dict) -> int | None:
    """When the plan, as it is now, was last deployed as jobs on all its hosts. An edit waits for the next deploy."""
    from . import deploy, jobs
    if not body.get('steps'):
        return None
    try:
        return deploy.finished_at(marks, f'p{plan_id}', jobs.plan_hash(body))
    except ValueError:             # saved under older rules: it can't be the version that was deployed
        return None


def list_plans(conn: Conn) -> list[dict]:
    from . import deploy
    marks, out = deploy.deployed(conn, kind='jobs'), []
    for r in conn.all('SELECT plan_id, name, body_json, updated_at, updated_by FROM move_plans ORDER BY name'):
        body = json.loads(r[2])
        out.append({'id': r[0], 'name': r[1], 'steps': len(body.get('steps') or []), 'updated_at': r[3], 'updated_by': r[4],
                    'methods': sorted({st.get('method') or '' for st in body.get('steps') or []}),
                    'deployed_at': _deployed_at(marks, r[0], body)})
    return out


def get_plan(conn: Conn, plan_id: int) -> dict:
    from . import deploy
    rows = conn.all('SELECT plan_id, body_json, updated_at FROM move_plans WHERE plan_id = :i', {'i': plan_id})
    if not rows:
        raise LookupError(f'no move plan #{plan_id}')
    body = json.loads(rows[0][1])
    return {'id': rows[0][0], **body, 'updated_at': rows[0][2], 'progress': progress(conn, body),
            'deployed_at': _deployed_at(deploy.deployed(conn, kind='jobs'), rows[0][0], body)}


def progress(conn: Conn, plan: dict) -> list[dict]:
    """Per step, what the script reported on its destination host at the last scan: {copied, cutover}, each a text or None.
    The script keeps these under the plan's name, so renaming a plan starts its progress over."""
    marks: dict[str, dict] = {}
    for name, inv in conn.all('SELECT hostname, inventory_json FROM hosts'):
        inv = inv if isinstance(inv, dict) else json.loads(inv or '{}')
        marks[host_slug(name)] = dict(line.split('\t', 1) for line in (inv.get('moves') or '').splitlines() if '\t' in line)
    plan_dir = slug(plan['name'])
    out = []
    for i, s in enumerate(plan['steps']):
        m = marks.get(host_slug(s['dst']['host']), {})
        out.append({'copied': m.get(f'{plan_dir}/{i}.done'), 'cutover': m.get(f'{plan_dir}/{i}.cutover')})
    return out


def copy_plan(conn: Conn, plan_id: int, actor: str) -> int:
    plan = get_plan(conn, plan_id)
    names = {p['name'].lower() for p in list_plans(conn)}
    name = next(n for n in (f'{plan["name"]} (copy{"" if i == 1 else f" {i}"})' for i in range(1, 10000)) if n.lower() not in names)
    return save_plan(conn, {**plan, 'name': name}, actor)


def save_plan(conn: Conn, body: dict, actor: str, plan_id: int | None = None) -> int:
    from . import pqallow
    if plan_id is not None:     # the hosts an earlier version's timers are on, kept before an edit can move them (pqallow.legacy_pin)
        pqallow.legacy_pin(conn)
    return planstore.save(conn, 'move_plans', normalize(body), actor, plan_id,
                          exists='a plan named "{name}" already exists', missing='no move plan #{id}')


def delete_plan(conn: Conn, plan_id: int):
    from . import pqallow
    conn.execute('DELETE FROM move_plans WHERE plan_id = :i', {'i': plan_id})
    # a deleted plan cannot be planned again, so its record would stay for good: its timers are no longer StorageForge's (docs/security.md)
    pqallow.forget(conn, 'moves', plan_id)
    pqallow.legacy_forget(conn, 'moves', plan_id)


def _timer_step(s: dict, sh, dh) -> bool:
    """A step whose --install leaves a timer that reaches another host over SSH (its mirror, rsnapshot or git units)."""
    return s['method'] in ('mirror', 'rsnapshot', 'git') and bool(s['options']['schedule']) and not (sh and dh and sh['id'] == dh['id'])


def timer_hosts(conn: Conn, plan: dict) -> list[str]:
    """The hosts where a run of this plan's script with --install leaves timers that reach another host over SSH: what it installs that
    stays (pqallow.legacy). [] for a plan that cannot be read."""
    try:
        body = normalize(plan)
    except Exception:
        return []
    hs = hosts(conn)
    out = []
    for s in body['steps']:
        sh, dh = find_host(hs, s['src']['host']), find_host(hs, s['dst']['host'])
        name = dh['name'] if dh else s['dst']['host']
        if _timer_step(s, sh, dh) and name not in out:
            out.append(name)
    return out


# ── the script ─────────────────────────────────────────────────────────
@site.stamped
def script(conn: Conn, plan: dict, allows: dict | None = None) -> str:
    """allows: when given, what the timers a run of it with --install leaves allow of classical key exchange, per host its steps name
    ({('moves', plan id, host): destinations}, pqallow): a stored plan's script is handed out, and the caller merges it (pqallow.handed_out)."""
    pid = plan.get('id')         # normalize keeps the body only
    plan = normalize(plan)
    hs, chk = hosts(conn), check(conn, plan)
    q = shlex.quote
    arrays = {k: [] for k in ('S_METHOD', 'S_RUNNER', 'S_SRC_HOST', 'S_SRC', 'S_SRC_LOGIN', 'S_SRC_PORT', 'S_SRC_KEX',
                              'S_COMP_HOST', 'S_COMP_LOGIN', 'S_COMP_PORT', 'S_COMP_KEX', 'S_DST',
                              'S_REMOTE_FILE', 'S_DST_MOUNT', 'S_BYTES', 'S_FILES', 'S_EXCLUDES', 'S_ONLY', 'S_FLAGS', 'S_SCHEDULE', 'S_KEEP', 'S_DESC')}
    summary, timers = [], {}
    for s, c in zip(plan['steps'], chk['steps']):
        sh, dh = find_host(hs, s['src']['host']), find_host(hs, s['dst']['host'])
        o = s['options']
        wh = find_host(hs, o.get('compress_host') or '') if (s['method'] == 'archive' and o.get('compress_on') == 'worker') else None
        dst_mount = (c.get('dst') or {}).get('planned_mount') or (c.get('dst') or {}).get('mount') or '/'
        dst_out = archive_path(s['src']['path'], s['dst']['path'], o.get('archive_codec') or 'zstd-ultra') if s['method'] == 'archive' else s['dst'].get('path', '')
        flags = ' '.join(f for f, on in (('checksum', o['checksum']), ('delete', o['delete']), ('sudo', o['remote_sudo']),
                                          ('onefs', o['one_fs']), ('link', o['link_back']), ('dirsonly', o.get('dirs_only')),
                                          ('keepold', o.get('keep_replaced')), ('singlefile', s.get('single_file'))) if on)
        if o['bwlimit']:
            flags += f' bwlimit={o["bwlimit"]}'
        if o.get('compress'):
            flags += f' compress={o["compress"]}'
        if s['method'] == 'archive':
            flags += f' codec={o.get("archive_codec") or "zstd-ultra"} comp_on={o.get("compress_on") or "source"}'
        src_kex = pqpolicy.host_mode(conn, subject_type='host', subject=sh['name']) if sh else pqpolicy.host_mode(conn, address=s['src']['host'])
        comp_kex = 'strict'
        if o.get('compress_on') == 'worker' and o.get('compress_host'):
            comp_kex = (pqpolicy.host_mode(conn, subject_type='host', subject=wh['name']) if wh
                        else pqpolicy.host_mode(conn, address=o['compress_host']))
        if _timer_step(s, sh, dh):     # a timer keeps it
            d = (pqpolicy.host_decision(conn, subject_type='host', subject=sh['name']) if sh
                 else pqpolicy.host_decision(conn, address=s['src']['host']))
            if d['mode'] == 'prefer':
                timers.setdefault(dh['name'] if dh else s['dst']['host'], []).append(('host', sh['name'], d['until']) if sh
                                                                                      else ('address', s['src']['host'], d['until']))
        vals = {
            'S_METHOD': s['method'], 'S_RUNNER': host_slug(dh['name'] if dh else s['dst']['host']),
            'S_SRC_HOST': host_slug(sh['name'] if sh else s['src']['host']), 'S_SRC': s['src']['path'],
            'S_SRC_LOGIN': c.get('src_login') or o['src_login'] or '', 'S_SRC_PORT': str((sh or {}).get('ssh_port') or 22),
            'S_COMP_HOST': host_slug(wh['name'] if wh else (o.get('compress_host') or '')) if o.get('compress_on') == 'worker' else '',
            'S_COMP_LOGIN': (c.get('compress_login') or o.get('compress_login') or (f'root@{o["compress_host"]}' if o.get('compress_host') else '')) if o.get('compress_on') == 'worker' else '',
            'S_COMP_PORT': str((wh or {}).get('ssh_port') or 22) if o.get('compress_on') == 'worker' else '22',
            # the key exchange of each host a step's ssh reaches, decided now for the host the step names (whatever login reaches it),
            # with when a prefer ends: sf_kex_opt takes it as it is (strict, prefer, prefer@UNTIL)
            'S_SRC_KEX': src_kex,
            'S_COMP_KEX': comp_kex,
            'S_REMOTE_FILE': re.sub(r'([*?\[\\])', r'\\\1', s['src']['path']) if s.get('single_file') else '',
            'S_DST': dst_out, 'S_DST_MOUNT': dst_mount,
            'S_BYTES': str((c.get('src') or {}).get('bytes') or 0), 'S_FILES': str((c.get('src') or {}).get('files') or 0),
            'S_EXCLUDES': '\n'.join(s['excludes']), 'S_ONLY': '\n'.join(only_filters(s.get('only') or [])), 'S_FLAGS': flags.strip(), 'S_SCHEDULE': o['schedule'],
            'S_KEEP': ' '.join(f'{k}={v}' for k, v in o['keep'].items() if v),
            'S_DESC': f'{s["method"]} {s["src"]["host"]}:{s["src"]["path"]} -> {s["dst"]["host"]}:{dst_out}',
        }
        if s['method'] == 'backup':        # listed, never run: the script below skips it
            vals['S_DESC'] = f'backup {s["src"]["host"]}:{s["src"]["path"]} -> {backup_place(s)}'
        for k, v in vals.items():
            arrays[k].append(v)
        size = (c.get('src') or {}).get('bytes')
        summary.append(f'#   {len(summary) + 1}. {vals["S_DESC"]}' + (f'  ({_fmt(size)})' if size else '')
                       + (f'  [{s["note"]}]' if s['note'] else ''))
    problems = [f'#   step {st["step"]}: {it["level"].upper()}: {it["text"]}' for st in chk['steps'] for it in st['items']
                if it['level'] in ('crit', 'warn')]
    decl = '\n'.join(f'{k}=({" ".join(q(v) for v in vs)})' for k, vs in arrays.items())
    if pid and allows is not None:      # what the timers a run of this script installs allow of classical key exchange, as it is written
        for h in {s['dst']['host'] for s in plan['steps']} | set(timers):
            hh = find_host(hs, h)
            allows[('moves', pid, hh['name'] if hh else h)] = timers.get(hh['name'] if hh else h, [])
    return (SCRIPT_HEAD.format(name=one_line(plan['name']), slug=slug(plan['name']),
                               date=now_text(), steps=comments(summary, '#   (no steps)'),
                               problems=comments(problems, '#   none'),
                               total=_fmt(chk['bytes']), eta=_eta(chk['eta_s']))
            + f'PLAN={q(slug(plan["name"]))}\nPLAN_NAME={q(plan["name"])}\n{decl}\n' + pqpolicy.shell_vars(conn) + SCRIPT_BODY)


def _eta(s: int) -> str:
    return f'{s // 3600} h {s % 3600 // 60} min' if s >= 3600 else f'{max(1, s // 60)} min'


SCRIPT_HEAD = r"""#!/usr/bin/env bash
# {slug}.sh — StorageForge move plan "{name}", generated {date}.
#
# Steps ({total} in all, roughly {eta} at the plan's speeds):
{steps}
#
# What StorageForge flagged from the index when this was generated:
{problems}
#
#   ./{slug}.sh                  report: sources, destination mounts, free space, SSH (read-only; also --check)
#   ./{slug}.sh --dry-run        rsync -n: what each step would transfer, nothing written
#   sudo ./{slug}.sh --run       copy (copy, move and mirror steps; resumable, rerun any time)
#   sudo ./{slug}.sh --verify    compare source and destination (add --checksum to read every byte)
#   sudo ./{slug}.sh --cutover   move steps only, after a clean verify: rename the source to
#                                <name>.migrated-<date> and link the old path to the new one (same host)
#   sudo ./{slug}.sh --install   mirror and rsnapshot steps: write systemd timers / rsnapshot configs
#   --step N                     only step N        --host [user@]host   run on that machine instead
#   --forward-agent              with --host: lend that machine your SSH agent (for steps that pull from a third host)
#
# Each step runs on its destination host and pulls from the source (over SSH when it is another host).
# Steps for other hosts are listed and skipped; run the script there, or with --host from here.
# It never deletes: no rsync --delete (except a mirror step you marked so), and cutover renames.
# A destination mount that is not mounted stops the step, so nothing lands on the root filesystem.
set -euo pipefail

"""

SCRIPT_BODY = r"""
N=${#S_METHOD[@]}
MODE=check; ONLY=; HOST=; CHECKSUM=0; ARGS=("$@")
usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; }
while (($#)); do
  case $1 in
    --check|--report) MODE=check ;;
    --dry-run) MODE=dryrun ;; --run) MODE=run ;; --verify) MODE=verify ;;
    --cutover) MODE=cutover ;; --install) MODE=install ;;
    --checksum) CHECKSUM=1 ;;
    --step) ONLY=${2:?--step needs a number}; shift ;;
    --host) HOST=${2:?--host needs [user@]host}; shift ;;
    --forward-agent) FWD_AGENT=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
  shift
done

""" + HELPERS + KEX_SSH_FN + r"""has() { [[ " ${S_FLAGS[$1]} " == *" $2 "* ]]; }
flag_val() { tr ' ' '\n' <<<"${S_FLAGS[$1]}" | sed -n "s/^$2=//p"; }

""" + REMOTE + r"""
ME=$(host_slug "$(uname -n)")
if [[ $MODE =~ ^(run|verify|cutover|install)$ && $EUID -ne 0 ]]; then
  echo "--$MODE needs root (ownership, permissions and every unreadable folder): sudo $0 ${ARGS[*]}" >&2; exit 1
fi
for ((i = 0; i < N; i++)); do
  if [[ ${S_RUNNER[$i]} == "$ME" && ${S_METHOD[$i]} =~ ^(copy|move|mirror|rsnapshot)$ ]]; then
    command -v rsync >/dev/null || { echo "rsync is not installed on $(uname -n)" >&2; exit 1; }
    break
  fi
done
if [[ $MODE != check ]]; then
  exec 9>"/run/lock/sf-move-$PLAN.lock" 2>/dev/null || { mkdir -p /var/lib/storageforge/locks; exec 9>"/var/lib/storageforge/locks/sf-move-$PLAN.lock"; }
  flock -n 9 || { echo "another run of $PLAN_NAME is in progress on this machine" >&2; exit 1; }
fi
if [[ $MODE =~ ^(run|cutover|install)$ ]]; then
  LOG_DIR=/var/log/storageforge; mkdir -p "$LOG_DIR"
  LOG="$LOG_DIR/move-$PLAN-$(date +%Y%m%d-%H%M%S).log"
  exec > >(tee -a "$LOG") 2>&1
  echo "log: $LOG"
fi
STATE=/var/lib/storageforge/moves/$PLAN

src_is_local() { [[ ${S_SRC_HOST[$1]} == "$ME" ]]; }
src_spec() {
  if has "$1" singlefile; then
    if src_is_local "$1"; then printf '%s' "${S_SRC[$1]}"; else printf '%s:%s' "${S_SRC_LOGIN[$1]}" "${S_REMOTE_FILE[$1]}"; fi
    return
  fi
  if src_is_local "$1"; then printf '%s/' "${S_SRC[$1]%/}"; else printf '%s:%s/' "${S_SRC_LOGIN[$1]}" "${S_SRC[$1]%/}"; fi; }
# Every ssh here takes the key exchange the policy allows for its destination, as StorageForge decided it for each step's hosts when it
# wrote this script (S_SRC_KEX, S_COMP_KEX; a prefer ends at its until): none, and ssh never starts
kex_src() { sf_kex_opt "${S_SRC_KEX[$1]:-strict}"; }
# what an installed timer starts in place of ssh, and the file with its mode, which each install writes again (sf_kex_ssh_install)
KEX_SSH=""" + KEX_SSH_PATH + r""" KEX_DIR=/etc/storageforge/kex
timer_ssh() { # step unit -> installs the wrapper and the mode file of the unit; prints the wrapper and the file, for a unit to start
  sf_kex_ssh_install || { conflict "could not write $KEX_SSH"; return 1; }
  sf_kex_mode_file "$KEX_DIR/$2" "${S_SRC_KEX[$1]:-strict}" || { conflict "could not write $KEX_DIR/$2"; return 1; }
  printf "%s %s" "$KEX_SSH" "$KEX_DIR/$2"
}
ssh_src() { local i=$1 kex; shift; kex=$(kex_src "$i") || return 255; ssh "$kex" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -p "${S_SRC_PORT[$i]}" "${S_SRC_LOGIN[$i]}" "$@"; }
ssh_comp() { local i=$1 kex; shift; kex=$(sf_kex_opt "${S_COMP_KEX[$i]:-strict}") || return 255; ssh "$kex" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -p "${S_COMP_PORT[$i]}" "${S_COMP_LOGIN[$i]}" "$@"; }
""" + COMPRESS_KIT + r"""rsync_args() { # step [extra...] -> RS array
  local i=$1; shift
  RS=(rsync -aHAXS '--filter=-x_system.*' --filter=-x_security.selinux --numeric-ids --protect-args --partial --partial-dir=.rsync-partial --human-readable)
  has "$i" onefs && RS+=(-x)
  { has "$i" checksum || ((CHECKSUM)); } && RS+=(-c)
  has "$i" delete && RS+=(--delete-after)
  local bw; bw=$(flag_val "$i" bwlimit); [[ -n $bw ]] && RS+=(--bwlimit="$bw")
  rsync_compress_flags "$(flag_val "$i" compress)"
  if ! src_is_local "$i"; then
    local kex; kex=$(kex_src "$i") || { RS=(false); return 1; }      # what runs RS then fails, and says why above
    # a timer's rsync starts the wrapper, which works the key exchange out at each run (a prefer ends at its until)
    if [[ -n ${TIMER_UNIT:-} ]]; then kex=$(timer_ssh "$i" "$TIMER_UNIT") || { RS=(false); return 1; }; RS+=(-e "$kex -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -p ${S_SRC_PORT[$i]}")
    else RS+=(-e "ssh $kex -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -p ${S_SRC_PORT[$i]}"); fi
    has "$i" sudo && RS+=(--rsync-path="sudo -n rsync")
  fi
  local x; while IFS= read -r x; do [[ -n $x ]] && RS+=(--exclude="$x"); done <<<"${S_EXCLUDES[$i]}"
  while IFS= read -r x; do [[ -n $x ]] && RS+=("$x"); done <<<"${S_ONLY[$i]}"
  has "$i" dirsonly && RS+=('--include=*/' '--exclude=*')
  if has "$i" keepold; then   # a timer works the date out when it runs (install_step), not on the day it was installed
    RS+=(--backup); ((${TIMER_BUILD:-0})) || RS+=("--suffix=.sf-replaced-$(date +%Y%m%d)")
  fi
  local target="${S_DST[$i]%/}/"
  if has "$i" singlefile; then
    target=${S_DST[$i]}
    RS+=(--no-recursive --no-dirs --no-links --no-devices --no-specials)
  fi
  RS+=("$@" -- "$(src_spec "$i")" "$target")
}
avail() { local p=$1; while [[ ! -e $p && $p != / ]]; do p=$(dirname "$p"); done; df -B1 --output=avail "$p" | tail -1 | tr -d ' '; }
dst_guard() { # step -> 0 if the destination mount is really there
  if has "$1" singlefile && { [[ -L ${S_DST[$1]} ]] || { [[ -e ${S_DST[$1]} ]] && [[ ! -f ${S_DST[$1]} ]]; }; }; then
    conflict "destination ${S_DST[$1]} is not a regular file"; return 1
  fi
  local m=${S_DST_MOUNT[$1]}
  if [[ $m != / ]] && ! mountpoint -q "$m"; then
    conflict "$m is not mounted: the copy would land on the root filesystem. Mount it first."; return 1
  fi
}

git_url() { if src_is_local "$1"; then printf '%s' "${S_SRC[$1]}"; else printf 'ssh://%s:%s%s' "${S_SRC_LOGIN[$1]}" "${S_SRC_PORT[$1]}" "${S_SRC[$1]}"; fi; }
git_ssh() { # step [unit] -> GIT_SSH_COMMAND for that step's source, with the key exchange the policy allows for it. For a timer's unit:
  # the wrapper, which works it out at each run
  local kex; kex=$(kex_src "$1") || return 1
  if [[ -n ${2:-} ]]; then kex=$(timer_ssh "$1" "$2") || return 1; export GIT_SSH_COMMAND="$kex -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new"
  else export GIT_SSH_COMMAND="ssh $kex -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new"; fi
}
# The source repo belongs to another user and git refuses "dubious ownership" even for root. A -c option does not
# reach the upload-pack git spawns for local clones, but a global config file does.
GIT_SAFE=/etc/storageforge/git-safe.conf
if [[ $EUID -eq 0 ]]; then mkdir -p /etc/storageforge; [[ -e $GIT_SAFE ]] || printf '[safe]\n\tdirectory = *\n' >"$GIT_SAFE"
else GIT_SAFE=$(mktemp); printf '[safe]\n\tdirectory = *\n' >"$GIT_SAFE"; trap 'rm -f "$GIT_SAFE"' EXIT; fi
export GIT_CONFIG_GLOBAL=$GIT_SAFE
GIT=(git)
git_refs() { sort | awk '$2 != "HEAD" && $2 !~ /\^\{\}$/' ; }   # peeled tag lines (^{}) only ls-remote prints
git_step() { # step mode
  local i=$1 url refs; url=$(git_url "$i")
  command -v git >/dev/null || { conflict "git is not installed on $(uname -n)"; return 1; }
  src_is_local "$i" || git_ssh "$i" || { conflict "no post-quantum SSH key exchange to ${S_SRC_LOGIN[$i]}"; return 1; }
  case $2 in
    check)
      if refs=$("${GIT[@]}" ls-remote "$url" 2>/dev/null); then ok "source repository $url ($(grep -c . <<<"$refs") refs)"
      else conflict "cannot read the repository at $url (path, SSH key, or permissions)"; fi
      if [[ -d ${S_DST[$i]} ]]; then info "archive exists: --run fetches what is new"; else info "archive will be created by --run"; fi ;;
    dryrun)
      if [[ -d ${S_DST[$i]} ]]; then "${GIT[@]}" -C "${S_DST[$i]}" fetch --dry-run --prune origin 2>&1 | sed 's/^/            /' || true
      else info "would run: git clone --mirror $url ${S_DST[$i]}"; fi ;;
    run)
      if [[ -d ${S_DST[$i]} ]]; then doing "git remote update --prune in ${S_DST[$i]}"; "${GIT[@]}" -C "${S_DST[$i]}" remote update --prune || { conflict "git failed: the archive was not updated"; return 1; }
      else mkdir -p "$(dirname "${S_DST[$i]}")"; doing "git clone --mirror $url ${S_DST[$i]}"; "${GIT[@]}" clone --mirror "$url" "${S_DST[$i]}" || { conflict "git failed: no archive was made"; return 1; }; fi
      mkdir -p "$STATE"; date '+%F %T' >"$STATE/$i.done"; ok "archive up to date" ;;
    verify)
      local a b
      a=$("${GIT[@]}" ls-remote "$url" | git_refs) && [[ -n $a ]] || { conflict "cannot read the source repository $url"; return 1; }
      b=$("${GIT[@]}" -C "${S_DST[$i]}" show-ref | awk '{print $1 "\t" $2}' | git_refs) && [[ -n $b ]] || { conflict "no archive at ${S_DST[$i]} yet: --run creates it"; return 1; }
      if [[ $a == "$b" ]]; then ok "archive has every branch and tag at the same commit"; return 0; fi
      conflict "archive differs from the source:"; diff <(echo "$a") <(echo "$b") | grep '^[<>]' | head -10 | sed 's/^/            /'; return 1 ;;
  esac
}
archive_verify_file() { # file codec
  local f=$1 codec=$2
  if [[ $codec == xz-extreme ]]; then ( set -o pipefail; sf_idle xz -dc -- "$f" | tar -tf - >/dev/null )
  else ( set -o pipefail; ( sf_idle zstd -dc --long=31 -- "$f" ) | tar -tf - >/dev/null ); fi
}
archive_tar_local() { # step -> streams raw tar of S_SRC[step] on stdout under idle IO/CPU priority
  local i=$1 src parent base x ex=()
  src=$(realpath -m -- "${S_SRC[$i]}")
  parent=$(dirname -- "$src"); base=$(basename -- "$src")
  has "$i" onefs && ex+=(--one-file-system)
  while IFS= read -r x; do [[ -n $x ]] && ex+=(--exclude="$x"); done <<<"${S_EXCLUDES[$i]}"
  sf_idle tar -C "$parent" --numeric-owner --sparse ${ex[@]+"${ex[@]}"} -cf - -- "$base"
}
archive_tar_remote_cmd() { # step -> remote tar command string
  local i=$1 sudo_prefix="" parent base qparent qbase x qex=""
  has "$i" sudo && sudo_prefix="sudo -n "
  parent=$(dirname -- "${S_SRC[$i]}"); base=$(basename -- "${S_SRC[$i]}")
  qparent=$(printf %q "$parent"); qbase=$(printf %q "$base")
  has "$i" onefs && qex+=" --one-file-system"
  while IFS= read -r x; do [[ -n $x ]] && qex+=" --exclude=$(printf %q "$x")"; done <<<"${S_EXCLUDES[$i]}"
  printf '%s' "nice -n 19 ${sudo_prefix}tar -C $qparent --numeric-owner --sparse$qex -cf - -- $qbase"
}
archive_tar_remote() { # step -> streams raw tar from S_SRC_LOGIN[step] over SSH
  local i=$1
  ssh_src "$i" "$(archive_tar_remote_cmd "$i")"
}
archive_stream_remote_compressed() { # step codec -> runs tar + verified compression on S_SRC_LOGIN[step]
  local i=$1 codec=$2
  ssh_src "$i" "set -o pipefail; $(archive_tar_remote_cmd "$i") | ( $(sf_remote_compress_cmd "$codec") )"
}
archive_step() { # step mode
  local i=$1 mode=$2 codec comp_on worker_remote=0 tool dst part sum rc=0 after_sz where_lbl
  codec=$(flag_val "$i" codec); codec=${codec:-zstd-ultra}
  comp_on=$(flag_val "$i" comp_on); comp_on=${comp_on:-source}
  [[ $comp_on == worker && -n ${S_COMP_HOST[$i]} && ${S_COMP_HOST[$i]} != "$ME" ]] && worker_remote=1
  dst=${S_DST[$i]}
  tool=zstd; [[ $codec == xz-extreme ]] && tool=xz
  if ((worker_remote)); then where_lbl="remote compression agent ${S_COMP_LOGIN[$i]}"
  elif [[ $comp_on == source ]] && ! src_is_local "$i"; then where_lbl="sender ${S_SRC_LOGIN[$i]}"
  else where_lbl="this host ($(uname -n))"; fi
  case $mode in
    check)
      if src_is_local "$i"; then
        command -v tar >/dev/null || conflict "tar is not installed on $(uname -n)"
        [[ -e ${S_SRC[$i]} ]] && ok "source ${S_SRC[$i]}" || conflict "source ${S_SRC[$i]} does not exist"
      else
        local src_need="command -v tar >/dev/null"
        [[ $comp_on == source && $worker_remote -eq 0 ]] && src_need+=" && command -v $tool >/dev/null"
        if ssh_src "$i" "$src_need && test -e $(printf %q "${S_SRC[$i]}")" 2>/dev/null; then
          ok "source ${S_SRC_LOGIN[$i]}:${S_SRC[$i]} (SSH works)"
        else conflict "cannot reach ${S_SRC_LOGIN[$i]}:${S_SRC[$i]} or required tools are missing there"; fi
      fi
      if ((worker_remote)); then
        if ssh_comp "$i" "command -v tar >/dev/null && command -v $tool >/dev/null" 2>/dev/null; then
          ok "remote compression agent ${S_COMP_LOGIN[$i]} ($tool installed, SSH works)"
        else conflict "cannot reach remote compression agent ${S_COMP_LOGIN[$i]} or $tool/tar is missing there"; fi
      elif [[ $comp_on == destination ]] || src_is_local "$i"; then
        command -v tar >/dev/null && command -v "$tool" >/dev/null && ok "compressor $tool on $(uname -n)" || conflict "tar and $tool must be installed on $(uname -n)"
      fi
      dst_guard "$i" && ok "destination mount ${S_DST_MOUNT[$i]}"
      [[ -e $dst ]] && info "archive $dst already exists" || info "archive $dst will be created ($codec on $where_lbl)" ;;
    dryrun)
      dst_guard "$i" || return 1
      info "would compress ${S_SRC[$i]} ($codec on $where_lbl, lossless) -> $dst (+ $dst.sha256)" ;;
    run)
      dst_guard "$i" || return 1
      [[ -e $dst || -L $dst ]] && { conflict "$dst already exists: refusing to overwrite an existing archive"; return 1; }
      mkdir -p -- "$(dirname -- "$dst")" || return 1
      part="$dst.sf-part.$$"
      rm -f -- "$part" "$part.sha"
      doing "compress ${S_SRC[$i]} ($codec on $where_lbl) -> $dst"
      if ((worker_remote)); then
        ( set -o pipefail
          { if src_is_local "$i"; then archive_tar_local "$i"; else archive_tar_remote "$i"; fi; } \
            | ssh_comp "$i" "$(sf_remote_compress_cmd "$codec")" \
            | tee "$part" | sha256sum | awk '{print $1}' >"$part.sha" ) || rc=$?
      elif [[ $comp_on == source ]] && ! src_is_local "$i"; then
        ( set -o pipefail
          archive_stream_remote_compressed "$i" "$codec" \
            | tee "$part" | sha256sum | awk '{print $1}' >"$part.sha" ) || rc=$?
      else
        command -v tar >/dev/null && command -v "$tool" >/dev/null || { conflict "tar and $tool must be installed on $(uname -n)"; return 1; }
        ( set -o pipefail
          { if src_is_local "$i"; then archive_tar_local "$i"; else archive_tar_remote "$i"; fi; } \
            | bash -c "$(sf_remote_compress_cmd "$codec")" \
            | tee "$part" | sha256sum | awk '{print $1}' >"$part.sha" ) || rc=$?
      fi
      sum=$(cat "$part.sha" 2>/dev/null || true)
      rm -f -- "$part.sha"
      if ((rc != 0)) || [[ ! -s $part || -z $sum ]]; then
        rm -f -- "$part"; conflict "archive stream failed (exit $rc)"; return 1
      fi
      mv -n -- "$part" "$dst" || { rm -f -- "$part"; conflict "could not finalize $dst"; return 1; }
      printf '%s  %s\n' "$sum" "$(basename -- "$dst")" >"$dst.sha256"
      after_sz=$(stat -c %s -- "$dst" 2>/dev/null || echo 0)
      mkdir -p "$STATE"; date '+%F %T' >"$STATE/$i.done"
      ok "archived -> $dst ($(human "$after_sz"), verified on $where_lbl + sha256)" ;;
    verify)
      dst_guard "$i" || return 1
      [[ -f $dst && ! -L $dst ]] || { conflict "no archive at $dst yet: --run creates it"; return 1; }
      if [[ -f "$dst.sha256" ]]; then
        local want got
        want=$(awk '{print $1; exit}' "$dst.sha256")
        got=$(sha256sum <"$dst" | awk '{print $1}')
        [[ -z $want || $want == "$got" ]] || { conflict "checksum mismatch on $dst"; return 1; }
      fi
      if command -v "$tool" >/dev/null && command -v tar >/dev/null; then
        archive_verify_file "$dst" "$codec" || { conflict "$dst failed lossless decompression check"; return 1; }
      elif ((worker_remote)); then
        ssh_comp "$i" "set -o pipefail; $tool -dc | tar -tf - >/dev/null" <"$dst" || { conflict "$dst failed remote decompression check on ${S_COMP_LOGIN[$i]}"; return 1; }
      elif [[ $comp_on == source ]] && ! src_is_local "$i"; then
        ssh_src "$i" "set -o pipefail; $tool -dc | tar -tf - >/dev/null" <"$dst" || { conflict "$dst failed remote decompression check on ${S_SRC_LOGIN[$i]}"; return 1; }
      else
        conflict "$tool is not installed to verify $dst decompression"; return 1
      fi
      ok "archive $dst verified (lossless decompression + sha256)" ;;
  esac
}
check_step() {
  local i=$1
  if [[ ${S_METHOD[$i]} == git ]]; then git_step "$i" check; dst_guard "$i" && ok "destination mount ${S_DST_MOUNT[$i]}"; return 0; fi
  if [[ ${S_METHOD[$i]} == archive ]]; then archive_step "$i" check; return 0; fi
  local kind=-d; has "$i" singlefile && kind=-f
  if src_is_local "$i"; then
    if test "$kind" "${S_SRC[$i]}"; then ok "source ${S_SRC[$i]}"; else conflict "source ${S_SRC[$i]} does not exist"; fi
  else
    if ssh_src "$i" test "$kind" "$(printf %q "${S_SRC[$i]}")" 2>/dev/null; then ok "source ${S_SRC_LOGIN[$i]}:${S_SRC[$i]} (SSH works)"
    else conflict "cannot reach ${S_SRC_LOGIN[$i]}:${S_SRC[$i]} with a key over SSH (BatchMode). As root here: ssh-copy-id ${S_SRC_LOGIN[$i]}, or run with --host --forward-agent from a machine whose agent has the key"; fi
    if has "$i" sudo; then
      # only rsync's sending (read-only) side is needed on the source, so sudoers can allow just that
      if ssh_src "$i" sudo -n -l rsync --server --sender -logDtpre.iLsfxCIvu . / >/dev/null 2>&1; then ok "sudo rsync (sending side) is allowed on the source"
      else conflict "sudo on ${S_SRC_LOGIN[$i]} needs a password for rsync. Allow read-only rsync there with: echo '${S_SRC_LOGIN[$i]%@*} ALL=(root) NOPASSWD: /usr/bin/rsync --server --sender *' | sudo tee /etc/sudoers.d/storageforge-rsync && sudo chmod 440 /etc/sudoers.d/storageforge-rsync; or turn off sudo for this step"; fi
    fi
  fi
  if dst_guard "$i"; then ok "destination mount ${S_DST_MOUNT[$i]}"; fi
  if [[ ${S_METHOD[$i]} != rsnapshot && ${S_BYTES[$i]} -gt 0 ]]; then
    local free; free=$(avail "${S_DST[$i]}")
    if ((free > S_BYTES[i])); then ok "space: $(human "${S_BYTES[$i]}") needed, $(human "$free") free"
    else conflict "space: $(human "${S_BYTES[$i]}") needed, only $(human "$free") free on $(df --output=target "$(dirname "${S_DST[$i]}")" 2>/dev/null | tail -1)"; fi
  fi
  if [[ -d ${S_DST[$i]} ]] && [[ -n $(ls -A "${S_DST[$i]}" 2>/dev/null) ]]; then info "destination already has data; rsync adds and updates, never removes$(has "$i" delete && echo ' (except: mirror --delete)')"; fi
  [[ -e $STATE/$i.done ]] && info "last copied: $(cat "$STATE/$i.done")"
  [[ -e $STATE/$i.cutover ]] && info "cut over: $(cat "$STATE/$i.cutover")"
  return 0
}
# The loop below calls these with || true, and bash ignores set -e inside such a call: each failure has to be caught here.
run_step() {
  local i=$1 rc=0
  dst_guard "$i" || return 1
  [[ ${S_METHOD[$i]} == git ]] && { git_step "$i" run; return; }
  [[ ${S_METHOD[$i]} == archive ]] && { archive_step "$i" run; return; }
  if has "$i" singlefile; then mkdir -p "$(dirname -- "${S_DST[$i]}")" || return 1
  else mkdir -p "${S_DST[$i]}" || return 1; fi
  rsync_args "$i" --info=progress2,stats2
  doing "${RS[*]}"
  "${RS[@]}" || rc=$?
  ((rc == 0 || rc == 24)) || { conflict "rsync failed (exit $rc): this step is not copied"; return 1; }     # 24: files vanished while copying
  mkdir -p "$STATE"; date '+%F %T' >"$STATE/$i.done"
  ok "copied"
}
dryrun_step() {
  local i=$1
  dst_guard "$i" || return 1
  [[ ${S_METHOD[$i]} == git ]] && { git_step "$i" dryrun; return; }
  [[ ${S_METHOD[$i]} == archive ]] && { archive_step "$i" dryrun; return; }
  rsync_args "$i" -n --stats
  "${RS[@]}" | grep -E '^(Number of (created|regular) files|Number of regular files transferred|Total file size|Total transferred file size)' | sed 's/^/            /' \
    || conflict "rsync could not list what this step would transfer"
}
verify_step() { # -> 0 if destination matches source
  local i=$1 out n rc=0
  dst_guard "$i" || return 1
  [[ ${S_METHOD[$i]} == git ]] && { git_step "$i" verify; return; }
  [[ ${S_METHOD[$i]} == archive ]] && { archive_step "$i" verify; return; }
  rsync_args "$i" -n -i
  # rsync's errors go to stderr: a run that failed (host down, source gone) lists no differences, and cutover
  # trusts this check, so only a clean exit counts
  out=$("${RS[@]}") || rc=$?
  if ((rc)); then conflict "rsync could not compare the folders (exit $rc): not a match"; return 1; fi
  out=$(grep -v '^\.d' <<<"$out" | grep -v '^cd' || true)
  n=$(grep -c . <<<"$out" || true)
  if ((n == 0)); then ok "destination matches the source$( { has "$i" checksum || ((CHECKSUM)); } && echo ' (checksums)')"; return 0; fi
  conflict "$n difference(s); first ones:"; head -10 <<<"$out" | sed 's/^/            /'; return 1
}
cutover_step() {
  local i=$1 when; when=$(date +%Y%m%d)
  [[ ${S_METHOD[$i]} == move ]] || { info "not a move step"; return 0; }
  [[ -e $STATE/$i.cutover ]] && { ok "already cut over: $(cat "$STATE/$i.cutover")"; return 0; }
  verify_step "$i" || { conflict "not cutting over until --verify is clean"; return 1; }
  local src=${S_SRC[$i]%/} old="${S_SRC[$i]%/}.migrated-$when"
  if src_is_local "$i"; then
    [[ -e $old ]] && { conflict "$old already exists"; return 1; }
    doing "mv $src $old"; mv -- "$src" "$old" || { conflict "could not rename $src: not cut over"; return 1; }
    if has "$i" link; then doing "ln -s ${S_DST[$i]%/} $src"; ln -s -- "${S_DST[$i]%/}" "$src" || conflict "renamed, but could not link $src to ${S_DST[$i]%/}"; fi
  else
    doing "on ${S_SRC_LOGIN[$i]}: mv $src $old"
    ssh_src "$i" sudo -n mv -- "$(printf %q "$src")" "$(printf %q "$old")" || { conflict "could not rename $src on the source: not cut over"; return 1; }
    info "nothing links the old path on the source host to this one; repoint its users (NFS export, mounts) by hand"
  fi
  mkdir -p "$STATE"; echo "$(date '+%F %T') · source kept as $old" >"$STATE/$i.cutover"
  ok "cut over; delete $old yourself once you are sure"
}
unit_name() { echo "sf-move-$PLAN-$1"; }
sd_words() { # args -> one systemd ExecStart line (its own quoting: "…", \\ \" escapes, %% and $$ for literals)
  local a out=; for a; do a=${a//\\/\\\\}; a=${a//\"/\\\"}; a=${a//%/%%}; a=${a//\$/\$\$}; out+=" \"$a\""; done; echo "${out# }"
}
root_key_ok() { # step -> timers run as root without your agent: root here needs its own key on the source
  src_is_local "$1" && return 0
  local kex; kex=$(kex_src "$1") || { conflict "no post-quantum SSH key exchange to ${S_SRC_LOGIN[$1]}"; return 1; }
  if env -u SSH_AUTH_SOCK ssh "$kex" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -p "${S_SRC_PORT[$1]}" "${S_SRC_LOGIN[$1]}" true 2>/dev/null; then
    ok "root on $(uname -n) can reach ${S_SRC_LOGIN[$1]} with its own key"; return 0; fi
  conflict "timers run as root without your SSH agent, and root here has no key for ${S_SRC_LOGIN[$1]}: sudo ssh-keygen -t ed25519 (if root has none), then sudo ssh-copy-id ${S_SRC_LOGIN[$1]}"
  return 1
}
SUDO_RSYNC=/usr/local/bin/sf-sudo-rsync   # rsnapshot cannot pass "sudo -n rsync" as one --rsync-path
ensure_sudo_rsync() { # step -> the wrapper exists on the source (only creates)
  if ssh_src "$1" test -x "$SUDO_RSYNC"; then ok "$SUDO_RSYNC on the source"; return 0; fi
  doing "create $SUDO_RSYNC on ${S_SRC_LOGIN[$1]}"
  printf '#!/bin/sh\nexec sudo -n rsync "$@"\n' | ssh_src "$1" "sudo -n tee $SUDO_RSYNC >/dev/null && sudo -n chmod 755 $SUDO_RSYNC" \
    || { conflict "could not create $SUDO_RSYNC on the source (sudo needs a password?)"; return 1; }
}
# Each unit and rsnapshot conf this script writes starts with a line that says StorageForge wrote it, with the SHA-256 of the rest: a later
# --install replaces it while it is unchanged, so what it runs (its ssh, its key exchange) is the new script's. One written by an earlier
# version, before that line, is recognised by holding only lines this script writes there; one written or changed by hand is left alone.
REPLACED=()
sf_mark() { # content -> the content with the line that says StorageForge wrote it first
  local sum; sum=$(printf '%s\n' "$1" | sha256sum); sum=${sum%% *}
  printf '# Written by StorageForge (move plan %s): its next --install replaces it while it is unchanged. sha256=%s\n%s' "$PLAN" "$sum" "$1"
}
own_file() { # file -> 0 when this script, or an earlier version of it, wrote it and nobody changed it since
  local f=$1 first='' sum
  IFS= read -r first <"$f" || true
  if [[ $first == '# Written by StorageForge (move plan '*' sha256='* ]]; then
    sum=$(tail -n +2 -- "$f" | sha256sum); [[ ${first##*sha256=} == "${sum%% *}" ]]; return
  fi
  case $f in
    *.conf) grep -qxF "lockfile"$'\t'"/run/$(basename "$f" .conf).pid" "$f" \
              && ! grep -qvE $'^(config_version|snapshot_root|no_create_root|cmd_rsync|cmd_ssh|ssh_args|rsync_short_args|rsync_long_args|lockfile|retain|exclude|backup)\t' "$f" ;;
    *.service|*.timer) [[ $first == '[Unit]' ]] && grep -qE '^Description=StorageForge (mirror|rsnapshot|git archive)' < <(sed -n 2p "$f") \
              && ! grep -qvE '^(\[(Unit|Service|Timer|Install)\]|Description=StorageForge .*|After=network-online\.target|Wants=network-online\.target|RequiresMountsFor=.*|Type=oneshot|Nice=10|IOSchedulingClass=idle|ExecStartPre=.*|ExecStart=.*|Environment=.*|OnCalendar=.*|Persistent=true|RandomizedDelaySec=10min|WantedBy=timers\.target|)$' "$f" ;;
    *) return 1 ;;
  esac
}
write_new() { # file content -> creates it; replaces one StorageForge wrote (own_file); reports a conflict for any other with other content
  local body; body=$(sf_mark "$2")
  if [[ -e $1 ]]; then
    if [[ $(cat "$1") == "$body" ]]; then ok "$1"
    elif own_file "$1"; then doing "replace $1 (StorageForge wrote it)"; printf '%s\n' "$body" >"$1" && REPLACED+=("$1")
    else conflict "$1 exists with different content, not as StorageForge wrote it; not touched: move it aside and run --install again to get StorageForge's (with the key exchange the policy allows), or keep yours and acknowledge this host in the crypto inventory once you have checked what its ssh uses"; fi
  else doing "write $1"; printf '%s\n' "$body" >"$1"; fi
}
restart_replaced() { # the timers write_new replaced: the reload read them, a restart arms what they say now
  local f; for f in "${REPLACED[@]}"; do
    [[ $f == *.timer ]] || continue
    if systemctl restart "$(basename "$f")"; then ok "restarted $(basename "$f")"; else conflict "could not restart $(basename "$f")"; fi
  done
  REPLACED=()
}
install_step() {
  local i=$1 u; u=$(unit_name "$i")
  if [[ ${S_METHOD[$i]} =~ ^(mirror|rsnapshot|git)$ ]] && ! command -v systemctl >/dev/null; then
    conflict "no systemd on $(uname -n): schedule it with cron instead"; return 1; fi
  case ${S_METHOD[$i]} in
    mirror)
      root_key_ok "$i" || return 1
      TIMER_BUILD=1 TIMER_UNIT=$u rsync_args "$i" --info=stats2
      local fileguard= execline; execline=$(sd_words "${RS[@]}")
      has "$i" keepold && execline=$(sd_words /bin/bash -c 'exec "$0" "--suffix=.sf-replaced-$(date +%Y%m%d)" "$@"' "${RS[@]}")
      if has "$i" singlefile; then
        fileguard="ExecStartPre=$(sd_words /bin/bash -c '[[ ! -L $1 && ( ! -e $1 || -f $1 ) ]]' -- "${S_DST[$i]}")"
      fi
      write_new "/etc/systemd/system/$u.service" "[Unit]
Description=StorageForge mirror: ${S_DESC[$i]}
After=network-online.target
Wants=network-online.target
RequiresMountsFor=${S_DST_MOUNT[$i]}

[Service]
Type=oneshot
Nice=10
IOSchedulingClass=idle
$fileguard
ExecStart=$execline"
      write_new "/etc/systemd/system/$u.timer" "[Unit]
Description=StorageForge mirror timer: ${S_DESC[$i]}

[Timer]
OnCalendar=${S_SCHEDULE[$i]}
Persistent=true
RandomizedDelaySec=10min

[Install]
WantedBy=timers.target"
      reload_systemd || return 0
      if systemctl enable --now "$u.timer"; then ok "timer $u.timer (${S_SCHEDULE[$i]})"; else conflict "could not enable $u.timer"; fi
      restart_replaced ;;
    rsnapshot)
      command -v rsnapshot >/dev/null || { conflict "rsnapshot is not installed"; return 1; }
      root_key_ok "$i" || return 1
      mkdir -p /etc/rsnapshot.d "${S_DST[$i]}"
      local conf=/etc/rsnapshot.d/$u.conf src lv cnt rsargs="--numeric-ids --protect-args --filter=-x_system.* --filter=-x_security.selinux"
      src=$(src_spec "$i")
      has "$i" onefs && rsargs+=" --one-file-system"
      if ! src_is_local "$i" && has "$i" sudo; then ensure_sudo_rsync "$i" || return 1; rsargs+=" --rsync-path=$SUDO_RSYNC"; fi
      local kex= body fmt='config_version\t1.2\nsnapshot_root\t%s/\nno_create_root\t1\ncmd_rsync\t%s\ncmd_ssh\t%s\nssh_args\t%s-o BatchMode=yes -p %s\nrsync_short_args\t-aHAXS\nrsync_long_args\t%s\nlockfile\t/run/%s.pid\n'
      if src_is_local "$i"; then      # no ssh at all
        body=$(printf "$fmt" "${S_DST[$i]%/}" "$(command -v rsync)" "$(command -v ssh)" "${kex:+$kex }" "${S_SRC_PORT[$i]}" "$rsargs" "$u")
      else      # rsnapshot starts the wrapper as its ssh, the unit's mode file first: the key exchange is worked out at each run
        kex_src "$i" >/dev/null || { conflict "no post-quantum SSH key exchange to ${S_SRC_LOGIN[$i]}"; return 1; }
        kex=$(timer_ssh "$i" "$u") || return 1
        body=$(printf "$fmt" "${S_DST[$i]%/}" "$(command -v rsync)" "${kex%% *}" "${kex#* } " "${S_SRC_PORT[$i]}" "$rsargs" "$u")
      fi
      for kv in ${S_KEEP[$i]}; do body+=$(printf '\nretain\t%s\t%s' "${kv%=*}" "${kv#*=}"); done
      while IFS= read -r x; do [[ -n $x ]] && body+=$(printf '\nexclude\t%s' "$x"); done <<<"${S_EXCLUDES[$i]}"
      body+=$(printf '\nbackup\t%s\t%s/' "$src" "$(basename "${S_SRC[$i]%/}")")
      write_new "$conf" "$body"
      rsnapshot -c "$conf" configtest >/dev/null && ok "rsnapshot configtest" || conflict "rsnapshot configtest failed: rsnapshot -c $conf configtest"
      for kv in ${S_KEEP[$i]}; do
        lv=${kv%=*}; cnt=${kv#*=}; ((cnt > 0)) || continue
        write_new "/etc/systemd/system/$u-$lv.service" "[Unit]
Description=StorageForge rsnapshot $lv: ${S_DESC[$i]}
RequiresMountsFor=${S_DST_MOUNT[$i]}

[Service]
Type=oneshot
Nice=10
IOSchedulingClass=idle
ExecStart=$(command -v rsnapshot) -c $conf $lv"
        write_new "/etc/systemd/system/$u-$lv.timer" "[Unit]
Description=StorageForge rsnapshot $lv timer

[Timer]
OnCalendar=$lv
Persistent=true

[Install]
WantedBy=timers.target"
      done
      reload_systemd || return 0
      local bad=0
      for kv in ${S_KEEP[$i]}; do ((${kv#*=} > 0)) || continue; systemctl enable --now "$u-${kv%=*}.timer" || { conflict "could not enable $u-${kv%=*}.timer"; bad=1; }; done
      ((bad)) || ok "rsnapshot timers enabled"
      restart_replaced ;;
    git)
      root_key_ok "$i" || return 1
      [[ -d ${S_DST[$i]} ]] || { conflict "run --run first to create the archive"; return 1; }
      GIT_SSH_COMMAND=; src_is_local "$i" || git_ssh "$i" "$u" || return 1
      write_new "/etc/systemd/system/$u.service" "[Unit]
Description=StorageForge git archive: ${S_DESC[$i]}
After=network-online.target
Wants=network-online.target
RequiresMountsFor=${S_DST_MOUNT[$i]}

[Service]
Type=oneshot
Nice=10
Environment=$(sd_words "GIT_SSH_COMMAND=$GIT_SSH_COMMAND" "GIT_CONFIG_GLOBAL=$GIT_SAFE")
ExecStart=$(sd_words "$(command -v git)" -C "${S_DST[$i]}" remote update --prune)"
      write_new "/etc/systemd/system/$u.timer" "[Unit]
Description=StorageForge git archive timer: ${S_DESC[$i]}

[Timer]
OnCalendar=${S_SCHEDULE[$i]}
Persistent=true
RandomizedDelaySec=10min

[Install]
WantedBy=timers.target"
      reload_systemd || return 0
      if systemctl enable --now "$u.timer"; then ok "timer $u.timer (${S_SCHEDULE[$i]})"; else conflict "could not enable $u.timer"; fi
      restart_replaced ;;
    *) info "nothing to install for a ${S_METHOD[$i]} step" ;;
  esac
}

echo "${H}$PLAN_NAME${N0} · $MODE on $(uname -n)"
for ((i = 0; i < N; i++)); do
  [[ -n $ONLY && $ONLY != $((i + 1)) ]] && continue
  section "step $((i + 1)): ${S_DESC[$i]}"
  if [[ ${S_METHOD[$i]} == backup ]]; then skip "backup steps need their repository key from the vault: deploy the plan from StorageForge"; continue; fi
  if [[ ${S_RUNNER[$i]} != "$ME" ]]; then skip "runs on ${S_RUNNER[$i]}: ./$(basename "$0") --host <user>@${S_RUNNER[$i]} ${ARGS[*]}"; continue; fi
  case $MODE in
    check) check_step "$i" ;;
    dryrun) dryrun_step "$i" || true ;;
    run) if [[ ${S_METHOD[$i]} == rsnapshot ]]; then info "rsnapshot step: --install sets it up; its first snapshot runs on the timer"; else run_step "$i" || true; fi ;;
    verify) [[ ${S_METHOD[$i]} == rsnapshot ]] && info "rsnapshot step: nothing to verify" || verify_step "$i" || true ;;
    cutover) cutover_step "$i" || true ;;
    install) install_step "$i" || true ;;
  esac
done
echo
if ((PROBLEMS)); then echo "${R}$PROBLEMS problem(s)${N0}"; exit 1; fi
[[ $MODE =~ ^(run|cutover|install)$ ]] && APPLY=1
finished
"""
