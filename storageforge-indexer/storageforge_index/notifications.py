"""The notification center: one place for everything that wants a person's attention, most critical first.

It grows out of alerts.py, which gathers every problem, opens, refreshes and resolves an alert for each, and pushes to the channels.
This adds what a person does with them: who is on it, a snooze, a mute by host and kind, and a history that survives an alert
opening again.

What cannot be ignored: a critical notification, configuration drift, and a security finding. Those cannot be snoozed or muted, and
leave the list only when resolved. An acknowledgement on one says someone is on it, with a name and a note, and removes nothing.
Everything else can be snoozed for a time or muted by host and kind. A snoozed or muted notification is still listed, apart, and
is not pushed.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
import socket
import time
from pathlib import Path

from .db import Conn
from .when import moment

LEVELS = ('crit', 'warn', 'info')
SECURITY_KINDS = ('clamav', 'shared-key', 'map-listener', 'device-telnet', 'toolbox-cve', 'toolbox-bouncer-vip', 'toolbox-suricata')      # beside every kind that starts with security-
MAX_SNOOZE = 30 * 86400
NOTE_CHARS = 500
EVENTS = ('opened', 'escalated', 'resolved', 'acknowledged', 'unacknowledged', 'snoozed', 'unsnoozed', 'fix-prepared', 'undo-prepared')
WHY_NOT = 'critical notifications, configuration drift and security findings cannot be snoozed or muted: they leave when they are resolved'


def level_of(level) -> str:
    """The three levels of the center. Sources say crit and warn; anything else they may say is information."""
    return level if level in ('crit', 'warn') else 'info'


def is_security(kind: str) -> bool:
    return kind.startswith('security-') or kind in SECURITY_KINDS


def ignorable(kind: str, level: str) -> bool:
    return level != 'crit' and kind != 'drift' and not is_security(kind)


def host_of(conn: Conn, kind: str, ref, hosts: set | None = None) -> str | None:
    """The host an alert is about, from its reference: `host`, `host:thing`, a job or a schedule. None when it is about no one host."""
    ref = str(ref or '')
    hosts = known_hosts(conn) if hosts is None else hosts
    if ref.lower() in hosts:
        return hosts[ref.lower()]
    head = ref.split(':', 1)[0]
    if ':' in ref and head.lower() in hosts:
        return hosts[head.lower()]
    if kind in ('job-failed', 'job-stale', 'verify'):
        row = conn.all('SELECT runner_host, source_host FROM jobs WHERE job_id = :j', {'j': ref})
        return (row[0][0] or row[0][1]) if row else None
    if kind in ('schedule-failed', 'schedule-stale') and ref.isdigit():
        return conn.scalar('SELECT host FROM schedules WHERE schedule_id = :s', {'s': int(ref)})
    return None


def known_hosts(conn: Conn) -> dict:
    return {r[0].lower(): r[0] for r in conn.all('SELECT hostname FROM hosts')}


def record(conn: Conn, key: str, kind: str, host, level: str, title: str, event: str, actor: str | None = None, note: str = '', at: int | None = None):
    conn.execute("""INSERT INTO notification_events (alert_key, kind, host, level, title, event, actor, note, at)
                    VALUES (:k, :kind, :h, :l, :t, :e, :a, :n, :at)""",
                 {'k': key, 'kind': kind, 'h': host, 'l': level, 't': title[:500], 'e': event, 'a': actor, 'n': (note or '')[:NOTE_CHARS], 'at': int(time.time()) if at is None else at})


# ── mutes ───────────────────────────────────────────────────────────
def mutes(conn: Conn, now: float | None = None) -> list[dict]:
    now = time.time() if now is None else now
    rows = conn.dicts('SELECT mute_id AS id, host, kind, note, until_at AS until, created_by AS by, created_at AS at FROM notification_mutes ORDER BY mute_id')
    return [r for r in rows if r['until'] is None or r['until'] > now]


def muted_by(rules: list[dict], kind: str, host, level: str) -> dict | None:
    """The rule that mutes this, or None. Never one for what cannot be ignored, whatever the rule says."""
    if not ignorable(kind, level):
        return None
    return next((m for m in rules if fnmatch.fnmatchcase(kind, m['kind']) and fnmatch.fnmatchcase((host or '').lower(), m['host'].lower())), None)


def mute(conn: Conn, host: str, kind: str, actor: str, note: str = '', days: float | None = None) -> dict:
    host, kind = str(host or '*').strip()[:200] or '*', str(kind or '*').strip()[:80] or '*'
    if kind == 'drift' or is_security(kind):
        raise ValueError(WHY_NOT)
    if days is not None and not 0 < float(days) <= 365:
        raise ValueError('a mute lasts from a moment to a year, or until it is removed')
    now = int(time.time())
    with conn.tx():
        mid = conn.scalar("""INSERT INTO notification_mutes (host, kind, note, until_at, created_by, created_at)
                             VALUES (:h, :k, :n, :u, :a, :t) RETURNING mute_id""",
                          {'h': host, 'k': kind, 'n': str(note or '')[:NOTE_CHARS], 'u': now + int(float(days) * 86400) if days else None, 'a': actor, 't': now})
    return next(m for m in mutes(conn, now) if m['id'] == mid)


def unmute(conn: Conn, mute_id: int) -> bool:
    with conn.tx():
        return conn.execute('DELETE FROM notification_mutes WHERE mute_id = :i', {'i': mute_id}).rowcount > 0


# ── the list ────────────────────────────────────────────────────────
_COLS = ('alert_key AS key, kind, ref, title, message, state, first_at, last_at, notified_at, resolved_at, level, host, acked_by, acked_at, ack_note, '
         'snoozed_until, snoozed_by')


def _item(x: dict, rules: list[dict], now: float) -> dict:
    by, at, note, snoozed = x.pop('acked_by'), x.pop('acked_at'), x.pop('ack_note'), x.pop('snoozed_until')
    del x['snoozed_by']
    x['level'] = level_of(x['level'])
    x['ignorable'] = ignorable(x['kind'], x['level'])
    x['security'] = is_security(x['kind'])
    x['acked'] = {'by': by, 'at': at, 'note': note or ''} if by else None
    x['snoozed_until'] = snoozed if x['ignorable'] and snoozed and snoozed > now else None
    m = muted_by(rules, x['kind'], x['host'], x['level'])
    x['muted'] = m['id'] if m else None
    x['quiet'] = bool(x['snoozed_until'] or m)
    return x


def get(conn: Conn, key: str) -> dict | None:
    now = time.time()
    row = conn.one(f"SELECT {_COLS} FROM alerts WHERE alert_key = :k AND state = 'open'", {'k': key})
    return _item(row, mutes(conn, now), now) if row else None


def center(conn: Conn, host: str | None = None, kind: str | None = None, level: str | None = None, now: float | None = None) -> dict:
    """Open notifications in groups: critical, then warning, then information; within a level, the group with the newest first. One group
    per host and kind with a count, so a flood is one row. Snoozed and muted ones are listed apart, in `quiet`."""
    now = time.time() if now is None else now
    rules = mutes(conn, now)
    items = [_item(r, rules, now) for r in conn.dicts(f"SELECT {_COLS} FROM alerts WHERE state = 'open'")]
    for x in items:
        fix = fix_for(conn, x)
        x['fix'] = {'label': fix['label'], 'undo': fix['undo'], 'plan': _last_plan(conn, x['key'], x['first_at'])} if fix else None
    if host:
        items = [x for x in items if (x['host'] or '').lower() == host.lower()]
    if kind:
        items = [x for x in items if x['kind'] == kind]
    if level:
        if level not in LEVELS:
            raise ValueError(f'level is one of {", ".join(LEVELS)}')
        items = [x for x in items if x['level'] == level]

    def grouped(which):
        groups: dict = {}
        for x in sorted(which, key=lambda x: (-x['first_at'], x['key'])):
            g = groups.setdefault((x['host'], x['kind'], x['level']), {'host': x['host'], 'kind': x['kind'], 'level': x['level'], 'count': 0, 'newest': x['first_at'],
                                                                         'ignorable': x['ignorable'], 'security': x['security'], 'items': []})
            g['count'] += 1
            g['items'].append(x)
        return sorted(groups.values(), key=lambda g: (LEVELS.index(g['level']), -g['newest'], g['host'] or '', g['kind']))
    loud = [x for x in items if not x['quiet']]
    return {'groups': grouped(loud), 'quiet': grouped([x for x in items if x['quiet']]), 'counts': {lv: sum(x['level'] == lv for x in loud) for lv in LEVELS},
            'total': len(loud), 'mutes': rules, 'kinds': sorted({x['kind'] for x in items}), 'hosts': sorted({x['host'] for x in items if x['host']})}


# ── prepared fixes ──────────────────────────────────────────────────
# A fix is a change plan made ready, never applied from here: it is opened in Changes, where its report is read and its deploy takes the
# password, as any plan's does. One is offered only where there is a way back, which is a second plan made the same way. A stale job run now,
# a scan run again or a full disk have no fix here: the first two cannot be taken back, and nothing here deletes data.
# Each sample comes from a built-in log rule whose source is bounded (logrules.who_wrote), and each builder validates every token before
# putting it in a step. Post-quantum alert kinds (pq-allowance, pq-legacy) have no prepared fix here: their path is the audited acknowledge
# route and replanning.
_UNIT_IN_LINE = re.compile(r'(?<![A-Za-z0-9:_.@-])([A-Za-z0-9:_@-][A-Za-z0-9:_.@-]{0,190}\.service)\b')
_NFS_SERVER = re.compile(r'\bnfs:\s+server\s+([^\s,]+)\s+not\s+responding\b', re.I)
_CIFS_UNC = re.compile(r'\bCIFS:.*?\\\\([^\\\s/]+)\\([^\s/]+)', re.I)
_CIFS_SERVER = re.compile(r'\bCIFS\b.*?\bserver\s+([^\s,]+)\s+(?:has\s+not\s+responded|not\s+responding)\b', re.I)
_SHARE_DOWN_FS = frozenset({'nfs', 'nfs4', 'cifs', 'smb', 'smb3', 'smbfs'})
_MOUNT_SEG = re.compile(r'[A-Za-z0-9_.@]+')
_SSH_FROM_PORT = re.compile(r'\bfrom\s+([0-9A-Fa-f:.]+)\s+port\s+\d+\b')
_SSH_RHOST = re.compile(r'\brhost=([0-9A-Fa-f:.]+)(?:\s|$)')
_ZED_POOL = re.compile(r'\bpool=([A-Za-z0-9_][A-Za-z0-9_.:+-]{0,127})\b')
_ZED_VDEV = re.compile(r'\bvdev_path=(/dev/[A-Za-z0-9/_.:+-]+)\b')


def _parse_ip(raw: str | None):
    if not raw:
        return None
    s = str(raw).strip()
    if s.startswith('['):
        s = s[1:].split(']', 1)[0]
    elif s.count(':') == 1:
        host_part, port_part = s.rsplit(':', 1)
        if port_part.isdigit():
            s = host_part
    s = s.split('/', 1)[0].split('%', 1)[0].strip()
    try:
        return ipaddress.ip_address(s)
    except ValueError:
        return None


def _controller_interface_ips() -> set:
    """Addresses currently configured on the controller's own interfaces, read when the fix runs."""
    out = set()
    try:
        lines = Path('/proc/net/fib_trie').read_text(errors='replace').splitlines()
        in_local = False
        prev = None
        for line in lines:
            if line.startswith('Local:'):
                in_local = True
                prev = None
                continue
            if line.startswith('Main:'):
                in_local = False
                prev = None
                continue
            if not in_local:
                continue
            m = re.search(r'(?:|--|\+--)\s+(\d{1,3}(?:\.\d{1,3}){3})\s*$', line)
            if m:
                prev = m.group(1)
            elif '/32 host LOCAL' in line and prev:
                ip = _parse_ip(prev)
                if ip is not None:
                    out.add(ip)
    except OSError:
        pass
    try:
        for line in Path('/proc/net/if_inet6').read_text(errors='replace').splitlines():
            parts = line.split()
            if parts and len(parts[0]) == 32:
                try:
                    out.add(ipaddress.IPv6Address(int(parts[0], 16)))
                except ValueError:
                    pass
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ip = _parse_ip(info[4][0])
            if ip is not None:
                out.add(ip)
    except OSError:
        pass
    return out


def _ssh_failed_refusal(conn: Conn, host: str, ip) -> str | None:
    """Return a refusal message naming `ip` and what to do instead if blocking `ip` would risk cutting off the controller or its tunnels."""
    from . import security, sfcontroller, sfnetwork
    if ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast:
        return f'refusing to block {ip}: it is a local or reserved address; inspect SSH logs and keys on {host} instead'
    if ip in _controller_interface_ips():
        return f'refusing to block {ip}: it is on the controller\'s own interfaces; inspect SSH keys and logs on {host} instead'
    for raw in security.controller_ips(conn, host):
        if _parse_ip(raw) == ip:
            return f'refusing to block {ip}: it is how the controller reaches {host}; inspect SSH keys and logs on {host} instead'
    for raw_vip in security.vip_list(conn):
        try:
            net = ipaddress.ip_network(raw_vip, strict=False)
            if net.version == ip.version and ip in net:
                return f'refusing to block {ip}: it is on the exempt management list ({net}); inspect SSH keys and logs on {host} instead'
        except ValueError:
            pass
    network = sfnetwork.load(conn)
    if isinstance(network, dict):
        ctrl_name = network.get('controller')
        for m in network.get('members') or ():
            if not isinstance(m, dict):
                continue
            if m.get('host') in (ctrl_name, sfcontroller.NAME):
                for field in ('address', 'endpoint'):
                    if _parse_ip(m.get(field)) == ip:
                        return f'refusing to block {ip}: it is an address of the controller on the storage network; inspect SSH keys and logs on {host} instead'
    rep = sfcontroller.report()
    for iface in rep.get('interfaces') or ():
        if not isinstance(iface, dict):
            continue
        for addr in iface.get('addresses') or ():
            if _parse_ip(addr) == ip:
                return f'refusing to block {ip}: it is on the controller\'s WireGuard tunnel interface; inspect SSH keys and logs on {host} instead'
        for peer in iface.get('peers') or ():
            if isinstance(peer, dict) and _parse_ip(peer.get('endpoint')) == ip:
                return f'refusing to block {ip}: a remote-node tunnel arrives from it; inspect SSH keys and logs on {host} instead'
    wanted = sfcontroller.wanted() or ''
    for line in wanted.splitlines():
        parts = line.split('\t')
        if len(parts) >= 3 and parts[0] == 'i' and _parse_ip(parts[2]) == ip:
            return f'refusing to block {ip}: it is the controller\'s SFNet tunnel address; inspect SSH keys and logs on {host} instead'
        if len(parts) >= 4 and parts[0] == 'p' and parts[3] != '-' and _parse_ip(parts[3]) == ip:
            return f'refusing to block {ip}: a remote-node tunnel endpoint uses it; inspect SSH keys and logs on {host} instead'
    return None


def _fix_unit_failed(conn: Conn, host: str, sample: str) -> tuple[dict | None, str | None]:
    from . import steps_services
    m = _UNIT_IN_LINE.search(sample)
    if not m or re.fullmatch(steps_services.OWN_WAY_IN, m[1]):
        return None, None
    unit = m[1]
    return ({'label': f'Restart {unit} on {host}', 'undo': f'Stop {unit} again, as it was found',
             'tasks': [{'type': 'unit-state', 'host': host, 'params': {'unit': unit, 'state': 'restarted'}}]}, None)


def _undo_unit_state(host: str, tasks: list, note: str, plan_id: int, suffix_re: str) -> tuple[str, list] | None:
    step = tasks[0] if len(tasks) == 1 else {}
    params = step.get('params') or {}
    unit = params.get('unit')
    if (step.get('type') != 'unit-state' or step.get('host') != host or params.get('state') != 'restarted'
            or not unit or not re.search(suffix_re, unit) or note != f'plan {plan_id}: Restart {unit} on {host}'):
        return None
    return f'stop {unit} on {host}', [{'type': 'unit-state', 'host': host, 'params': {'unit': unit, 'state': 'stopped'}}]


def _undo_unit_failed(host: str, tasks: list, note: str, plan_id: int) -> tuple[str, list] | None:
    return _undo_unit_state(host, tasks, note, plan_id, r'\.service$')


def _mount_unit_for(conn: Conn, host: str, mount_point: str) -> str | None:
    from . import steps_services
    parts = [seg for seg in (mount_point or '').strip('/').split('/') if seg]
    if not parts or not all(_MOUNT_SEG.fullmatch(seg) for seg in parts):
        return None
    stem = '-'.join(parts)
    sv = steps_services.for_host(conn, host)
    if sv and sv.get('init') == 'systemd':
        enabled = {e.get('unit') for e in sv.get('enabled') or () if isinstance(e, dict)}
        for cand in (f'{stem}.automount', f'{stem}.mount'):
            if cand in enabled and steps_services.UNIT.fullmatch(cand):
                return cand
    unit = f'{stem}.mount'
    return unit if steps_services.UNIT.fullmatch(unit) else None


def _mount_matches_share(source: str, fstype: str, server: str, share: str | None) -> bool:
    src = (source or '').strip()
    fs = (fstype or '').lower()
    srv = server.strip().strip('[]').lower()
    if fs in ('nfs', 'nfs4'):
        if src.startswith('['):
            host_part = src[1:].split(']', 1)[0].lower()
        elif ':' in src:
            host_part = src.split(':', 1)[0].lower()
        else:
            return False
        return host_part == srv
    if fs in ('cifs', 'smb', 'smb3', 'smbfs') and src.startswith('//'):
        segs = src[2:].split('/')
        if len(segs) < 2 or segs[0].lower() != srv:
            return False
        return share is None or segs[1].lower() == share.lower()
    return False


def _fix_share_down(conn: Conn, host: str, sample: str) -> tuple[dict | None, str | None]:
    server, share = None, None
    m = _NFS_SERVER.search(sample)
    if m:
        server = m.group(1)
    else:
        m = _CIFS_UNC.search(sample)
        if m:
            server, share = m.group(1), m.group(2)
        else:
            m = _CIFS_SERVER.search(sample)
            if m:
                server = m.group(1)
    if not server:
        return None, None
    rows = conn.dicts("""SELECT m.mount_point, m.source, m.filesystem_type FROM mounts m
                         JOIN hosts h ON h.host_id = m.host_id
                         WHERE lower(h.hostname) = lower(:h) AND m.scan_state != 'gone'
                         ORDER BY m.mount_point""", {'h': host})
    for row in rows:
        fs = (row['filesystem_type'] or '').lower()
        if fs not in _SHARE_DOWN_FS:
            continue                # never restart fuse.sshfs, rclone, or any non-NFS/CIFS mount
        if _mount_matches_share(row['source'], fs, server, share):
            unit = _mount_unit_for(conn, host, row['mount_point'])
            if unit:
                return ({'label': f'Restart {unit} on {host}', 'undo': f'Stop {unit} again',
                         'tasks': [{'type': 'unit-state', 'host': host, 'params': {'unit': unit, 'state': 'restarted'}}]}, None)
    return None, None


def _undo_share_down(host: str, tasks: list, note: str, plan_id: int) -> tuple[str, list] | None:
    return _undo_unit_state(host, tasks, note, plan_id, r'\.(mount|automount)$')


def _extract_ssh_ip(sample: str):
    hits = _SSH_FROM_PORT.findall(sample or '')
    if not hits:
        hits = _SSH_RHOST.findall(sample or '')
    if not hits:
        return None
    return _parse_ip(hits[-1])


def _fix_ssh_failed(conn: Conn, host: str, sample: str) -> tuple[dict | None, str | None]:
    ip = _extract_ssh_ip(sample)
    if ip is None:
        return None, None
    refusal = _ssh_failed_refusal(conn, host, ip)
    if refusal:
        return None, refusal
    cidr = f'{ip}/{32 if ip.version == 4 else 128}'
    return ({'label': f'Block SSH from {cidr} on {host}', 'undo': f'Remove the SSH block for {cidr} on {host}',
             'tasks': [{'type': 'fw-rule', 'host': host, 'params': {
                 'action': 'deny', 'proto': 'tcp', 'port': '22', 'source': cidr, 'hook': 'input', 'state': 'present', 'rollback': '10'}}]}, None)


def _undo_ssh_failed(host: str, tasks: list, note: str, plan_id: int) -> tuple[str, list] | None:
    step = tasks[0] if len(tasks) == 1 else {}
    p = step.get('params') or {}
    cidr = p.get('source')
    if (step.get('type') != 'fw-rule' or step.get('host') != host or p.get('action') != 'deny' or p.get('proto') != 'tcp'
            or str(p.get('port')) != '22' or p.get('state') != 'present' or not cidr
            or note != f'plan {plan_id}: Block SSH from {cidr} on {host}'):
        return None
    return (f'unblock SSH from {cidr} on {host}',
            [{'type': 'fw-rule', 'host': host, 'params': {
                'action': 'deny', 'proto': 'tcp', 'port': '22', 'source': cidr, 'hook': 'input', 'state': 'absent', 'rollback': '10'}}])


def _fix_pool_degraded(conn: Conn, host: str, sample: str) -> tuple[dict | None, str | None]:
    if 'vdev_state=OFFLINE' not in (sample or ''):
        return None, None
    pm, dm = _ZED_POOL.search(sample), _ZED_VDEV.search(sample)
    if not pm or not dm:
        return None, None
    pool, dev = pm.group(1), dm.group(1)
    return ({'label': f'Bring {dev} online in {pool} on {host}', 'undo': f'Take {dev} offline again in {pool} on {host}',
             'tasks': [{'type': 'zpool-online', 'host': host, 'params': {'pool': pool, 'device': dev, 'state': 'online'}}]}, None)


def _undo_pool_degraded(host: str, tasks: list, note: str, plan_id: int) -> tuple[str, list] | None:
    step = tasks[0] if len(tasks) == 1 else {}
    p = step.get('params') or {}
    pool, dev = p.get('pool'), p.get('device')
    if (step.get('type') != 'zpool-online' or step.get('host') != host or p.get('state') != 'online'
            or not pool or not dev or note != f'plan {plan_id}: Bring {dev} online in {pool} on {host}'):
        return None
    return (f'take {dev} offline in {pool} on {host}',
            [{'type': 'zpool-online', 'host': host, 'params': {'pool': pool, 'device': dev, 'state': 'offline'}}])


FIXES = {
    'unit-failed': (_fix_unit_failed, _undo_unit_failed),
    'share-down': (_fix_share_down, _undo_share_down),
    'ssh-failed': (_fix_ssh_failed, _undo_ssh_failed),
    'pool-degraded': (_fix_pool_degraded, _undo_pool_degraded),
}


def _fix_lookup(conn: Conn, x: dict) -> tuple[dict | None, str | None]:
    if x['kind'] != 'log-rule' or not x.get('host'):
        return None, None
    parts = x['key'].split(':', 2)
    if len(parts) != 3 or not parts[1].isdigit():
        return None, None
    rule = conn.all('SELECT builtin FROM log_rules WHERE rule_id = :r', {'r': int(parts[1])})
    if not rule or rule[0][0] not in FIXES:
        return None, None
    sample = conn.scalar('SELECT sample FROM log_rule_hits WHERE rule_id = :r AND host = :h ORDER BY bucket DESC LIMIT 1', {'r': int(parts[1]), 'h': x['host']}) or ''
    return FIXES[rule[0][0]][0](conn, x['host'], sample)


def fix_for(conn: Conn, x: dict) -> dict | None:
    """The fix this notification carries: {label, undo, tasks}, or None. Worked out from the index and the alert, never from a client."""
    return _fix_lookup(conn, x)[0]


def _last_plan(conn: Conn, key: str, since: int) -> int | None:
    note = conn.scalar("SELECT note FROM notification_events WHERE alert_key = :k AND event = 'fix-prepared' AND at >= :t ORDER BY event_id DESC LIMIT 1", {'k': key, 't': since})
    m = re.match(r'plan (\d+)\b', note or '')
    return int(m[1]) if m else None


def prepare_fix(conn: Conn, key: str, actor: str) -> dict:
    """Saves the fix as a change plan and says which. Nothing runs: the plan is reported and deployed in Changes, behind the password."""
    from . import changes
    x = _open(conn, key)
    fix, refusal = _fix_lookup(conn, x)
    if not fix:
        raise ValueError(refusal or 'this notification has no prepared fix: one is offered only where it can be taken back')
    with conn.tx():
        plan = changes.save_plan(conn, {'name': f'Fix: {fix["label"]}'[:120], 'tasks': fix['tasks']}, actor)
        record(conn, key, x['kind'], x['host'], x['level'], x['title'], 'fix-prepared', actor, f'plan {plan}: {fix["label"]}')
    return {'plan': plan, 'label': fix['label'], 'undo': fix['undo'], 'host': x['host'], 'kind': x['kind'], 'level': x['level']}


def prepare_undo(conn: Conn, plan_id: int, actor: str) -> dict:
    """The way back of a fix that was prepared here, as a plan of its own. Its notification may be resolved by now: the history says what
    the fix was. A plan that was not prepared as a fix has no way back made for it."""
    from . import changes
    row = conn.all("""SELECT alert_key, kind, host, level, title, note FROM notification_events
                      WHERE event = 'fix-prepared' AND (note = :n OR note LIKE :p) ORDER BY event_id DESC LIMIT 1""", {'n': f'plan {plan_id}', 'p': f'plan {plan_id}:%'})
    if not row:
        raise LookupError('no fix was prepared as that plan')
    key, kind, host, level, title, note = row[0]
    if kind != 'log-rule':
        raise ValueError('this notification fix has no supported undo')
    parts = key.split(':', 2)
    rule = conn.all('SELECT builtin FROM log_rules WHERE rule_id = :r', {'r': int(parts[1])}) if len(parts) == 3 and parts[1].isdigit() else []
    builtin = rule[0][0] if rule else None
    if builtin not in FIXES:
        raise ValueError('this notification fix has no supported undo')
    try:
        plan = changes.get_plan(conn, plan_id)
    except (KeyError, LookupError, ValueError):
        raise LookupError('that plan is gone: there is nothing to work the way back out from') from None
    built = FIXES[builtin][1](host, plan['tasks'], note, plan_id)
    if not built:
        raise ValueError('that plan differs from the prepared fix and has no way back here')
    label, tasks = built
    with conn.tx():
        undo = changes.save_plan(conn, {'name': f'Undo: {label}'[:120], 'tasks': tasks}, actor)
        record(conn, key, kind, host, level, title, 'undo-prepared', actor, f'plan {undo}: the way back of plan {plan_id}')
    return {'plan': undo, 'of': plan_id, 'label': label, 'host': host, 'kind': kind, 'level': level}


def summary(conn: Conn) -> dict:
    """What the shared chrome shows on every page: how many are open at each level, without the snoozed and muted."""
    c = center(conn)
    ev, last = conn.all("SELECT (SELECT coalesce(max(event_id), 0) FROM notification_events), (SELECT coalesce(max(last_at), 0) FROM alerts WHERE state = 'open')")[0]
    counts = c['counts']
    return {'counts': counts, 'total': c['total'], 'mark': f"{ev}:{last}:{c['total']}:{counts['crit']}:{counts['warn']}:{counts['info']}"}


# ── what a person does with one ─────────────────────────────────────
def _open(conn: Conn, key: str) -> dict:
    x = get(conn, key)
    if not x:
        raise LookupError('no open notification has that key')
    return x


def acknowledge(conn: Conn, key: str, actor: str, note: str = '') -> dict:
    """A name and a note saying someone is on it. It removes nothing, and anything can carry one."""
    x = _open(conn, key)
    now = int(time.time())
    with conn.tx():
        conn.execute('UPDATE alerts SET acked_by = :a, acked_at = :t, ack_note = :n WHERE alert_key = :k', {'a': actor, 't': now, 'n': str(note or '')[:NOTE_CHARS], 'k': key})
        record(conn, key, x['kind'], x['host'], x['level'], x['title'], 'acknowledged', actor, note, now)
    return get(conn, key)


def unacknowledge(conn: Conn, key: str, actor: str) -> dict:
    x = _open(conn, key)
    with conn.tx():
        conn.execute('UPDATE alerts SET acked_by = NULL, acked_at = NULL, ack_note = NULL WHERE alert_key = :k', {'k': key})
        record(conn, key, x['kind'], x['host'], x['level'], x['title'], 'unacknowledged', actor)
    return get(conn, key)


def snooze(conn: Conn, key: str, seconds: float, actor: str, note: str = '') -> dict:
    x = _open(conn, key)
    if not x['ignorable']:
        raise ValueError(WHY_NOT)
    if not 60 <= float(seconds) <= MAX_SNOOZE:
        raise ValueError('a snooze lasts from a minute to 30 days')
    now = int(time.time())
    with conn.tx():
        conn.execute('UPDATE alerts SET snoozed_until = :u, snoozed_by = :a WHERE alert_key = :k', {'u': now + int(float(seconds)), 'a': actor, 'k': key})
        record(conn, key, x['kind'], x['host'], x['level'], x['title'], 'snoozed', actor, note or f'until {moment(now + int(float(seconds)))}', now)
    return get(conn, key)


def unsnooze(conn: Conn, key: str, actor: str) -> dict:
    x = _open(conn, key)
    with conn.tx():
        conn.execute('UPDATE alerts SET snoozed_until = NULL, snoozed_by = NULL WHERE alert_key = :k', {'k': key})
        record(conn, key, x['kind'], x['host'], x['level'], x['title'], 'unsnoozed', actor)
    return get(conn, key)


# ── history ─────────────────────────────────────────────────────────
def history(conn: Conn, q: str | None = None, host: str | None = None, kind: str | None = None, event: str | None = None, limit: int = 100, offset: int = 0) -> dict:
    """Everything that happened to a notification, newest first: opened, resolved, and what people did, with who."""
    where, p = [], {'n': max(1, min(int(limit), 500)) + 1, 'o': max(0, int(offset))}
    if q:
        where.append("(lower(title) LIKE :q ESCAPE '!' OR lower(note) LIKE :q ESCAPE '!' OR lower(alert_key) LIKE :q ESCAPE '!')")
        p['q'] = '%' + str(q).lower()[:200].replace('!', '!!').replace('%', '!%').replace('_', '!_') + '%'
    if host:
        where.append('lower(host) = :h')
        p['h'] = host.lower()
    if kind:
        where.append('kind = :k')
        p['k'] = kind
    if event:
        if event not in EVENTS:
            raise ValueError(f'event is one of {", ".join(EVENTS)}')
        where.append('event = :e')
        p['e'] = event
    out = conn.dicts(f"""SELECT event_id AS id, alert_key AS key, kind, host, level, title, event, actor, note, at FROM notification_events
                        {'WHERE ' + ' AND '.join(where) if where else ''} ORDER BY at DESC, event_id DESC LIMIT :n OFFSET :o""", p)
    kinds = sorted(r[0] for r in conn.all('SELECT DISTINCT kind FROM notification_events WHERE kind IS NOT NULL') if r[0])
    return {'events': out[:p['n'] - 1], 'more': len(out) >= p['n'], 'limit': p['n'] - 1, 'offset': p['o'], 'kinds': kinds}
