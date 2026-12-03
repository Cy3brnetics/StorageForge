"""Controller-run plan steps for platform API write actions (roadmap section 13, HF-37).

Every platform action declared in apiguide.py and the platform modules (beyond Xen Orchestra's create-vm in steps_xo.py) runs here
as a changes.CONTROLLER step targeting host `api:CONNECTION`:

    Proxmox VE (pve)       api-pve-power (power), api-pve-snapshot (snapshot), api-pve-rollback (rollback), api-pve-backup (backup)
    Proxmox Backup (pbs)   api-pbs-restore-test (restore-test), api-pbs-backup (backup)
    TrueNAS (truenas)      api-truenas-snapshot (snapshot: create/delete ZFS snapshot or run replication over WsClient)
    Xen Orchestra (xo)     api-xo-snapshot (snapshot), api-xo-power (power)  [create-vm is in steps_xo.py]
    Dockhand / Portainer / Komodo   api-stack-redeploy (redeploy)

Every step follows the same safety contract as steps_xo.py:
    1. Read-only by default: the action must be turned on for the connection (apiconn.set_actions), and apiconn.Client.act /
       WsClient.call enforces the same guard before any request leaves the controller.
    2. Certificate pinning: unaccepted or changed certificates are refused and recorded.
    3. Report mode (dry run) performs only read-only GET / post_read / query calls and prints `missing: would: ...`.
    4. Apply mode executes one write call (never retried), writes a `platform.write` row to AuditLog on ok/denied/failed,
       and never puts tokens or secrets into output or audit details.
"""
from __future__ import annotations

import json
import re

from . import apiconn, apidockhand, apikomodo, apiparse, apipbs, apiportainer, apipve, apiread, apixo, changes, steps_xo
from .changes import F

PREFIX = steps_xo.PREFIX

changes.CHECKS['epoch'] = re.compile(r'\d{1,12}')
changes.CHECKS['pbsns'] = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_./-]{0,127}')

# Complete mapping of every declared (platform kind, action) -> controller step type
ACTION_STEPS: dict[tuple[str, str], str] = {
    ('pve', 'power'): 'api-pve-power',
    ('pve', 'snapshot'): 'api-pve-snapshot',
    ('pve', 'rollback'): 'api-pve-rollback',
    ('pve', 'backup'): 'api-pve-backup',
    ('pbs', 'restore-test'): 'api-pbs-restore-test',
    ('pbs', 'backup'): 'api-pbs-backup',
    ('truenas', 'snapshot'): 'api-truenas-snapshot',
    ('xo', 'create-vm'): steps_xo.KIND,
    ('xo', 'snapshot'): 'api-xo-snapshot',
    ('xo', 'power'): 'api-xo-power',
    ('dockhand', 'redeploy'): 'api-stack-redeploy',
    ('portainer', 'redeploy'): 'api-stack-redeploy',
    ('komodo', 'redeploy'): 'api-stack-redeploy',
}


def _say(out: list, level: str, text: str) -> None:
    out.append(f'  {level:<9} {text}\n')


def _readonly_text(name: str, action: str) -> str:
    return f'This connection only reads. Enable action "{action}" on Keys > Platform connections > {name} first'


def _row(conn, host: str, kinds: tuple[str, ...], action: str, say, *, require_action: bool = True) -> dict | None:
    name = steps_xo.connection_name(host)
    if not name:
        say('crit', f'a platform API step runs through a connection: its host is api:CONNECTION, not {host}')
        return None
    row = apiconn.by_name(conn, name)
    if not row:
        say('crit', f'there is no platform connection named {name}')
        return None
    if row['kind'] not in kinds:
        want = ', '.join(apiconn.KINDS[k]['title'] for k in kinds)
        say('crit', f'{name} is a {row["title"]} connection: this step applies to {want}')
        return None
    if row['state'] in ('certificate-unaccepted', 'certificate-changed'):
        say('crit', f'the certificate of {name} is not accepted: accept it under Keys, Platform connections')
        return None
    if require_action and action not in (row.get('actions') or []):
        say('crit', _readonly_text(name, action))
        return None
    if require_action:
        say('note', f'{LAB}: this {row["title"]} action was checked against a test fake only; read the report before you apply it')
    return row


def _audit(db, conn, actor: str, outcome: str, host: str, cert_sha256: str, detail: dict) -> None:
    from .vault import AuditLog, Vault
    with Vault(db, conn).unlock() as v:
        AuditLog(db, conn, v.audit_key).append(actor, 'platform.write', outcome, host, cert_sha256, detail)


def _write_http(db, conn, row: dict, client, actor: str, host: str, detail: dict,
                path: str, body: dict | None, action: str, query: dict | None = None, *, method: str = 'POST') -> str:
    try:
        res = client.act(path, body, action, query=query, method=method)
    except apiconn.ApiError as e:
        outcome = 'denied' if isinstance(e, (apiconn.Refused, apiconn.ReadOnly)) else 'failed'
        _audit(db, conn, actor, outcome, host, row['cert_sha256'], {**detail, 'error': client.clean(str(e))[:300]})
        raise
    _audit(db, conn, actor, 'ok', host, row['cert_sha256'], detail)
    return res


def _write_ws(db, conn, row: dict, client, actor: str, host: str, detail: dict,
              rpc_method: str, *params, action: str):
    try:
        res = client.call(rpc_method, *params, action=action)
    except apiconn.ApiError as e:
        outcome = 'denied' if isinstance(e, (apiconn.Refused, apiconn.ReadOnly)) else 'failed'
        _audit(db, conn, actor, outcome, host, row['cert_sha256'], {**detail, 'error': client.clean(str(e))[:300]})
        raise
    _audit(db, conn, actor, 'ok', host, row['cert_sha256'], detail)
    return res


def _run_guard(db, conn, plan: dict, t: dict, kinds: tuple[str, ...], action: str, title_text: str, out: list, fn) -> int:
    out.append(f'\n{title_text}\n')
    problems = []
    row = _row(conn, t['host'], kinds, action, lambda lv, text: problems.append(text), require_action=False)
    if not row:
        _say(out, 'conflict', problems[0])
        return 1
    try:
        with apiconn.open_client(db, conn, row) as client:
            return fn(row, client)
    except (apiconn.CertificateChanged, apiconn.NotPinned) as e:
        apiconn.record_failure(conn, row, e)
        _say(out, 'conflict', apiconn._clean(str(e)))
        return 1
    except apiconn.ApiError as e:
        _say(out, 'conflict', apiconn._clean(str(e)))
        return 1


def _pve_find_guest(client, vmid: int) -> tuple[dict | None, list[dict]]:
    res = apipve.parse_resources(client.get('/cluster/resources'))
    guest = next((g for g in res['guests'] if g['vmid'] == vmid), None)
    return guest, res['storage']


def _pve_snapshots(client, node: str, gtype: str, vmid: int) -> list[dict]:
    items, _ = apiparse._items(client.get(f'/nodes/{client.seg(node)}/{gtype}/{vmid}/snapshot'))
    return [x for x in items if isinstance(x, dict) and x.get('name') and x.get('name') != 'current']


def _upid(text: str) -> str:
    data = apiparse._data(text)
    if isinstance(data, str):
        return data[:120]
    if isinstance(data, dict) and isinstance(data.get('upid'), str):
        return data['upid'][:120]
    return ''


def _ansible_refuse(what: str):
    def _refuse(t):
        raise ValueError(f'{what} runs in the StorageForge controller through the platform API: not in an Ansible playbook')
    return _refuse


# ── 1. Proxmox VE: power (start / stop / shutdown / reboot) ───────────
def _check_pve_common(conn, h, p, action: str, say) -> dict | None:
    row = _row(conn, (h or {}).get('name'), ('pve',), action, say)
    if not row:
        return None
    if not row.get('read_at'):
        say('note', f'{row["name"]} has not been read yet: guest {p["vmid"]} is looked up when the step runs')
    else:
        guests = [o for o in apiread.objects(conn, row['conn_id'], 'guest') if str(o.get('vmid')) == str(p['vmid'])]
        if not guests:
            say('warn', f'guest {p["vmid"]} was not in the last read of {row["name"]}: read it again, or check the VMID')
        else:
            g = guests[0]
            say('ok', f'guest {p["vmid"]} ({g.get("name") or g.get("type")}) on node {g.get("node") or "?"} is {g.get("status") or "unknown"}')
    say('note', f'runs in the controller through {row["name"]} (action {action}), recorded in the audit log')
    return row


def _run_pve_power(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    p = t['params']
    vmid, op = int(p['vmid']), p['op']

    def work(row, client):
        guest, _ = _pve_find_guest(client, vmid)
        if not guest:
            _say(out, 'conflict', f'{row["name"]} does not show guest {vmid}')
            return 1
        node, gtype, status = guest['node'], guest['type'], guest.get('status') or 'unknown'
        if op == 'start' and status == 'running':
            _say(out, 'ok', f'{gtype} {vmid} ({guest.get("name") or vmid}) on {node} is already running')
            return 0
        if op in ('stop', 'shutdown') and status == 'stopped':
            _say(out, 'ok', f'{gtype} {vmid} ({guest.get("name") or vmid}) on {node} is already stopped')
            return 0
        if 'power' not in row['actions']:
            _say(out, 'conflict', _readonly_text(row['name'], 'power'))
            return 1
        if mode != 'apply':
            _say(out, 'missing', f'would: {op} {gtype} {vmid} ({guest.get("name") or vmid}) on {node} (currently {status})')
            return 0
        path = f'/nodes/{client.seg(node)}/{gtype}/{vmid}/status/{op}'
        detail = {'connection': row['name'], 'kind': 'pve', 'action': 'power', 'path': path,
                  'node': node, 'type': gtype, 'vmid': vmid, 'op': op, 'plan': plan.get('id'), 'step': t['id']}
        upid = _upid(_write_http(db, conn, row, client, actor, t['host'], detail, path, {}, 'power'))
        _say(out, '->', f'requested {op} for {gtype} {vmid} on {node}' + (f' ({upid})' if upid else ''))
        return 0

    return _run_guard(db, conn, plan, t, ('pve',), 'power', f'Proxmox VE {op} guest {vmid}', out, work)


changes.register('api-pve-power', {
    'group': 'Platform APIs', 'label': 'Proxmox VE: guest power action',
    'fields': [
        F('vmid', 'vmid', 'Guest VMID', required=True, placeholder='100'),
        F('op', 'choice', 'Action', options=['start', 'shutdown', 'stop', 'reboot'], required=True, default='start'),
    ],
    'help': 'Starts, shuts down, stops or reboots a Proxmox VE VM or container through its API connection (requires action "power" / VM.PowerMgmt).',
}, (), lambda p: f'Proxmox VE {p["op"]} guest {p["vmid"]}',
    lambda conn, c, h, p, say: _check_pve_common(conn, h, p, 'power', say),
    _ansible_refuse('Proxmox VE guest power action'))
changes.CONTROLLER['api-pve-power'] = _run_pve_power


# ── 2. Proxmox VE: snapshot (create / delete) ─────────────────────────
def _run_pve_snapshot(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    p = t['params']
    vmid, op, snap = int(p['vmid']), p['op'], p['snapshot']

    def work(row, client):
        guest, _ = _pve_find_guest(client, vmid)
        if not guest:
            _say(out, 'conflict', f'{row["name"]} does not show guest {vmid}')
            return 1
        node, gtype = guest['node'], guest['type']
        existing = {s['name'] for s in _pve_snapshots(client, node, gtype, vmid)}
        if op == 'create' and snap in existing:
            _say(out, 'ok', f'snapshot {snap} already exists on {gtype} {vmid} ({node})')
            return 0
        if op == 'delete' and snap not in existing:
            _say(out, 'ok', f'snapshot {snap} is already absent on {gtype} {vmid} ({node})')
            return 0
        if 'snapshot' not in row['actions']:
            _say(out, 'conflict', _readonly_text(row['name'], 'snapshot'))
            return 1
        if mode != 'apply':
            _say(out, 'missing', f'would: {op} snapshot {snap} on {gtype} {vmid} ({node})')
            return 0
        if op == 'create':
            path = f'/nodes/{client.seg(node)}/{gtype}/{vmid}/snapshot'
            body: dict = {'snapname': snap}
            if p.get('description'):
                body['description'] = p['description']
            if gtype == 'qemu' and p.get('vmstate'):
                body['vmstate'] = 1
            detail = {'connection': row['name'], 'kind': 'pve', 'action': 'snapshot', 'op': 'create', 'path': path,
                      'node': node, 'type': gtype, 'vmid': vmid, 'snapshot': snap, 'plan': plan.get('id'), 'step': t['id']}
            upid = _upid(_write_http(db, conn, row, client, actor, t['host'], detail, path, body, 'snapshot'))
            _say(out, '->', f'created snapshot {snap} on {gtype} {vmid}' + (f' ({upid})' if upid else ''))
        else:
            path = f'/nodes/{client.seg(node)}/{gtype}/{vmid}/snapshot/{client.seg(snap)}'
            detail = {'connection': row['name'], 'kind': 'pve', 'action': 'snapshot', 'op': 'delete', 'path': path,
                      'node': node, 'type': gtype, 'vmid': vmid, 'snapshot': snap, 'plan': plan.get('id'), 'step': t['id']}
            upid = _upid(_write_http(db, conn, row, client, actor, t['host'], detail, path, None, 'snapshot', method='DELETE'))
            _say(out, '->', f'deleted snapshot {snap} on {gtype} {vmid}' + (f' ({upid})' if upid else ''))
        return 0

    return _run_guard(db, conn, plan, t, ('pve',), 'snapshot', f'Proxmox VE {op} snapshot {snap} of guest {vmid}', out, work)


changes.register('api-pve-snapshot', {
    'group': 'Platform APIs', 'label': 'Proxmox VE: guest snapshot',
    'fields': [
        F('vmid', 'vmid', 'Guest VMID', required=True, placeholder='100'),
        F('op', 'choice', 'Operation', options=['create', 'delete'], required=True, default='create'),
        F('snapshot', 'name', 'Snapshot name', required=True, placeholder='pre-upgrade'),
        F('description', 'text', 'Description (create only)'),
        F('vmstate', 'bool', 'Include RAM (QEMU VMs, create only)', default=False),
    ],
    'help': 'Takes or deletes a Proxmox VE guest snapshot through its API connection (requires action "snapshot" / VM.Snapshot).',
}, (), lambda p: f'Proxmox VE {p["op"]} snapshot {p["snapshot"]} of guest {p["vmid"]}',
    lambda conn, c, h, p, say: _check_pve_common(conn, h, p, 'snapshot', say),
    _ansible_refuse('Proxmox VE guest snapshot'))
changes.CONTROLLER['api-pve-snapshot'] = _run_pve_snapshot


# ── 3. Proxmox VE: rollback (destructive) ─────────────────────────────
def _run_pve_rollback(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    p = t['params']
    vmid, snap = int(p['vmid']), p['snapshot']

    def work(row, client):
        guest, _ = _pve_find_guest(client, vmid)
        if not guest:
            _say(out, 'conflict', f'{row["name"]} does not show guest {vmid}')
            return 1
        node, gtype = guest['node'], guest['type']
        existing = {s['name'] for s in _pve_snapshots(client, node, gtype, vmid)}
        if snap not in existing:
            _say(out, 'conflict', f'snapshot {snap} does not exist on {gtype} {vmid} ({node})')
            return 1
        if 'rollback' not in row['actions']:
            _say(out, 'conflict', _readonly_text(row['name'], 'rollback'))
            return 1
        if mode != 'apply':
            _say(out, 'missing', f'would: roll {gtype} {vmid} ({node}) back to snapshot {snap}' + (' and start it' if p.get('start') else ''))
            return 0
        path = f'/nodes/{client.seg(node)}/{gtype}/{vmid}/snapshot/{client.seg(snap)}/rollback'
        body = {'start': 1} if p.get('start') else {}
        detail = {'connection': row['name'], 'kind': 'pve', 'action': 'rollback', 'path': path,
                  'node': node, 'type': gtype, 'vmid': vmid, 'snapshot': snap, 'plan': plan.get('id'), 'step': t['id']}
        upid = _upid(_write_http(db, conn, row, client, actor, t['host'], detail, path, body, 'rollback'))
        _say(out, '->', f'rolled {gtype} {vmid} back to snapshot {snap}' + (f' ({upid})' if upid else ''))
        return 0

    return _run_guard(db, conn, plan, t, ('pve',), 'rollback', f'Proxmox VE rollback guest {vmid} to {snap}', out, work)


changes.register('api-pve-rollback', {
    'group': 'Platform APIs', 'label': 'Proxmox VE: rollback guest to snapshot',
    'destructive': True, 'confirm_of': 'snapshot',
    'fields': [
        F('vmid', 'vmid', 'Guest VMID', required=True, placeholder='100'),
        F('snapshot', 'name', 'Snapshot name', required=True, placeholder='pre-upgrade'),
        F('start', 'bool', 'Start the guest after rollback', default=False),
        F('confirm', 'confirm', 'Type the snapshot name again to confirm', required=True),
    ],
    'help': 'Rolls a Proxmox VE guest back to a snapshot, discarding changes since that snapshot (requires action "rollback" / VM.Snapshot.Rollback and destructive deploy).',
}, (), lambda p: f'Proxmox VE rollback guest {p["vmid"]} to {p["snapshot"]}',
    lambda conn, c, h, p, say: _check_pve_common(conn, h, p, 'rollback', say),
    _ansible_refuse('Proxmox VE guest rollback'))
changes.CONTROLLER['api-pve-rollback'] = _run_pve_rollback


# ── 4. Proxmox VE: backup (vzdump) ────────────────────────────────────
def _check_pve_backup(conn, c, h, p, say):
    row = _check_pve_common(conn, h, p, 'backup', say)
    if not row or not row.get('read_at'):
        return
    stores = [o for o in apiread.objects(conn, row['conn_id'], 'storage') if o.get('name') == p['storage']]
    if not stores:
        say('warn', f'storage {p["storage"]} was not in the last read of {row["name"]}')
    elif 'backup' not in (stores[0].get('content') or []):
        say('warn', f'storage {p["storage"]} did not advertise backup content in the last read')


def _run_pve_backup(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    p = t['params']
    vmid, storage = int(p['vmid']), p['storage']

    def work(row, client):
        guest, stores = _pve_find_guest(client, vmid)
        if not guest:
            _say(out, 'conflict', f'{row["name"]} does not show guest {vmid}')
            return 1
        node, gtype = guest['node'], guest['type']
        matched = [s for s in stores if s['storage'] == storage and (s['node'] == node or s['shared'])]
        if not matched:
            _say(out, 'conflict', f'storage {storage} is not available on node {node}')
            return 1
        if matched[0].get('content') and 'backup' not in matched[0]['content']:
            _say(out, 'conflict', f'storage {storage} on {node} does not accept backups')
            return 1
        if 'backup' not in row['actions']:
            _say(out, 'conflict', _readonly_text(row['name'], 'backup'))
            return 1
        if mode != 'apply':
            _say(out, 'missing', f'would: start vzdump backup of {gtype} {vmid} on {node} to {storage} (mode {p["mode"]}, compress {p["compress"]})')
            return 0
        path = f'/nodes/{client.seg(node)}/vzdump'
        body = {'vmid': vmid, 'storage': storage, 'mode': p['mode'], 'compress': p['compress']}
        detail = {'connection': row['name'], 'kind': 'pve', 'action': 'backup', 'path': path,
                  'node': node, 'vmid': vmid, 'storage': storage, 'mode': p['mode'], 'plan': plan.get('id'), 'step': t['id']}
        upid = _upid(_write_http(db, conn, row, client, actor, t['host'], detail, path, body, 'backup'))
        _say(out, '->', f'started backup of {gtype} {vmid} to {storage}' + (f' ({upid})' if upid else ''))
        return 0

    return _run_guard(db, conn, plan, t, ('pve',), 'backup', f'Proxmox VE backup guest {vmid} to {storage}', out, work)


changes.register('api-pve-backup', {
    'group': 'Platform APIs', 'label': 'Proxmox VE: start guest backup',
    'fields': [
        F('vmid', 'vmid', 'Guest VMID', required=True, placeholder='100'),
        F('storage', 'name', 'Backup storage', required=True, placeholder='pbs-main'),
        F('mode', 'choice', 'Mode', options=['snapshot', 'suspend', 'stop'], required=True, default='snapshot'),
        F('compress', 'choice', 'Compression', options=['zstd', 'lzo', 'gzip', '0'], required=True, default='zstd'),
    ],
    'help': 'Starts a Proxmox VE vzdump backup of a guest to a backup storage through its API connection (requires action "backup" / VM.Backup + Datastore.AllocateSpace).',
}, (), lambda p: f'Proxmox VE backup guest {p["vmid"]} to {p["storage"]}',
    _check_pve_backup, _ansible_refuse('Proxmox VE guest backup'))
changes.CONTROLLER['api-pve-backup'] = _run_pve_backup


# ── 5. Proxmox Backup Server: restore-test (verify snapshot) ──────────
def _check_pbs_common(conn, h, p, action: str, say) -> dict | None:
    row = _row(conn, (h or {}).get('name'), ('pbs',), action, say)
    if not row:
        return None
    if row.get('read_at'):
        stores = {o.get('name') for o in apiread.objects(conn, row['conn_id'], 'datastore')}
        if stores and p['datastore'] not in stores:
            say('warn', f'datastore {p["datastore"]} was not in the last read of {row["name"]}')
    say('note', f'runs in the controller through {row["name"]} (action {action}), recorded in the audit log')
    return row


def _run_pbs_restore_test(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    p = t['params']
    store, btype, bid = p['datastore'], p['backup_type'], p['backup_id']
    ns = p.get('namespace') or ''

    def work(row, client):
        q = {'ns': ns} if ns else {}
        snaps = apipbs.parse_snapshots(client.get(f'/admin/datastore/{client.seg(store)}/snapshots', **q))['snapshots']
        group = [s for s in snaps if s['type'] == btype and s['id'] == bid]
        if not group:
            _say(out, 'conflict', f'no {btype}/{bid} snapshots found in datastore {store}' + (f' (ns {ns})' if ns else ''))
            return 1
        if p.get('backup_time'):
            want_time = int(p['backup_time'])
            target = next((s for s in group if s['time'] == want_time), None)
            if not target:
                _say(out, 'conflict', f'snapshot {btype}/{bid}/{want_time} not found in datastore {store}')
                return 1
        else:
            target = max(group, key=lambda s: s['time'])
        if 'restore-test' not in row['actions']:
            _say(out, 'conflict', _readonly_text(row['name'], 'restore-test'))
            return 1
        if mode != 'apply':
            _say(out, 'missing', f'would: verify snapshot {btype}/{bid}/{target["time"]} in datastore {store}' + (f' (last verify: {target.get("verify") or "never"})' if target else ''))
            return 0
        path = f'/admin/datastore/{client.seg(store)}/verify'
        body: dict = {'backup-type': btype, 'backup-id': bid, 'backup-time': target['time']}
        if ns:
            body['ns'] = ns
        detail = {'connection': row['name'], 'kind': 'pbs', 'action': 'restore-test', 'path': path,
                  'datastore': store, 'backup_type': btype, 'backup_id': bid, 'backup_time': target['time'],
                  'plan': plan.get('id'), 'step': t['id']}
        upid = _upid(_write_http(db, conn, row, client, actor, t['host'], detail, path, body, 'restore-test'))
        _say(out, '->', f'started PBS verify for {btype}/{bid}/{target["time"]} in {store}' + (f' ({upid})' if upid else ''))
        return 0

    return _run_guard(db, conn, plan, t, ('pbs',), 'restore-test', f'PBS verify {btype}/{bid} in {store}', out, work)


changes.register('api-pbs-restore-test', {
    'group': 'Platform APIs', 'label': 'PBS: integrity verify of a backup snapshot',
    'fields': [
        F('datastore', 'name', 'Datastore', required=True, placeholder='backups'),
        F('backup_type', 'choice', 'Backup type', options=['vm', 'ct', 'host'], required=True, default='vm'),
        F('backup_id', 'name', 'Backup ID', required=True, placeholder='100'),
        F('backup_time', 'epoch', 'Backup timestamp (empty: latest)', placeholder='1700000000'),
        F('namespace', 'pbsns', 'Namespace (optional)', placeholder='prod'),
    ],
    'help': 'Starts a server-side integrity verify of a Proxmox Backup Server snapshot: PBS reads every chunk back and checks it. It restores nothing (requires action "restore-test" / Datastore.Verify on the datastore).',
}, (), lambda p: f'PBS verify {p["backup_type"]}/{p["backup_id"]} in {p["datastore"]}',
    lambda conn, c, h, p, say: _check_pbs_common(conn, h, p, 'restore-test', say),
    _ansible_refuse('PBS snapshot verification'))
changes.CONTROLLER['api-pbs-restore-test'] = _run_pbs_restore_test


# ── 6. Proxmox Backup Server: backup (run sync job or pull) ───────────
def _validate_pbs_backup(p: dict, where: str) -> None:
    if not p.get('sync_job') and not (p.get('remote') and p.get('remote_store')):
        raise ValueError(f'{where}: give either a Sync job ID, or both Remote and Remote datastore')


def _run_pbs_backup(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    p = t['params']
    store, job, remote, rstore = p['datastore'], p.get('sync_job') or '', p.get('remote') or '', p.get('remote_store') or ''
    ns = p.get('namespace') or ''

    def work(row, client):
        usage = apipbs.parse_usage(client.get('/status/datastore-usage'))['datastores']
        if not any(d['store'] == store for d in usage):
            _say(out, 'conflict', f'datastore {store} is not visible on {row["name"]}')
            return 1
        if 'backup' not in row['actions']:
            _say(out, 'conflict', _readonly_text(row['name'], 'backup'))
            return 1
        if mode != 'apply':
            if job:
                _say(out, 'missing', f'would: run PBS sync job {job} into datastore {store}')
            else:
                _say(out, 'missing', f'would: pull from {remote}:{rstore} into PBS datastore {store}')
            return 0
        if job:
            path = f'/admin/sync/{client.seg(job)}/run'
            body: dict = {}
            detail = {'connection': row['name'], 'kind': 'pbs', 'action': 'backup', 'path': path,
                      'datastore': store, 'sync_job': job, 'plan': plan.get('id'), 'step': t['id']}
        else:
            # PBS pulls through the top-level POST /pull, which names the target datastore in its body (there is no
            # /admin/datastore/STORE/pull): Datastore.Backup on the store and Remote.Read on the remote
            path = '/pull'
            body = {'store': store, 'remote': remote, 'remote-store': rstore}
            if ns:
                body['ns'] = ns
            detail = {'connection': row['name'], 'kind': 'pbs', 'action': 'backup', 'path': path,
                      'datastore': store, 'remote': remote, 'remote_store': rstore, 'plan': plan.get('id'), 'step': t['id']}
        upid = _upid(_write_http(db, conn, row, client, actor, t['host'], detail, path, body, 'backup'))
        what = f'sync job {job}' if job else f'pull {remote}:{rstore} -> {store}'
        _say(out, '->', f'started PBS {what}' + (f' ({upid})' if upid else ''))
        return 0

    return _run_guard(db, conn, plan, t, ('pbs',), 'backup', f'PBS backup/sync into {store}', out, work)


changes.VALIDATE['api-pbs-backup'] = _validate_pbs_backup
changes.register('api-pbs-backup', {
    'group': 'Platform APIs', 'label': 'PBS: run backup sync or pull',
    'fields': [
        F('datastore', 'name', 'Target datastore', required=True, placeholder='backups'),
        F('sync_job', 'name', 'Sync job ID (or leave empty to pull from remote)', placeholder='s-offsite-1'),
        F('remote', 'name', 'Remote name (for ad-hoc pull)', placeholder='dc1-pbs'),
        F('remote_store', 'name', 'Remote datastore (for ad-hoc pull)', placeholder='backups'),
        F('namespace', 'pbsns', 'Namespace (optional)'),
    ],
    'help': 'Starts a configured PBS sync job, or pulls snapshots from a remote into a datastore (requires action "backup": Datastore.Backup on the datastore and Remote.Read on the remote; Datastore.Prune too for a job that removes vanished snapshots).',
}, (), lambda p: f'PBS sync {p["sync_job"]}' if p.get('sync_job') else f'PBS pull {p.get("remote")}:{p.get("remote_store")} → {p["datastore"]}',
    lambda conn, c, h, p, say: _check_pbs_common(conn, h, p, 'backup', say),
    _ansible_refuse('PBS sync/backup'))
changes.CONTROLLER['api-pbs-backup'] = _run_pbs_backup


# ── 7. TrueNAS: snapshot / replication (WebSocket JSON-RPC) ───────────
def _validate_truenas_snapshot(p: dict, where: str) -> None:
    if p['op'] in ('create', 'delete'):
        if not p.get('dataset') or not p.get('snapshot'):
            raise ValueError(f'{where}: dataset and snapshot name are required for {p["op"]}')
    elif p['op'] == 'replicate':
        if not p.get('task_id'):
            raise ValueError(f'{where}: replication task ID is required for replicate')


def _check_truenas_snapshot(conn, c, h, p, say):
    row = _row(conn, (h or {}).get('name'), ('truenas',), 'snapshot', say)
    if not row:
        return
    if row.get('read_at') and p['op'] in ('create', 'delete') and p.get('dataset'):
        ds = {o.get('name') for o in apiread.objects(conn, row['conn_id'], 'dataset')}
        if ds and p['dataset'] not in ds:
            say('warn', f'dataset {p["dataset"]} was not in the last read of {row["name"]}')
    say('note', f'runs in the controller over TrueNAS WebSocket JSON-RPC through {row["name"]} (action snapshot), recorded in the audit log')


def _run_truenas_snapshot(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    p = t['params']
    op = p['op']
    title_text = (f'TrueNAS run replication task {p["task_id"]}' if op == 'replicate'
                  else f'TrueNAS {op} snapshot {p["dataset"]}@{p["snapshot"]}')

    def work(row, client):
        if op in ('create', 'delete'):
            snap_id = f'{p["dataset"]}@{p["snapshot"]}'
            found = client.call('pool.snapshot.query', [['id', '=', snap_id]]) or []
            exists = bool(found)
            if op == 'create' and exists:
                _say(out, 'ok', f'snapshot {snap_id} already exists on {row["name"]}')
                return 0
            if op == 'delete' and not exists:
                _say(out, 'ok', f'snapshot {snap_id} is already absent on {row["name"]}')
                return 0
            if 'snapshot' not in row['actions']:
                _say(out, 'conflict', _readonly_text(row['name'], 'snapshot'))
                return 1
            if mode != 'apply':
                _say(out, 'missing', f'would: {op} ZFS snapshot {snap_id}' + (' (recursive)' if op == 'create' and p.get('recursive') else ''))
                return 0
            detail = {'connection': row['name'], 'kind': 'truenas', 'action': 'snapshot', 'op': op,
                      'snapshot': snap_id, 'plan': plan.get('id'), 'step': t['id']}
            if op == 'create':
                _write_ws(db, conn, row, client, actor, t['host'], detail, 'pool.snapshot.create',
                          {'dataset': p['dataset'], 'name': p['snapshot'], 'recursive': bool(p.get('recursive'))}, action='snapshot')
                _say(out, '->', f'created ZFS snapshot {snap_id} on {row["name"]}')
            else:
                _write_ws(db, conn, row, client, actor, t['host'], detail, 'pool.snapshot.delete', snap_id, action='snapshot')
                _say(out, '->', f'deleted ZFS snapshot {snap_id} on {row["name"]}')
            return 0
        task_id = int(p['task_id'])
        tasks = client.call('replication.query', [['id', '=', task_id]]) or []
        if not tasks:
            _say(out, 'conflict', f'replication task {task_id} was not found on {row["name"]}')
            return 1
        if 'snapshot' not in row['actions']:
            _say(out, 'conflict', _readonly_text(row['name'], 'snapshot'))
            return 1
        tname = (tasks[0].get('name') if isinstance(tasks[0], dict) else None) or f'#{task_id}'
        if mode != 'apply':
            _say(out, 'missing', f'would: start TrueNAS replication task {tname} (id {task_id})')
            return 0
        detail = {'connection': row['name'], 'kind': 'truenas', 'action': 'snapshot', 'op': 'replicate',
                  'task_id': task_id, 'plan': plan.get('id'), 'step': t['id']}
        _write_ws(db, conn, row, client, actor, t['host'], detail, 'replication.run', task_id, action='snapshot')
        _say(out, '->', f'started TrueNAS replication task {tname} (id {task_id})')
        return 0

    return _run_guard(db, conn, plan, t, ('truenas',), 'snapshot', title_text, out, work)


changes.VALIDATE['api-truenas-snapshot'] = _validate_truenas_snapshot
changes.register('api-truenas-snapshot', {
    'group': 'Platform APIs', 'label': 'TrueNAS: ZFS snapshot or replication',
    'fields': [
        F('op', 'choice', 'Operation', options=['create', 'delete', 'replicate'], required=True, default='create'),
        F('dataset', 'dataset', 'Dataset (create / delete)', placeholder='tank/data'),
        F('snapshot', 'name', 'Snapshot name (create / delete)', placeholder='pre-upgrade'),
        F('recursive', 'bool', 'Include child datasets (create only)', default=False),
        F('task_id', 'number', 'Replication task ID (replicate only)', placeholder='1'),
    ],
    'help': 'Creates or deletes a ZFS snapshot or starts a replication task over TrueNAS WebSocket JSON-RPC (requires action "snapshot" / REPLICATION_ADMIN).',
}, (), lambda p: (f'TrueNAS run replication task {p["task_id"]}' if p.get('op') == 'replicate'
                  else f'TrueNAS {p["op"]} snapshot {p.get("dataset")}@{p.get("snapshot")}'),
    _check_truenas_snapshot, _ansible_refuse('TrueNAS snapshot/replication'))
changes.CONTROLLER['api-truenas-snapshot'] = _run_truenas_snapshot


# ── 8 & 9. Xen Orchestra: snapshot & power ────────────────────────────
def _check_xo_vm(conn, h, p, action: str, say) -> dict | None:
    row = _row(conn, (h or {}).get('name'), ('xo',), action, say)
    if not row:
        return None
    if row.get('read_at'):
        vms = {o['ref']: o for o in apiread.objects(conn, row['conn_id'], 'vm')}
        if vms and p['vm'] not in vms:
            say('warn', f'VM {p["vm"]} was not in the last read of {row["name"]}')
        elif p['vm'] in vms:
            say('ok', f'VM {vms[p["vm"]].get("name") or p["vm"]} ({vms[p["vm"]].get("state") or "unknown"})')
    say('note', f'runs in the controller through {row["name"]} (action {action}), recorded in the audit log')
    return row


def _xo_get_vm(client, vm_id: str) -> dict | None:
    doc = apiparse._load(client.get(f'/vms/{client.seg(vm_id)}', fields='id,name_label,power_state'))
    return doc if isinstance(doc, dict) and doc.get('id') else None


def _run_xo_snapshot(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    p = t['params']
    vm_id, snap_name = p['vm'], p['name']

    def work(row, client):
        vm = _xo_get_vm(client, vm_id)
        if not vm:
            _say(out, 'conflict', f'{row["name"]} does not show VM {vm_id}')
            return 1
        if 'snapshot' not in row['actions']:
            _say(out, 'conflict', _readonly_text(row['name'], 'snapshot'))
            return 1
        label = vm.get('name_label') or vm_id
        if mode != 'apply':
            _say(out, 'missing', f'would: snapshot Xen Orchestra VM {label} ({vm_id}) as {snap_name}')
            return 0
        path = f'/vms/{client.seg(vm_id)}/actions/snapshot'
        detail = {'connection': row['name'], 'kind': 'xo', 'action': 'snapshot', 'path': path,
                  'vm': vm_id, 'snapshot_name': snap_name, 'plan': plan.get('id'), 'step': t['id']}
        # the REST API's snapshot action takes the new snapshot's name as name_label, as every XO object names itself
        res = _write_http(db, conn, row, client, actor, t['host'], detail, path, {'name_label': snap_name}, 'snapshot', query={'sync': 'true'})
        snap_id = apixo.parse_created(res).get('id')
        _say(out, '->', f'created snapshot {snap_name} of VM {label}' + (f' ({snap_id})' if snap_id else ''))
        return 0

    return _run_guard(db, conn, plan, t, ('xo',), 'snapshot', f'Xen Orchestra snapshot VM {vm_id[:13]} as {snap_name}', out, work)


changes.register('api-xo-snapshot', {
    'group': 'Platform APIs', 'label': 'Xen Orchestra: snapshot VM',
    'fields': [
        F('vm', 'xouuid', 'VM UUID', required=True, placeholder='f07ab729-c0e8-721c-45ec-f11276377030'),
        F('name', 'text', 'Snapshot name', required=True, placeholder='pre-upgrade'),
    ],
    'help': 'Takes a snapshot of a Xen Orchestra VM through its REST API (requires action "snapshot" / vm:snapshot).',
}, (), lambda p: f'Xen Orchestra snapshot VM {p["vm"][:13]} as {p["name"]}',
    lambda conn, c, h, p, say: _check_xo_vm(conn, h, p, 'snapshot', say),
    _ansible_refuse('Xen Orchestra VM snapshot'))
changes.CONTROLLER['api-xo-snapshot'] = _run_xo_snapshot


def _run_xo_power(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    p = t['params']
    vm_id, op = p['vm'], p['op']

    def work(row, client):
        vm = _xo_get_vm(client, vm_id)
        if not vm:
            _say(out, 'conflict', f'{row["name"]} does not show VM {vm_id}')
            return 1
        label = vm.get('name_label') or vm_id
        state = str(vm.get('power_state') or '')
        if op == 'start' and state.lower() == 'running':
            _say(out, 'ok', f'VM {label} ({vm_id}) is already running')
            return 0
        if op == 'clean_shutdown' and state.lower() == 'halted':
            _say(out, 'ok', f'VM {label} ({vm_id}) is already halted')
            return 0
        if 'power' not in row['actions']:
            _say(out, 'conflict', _readonly_text(row['name'], 'power'))
            return 1
        if mode != 'apply':
            _say(out, 'missing', f'would: {op} Xen Orchestra VM {label} ({vm_id}, currently {state or "unknown"})')
            return 0
        path = f'/vms/{client.seg(vm_id)}/actions/{op}'
        detail = {'connection': row['name'], 'kind': 'xo', 'action': 'power', 'path': path,
                  'vm': vm_id, 'op': op, 'plan': plan.get('id'), 'step': t['id']}
        _write_http(db, conn, row, client, actor, t['host'], detail, path, {}, 'power', query={'sync': 'true'})
        _say(out, '->', f'requested {op} for Xen Orchestra VM {label} ({vm_id})')
        return 0

    return _run_guard(db, conn, plan, t, ('xo',), 'power', f'Xen Orchestra {op} VM {vm_id[:13]}', out, work)


changes.register('api-xo-power', {
    'group': 'Platform APIs', 'label': 'Xen Orchestra: VM power action',
    'fields': [
        F('vm', 'xouuid', 'VM UUID', required=True, placeholder='f07ab729-c0e8-721c-45ec-f11276377030'),
        F('op', 'choice', 'Action', options=['start', 'clean_shutdown', 'clean_reboot'], required=True, default='start'),
    ],
    'help': 'Starts, cleanly shuts down, or cleanly reboots a Xen Orchestra VM through its REST API (requires action "power" / vm:start, vm:shutdown:clean and vm:reboot:clean).',
}, (), lambda p: f'Xen Orchestra {p["op"]} VM {p["vm"][:13]}',
    lambda conn, c, h, p, say: _check_xo_vm(conn, h, p, 'power', say),
    _ansible_refuse('Xen Orchestra VM power action'))
changes.CONTROLLER['api-xo-power'] = _run_xo_power


# ── 10. Dockhand / Portainer / Komodo: redeploy stack or deployment ───
PANEL_KINDS = ('dockhand', 'portainer', 'komodo')


def _check_stack_redeploy(conn, c, h, p, say):
    row = _row(conn, (h or {}).get('name'), PANEL_KINDS, 'redeploy', say)
    if not row:
        return
    if row['kind'] != 'komodo' and p.get('resource') == 'deployment':
        say('note', f'{row["title"]} redeploys stacks; resource=deployment only applies to Komodo')
    if row.get('read_at'):
        objs = apiread.objects(conn, row['conn_id'])
        names = {str(o.get('name') or '') for o in objs} | {str(o.get('ref') or '') for o in objs}
        if names and p['stack'] not in names:
            say('warn', f'{p["stack"]} was not in the last read of {row["name"]}')
    say('note', f'runs in the controller through {row["name"]} ({row["title"]}, action redeploy), recorded in the audit log')


def _run_stack_redeploy(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    p = t['params']
    target = p['stack']
    env_hint = p.get('environment') or ''
    resource = p.get('resource') or 'stack'
    portainer_mode = p.get('mode') or 'redeploy'
    pull = bool(p.get('pull', True))

    def work(row, client):
        kind = row['kind']
        if kind == 'dockhand':
            envs = apidockhand.parse_environments(client.get('/environments'))['environments']
            env_id = None
            if env_hint:
                hit = next((e for e in envs if str(e['id']) == env_hint or e['name'] == env_hint), None)
                if not hit:
                    _say(out, 'conflict', f'environment {env_hint} not found on Dockhand connection {row["name"]}')
                    return 1
                env_id = hit['id']
            elif len(envs) == 1:
                env_id = envs[0]['id']
            else:
                # several environments can each hold a stack of this name: guessing one could redeploy the wrong host's stack
                if not envs:
                    _say(out, 'conflict', f'{row["name"]} sees no environment: the token cannot reach the stack {target}')
                    return 1
                names = ', '.join(e['name'] or str(e['id']) for e in envs[:10])
                _say(out, 'conflict', f'{row["name"]} has {len(envs)} environments ({names}): name the environment the stack {target} is in')
                return 1
            stacks = apidockhand.parse_stacks(client.get('/stacks', **({'env': env_id} if env_id is not None else {})))['stacks']
            if not any(s['name'] == target for s in stacks):
                _say(out, 'conflict', f'stack {target} not found on Dockhand connection {row["name"]}')
                return 1
            if 'redeploy' not in row['actions']:
                _say(out, 'conflict', _readonly_text(row['name'], 'redeploy'))
                return 1
            if mode != 'apply':
                _say(out, 'missing', f'would: redeploy Dockhand stack {target}' + (f' in environment {env_id}' if env_id is not None else ''))
                return 0
            path = f'/stacks/{client.seg(target)}/redeploy'
            query = {'env': str(env_id)} if env_id is not None else None
            detail = {'connection': row['name'], 'kind': 'dockhand', 'action': 'redeploy', 'path': path,
                      'stack': target, 'environment': env_id, 'plan': plan.get('id'), 'step': t['id']}
            _write_http(db, conn, row, client, actor, t['host'], detail, path, {'pull': pull}, 'redeploy', query=query)
            _say(out, '->', f'redeployed Dockhand stack {target}')
            return 0

        if kind == 'portainer':
            stacks = apiportainer.parse_stacks(client.get('/stacks'))['stacks']
            hit = next((s for s in stacks if (str(s['id']) == target or s['name'] == target)
                        and (not env_hint or str(s['environment']) == env_hint)), None)
            if not hit or hit.get('id') is None:
                _say(out, 'conflict', f'stack {target} not found on Portainer connection {row["name"]}')
                return 1
            if 'redeploy' not in row['actions']:
                _say(out, 'conflict', _readonly_text(row['name'], 'redeploy'))
                return 1
            sid, eid = hit['id'], hit.get('environment')
            if portainer_mode != 'start' and not hit.get('git'):
                # Portainer's git redeploy only exists for a stack it deployed from a repository; a stack made from a pasted or
                # uploaded compose file has none to pull from, and Portainer answers it with an error
                _say(out, 'conflict', f'Portainer stack {hit["name"]} (id {sid}) was not deployed from git: it cannot be redeployed from its '
                                      'repository. Use mode start, or update it in Portainer')
                return 1
            if mode != 'apply':
                _say(out, 'missing', f'would: {portainer_mode} Portainer stack {hit["name"]} (id {sid}, endpoint {eid})')
                return 0
            query = {'endpointId': str(eid)} if eid is not None else None
            if portainer_mode == 'start':
                path, method, body = f'/stacks/{sid}/start', 'POST', {}
            else:
                # Portainer copies this body into the stack: a body of pullImage alone would empty its variables, reset its branch
                # and drop its git credentials. So the stack is read first and its own settings sent back, held in memory only
                path, method = f'/stacks/{sid}/git/redeploy', 'PUT'
                body = apiportainer.redeploy_body(client.get(f'/stacks/{sid}'), pull)
                if body is None:
                    _say(out, 'conflict', f'Portainer did not return the git settings of stack {hit["name"]} (id {sid}): nothing was sent')
                    return 1
            detail = {'connection': row['name'], 'kind': 'portainer', 'action': 'redeploy', 'path': path, 'method': method,
                      'stack': hit['name'], 'stack_id': sid, 'environment': eid, 'plan': plan.get('id'), 'step': t['id']}
            _write_http(db, conn, row, client, actor, t['host'], detail, path, body, 'redeploy', query=query, method=method)
            _say(out, '->', f'{portainer_mode} requested for Portainer stack {hit["name"]} (id {sid})')
            return 0

        # Komodo
        if resource == 'deployment':
            items = apikomodo.parse_deployments(client.post_read('/read/ListDeployments'))['deployments']
            hit = next((d for d in items if d['name'] == target or d['id'] == target), None)
            if not hit:
                _say(out, 'conflict', f'deployment {target} not found on Komodo connection {row["name"]}')
                return 1
            path, body = '/execute/Deploy', {'deployment': hit['name']}
        else:
            items = apikomodo.parse_stacks(client.post_read('/read/ListStacks'))['stacks']
            hit = next((s for s in items if s['name'] == target or s['id'] == target), None)
            if not hit:
                _say(out, 'conflict', f'stack {target} not found on Komodo connection {row["name"]}')
                return 1
            path, body = '/execute/DeployStack', {'stack': hit['name']}
        if 'redeploy' not in row['actions']:
            _say(out, 'conflict', _readonly_text(row['name'], 'redeploy'))
            return 1
        if mode != 'apply':
            _say(out, 'missing', f'would: redeploy Komodo {resource} {hit["name"]} via {path}')
            return 0
        detail = {'connection': row['name'], 'kind': 'komodo', 'action': 'redeploy', 'path': path,
                  'resource': resource, 'target': hit['name'], 'plan': plan.get('id'), 'step': t['id']}
        _write_http(db, conn, row, client, actor, t['host'], detail, path, body, 'redeploy')
        _say(out, '->', f'redeployed Komodo {resource} {hit["name"]}')
        return 0

    return _run_guard(db, conn, plan, t, PANEL_KINDS, 'redeploy', f'Redeploy {resource} {target}', out, work)


changes.register('api-stack-redeploy', {
    'group': 'Platform APIs', 'label': 'Redeploy stack (Dockhand / Portainer / Komodo)',
    'fields': [
        F('stack', 'name', 'Stack or deployment name / ID', required=True, placeholder='media'),
        F('environment', 'name', 'Environment (Dockhand: its name or ID, needed when it has several) or endpoint ID (Portainer)', placeholder='1'),
        F('resource', 'choice', 'Resource kind (Komodo)', options=['stack', 'deployment'], required=True, default='stack'),
        F('mode', 'choice', 'Portainer mode', options=['redeploy', 'start'], required=True, default='redeploy'),
        F('pull', 'bool', 'Pull latest images', default=True),
    ],
    'help': 'Redeploys a stack (or Komodo deployment) through a Dockhand, Portainer, or Komodo API connection (requires action "redeploy").',
}, (), lambda p: f'Redeploy {p.get("resource") or "stack"} {p["stack"]}',
    _check_stack_redeploy, _ansible_refuse('Stack redeploy'))
changes.CONTROLLER['api-stack-redeploy'] = _run_stack_redeploy


# Every step above was written from the platforms' API documentation and checked against tests/apifake.py, a fake that answers what a
# test tells it to: none has run against a real platform (the lab tier that would prove them, tests/lab/tiers_api.py, has not run). Each
# says so in its help, in the stage form and in the plan check, as the permission guide does, until a lab run proves it. Xen Orchestra's
# create-vm (steps_xo.py) was proved on sf-xcp (CT-13) and is not marked. platform_api tells the UI which steps run through a
# connection, so a stage link (/#/topo/changes?stage=TYPE&target=api:NAME) can only open one of these.
LAB = 'not lab-tested'
for _type in sorted(set(ACTION_STEPS.values())):
    changes.TYPES[_type]['platform_api'] = True
    if _type != steps_xo.KIND:
        changes.TYPES[_type]['lab'] = LAB
        changes.TYPES[_type]['help'] += (' Not lab-tested: written from the platform\'s API documentation and checked against a test '
                                         'fake only, so read the report before you apply it.')
