"""The operator's own security policy, and the detection and containment built on it: waivers, custom compliance profiles, drift,
retention policies, evidence, identity anomalies, Falco, YARA, playbooks, dashboards, offline bundles, ban tiers and thresholds.

security.py's two rules hold here too. Every number comes from a measurement. A row means it happened: what acts on a host goes
through deploy.run, takes preview, report and apply, and is recorded only when the run on the host confirmed it. A policy here can
add a hold, drop a client or stage a plan. Nothing a host reports can release a hold, disarm anything or clear an alarm.

A waiver hides a finding from the count, with a reason, a name and an end date. It does not make the finding go away, and the page
still shows it. Nothing here certifies anything: an evidence file is a signed record of what was measured and done, for an auditor
to weigh. Only an auditor can attest.
"""
from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
import re
import shlex
import time
import uuid

from . import alerts, branding, changes, deploy, errlog, hostaction, names, readings, secscripts as sx, security
from .db import Conn, loads
from .scriptkit import HELPERS, PACKAGES, need_line

NOW = lambda: int(time.time())  # noqa: E731
DRIFT = 'security.drift.'
RECONVERGE_AUTO = 'security.reconverge_auto.'      # per host: a drift stages its own re-converge plan, which a person still applies
THRESHOLDS = 'security.thresholds'
AVC_NOISE = 'security.avc_noise'
CONTEXT_MAP = 'security.context_map'
SCAN_FILTERS = 'security.scan_filters'
AIDE_WATCH = 'security.aide_watch'
BAN_TIERS = 'security.ban_tiers'
PLAYBOOK_CURSOR = 'security.playbook_cursor'
IDENTITY = 'security.identity.'
FALCO_RULES = 'security.falco_rules'
FREEZES = 'security.freezes'
READING_KEEP = 400
LATERAL = ('/etc/shadow', '/etc/gshadow', '/root/', '/etc/ssh/', '/etc/sudoers')
DEFAULT_BAN_TIERS = {'1': {'label': 'Probe or suspicious churn', 'minutes': 15}, '2': {'label': 'Decoy changed', 'minutes': 1440}, '3': {'label': 'Active encryption', 'minutes': 0}}
DEFAULT_SCAN_FILTERS = {'skip_over_mb': 500, 'skip_ext': ['.mkv', '.iso', '.tar', '.mp4', '.mov'], 'deep_ext': ['.exe', '.elf', '.sh', '.bat', '.ps1', '.docm', '.xlsm', '.zip', '.7z']}
PROFILE_PRESETS = {
    'tier-1-core-storage': {'base': 'cis-l2', 'label': 'Core storage appliance: strict', 'overrides': {'target_lynis': 85, 'min_worm_days': 14}},
    'tier-2-remote-backup': {'base': 'cis-l1', 'label': 'Remote backup node: smallest attack surface', 'overrides': {'target_lynis': 80, 'min_worm_days': 30, 'add': ['fence', 'worm']}},
    'tier-3-lab': {'base': 'cis-l1', 'label': 'Lab or development node: softened', 'overrides': {'target_lynis': 60, 'min_worm_days': 7, 'drop': ['aide']}},
}


# ── waivers ──────────────────────────────────────────────────────────
def list_waivers(conn: Conn, host: str | None = None, include_expired: bool = False) -> list[dict]:
    now = NOW()
    rows = conn.all('SELECT id, host, finding, reason, approver, expires_at, created_at FROM security_waivers ORDER BY created_at DESC')
    out = [{'id': r[0], 'host': r[1], 'finding': r[2], 'reason': r[3], 'approver': r[4], 'expires_at': r[5], 'created_at': r[6], 'expired': bool(r[5] and r[5] <= now)} for r in rows]
    if host:
        out = [w for w in out if w['host'] in ('*', host)]
    return out if include_expired else [w for w in out if not w['expired']]


def waived(conn: Conn, host: str) -> dict:
    return {w['finding']: w for w in list_waivers(conn, host)}


def save_waiver(conn: Conn, body: dict, actor: str) -> dict:
    host = '*' if body.get('host') == '*' else hostaction.known_host(conn, body.get('host'))
    finding = str(body.get('finding') or '').strip()
    if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,60}', finding):
        raise ValueError('a waiver names a compliance check or a Lynis finding, such as sysctl or KRNL-6000')
    reason = hostaction.clean_text(body.get('reason') or '', 500).strip()
    if len(reason) < 8:
        raise ValueError('a waiver needs a real reason: someone will ask')
    days = hostaction.int_or(body.get('days'), 0)
    if days is None or not 1 <= days <= 730:
        raise ValueError('a waiver ends, in 1 to 730 days')
    now = NOW()
    conn.execute("""INSERT INTO security_waivers (host, finding, reason, approver, expires_at, created_at) VALUES (:h, :f, :r, :a, :e, :t)
                    ON CONFLICT (host, finding) DO UPDATE SET reason = excluded.reason, approver = excluded.approver, expires_at = excluded.expires_at, created_at = excluded.created_at""",
                 {'h': host, 'f': finding, 'r': reason, 'a': actor, 'e': now + days * 86400, 't': now})
    return {'ok': True, 'host': host, 'finding': finding, 'expires_at': now + days * 86400}


def delete_waiver(conn: Conn, waiver_id: int):
    conn.execute('DELETE FROM security_waivers WHERE id = :i', {'i': waiver_id})


# ── profiles: a standard, adjusted. What is ours is labelled as ours ─
def list_profiles(conn: Conn) -> list[dict]:
    return [{'id': r[0], 'name': r[1], 'base': r[2], 'overrides': loads(r[3]) or {}, 'updated_at': r[4]} for r in conn.all('SELECT id, name, base, overrides_json, updated_at FROM security_profiles ORDER BY name')]


def save_profile(conn: Conn, body: dict, actor: str) -> dict:
    name = str(body.get('name') or '').strip()
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}', name):
        raise ValueError('a profile needs a plain name')
    base = str(body.get('base') or '')
    if base not in security.STANDARDS:
        raise ValueError(f'no such standard: {base[:40]}')
    o = body.get('overrides') or {}
    clean = {}
    for key, lo, hi in (('target_lynis', 0, 100), ('min_worm_days', 0, 3650)):
        if o.get(key) not in (None, ''):
            v = hostaction.int_or(o[key])
            if v is None or not lo <= v <= hi:
                raise ValueError(f'{key} is {lo} to {hi}')
            clean[key] = v
    for key in ('add', 'drop'):
        vals = [str(x) for x in o.get(key) or []]
        bad = [x for x in vals if x not in security.CHECKS]
        if bad:
            raise ValueError(f'no such check: {bad[0][:40]}')
        if vals:
            clean[key] = vals
    now = NOW()
    conn.execute("""INSERT INTO security_profiles (name, base, overrides_json, created_by, updated_at) VALUES (:n, :b, :o, :a, :t)
                    ON CONFLICT (name) DO UPDATE SET base = excluded.base, overrides_json = excluded.overrides_json, updated_at = excluded.updated_at""",
                 {'n': name, 'b': base, 'o': json.dumps(clean), 'a': actor, 't': now})
    return {'ok': True, 'name': name, 'id': f'custom:{name}'}


def delete_profile(conn: Conn, profile_id: int) -> dict:
    """Refused while a host is measured against it: that host's compliance and drift would stop with 'no such profile'."""
    name = conn.scalar('SELECT name FROM security_profiles WHERE id = :i', {'i': profile_id})
    if name is None:
        raise LookupError('no such profile')
    using = sorted(k.split(':', 1)[1] for k, v in conn.all("SELECT key, value_json FROM settings WHERE key LIKE 'security.profile:%'") if loads(v) == f'custom:{name}')
    if using:
        raise ValueError(f'{name} is the profile of {", ".join(using[:5])}: set the baseline there with another standard first')
    conn.execute('DELETE FROM security_profiles WHERE id = :i', {'i': profile_id})
    return {'ok': True, 'name': name}


def std_for(conn: Conn, profile: str) -> dict:
    """A built-in standard, or a custom profile laid over one. Thresholds are StorageForge's suggestions either way: no standard sets them."""
    if profile in security.STANDARDS:
        return security.STANDARDS[profile]
    if profile.startswith('preset:') and profile[7:] in PROFILE_PRESETS:
        spec = PROFILE_PRESETS[profile[7:]]
        name, base, o = spec['label'], spec['base'], spec['overrides']
    elif profile.startswith('custom:'):
        rows = conn.all('SELECT base, overrides_json FROM security_profiles WHERE name = :n', {'n': profile[7:]})
        if not rows:
            raise ValueError(f'no such profile: {profile[:60]}')
        name, base, o = profile[7:], rows[0][0], loads(rows[0][1]) or {}
    else:
        raise ValueError(f'no such standard: {profile[:40]}')
    std = security.STANDARDS[base]
    controls = {k: v for k, v in std['controls'].items() if k not in (o.get('drop') or [])}
    for c in o.get('add') or []:
        controls.setdefault(c, f'added by {name}')
    return {'name': f'{name} (on {std["name"]})', 'target_lynis': o.get('target_lynis', std['target_lynis']), 'min_worm_days': o.get('min_worm_days', std['min_worm_days']), 'controls': controls, 'custom': True}


# ── readings over time, and drift ────────────────────────────────────
def record_reading(conn: Conn, host: str, kind: str, value, detail: dict | None = None, at: int | None = None):
    at = at or NOW()
    conn.execute("""INSERT INTO security_readings (host, kind, at, value, detail_json) VALUES (:h, :k, :t, :v, :d)
                    ON CONFLICT (host, kind, at) DO UPDATE SET value = excluded.value, detail_json = excluded.detail_json""",
                 {'h': host, 'k': kind, 't': at, 'v': value, 'd': json.dumps(detail or {})})
    conn.execute("""DELETE FROM security_readings WHERE host = :h AND kind = :k AND at NOT IN
                    (SELECT at FROM security_readings WHERE host = :h AND kind = :k ORDER BY at DESC LIMIT :n)""", {'h': host, 'k': kind, 'n': READING_KEEP})


def trend(conn: Conn, host: str, kind: str, limit: int = 60) -> list[dict]:
    rows = conn.all(f'SELECT at, value FROM security_readings WHERE lower(host) = lower(:h) AND kind = :k ORDER BY at DESC LIMIT {int(limit)}', {'h': host, 'k': kind})
    return [{'at': a, 'value': v} for a, v in reversed(rows)]


def parse_threats(lines: list[str]) -> dict:
    """Live host threat indicators and persistence hashes from MEASURE_BODY @@threats."""
    out: dict = {'deleted_exe': [], 'tmp_exe': [], 'ld_preload': [], 'uid0_users': [], 'promisc': [], 'persistence': {}}
    for line in lines or ():
        f = line.split('\t')
        tag = f[0]
        if tag in ('deleted', 'tmp_exe') and len(f) == 5 and f[1].isdigit():
            path = hostaction.b64text(f[4])
            if path and len(out['deleted_exe'] if tag == 'deleted' else out['tmp_exe']) < 100:
                entry = {'pid': int(f[1]), 'uid': hostaction.int_or(f[2], 0), 'comm': hostaction.clean_text(f[3], 64), 'path': hostaction.clean_text(path, 500)}
                (out['deleted_exe'] if tag == 'deleted' else out['tmp_exe']).append(entry)
        elif tag == 'preload' and len(f) == 2:
            val = hostaction.b64text(f[1])
            if val and len(out['ld_preload']) < 20:
                out['ld_preload'].append(hostaction.clean_text(val, 200))
        elif tag == 'uid0' and len(f) == 2 and f[1] and len(out['uid0_users']) < 20:
            out['uid0_users'].append(hostaction.clean_text(f[1], 64))
        elif tag == 'promisc' and len(f) == 2 and f[1] and len(out['promisc']) < 20:
            out['promisc'].append(hostaction.clean_text(f[1], 64))
        elif tag == 'persist' and len(f) == 3 and names.SHA256_HEX.fullmatch(f[1]):
            path = hostaction.b64text(f[2])
            if path and path.startswith('/') and len(out['persistence']) < 200:
                out['persistence'][hostaction.clean_text(path, 300)] = f[1]
    return out


def persistence_drift(conn: Conn, host: str) -> list[dict]:
    saved = alerts.get_setting(conn, f'security.persistence:{host.lower()}') or {}
    return list(saved.get('drift') or [])


def _evaluate_threats(conn: Conn, host: str, data: dict, at: int):
    th = data.get('threats') or {}
    if 'threats' in data:
        cur = th.get('persistence') or {}
        pkey = f'security.persistence:{host.lower()}'
        saved = alerts.get_setting(conn, pkey)
        if saved is None:
            alerts.set_setting(conn, pkey, {'baseline': cur, 'drift': [], 'at': at}, 'measure')
        else:
            prev = saved.get('baseline') or {}
            diff = ([{'path': p, 'kind': 'added'} for p in sorted(cur) if p not in prev]
                    + [{'path': p, 'kind': 'changed'} for p in sorted(cur) if p in prev and cur[p] != prev[p]]
                    + [{'path': p, 'kind': 'removed'} for p in sorted(prev) if p not in cur])
            alerts.set_setting(conn, pkey, {'baseline': cur, 'drift': diff, 'at': at}, 'measure')
            if diff:
                summary = f'Persistence files changed on {host}: ' + ', '.join(f'{d["path"]} ({d["kind"]})' for d in diff[:4])
                uid = str(uuid.uuid5(uuid.NAMESPACE_URL, f'persist:{host.lower()}:{at}:{json.dumps(diff, sort_keys=True)}'))
                security.record_event(conn, host, 'persistence_changed', summary, f'path_b64={sx.b64(diff[0]["path"])}', 'measure', at, uid)

        sus_deleted = [d for d in (th.get('deleted_exe') or []) if str(d.get('path') or '').startswith(('/tmp/', '/var/tmp/', '/dev/shm/', '/run/shm/', '/home/', '/root/'))]
        tmp_exe = th.get('tmp_exe') or []
        preload = th.get('ld_preload') or []
        uid0 = th.get('uid0_users') or []
        if tmp_exe or preload or uid0 or sus_deleted:
            parts = []
            if tmp_exe:
                parts.append(f'{len(tmp_exe)} temp-folder binary(ies)')
            if preload:
                parts.append('/etc/ld.so.preload set')
            if uid0:
                parts.append('extra UID-0 user(s): ' + ', '.join(uid0[:3]))
            if sus_deleted:
                parts.append(f'{len(sus_deleted)} deleted suspicious binary(ies)')
            summary = f'Live threat signs on {host}: ' + '; '.join(parts)
            top = (tmp_exe or sus_deleted)[0] if (tmp_exe or sus_deleted) else None
            # the preload lines and user names are what the host holds: escaped, they cannot pose as a pid, client or path field
            detail = f'path_b64={sx.b64(top["path"])};pid={top["pid"]};comm={top["comm"].replace(";", "_").replace("=", "_")}' if top else \
                ', '.join(str(x).replace(';', ',').replace('=', ':') for x in preload[:2] + uid0[:2])
            recent = conn.scalar(
                "SELECT 1 FROM security_events WHERE lower(host) = lower(:h) AND kind = 'rootkit_suspect' AND acknowledged_at IS NULL AND summary = :s AND occurred_at > :t LIMIT 1",
                {'h': host, 's': hostaction.clean_text(summary), 't': at - 3600},
            )
            if not recent:
                uid = str(uuid.uuid5(uuid.NAMESPACE_URL, f'threat:{host.lower()}:{at}'))
                security.record_event(conn, host, 'rootkit_suspect', summary, detail, 'measure', at, uid)
    aide = data.get('aide') or {}
    if aide.get('last_action') == 'check' and aide.get('exit_code') not in (None, 0) and aide.get('last_at'):
        akey = f'security.aide.last:{host.lower()}'
        if alerts.get_setting(conn, akey) != aide['last_at']:
            alerts.set_setting(conn, akey, aide['last_at'], 'measure')
            uid = str(uuid.uuid5(uuid.NAMESPACE_URL, f'aide:{host.lower()}:{aide["last_at"]}'))
            security.record_event(conn, host, 'aide_changed', f'AIDE found filesystem changes on {host} (exit {aide["exit_code"]})',
                                  aide_detail(aide.get('entries') or []), 'measure', aide['last_at'], uid)


def aide_detail(entries: list[str], room: int = 4000) -> str:
    """AIDE's report lines as a JSON list, as many whole lines as fit: a file name can hold '; ', so a joined string could not be
    split back into the files it names (aide_paths)."""
    kept: list[str] = []
    for e in entries:
        if len(json.dumps(kept + [e])) > room:
            break
        kept.append(e)
    return json.dumps(kept)


def kill_threat(db, conn: Conn, body: dict, actor: str) -> dict:
    """Stop a flagged suspicious PID after verifying its /proc comm, and optionally quarantine its executable."""
    host, mode = hostaction.known_host(conn, body.get('host')), hostaction.mode_of(body)
    pid = hostaction.int_or(body.get('pid'), 0) or 0
    if pid <= 1:
        raise ValueError('pid must be greater than 1')
    comm = hostaction.clean_text(body.get('comm') or '', 64).strip()
    path = hostaction.clean_path(body['path'], 'the path') if body.get('path') else ''
    quar = bool(body.get('quarantine'))
    qid = uuid.uuid4().hex
    script = sx.threat_kill_script(pid, comm, path, quar, qid)
    if mode == 'preview':
        return {'ok': True, 'mode': mode, 'host': host, 'pid': pid, 'script': script}
    res = hostaction.run(db, host, script, ['--apply'] if mode == 'apply' else [], ref=f'threat-kill:{pid}', mode=mode, actor=actor, timeout=120)
    output = res.get('output') or ''
    if mode == 'report':
        return {**hostaction.result(res, mode), 'host': host, 'pid': pid}
    killed = bool(re.search(rf'^KILLED_PID {pid}$', output, re.M)) or f'process {pid} is already gone' in output
    qm = re.search(rf'^QUARANTINED {qid} ([0-9a-f]{{64}})$', output, re.M)
    if qm and path:
        from . import clamav
        with conn.tx():
            clamav.mark_quarantined(conn, clamav.open_detection(conn, host, path, f'THREAT:{comm or "proc"}'), qid, qm[1], actor)
    err = None if (res['status'] in deploy.FINISHED and killed) else f'could not stop process {pid}: see the output'
    return {**hostaction.result(res, mode, err), 'host': host, 'pid': pid, 'killed': killed, 'quarantined': bool(qm)}


def after_measure(conn: Conn, host: str, data: dict, at: int):
    """Keeps what makes a trend, picks up what only a measurement carries, and notices a check that passed before and fails now."""
    ly = data.get('lynis') or {}
    if ly.get('hardening_index') is not None:
        record_reading(conn, host, 'lynis', ly['hardening_index'], at=ly.get('at') or at)
    ingest_falco(conn, host, data.get('falco_alerts') or [])
    _evaluate_threats(conn, host, data, at)
    profile = alerts.get_setting(conn, security.profile_key(host)) or 'cis-l1'
    try:
        status = security.compliance_status(conn, host, profile)
    except ValueError:
        return
    failing = sorted(c['id'] for c in status['checks'] if c['result'] == 'fail')
    record_reading(conn, host, 'compliance', status['score'], {'profile': profile, 'failing': failing}, at)
    was = alerts.get_setting(conn, DRIFT + host) or {}
    if was.get('profile') != profile:
        alerts.set_setting(conn, DRIFT + host, {'profile': profile, 'baseline': failing, 'new': [], 'at': at}, 'measure')
        return
    new = sorted(set(failing) - set(was.get('baseline') or []))
    healed = sorted(set(was.get('baseline') or []) - set(failing))
    # One plan for one drift: the same checks failing at the next measurement keep the plan already staged, and new ones get another.
    plan = was.get('plan_id') if new and new == was.get('new') else None
    if new and plan is None and (alerts.get_setting(conn, RECONVERGE_AUTO + host) or {}).get('enabled'):
        try:
            tasks, _ = reconverge_tasks(conn, host, profile, only=set(new))
            if tasks:
                plan = stage_plan(conn, f'Re-converge drift: {host}'[:80], tasks, 'system:reconverge')
        except (ValueError, LookupError):     # a plan that cannot be made must not cost the measurement its drift record
            errlog.trace()
    alerts.set_setting(conn, DRIFT + host, {'profile': profile, 'baseline': sorted((set(was.get('baseline') or []) - set(healed))), 'new': new, 'at': at,
                                            **({'plan_id': plan} if plan else {})}, 'measure')


def reconverge_auto(conn: Conn, host: str) -> dict:
    host = hostaction.known_host(conn, host)
    cfg = alerts.get_setting(conn, RECONVERGE_AUTO + host) or {}
    return {'host': host, 'enabled': bool(cfg.get('enabled')), 'by': cfg.get('by'), 'at': cfg.get('at'), 'plan_id': drift_of(conn, host).get('plan_id')}


def set_reconverge_auto(conn: Conn, body: dict, actor: str) -> dict:
    """Whether a drift on this host stages its own re-converge plan. It stages and never applies: the plan waits in Changes."""
    host = hostaction.known_host(conn, body.get('host'))
    if not isinstance(body.get('enabled'), bool):
        raise ValueError('enabled is true or false')
    alerts.set_setting(conn, RECONVERGE_AUTO + host, {'enabled': body['enabled'], 'by': actor, 'at': NOW()}, actor)
    return {'ok': True, **reconverge_auto(conn, host)}


def drift_of(conn: Conn, host: str) -> dict:
    return alerts.get_setting(conn, DRIFT + host) or {'new': []}


def problems(conn: Conn) -> dict:
    out = {}
    for (name,) in conn.all('SELECT hostname FROM hosts'):
        d = drift_of(conn, name)
        if d.get('new'):
            labels = ', '.join(security.CHECKS.get(c, c) for c in d['new'])
            then = (f'Re-converge plan {d["plan_id"]} is staged in Changes: nothing changes until someone applies it.' if d.get('plan_id')
                    else 'Stage a re-converge plan from Security > Compliance.')
            out[f'security-drift:{name}'] = ('security-drift', name, f'{name} has drifted from {d.get("profile")}', f'Passed before and fails now: {labels}. {then}', 'warn')
    for r in pending_runs(conn):
        out[f'security-playbook:{r["id"]}'] = ('security-playbook', r['host'], f'A playbook is waiting on {r["host"]}: {r["playbook"]}', f'It wants to: {", ".join(r["actions"])}. Confirm or dismiss it in Security.', 'crit')
    return out


# ── findings become plans ────────────────────────────────────────────
def stage_plan(conn: Conn, name: str, tasks: list[dict], actor: str) -> int:
    return changes.stage(conn, name, tasks, actor)


def lynis_tasks(host: str, m: dict) -> tuple[list[dict], list[dict]]:
    """(steps, what has no step). From what Lynis itself reported, so a finding with no safe mapping is listed and not guessed at."""
    from .steps_infra import SSHD_KEYS
    tasks, by_hand, seen = [], [], set()
    ly = m.get('lynis') or {}
    for f in (ly.get('warnings') or []) + (ly.get('suggestions') or []):
        fid, detail = f.get('id') or '', f.get('detail') or ''
        if fid == 'SSH-7408':
            k = re.match(r'([A-Za-z]+) \(set \S+ to (\S+?)\)', detail)
            if k and k[1] in SSHD_KEYS and k[1] not in seen:
                seen.add(k[1])
                tasks.append({'type': 'sshd-option', 'host': host, 'params': {'key': k[1], 'value': k[2].lower() if k[2].isalpha() else k[2], 'rollback': '10' if k[1] in ('AllowTcpForwarding', 'PermitRootLogin') else ''}, 'note': f'Lynis {fid}'})
                continue
        if fid == 'AUTH-9328' and 'umask' not in seen:
            seen.add('umask')
            tasks.append({'type': 'umask-set', 'host': host, 'params': {'value': '027'}, 'note': f'Lynis {fid}'})
            continue
        if fid == 'KRNL-6000':
            for k, want in sx.SYSCTLS.items():
                have = (m.get('sysctl') or {}).get(k)
                if have is not None and have != want and k not in seen:
                    seen.add(k)
                    tasks.append({'type': 'sysctl-set', 'host': host, 'params': {'key': k, 'value': want}, 'note': f'Lynis {fid}'})
            continue
        by_hand.append({'id': fid, 'text': f.get('text')})
    return tasks, by_hand


def stage_lynis(conn: Conn, body: dict, actor: str) -> dict:
    host = hostaction.known_host(conn, body.get('host'))
    m = security.measurement(conn, host)
    if not m or not m.get('lynis'):
        return {'ok': False, 'host': host, 'error': 'no Lynis audit has been read from this host'}
    only = set(body.get('findings') or [])
    tasks, by_hand = lynis_tasks(host, m)
    w = waived(conn, host)
    tasks = [t for t in tasks if t.get('note', '').split(' ')[-1] not in w and (not only or t.get('note', '').split(' ')[-1] in only)]
    if not tasks:
        return {'ok': True, 'host': host, 'plan_id': None, 'tasks': 0, 'by_hand': by_hand, 'message': 'no finding here maps to a step. The ones listed are for a person'}
    return {'ok': True, 'host': host, 'plan_id': stage_plan(conn, f'Hardening: {host}'[:80], tasks, actor), 'tasks': len(tasks), 'by_hand': by_hand}


# Why a failing check is left to a person: each has a way of its own, or is a call a step should not make.
BY_HAND = {
    'auditd': 'Set the baseline (above) installs auditd and loads the controller\'s audit rules',
    'runtime_audit': 'Set the baseline (above) loads the sf_runtime audit rules',
    'fence': 'Set the baseline (above) adds the quarantine table',
    'mac': 'Turning SELinux or AppArmor on is your call: it can stop services, and SELinux needs a relabel and a reboot',
    'aide': 'Integrity makes the AIDE baseline and runs a check; changes a check found are for a person to read',
    'lynis': 'Integrity stages the fixes Lynis found; audit again afterwards',
    'decoys': 'Decoys arms them and starts the sentinel',
    'worm': 'Holds sets a retention hold: it takes security.emergency and is recorded and verified as a hold, which a ZFS hold made by a plan step is not',
    'malware': 'Malware deploys ClamAV',
    'runtime_cis': 'A privileged container, a writable mount of / or of the Docker socket, or a runtime socket open without a login is changed where the workload or service sets it',
    'time': 'Set the baseline (above) installs chrony; a tripped clock guard is cleared in Holds once the clock is checked',
    'nts': 'Set the baseline (above) installs chrony, and a re-converge then sets its NTS sources',
}
NTS_SERVERS = 'time.cloudflare.com,nts.netnod.se'


def _docker_hardening(conn: Conn, host: str, profile: str) -> dict | None:
    """The CIS daemon settings (no-new-privileges on, icc off) as a docker-daemon step, when the last scan read a daemon.json that
    lacks them. None for a host without Docker, a daemon.json the scan could not read, or one that has them already."""
    from .runtimes import docker
    view = next(iter(docker.listing(conn, host)), None) or {}
    st = view.get('engine_settings') or {}
    if view.get('engine') != 'docker' or not st.get('daemon_json_read') or not isinstance(st.get('daemon_json'), dict):
        return None
    dj = st['daemon_json']
    params = {k: v for k, v, ok in (('no_new_privileges', 'on', dj.get('no-new-privileges') is True), ('icc', 'off', dj.get('icc') is False)) if not ok}
    return {'type': 'docker-daemon', 'host': host, 'params': params, 'note': f'{profile}: runtime_cis'} if params else None


def reconverge_tasks(conn: Conn, host: str, profile: str, only: set[str] | None = None) -> tuple[list[dict], list[str]]:
    """(steps, what a person does and why) for the failing checks of a profile, or only those named in `only` (a drift)."""
    status = security.compliance_status(conn, host, profile)
    m = security.measurement(conn, host) or {}
    tasks, by_hand = [], []
    for c in status['checks']:
        if c['result'] != 'fail' or (only is not None and c['id'] not in only):
            continue
        if c['id'] == 'sysctl':
            tasks += [{'type': 'sysctl-set', 'host': host, 'params': {'key': k, 'value': v}, 'note': f'{profile}: sysctl'} for k, v in sx.SYSCTLS.items() if (m.get('sysctl') or {}).get(k) not in (None, v)]
        elif c['id'] == 'umask':
            tasks.append({'type': 'umask-set', 'host': host, 'params': {'value': sx.UMASK}, 'note': f'{profile}: umask'})
        elif c['id'] == 'booleans':
            tasks += [{'type': 'selinux-boolean', 'host': host, 'params': {'name': b['name'], 'value': b['expected']}, 'note': f'{profile}: booleans'} for b in m.get('booleans') or [] if b.get('ok') is False]
        elif c['id'] in ('nts', 'time') and 'chronyc' in (m.get('tools') or []) and not (c['id'] == 'time' and security.clock_frozen(conn, host)):
            # a clock chrony does not keep in sync is what NTS sources fix, and one step serves both checks. Without chrony, the step
            # has nothing to configure: that is the baseline's (BY_HAND)
            if not any(t['type'] == 'chrony-nts' for t in tasks):
                tasks.append({'type': 'chrony-nts', 'host': host, 'params': {'servers': NTS_SERVERS}, 'note': f'{profile}: {c["id"]}'})
        elif c['id'] == 'ssh_pq_kex':
            # sshd offers post-quantum key exchange first (or only, under the strict policy), with a rollback timer: pq-only turns old clients away
            from . import pqpolicy
            mode = 'pq-only' if pqpolicy.policy_mode(conn) == 'strict' else 'pq-first'
            tasks.append({'type': 'ssh-pq-kex', 'host': host, 'params': {'mode': mode, 'state': 'present', 'rollback': '10'}, 'note': f'{profile}: ssh_pq_kex'})
        elif c['id'] == 'runtime_cis':
            hard = _docker_hardening(conn, host, profile)
            if hard:
                tasks.append(hard)
            by_hand.append(f'{c["label"]}: {c["detail"]}. {BY_HAND["runtime_cis"]}')
        else:
            why = BY_HAND.get(c['id'])
            by_hand.append(f'{c["label"]}: {c["detail"]}' + (f'. {why}' if why else ''))
    return tasks, by_hand


def reconverge(conn: Conn, body: dict, actor: str) -> dict:
    host = hostaction.known_host(conn, body.get('host'))
    profile = str(body.get('profile') or alerts.get_setting(conn, security.profile_key(host)) or 'cis-l1')
    tasks, by_hand = reconverge_tasks(conn, host, profile)
    plan = stage_plan(conn, f'Re-converge: {host}'[:80], tasks, actor) if tasks else None
    return {'ok': True, 'host': host, 'profile': profile, 'plan_id': plan, 'tasks': len(tasks), 'by_hand': by_hand, 'message': f'{len(tasks)} step(s) staged in Changes' if tasks else 'Nothing here can be staged'}


# ── retention: policies, a freeze, a rollback preview ────────────────
def list_policies(conn: Conn) -> list[dict]:
    return [{'id': r[0], 'host': r[1], 'pattern': r[2], 'days': r[3], 'legal': bool(r[4]), 'auto': bool(r[5]), 'updated_at': r[6]} for r in conn.all('SELECT id, host, pattern, days, legal, auto, updated_at FROM security_retention_policies ORDER BY host, pattern')]


def save_policy(conn: Conn, body: dict, actor: str) -> dict:
    host = '*' if body.get('host') == '*' else hostaction.known_host(conn, body.get('host'))
    pattern = str(body.get('pattern') or '').strip()
    if not re.fullmatch(r'[A-Za-z0-9_.:/*?-]{1,200}', pattern):
        raise ValueError('a pattern is a dataset or path with * in it, such as tank/prod/* or /data/*')
    days = hostaction.int_or(body.get('days'), 0)
    legal = body.get('legal') is True
    if not legal and (days is None or not 1 <= days <= 3650):
        raise ValueError('days is 1 to 3650, or make it a legal hold')
    pid = conn.scalar('INSERT INTO security_retention_policies (host, pattern, days, legal, auto, created_by, updated_at) VALUES (:h, :p, :d, :l, :a, :b, :t) RETURNING id',
                      {'h': host, 'p': pattern, 'd': days or 0, 'l': int(legal), 'a': int(body.get('auto') is True), 'b': actor, 't': NOW()})
    return {'ok': True, 'id': pid}


def delete_policy(conn: Conn, policy_id: int):
    conn.execute('DELETE FROM security_retention_policies WHERE id = :i', {'i': policy_id})


def _held_names(conn: Conn, host: str) -> set:
    return {r[0] for r in conn.all("SELECT snapshot FROM security_retention_holds WHERE lower(host) = lower(:h) AND status <> 'released'", {'h': host})}


def policy_targets(conn: Conn, host: str) -> list[dict]:
    """The newest snapshot of each dataset a policy names that has no hold yet. From the last measurement: unread is nothing to do, not done.
    A pattern that starts with / also names btrfs subvolumes by where they are mounted, and its target is the newest snapshot taken of
    each: btrfs has no hold, so holding it makes it read-only (security.apply_hold)."""
    m = security.measurement(conn, host) or {}
    snaps = m.get('snapshots') or []
    held = _held_names(conn, host)
    newest = {}
    for s in snaps:
        ds, _, name = s.partition('@')
        if name:
            newest[ds] = s
    newest_btrfs = {}
    for b in m.get('btrfs_snapshots') or []:      # listed oldest first; otime breaks ties the listing order cannot
        if b.get('parent') and (b['parent'] not in newest_btrfs or (b.get('created') or 0) >= (newest_btrfs[b['parent']].get('created') or 0)):
            newest_btrfs[b['parent']] = b
    out = []
    for p in list_policies(conn):
        if p['host'] not in ('*', host):
            continue
        for ds, snap in newest.items():
            if fnmatch.fnmatch(ds, p['pattern']) or fnmatch.fnmatch('/' + ds, p['pattern']):
                if snap not in held and not snap.split('@')[1].startswith('sf-incident'):
                    out.append({'policy': p['id'], 'dataset': ds, 'snapshot': snap, 'days': p['days'], 'legal': p['legal']})
        if not p['pattern'].startswith('/'):
            continue
        for parent, b in newest_btrfs.items():
            if fnmatch.fnmatch(parent, p['pattern']) and b['path'] not in held and not b['path'].rsplit('/', 1)[-1].lstrip('.').startswith('sf-incident'):
                out.append({'policy': p['id'], 'dataset': parent, 'snapshot': b['path'], 'days': p['days'], 'legal': p['legal'], 'filesystem': 'btrfs'})
    return out


def apply_policies(db, conn: Conn, body: dict, actor: str) -> dict:
    host, mode = hostaction.known_host(conn, body.get('host')), hostaction.mode_of(body)
    targets = policy_targets(conn, host)
    if mode == 'preview':
        return {'ok': True, 'mode': mode, 'host': host, 'targets': targets, 'measured_at': (security.measurement(conn, host) or {}).get('measured_at')}
    done, failed = [], []
    for t in targets:
        res = security.apply_hold(db, conn, {'host': host, 'snapshot': t['snapshot'], 'retention_days': t['days'] or None, 'legal_hold': t['legal'], 'mode': mode}, actor)
        (done if res.get('ok') else failed).append({**t, 'error': res.get('error')})
    return {'ok': not failed, 'mode': mode, 'host': host, 'done': done, 'failed': failed, **({'error': f'{len(failed)} hold(s) failed'} if failed else {})}


FREEZE_BODY = r"""
section "Legal freeze of $TARGET"
if [[ $KIND == zfs ]]; then
  command -v zfs >/dev/null || { conflict "this host has no zfs command"; exit 1; }
  zfs list -H "$TARGET" >/dev/null 2>&1 || { conflict "no dataset $TARGET"; exit 1; }
  n=0; held=0
  while IFS= read -r s; do
    [[ -n $s ]] || continue; n=$((n + 1))
    if zfs holds -H "$s" 2>/dev/null | awk -F'\t' -v t="$TAG" '$2 == t {f = 1} END {exit !f}'; then ok "$s"; held=$((held + 1)); continue; fi
    if ((APPLY)); then doing "hold $s"; zfs hold -- "$TAG" "$s" || { conflict "could not hold $s"; continue; }; echo "HELD zfs $(printf %s "$s" | base64 -w0) $(printf %s "$TAG" | base64 -w0)"; held=$((held + 1))
    else missing "$s would be held"; fi
  done < <(zfs list -H -t snapshot -r -o name "$TARGET")
  echo "FROZE $held of $n"
else
  command -v btrfs >/dev/null || { conflict "this host has no btrfs command"; exit 1; }
  [[ -d $TARGET ]] || { conflict "no folder $TARGET"; exit 1; }
  # read-only stops writes, and does not stop `btrfs subvolume delete`: guarded, not impossible
  n=0; held=0
  while IFS= read -r s; do
    [[ -n $s ]] || continue; p=$TARGET/$s; [[ -d $p ]] || continue; n=$((n + 1))
    if ((APPLY)); then doing "read-only $p"; btrfs property set -ts "$p" ro true || { conflict "could not hold $p"; continue; }; echo "HELD btrfs $(printf %s "$p" | base64 -w0) $(printf %s "$TAG" | base64 -w0)"; held=$((held + 1))
    elif [[ $(btrfs property get -ts "$p" ro 2>/dev/null) == ro=true ]]; then ok "$p"; held=$((held + 1))
    else missing "$p would be read-only"; fi
  done < <(btrfs subvolume list -s -o "$TARGET" 2>/dev/null | sed -n 's/.* path //p' | sed "s|^.*/||")
  echo "FROZE $held of $n"
fi
finished
"""


def freeze(db, conn: Conn, body: dict, actor: str) -> dict:
    """Every snapshot under a dataset, held until released. A scheduled prune fails on a held ZFS snapshot, which is the point."""
    host, mode = hostaction.known_host(conn, body.get('host')), hostaction.mode_of(body)
    target = str(body.get('target') or '').strip()
    kind = 'btrfs' if target.startswith('/') else 'zfs'
    if kind == 'btrfs':
        target = hostaction.clean_path(target, 'the folder')
    elif not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,199}', target):
        raise ValueError('name a ZFS dataset, or a btrfs folder')
    tag = 'sf-legal-freeze'
    script = sx.head() + sx.APPLY_ONLY + f'TARGET={shlex.quote(target)} KIND={kind} TAG={tag}\n' + FREEZE_BODY
    res, out = hostaction.act(db, host, script, mode, f'freeze:{target}'[:200], actor, r'^FROZE ', 1800)
    out.update(host=host, target=target)
    if res and mode == 'apply' and out['ok']:
        now = NOW()
        n = 0
        for m in re.finditer(r'^HELD (zfs|btrfs) (\S+) (\S+)$', res['output'], re.M):
            snap = hostaction.b64text(m[2])
            if snap:
                security._record_hold(conn, host, m[1], snap, tag, None, True, actor, now)
                n += 1
        out['held'] = n
        frozen = alerts.get_setting(conn, FREEZES) or []
        alerts.set_setting(conn, FREEZES, [f for f in frozen if not (f['host'] == host and f['target'] == target)] + [{'host': host, 'target': target, 'at': now, 'by': actor}], actor)
    return out


PREVIEW_BODY = r"""
if [[ $SNAP == *@* ]]; then
  command -v zfs >/dev/null || { echo "ERROR no zfs command"; exit 0; }
  zfs list -H -t snapshot "$SNAP" >/dev/null 2>&1 || { echo "ERROR no snapshot $SNAP"; exit 0; }
  timeout 300 zfs diff -H "$SNAP" 2>/dev/null | head -n 20000 | awk -F'\t' '{c[$1]++; if (n[$1]++ < 40) print "S\t" $1 "\t" $2} END {for (k in c) print "C\t" k "\t" c[k]}'
else
  [[ -d $SNAP && -d $LIVE ]] || { echo "ERROR no folder $SNAP or $LIVE"; exit 0; }
  command -v rsync >/dev/null || { echo "ERROR no rsync on this host"; exit 0; }
  # what restoring it would do, by checksum so a same-sized overwrite shows too
  timeout 300 rsync -anci --delete --no-specials --no-devices -- "$SNAP/" "$LIVE/" 2>/dev/null | head -n 20000 | awk '{k = ($1 ~ /^\*deleting/) ? "+" : ($1 ~ /^>f\+/) ? "-" : "M"; p = $0; sub(/^[^ ]+ +/, "", p); c[k]++; if (n[k]++ < 40) print "S\t" k "\t" p} END {for (k in c) print "C\t" k "\t" c[k]}'
fi
echo "DONE"
"""


def rollback_preview(db, conn: Conn, body: dict, actor: str) -> dict:
    """What would change, on the host, read only. `zfs diff` counts: M modified, + added since, - removed since, R renamed."""
    host = hostaction.known_host(conn, body.get('host'))
    snap = str(body.get('snapshot') or '').strip()
    live = ''
    if not security.ZFS_SNAP_RE.fullmatch(snap):
        snap = hostaction.clean_path(snap, 'the snapshot')
        live = hostaction.clean_path(body.get('live') or '', 'the live folder')
    script = '#!/usr/bin/env bash\n# Written by StorageForge. Only reads.\nset -u\nexport LC_ALL=C\n' + f'SNAP={shlex.quote(snap)} LIVE={shlex.quote(live)}\n' + PREVIEW_BODY
    res = hostaction.run(db, host, script, ref=f'preview:{snap}'[:200], mode='report', actor=actor, timeout=400)
    output = res.get('output') or ''
    err = re.search(r'^ERROR (.*)$', output, re.M)     # the script stops here with no DONE, so this comes first
    if res['status'] == 'ok' and err:
        return {'ok': False, 'host': host, 'error': err[1]}
    if res['status'] != 'ok' or 'DONE' not in output:
        return hostaction.result(res, 'report', 'the preview did not finish: see the output', host=host)
    counts = {m[1]: int(m[2]) for m in re.finditer(r'^C\t(\S+)\t(\d+)$', output, re.M)}
    samples = [{'what': m[1], 'path': m[2]} for m in re.finditer(r'^S\t(\S+)\t(.*)$', output, re.M)]
    return {'ok': True, 'host': host, 'snapshot': snap, 'counts': counts, 'samples': samples, 'run_id': res.get('run_id')}


def stage_rollback(conn: Conn, body: dict, actor: str) -> dict:
    host = hostaction.known_host(conn, body.get('host'))
    snap = str(body.get('snapshot') or '').strip()
    if security.ZFS_SNAP_RE.fullmatch(snap):
        ds, name = snap.split('@', 1)
        # a rollback destroys what changed since: the page has the snapshot's name typed again, and the plan's save checks it
        task = {'type': 'zfs-rollback', 'host': host, 'params': {'dataset': ds, 'snapshot': name, 'confirm': str(body.get('confirm') or '').strip()}}
    else:
        task = {'type': 'subvolume-restore', 'host': host, 'params': {'source': hostaction.clean_path(snap, 'the snapshot'), 'path': hostaction.clean_path(body.get('live') or '', 'the live folder')}}
    return {'ok': True, 'host': host, 'plan_id': changes.stage(conn, f'Roll back: {host} from {snap}'[:80], [task], actor, typed=True)}


# ── evidence: a signed record of what was measured and done ──────────
STATEMENT = ('This is a record of what the controller measured and did, signed so it can be shown not to have been changed since. It is evidence, '
             'not an attestation: a check passing is not a control met, a hold shown here could be released by root on that host, and only an auditor can attest.')


def evidence(db, conn: Conn, host: str | None, since: int | None, until: int | None, actor: str) -> dict:
    from .vault import Vault
    name = hostaction.known_host(conn, host) if host else None
    until = until or NOW()
    since = since or until - 90 * 86400
    who = {'h': name, 'a': since, 'b': until, 'a_us': since * 1000000, 'b_us': until * 1000000}
    where = 'AND lower(host) = lower(:h)' if name else ''
    holds = conn.dicts(f'SELECT id, host, snapshot, hold_tag, filesystem, created_at, expires_at, legal_hold, status, verified_at, missing_at '
                       f'FROM security_retention_holds WHERE created_at <= :b {where} ORDER BY created_at', who)
    events = conn.dicts(f'SELECT uuid, host, kind, severity, occurred_at, via, summary, acknowledged_by, acknowledged_at '
                        f'FROM security_events WHERE occurred_at BETWEEN :a AND :b {where} ORDER BY occurred_at', who)
    audit_where = 'AND lower(target_host) = lower(:h)' if name else ''
    audit = conn.dicts(f"SELECT ts_us AS at_us, actor, action, target_host, outcome, entry_hash FROM audit_log "
                       f"WHERE ts_us BETWEEN :a_us AND :b_us AND action LIKE 'security.%' {audit_where} ORDER BY audit_id", who)
    doc = {'kind': 'storageforge-evidence/v1', 'statement': STATEMENT, 'generated_at': NOW(), 'generated_by': actor, 'host': name, 'from': since, 'to': until, 'holds': holds, 'events': events, 'audit': audit,
           'audit_chain_head': conn.scalar('SELECT entry_hash FROM audit_log ORDER BY audit_id DESC LIMIT 1')}
    text = json.dumps(doc, sort_keys=True, separators=(',', ':'))
    from cryptography.hazmat.primitives import serialization
    from . import pqsign
    # Signed twice, as every signature StorageForge makes for itself: an auditor keeps this file for years, so it must stay
    # provable after Ed25519 can be forged. The deploy key's ML-DSA-87 twin is made here if no host has needed it yet.
    with Vault(db, conn).unlock() as v:
        key = deploy._signer(v)
        twin = deploy.ensure_pq_key(v)
        signature = pqsign.hybrid(key, pqsign.twin_signer(v, deploy.SIGNING_KEY), text.encode(), EVIDENCE_NAMESPACE, pqsign.public_raw(twin))
        pub = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    pq_line = pqsign.signer_line('storageforge', [EVIDENCE_NAMESPACE], twin, 'storageforge:signing-mldsa87')
    signers = f'storageforge namespaces="{EVIDENCE_NAMESPACE}" {pub}\n{pq_line}\n'
    return {'document': text, 'signature': signature, 'public_key': pub, 'signer_mldsa87': pq_line, 'signers': signers,
            'mldsa87_fingerprint': pqsign.fingerprint(twin), 'verify': evidence_verify(evidence_file(host))}


EVIDENCE_NAMESPACE = 'storageforge-evidence'
EVIDENCE_FILE = 'storageforge-evidence.json'           # the name the Security page saves the export under, without a host


def evidence_file(host: str | None) -> str:
    """The name the Security page saves an export under (securitymore.js): with -HOST, the host as the page sent it, for one host."""
    return f'storageforge-evidence-{host}.json' if host else EVIDENCE_FILE


# Both halves. The signature covers the document's exact bytes, which end without a newline: jq -j writes them as they are, where
# jq -r would add one and the check would fail as if the file had been changed. jq -r is right for the other two, whose grammars take
# a trailing newline. ssh-keygen alone checks the Ed25519 half and says nothing of the ML-DSA-87 one, so it is not offered as the check.
def evidence_by_hand(name: str = EVIDENCE_FILE) -> tuple:
    f = shlex.quote(name)
    return (f'jq -j .document {f} > evidence.json', f'jq -r .signers {f} > signers', f'jq -r .signature {f} > evidence.sig',
            'python -m storageforge_index.pqsign verify --signers signers --namespace storageforge-evidence --signature evidence.sig evidence.json')


def evidence_verify(name: str = EVIDENCE_FILE) -> str:
    """The recipe the export carries, naming the file the page saves it under."""
    return (f'python -m storageforge_index.pqsign verify-evidence {shlex.quote(name)}   (reads the saved file as it is, checks the Ed25519 '
            'and the ML-DSA-87 signature, and prints the fingerprints of the two keys that made them: compare them with the deploy '
            'signing key and its ML-DSA-87 twin under Keys → Vault, since the file carries its own signers. By hand: '
            + '; '.join(evidence_by_hand(name)) + '. The document is written byte for byte with jq -j: jq -r adds a newline the '
            'signature does not cover)')


EVIDENCE_BY_HAND = evidence_by_hand()
EVIDENCE_VERIFY = evidence_verify()


# ── identity: who is connected to Samba, sampled ─────────────────────
SESSIONS_SCRIPT = r"""#!/bin/bash
# storageforge-sessions: written by StorageForge. Once a minute: who is connected to Samba, from where, and to which shares.
# Sampled from smbstatus, so it sees what is connected at that moment and nothing that came and went between. Only reads.
set -u
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
CONF=/etc/storageforge/security STATE=/var/lib/storageforge/security
MAX_SHARES=10 OFF_FROM= OFF_TO= REPORT_URL=
# shellcheck disable=SC1091
. "$CONF/identity.conf"
[[ -r $CONF/sentinel.conf ]] && . <(grep -a '^REPORT_URL=' "$CONF/sentinel.conf")
command -v smbstatus >/dev/null || exit 0
now=$(date +%s); hour=$(date +%-H)
LOG=$STATE/sessions.tsv SEEN=$STATE/identity.seen EVENTS=$STATE/events.tsv
b64() { printf %s "$1" | base64 -w0; }
emit() { # kind key summary
  grep -qsxF "$2" "$SEEN" && return 0
  printf '%s\n' "$2" >>"$SEEN"
  local line
  line=$(printf 'ev\t%s\t%s\t%s\t%s\t%s' "$(cat /proc/sys/kernel/random/uuid)" "$1" "$now" "$(b64 "$3")" "$(b64 "$2")")
  printf '%s\n' "$line" >>"$EVENTS"
  if [[ -n $REPORT_URL && -r $CONF/report.header ]] && command -v curl >/dev/null; then
    local ca=(); [[ -r /etc/storageforge/report-ca.pem ]] && ca=(--cacert /etc/storageforge/report-ca.pem)
    curl -fsS -m 5 ${ca[@]+"${ca[@]}"} -H @"$CONF/report.header" -H 'Content-Type: application/json' --data-binary "{\"lines\":[\"${line//$'\t'/\\t}\"]}" "$REPORT_URL/api/security/report" >/dev/null 2>&1
  fi
}
rows=$(awk -v now="$now" 'FNR == NR { if ($1 ~ /^[0-9]+$/ && NF >= 4) { user[$1] = $2; ip[$1] = $4 } next }
       $2 ~ /^[0-9]+$/ && ($2 in user) && $1 != "IPC$" { print now "\t" user[$2] "\t" ip[$2] "\t" $1 }' <(smbstatus -b 2>/dev/null) <(smbstatus -S 2>/dev/null))
[[ -n $rows ]] && printf '%s\n' "$rows" >>"$LOG"
if [[ -e $LOG ]] && (($(stat -c %s "$LOG") > 2097152)); then tail -n 5000 "$LOG" >"$LOG.new" && mv -f "$LOG.new" "$LOG"; fi
[[ -e $SEEN ]] && (($(stat -c %s "$SEEN") > 65536)) && : >"$SEEN"
day=$((now / 86400))
while IFS=$'\t' read -r user shares clients subnets; do
  [[ -n $user ]] || continue
  ((shares > MAX_SHARES)) && emit identity_enumeration "$day:enum:$user" "$user is connected to $shares shares at once, from $clients"
  ((subnets > 1)) && emit identity_multi_subnet "$day:subnet:$user" "$user is connected from $subnets networks at once: $clients"
  if [[ -n $OFF_FROM && -n $OFF_TO ]]; then
    if { ((OFF_FROM <= OFF_TO)) && ((hour >= OFF_FROM && hour < OFF_TO)); } || { ((OFF_FROM > OFF_TO)) && ((hour >= OFF_FROM || hour < OFF_TO)); }; then
      emit identity_off_hours "$day:off:$user" "$user is connected to $shares share(s) off hours, from $clients"
    fi
  fi
done < <(awk -F'\t' -v t="$((now - 300))" '
  function net(a,  h, n, i, k) { # the network of an address: its /24 for IPv4, its /64 for IPv6
    sub(/^ipv[46]:/, "", a); sub(/^::ffff:/, "", a)
    if (a !~ /:/) { split(a, h, "."); return h[1] "." h[2] "." h[3] }
    n = index(a, "::"); if (n) a = substr(a, 1, n - 1)
    n = split(tolower(a), h, ":"); k = ""
    for (i = 1; i <= n && i <= 4; i++) k = k (i > 1 ? ":" : "") h[i]
    return k
  }
  $1 >= t { s[$2 FS $4] = 1; c[$2 FS $3] = 1; n[$2 FS net($3)] = 1 }
  END { for (k in s) { split(k, a, FS); sh[a[1]]++ } for (k in c) { split(k, a, FS); cl[a[1]] = cl[a[1]] (cl[a[1]] ? "," : "") a[2] } for (k in n) { split(k, a, FS); ne[a[1]]++ }
        for (u in sh) print u "\t" sh[u] "\t" cl[u] "\t" ne[u] }' "$LOG" 2>/dev/null)
"""

SESSIONS_UNIT = """[Unit]
Description=StorageForge: who is connected to Samba

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/storageforge-sessions
"""

SESSIONS_TIMER = """[Unit]
Description=StorageForge: who is connected to Samba, each minute

[Timer]
OnBootSec=2min
OnUnitActiveSec=60s
AccuracySec=10s

[Install]
WantedBy=timers.target
"""

IDENTITY_BODY = r"""
section "Who is connected to Samba, sampled each minute"
if ((UNINSTALL)); then
  if ((APPLY)); then
    systemctl disable --now storageforge-sessions.timer 2>/dev/null || :
    rm -f /usr/local/sbin/storageforge-sessions /etc/systemd/system/storageforge-sessions.service /etc/systemd/system/storageforge-sessions.timer "$CONF/identity.conf" "$STATE/sessions.tsv" "$STATE/identity.seen"
    reload_systemd || :
    ok "removed, along with what it had recorded"; echo "IDENTITY off"
  else missing "would remove the sampler and what it recorded"; fi
  finished; exit 0
fi
command -v smbstatus >/dev/null || { conflict "this host has no Samba: nothing to sample"; exit 1; }
if ((APPLY == 0)); then missing "would sample smbstatus each minute, and keep who connected from where in $STATE/sessions.tsv: up to 2 MB"; finished; exit 0; fi
mkdir -p "$CONF" "$STATE"
cat >/usr/local/sbin/storageforge-sessions <<'SF_SESSIONS'
@SCRIPT@SF_SESSIONS
chmod 0755 /usr/local/sbin/storageforge-sessions
cat >/etc/systemd/system/storageforge-sessions.service <<'SF_UNIT'
@UNIT@SF_UNIT
cat >/etc/systemd/system/storageforge-sessions.timer <<'SF_UNIT'
@TIMER@SF_UNIT
printf 'MAX_SHARES=%s\nOFF_FROM=%s\nOFF_TO=%s\n' "$MAX_SHARES_VALUE" "$OFF_FROM_VALUE" "$OFF_TO_VALUE" >"$CONF/identity.conf"
reload_systemd
systemctl enable --now storageforge-sessions.timer
systemctl is-active -q storageforge-sessions.timer || { conflict "the timer did not start"; exit 1; }
ok "sampling each minute"; echo "IDENTITY on"
finished
"""


def identity_script(max_shares: int, off_from, off_to, remove: bool = False) -> str:
    body = IDENTITY_BODY.replace('@SCRIPT@', SESSIONS_SCRIPT).replace('@UNIT@', SESSIONS_UNIT).replace('@TIMER@', SESSIONS_TIMER)
    return (sx.head() + sx.APPLY_ONLY + f'UNINSTALL={int(remove)} MAX_SHARES_VALUE={int(max_shares)} OFF_FROM_VALUE={shlex.quote("" if off_from is None else str(off_from))} OFF_TO_VALUE={shlex.quote("" if off_to is None else str(off_to))}\n' + body)


def identity_config(conn: Conn, host: str) -> dict:
    return alerts.get_setting(conn, IDENTITY + host) or {'enabled': False, 'max_shares': 10, 'off_from': None, 'off_to': None}


def identity_deploy(db, conn: Conn, body: dict, actor: str) -> dict:
    """Off by default. It writes down who connected from where on the host, which is a decision about people and needs making."""
    host, mode = hostaction.known_host(conn, body.get('host')), hostaction.mode_of(body)
    enabled = body.get('enabled') is not False
    max_shares = hostaction.int_or(body.get('max_shares'), 10)
    if max_shares is None or not 2 <= max_shares <= 1000:
        raise ValueError('max_shares is 2 to 1000')
    hours = []
    for key in ('off_from', 'off_to'):
        v = body.get(key)
        h = None if v in (None, '') else hostaction.int_or(v)
        if h is not None and not 0 <= h <= 23:
            raise ValueError('hours are 0 to 23')
        hours.append(h)
    res, out = hostaction.act(db, host, identity_script(max_shares, hours[0], hours[1], not enabled), mode, 'identity', actor, r'^IDENTITY (on|off)$')
    out.update(host=host, enabled=enabled)
    if res and mode == 'apply' and out['ok']:
        alerts.set_setting(conn, IDENTITY + host, {'enabled': enabled, 'max_shares': max_shares, 'off_from': hours[0], 'off_to': hours[1]}, actor)
    return out


OFFHOURS_WINDOW = 7 * 86400


def _is_off_hours(conn: Conn, host: str):
    """When counts as off hours for a host: the Identity panel's hours when set there, else the agent's working hours (agentfiles),
    which its own off-hours notification uses."""
    from . import agentfiles
    cfg = identity_config(conn, host)
    off_from, off_to = cfg.get('off_from'), cfg.get('off_to')
    if off_from is None or off_to is None:
        work = agentfiles.settings(conn)
        return lambda when: agentfiles.offhours(when, work)

    def off(when: int) -> bool:
        hr = time.localtime(when).tm_hour
        return (hr >= off_from or hr < off_to) if off_from > off_to else (off_from <= hr < off_to)
    return off


def _offhours_reads(conn: Conn, host: str, now: int | None = None) -> list[dict]:
    """Files read out of hours in the last OFFHOURS_WINDOW, by user: from the agent's files plugin, or from Samba's vfs_full_audit
    log lines when no agent reported reads. Each row: user, reads, last (the latest off-hours hour or line), source."""
    now = now or NOW()
    off, since = _is_off_hours(conn, host), now - OFFHOURS_WINDOW
    # an hour at a time, so a week of minutes is a few hundred rows a user; hours start on the hour in UTC, which is the local hour
    # wherever the offset is whole hours
    hours = conn.all("""SELECT COALESCE(user_name, CAST(uid AS TEXT)), minute / 60, sum(reads) FROM agent_file_reads
                        WHERE lower(host) = lower(:h) AND minute >= :m GROUP BY COALESCE(user_name, CAST(uid AS TEXT)), minute / 60""", {'h': host, 'm': since // 60})
    counts: dict[str, list[int]] = {}
    if hours:
        for user, hour, reads in hours:
            if off(int(hour) * 3600) and reads:
                c = counts.setdefault(user, [0, 0])
                c[0], c[1] = c[0] + int(reads), max(c[1], int(hour) * 3600)
        source = 'agent'
    else:
        logs = conn.all("""SELECT at_us, message FROM host_log_lines WHERE lower(host) = lower(:h) AND at_us >= :t
                           AND (message LIKE '%smbd_audit%' OR message LIKE '%full_audit%')
                           ORDER BY at_us DESC LIMIT 1000""", {'h': host, 't': since * 1_000_000})
        for at_us, msg in logs:
            at = int((at_us or 0) // 1_000_000)
            if not off(at):
                continue
            # the prefix starts with %u (full_audit:prefix = %u|%I|%m|%S, or the default %u|%I): the user is the first field, and
            # however many fields the prefix has, the operation is one of the rest
            m = re.search(r'\b(?:smbd_audit|full_audit)\b:?\s*([^|\s]+)\|(.*)', str(msg or ''))
            if m and {'pread', 'read', 'open', 'openat'} & set(m.group(2).split('|')):
                c = counts.setdefault(hostaction.clean_text(m.group(1), 64), [0, 0])
                c[0], c[1] = c[0] + 1, max(c[1], at)
        source = 'vfs_full_audit'
    return [{'user': u, 'reads': n, 'last': last, 'source': source} for u, (n, last) in sorted(counts.items(), key=lambda kv: -kv[1][0])][:100]


def identity_view(conn: Conn, host: str) -> dict:
    m = security.measurement(conn, host) or {}
    sessions = m.get('sessions') or []
    latest = max((s['at'] for s in sessions), default=None)
    kinds = ('identity_enumeration', 'identity_multi_subnet', 'identity_off_hours')
    return {'host': host, 'config': identity_config(conn, host), 'measured_at': m.get('measured_at'), 'sessions': [s for s in sessions if s['at'] == latest][:200], 'sampled_at': latest,
            'offhours_reads': _offhours_reads(conn, host),
            'events': [e for e in security.list_events(conn, host, 200, False) if e['kind'] in kinds]}


def parse_sessions(lines: list[str]) -> list[dict]:
    out = []
    for line in lines[-200:]:
        f = line.split('\t')
        if len(f) == 4 and f[0].isdigit():
            out.append({'at': int(f[0]), 'user': hostaction.clean_text(f[1], 80), 'client': hostaction.clean_text(f[2], 64), 'share': hostaction.clean_text(f[3], 120)})
    return out


# ── Falco: rules as data, alerts as events ───────────────────────────
DEFAULT_FALCO = r"""# StorageForge rules. Falco rules look at one event at a time, so "many renames fast" cannot be said here: that is what the
# change rate between scans is for. These catch what one event can show.
- macro: sf_storage
  condition: (fd.name startswith "$STORAGE_MOUNT_ONE")
- list: sf_ransom_suffixes
  items: [.locked, .crypto, .crypt, .encrypted, .wncry, .cerber, .ryk]
- rule: StorageForge rename to a ransomware suffix
  desc: A file renamed to a name ransomware uses
  condition: evt.type in (rename, renameat, renameat2) and evt.dir = < and (fs.path.target endswith .locked or fs.path.target endswith .crypto or fs.path.target endswith .encrypted or fs.path.target endswith .wncry)
  output: "rename to a ransomware suffix (target=%fs.path.target proc=%proc.name user=%user.name)"
  priority: CRITICAL
- rule: StorageForge immutable flag removed
  desc: chattr -i, as something does before it deletes what was protected
  condition: evt.type = execve and evt.dir = < and proc.name = chattr and proc.args contains "-i"
  output: "immutable flag removed (proc=%proc.name user=%user.name)"
  priority: WARNING
- rule: StorageForge disk destruction
  desc: The commands that destroy pools, snapshots and filesystems
  condition: evt.type = execve and evt.dir = < and proc.name in (wipefs, mkfs, zpool, fdisk, sgdisk) and not proc.pname in ($AUTHORIZED_BACKUP_SCRIPTS)
  output: "disk destruction command (proc=%proc.name user=%user.name)"
  priority: CRITICAL
- rule: StorageForge program run from a storage mount
  desc: A program started from where data lives
  condition: evt.type = execve and evt.dir = < and proc.exepath startswith "$STORAGE_MOUNT_ONE"
  output: "program run from a storage mount (exe=%proc.exepath user=%user.name)"
  priority: WARNING
"""

# Falco's package signing key, from its documentation's key table and the key its site serves. It expires 2028-12-10: when Falco
# moves to a new one, installs refuse here until this changes, which is the point. A host that has Falco already never gets this far.
FALCO_KEY_FINGERPRINT = '478B2FBBC75F4237B731DA4365106822B35B1B1F'
# Downloads the key to $FK, and refuses a file that is not exactly that key. The script's signature says nothing about what a download returns.
FALCO_KEY_FETCH = r"""
FK=$(mktemp); trap 'rm -f "$FK"' EXIT
curl -fsSL https://falco.org/repo/falcosecurity-packages.asc -o "$FK" || { conflict "could not fetch Falco's key"; exit 1; }
command -v gpg >/dev/null || { conflict "gpg is needed to check Falco's key: install gnupg"; exit 1; }
listed=$(gpg --show-keys --with-colons "$FK" 2>/dev/null)
fpr=$(awk -F: '$1 == "fpr" {print $10; exit}' <<<"$listed")
if [[ $(grep -c '^pub:' <<<"$listed") != 1 || $fpr != "@FINGERPRINT@" ]]; then
  conflict "Falco's key is not the expected one (got ${fpr:-nothing}): nothing was installed. If Falco has moved to a new key, check it against falco.org and update StorageForge"; exit 1
fi
""".replace('@FINGERPRINT@', FALCO_KEY_FINGERPRINT)
# Written here rather than downloaded, since this file decides whether packages are checked at all. No gpgkey line: a package manager
# told to say yes would import whatever that URL returned, so only the key checked above is trusted.
FALCO_RPM_REPO = '''[falcosecurity-rpm]
name=falcosecurity-rpm
baseurl=https://download.falco.org/packages/rpm
gpgcheck=1
repo_gpgcheck=0
enabled=1
'''

FALCO_BODY = r"""
section "Falco"
if ((UNINSTALL)); then
  if ((APPLY)); then
    rm -f /etc/falco/rules.d/storageforge.yaml /etc/falco/config.d/storageforge.yaml "$STATE/falco.jsonl"
    for u in falco-modern-bpf falco-bpf falco-kmod falco; do systemctl is-active -q "$u" 2>/dev/null && systemctl restart "$u"; done
    ok "StorageForge rules removed. Falco itself stays: remove the package if you want it gone"; echo "FALCO off"
  else missing "would remove the StorageForge rules"; fi
  finished; exit 0
fi
if ! command -v falco >/dev/null; then
  if ((APPLY == 0)); then missing "Falco is not installed: --apply adds its vendor's repository, and installs it"; finished; exit 0; fi
  # it comes from its vendor, not the distro. The key and the repository are what is written here, and nothing else
  export FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOICE=modern_ebpf
  m=$(pm)
  case $m in apt-get|dnf|yum|zypper) ;; *) conflict "no Falco repository for $m"; exit 1 ;; esac
  need_cmd curl curl curl curl curl curl
  need_cmd gpg GnuPG gnupg gnupg2 gnupg gpg2
  @KEY_FETCH@
  case $m in
    apt-get)
      mkdir -p /usr/share/keyrings
      gpg --dearmor --batch --yes -o /usr/share/keyrings/falco-archive-keyring.gpg <"$FK" || { conflict "could not store Falco's key"; exit 1; }
      echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main" >/etc/apt/sources.list.d/falcosecurity.list
      apt-get -o DPkg::Lock::Timeout=120 update -qq 2>&1 | tail -n 2
      DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 install -y -qq dialog falco 2>&1 | tail -n 3 ;;
    dnf|yum)
      rpm --import "$FK" || { conflict "could not store Falco's key"; exit 1; }
      cat >/etc/yum.repos.d/falcosecurity.repo <<'SF_FALCO_REPO'
@RPM_REPO@SF_FALCO_REPO
      "$m" install -y -q falco 2>&1 | tail -n 3 ;;
    zypper)
      rpm --import "$FK" || { conflict "could not store Falco's key"; exit 1; }
      cat >/etc/zypp/repos.d/falcosecurity.repo <<'SF_FALCO_REPO'
@RPM_REPO@SF_FALCO_REPO
      zypper -nq install falco 2>&1 | tail -n 3 ;;
    *) conflict "Falco has no repository for $m: install it by hand"; exit 1 ;;
  esac
  command -v falco >/dev/null || { conflict "Falco did not install"; exit 1; }
  ok "Falco is installed"
fi
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
cat >"$tmp/rules.yaml" <<'SF_FALCO_RULES'
@RULES@
SF_FALCO_RULES
base=()
for f in /etc/falco/falco_rules.yaml /etc/falco/rules.d/falco_rules.yaml; do [[ -r $f ]] && base+=(-V "$f"); done
if falco "${base[@]}" -V "$tmp/rules.yaml" >"$tmp/out" 2>&1; then ok "Falco accepts these rules"
else conflict "Falco rejects these rules: $(tail -n 8 "$tmp/out")"; exit 1; fi
if ((APPLY == 0)); then missing "would install these rules"; finished; exit 0; fi
mkdir -p /etc/falco/rules.d /etc/falco/config.d "$STATE"
install -m 0644 "$tmp/rules.yaml" /etc/falco/rules.d/storageforge.yaml
cat >/etc/falco/config.d/storageforge.yaml <<SF_FALCO_CONF
json_output: true
json_include_output_property: false
file_output:
  enabled: true
  keep_alive: true
  filename: $STATE/falco.jsonl
SF_FALCO_CONF
durable /etc/falco/rules.d/storageforge.yaml
unit=
for u in falco-modern-bpf falco-custom falco-bpf falco-kmod; do systemctl cat "$u.service" >/dev/null 2>&1 && { unit=$u; break; }; done
[[ -n $unit ]] || { conflict "no Falco service to start"; exit 1; }
systemctl enable -q "$unit.service" 2>/dev/null || :
systemctl restart "$unit.service" || { conflict "$unit did not start: $(journalctl -u "$unit" -n 5 --no-pager 2>/dev/null | tail -n 3)"; exit 1; }
sleep 3
systemctl is-active -q "$unit.service" || { conflict "$unit stopped: $(journalctl -u "$unit" -n 5 --no-pager 2>/dev/null | tail -n 3)"; exit 1; }
ok "$unit is running with these rules"
echo "FALCO on"
finished
"""


def falco_rules(conn: Conn) -> str:
    return alerts.get_setting(conn, FALCO_RULES) or DEFAULT_FALCO


def render_falco(conn: Conn, host: str, text: str) -> str:
    """The macros a rule can use, filled in from the index, and never from what someone typed."""
    mounts = [r[0] for r in conn.all("""SELECT m.mount_point FROM mounts m JOIN hosts h ON h.host_id = m.host_id WHERE lower(h.hostname) = lower(:h) AND m.scan_state = 'indexed' AND m.mount_point NOT IN ('/', '/boot', '/boot/efi', '/var', '/usr') ORDER BY m.mount_point""", {'h': host})]
    canaries = [r[0] for r in conn.all('SELECT path FROM security_canaries WHERE lower(host) = lower(:h)', {'h': host})]
    one = mounts[0] if mounts else '/nonexistent-storageforge'
    return (text.replace('$STORAGE_MOUNT_ONE', one).replace('$STORAGE_MOUNTS', ', '.join(json.dumps(m) for m in mounts) or '/nonexistent-storageforge')
            .replace('$CANARY_PATHS', ', '.join(json.dumps(c) for c in canaries) or '/nonexistent-storageforge').replace('$AUTHORIZED_BACKUP_SCRIPTS', 'storageforge-job, restic, rsnapshot'))


def falco_script(rules: str, remove: bool = False) -> str:
    # a quoted heredoc: the rules reach the host as data, and the terminator cannot appear in them
    if 'SF_FALCO_RULES' in rules:
        raise ValueError('the rules may not hold that word')
    return sx.head() + PACKAGES + sx.APPLY_ONLY + f'UNINSTALL={int(remove)}\n' + FALCO_BODY.replace('@KEY_FETCH@', FALCO_KEY_FETCH).replace('@RPM_REPO@', FALCO_RPM_REPO).replace('@RULES@', rules.rstrip('\n'))


def falco_deploy(db, conn: Conn, body: dict, actor: str) -> dict:
    host, mode = hostaction.known_host(conn, body.get('host')), hostaction.mode_of(body)
    remove = body.get('enabled') is False
    if body.get('rules') is not None:
        check_falco_yaml(str(body['rules']))
    text = str(body['rules']) if body.get('rules') is not None else falco_rules(conn)
    res, out = hostaction.act(db, host, falco_script(render_falco(conn, host, text), remove), mode, 'falco', actor, r'^FALCO (on|off)$', 1200)
    out.update(host=host)
    if res and mode == 'apply' and out['ok'] and body.get('rules') is not None:
        alerts.set_setting(conn, FALCO_RULES, text, actor)
    return out


def check_falco_yaml(text: str):
    import yaml
    if len(text) > 200_000:
        raise ValueError('those rules are too long')
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f'not YAML: {str(exc)[:300]}') from None
    if not isinstance(doc, list) or not all(isinstance(x, dict) and ({'rule', 'macro', 'list', 'required_engine_version'} & set(x)) for x in doc):
        raise ValueError('Falco rules are a list of rule, macro and list entries')


def parse_falco(lines: list[str]) -> list[dict]:
    out = []
    for line in lines[-200:]:
        f = line.split('\t')
        if len(f) == 7 and f[0] == 'a':
            out.append({'rule': hostaction.clean_text(f[1], 200), 'priority': f[2].lower(), 'time': f[3], 'proc': hostaction.clean_text(f[4], 100), 'path': hostaction.clean_text(f[5], 300), 'user': hostaction.clean_text(f[6], 80)})
    return out


def ingest_falco(conn: Conn, host: str, alerts_seen: list[dict]) -> int:
    """Warnings and worse become events, so they reach the alerts and the playbooks. Below that, the host keeps them."""
    new = 0
    for a in alerts_seen:
        kind = {'emergency': 'falco_crit', 'alert': 'falco_crit', 'critical': 'falco_crit', 'error': 'falco_crit', 'warning': 'falco_warn'}.get(a['priority'])
        if not kind:
            continue
        key = str(uuid.uuid5(uuid.NAMESPACE_URL, f'falco:{host}:{a["time"]}:{a["rule"]}:{a["path"]}'))
        summary = f'{a["rule"]}: {a["proc"] or "?"}' + (f' on {a["path"]}' if a['path'] else '') + (f' as {a["user"]}' if a['user'] else '')
        new += bool(security.record_event(conn, host, kind, summary, json.dumps(a), 'measure', None, key))
    return new


FALCO_SCENARIOS = (
    {'scenario': 'Ransomware rename suffix', 'evt_type': 'rename', 'proc': 'python3', 'path': '{mount}/finance/q4.xlsx.locked', 'user': 'www-data', 'args': 'encrypt.py'},
    {'scenario': 'Immutable flag stripped', 'evt_type': 'execve', 'proc': 'chattr', 'args': '-i {mount}/backups/hold', 'path': '{mount}/backups/hold', 'user': 'root'},
    {'scenario': 'Unauthorized disk wipe', 'evt_type': 'execve', 'proc': 'wipefs', 'pname': 'bash', 'args': '-a /dev/sdb', 'user': 'root'},
    {'scenario': 'Authorized backup script (must not alert)', 'evt_type': 'execve', 'proc': 'zpool', 'pname': 'storageforge-job', 'args': 'scrub tank', 'user': 'root'},
    {'scenario': 'Program executed from storage mount', 'evt_type': 'execve', 'proc': 'payload.elf', 'exe': '{mount}/.stage/payload.elf', 'path': '{mount}/.stage/payload.elf', 'user': 'nobody'},
    {'scenario': 'Benign SMB read (must not alert)', 'evt_type': 'open', 'proc': 'smbd', 'path': '{mount}/readme.txt', 'user': 'alice'},
)


def _split_top(expr: str, kw: str) -> list[str]:
    """Splits `expr` on ` kw ` only at parenthesis depth 0 and outside double/single quotes."""
    parts, cur, depth, q = [], [], 0, None
    i, n = 0, len(expr)
    needle = f' {kw} '
    while i < n:
        ch = expr[i]
        if q:
            cur.append(ch)
            if ch == q and (i == 0 or expr[i - 1] != '\\'):
                q = None
            i += 1
            continue
        if ch in ('"', "'"):
            q = ch
            cur.append(ch)
            i += 1
            continue
        if ch == '(':
            depth += 1
        elif ch == ')' and depth > 0:
            depth -= 1
        elif depth == 0 and expr[i:i + len(needle)].lower() == needle:
            parts.append(''.join(cur).strip())
            cur = []
            i += len(needle)
            continue
        cur.append(ch)
        i += 1
    parts.append(''.join(cur).strip())
    return [p for p in parts if p]


def _unwrap_parens(expr: str) -> str:
    expr = expr.strip()
    while expr.startswith('(') and expr.endswith(')'):
        depth, q, wrapped = 0, None, True
        for idx, ch in enumerate(expr):
            if q:
                if ch == q and (idx == 0 or expr[idx - 1] != '\\'):
                    q = None
                continue
            if ch in ('"', "'"):
                q = ch
                continue
            depth += (ch == '(') - (ch == ')')
            if depth == 0 and idx < len(expr) - 1:
                wrapped = False
                break
        if not wrapped or depth != 0:
            break
        expr = expr[1:-1].strip()
    return expr


def _falco_field(field: str, ev: dict) -> str:
    return {
        'evt.type': str(ev.get('evt_type') or ev.get('kind') or ''),
        'proc.name': str(ev.get('proc') or ''),
        'proc.pname': str(ev.get('pname') or ''),
        'proc.args': str(ev.get('args') or ''),
        'proc.cmdline': f'{ev.get("proc") or ""} {ev.get("args") or ""}'.strip(),
        'proc.exepath': str(ev.get('exe') or ev.get('path') or ''),
        'fd.name': str(ev.get('path') or ''),
        'fs.path.target': str(ev.get('path') or ''),
        'fs.path.source': str(ev.get('src_path') or ev.get('path') or ''),
        'user.name': str(ev.get('user') or ''),
    }.get(field, '')


def _expand_vals(raw: str, lists: dict) -> list[str]:
    out = []
    for tok in raw.split(','):
        v = tok.strip().strip('"\'')
        if v.startswith('$') and v[1:] in lists:
            out.extend(lists[v[1:]])
        elif v:
            out.append(v.lower())
    return out


def _eval_falco_clause(clause: str, ev: dict, macros: dict, lists: dict, depth: int = 0) -> bool:
    if depth > 8:
        return False
    clause = _unwrap_parens(clause)
    if not clause:
        return False
    if clause.lower().startswith('not '):
        return not _eval_falco_cond(clause[4:], ev, macros, lists, depth + 1)
    if re.match(r'^evt\.dir\s*=\s*[<>=]$', clause):
        return True
    if m := re.match(r'^([a-z0-9_.]+)\s+in\s*\(([^)]+)\)$', clause):
        val = _falco_field(m.group(1), ev).lower()
        return val in _expand_vals(m.group(2), lists)
    if m := re.match(r'^([a-z0-9_.]+)\s*(!=|=)\s*(.+)$', clause):
        field, op, raw = m.group(1), m.group(2), m.group(3).strip().strip('"\'')
        want = macros.get(raw, raw).lower()
        got = _falco_field(field, ev).lower()
        return (got != want) if op == '!=' else (got == want)
    if m := re.match(r'^([a-z0-9_.]+)\s+(startswith|endswith|icontains|contains)\s+(.+)$', clause):
        field, op, raw = m.group(1), m.group(2), m.group(3).strip().strip('"\'')
        want = macros.get(raw, raw)
        got = _falco_field(field, ev)
        gl, wl = got.lower(), want.lower()
        if op == 'startswith':
            return gl.startswith(wl)
        if op == 'endswith':
            return gl.endswith(wl)
        if op == 'icontains':
            return wl in gl
        return want in got or wl in gl
    if clause in macros:
        return _eval_falco_cond(macros[clause], ev, macros, lists, depth + 1)
    return False


def _eval_falco_cond(cond: str, ev: dict, macros: dict, lists: dict, depth: int = 0) -> bool:
    if depth > 8:
        return False
    cond = _unwrap_parens(cond)
    ors = _split_top(cond, 'or')
    if len(ors) > 1:
        return any(_eval_falco_cond(o, ev, macros, lists, depth + 1) for o in ors)
    ands = _split_top(cond, 'and')
    if len(ands) > 1:
        return all(_eval_falco_cond(a, ev, macros, lists, depth + 1) for a in ands)
    return _eval_falco_clause(cond, ev, macros, lists, depth + 1)


def _render_falco_output(template: str, ev: dict) -> str:
    rep = {
        '%fs.path.target': str(ev.get('path') or ''),
        '%fd.name': str(ev.get('path') or ev.get('exe') or ''),
        '%proc.name': str(ev.get('proc') or '?'),
        '%proc.pname': str(ev.get('pname') or '?'),
        '%proc.args': str(ev.get('args') or ''),
        '%proc.exepath': str(ev.get('exe') or ev.get('path') or ''),
        '%user.name': str(ev.get('user') or '?'),
        '%evt.type': str(ev.get('evt_type') or '?'),
    }
    out = str(template or '')
    for k, v in rep.items():
        out = out.replace(k, v)
    return out


def simulate_falco(conn: Conn, body: dict) -> dict:
    """Evaluates Falco YAML rules against recorded sessions/events and optional built-in scenarios without deploying to a host."""
    import yaml
    host = hostaction.known_host(conn, body['host']) if body.get('host') else None
    text = str(body.get('rules') if body.get('rules') is not None else falco_rules(conn))
    check_falco_yaml(text)
    rendered = render_falco(conn, host, text) if host else text
    doc = yaml.safe_load(rendered) or []
    macros = {x['macro']: x.get('condition', '') for x in doc if isinstance(x, dict) and 'macro' in x}
    lists = {x['list']: [str(i).lower() for i in (x.get('items') or [])] for x in doc if isinstance(x, dict) and 'list' in x}
    rules = [x for x in doc if isinstance(x, dict) and x.get('rule') and x.get('condition')]
    mount_one = '/srv'
    if host:
        m_row = conn.all("""SELECT m.mount_point FROM mounts m JOIN hosts h ON h.host_id = m.host_id
                            WHERE lower(h.hostname) = lower(:h) AND m.scan_state = 'indexed'
                            AND m.mount_point NOT IN ('/', '/boot', '/boot/efi', '/var', '/usr')
                            ORDER BY m.mount_point LIMIT 1""", {'h': host})
        if m_row:
            mount_one = m_row[0][0]
    samples: list[dict] = [{**e, 'source': str(e.get('source') or 'custom')} for e in (body.get('events') or [])[:500] if isinstance(e, dict)]
    if body.get('include_scenarios') is True:
        for sc in FALCO_SCENARIOS:
            samples.append({k: (v.replace('{mount}', mount_one) if isinstance(v, str) else v) for k, v in sc.items()} | {'source': 'scenario'})
    if host:
        for action, path, proc, uname, uid_s, at in conn.all("""SELECT action, path, process, user_name, uid, at FROM agent_file_events
                                                                WHERE lower(host) = lower(:h) ORDER BY at DESC LIMIT 200""", {'h': host}):
            samples.append({'evt_type': 'rename' if action in ('moved_from', 'moved_to') else 'execve',
                            'path': path or '', 'proc': proc or '', 'exe': path or '',
                            'user': str(uname or ('' if uid_s is None else uid_s)), 'at': at, 'source': 'recorded'})
        for kind, summary, detail, at in conn.all("""SELECT kind, summary, detail, occurred_at FROM security_events
                                                     WHERE lower(host) = lower(:h) ORDER BY occurred_at DESC LIMIT 200""", {'h': host}):
            samples.append({'evt_type': 'execve', 'path': detail or '', 'proc': kind, 'args': summary or '', 'exe': detail or '', 'at': at, 'source': 'recorded'})
    matches = []
    per_rule = {r['rule']: {'rule': r['rule'], 'priority': str(r.get('priority') or 'WARNING').lower(),
                            'desc': str(r.get('desc') or ''), 'hits': 0, 'sample_output': ''} for r in rules}
    for ev in samples:
        for r in rules:
            if _eval_falco_cond(str(r['condition']), ev, macros, lists):
                out_msg = _render_falco_output(str(r.get('output') or r['rule']), ev)
                pr = per_rule[r['rule']]
                pr['hits'] += 1
                if not pr['sample_output']:
                    pr['sample_output'] = out_msg
                if len(matches) < 200:
                    matches.append({'rule': r['rule'], 'priority': str(r.get('priority') or 'WARNING').lower(),
                                    'output': out_msg, 'proc': ev.get('proc') or '', 'path': ev.get('path') or '',
                                    'evt_type': ev.get('evt_type') or '', 'user': ev.get('user') or '',
                                    'source': ev.get('source') or 'recorded', 'scenario': ev.get('scenario') or ''})
    return {'ok': True, 'host': host, 'rules_checked': len(rules), 'evaluated': len(samples),
            'matches': matches, 'per_rule': list(per_rule.values())}


# ── YARA: rules as data, on changed files, beside ClamAV ─────────────
RULE_NAME = re.compile(r'[A-Za-z][A-Za-z0-9_ -]{0,79}')
DEFAULT_YARA = {'Ransom note wording': '''rule Ransomware_Extortion_Note_Pattern {
    strings:
        $s1 = "your files have been encrypted" nocase
        $s2 = "send bitcoin to the following address" nocase
        $s3 = "DECRYPT_FILES" ascii
    condition:
        2 of ($s*)
}
'''}
YARA_SCAN = r"""#!/usr/bin/env bash
# Written by StorageForge. Only reads: a match is reported, never touched. Rules first, then the file list, over stdin.
set -u
export LC_ALL=C
command -v yara >/dev/null || { echo "NO yara"; exit 0; }
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
rules=$dir/rules.yar list=$dir/list
while IFS= read -r line; do [[ $line == @@files ]] && break; printf '%s\n' "$line"; done >"$rules"
yara -w "$rules" /dev/null >"$dir/check" 2>&1 || { echo "BADRULES"; head -n 5 "$dir/check"; exit 0; }
n=0
while IFS= read -r line; do
  p=$(base64 -d <<<"$line" 2>/dev/null) || continue
  [[ -f $p && ! -L $p ]] || continue
  printf '%s\n' "$p" >>"$list"; n=$((n + 1))
done
start=$(date +%s)
hits=0
if ((n)); then
  while IFS= read -r p; do
    while read -r rule _; do
      [[ -n $rule ]] || continue
      printf 'found\t%s\t%s\n' "$(printf %s "$p" | base64 -w0)" "YARA:$(tr -cd 'A-Za-z0-9._:+-' <<<"$rule")"; hits=$((hits + 1))
    done < <(timeout 60 nice -n 19 yara -w "$rules" "$p" 2>/dev/null)
  done <"$list"
fi
echo "SCANNED $n $hits $(($(date +%s) - start))"
"""

YARA_TREE = r"""#!/usr/bin/env bash
# Written by StorageForge. Only reads: a sweep of a clean room, with ClamAV if it is here, and these YARA rules if they are.
set -u
export LC_ALL=C
ROOT=$1
[[ -d $ROOT ]] && findmnt -no OPTIONS --target "$ROOT" | grep -qE '(^|,)ro(,|$)' || { echo "NOTCLEANROOM $ROOT is not mounted read-only"; exit 0; }
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
cat >"$dir/rules.yar"
files=$(find "$ROOT" -xdev -type f | wc -l)
echo "FILES $files"
if command -v clamscan >/dev/null; then
  nice -n 19 clamscan -r --no-summary --infected --stdout "$ROOT" >"$dir/clam" 2>/dev/null; echo "CLAM rc=$?"
  while IFS= read -r line; do [[ $line == *' FOUND' ]] && echo "HIT clamav ${line% FOUND}"; done <"$dir/clam"
else echo "CLAM absent"; fi
if command -v yara >/dev/null && [[ -s $dir/rules.yar ]]; then
  nice -n 19 yara -w -r "$dir/rules.yar" "$ROOT" >"$dir/yara" 2>/dev/null; echo "YARA rc=$?"
  while IFS= read -r line; do echo "HIT yara $line"; done <"$dir/yara"
else echo "YARA absent"; fi
echo "SWEEP done"
"""


def list_yara(conn: Conn) -> list[dict]:
    rows = conn.all('SELECT id, name, body, enabled, updated_at FROM security_yara_rules ORDER BY name')
    return [{'id': r[0], 'name': r[1], 'body': r[2], 'enabled': bool(r[3]), 'updated_at': r[4]} for r in rows]


def save_yara(conn: Conn, body: dict, actor: str) -> dict:
    name = str(body.get('name') or '').strip()
    text = str(body.get('body') or '')
    if not RULE_NAME.fullmatch(name):
        raise ValueError('a rule set needs a plain name')
    if not re.search(r'\brule\s+\w+', text) or len(text) > 200_000:
        raise ValueError('that does not look like a YARA rule')
    conn.execute("""INSERT INTO security_yara_rules (name, body, enabled, created_by, updated_at) VALUES (:n, :b, :e, :a, :t)
                    ON CONFLICT (name) DO UPDATE SET body = excluded.body, enabled = excluded.enabled, updated_at = excluded.updated_at""",
                 {'n': name, 'b': text, 'e': int(body.get('enabled') is not False), 'a': actor, 't': NOW()})
    return {'ok': True, 'name': name}


def delete_yara(conn: Conn, rule_id: int):
    conn.execute('DELETE FROM security_yara_rules WHERE id = :i', {'i': rule_id})


def yara_text(conn: Conn) -> str:
    rows = [r['body'] for r in list_yara(conn) if r['enabled']]
    return '\n'.join(rows or DEFAULT_YARA.values())


def scan_filters(conn: Conn) -> dict:
    return {**DEFAULT_SCAN_FILTERS, **(alerts.get_setting(conn, SCAN_FILTERS) or {})}


def filtered_paths(conn: Conn, host: str, limit: int = 5000) -> list[str]:
    """What the last scan saw change, less what the filter skips. A file in the deep list is never skipped."""
    f = scan_filters(conn)
    scans = security._latest_scans(conn, host, 1)
    if not scans:
        return []
    rows = conn.all(f"""SELECT parent_path, filename, new_size FROM file_changes WHERE scan_id = :s AND change_type IN ('added', 'modified') AND NOT is_directory ORDER BY new_modified_at DESC LIMIT {int(limit) * 2}""", {'s': scans[0]['id']})
    skip, deep, limit_bytes = tuple(f['skip_ext']), tuple(f['deep_ext']), f['skip_over_mb'] * (1 << 20)
    out = []
    for parent, name, size in rows:
        low = name.lower()
        if not low.endswith(deep) and (low.endswith(skip) or (size or 0) > limit_bytes):
            continue
        out.append(security._full(parent, name))
    return out[:limit]


def yara_scan(db, conn: Conn, body: dict, actor: str) -> dict:
    """Found files join ClamAV's list, so quarantine and restore work the same. dry: a test of a rule set, and nothing is recorded."""
    from . import clamav
    host = hostaction.known_host(conn, body.get('host'))
    dry = body.get('dry') is True
    paths = filtered_paths(conn, host)
    if not paths:
        return {'ok': False, 'host': host, 'error': 'the last scan saw no changed files to scan'}
    rules = str(body['rules']) if dry and body.get('rules') else yara_text(conn)
    data = (rules + '\n@@files\n' + ''.join(sx.b64(p) + '\n' for p in paths)).encode()
    res = hostaction.run(db, host, YARA_SCAN, ref='yara-scan', mode='report', actor=actor, timeout=1800, data=data)
    if res['status'] != 'ok':
        return hostaction.result(res, 'report', host=host)
    output = res.get('output') or ''
    if 'NO yara' in output:
        return hostaction.result(res, 'report', f'{host} has no YARA: install it with the baseline, or the package', host=host)
    if 'BADRULES' in output:
        return hostaction.result(res, 'report', 'YARA refused these rules: see the output', host=host)
    m = re.search(r'^SCANNED (\d+) (\d+) (\d+)$', output, re.M)
    if not m:
        return hostaction.result(res, 'report', 'YARA did not finish: see the output', host=host)
    if dry:
        return {'ok': True, 'host': host, 'dry': True, 'scanned': int(m[1]), 'hits': int(m[2]), 'seconds': int(m[3]), 'matches': re.findall(r'^found\t\S+\t(.+)$', output, re.M)[:50], 'run_id': res.get('run_id')}
    return {'ok': True, 'host': host, 'asked': len(paths), 'scanned': int(m[1]), 'seconds': int(m[3]), 'found': clamav.add_found(conn, host, output), 'run_id': res.get('run_id')}


def clean_room_sweep(db, conn: Conn, body: dict, actor: str) -> dict:
    host = hostaction.known_host(conn, body.get('host'))
    mount = hostaction.clean_path(body.get('mount') or '/mnt/sf-cleanroom', 'the mount point')
    res = hostaction.run(db, host, YARA_TREE, [mount], ref=f'sweep:{mount}'[:200], mode='report', actor=actor, timeout=3600, data=yara_text(conn).encode())
    output = res.get('output') or ''
    if res['status'] != 'ok':
        return hostaction.result(res, 'report', host=host)
    if 'NOTCLEANROOM' in output:
        return {'ok': False, 'host': host, 'error': f'{mount} is not mounted read-only: mount the clean room first'}
    if 'SWEEP done' not in output:
        return hostaction.result(res, 'report', 'the sweep did not finish: see the output', host=host)
    hits = re.findall(r'^HIT (\w+) (.*)$', output, re.M)
    files = re.search(r'^FILES (\d+)$', output, re.M)
    # A scanner that printed an exit code did not necessarily scan: clamscan exits 0 clean or 1 infected and anything else
    # is an error, yara exits 0 and anything else is an error (its stderr is discarded), so an error is never "clean".
    ran, failed = [], []
    for t, fine in (('clam', (0, 1)), ('yara', (0,))):
        m = re.search(rf'^{t.upper()} rc=(\d+)$', output, re.M)
        if m:
            (ran if int(m[1]) in fine else failed).append(t)
    clean = not hits and bool(ran) and not failed
    message = ('Found nothing with ' + ' and '.join(ran)) if clean else None
    if failed and not hits:
        message = f'{" and ".join(failed)} failed to scan, so this is not a clean result: run it by hand on the host to see why'
    return {'ok': True, 'host': host, 'mount': mount, 'files': int(files[1]) if files else None, 'hits': [{'tool': a, 'what': b} for a, b in hits[:200]], 'ran': ran, 'failed': failed, 'clean': clean,
            'message': message, 'run_id': res.get('run_id')}


# ── playbooks: if this happens, do that ──────────────────────────────
TRIGGERS = {
    'canary_tripped': 'A decoy changed',
    'canary_source': 'Decoy touched with client known',
    'malware_detected': 'Malware or YARA match found',
    'suricata_alert': 'Suricata IDS alert',
    'rootkit_suspect': 'Live threat or rootkit sign found',
    'persistence_changed': 'Persistence, cron or authorized_keys changed',
    'aide_changed': 'AIDE integrity check found changes',
    'falco_crit': 'Falco: critical',
    'falco_warn': 'Falco: warning',
    'identity_enumeration': 'One user on many shares',
    'identity_multi_subnet': 'One user on several networks',
    'identity_off_hours': 'Connected off hours',
    'clock_jump': 'The clock jumped',
    'hold_missing': 'A hold is gone from the host',
    'entropy_flagged': 'Changed files look encrypted',
    'velocity': 'Files changing much faster than usual',
}
ACTIONS = {
    'triage': 'Save what is only in memory',
    'drop_client': 'Drop the client',
    'drop_fleet': 'Drop the client on every host',
    'quarantine_file': 'Quarantine the detected file',
    'kill_proc': 'Stop processes using the file or pid',
    'stop_workload': 'Stop containers touching the path',
    'snapshot': 'Snapshot and hold',
    'freeze': 'Make it read-only',
    'airgap': 'Engage emergency airgap',
    'measure': 'Measure the host now',
    'notify': 'Send an alert',
}
BRAKE = {'triage': 'triage', 'drop_client': 'quarantine', 'snapshot': 'snapshot', 'freeze': 'freeze'}
PLAYBOOK_TEMPLATES = [
    {'id': 'ransomware-active', 'name': 'Ransomware active brake', 'trigger': 'canary_tripped', 'mode': 'confirm', 'actions': ['triage', 'drop_fleet', 'snapshot', 'freeze', 'notify']},
    {'id': 'malware-quarantine', 'name': 'Malware file containment', 'trigger': 'malware_detected', 'mode': 'confirm', 'actions': ['quarantine_file', 'kill_proc', 'stop_workload', 'notify']},
    {'id': 'suricata-fleet', 'name': 'IPS attacker fleet ban', 'trigger': 'suricata_alert', 'mode': 'confirm', 'actions': ['drop_fleet', 'notify']},
    {'id': 'rootkit-contain', 'name': 'Live threat stop & airgap', 'trigger': 'rootkit_suspect', 'mode': 'dry_run', 'actions': ['triage', 'kill_proc', 'quarantine_file', 'airgap', 'notify']},
]


def list_playbooks(conn: Conn) -> list[dict]:
    rows = conn.all('SELECT id, name, trigger_kind, conditions_json, actions_json, enabled, dry_run, updated_at FROM security_playbooks ORDER BY name')
    return [{'id': r[0], 'name': r[1], 'trigger': r[2], 'conditions': loads(r[3]) or {}, 'actions': loads(r[4]) or [], 'enabled': bool(r[5]), 'dry_run': bool(r[6]), 'updated_at': r[7]} for r in rows]


def save_playbook(conn: Conn, body: dict, actor: str) -> dict:
    name = str(body.get('name') or '').strip()
    if not RULE_NAME.fullmatch(name):
        raise ValueError('a playbook needs a plain name')
    trigger = str(body.get('trigger') or '')
    if trigger not in TRIGGERS:
        raise ValueError('trigger is one of ' + ', '.join(TRIGGERS))
    seen_act: set[str] = set()
    actions = [a for a in (body.get('actions') or []) if a in ACTIONS and not (a in seen_act or seen_act.add(a))]
    if not actions:
        raise ValueError('a playbook has to do something')
    c = body.get('conditions') or {}
    conditions = {k: hostaction.clean_text(c[k], 200).strip() for k in ('host', 'path') if c.get(k)}
    # it starts by saying what it would do. Turning that off is a choice, made after watching it: a missing mode is the safe one,
    # and a value that is none of the known ones (null, a typo) is refused rather than taken for 'do it by itself'
    mode = body.get('mode') or 'dry_run'
    if mode not in ('dry_run', 'confirm', 'live', 'auto'):
        raise ValueError("mode is one of dry_run, confirm, live")
    conn.execute("""INSERT INTO security_playbooks (name, trigger_kind, conditions_json, actions_json, enabled, dry_run, created_by, updated_at) VALUES (:n, :k, :c, :a, :e, :d, :b, :t)
                    ON CONFLICT (name) DO UPDATE SET trigger_kind = excluded.trigger_kind, conditions_json = excluded.conditions_json, actions_json = excluded.actions_json, enabled = excluded.enabled, dry_run = excluded.dry_run, updated_at = excluded.updated_at""",
                 {'n': name, 'k': trigger, 'c': json.dumps(conditions), 'a': json.dumps(actions), 'e': int(body.get('enabled') is not False), 'd': int(mode == 'dry_run'), 'b': actor, 't': NOW()})
    if mode == 'confirm':
        conn.execute("UPDATE security_playbooks SET conditions_json = :c WHERE name = :n", {'c': json.dumps({**conditions, 'confirm': True}), 'n': name})
    return {'ok': True, 'name': name}


def delete_playbook(conn: Conn, playbook_id: int):
    conn.execute('DELETE FROM security_playbooks WHERE id = :i', {'i': playbook_id})


EVENT_KEYS = ('path_b64', 'client', 'pid', 'event', 'comm', 'sig', 'severity', 'dest', 'signature_id')


def _only_paths(paths) -> dict:
    """Absolute paths, each taken whole, as the only fields: a list of what the host saw can name files and nothing else."""
    found = [p for p in (paths if isinstance(paths, list) else []) if isinstance(p, str) and p.startswith('/')][:100]
    return {'path': found[0], 'paths': found} if found else {}


def _json(s: str):
    try:
        return json.loads(s)
    except ValueError:
        return None


def aide_paths(detail: str) -> list[str]:
    """The paths of an aide_changed event. Its entries are AIDE report lines ('f   +  : /srv/x', 'changed: /etc/passwd'), and the
    path is everything after the first ': /', spaces and all. Since 0.6.11 the entries are a JSON list; before, they were joined
    with '; ', which a file name can hold too, so those are split as well as they can be."""
    s = (detail or '').strip()
    entries = _json(s) if s.startswith('[') else s.split('; ')
    out = []
    for e in entries if isinstance(entries, list) else []:
        at = e.find(': /') if isinstance(e, str) else -1
        if at >= 0:
            out.append(e[at + 2:])
    return out


def event_fields(detail: str, kind: str = '') -> dict:
    """The fields a playbook acts on (ban a client, kill a pid, quarantine a path), from an event's detail. A value the host observed
    (a file name, a process name, an AIDE report line) must not be able to add a field. So the k=v;k=v pass only reads details
    StorageForge wrote itself, with observed text base64'd or escaped, and there the first of a key stands and a client or pid that
    is not an address or a number is dropped. What a host saw as plain text gives paths only, each taken whole: an aide_changed
    report, a Falco alert (a JSON object, whose path alone is read) and entropy_flagged (a JSON list of flagged paths). 'paths' holds
    every path an event names, and 'path' the first."""
    s = (detail or '').lstrip()
    if kind == 'aide_changed':
        return _only_paths(aide_paths(s))
    if s.startswith('{'):
        d = _json(s)
        return _only_paths([d.get('path')]) if isinstance(d, dict) else {}
    if s.startswith('['):
        return _only_paths(_json(s))
    out: dict = {}
    for part in s.split(';'):
        k, sep, v = part.partition('=')
        if sep and k in EVENT_KEYS and k not in out:
            out[k] = v
    if out.get('pid') and not out['pid'].isdigit():
        del out['pid']
    if out.get('client'):
        try:
            ipaddress.ip_address(out['client'])
        except ValueError:
            del out['client']
    if out.get('path_b64'):
        out['path'] = hostaction.b64text(out['path_b64']) or ''
    return out


def _fields_for(pb: dict, host: str, fields: dict) -> dict | None:
    """What this playbook acts on, or None when its conditions leave the event out. A path condition passes when any path the event
    names is under it, and that path is the one acted on: an encrypted file under /srv/finance is not the first of the flagged ones."""
    c = pb['conditions']
    if c.get('host') and not fnmatch.fnmatch(host, c['host']):
        return None
    if c.get('path'):
        hit = next((p for p in (fields.get('paths') or [fields.get('path') or '']) if p.startswith(c['path'])), None)
        return None if hit is None else {**fields, 'path': hit}
    return fields


def _client_of(conn: Conn, host: str, event_id: int, fields: dict) -> str:
    """A trip's first event names the path, and the next one, canary_source, says who. Attribution comes a moment later, if at all."""
    if fields.get('client'):
        return fields['client']
    path = fields.get('path_b64')
    if not path:
        return ''
    for detail in (r[0] for r in conn.all("SELECT detail FROM security_events WHERE lower(host) = lower(:h) AND kind = 'canary_source' AND event_id >= :e ORDER BY event_id LIMIT 20", {'h': host, 'e': event_id})):
        f = event_fields(detail, 'canary_source')
        if f.get('path_b64') == path and f.get('client'):
            return f['client']
    return ''


def run_actions(db, conn: Conn, pb: dict, host: str, event: dict, fields: dict) -> dict:
    """Each action reports what it really did. A brake step runs through the same program a person pulls, with a run on the host behind it."""
    from . import clamav
    actor = f'playbook:{pb["name"]}'[:60]
    steps, failed = [], []
    actions = pb['actions']
    handled_file = False
    brake_done = False
    for act in actions:
        if act in BRAKE:
            if brake_done:
                continue
            brake_done = True
            brake = [BRAKE[a] for a in actions if a in BRAKE]
            client = _client_of(conn, host, event['id'], fields)
            if client:
                try:
                    security.clean_target(conn, host, client)
                except ValueError as exc:       # an exempt, controller or odd address: the other brake steps still run, only the ban is left out
                    steps.append({'step': 'drop', 'status': 'skipped', 'detail': str(exc)[:200]})
                    client = ''
            out = security.brake(db, conn, {'host': host, 'path': fields.get('path') or '', 'client_ip': client, 'actions': brake, 'mode': 'apply', 'reason': f'{pb["name"]}: {event["summary"]}'[:200], 'minutes': ban_minutes(conn, 2)}, actor)
            steps += out.get('steps') or []
            if out.get('error'):
                failed.append(out['error'])
        elif act == 'kill_proc' and not (fields.get('pid') and str(fields['pid']).isdigit() and int(fields['pid']) > 1):
            # Falco, AIDE and entropy events name files only; a run that says nothing here would look as if it had stopped something
            if not ('quarantine_file' in actions and fields.get('path')):
                steps.append({'step': 'kill_proc', 'status': 'skipped', 'detail': 'the event names no process'})
        elif act == 'kill_proc':
            want_q = 'quarantine_file' in actions and bool(fields.get('path')) and not handled_file
            k = kill_threat(db, conn, {'host': host, 'pid': int(fields['pid']), 'comm': fields.get('comm') or '', 'path': fields.get('path') or '', 'quarantine': want_q, 'mode': 'apply'}, actor)
            steps.append({'step': 'kill_proc', 'status': 'ok' if k.get('ok') else 'failed', 'detail': f'pid {fields["pid"]}' + (' + quarantined' if k.get('quarantined') else '')})
            if not k.get('ok'):
                failed.append(k.get('error') or 'kill_proc failed')
            if k.get('quarantined'):
                handled_file = True
        elif act == 'quarantine_file' and fields.get('path') and not handled_file:
            tpath = fields['path']
            if clamav.is_system_path(tpath):
                steps.append({'step': 'quarantine_file', 'status': 'skipped', 'detail': f'system path kept: {tpath}'})
            else:
                did = clamav.open_detection(conn, host, tpath, fields.get('sig') or 'THREAT:Playbook')
                if did:
                    q = clamav.quarantine(db, conn, did, actor, allow_system=False, kill_open='kill_proc' in actions)
                    steps.append({'step': 'quarantine_file', 'status': 'ok' if q.get('ok') else 'failed', 'detail': tpath + (f' (killed {q["killed"]})' if q.get('killed') else '')})
                    if not q.get('ok'):
                        failed.append(q.get('error') or 'quarantine_file failed')
                    handled_file = True
        elif act == 'drop_fleet':
            client = _client_of(conn, host, event['id'], fields)
            if not client:
                steps.append({'step': 'drop_fleet', 'status': 'skipped', 'detail': 'no client address known'})
            else:
                targets = sorted({r['host'] for r in deploy.access(conn) if r.get('state') == 'ready' and deploy.ready(conn, r['host'])}) or [host]
                mins = ban_minutes(conn, 2) or 60
                dropped, bad_hosts = [], []
                for h in targets:
                    res = security.quarantine(db, conn, {'host': h, 'ip_address': client, 'minutes': mins, 'reason': f'{pb["name"]}: {event["summary"]}'[:200], 'mode': 'apply'}, actor)
                    (dropped if res.get('ok') else bad_hosts).append(h)
                steps.append({'step': 'drop_fleet', 'status': 'failed' if bad_hosts and not dropped else 'ok', 'detail': f'{client} on {", ".join(dropped)}' if dropped else ', '.join(bad_hosts)})
                if bad_hosts and not dropped:
                    failed.append(f'drop_fleet failed on {", ".join(bad_hosts)}')
        elif act == 'stop_workload':
            tpath = fields.get('path') or ''
            if not tpath:
                steps.append({'step': 'stop_workload', 'status': 'skipped', 'detail': 'no path in event'})
            else:
                w = hostaction.run(db, host, sx.stop_workload_script(tpath), ['--apply'], ref='stop-workload', mode='apply', actor=actor, timeout=120)
                stopped = re.findall(r'^STOPPED_CONTAINER \w+ (\S+)$', w.get('output') or '', re.M)
                ok = w['status'] in deploy.FINISHED
                steps.append({'step': 'stop_workload', 'status': 'ok' if ok else 'failed', 'detail': ', '.join(stopped) if stopped else 'no matching container'})
                if not ok:
                    failed.append('stop_workload failed')
        elif act == 'airgap':
            ag = security.airgap(db, conn, {'host': host, 'enabled': True, 'mode': 'apply'}, actor)
            steps.append({'step': 'airgap', 'status': 'ok' if ag.get('ok') else 'failed', 'detail': ag.get('error') or 'engaged'})
            if not ag.get('ok'):
                failed.append(ag.get('error') or 'airgap failed')
        elif act == 'measure':
            m = security.measure(db, conn, host, actor)
            steps.append({'step': 'measure', 'status': 'ok' if m.get('ok') else 'failed', 'detail': m.get('error') or ''})
        elif act == 'notify':
            res = alerts.send(alerts.get_setting(conn, 'alerts'), f'{pb["name"]}: {host}', event['summary'], 'crit', {'kind': 'playbook', 'ref': host}, branding.name(conn))
            steps.append({'step': 'notify', 'status': 'ok', 'detail': '; '.join(res)})
    return {'steps': steps, 'failed': failed}


def _record_run(conn: Conn, pb: dict, host: str, event_id, outcome: str, detail: dict) -> int:
    return conn.scalar('INSERT INTO security_playbook_runs (playbook_id, event_id, host, at, outcome, detail_json) VALUES (:p, :e, :h, :t, :o, :d) RETURNING id',
                       {'p': pb['id'], 'e': event_id, 'h': host, 't': NOW(), 'o': outcome, 'd': json.dumps(detail, default=str)[:8000]})


def fire(db, conn: Conn, trigger: str, host: str, event: dict) -> list[int]:
    seen = event_fields(event.get('detail') or '', trigger)
    runs = []
    for pb in list_playbooks(conn):
        fields = _fields_for(pb, host, seen) if pb['enabled'] and pb['trigger'] == trigger else None
        if fields is None:
            continue
        if pb['dry_run']:
            runs.append(_record_run(conn, pb, host, event['id'], 'would', {'actions': pb['actions'], 'summary': event['summary']}))
        elif pb['conditions'].get('confirm'):
            runs.append(_record_run(conn, pb, host, event['id'], 'pending', {'actions': pb['actions'], 'summary': event['summary'], 'fields': fields}))
        else:
            out = run_actions(db, conn, pb, host, event, fields)
            runs.append(_record_run(conn, pb, host, event['id'], 'failed' if out['failed'] else 'ran', {'actions': pb['actions'], 'summary': event['summary'], **out}))
    return runs


def note_velocity(conn: Conn):
    """A change rate above a host's own usual is worked out from scans, so here it becomes an event a playbook can follow. Once for each scan."""
    for (name,) in conn.all('SELECT hostname FROM hosts'):
        v = security.velocity(conn, name)
        if v.get('anomaly'):
            latest = v['latest']
            security.record_event(conn, name, 'velocity', f'{latest["files_per_hour"]} files an hour against a usual {v["baseline_median"]}', '', 'scan', latest['at'], str(uuid.uuid5(uuid.NAMESPACE_URL, f'velocity:{name}:{latest["at"]}')))


def process_events(db, conn: Conn) -> int:
    """New events since the last look, in order. The cursor moves first: a host that cannot be reached must not be braked again and again."""
    cursor = alerts.get_setting(conn, PLAYBOOK_CURSOR)
    newest = conn.scalar('SELECT max(event_id) FROM security_events') or 0
    if cursor is None:                # the first look starts from now: history does not fire playbooks
        alerts.set_setting(conn, PLAYBOOK_CURSOR, newest, 'system')
        return 0
    if newest <= cursor:
        return 0
    rows = conn.all('SELECT event_id, host, kind, summary, detail FROM security_events WHERE event_id > :c ORDER BY event_id LIMIT 500', {'c': cursor})
    if not rows:
        return 0
    # The cursor stops at the last event read, not at the newest: past a full batch the rest is read on the next look.
    alerts.set_setting(conn, PLAYBOOK_CURSOR, rows[-1][0], 'system')
    done = 0
    for eid, host, kind, summary, detail in rows:
        if kind in TRIGGERS:
            try:
                done += len(fire(db, conn, kind, host, {'id': eid, 'summary': summary, 'detail': detail}))
            except Exception:           # the cursor has moved: one event that cannot be acted on must not cost the rest of the batch
                errlog.trace()
    return done


def pending_runs(conn: Conn) -> list[dict]:
    rows = conn.all("""SELECT r.id, r.playbook_id, COALESCE(p.name, ''), r.event_id, r.host, r.at, r.detail_json
                       FROM security_playbook_runs r LEFT JOIN security_playbooks p ON p.id = r.playbook_id
                       WHERE r.outcome = 'pending' ORDER BY r.at DESC LIMIT 100""")
    out = []
    for r in rows:
        d = loads(r[6]) or {}
        name = r[2] or d.get('playbook') or f'Host policy ({r[4]})'
        out.append({'id': r[0], 'playbook_id': r[1], 'playbook': name, 'event_id': r[3], 'host': r[4], 'at': r[5],
                    **{k: v for k, v in d.items() if k in ('actions', 'summary')}})
    return out


def playbook_runs(conn: Conn, limit: int = 100) -> list[dict]:
    rows = conn.all(f"""SELECT r.id, COALESCE(p.name, ''), r.host, r.at, r.outcome, r.detail_json
                        FROM security_playbook_runs r LEFT JOIN security_playbooks p ON p.id = r.playbook_id
                        ORDER BY r.at DESC, r.id DESC LIMIT {int(limit)}""")
    out = []
    for r in rows:
        d = loads(r[5]) or {}
        out.append({'id': r[0], 'playbook': r[1] or d.get('playbook') or f'Host policy ({r[2]})', 'host': r[2], 'at': r[3], 'outcome': r[4], 'detail': d})
    return out


def decide_run(db, conn: Conn, run_id: int, confirm: bool, actor: str) -> dict:
    rows = conn.all("SELECT r.playbook_id, r.event_id, r.host, r.detail_json FROM security_playbook_runs r WHERE r.id = :i AND r.outcome = 'pending'", {'i': run_id})
    if not rows:
        raise LookupError('nothing is waiting there')
    pid, eid, host, raw = rows[0]
    detail = loads(raw) or {}
    pb = ({'id': 0, 'name': detail.get('playbook') or f'Malware policy ({host})', 'actions': detail.get('actions') or ['quarantine_file']}
          if pid == 0 else next((p for p in list_playbooks(conn) if p['id'] == pid), None))
    if not confirm or not pb:
        conn.execute("UPDATE security_playbook_runs SET outcome = 'dismissed', detail_json = :d WHERE id = :i", {'d': json.dumps({**detail, 'by': actor}), 'i': run_id})
        return {'ok': True, 'host': host, 'outcome': 'dismissed'}
    out = run_actions(db, conn, pb, host, {'id': eid, 'summary': detail.get('summary') or ''}, detail.get('fields') or {})
    outcome = 'failed' if out['failed'] else 'ran'
    conn.execute('UPDATE security_playbook_runs SET outcome = :o, detail_json = :d WHERE id = :i', {'o': outcome, 'd': json.dumps({**detail, **out, 'by': actor}, default=str)[:8000], 'i': run_id})
    return {'ok': not out['failed'], 'host': host, 'outcome': outcome, 'steps': out['steps'], **({'error': '; '.join(out['failed'])} if out['failed'] else {})}


# ── ban tiers ────────────────────────────────────────────────────────
def ban_tiers(conn: Conn) -> dict:
    return alerts.get_setting(conn, BAN_TIERS) or DEFAULT_BAN_TIERS


def save_ban_tiers(conn: Conn, body: dict, actor: str) -> dict:
    out = {}
    for t in ('1', '2', '3'):
        v = (body.get('tiers') or {}).get(t) or {}
        minutes = hostaction.int_or(v.get('minutes'))
        if minutes is None or not 0 <= minutes <= 525600:
            raise ValueError(f'tier {t}: minutes is 0 (until lifted) to 525600')
        out[t] = {'label': hostaction.clean_text(v.get('label') or DEFAULT_BAN_TIERS[t]['label'], 80), 'minutes': minutes}
    alerts.set_setting(conn, BAN_TIERS, out, actor)
    return {'ok': True, 'tiers': out}


def ban_minutes(conn: Conn, tier: int) -> int:
    return int(ban_tiers(conn).get(str(tier), {}).get('minutes') or 0)


def next_tier(conn: Conn, host: str, ip: str, asked: int) -> int:
    """A second offence inside 30 days goes up a tier, and a tier never goes down by itself."""
    prior = conn.scalar('SELECT max(tier) FROM security_ban_history WHERE lower(host) = lower(:h) AND ip_address = :i AND at > :t', {'h': host, 'i': ip, 't': NOW() - 30 * 86400})
    return min(3, max(asked, prior + 1)) if prior else asked


def record_ban(conn: Conn, host: str, ip: str, tier: int, reason: str):
    conn.execute('INSERT INTO security_ban_history (host, ip_address, tier, at, reason) VALUES (:h, :i, :t, :a, :r)', {'h': host, 'i': ip, 't': tier, 'a': NOW(), 'r': reason[:200]})


# ── thresholds and filters ───────────────────────────────────────────
def thresholds(conn: Conn) -> dict:
    return alerts.get_setting(conn, THRESHOLDS) or {'velocity': {}, 'entropy': []}


def save_thresholds(conn: Conn, body: dict, actor: str) -> dict:
    vel = {}
    for host, v in (body.get('velocity') or {}).items():
        name = hostaction.known_host(conn, host)
        factor, floor = float(v.get('factor') or security.VELOCITY_FACTOR), hostaction.int_or(v.get('floor'), security.VELOCITY_FLOOR)
        if not 1 <= factor <= 100 or floor is None or not 1 <= floor <= 10_000_000:
            raise ValueError('a factor is 1 to 100, and a floor 1 to 10,000,000 files an hour')
        vel[name] = {'factor': factor, 'floor': floor}
    ent = []
    for e in body.get('entropy') or []:
        prefix = hostaction.clean_path(e.get('prefix'), 'a folder')
        t = float(e.get('threshold') or 0)
        if not 1 <= t <= 8:
            raise ValueError('an entropy threshold is 1 to 8 bits a byte')
        ent.append({'prefix': prefix, 'threshold': t})
    out = {'velocity': vel, 'entropy': ent}
    alerts.set_setting(conn, THRESHOLDS, out, actor)
    return {'ok': True, **out}


def velocity_limits(conn: Conn, host: str) -> tuple[float, int]:
    v = thresholds(conn)['velocity'].get(host) or {}
    return v.get('factor', security.VELOCITY_FACTOR), v.get('floor', security.VELOCITY_FLOOR)


def entropy_limit(conn: Conn, path: str) -> float:
    best, limit = -1, security.ENTROPY_FLAG
    for e in thresholds(conn)['entropy']:
        if (path == e['prefix'] or path.startswith(e['prefix'].rstrip('/') + '/')) and len(e['prefix']) > best:
            best, limit = len(e['prefix']), e['threshold']
    return limit


def avc_noise(conn: Conn) -> list[dict]:
    return alerts.get_setting(conn, AVC_NOISE) or []


def save_avc_noise(conn: Conn, body: dict, actor: str) -> dict:
    rows = [{'daemon': hostaction.clean_text(x.get('daemon') or '*', 60), 'path': hostaction.clean_text(x.get('path') or '*', 200)} for x in (body.get('rules') or [])[:200]]
    alerts.set_setting(conn, AVC_NOISE, rows, actor)
    return {'ok': True, 'rules': rows}


def mark_avc(conn: Conn, avc: list[dict]) -> list[dict]:
    """Noise is folded away, never deleted. A daemon reaching for something it should never want stands out, noise rule or not."""
    noise = avc_noise(conn)
    out = []
    for a in avc:
        lateral = any(str(a.get('path') or '').startswith(p) for p in LATERAL) and a.get('storage')
        quiet = not lateral and any(fnmatch.fnmatch(str(a.get('daemon') or ''), n['daemon']) and fnmatch.fnmatch(str(a.get('path') or ''), n['path']) for n in noise)
        out.append({**a, 'lateral': lateral, 'noise': quiet})
    return out


def context_map(conn: Conn) -> list[dict]:
    return alerts.get_setting(conn, CONTEXT_MAP) or []


def save_context_map(conn: Conn, body: dict, actor: str) -> dict:
    rows = []
    for x in (body.get('rules') or [])[:200]:
        t = str(x.get('type') or '')
        if not security.SE_TYPE_RE.fullmatch(t):
            raise ValueError(f'{t[:40]} is not an SELinux type')
        rows.append({'pattern': hostaction.clean_path(x.get('pattern'), 'a path pattern'), 'type': t})
    alerts.set_setting(conn, CONTEXT_MAP, rows, actor)
    return {'ok': True, 'rules': rows}


def context_drift(conn: Conn, host: str, fcontext: list[dict]) -> list[dict]:
    rules = context_map(conn)
    out = []
    for f in fcontext:
        want = next((r['type'] for r in rules if fnmatch.fnmatch(f['path'], r['pattern'])), None)
        if want and f.get('live') != want:
            out.append({'path': f['path'], 'live': f.get('live'), 'want': want})
    return out


def stage_context(conn: Conn, body: dict, actor: str) -> dict:
    host = hostaction.known_host(conn, body.get('host'))
    m = security.measurement(conn, host) or {}
    tasks = [{'type': 'selinux-relabel', 'host': host, 'params': {'path': d['path'], 'type': d['want']}} for d in context_drift(conn, host, m.get('fcontext') or [])]
    if not tasks:
        return {'ok': True, 'host': host, 'plan_id': None, 'tasks': 0, 'message': 'every mount the last measurement read matches its rule'}
    return {'ok': True, 'host': host, 'plan_id': stage_plan(conn, f'Labels: {host}'[:80], tasks, actor), 'tasks': len(tasks)}


def stage_apparmor(conn: Conn, body: dict, actor: str) -> dict:
    """Stages AppArmor local path rules and/or profile mode changes into Changes."""
    host = hostaction.known_host(conn, body.get('host'))
    profile = str(body.get('profile') or '').strip()
    if not profile or not re.fullmatch(r'[A-Za-z0-9._-]+', profile):
        raise ValueError('profile must be an AppArmor profile filename such as usr.sbin.smbd')
    mode = str(body.get('mode') or '').strip().lower()
    if mode not in ('', 'enforce', 'complain'):
        raise ValueError('mode must be enforce or complain')
    rules = str(body.get('rules') or '').strip()
    tasks = []
    if rules:
        tasks.append({'type': 'apparmor-local', 'host': host, 'params': {'profile': profile, 'rules': rules}, 'note': f'AppArmor local: {profile}'})
    if mode:
        tasks.append({'type': 'apparmor-mode', 'host': host, 'params': {'profile': profile, 'mode': mode}, 'note': f'AppArmor mode: {profile}'})
    if not tasks:
        raise ValueError('specify rules or a profile mode to stage')
    return {'ok': True, 'host': host, 'profile': profile, 'plan_id': stage_plan(conn, f'AppArmor: {host} ({profile})'[:80], tasks, actor), 'tasks': len(tasks)}


def aide_watch(conn: Conn) -> list[str]:
    return alerts.get_setting(conn, AIDE_WATCH) or []


def save_aide_watch(conn: Conn, body: dict, actor: str) -> dict:
    rows = sorted({hostaction.clean_path(p, 'a path') for p in (body.get('paths') or [])[:200]})
    alerts.set_setting(conn, AIDE_WATCH, rows, actor)
    return {'ok': True, 'paths': rows}


# ── offline packages ─────────────────────────────────────────────────
TOOLS = ('auditd', 'aide', 'lynis', 'nftables', 'chrony', 'inotify-tools', 'yara')
CHECK_BODY = r"""
pm_is=$(pm)
echo "PM $pm_is"
while read -r what cmd; do
  if command -v "$cmd" >/dev/null; then echo "TOOL $what present"; continue; fi
  pkg=$(pkg_for "$pm_is" "$what")
  case $pm_is in
    apt-get) v=$(apt-cache policy "$pkg" 2>/dev/null | awk '/Candidate:/ {print $2}'); [[ -n $v && $v != "(none)" ]] && r=installable || r=blocked ;;
    dnf|yum) "$pm_is" -q --cacheonly list --available "$pkg" >/dev/null 2>&1 && r=installable || { "$pm_is" -q list --available "$pkg" >/dev/null 2>&1 && r=installable || r=blocked; } ;;
    zypper) zypper -nq --no-refresh info "$pkg" 2>/dev/null | grep -q '^Name' && r=installable || r=blocked ;;
    pacman) pacman -Si "$pkg" >/dev/null 2>&1 && r=installable || r=blocked ;;
    *) r=blocked ;;
  esac
  echo "TOOL $what $r"
done <<'SF_TOOLS'
@TOOLS@SF_TOOLS
echo "DONE"
"""

BUNDLE_BODY = r"""
section "Offline bundle"
m=$(pm); arch=$(uname -m); . /etc/os-release 2>/dev/null; distro=${ID:-unknown}-${VERSION_ID:-0}
name=sf-security-bundle-$distro-$arch; dir=/var/lib/storageforge/bundles; work=$dir/$name.work
info "packages for $distro on $arch, downloaded with $m on this host. Use it on hosts of the same distro and version"
if ((APPLY == 0)); then missing "would download: $PKGS"; finished; exit 0; fi
rm -rf "$work"; mkdir -p "$work"
case $m in
  apt-get) (cd "$work" && for p in $PKGS; do apt-get -o DPkg::Lock::Timeout=120 download $(apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts --no-breaks --no-replaces --no-enhances "$p" 2>/dev/null | grep '^[a-zA-Z0-9]' | sort -u) 2>/dev/null || apt-get download "$p"; done) ;;
  dnf|yum) "$m" download -q --resolve --destdir "$work" $PKGS ;;
  zypper) zypper -nq --pkg-cache-dir "$work" install -y --download-only $PKGS ;;
  pacman) pacman -Sw --noconfirm --cachedir "$work" $PKGS ;;
  *) conflict "no package manager here to download with"; exit 1 ;;
esac
count=$(find "$work" -type f | wc -l)
((count)) || { conflict "nothing was downloaded: is this host online?"; exit 1; }
tar -C "$work" -czf "$dir/$name.tar.gz" .
sum=$(sha256sum "$dir/$name.tar.gz" | cut -d' ' -f1)
rm -rf "$work"
ok "$count packages in $dir/$name.tar.gz"
echo "BUNDLE $dir/$name.tar.gz $sum $count"
finished
"""


def package_check(db, conn: Conn, body: dict, actor: str) -> dict:
    """Satisfied, installable or blocked for each tool, from the host's own package lists. Read only."""
    from .scriptkit import NEEDS
    host = hostaction.known_host(conn, body.get('host'))
    tools = ''.join(f'{w} {NEEDS[w][0]}\n' for w in TOOLS)
    script = sx.head() + PACKAGES + 'APPLY=0\n' + _tools_map() + CHECK_BODY.replace('@TOOLS@', tools)
    res = hostaction.run(db, host, script, ref='packages', mode='report', actor=actor, timeout=300)
    if res['status'] != 'ok' or 'DONE' not in (res.get('output') or ''):
        return hostaction.result(res, 'report', 'the check did not finish: see the output', host=host)
    out = {m[1]: m[2] for m in re.finditer(r'^TOOL (\S+) (\S+)$', res['output'], re.M)}
    pm = re.search(r'^PM (\S+)$', res['output'], re.M)
    now = NOW()
    readings.save(conn, host, 'packages', now, 'check', {'pm': pm[1] if pm else None, 'tools': out})
    return {'ok': True, 'host': host, 'pm': pm[1] if pm else None, 'tools': out, 'checked_at': now, 'run_id': res.get('run_id')}


def _tools_map() -> str:
    from .scriptkit import NEEDS
    lines = ['pkg_for() { case "$1:$2" in\n']
    for w in TOOLS:
        for pm, name in NEEDS[w][1].items():
            lines.append(f'  {pm}:{w}) echo {shlex.quote(name)} ;;\n')
    lines.append('  *) echo "$2" ;;\nesac; }\n')
    return ''.join(lines)


def bundle(db, conn: Conn, body: dict, actor: str) -> dict:
    """Runs on an online host of the same distro. The file stays on that host until someone moves it, with its checksum."""
    host, mode = hostaction.known_host(conn, body.get('host')), hostaction.mode_of(body)
    # the distro's own names, worked out on the host
    script = sx.head() + PACKAGES + sx.APPLY_ONLY + _tools_map() + 'PKGS=$(for w in ' + ' '.join(TOOLS) + '; do pkg_for "$(pm)" "$w"; done | tr "\\n" " ")\n' + BUNDLE_BODY
    res, out = hostaction.act(db, host, script, mode, 'bundle', actor, r'^BUNDLE ', 1800)
    out.update(host=host)
    if res and mode == 'apply' and out['ok']:
        m = re.search(r'^BUNDLE (\S+) (\S+) (\d+)$', res['output'], re.M)
        out.update(path=m[1], sha256=m[2], packages=int(m[3]))
    return out


def discover_mirrors(conn: Conn, host: str) -> dict:
    """Returns configured package mirrors/repositories discovered on `host` by the package inventory scan."""
    from . import pkglist
    name = hostaction.known_host(conn, host)
    pk = pkglist.for_host(conn, name) or {}
    seen, mirrors = set(), []
    for r in pk.get('repos') or []:
        u = r.get('url') if isinstance(r, dict) else (str(r) if r else '')
        if u and u not in seen:
            seen.add(u)
            mirrors.append(u)
    return {'ok': True, 'host': name, 'pm': pk.get('pm'), 'distro': pk.get('distro'), 'mirrors': mirrors}


# ── the whole picture, in tiles ──────────────────────────────────────
TILES = {'posture': 'Fleet state', 'alarms': 'Alarms', 'decoys': 'Decoys', 'blocked': 'Who is dropped', 'holds': 'Holds', 'entropy': 'Files that look encrypted', 'avc': 'Storage denials', 'lynis': 'Hardening index', 'compliance': 'Checks passing', 'exposure': 'Widest exposure', 'playbooks': 'Playbooks', 'toolbox': 'Toolbox health'}


def tile_kinds(conn: Conn | None = None) -> dict[str, str]:
    """Built-in dashboard tiles plus per-tool Toolbox tiles when a database connection is available."""
    out = dict(TILES)
    if conn is not None:
        from . import toolbox
        for e in toolbox.catalog(conn):
            out[f'tool:{e["id"]}'] = f'Tool: {e["name"]}'
    return out


def tile(conn: Conn, kind: str, host: str | None) -> dict:
    """Every number here was measured. A tile with nothing to read says so; it never shows zero for unread."""
    if kind.startswith('tool:'):
        from . import tbadapters
        return tbadapters.tool_tile(conn, kind.split(':', 1)[1], hostaction.known_host(conn, host) if host else None)
    if kind not in TILES:
        raise LookupError(f'no such tile: {kind[:40]}')
    names = [hostaction.known_host(conn, host)] if host else [r[0] for r in conn.all('SELECT hostname FROM hosts ORDER BY hostname')]
    if kind == 'toolbox':
        from . import tbadapters
        return tbadapters.dashboard_summary(conn, hostaction.known_host(conn, host) if host else None)
    if kind == 'posture':
        p = security.posture(conn, host)
        return {'state': p['state'], 'text': p['banner']}
    if kind == 'alarms':
        rows = [e for n in names for e in security.list_events(conn, n, 20, False) if not e['acknowledged_at']]
        return {'rows': [{'label': e['summary'][:120], 'value': e['severity'], 'at': e['occurred_at'], 'host': e['host']} for e in sorted(rows, key=lambda e: -e['occurred_at'])[:10]]}
    if kind == 'decoys':
        rows = conn.all('SELECT host, status FROM security_canaries')
        armed, tripped = sum(1 for h, s in rows if s == 'armed' and h in names), sum(1 for h, s in rows if s == 'tripped' and h in names)
        return {'stats': [{'label': 'Armed', 'value': armed}, {'label': 'Tripped', 'value': tripped}]} if rows else {'none': 'No decoys deployed'}
    if kind == 'blocked':
        rows = security.firewall_view(conn, host)['quarantine']
        return {'rows': [{'label': q['ip_address'], 'value': q['reason'][:80], 'at': q['added_at'], 'host': q['host']} for q in rows[:10]]} if rows else {'none': 'Nobody is dropped'}
    if kind == 'holds':
        h = security.worm_view(conn, host)['summary']
        return {'stats': [{'label': 'Active', 'value': h['active']}, {'label': 'Seen on host', 'value': h['verified']}, {'label': 'Gone from host', 'value': h['missing']}, {'label': 'Expiring in a day', 'value': h['expiring_24h']}]}
    if kind == 'entropy':
        rows = []
        for n in names:
            e = security.measurement(conn, n, 'entropy')
            if e:
                rows += [{'label': f['path'][-80:], 'value': f['entropy'], 'host': n} for f in e.get('flagged') or []]
        return {'rows': rows[:10]} if rows else {'none': 'Nothing flagged, or nothing sampled'}
    if kind == 'avc':
        rows = []
        for n in names:
            m = security.measurement(conn, n)
            if m:
                rows += [{'label': f'{a.get("daemon")} on {a.get("path")}', 'value': a.get('action'), 'at': a.get('at'), 'host': n} for a in mark_avc(conn, m.get('avc') or []) if a.get('storage') and not a['noise']]
        return {'rows': rows[:10]} if rows else {'none': 'No storage denials in what was read'}
    if kind in ('lynis', 'compliance'):
        series = {n: trend(conn, n, kind, 30) for n in names}
        rows = [{'label': n, 'value': v[-1]['value'], 'series': [x['value'] for x in v]} for n, v in series.items() if v]
        return {'rows': rows} if rows else {'none': 'Not measured'}
    if kind == 'exposure':
        from . import exposure, inframeasure, netfacts, workloads
        rows = []
        for n in names:
            rep = exposure.host_report(netfacts.reading(conn, n), inframeasure.reading(conn, n), workloads.containers_of(conn, n), n, _router_forwards(conn))
            rows += [{'label': f'{i["port"]}/{i["proto"]} {i.get("container") or ",".join(i.get("process") or [])}', 'value': i['level'], 'host': n} for i in rep['items'] if i['level'] in ('any', 'lan', 'vpn', 'unknown')]
        rows.sort(key=lambda r: -exposure.ORDER[r['value']])
        return {'rows': rows[:10]} if rows else {'none': 'Nothing reachable from outside in what was read'}
    if kind == 'playbooks':
        rows = playbook_runs(conn, 10)
        return {'rows': [{'label': r['playbook'], 'value': r['outcome'], 'at': r['at'], 'host': r['host']} for r in rows]} if rows else {'none': 'Nothing has fired'}
    return {}


def list_dashboards(conn: Conn, owner: str) -> list[dict]:
    return [{'id': r[0], 'name': r[1], 'layout': loads(r[2]) or [], 'updated_at': r[3]} for r in conn.all('SELECT id, name, layout_json, updated_at FROM security_dashboards WHERE owner = :o ORDER BY name', {'o': owner})]


def save_dashboard(conn: Conn, body: dict, owner: str) -> dict:
    name = str(body.get('name') or '').strip()
    if not RULE_NAME.fullmatch(name):
        raise ValueError('a dashboard needs a plain name')
    known = tile_kinds(conn)
    layout = []
    for t in (body.get('layout') or [])[:40]:
        if t.get('kind') not in known:
            raise ValueError('no such tile')
        layout.append({'kind': t['kind'], 'w': min(4, max(1, int(t.get('w') or 1))), 'h': min(4, max(1, int(t.get('h') or 1)))})
    conn.execute("""INSERT INTO security_dashboards (owner, name, layout_json, updated_at) VALUES (:o, :n, :l, :t)
                    ON CONFLICT (owner, name) DO UPDATE SET layout_json = excluded.layout_json, updated_at = excluded.updated_at""", {'o': owner, 'n': name, 'l': json.dumps(layout), 't': NOW()})
    return {'ok': True, 'name': name}


def delete_dashboard(conn: Conn, dash_id: int, owner: str):
    conn.execute('DELETE FROM security_dashboards WHERE id = :i AND owner = :o', {'i': dash_id, 'o': owner})


# ── who can reach each share ─────────────────────────────────────────
def share_matrix(conn: Conn, host: str) -> dict:
    """Each share's declared clients, what the firewall really allows on its ports, and who is connected. Reads the index only."""
    from . import exposure, inframeasure, netfacts, shares, workloads
    from .steps_infra import NFS, SMB
    name = hostaction.known_host(conn, host)
    report = exposure.host_report(netfacts.reading(conn, name), inframeasure.reading(conn, name), workloads.containers_of(conn, name), name, _router_forwards(conn))
    infra = inframeasure.reading(conn, name) or {}
    levels = {i['port']: i for i in report['items'] if i['proto'] == 'tcp'}
    connected = infra.get('storage_clients') or []
    rows = []
    try:
        exports = shares.design_exports(conn, name)
    except (ValueError, LookupError):      # no design saved: the rest of the panel still has something to say
        exports = []
    for e in exports:
        protocol = shares.proto(e)
        ports = [int(p) for p in (SMB if protocol == 'SMB' else NFS).split(',')]
        declared = sorted({str(r.get('clients')) for r in e.get('rules') or [] if r.get('clients')}) if protocol != 'SMB' else [str(e.get('clients') or '')] if e.get('clients') else []
        firewall = next((levels[p] for p in ports if p in levels), None)
        here = [c for c in connected if c['port'] in ports]
        rows.append({'name': e.get('name'), 'path': e.get('path'), 'protocol': protocol, 'declared': declared, 'firewall': (firewall or {}).get('level'), 'rule': (firewall or {}).get('rule'), 'fenced_to': (firewall or {}).get('fenced_to'), 'why': (firewall or {}).get('why'),
                     'connected': here})
    known = {c['client'] for c in connected}
    return {'host': name, 'read': report.get('firewall_read'), 'measured_at': infra.get('measured_at'), 'shares': rows, 'clients': sorted(known), 'caveat': exposure.CAVEAT}


def stage_fence(conn: Conn, body: dict, actor: str) -> dict:
    host = hostaction.known_host(conn, body.get('host'))
    clients = str(body.get('clients') or '').replace(' ', '')
    for part in clients.split(','):
        ipaddress.ip_network(part, strict=False)
    name = re.sub(r'[^A-Za-z0-9_.-]', '-', str(body.get('name') or 'share'))[:40]
    task = {'type': 'fw-fence', 'host': host, 'params': {'name': name, 'service': str(body.get('service') or 'smb'), 'ports': str(body.get('ports') or ''), 'clients': clients, 'iface': str(body.get('iface') or ''), 'state': 'present', 'rollback': '10'}}
    return {'ok': True, 'host': host, 'plan_id': stage_plan(conn, f'Fences: {host}'[:80], [task], actor)}


# ── a timeline for one investigation ─────────────────────────────────
def timeline(conn: Conn, args: dict) -> list[dict]:
    """Alarms, what people and playbooks did, and quarantines, in one line, narrowed to one client, user, dataset, protocol or host."""
    host, client, user, dataset, protocol = (args.get(k) or None for k in ('host', 'client', 'user', 'dataset', 'protocol'))
    limit = 500
    rows = []
    for e in security.list_events(conn, host, limit):
        rows.append({'at': e['occurred_at'], 'source': 'event', 'host': e['host'], 'severity': e['severity'], 'text': e['summary'], 'detail': e.get('detail') or '', 'kind': e['kind']})
    params = {'h': host}
    for ts, who, action, target, outcome, detail in conn.all(f"""SELECT ts_us, actor, action, target_host, outcome, detail_json FROM audit_log WHERE action LIKE 'security.%' {'AND lower(target_host) = lower(:h)' if host else ''} ORDER BY audit_id DESC LIMIT {limit}""", params):
        rows.append({'at': ts // 1000000, 'source': 'action', 'host': target, 'severity': 'info' if outcome == 'ok' else 'warn', 'text': f'{who}: {action} ({outcome})', 'detail': detail or '', 'kind': action, 'user': who})
    for h, ip, tier, at, reason in conn.all(f"SELECT host, ip_address, tier, at, reason FROM security_ban_history {'WHERE lower(host) = lower(:h)' if host else ''} ORDER BY at DESC LIMIT {limit}", params):
        rows.append({'at': at, 'source': 'ban', 'host': h, 'severity': 'warn', 'text': f'{ip} dropped, tier {tier}: {reason}', 'detail': ip, 'kind': 'ban'})

    def keep(r):
        blob = f'{r["text"]} {r["detail"]}'
        if client and client not in blob:
            return False
        if user and user not in blob and r.get('user') != user:
            return False
        if dataset and dataset not in blob:
            return False
        if protocol and protocol.lower() not in blob.lower():
            return False
        return True
    return sorted((r for r in rows if keep(r)), key=lambda r: -r['at'])[:limit]


# ── once a minute, from security.tick ────────────────────────────────
def _auto_malware_tick(db, conn: Conn) -> int:
    """When enabled per host: auto-scan newly changed files with ClamAV/YARA and auto-quarantine open non-system detections."""
    from . import clamav
    acted = 0
    for (name,) in conn.all('SELECT hostname FROM hosts ORDER BY hostname'):
        if not deploy.ready(conn, name) or security.clock_frozen(conn, name):
            continue
        cfg = clamav.get_config(conn, name)
        if cfg['auto_scan_changes']:
            latest = security._latest_scans(conn, name, 1)
            if latest and (latest[0]['added'] + latest[0]['modified'] > 0):
                skey = f'security.autoscan:{name.lower()}'
                if alerts.get_setting(conn, skey) != latest[0]['id']:
                    alerts.set_setting(conn, skey, latest[0]['id'], 'autoscan')
                    if deploy.deployed(conn, host=name, kind='clamav'):
                        security.diff_scan(db, conn, {'host': name}, 'autoscan')
                        acted += 1
                    m = security.measurement(conn, name)
                    if 'yara' in ((m or {}).get('tools') or []):
                        yara_scan(db, conn, {'host': name}, 'autoscan')
                        acted += 1
        if cfg['response_mode'] == 'auto':
            for d in [d for d in clamav.detections(conn, name) if d['state'] == 'open' and not d['ignored'] and not d['system_path']][:10]:
                res = clamav.quarantine(db, conn, d['id'], 'auto-policy', allow_system=False, kill_open=cfg['kill_open'])
                acted += bool(res.get('ok'))
    return acted


def tick(db) -> dict:
    from . import errlog
    conn = db.connect()
    done = {'fired': 0, 'policy_holds': 0, 'auto_malware': 0}
    try:
        try:
            note_velocity(conn)
            done['fired'] = process_events(db, conn)
        except Exception:
            errlog.trace()
        try:
            done['auto_malware'] = _auto_malware_tick(db, conn)
        except Exception:
            errlog.trace()
        last = alerts.get_setting(conn, 'security.policy_last') or 0
        if NOW() - last >= 86400 and conn.scalar('SELECT 1 FROM security_retention_policies WHERE auto = 1 LIMIT 1'):
            alerts.set_setting(conn, 'security.policy_last', NOW(), 'system')
            for (name,) in conn.all('SELECT hostname FROM hosts'):
                if not deploy.ready(conn, name) or security.clock_frozen(conn, name):
                    continue
                auto = {p['id'] for p in list_policies(conn) if p['auto'] and p['host'] in ('*', name)}
                for t in [t for t in policy_targets(conn, name) if t['policy'] in auto]:
                    try:
                        res = security.apply_hold(db, conn, {'host': name, 'snapshot': t['snapshot'], 'retention_days': t['days'] or None, 'legal_hold': t['legal'], 'mode': 'apply'}, 'policy')
                        done['policy_holds'] += bool(res.get('ok'))
                    except Exception:
                        errlog.trace()
    finally:
        conn.close()
    return done


_ = (hashlib, HELPERS, need_line)


def _router_forwards(conn) -> list[dict]:
    from . import netdevice
    return netdevice.forwards(conn)
