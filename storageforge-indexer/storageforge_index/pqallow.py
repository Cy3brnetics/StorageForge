"""What the artifacts StorageForge installs on hosts still allow of classical SSH key exchange, and which of that has lost its basis.

A host-run artifact (a job conf, an installed task, a move's timers, a share mount, a schedule's script, a restore test's timer) carries the mode StorageForge decided for
each destination when it wrote it (pqpolicy). A prefer that ends carries its end to the host, whose own clock ends it. What a host cannot
learn by itself is a revoked exception, an exception granted again for less time, or the policy going back from prefer to strict: those
reach it only when it is planned again. stale() compares what is recorded of each artifact with what the policy allows now
(pqpolicy.decision_for and pqpolicy.prefer_entries). What is stale shows in the crypto inventory as needs-action, and raises one alert per
host and destination (problems, an alerts source, asked on the alerts' own periodic check), so a revoke, a policy switch and an end a host
cannot check are all caught the same way.

When a record is written. A script writer never touches this table: it hands what its artifact allows back to its caller (an allows
dict, {(kind, item, host): destinations}).
- An install StorageForge performs, and sees succeed, replaces the record (record, from the apply's on_ok: installed).
- A script StorageForge hands out (a download, a CLI print, a schedule's install script, a move plan's script) may be installed by hand,
  which StorageForge cannot see: it only adds to the record (merge, handed_out), and says so (handed_out_at). Only a script built from a
  stored item does; one built from a request body records nothing.
- A report (a dry run) records nothing.
A record stays until it is resolved: StorageForge installs that artifact again, or takes it off its host (forget, keep_only), or an admin
who checked the host acknowledges what is stale on it (acknowledge: the stale destinations only, never one still allowed).

What StorageForge installed before the policy (schema v90) passes no key exchange list at all, so its ssh uses OpenSSH's default, classical
included. Migration 092 marks it (pq_legacy); legacy() lists it per host, as needs-action rows and one alert per host, until StorageForge
installs it again (deploy.mark_deployed, legacy_clear), takes it off, the move plan is deleted, or an admin acknowledges it
(acknowledge_legacy).

A destination is (type, name, until): type host or device for a destination the artifact names (decided with decision_for), address for one
it reaches by an address no host or device has (decision_for by address), or name for a word of SF_KEX_PREFER (* when it was the prefer policy), compared with prefer_entries. until is when its allowance ends, None for no end.
A fourth element, False, marks one the host cannot end by itself (an rclone config): it is listed as soon as its basis is gone, its end
passed included.
"""
from __future__ import annotations

import json
import time

from . import pqpolicy

KINDS = {'job': 'job', 'task': 'task', 'moves': 'move plan', 'share': 'share', 'schedule': 'schedule', 'restore-test': 'restore test'}


def _clean(destinations) -> list[list]:
    out = []
    for d in destinations or ():
        t, name, until = d[:3]
        if t in ('host', 'device', 'address', 'name') and name:
            out.append([t, str(name), None if until is None else int(until)] + ([False] if len(d) > 3 and d[3] is False else []))
    return out


def record(conn, kind: str, item, host: str, destinations, now: int | None = None) -> None:
    """What the artifact (kind, item) on host allows of classical key exchange, as it was just written. Nothing allowed: the record goes,
    as nothing is left to show. Never raises: a record that cannot be written must not fail the deploy that wrote the artifact.
    Its basis is the policy as the artifact was written: under prefer every allowance is the policy's (decide looks at nothing else),
    under strict each one is an exception's."""
    dests = _clean(destinations)
    try:
        basis = 'policy' if dests and pqpolicy.policy_mode(conn) == 'prefer' else 'exception'
        with conn.tx():
            conn.execute('DELETE FROM pq_allowances WHERE kind = :k AND item = :i AND host = :h', {'k': kind, 'i': str(item), 'h': host})
            if dests:
                ends = [d[2] for d in dests]
                conn.execute("""INSERT INTO pq_allowances (kind, item, host, destinations, until_at, basis, recorded_at)
                                VALUES (:k, :i, :h, :d, :u, :b, :t)""",
                             {'k': kind, 'i': str(item), 'h': host, 'd': json.dumps(dests), 'u': None if None in ends else max(ends),
                              'b': basis,
                              't': int(now if now is not None else time.time())})
    except Exception:
        from . import errlog
        errlog.trace()


def merge(conn, kind: str, item, host: str, destinations, now: int | None = None) -> None:
    """What a script StorageForge handed out allows, added to the record of (kind, item) on host: each destination not recorded is added,
    and one recorded keeps the later end (none is the latest; one the host cannot end stays so). It never takes one away: the script may
    have been installed by hand, which StorageForge cannot see, and the one it replaced may still be what runs there. The record says it
    was handed out, and when. Never raises."""
    new = _clean(destinations)
    if not new:
        return
    t = int(now if now is not None else time.time())
    try:
        with conn.tx():
            row = conn.one('SELECT destinations FROM pq_allowances WHERE kind = :k AND item = :i AND host = :h', {'k': kind, 'i': str(item), 'h': host})
            have = _clean(json.loads(row['destinations'] or '[]')) if row else []
            for d in new:
                same = next((x for x in have if x[0] == d[0] and x[1].lower() == d[1].lower()), None)
                if same is None:
                    have.append(d)
                    continue
                same[2] = None if same[2] is None or d[2] is None else max(same[2], d[2])
                if len(d) > 3 and len(same) == 3:
                    same.append(False)
            ends = [x[2] for x in have]
            p = {'k': kind, 'i': str(item), 'h': host, 'd': json.dumps(have), 'u': None if None in ends else max(ends), 't': t}
            if row:
                conn.execute("""UPDATE pq_allowances SET destinations = :d, until_at = :u, recorded_at = :t, handed_out_at = :t
                                WHERE kind = :k AND item = :i AND host = :h""", p)
            else:
                conn.execute("""INSERT INTO pq_allowances (kind, item, host, destinations, until_at, basis, recorded_at, handed_out_at)
                                VALUES (:k, :i, :h, :d, :u, :b, :t, :t)""",
                             {**p, 'b': 'policy' if pqpolicy.policy_mode(conn) == 'prefer' else 'exception'})
    except Exception:
        from . import errlog
        errlog.trace()


def installed(conn, allows: dict, host: str, status: str = 'ok') -> None:
    """After StorageForge ran the script that installs these artifacts on host (an apply's on_ok): each record of that host is replaced
    with what was installed. A run that ended with steps left for the operator ('incomplete') may not have reached the install: it only
    adds (merge), as a handed-out script does, so it never drops what may still be there."""
    for (kind, item, h), dests in (allows or {}).items():
        if h == host:
            (record if status == 'ok' else merge)(conn, kind, item, host, dests)


def handed_out(conn, allows: dict) -> None:
    """A script built from a stored item was handed out (downloaded, printed, shown): what it allows is merged into each record."""
    for (kind, item, host), dests in (allows or {}).items():
        merge(conn, kind, item, host, dests)


def forget(conn, kind: str, item, host: str | None = None) -> None:
    """The artifact was taken off (one host, or every host when host is None)."""
    try:
        if host is None:
            conn.execute('DELETE FROM pq_allowances WHERE kind = :k AND item = :i', {'k': kind, 'i': str(item)})
        else:
            conn.execute('DELETE FROM pq_allowances WHERE kind = :k AND item = :i AND host = :h', {'k': kind, 'i': str(item), 'h': host})
    except Exception:
        pass


def keep_only(conn, kind: str, host: str, items) -> None:
    """The artifacts of kind on host are now these alone (a deploy that wrote all of them there): the records of the others go, as
    they were taken off (a job removed from its plan, or now run by another host)."""
    keep = {str(i) for i in items}
    try:
        for (item,) in conn.all('SELECT item FROM pq_allowances WHERE kind = :k AND host = :h', {'k': kind, 'h': host}):
            if item not in keep:
                forget(conn, kind, item, host)
    except Exception:
        pass


def recorded(conn) -> list[dict]:
    try:
        rows = conn.dicts('SELECT kind, item, host, destinations, until_at, basis, recorded_at, handed_out_at FROM pq_allowances '
                          'ORDER BY host, kind, item')
    except Exception:
        return []           # before migration 092
    for r in rows:
        try:
            r['destinations'] = json.loads(r['destinations'] or '[]')
        except ValueError:
            r['destinations'] = []
    return rows


def stale(conn, now: int | None = None) -> list[dict]:
    """Every recorded artifact that still allows classical key exchange to a destination with no allowance now, or with a shorter one,
    with those destinations (by name). An allowance whose end has passed is not listed: the host ended it by its own clock."""
    now = int(now if now is not None else time.time())
    rows = recorded(conn)
    if not rows:
        return []
    current = {}
    for n, u in pqpolicy.prefer_entries(conn):
        current[n.lower()] = pqpolicy._later(current[n.lower()], u) if n.lower() in current else u
    out = []
    for r in rows:
        lost = []
        for t, name, until, *rest in r['destinations']:
            clock = not rest or rest[0] is not False
            if clock and until is not None and until <= now:
                continue
            if t == 'name':
                if '*' in current:
                    continue
                if name == '*' or name.lower() not in current:
                    lost.append(name)
                    continue
                end = current[name.lower()]
            else:
                d = (pqpolicy.decision_for(conn, address=name) if t == 'address'
                     else pqpolicy.decision_for(conn, subject_type=t, subject=name))
                if d['mode'] != 'prefer':
                    lost.append(name)
                    continue
                end = d['until']
            if clock and end is not None and (until is None or until > end):
                lost.append(name)
        if lost:
            out.append({**r, 'lost': list(dict.fromkeys(lost))})
    return out


def by_destination(conn, now: int | None = None) -> list[dict]:
    """stale(), as the inventory and the alerts say it: one entry per host and destination, with the artifacts there."""
    groups: dict[tuple, list] = {}
    for r in stale(conn, now):
        for name in r['lost']:
            groups.setdefault((r['host'], name), []).append(r)
    return [{'host': h, 'destination': d, 'artifacts': rs} for (h, d), rs in sorted(groups.items())]


def acknowledge(conn, host: str, destination: str | None = None, now: int | None = None) -> list[dict]:
    """An admin checked host, and what is installed there no longer allows classical key exchange to these destinations (it was removed,
    or replaced by hand): the destinations stale now on that host's records are dropped (only destination, when one is given), and a record
    left with none goes. A destination still allowed is never touched. Returns what was dropped: [{kind, item, host, dropped}]."""
    out = []
    want = (destination or '').lower()
    with conn.tx():
        for r in stale(conn, now):
            if r['host'].lower() != host.lower():
                continue
            lost = [n for n in r['lost'] if not want or n.lower() == want]
            if not lost:
                continue
            keep = [d for d in r['destinations'] if d[1] not in lost]
            p = {'k': r['kind'], 'i': r['item'], 'h': r['host']}
            if keep:
                ends = [d[2] for d in keep]
                conn.execute('UPDATE pq_allowances SET destinations = :d, until_at = :u WHERE kind = :k AND item = :i AND host = :h',
                             {**p, 'd': json.dumps(keep), 'u': None if None in ends else max(ends)})
            else:
                conn.execute('DELETE FROM pq_allowances WHERE kind = :k AND item = :i AND host = :h', p)
            out.append({'kind': r['kind'], 'item': r['item'], 'host': r['host'], 'dropped': lost})
    return out


def say(g: dict) -> tuple[str, str]:
    """(title, text) for one host and destination."""
    n = len(g['artifacts'])
    dest = 'every host (the prefer policy)' if g['destination'] == '*' else g['destination']
    what = ', '.join(f'{KINDS.get(a["kind"], a["kind"])} {a["item"]}' for a in g['artifacts'][:6]) + (' …' if n > 6 else '')
    title = f'{n} installed script{"s" if n != 1 else ""} on {g["host"]} still allow{"" if n != 1 else "s"} classical key exchange to {dest}: plan {"them" if n != 1 else "it"} again'
    handed = [a for a in g['artifacts'] if a.get('handed_out_at')]
    told = ''.join(f' A script of {KINDS.get(a["kind"], a["kind"])} {a["item"]} handed out on {_day(a["handed_out_at"])} allows it; if it was '
                   'installed by hand, run its new script there, then acknowledge.' for a in handed[:3])
    return title, (f'{what}. The allowance they were written with is gone (the exception was removed or shortened, or the policy is strict '
                   'again), and a host learns that only from a new plan: deploy each again.' + told)


def _day(ts) -> str:
    return time.strftime('%Y-%m-%d', time.gmtime(int(ts))) if ts else ''


# ── what was installed before the policy (migration 092) ────────────
LEGACY_KINDS = {'jobs': 'job plan', 'sends': 'send', 'tasks': 'task', 'shares': 'share', 'schedules': 'schedule', 'changes': 'change plan',
                'moves': 'move plan'}


def _plan(conn, table: str, item) -> dict | None:
    try:
        row = conn.one(f'SELECT name, body_json FROM {table} WHERE plan_id = :i', {'i': int(item)})
        return {'name': row['name'], **json.loads(row['body_json'] or '{}')} if row else None
    except Exception:
        return None


def _restore_tests_over_ssh(conn, plan: dict, host: str) -> bool:
    """A change plan installs on host a scheduled restore test whose repository is reached over SSH (one of a backup job runs the job's
    storageforge-job, which the job's own marker covers)."""
    from .moves import find_host, hosts
    from .steps_restoretest import ssh_host
    hs = hosts(conn)
    for t in plan.get('tasks') or []:
        p = t.get('params') or {}
        h = find_host(hs, t.get('host') or '')
        if (t.get('type') == 'restore-test' and ((h['name'] if h else t.get('host')) or '').lower() == host.lower()
                and p.get('schedule') not in (None, '', 'none') and not p.get('job') and ssh_host(p.get('tool') or '', p.get('repo') or '')):
            return True
    return False


def legacy(conn) -> list[dict]:
    """Every artifact StorageForge installed before the policy and has not installed since: [{kind, item, host, label, installed_at, row}],
    row being the host the marker names ('' for a move plan's, whose hosts are where its steps install timers that reach another host).
    A change plan's counts only while it holds a scheduled restore test over SSH on that host; a move plan's only while its steps install
    such timers there."""
    try:
        rows = conn.dicts('SELECT kind, item, host, detail, installed_at FROM pq_legacy ORDER BY host, kind, item')
    except Exception:
        return []           # before migration 092
    out = []
    for r in rows:
        try:
            detail = json.loads(r['detail'] or '{}')
        except ValueError:
            detail = {}
        label = detail.get('name') if isinstance(detail, dict) else None
        hosts_ = [r['host']]
        if r['kind'] == 'moves':
            from . import moves
            plan = _plan(conn, 'move_plans', r['item'])
            if not plan:
                continue
            label = plan['name']
            there = moves.timer_hosts(conn, plan)
            hosts_ = there if not r['host'] else [h for h in there if h.lower() == r['host'].lower()]
        elif r['kind'] == 'changes':
            plan = _plan(conn, 'change_plans', r['item'])
            if plan is not None and not _restore_tests_over_ssh(conn, plan, r['host']):
                continue
            label = label or (plan or {}).get('name')
        elif r['kind'] == 'jobs' and str(r['item']).startswith('p'):
            plan = _plan(conn, 'move_plans', str(r['item'])[1:])
            label = plan['name'] if plan else None
        for h in hosts_:
            out.append({'kind': r['kind'], 'item': r['item'], 'host': h, 'label': label or str(r['item']), 'installed_at': r['installed_at'],
                        'row': r['host']})
    return out


def legacy_by_host(conn) -> list[dict]:
    """legacy(), one entry per host: [{host, items}]."""
    groups: dict[str, list] = {}
    for e in legacy(conn):
        groups.setdefault(e['host'], []).append(e)
    return [{'host': h, 'items': es} for h, es in sorted(groups.items())]


def say_legacy(g: dict) -> tuple[str, str]:
    """(title, text) for one host's markers."""
    n = len(g['items'])
    what = ', '.join(f'{LEGACY_KINDS.get(e["kind"], e["kind"])} {e["label"]}' for e in g['items'][:8]) + (' …' if n > 8 else '')
    title = (f'{n} script{"s" if n != 1 else ""} on {g["host"]} installed by an earlier version: {"their" if n != 1 else "its"} ssh uses '
             f'OpenSSH\'s default key exchange, classical included: plan {"them" if n != 1 else "it"} again')
    return title, (f'{what}. Installed before the SSH key exchange policy, they pass no key exchange list, so any ssh they run takes '
                   'OpenSSH\'s default, which falls back to classical key exchange with a server that offers nothing else, and no exception '
                   'stands behind that. Deploy each again (a move plan: run its new script with --install there, which replaces the units '
                   'StorageForge wrote), then acknowledge what is left once you have checked the host.')


def legacy_clear(conn, host: str, kind: str, item=None) -> None:
    """StorageForge installed (kind, item) on host again and saw it succeed, or took it off: its marker goes (every marker of kind there
    when item is None: a plan or receive setup that writes storageforge-job brings every job conf there with it). Never raises."""
    try:
        if item is None:
            conn.execute('DELETE FROM pq_legacy WHERE host = :h AND kind = :k', {'h': host, 'k': kind})
        else:
            conn.execute('DELETE FROM pq_legacy WHERE host = :h AND kind = :k AND item = :i', {'h': host, 'k': kind, 'i': str(item)})
    except Exception:
        pass


def legacy_forget(conn, kind: str, item) -> None:
    """The item is gone (a deleted move plan): its markers on every host go with it."""
    try:
        conn.execute('DELETE FROM pq_legacy WHERE kind = :k AND item = :i', {'k': kind, 'i': str(item)})
    except Exception:
        pass


def acknowledge_legacy(conn, host: str) -> list[dict]:
    """An admin checked host, and nothing installed there by an earlier version still runs ssh with OpenSSH's default key exchange: its
    markers go. A move plan's marker names no host, so the plan's other hosts keep theirs. Returns what was dropped."""
    gone = [e for e in legacy(conn) if e['host'].lower() == host.lower()]
    with conn.tx():
        for e in gone:
            p = {'k': e['kind'], 'i': str(e['item'])}
            if e['row'] == '':
                from . import moves
                others = [h for h in moves.timer_hosts(conn, _plan(conn, 'move_plans', e['item']) or {}) if h.lower() != host.lower()]
                conn.execute("DELETE FROM pq_legacy WHERE kind = :k AND item = :i AND host = ''", p)
                for h in others:
                    conn.execute('INSERT INTO pq_legacy (kind, item, host, detail, installed_at) VALUES (:k, :i, :h, :d, :t)',
                                 {**p, 'h': h, 'd': '{}', 't': e['installed_at']})
            else:
                conn.execute('DELETE FROM pq_legacy WHERE kind = :k AND item = :i AND host = :h', {**p, 'h': e['row']})
    return [{'kind': e['kind'], 'item': e['item'], 'label': e['label']} for e in gone]


def problems(conn) -> dict:
    """An alerts source (alerts._sources): one warn per host and destination, and one per host with scripts from before the policy,
    raised once when it appears and resolved when it is gone."""
    out = {}
    for g in by_destination(conn):
        title, text = say(g)
        out[f'pq-allowance:{g["host"]}:{g["destination"]}'] = ('pq-allowance', f'{g["host"]}:{g["destination"]}', title, text, 'warn')
    for g in legacy_by_host(conn):
        title, text = say_legacy(g)
        out[f'pq-legacy:{g["host"]}'] = ('pq-legacy', g['host'], title, text, 'warn')
    return out
