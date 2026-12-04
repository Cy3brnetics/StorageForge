"""What the artifacts StorageForge installs on hosts still allow of classical SSH key exchange, and which of that has lost its basis.

A host-run artifact (a job conf, an installed task, a move's timers, a share mount, a schedule's script, a restore test's timer) carries the mode StorageForge decided for
each destination when it wrote it (pqpolicy). A prefer that ends carries its end to the host, whose own clock ends it. What a host cannot
learn by itself is a revoked exception, an exception granted again for less time, or the policy going back from prefer to strict: those
reach it only when it is planned again. So each artifact's allowance is recorded when the controller writes it (record), and stale()
compares the record with what the policy allows now (pqpolicy.decision_for and pqpolicy.prefer_entries). What is stale shows in the crypto
inventory as needs-action, and raises one alert per host and destination (problems, an alerts source, asked on the alerts' own periodic
check), so a revoke, a policy switch and an end a host cannot check are all caught the same way. An artifact taken off its host takes
its record with it (forget, keep_only).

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
        rows = conn.dicts('SELECT kind, item, host, destinations, until_at, basis, recorded_at FROM pq_allowances ORDER BY host, kind, item')
    except Exception:
        return []           # before migration 090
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


def say(g: dict) -> tuple[str, str]:
    """(title, text) for one host and destination."""
    n = len(g['artifacts'])
    dest = 'every host (the prefer policy)' if g['destination'] == '*' else g['destination']
    what = ', '.join(f'{KINDS.get(a["kind"], a["kind"])} {a["item"]}' for a in g['artifacts'][:6]) + (' …' if n > 6 else '')
    title = f'{n} installed script{"s" if n != 1 else ""} on {g["host"]} still allow{"" if n != 1 else "s"} classical key exchange to {dest}: plan {"them" if n != 1 else "it"} again'
    return title, (f'{what}. The allowance they were written with is gone (the exception was removed or shortened, or the policy is strict '
                   'again), and a host learns that only from a new plan: deploy each again.')


def problems(conn) -> dict:
    """An alerts source (alerts._sources): one warn per host and destination, raised once when it appears and resolved when it is gone."""
    out = {}
    for g in by_destination(conn):
        title, text = say(g)
        out[f'pq-allowance:{g["host"]}:{g["destination"]}'] = ('pq-allowance', f'{g["host"]}:{g["destination"]}', title, text, 'warn')
    return out
