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
included. Migration 092 marks it (pq_legacy); legacy() lists it per host, as needs-action rows and one alert per host. Where each marker
applies is settled once, from what the plans held then (legacy_pin), so an edit that installs nothing never moves one. A marker goes when
StorageForge installs that artifact there again and sees it succeed (deploy.mark_deployed, legacy_clear; a change plan's restore tests by
name, legacy_cover), takes it off (a receive setup removed, a host taken out of a job plan, a host retired), when the move plan is deleted, or when
an admin acknowledges it (acknowledge_legacy). A move plan's script is run by hand, so its markers go only when the plan is deleted, its
host is retired, or an admin acknowledges them. A change plan's marker names its restore tests and their timers (its label), as what
clears it is a run that writes or takes off each of those names, whichever plan it is in.

A destination is (type, name, until): type host or device for a destination the artifact names (decided with decision_for), address for one
it reaches by an address no host or device has (decision_for by address), or name for a word of SF_KEX_PREFER (* when it was the prefer policy), compared with prefer_entries. until is when its allowance ends, None for no end.
A fourth element, False, marks one the host cannot end by itself (an rclone config): it is listed as soon as its basis is gone, its end
passed included.
"""
from __future__ import annotations

import json
import shlex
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
    for attempt in range(3):
        try:
            _merge(conn, kind, item, host, [list(d) for d in new], int(now if now is not None else time.time()))
            return
        except Exception:
            if attempt == 2:        # an install's record of the same artifact came in between, three times: said, not raised
                from . import errlog
                errlog.trace()


def _lock(conn) -> str:
    """What a read that is written back takes on PostgreSQL, so a record() committed in between waits instead of being written over
    (SQLite's transaction holds the write lock from its start)."""
    return ' FOR UPDATE' if conn.dialect == 'postgres' else ''


def _merge(conn, kind: str, item, host: str, new: list, t: int) -> None:
    """merge's one try: a record inserted at the same time makes the insert fail, and the next try adds to it."""
    with conn.tx():
        row = conn.one('SELECT destinations FROM pq_allowances WHERE kind = :k AND item = :i AND host = :h' + _lock(conn),
                       {'k': kind, 'i': str(item), 'h': host})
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
        # the host's records are read again under a lock (PostgreSQL), so an install's record() that comes in meanwhile waits and then
        # replaces what is written here, instead of this writing back a list read before it
        conn.all('SELECT item FROM pq_allowances WHERE lower(host) = lower(:h)' + _lock(conn), {'h': host})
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
    # handed_out_at is the record's, not this destination's: a handed-out script may have added only another one, so the text says when
    # one was handed out, never that it allows this destination
    handed = [a for a in g['artifacts'] if a.get('handed_out_at')]
    told = ''.join(f' A script of {KINDS.get(a["kind"], a["kind"])} {a["item"]} was handed out on {_day(a["handed_out_at"])}: if it was '
                   'installed by hand there, run its new script there, then acknowledge.' for a in handed[:3])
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


def _restore_tests_over_ssh(conn, plan: dict, host: str) -> list[str]:
    """The names of the scheduled restore tests a change plan installs on host whose repository is reached over SSH (one of a backup job
    runs the job's storageforge-job, which the job's own marker covers)."""
    from .moves import find_host, hosts
    from .steps_restoretest import ssh_host
    hs, out = hosts(conn), []
    for t in plan.get('tasks') or []:
        p = t.get('params') or {}
        h = find_host(hs, t.get('host') or '')
        if (t.get('type') == 'restore-test' and ((h['name'] if h else t.get('host')) or '').lower() == host.lower() and p.get('name')
                and p.get('schedule') not in (None, '', 'none') and not p.get('job') and ssh_host(p.get('tool') or '', p.get('repo') or '')):
            out.append(str(p['name']))
    return out


def _detail(raw) -> dict:
    try:
        d = json.loads(raw or '{}')
    except ValueError:
        return {}
    return d if isinstance(d, dict) else {}


def legacy_pin(conn) -> None:
    """Where each marker of migration 092 applies, worked out once from what the plans held then, and kept: a move plan's (host '')
    becomes one marker per host its steps install timers on; a change plan's keeps the names of the scheduled restore tests over SSH it
    installed on its host, and goes when it holds none; a share's moves to each client that mounts it, whose mounts run the ssh. After
    that, what a plan holds now never moves a marker: an edit installs nothing, and the timers an earlier version installed stay on their
    hosts until each is installed again, taken off, or acknowledged. Called at each read (legacy) and before a move or change plan is
    saved. Never raises."""
    try:
        rows = conn.dicts("SELECT kind, item, host, detail, installed_at FROM pq_legacy WHERE kind IN ('moves', 'changes', 'shares')")
    except Exception:
        return              # before migration 092
    _pin(conn, [r for r in rows if _unpinned(r)])


def _unpinned(r: dict) -> bool:
    return r['host'] == '' if r['kind'] == 'moves' else not _detail(r['detail']).get('pinned')


def _pin(conn, todo: list[dict]) -> None:
    """legacy_pin's writes, for the to-do rows it read. Each is read again in the transaction, under a lock on PostgreSQL (SQLite's
    transaction holds the write lock from its start), and left alone when it is gone or pinned: another read pinned it meanwhile, maybe
    before an edit, and pinning it again would read the edited plan. Every legacy() read pins, so concurrent first reads are expected."""
    if not todo:
        return
    try:
        with conn.tx():
            for r in sorted(todo, key=lambda r: (r['kind'], str(r['item']), r['host'])):      # one order, so two pins never deadlock
                key = {'k': r['kind'], 'i': str(r['item']), 'h': r['host']}
                r = conn.dicts('SELECT kind, item, host, detail, installed_at FROM pq_legacy WHERE kind = :k AND item = :i AND host = :h'
                               + _lock(conn), key)
                if not r or not _unpinned(r[0]):
                    continue
                r, d = r[0], _detail(r[0]['detail'])
                put: list[tuple[str, dict]] = []
                if r['kind'] == 'moves':
                    from . import moves
                    plan = _plan(conn, 'move_plans', r['item'])
                    put = [(h, {'name': plan['name'], 'pinned': True}) for h in moves.timer_hosts(conn, plan)] if plan else []
                elif r['kind'] == 'changes':
                    plan = _plan(conn, 'change_plans', r['item'])
                    tests = _restore_tests_over_ssh(conn, plan, r['host']) if plan is not None else None
                    # a plan deleted since: which tests it installed is not known, so only an acknowledgment clears it
                    put = [(r['host'], {**d, 'name': d.get('name') or (plan or {}).get('name'), 'tests': tests, 'pinned': True})] if tests != [] else []
                else:       # the server's side runs no ssh; a share no host mounted left nothing that does
                    clients = [c for c in dict.fromkeys(str(c) for c in d.get('clients') or [] if c) if c.lower() != r['host'].lower()]
                    put = [(c, {'name': f'{r["item"]} (its mounts here)', 'server': r['host'], 'pinned': True}) for c in clients]
                conn.execute('DELETE FROM pq_legacy WHERE kind = :k AND item = :i AND host = :h', key)
                for h, detail in put:
                    # a marker already there was pinned (or installed again) by another read: it is kept as it is
                    conn.execute('INSERT INTO pq_legacy (kind, item, host, detail, installed_at) VALUES (:k, :i, :h, :d, :t) '
                                 'ON CONFLICT (kind, item, host) DO NOTHING',
                                 {**key, 'h': h, 'd': json.dumps(detail), 't': r['installed_at']})
    except Exception:
        from . import errlog
        errlog.trace()


def legacy(conn) -> list[dict]:
    """Every artifact StorageForge installed before the policy and has not installed since: [{kind, item, host, label, installed_at}],
    and tests on a pinned change plan's marker: its restore tests, or None when they are not known (say_legacy reads which).
    Where each applies was settled once (legacy_pin): a move plan's names each host its steps installed timers on, a change plan's the
    restore tests it installed, a share's each client that mounts it. A job marker an admin acknowledged is kept, out of this list, for
    acknowledged_jobs."""
    legacy_pin(conn)
    try:
        rows = conn.dicts('SELECT kind, item, host, detail, installed_at FROM pq_legacy ORDER BY host, kind, item')
    except Exception:
        return []           # before migration 092
    out = []
    for r in rows:
        detail = _detail(r['detail'])
        if detail.get('acknowledged'):
            continue
        label, there = detail.get('name'), [r['host']]
        if r['kind'] == 'moves':
            plan = _plan(conn, 'move_plans', r['item'])
            label = (plan or {}).get('name') or label
            if not r['host']:       # not pinned yet (legacy_pin failed and said why): where its steps install timers now
                from . import moves
                there = moves.timer_hosts(conn, plan) if plan else []
        elif r['kind'] == 'changes':
            label = label or (_plan(conn, 'change_plans', r['item']) or {}).get('name')
            if detail.get('pinned'):        # the restore tests whose timers are an earlier version's: what clears it (legacy_cover)
                label = f'{label or r["item"]} ({_timers(detail.get("tests"))})'
        elif r['kind'] == 'jobs' and str(r['item']).startswith('p'):
            label = (_plan(conn, 'move_plans', str(r['item'])[1:]) or {}).get('name')
        extra = {'tests': detail.get('tests')} if r['kind'] == 'changes' and detail.get('pinned') else {}
        out.extend({'kind': r['kind'], 'item': r['item'], 'host': h, 'label': label or str(r['item']), 'installed_at': r['installed_at'],
                    **extra} for h in there)
    return out


def timer(test: str) -> str:
    """The systemd timer a scheduled restore test runs from, as v0.6.11 named it too (steps_restoretest's rt_schedule)."""
    return f'sf-restore-test-{test}.timer'


def _timers(tests) -> str:
    """A change plan's marker's restore tests and their timers, as its label names them."""
    if tests is None:
        return 'its restore tests are not known: the plan was deleted before they were noted'
    s = 's' if len(tests) != 1 else ''
    return f'restore test{s} {", ".join(tests)}: timer{s} {", ".join(timer(t) for t in tests)}'


def acknowledged_jobs(conn) -> set[str]:
    """The hosts (lower case) whose storageforge-job from an earlier version an admin acknowledged as checked, and no plan has written
    again since: no StorageForge install says which one runs there now (jobs.stale_confs)."""
    try:
        rows = conn.all("SELECT host, detail FROM pq_legacy WHERE kind = 'jobs'")
    except Exception:
        return set()
    return {h.lower() for h, d in rows if _detail(d).get('acknowledged')}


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
    title = (f'{n} script{"s" if n != 1 else ""} on {g["host"]} installed by an earlier version: {"their" if n != 1 else "its"} '
             f'ssh uses OpenSSH\'s default key exchange, classical included: plan {"them" if n != 1 else "it"} again')
    moved = any(e['kind'] == 'moves' for e in g['items'])
    # a change plan's marker goes with its restore tests, by name (legacy_cover), not with an apply of its plan as it reads now
    tests = [t for e in g['items'] if e['kind'] == 'changes' and e.get('tests') for t in e['tests']]
    lost = any(e['kind'] == 'changes' and 'tests' in e and e['tests'] is None for e in g['items'])
    distinct = list(dict.fromkeys(tests))         # a test two markers name is one timer
    off, ts = ' '.join(shlex.quote(timer(t)) for t in distinct), 's' if len(distinct) != 1 else ''
    return title, (f'{what}. Installed before the SSH key exchange policy, they pass no key exchange list, so any ssh they run takes '
                   'OpenSSH\'s default, which falls back to classical key exchange with a server that offers nothing else, and no exception '
                   'stands behind that. Deploy each again, then acknowledge what is left once you have checked the host.'
                   + (' A move plan: if its script was run there with --install, run its new script with --install there, which replaces '
                      'the units the controller wrote; one deployed as jobs installed no units of its own (its job plan is listed apart), so '
                      'acknowledge it.' if moved else '')
                   + (' A change plan: its marker clears once a change plan applied on this host writes each restore test it names '
                      'again, or runs it with Run it again set to none. '
                      f'Otherwise remove the timer{ts} by hand (systemctl disable --now {off}), then acknowledge.' if tests else '')
                   + (' A change plan whose restore tests are not known (it was deleted before they were noted): only an '
                      'acknowledgment clears it, once you have removed its timers by hand (systemctl list-timers \'sf-restore-test-*\' '
                      'lists them; systemctl disable --now each).' if lost else ''))


def legacy_clear(conn, host: str, kind: str, item=None) -> None:
    """StorageForge installed (kind, item) on host again and saw it succeed, or took it off: its marker goes (every marker of kind there
    when item is None: a plan or receive setup that writes storageforge-job brings every job conf there with it). A share's markers are on
    its clients, and its deploy is marked on the server once every client ran it: they all go. Never raises."""
    try:
        if kind == 'shares' and item is not None:
            conn.execute("DELETE FROM pq_legacy WHERE kind = 'shares' AND item = :i", {'i': str(item)})
        elif item is None:
            conn.execute('DELETE FROM pq_legacy WHERE host = :h AND kind = :k', {'h': host, 'k': kind})
        else:
            conn.execute('DELETE FROM pq_legacy WHERE host = :h AND kind = :k AND item = :i', {'h': host, 'k': kind, 'i': str(item)})
    except Exception:
        pass


def legacy_cover(conn, host: str, tests) -> None:
    """A change plan's apply wrote, or took off, the restore tests named on host and ran to the end: the timer an earlier version
    installed under each of those names is replaced, whichever plan installed it. A change plan's marker goes once every test it
    installed there is; one whose tests are not known (its plan was deleted) waits for an acknowledgment. Never raises."""
    names = {str(t) for t in tests or ()}
    if not names:
        return
    legacy_pin(conn)
    try:
        with conn.tx():
            for item, detail in conn.all("SELECT item, detail FROM pq_legacy WHERE kind = 'changes' AND host = :h", {'h': host}):
                d = _detail(detail)
                if d.get('tests') is None:
                    continue
                left = [t for t in d['tests'] if t not in names]
                p = {'i': item, 'h': host}
                if not left:
                    conn.execute("DELETE FROM pq_legacy WHERE kind = 'changes' AND item = :i AND host = :h", p)
                elif left != d['tests']:
                    conn.execute("UPDATE pq_legacy SET detail = :d WHERE kind = 'changes' AND item = :i AND host = :h",
                                 {**p, 'd': json.dumps({**d, 'tests': left})})
    except Exception:
        from . import errlog
        errlog.trace()


def legacy_forget(conn, kind: str, item) -> None:
    """The item is gone (a deleted move plan): its markers on every host go with it."""
    try:
        conn.execute('DELETE FROM pq_legacy WHERE kind = :k AND item = :i', {'k': kind, 'i': str(item)})
    except Exception:
        pass


def acknowledge_legacy(conn, host: str) -> list[dict]:
    """An admin checked host, and nothing installed there by an earlier version still runs ssh with OpenSSH's default key exchange: its
    markers go (a move plan's on this host only; its other hosts keep theirs). A job marker is kept, out of the list, so the job confs
    from before the policy can say that no plan wrote the storageforge-job there (acknowledged_jobs). Returns what was dropped."""
    gone = [e for e in legacy(conn) if e['host'].lower() == host.lower()]
    with conn.tx():
        for e in gone:
            p = {'k': e['kind'], 'i': str(e['item']), 'h': e['host']}
            if e['kind'] == 'jobs':
                d = _detail(conn.scalar('SELECT detail FROM pq_legacy WHERE kind = :k AND item = :i AND host = :h', p))
                conn.execute('UPDATE pq_legacy SET detail = :d WHERE kind = :k AND item = :i AND host = :h',
                             {**p, 'd': json.dumps({**d, 'acknowledged': True})})
            else:
                conn.execute('DELETE FROM pq_legacy WHERE kind = :k AND item = :i AND host = :h', p)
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
