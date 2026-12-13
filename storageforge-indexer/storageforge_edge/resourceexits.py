"""A resource's exits (the SF Edge design, "Several exits per resource"): any number of them, in order, each with a role and a weight.

    active    in the resource's DNS records while it is healthy (exithealth.py)
    standby   in its DNS records only while every active exit is unhealthy
    drain     configured like the others, never in its DNS records: for maintenance (exit-drain drains an exit for every resource
              it serves, and gives each its role back when undrained)

Every listed exit, whatever its role, gets the resource's nginx configuration, certificate, WAF and access rules, and peers with the
sites of its targets, so it can serve the moment DNS points at it. Load balancing across exits is DNS's: the records hold every
healthy active exit's public address. The weight orders the exits in the page and the plan; DNS has no weights (a round-robin
answer gives every address alike), so it is kept for what the operator meant and for a provider that can use it later.

The table is edge_resource_exits (store.py migration 11). The columns exit_host and standby_host of edge_resources are kept in step
(the first active exit, and the first standby) for anything that still reads them; nothing here does.
"""
from __future__ import annotations

from . import tokens

ROLES = ('active', 'standby', 'drain')
MAX_EXITS = 16
ROLE_TEXT = {'active': 'active: in DNS while healthy', 'standby': 'standby: in DNS only when no active exit is healthy',
             'drain': 'drain: configured, never in DNS (maintenance)'}


class ExitsError(ValueError):
    """A list of exits that cannot be taken; the text says why, for a person."""


def exits_of(conn, resource: str) -> list[dict]:
    """[{exit, role, weight, position, drained_from}] in order."""
    return [{'exit': r[0], 'role': r[1], 'weight': r[2], 'position': r[3], 'drained_from': r[4]} for r in conn.execute(
        'SELECT exit, role, weight, position, drained_from FROM edge_resource_exits WHERE resource = ? ORDER BY position, exit',
        (resource,)).fetchall()]


def names_of(conn, resource: str) -> list[str]:
    return [e['exit'] for e in exits_of(conn, resource)]


def role_on(conn, resource: str, exit_: str) -> str | None:
    row = conn.execute('SELECT role FROM edge_resource_exits WHERE resource = ? AND exit = ?', (resource, exit_)).fetchone()
    return row[0] if row else None


def resources_on(conn, exit_: str) -> list[str]:
    """The resources this exit is listed for, in any role, by name."""
    return [r[0] for r in conn.execute('SELECT DISTINCT resource FROM edge_resource_exits WHERE exit = ? ORDER BY resource', (exit_,)).fetchall()]


def all_pairs(conn) -> list[tuple[str, str, str]]:
    """(resource, exit, role) for every resource and its exits."""
    return [(r[0], r[1], r[2]) for r in conn.execute('SELECT resource, exit, role FROM edge_resource_exits ORDER BY resource, position, exit').fetchall()]


def primary(conn, resource: str) -> str | None:
    """The first active exit, else the first listed: where a single exit is asked for (a finding, a portal's domain check)."""
    ex = exits_of(conn, resource)
    return next((e['exit'] for e in ex if e['role'] == 'active'), ex[0]['exit'] if ex else None)


def text(entries: list[dict]) -> list[str] | str:
    """How a plan shows the list: one line per exit."""
    if not entries:
        return '(none: it is not served)'
    return [f'{e["exit"]}: {e["role"]}' + (f', weight {e["weight"]}' if e.get('weight', 1) != 1 else '') for e in entries]


def check(conn, entries) -> list[dict]:
    """[{exit, role, weight}] from what a plan was given: [{exit, role?, weight?}] or ['exit', ...] (each active). Every exit an enrolled
    one, none twice, at most MAX_EXITS; the order kept."""
    if not isinstance(entries, list) or len(entries) > MAX_EXITS:
        raise ExitsError(f'exits is a list of at most {MAX_EXITS}')
    out, seen = [], set()
    for e in entries:
        rec = {'exit': e} if isinstance(e, str) else e
        if not isinstance(rec, dict) or set(rec) - {'exit', 'role', 'weight'}:
            raise ExitsError('an exit is a name, or {exit, role, weight}')
        name = str(rec.get('exit') or '')
        if not tokens.NAME.fullmatch(name):
            raise ExitsError(f'{name[:40]!r} is not an exit\'s name')
        if name in seen:
            raise ExitsError(f'{name} is listed twice')
        seen.add(name)
        role = rec.get('role') or 'active'
        if role not in ROLES:
            raise ExitsError(f'an exit\'s role is one of {", ".join(ROLES)}')
        weight = rec.get('weight', 1)
        if type(weight) is not int or not 1 <= weight <= 100:
            raise ExitsError('an exit\'s weight is 1 to 100')
        if not conn.execute("SELECT 1 FROM edge_nodes WHERE name = ? AND kind = 'exit'", (name,)).fetchone():
            raise ExitsError(f'{name} is not an enrolled exit')
        out.append({'exit': name, 'role': role, 'weight': weight})
    return out


def from_legacy(conn, resource: str, exit_, standby) -> list[dict]:
    """What the plan of before (an exit and a standby) means now: the exit first and active, the standby second and standby only.
    exit_ or standby None leaves that one as it is; '' takes it away."""
    have = exits_of(conn, resource)
    cur_exit = next((e for e in have if e['role'] == 'active'), None)
    cur_standby = next((e for e in have if e['role'] == 'standby'), None)
    first = cur_exit['exit'] if cur_exit else None
    second = cur_standby['exit'] if cur_standby else None
    if exit_ is not None:
        first = exit_ or None
    if standby is not None:
        second = standby or None
    if second and not first:
        raise ExitsError('a standby goes with an exit')
    if second and second == first:
        raise ExitsError('the standby is another exit than the exit')
    out = [{'exit': first, 'role': 'active', 'weight': 1}] if first else []
    if second:
        out.append({'exit': second, 'role': 'standby', 'weight': 1})
    return out


def set_exits(conn, resource: str, entries: list[dict]) -> None:
    """Inside the caller's transaction: the resource's exits replaced whole, in this order; the legacy columns kept in step."""
    old = {e['exit']: e for e in exits_of(conn, resource)}
    conn.execute('DELETE FROM edge_resource_exits WHERE resource = ?', (resource,))
    for i, e in enumerate(entries, 1):
        drained = old.get(e['exit'], {}).get('drained_from') if e['role'] == 'drain' else None
        conn.execute('INSERT INTO edge_resource_exits (resource, exit, position, role, weight, drained_from) VALUES (?, ?, ?, ?, ?, ?)',
                     (resource, e['exit'], i, e['role'], e.get('weight', 1), drained))
    sync_legacy(conn, resource)


def sync_legacy(conn, resource: str) -> None:
    ex = exits_of(conn, resource)
    first = next((e['exit'] for e in ex if e['role'] == 'active'), None)
    standby = next((e['exit'] for e in ex if e['role'] == 'standby'), None)
    conn.execute('UPDATE edge_resources SET exit_host = ?, standby_host = ? WHERE name = ?', (first, standby, resource))


def drain(conn, exit_: str, on: bool) -> list[str]:
    """Inside the caller's transaction: every resource this exit serves gets role drain (on), remembering the role it had, or that
    role back (off). Returns the resources changed."""
    changed = []
    for r in resources_on(conn, exit_):
        row = conn.execute('SELECT role, drained_from FROM edge_resource_exits WHERE resource = ? AND exit = ?', (r, exit_)).fetchone()
        if on and row[0] != 'drain':
            conn.execute("UPDATE edge_resource_exits SET role = 'drain', drained_from = ? WHERE resource = ? AND exit = ?", (row[0], r, exit_))
            changed.append(r)
        elif not on and row[0] == 'drain' and row[1]:
            conn.execute('UPDATE edge_resource_exits SET role = ?, drained_from = NULL WHERE resource = ? AND exit = ?', (row[1], r, exit_))
            changed.append(r)
        sync_legacy(conn, r)
    return changed


def drained(conn, exit_: str) -> bool:
    """Whether an exit was drained whole (exit-drain): it has resources, and every one has it as drain, from exit-drain."""
    rows = conn.execute('SELECT role, drained_from FROM edge_resource_exits WHERE exit = ?', (exit_,)).fetchall()
    return bool(rows) and all(r[0] == 'drain' and r[1] for r in rows)


def remove_exit(conn, exit_: str) -> list[str]:
    """Inside the caller's transaction: an exit taken off every resource (its node was removed). Returns the resources it was on."""
    on = resources_on(conn, exit_)
    conn.execute('DELETE FROM edge_resource_exits WHERE exit = ?', (exit_,))
    conn.execute('DELETE FROM edge_exit_health WHERE exit = ?', (exit_,))
    for r in on:
        sync_legacy(conn, r)
    return on


def remove_resource(conn, resource: str) -> None:
    for table in ('edge_resource_exits', 'edge_exit_health', 'edge_failover'):
        conn.execute(f'DELETE FROM {table} WHERE resource = ?', (resource,))
    conn.execute('DELETE FROM edge_probes WHERE resource = ?', (resource,))
