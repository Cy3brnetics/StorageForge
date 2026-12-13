"""Feature switches: the parts of the web UI an operator does not use, turned off for the whole server (Admin → Features, or
`storageforge-index features`, or the installer's --features).

A feature that is off:
- is hidden: its pages, links, tabs, panels and command palette entries (the page carries <html data-off="…">, and the UI hides each
  element marked data-feature with a name in it; /api/me says the same as features_off);
- has its API refused with 409 and {"turned_off": true, "feature": NAME}, after the permission check, never instead of it: a role that
  may not use a route still gets its 403, and nothing a feature switch does lets a request through. Its pages answer 404;
- runs nothing in the background: the controller's passes skip its work (backupjobs.tick, netdevice.tick, agentguard.tick…), and so
  do the scan's and the agent's pickups of host logs;
- keeps its data: nothing is deleted, and turning it on again shows it as it was.

What is always on, and so not listed: Topology, Datacenter, hosts and scans, search, deployments, notifications, Security (the
ransomware defence and its emergency actions must not be switched off with a tick box), Admin, keys and vault, and the sign-in.

Two rules keep the switches honest:
- needs: a feature that needs another is off when that one is off. Saving refuses a set where one that is on needs one that is off.
- blockers: what keeps running on the hosts by itself (a deployed backup or move job, a schedule's timer, an agent) has to be paused
  or switched off first, so that "off" means nothing of it runs. Saving says what, and how many.

Stored as the names that are off (settings key "features"), so a feature added later is on until someone turns it off. With nothing
saved, STORAGEFORGE_FEATURES (the names that are on, separated by commas, or all or none; the installer writes it) is the default."""
from __future__ import annotations

import os
import re

from .alerts import get_setting, set_setting
from .db import Conn

KEY = 'features'

# name: what it needs, the pages it is the whole of, and its API (full matches, any method). In the order the switches are shown.
SWITCHABLE: dict[str, dict] = {
    'backups': {'needs': ('moves',), 'pages': (), 'api': (r'/api/deploy/(backupjobs|snapjobs)(/.*)?',)},
    'moves': {'needs': (), 'pages': (), 'api': (r'/api/moves(/.*)?', r'/api/copies/sync')},
    'schedule': {'needs': (), 'pages': (), 'api': (r'/api/scheduler(/.*)?',)},
    'planner': {'needs': (), 'pages': ('/planner',),
                'api': (r'/api/planner/(versions(/.*)?|offsite|example|activity|changes|infrastructure)',)},  # Topology reads design and hosts
    'workloads': {'needs': (), 'pages': ('/workloads',), 'api': (r'/api/workloads(/.*)?',)},
    'toolbox': {'needs': ('workloads',), 'pages': (), 'api': (r'/api/toolbox(/.*)?',)},
    'network': {'needs': (), 'pages': ('/manage',), 'api': (r'/api/(devices|dsl|fleet|netdash|netmap|netscan|traffic)(/.*)?',)},
    'sfnet': {'needs': (), 'pages': (), 'api': (r'/api/sfnet(/.*)?', r'/api/access-rules(/.*)?')},
    'hostlogs': {'needs': (), 'pages': ('/logs',), 'api': (r'/api/hostlogs(/.*)?',)},
    'agent': {'needs': (), 'pages': (), 'api': (r'/api/agents(/.*)?',)},
}
_API = tuple((name, re.compile(p)) for name, f in SWITCHABLE.items() for p in f['api'])
_PAGES = {page: name for name, f in SWITCHABLE.items() for page in f['pages']}
BACKUP_METHODS = ('backup', 'rsnapshot', 'snapper')


def needed_by(name: str) -> list[str]:
    return [n for n, f in SWITCHABLE.items() if name in f['needs']]


def _from_env() -> set[str]:
    """STORAGEFORGE_FEATURES, the names that are on, as the names that are off. Unset or empty: none off."""
    raw = os.environ.get('STORAGEFORGE_FEATURES', '').strip()
    if not raw or raw == 'all':
        return set()
    if raw == 'none':
        return set(SWITCHABLE)
    wanted = {n.strip() for n in raw.split(',')}
    return {n for n in SWITCHABLE if n not in wanted}


def _closed(off: set[str]) -> set[str]:
    """Off, with each feature that needs one that is off."""
    off = {n for n in off if n in SWITCHABLE}
    changed = True
    while changed:
        changed = False
        for name, f in SWITCHABLE.items():
            if name not in off and any(n in off for n in f['needs']):
                off.add(name)
                changed = True
    return off


def stored(conn: Conn) -> set[str] | None:
    """The names an admin turned off, or None when nothing was ever saved."""
    v = get_setting(conn, KEY)
    if not isinstance(v, dict) or not isinstance(v.get('off'), list):
        return None
    return {n for n in v['off'] if isinstance(n, str)}


def off(conn: Conn) -> set[str]:
    """The features that are off now: what was saved (or the installer's default), with what needs them."""
    saved = stored(conn)        # one read of the settings table by its key: cheap enough for each request, and never stale
    return _closed(_from_env() if saved is None else saved)


def on(conn: Conn, name: str) -> bool:
    return name not in off(conn)


def on_db(db, name: str) -> bool:
    """on(), for a background loop that has a Database and no connection. A database that can't be read counts as on: the
    loop then does what it always did."""
    try:
        conn = db.connect()
    except Exception:
        return True
    try:
        return on(conn, name)
    except Exception:
        return True
    finally:
        conn.close()


def route_feature(path: str) -> str | None:
    """The feature an API path belongs to, if any."""
    for name, rx in _API:
        if rx.fullmatch(path):
            return name
    return None


def page_feature(path: str) -> str | None:
    return _PAGES.get(path)


def refused(conn: Conn, path: str) -> str | None:
    """The feature that is off and that this path belongs to, or None."""
    name = route_feature(path) if path.startswith('/api/') else page_feature(path)
    return name if name and name in off(conn) else None


def blockers(conn: Conn, name: str) -> list[str]:
    """What runs on the hosts by itself for this feature, and so has to be paused or switched off before it is: in words."""
    if name == 'backups':
        n = conn.scalar(f"""SELECT count(*) FROM jobs WHERE method IN ({", ".join(f"'{m}'" for m in BACKUP_METHODS)})
                            AND removed_at IS NULL AND deployed_at IS NOT NULL AND paused = 0""")
        return [f'{n} backup job{"s" if n != 1 else ""} still run{"" if n != 1 else "s"} on {"their" if n != 1 else "its"} host: pause or remove {"them" if n != 1 else "it"} first'] if n else []
    if name == 'moves':
        n = conn.scalar(f"""SELECT count(*) FROM jobs WHERE method NOT IN ({", ".join(f"'{m}'" for m in BACKUP_METHODS)})
                            AND removed_at IS NULL AND deployed_at IS NOT NULL AND paused = 0""")
        return [f'{n} deployed move job{"s" if n != 1 else ""} still run{"" if n != 1 else "s"} on {"their" if n != 1 else "its"} host: pause or remove {"them" if n != 1 else "it"} first'] if n else []
    if name == 'schedule':
        n = conn.scalar('SELECT count(*) FROM schedules WHERE paused = 0')
        return [f'{n} schedule{"s are" if n != 1 else " is"} not paused: pause {"them" if n != 1 else "it"} first'] if n else []
    if name == 'agent':
        n = conn.scalar('SELECT count(*) FROM agents WHERE enabled = 1')
        return [f'the agent is on for {n} host{"s" if n != 1 else ""}: switch it off there first'] if n else []
    return []


def state(conn: Conn) -> dict:
    """What Admin → Features shows: each switch, whether it is on, what it needs and what needs it, and what stops it going off."""
    now_off = off(conn)
    saved = stored(conn)
    return {'features': [{'name': name, 'on': name not in now_off, 'needs': list(f['needs']), 'needed_by': needed_by(name),
                          'pages': list(f['pages']), 'blockers': blockers(conn, name) if name not in now_off else []}
                         for name, f in SWITCHABLE.items()],
            'off': sorted(now_off), 'saved': saved is not None,
            'default': 'installer' if saved is None and os.environ.get('STORAGEFORGE_FEATURES', '').strip() else 'all'}


def check(conn: Conn, wanted_off: set[str]) -> list[str]:
    """Why this set can't be saved, in words; empty when it can."""
    problems = []
    unknown = sorted(n for n in wanted_off if n not in SWITCHABLE)
    if unknown:
        problems.append(f'unknown feature{"s" if len(unknown) > 1 else ""}: {", ".join(unknown)}')
    for name, f in SWITCHABLE.items():
        if name in wanted_off:
            continue
        for need in f['needs']:
            if need in wanted_off:
                problems.append(f'{name} needs {need}: turn {name} off too, or keep {need} on')
    now_off = off(conn)
    for name in sorted(wanted_off - now_off):
        if name in SWITCHABLE:
            problems.extend(f'{name}: {b}' for b in blockers(conn, name))
    return problems


def save(conn: Conn, wanted_off, actor: str) -> dict:
    """Turns off exactly these (and on the rest). Raises ValueError with every reason it can't."""
    if isinstance(wanted_off, str) or not all(isinstance(n, str) for n in wanted_off):
        raise ValueError('off is a list of feature names')
    wanted = set(wanted_off)
    problems = check(conn, wanted)
    if problems:
        raise ValueError('; '.join(problems))
    before = off(conn)
    set_setting(conn, KEY, {'off': sorted(wanted)}, actor)
    return {'turned_off': sorted(wanted - before), 'turned_on': sorted(before - wanted), **state(conn)}


def off_from_names(text: str) -> set[str]:
    """'backups,moves' or 'all' or 'none' (the names that are on, as the installer writes them) as the names that are off."""
    raw = text.strip()
    if raw in ('', 'all'):
        return set()
    if raw == 'none':
        return set(SWITCHABLE)
    wanted = {n.strip() for n in raw.replace(' ', ',').split(',') if n.strip()}
    unknown = sorted(wanted - set(SWITCHABLE))
    if unknown:
        raise ValueError(f'unknown feature{"s" if len(unknown) > 1 else ""}: {", ".join(unknown)} (they are {", ".join(SWITCHABLE)})')
    return set(SWITCHABLE) - wanted
