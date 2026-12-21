"""Update turns: the exits install a new release one at a time, each in a turn the controller hands out (issue #44, from #35 M1).

An exit's updater asks for a turn for the release it is about to install (`release --controller --lease X.Y.Z`). The answer is
part of the release statement the controller already signs for that node, over that request's nonce and time
(Controller.release_statement), so a node cannot make one up and an old answer cannot be used again. The controller hands out at
most `turns` turns of one release at a time (1 unless `storageforge-edge updates set --turns` says more):

    granted    this exit may install it now, until `until` (it asks again just before its restart, which renews the turn)
    wait       another exit holds the turn (or the controller does not run that release yet): ask again later
    halted     an exit reported that release failed: nobody installs it until a newer release comes, or someone resumes it
    none       this node takes no turns (a site): its window alone says when

The holder hands the turn on by reporting the release healthy, after its own `ready` settling passed (`--healthy`), or gives it
back unused (`--give-back`: the build failed, the window closed). A holder that reports failure (`--failed`) halts the rollout of
that release, and an alert says so until it is resumed or a newer release is out. A holder that says nothing (its host died mid-
update) keeps the turn only until it runs out: then it is marked expired, the next exit may take it, and an alert names the exit
until it runs that release (or a newer one).

Releases here are versions without the channel's suffix (0.6.17, not v0.6.17-proxy): the controller and its exits follow one
channel. A turn is per release, so a newer release starts with no holder and no halt.
"""
from __future__ import annotations

import json
import re
import time

from . import store

RELEASE = re.compile(r'[0-9]{1,5}(\.[0-9]{1,5}){2,3}')
DO = ('ask', 'healthy', 'failed', 'give-back')
STATES = {'ask': ('granted', 'wait', 'halted', 'none'), 'healthy': ('done',), 'failed': ('halted',), 'give-back': ('returned',)}
DEFAULTS = {'turns': 1, 'minutes': 60}
LIMITS = {'turns': (1, 100), 'minutes': (10, 720)}
MAX_WHY = 300


class LeaseError(ValueError):
    pass


def release_key(release: str) -> tuple[int, ...]:
    parts = [int(p) for p in release.split('.')]
    return tuple(parts + [0] * (4 - len(parts)))


def settings(conn) -> dict:
    """{'turns': how many exits may hold a turn of one release at once, 'minutes': how long a turn lasts unless renewed}"""
    try:
        got = json.loads(store.get_setting(conn, 'update_lease') or '{}')
    except ValueError:
        got = {}
    out = dict(DEFAULTS)
    for k, (lo, hi) in LIMITS.items():
        if type(got.get(k)) is int and lo <= got[k] <= hi:
            out[k] = got[k]
    return out


def set_settings(conn, turns: int | None = None, minutes: int | None = None) -> dict:
    """Inside a transaction. Raises LeaseError for a value outside its limits."""
    now = settings(conn)
    for k, v in (('turns', turns), ('minutes', minutes)):
        if v is None:
            continue
        lo, hi = LIMITS[k]
        if type(v) is not int or not lo <= v <= hi:
            raise LeaseError(f'{k} is a whole number from {lo} to {hi}')
        now[k] = v
    store.set_setting(conn, 'update_lease', json.dumps(now, sort_keys=True))
    return now


def check_request(lease) -> dict:
    """The lease part of a node's release request: exactly release, do and reason. Raises LeaseError."""
    if not isinstance(lease, dict) or set(lease) != {'release', 'do', 'reason'}:
        raise LeaseError('a lease request has exactly release, do and reason')
    if not isinstance(lease['release'], str) or not RELEASE.fullmatch(lease['release']):
        raise LeaseError('the lease request names no release (X.Y.Z or X.Y.Z.N)')
    if lease['do'] not in DO:
        raise LeaseError(f'a lease request does one of {", ".join(DO)}')
    if not isinstance(lease['reason'], str) or len(lease['reason']) > 2000:
        raise LeaseError('the lease request\'s reason is text, at most 2000 characters')
    return lease


def _clean(text: str) -> str:
    return ''.join(ch if ch.isprintable() else '?' for ch in text)[:MAX_WHY]


def _expire(ctl, conn, now: int) -> None:
    for release, node, until in conn.execute("SELECT release, node, until FROM edge_update_leases WHERE state = 'held' AND until < ?",
                                             (now,)).fetchall():
        conn.execute("UPDATE edge_update_leases SET state = 'expired', updated_at = ? WHERE release = ? AND node = ?", (now, release, node))
        ctl.audit(conn, 'system', 'update-turn-expired', 'expired', node, {'release': release, 'until': until})


def halt_of(conn, release: str) -> dict | None:
    row = conn.execute('SELECT node, reason, at FROM edge_update_halts WHERE release = ? AND resumed_at IS NULL', (release,)).fetchone()
    return {'node': row[0], 'reason': row[1], 'at': row[2]} if row else None


def answer(ctl, conn, node: dict, lease: dict, controller_release: str, now: int | None = None) -> dict:
    """What the controller says to a node's lease request: {'release', 'state', 'until', 'why'}, which goes into the signed
    statement. Writes the turn's state, and audits each change."""
    now = int(now if now is not None else time.time())
    release, do, name = lease['release'], lease['do'], node['name']
    reason = _clean(lease['reason'])

    def said(state, why, until=None):
        return {'release': release, 'state': state, 'until': until, 'why': _clean(why)}

    with store.tx(conn):
        _expire(ctl, conn, now)
        if node.get('kind') != 'exit':
            return said('none' if do == 'ask' else STATES[do][0], 'only exits take turns: a site updates in its own window')
        row = conn.execute('SELECT state, until FROM edge_update_leases WHERE release = ? AND node = ?', (release, name)).fetchone()
        if do == 'healthy':
            conn.execute("INSERT INTO edge_update_leases (release, node, state, granted_at, until, updated_at, reason) "
                         "VALUES (?, ?, 'healthy', ?, ?, ?, ?) ON CONFLICT (release, node) DO UPDATE SET state = 'healthy', "
                         "updated_at = excluded.updated_at, reason = excluded.reason", (release, name, now, now, now, reason))
            ctl.audit(conn, 'node:' + name, 'update-turn-healthy', 'ok', name, {'release': release, 'held': bool(row and row[0] == 'held')})
            return said('done', f'{release} is healthy on {name}: the next exit may take its turn')
        if do == 'failed':
            conn.execute("INSERT INTO edge_update_leases (release, node, state, granted_at, until, updated_at, reason) "
                         "VALUES (?, ?, 'failed', ?, ?, ?, ?) ON CONFLICT (release, node) DO UPDATE SET state = 'failed', "
                         "updated_at = excluded.updated_at, reason = excluded.reason", (release, name, now, now, now, reason))
            if halt_of(conn, release) is None:
                conn.execute('INSERT INTO edge_update_halts (release, node, reason, at) VALUES (?, ?, ?, ?) ON CONFLICT (release) DO UPDATE '
                             'SET node = excluded.node, reason = excluded.reason, at = excluded.at, resumed_at = NULL, resumed_by = NULL',
                             (release, name, reason, now))
            ctl.audit(conn, 'node:' + name, 'update-halted', 'failed', name, {'release': release, 'reason': reason})
            return said('halted', f'{name} reported {release} failed: the rollout of {release} is halted')
        if do == 'give-back':
            if row and row[0] == 'held':
                conn.execute("UPDATE edge_update_leases SET state = 'returned', updated_at = ?, reason = ? WHERE release = ? AND node = ?",
                             (now, reason, release, name))
                ctl.audit(conn, 'node:' + name, 'update-turn-returned', 'ok', name, {'release': release, 'reason': reason})
            return said('returned', f'{name} gave its turn for {release} back')
        # ask
        if release_key(release) > release_key(controller_release):
            return said('wait', f'the controller runs {controller_release}, older than {release}')
        halt = halt_of(conn, release)
        if halt:
            return said('halted', f'the rollout of {release} is halted: {halt["node"]} reported it failed ({halt["reason"]})')
        cfg = settings(conn)
        until = now + cfg['minutes'] * 60
        if row and row[0] == 'held':
            conn.execute('UPDATE edge_update_leases SET until = ?, updated_at = ? WHERE release = ? AND node = ?', (until, now, release, name))
            return said('granted', f'{name} holds the turn for {release}', until)
        holders = [r[0] for r in conn.execute("SELECT node FROM edge_update_leases WHERE release = ? AND state = 'held' AND node != ? "
                                              "ORDER BY granted_at", (release, name)).fetchall()]
        if len(holders) >= cfg['turns']:
            return said('wait', f'{", ".join(holders)} holds the turn for {release}' if len(holders) == 1 else
                        f'{", ".join(holders)} hold the {cfg["turns"]} turns for {release}')
        conn.execute("INSERT INTO edge_update_leases (release, node, state, granted_at, until, updated_at, reason) "
                     "VALUES (?, ?, 'held', ?, ?, ?, '') ON CONFLICT (release, node) DO UPDATE SET state = 'held', "
                     "granted_at = excluded.granted_at, until = excluded.until, updated_at = excluded.updated_at, reason = ''",
                     (release, name, now, until, now))
        ctl.audit(conn, 'node:' + name, 'update-turn-granted', 'ok', name, {'release': release, 'until': until})
        return said('granted', f'{name} holds the turn for {release}', until)


def resume(ctl, conn, release: str, actor: str, now: int | None = None) -> bool:
    """Lifts the halt of release: the exits may take turns for it again. False when it was not halted."""
    now = int(now if now is not None else time.time())
    if not isinstance(release, str) or not RELEASE.fullmatch(release):
        raise LeaseError('a release is X.Y.Z or X.Y.Z.N')
    with store.tx(conn):
        if halt_of(conn, release) is None:
            return False
        conn.execute('UPDATE edge_update_halts SET resumed_at = ?, resumed_by = ? WHERE release = ? AND resumed_at IS NULL',
                     (now, actor, release))
        ctl.audit(conn, actor, 'update-resumed', 'ok', release, {})
    return True


def show(conn, now: int | None = None) -> dict:
    """The settings, every turn of the newest releases, and the halts in force."""
    now = int(now if now is not None else time.time())
    turns = [{'release': r[0], 'node': r[1], 'state': 'expired' if r[2] == 'held' and r[4] < now else r[2], 'granted_at': r[3],
              'until': r[4], 'updated_at': r[5], 'reason': r[6]} for r in conn.execute(
        'SELECT release, node, state, granted_at, until, updated_at, reason FROM edge_update_leases ORDER BY updated_at DESC LIMIT 200').fetchall()]
    halts = [{'release': r[0], 'node': r[1], 'reason': r[2], 'at': r[3]} for r in conn.execute(
        'SELECT release, node, reason, at FROM edge_update_halts WHERE resumed_at IS NULL ORDER BY at').fetchall()]
    return {'settings': settings(conn), 'turns': turns, 'halts': halts}


def alerts(conn, runs: dict, now: int | None = None) -> list[tuple[str, str, str, str, str]]:
    """(kind, subject, level, title, text) for monitor.evaluate: a halted rollout, and a turn that ran out while its exit does not
    run that release (or a newer one). runs: node name -> the release it says it runs (None: it said none)."""
    now = int(now if now is not None else time.time())
    out = []
    for h in show(conn, now)['halts']:
        newer = [r for r in runs.values() if r and RELEASE.fullmatch(r) and release_key(r) > release_key(h['release'])]
        if newer:
            continue                      # a newer release is out and running: the halt of this one no longer holds anything back
        out.append(('update-halted', h['release'], 'crit', f'The rollout of {h["release"]} to the exits is halted',
                    f'Exit {h["node"]} installed {h["release"]} on {time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(h["at"]))}, it did '
                    f'not become ready, and the exit went back: {h["reason"] or "no reason given"}. The other exits stay on their '
                    f'release. Ship a fixed release, or once the cause is fixed elsewhere, resume it: storageforge-edge updates resume '
                    f'{h["release"]} (docs/edge-exit.md, "Updates").'))
    for release, node, until in conn.execute(
            "SELECT release, node, until FROM edge_update_leases WHERE state = 'expired' OR (state = 'held' AND until < ?)", (now,)).fetchall():
        r = runs.get(node)
        if r and RELEASE.fullmatch(r) and release_key(r) >= release_key(release):
            continue
        out.append(('update-turn-expired', f'{node}/{release}', 'warn', f'Exit {node} took its turn to install {release} and went silent',
                    f'Exit {node} was given the turn to install {release} until '
                    f'{time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(until))} and said neither that it is healthy nor that it failed. '
                    f'The turn ran out, so the next exit may take it. Check the exit (journalctl -u storageforge-update on its host).'))
    return out
