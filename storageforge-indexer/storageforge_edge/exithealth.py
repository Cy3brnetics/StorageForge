"""Each exit's health per resource, and the exits a resource's DNS records hold (the SF Edge design, "Several exits per resource").

**What health is judged from.** Only what the controller already has, and probes of the public path:

    heard        the exit's last pull or status (phase 5): not heard from for heard_seconds (150) is down
    probes       every other exit probes each public HTTP or TCP resource of this exit (edgeexits.probes_for, exit.py probe_once):
                 at its public address on the resource's port, as a visitor would come (TLS with the resource's name, then GET /),
                 and at its edge network address (the mesh). An answer is up: any HTTP status but 502, 503 or 504 (its targets do
                 not answer from there), or a connection the resource's rules close (444); a refused or timed-out connection, a
                 failed handshake or a 502/503/504 is down. A prober's public probe is believed once it has answered at least once
                 in the last PUBLIC_TRUST seconds: a public path that never worked from that prober (its outgoing address is not
                 the one the gate opens to, a NAT that does not reflect) is a fact about the prober, and its mesh probe stands in.
                 The probes that are fresh (within PROBE_FRESH probe rounds) decide when there are any: down when more than half
                 of the probers say down. With none (one exit only, a UDP resource), heard decides alone.
    the witness  the controller probes the public address itself (witness), as one more prober: of each resource on two exits or
                 more that anyone may reach (its rules name no address the gate could keep the controller out by).

**One exit's word is not enough.** An exit that is still heard from is not down because one prober says so: with two exits, one that
was broken into could otherwise report the other down and take all its visitors. It takes a second prober, which with two exits is
the controller. Where the controller cannot tell (it has no way out to the exits, or the rules let only some addresses in), the exit
stays in the records and the exit-disputed alert says so. An exit that is not heard from needs no second word.

A probe refused by the resource's rules proves the exit's proxy, its certificate and its firewall for the resource, not its targets;
a 502, 503 or 504 says its targets do not answer from that exit.

**Hysteresis**, so a flapping exit does not churn DNS: what is observed has to hold for down_after seconds (60) before an up exit is
down, and for up_after seconds (180) before a down exit is up again. An observation that goes back before then is forgotten. The
controller observes every FAILOVER_EVERY seconds (15, STORAGEFORGE_EDGE_FAILOVER_EVERY), so a dead exit leaves the records within
about heard_seconds + down_after + FAILOVER_EVERY when nothing probes it, and down_after + a probe round + FAILOVER_EVERY when
another exit does; then the records' TTL (60 by default) runs out in the resolvers.

**The records** (dns_set): every healthy active exit's public address (A and AAAA, by the address's family). With none, every
healthy standby's. With none of those either, the records keep the last set they had (never empty: a resource with no address
at all is worse than one with a dead one) and a critical alert says so. Drained exits are never in them. A resource whose records
are pinned (resource-exit with dns_pinned) is left as it is, by health and by plans alike; an alert says so when its records hold
a down exit.

**Without a plan.** These changes are reactions to health, applied at once, as the scoped DNS API keys' are (pdnsapi.py): each is
in the audit log (dns-failover, by health, with the exits before and after and why) and raises an alert (dns-failover while a
resource is failed over, exits-all-down while every exit is down), sent like every alert. A plan that changes a resource's exits
changes its records as part of that plan (dns-exits in the audit, with the plan).

The TTL of these records is ttl (60 seconds), raised to a provider's least where it has one (deSEC 3600, Gandi 300, others 60:
dnsproviders.py) and never above the most a record may have; the Domains page shows the TTL each domain gets.
"""
from __future__ import annotations

import json
import os
import time

from . import dnsrecords as dr, edgenet, resourceexits, store, tokens

KEY = 'failover'
DEFAULTS = {'ttl': 60, 'heard_seconds': 150, 'down_after': 60, 'up_after': 180, 'probe_every': 30}
LIMITS = {'ttl': (dr.MIN_TTL, 3600), 'heard_seconds': (10, 3600), 'down_after': (0, 3600), 'up_after': (0, 86400), 'probe_every': (5, 600)}
PUBLIC_TRUST = 86400
PROBE_FRESH = 3
FAILOVER_EVERY = 15
MODES = ('active', 'standby', 'last', 'none')
BAD_HTTP = (502, 503, 504)
MAX_PROBES = 500
WITNESS = tokens.CONTROLLER          # the controller as a prober: a name no exit can have (tokens.check_name)
WITNESS_WORKERS = 32


class HealthError(ValueError):
    pass


def every() -> int:
    try:
        return max(1, int(os.environ.get('STORAGEFORGE_EDGE_FAILOVER_EVERY') or FAILOVER_EVERY))
    except ValueError:
        return FAILOVER_EVERY


# ── the settings (failover-set) ─────────────────────────────────────
def settings(conn) -> dict:
    try:
        v = json.loads(store.get_setting(conn, KEY) or '{}')
    except ValueError:
        v = {}
    return {**DEFAULTS, **{k: v[k] for k in DEFAULTS if isinstance(v, dict) and type(v.get(k)) is int}}


def check_settings(p: dict) -> dict:
    out = {}
    for k, v in p.items():
        if k not in DEFAULTS:
            raise HealthError(f'the settings are {", ".join(DEFAULTS)}')
        lo, hi = LIMITS[k]
        if type(v) is not int or not lo <= v <= hi:
            raise HealthError(f'{k} is a whole number from {lo} to {hi}')
        out[k] = v
    if not out:
        raise HealthError(f'give one of {", ".join(DEFAULTS)}')
    return out


def text(s: dict) -> dict:
    return {'TTL of the records that follow the exits': f'{s["ttl"]} s (raised to a provider\'s least where it has one)',
            'an exit not heard from for': f'{s["heard_seconds"]} s is down',
            'down after': f'{s["down_after"]} s of bad observations', 'up again after': f'{s["up_after"]} s of good ones',
            'the exits probe each other every': f'{s["probe_every"]} s'}


def effective_ttl(ttl: int, caps: dict | None) -> int:
    """The TTL a domain's host takes: at least its least (deSEC's 3600), at most the most a record may have."""
    least = int((caps or {}).get('min_ttl') or dr.MIN_TTL)
    return max(least, min(int(ttl), dr.MAX_TTL))


# ── probes, as the exits report them (controller.take_logs) ─────────
def take_probes(conn, prober: str, status: dict, now: int) -> int:
    """Inside the caller's transaction: the probe results in an exit's status (or the controller's own, witness), each for an exit and
    a resource that exit lists, by another exit. Returns how many were taken."""
    n = 0
    listed = {(r, e) for r, e, _ in resourceexits.all_pairs(conn)}
    for p in ((status or {}).get('probes') or [])[:MAX_PROBES]:
        if not isinstance(p, dict) or not isinstance(p.get('exit'), str) or not isinstance(p.get('resource'), str):
            continue
        if p['exit'] == prober or (p['resource'], p['exit']) not in listed or p.get('path') not in ('public', 'mesh') \
                or type(p.get('ok')) is not bool:
            continue
        at = p.get('at') if type(p.get('at')) is int and now - 3600 <= p['at'] <= now + 60 else now
        detail = ''.join(c for c in str(p.get('detail') or '') if c.isprintable())[:200]
        conn.execute('INSERT INTO edge_probes (prober, exit, resource, path, ok, at, detail, ok_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) '
                     'ON CONFLICT (prober, exit, resource, path) DO UPDATE SET ok = excluded.ok, at = excluded.at, detail = excluded.detail, '
                     'ok_at = coalesce(excluded.ok_at, edge_probes.ok_at)',
                     (prober, p['exit'], p['resource'], p['path'], int(p['ok']), at, detail, at if p['ok'] else None))
        n += 1
    return n


def witness_probes(conn) -> list[dict]:
    """What the controller probes itself: each resource on two exits or more that anyone may reach, at each exit's public address. One
    whose rules let only some addresses in is left out: a gate that drops the controller would look like a dead exit."""
    from . import compile_nginx as cn, edgeexits
    network, lists, open_ = edgenet.load(conn), edgeexits.lists_of(conn), {}
    out, seen = [], set()
    for name in edgeexits._members(network):
        for p in edgeexits.probes_for(conn, network, name):        # between them, every exit but a resource's only one
            r = p['resource']
            if (p['exit'], r) in seen or not p['public']:
                continue
            seen.add((p['exit'], r))
            if r not in open_:
                open_[r] = len(resourceexits.exits_of(conn, r)) > 1 and cn.gate([{'rules': edgeexits.rules_of(conn, r)}], lists) is None
            if open_[r]:
                out.append(p)
    return sorted(out, key=lambda p: (p['resource'], p['exit']))


def witness(ctl, now: int | None = None, run=None) -> int:
    """The controller's own probes of the exits' public addresses, which serve runs every probe_every seconds in a thread of its own.
    What it no longer probes is forgotten, so an old answer is never held against an exit. Returns how many were taken."""
    from concurrent.futures import ThreadPoolExecutor
    if run is None:
        from .exit import probe as run
    with ctl.connect() as conn:
        jobs = witness_probes(conn)[:MAX_PROBES]
        kept = conn.execute('SELECT 1 FROM edge_probes WHERE prober = ? LIMIT 1', (WITNESS,)).fetchone()
    if not jobs and not kept:
        return 0
    answers = []
    if jobs:
        with ThreadPoolExecutor(max_workers=min(WITNESS_WORKERS, len(jobs))) as pool:
            answers = list(pool.map(lambda p: run(p['public'], p['port'], p['protocol'], str(p['domain'] or '')), jobs))
    now = int(now if now is not None else time.time())
    with ctl.connect() as conn, store.tx(conn):
        asked = {(p['exit'], p['resource']) for p in jobs}
        for e, r in conn.execute('SELECT exit, resource FROM edge_probes WHERE prober = ?', (WITNESS,)).fetchall():
            if (e, r) not in asked:
                conn.execute('DELETE FROM edge_probes WHERE prober = ? AND exit = ? AND resource = ?', (WITNESS, e, r))
        return take_probes(conn, WITNESS, {'probes': [
            {'exit': p['exit'], 'resource': p['resource'], 'path': 'public', 'ok': bool(ok), 'detail': str(why), 'at': now}
            for p, (ok, why) in zip(jobs, answers)]}, now)


def _probe_verdicts(conn, exit_: str, resource: str, now: int, s: dict, down_since: int | None = None) -> list[dict]:
    """[{prober, ok, path, detail, ok_at}]: each prober's fresh verdict on this exit and resource. down_since: since when the exit is
    down for it. A public path that worked in the day before then is still believed, or an exit down for longer than PUBLIC_TRUST
    would lose the probes that say so and come back into the records."""
    fresh = now - max(PROBE_FRESH * s['probe_every'], 3 * s['heard_seconds'] // 5)
    rows = {}
    for prober, path, ok, at, detail, ok_at in conn.execute(
            'SELECT prober, path, ok, at, detail, ok_at FROM edge_probes WHERE exit = ? AND resource = ?', (exit_, resource)).fetchall():
        rows.setdefault(prober, {})[path] = {'ok': bool(ok), 'at': at, 'detail': detail, 'ok_at': ok_at}
    out = []
    for prober, paths in sorted(rows.items()):
        pub, mesh = paths.get('public'), paths.get('mesh')
        if pub and pub['at'] >= fresh and pub['ok_at'] and (down_since or now) - pub['ok_at'] <= PUBLIC_TRUST:
            out.append({'prober': prober, 'path': 'public', **{k: pub[k] for k in ('ok', 'detail', 'ok_at')}})
        elif mesh and mesh['at'] >= fresh:
            out.append({'prober': prober, 'path': 'mesh', **{k: mesh[k] for k in ('ok', 'detail', 'ok_at')}})
    return out


def _heard(conn) -> dict:
    return {r[0]: max(r[1] or 0, r[2] or 0) or None for r in conn.execute(
        "SELECT name, last_pull, last_ship FROM edge_nodes WHERE kind = 'exit'").fetchall()}


def observe(conn, now: int | None = None) -> dict:
    """{(exit, resource): {'ok': bool, 'why': str, 'probes': [...], 'disputed': the one prober that says down, or None}} for every
    resource and each exit it lists: what is seen now."""
    now = int(now if now is not None else time.time())
    s = settings(conn)
    heard = _heard(conn)
    down = {k: h['since'] for k, h in states(conn).items() if h['state'] == 'down'}
    out = {}
    for resource, exit_, _role in resourceexits.all_pairs(conn):
        at = heard.get(exit_)
        node_ok = bool(at) and now - at <= s['heard_seconds']
        node_why = 'not enrolled' if exit_ not in heard else ('never heard from' if not at else
                                                              f'last heard from {now - at} s ago')
        probes, disputed = _probe_verdicts(conn, exit_, resource, now, s, down.get((exit_, resource))), None
        if probes:
            bad = [p for p in probes if not p['ok']]
            ok = len(bad) * 2 <= len(probes)
            if not ok and len(bad) == 1 and node_ok:
                ok, disputed = True, bad[0]                # one prober's word against an exit that is heard from
            why = (f'{len(probes) - len(bad)} of {len(probes)} probes answered'
                   + (f'; {bad[0]["prober"]} ({bad[0]["path"]}): {bad[0]["detail"]}' if bad else '')
                   + ('; no second prober confirms it' if disputed else '') + f'; {node_why}')
        else:
            ok, why = node_ok, node_why + ('' if node_ok else f' (more than {s["heard_seconds"]} s)') + '; no probe from another exit'
        out[(exit_, resource)] = {'ok': ok, 'why': why[:300], 'probes': probes, 'disputed': disputed}
    return out


def step(conn, now: int | None = None, obs: dict | None = None) -> list[dict]:
    """Inside the caller's transaction: each exit's state per resource moved by what is observed, with the hysteresis. Returns the
    changes [{exit, resource, state, why}]."""
    now = int(now if now is not None else time.time())
    s = settings(conn)
    obs = observe(conn, now) if obs is None else obs
    have = {(r[0], r[1]): {'state': r[2], 'since': r[3], 'pending': r[4], 'pending_since': r[5]}
            for r in conn.execute('SELECT exit, resource, state, since, pending, pending_since FROM edge_exit_health').fetchall()}
    changed = []
    for key, o in obs.items():
        want = 'up' if o['ok'] else 'down'
        h = have.get(key)
        if h is None:
            conn.execute('INSERT INTO edge_exit_health (exit, resource, state, since, why, observed_at) VALUES (?, ?, ?, ?, ?, ?)',
                         (*key, want, now, o['why'], now))
            continue
        if want == h['state']:
            conn.execute('UPDATE edge_exit_health SET pending = NULL, pending_since = NULL, why = ?, observed_at = ? WHERE exit = ? AND resource = ?',
                         (o['why'], now, *key))
            continue
        since = h['pending_since'] if h['pending'] == want and h['pending_since'] else now
        hold = s['down_after'] if want == 'down' else s['up_after']
        if now - since >= hold:
            conn.execute('UPDATE edge_exit_health SET state = ?, since = ?, pending = NULL, pending_since = NULL, why = ?, observed_at = ? '
                         'WHERE exit = ? AND resource = ?', (want, now, o['why'], now, *key))
            changed.append({'exit': key[0], 'resource': key[1], 'state': want, 'why': o['why']})
        else:
            conn.execute('UPDATE edge_exit_health SET pending = ?, pending_since = ?, why = ?, observed_at = ? WHERE exit = ? AND resource = ?',
                         (want, since, o['why'], now, *key))
    conn.execute('DELETE FROM edge_exit_health WHERE (exit, resource) NOT IN (SELECT exit, resource FROM edge_resource_exits)')
    return changed


def states(conn) -> dict:
    """{(exit, resource): row} of edge_exit_health."""
    return {(r[0], r[1]): {'state': r[2], 'since': r[3], 'pending': r[4], 'pending_since': r[5], 'why': r[6], 'observed_at': r[7]}
            for r in conn.execute('SELECT exit, resource, state, since, pending, pending_since, why, observed_at FROM edge_exit_health').fetchall()}


# ── the records' exits ──────────────────────────────────────────────
def last_set(conn, resource: str) -> dict | None:
    row = conn.execute('SELECT exits_json, mode, changed_at, why FROM edge_failover WHERE resource = ?', (resource,)).fetchone()
    return {'exits': json.loads(row[0]), 'mode': row[1], 'changed_at': row[2], 'why': row[3]} if row else None


def dns_set(conn, resource: str, health: dict | None = None) -> dict:
    """{'exits': [...], 'mode', 'down': [...], 'why'}: the exits whose public addresses the resource's records hold. An exit with no
    health yet counts as up (so a new resource is in DNS as before)."""
    health = states(conn) if health is None else health
    ex = resourceexits.exits_of(conn, resource)
    if not ex:
        return {'exits': [], 'mode': 'none', 'down': [], 'why': 'no exit'}

    def up(e):
        return (health.get((e, resource)) or {}).get('state', 'up') == 'up'
    down = [e['exit'] for e in ex if e['role'] != 'drain' and not up(e['exit'])]
    active = [e['exit'] for e in ex if e['role'] == 'active' and up(e['exit'])]
    if active:
        return {'exits': active, 'mode': 'active', 'down': down, 'why': 'its healthy active exits'}
    standby = [e['exit'] for e in ex if e['role'] == 'standby' and up(e['exit'])]
    if standby:
        return {'exits': standby, 'mode': 'standby', 'down': down, 'why': 'no active exit is healthy: its healthy standbys'}
    last = last_set(conn, resource)
    keep = [x for x in (last or {}).get('exits') or [] if x in {e['exit'] for e in ex}] if last else []
    if not keep:
        keep = [e['exit'] for e in ex if e['role'] == 'active'] or [e['exit'] for e in ex if e['role'] == 'standby'] or [e['exit'] for e in ex]
    return {'exits': keep, 'mode': 'last', 'down': down,
            'why': 'no exit of it is healthy (or every one is drained): the records keep the last set they had, never empty'}


def follow(ctl, conn, now: int | None = None, cause: str = 'health', actor: str = 'system') -> list[dict]:
    """Inside the caller's transaction: each resource's set worked out again and kept; each one that changed is audited, as
    dns-failover when health moved it (cause health) or dns-exits when a plan did (cause plan:<id>). Returns the changes
    [{resource, before, after, mode, why}]."""
    now = int(now if now is not None else time.time())
    health = states(conn)
    out = []
    names = [r[0] for r in conn.execute('SELECT name FROM edge_resources ORDER BY name').fetchall()]
    for name in names:
        want = dns_set(conn, name, health)
        have = last_set(conn, name)
        if have and have['exits'] == want['exits'] and have['mode'] == want['mode']:
            continue
        if have and conn.execute('SELECT dns_pinned FROM edge_resources WHERE name = ?', (name,)).fetchone()[0]:
            continue                                       # pinned: its records, and so its set, stay as they are
        conn.execute('INSERT INTO edge_failover (resource, exits_json, mode, changed_at, why) VALUES (?, ?, ?, ?, ?) ON CONFLICT (resource) '
                     'DO UPDATE SET exits_json = excluded.exits_json, mode = excluded.mode, changed_at = excluded.changed_at, why = excluded.why',
                     (name, json.dumps(want['exits']), want['mode'], now, want['why']))
        if have is None and cause == 'health' and want['mode'] in ('active', 'none'):
            continue                                       # first seen: nothing moved
        rec = {'resource': name, 'before': (have or {}).get('exits'), 'after': want['exits'], 'mode': want['mode'], 'why': want['why'],
               'down': want['down']}
        pinned = conn.execute('SELECT dns_pinned FROM edge_resources WHERE name = ?', (name,)).fetchone()[0]
        detail = {k: v for k, v in rec.items() if k != 'resource'} | {'pinned': bool(pinned)}
        if cause == 'health':
            ctl.audit(conn, actor, 'dns-failover', 'ok', name, detail | {'without a plan': 'a reaction to health, as the scoped DNS keys apply at once'})
        else:
            ctl.audit(conn, actor, 'dns-exits', 'ok', name, detail | {'plan': cause})
        out.append(rec)
    conn.execute('DELETE FROM edge_failover WHERE resource NOT IN (SELECT name FROM edge_resources)')
    return out


def zones_of(conn, resources) -> list[str]:
    """The domains a change of these resources' records touches."""
    from . import edgedns
    out = set()
    for r in resources:
        row = conn.execute('SELECT domain, zone FROM edge_resources WHERE name = ?', (r,)).fetchone()
        if not row:
            continue
        z = edgedns.zone_of(conn, row[0]) if row[0] else None
        out |= {x for x in (z, row[1]) if x}
    return sorted(out)


def tick(ctl, now: int | None = None, send=None) -> dict:
    """What serve runs every FAILOVER_EVERY seconds: health observed and stepped, the records' exits followed, and, when any moved,
    their domains pushed at once and the alerts sent. A worker whose Durable Objects' home went down gets a new home
    (edgeworkers.follow_homes) and the exits their next bundle."""
    from . import edgedns, edgeworkers, monitor
    now = int(now if now is not None else time.time())
    out = {}
    with ctl.connect() as conn:
        if not conn.execute('SELECT 1 FROM edge_resource_exits LIMIT 1').fetchone():
            return out
        with store.tx(conn):
            out['health'] = step(conn, now)
            out['moved'] = follow(ctl, conn, now)
            out['homes'] = edgeworkers.follow_homes(ctl, conn, now)
        if out['homes']:
            # a worker's Durable Objects moved to another exit: every exit of the resource learns the new home (and the new home its
            # snapshot to restore) in its next bundle, now
            out['published'] = ctl.publish(conn, 'system', quiet=True)
        if out['moved']:
            zones = zones_of(conn, [m['resource'] for m in out['moved']])
            if zones:
                out['dns'] = edgedns.settle(ctl, conn, now, zones=zones)
        if out['moved'] or out['health']:
            out['alerts'] = monitor.sync(ctl, conn, now, send)
    return out


# ── what the page and the alerts show ───────────────────────────────
def alerts(conn, now: int | None = None) -> list[tuple[str, str, str, str, str]]:
    """[(kind, subject, level, title, text)]: exits-all-down (crit), dns-failover (warn), exit-unhealthy (warn), exit-disputed (warn),
    dns-pinned-down."""
    now = int(now if now is not None else time.time())
    out = []
    health = states(conn)
    down_by_exit: dict[str, list[str]] = {}
    for (exit_, resource), h in sorted(health.items()):
        if h['state'] == 'down' and resourceexits.role_on(conn, resource, exit_) != 'drain':
            down_by_exit.setdefault(exit_, []).append(resource)
    for exit_, rs in sorted(down_by_exit.items()):
        why = (health.get((exit_, rs[0])) or {}).get('why') or ''
        out.append(('exit-unhealthy', exit_, 'warn', f'Exit {exit_} is unhealthy',
                    f'Exit {exit_} is down for {", ".join(rs[:10])}{" and more" if len(rs) > 10 else ""}: {why}. Its address is out of '
                    'their records while it is, unless they are pinned.'))
    hold = settings(conn)['down_after']
    for (exit_, resource), o in sorted(observe(conn, now).items()):
        d = o['disputed']
        if d and now - (d['ok_at'] or 0) >= hold and resourceexits.role_on(conn, resource, exit_) != 'drain':
            out.append(('exit-disputed', f'{exit_}/{resource}', 'warn', f'Only {d["prober"]} says exit {exit_} is down',
                        f'{d["prober"]} says exit {exit_} does not serve {resource} ({d["detail"]}), and nothing else confirms it: the exit '
                        'still reports to the controller, and the controller cannot check its public address itself. Its records are not '
                        f'changed. Open {resource} through {exit_} yourself: drain {exit_} if it does not work, and look at {d["prober"]} if it does.'))
    for (name, pinned) in conn.execute('SELECT name, dns_pinned FROM edge_resources ORDER BY name').fetchall():
        st = last_set(conn, name)
        if not st:
            continue
        want = dns_set(conn, name, health)
        if pinned:
            bad = [x for x in st['exits'] if (health.get((x, name)) or {}).get('state') == 'down']
            if bad:
                out.append(('dns-pinned-down', name, 'warn', f'The records of {name} are pinned to a down exit',
                            f'The records of {name} are pinned and hold {", ".join(bad)}, which is down. They are left as they are '
                            'until they are unpinned (resource exits) or changed by hand.'))
            continue
        if st['mode'] == 'last':
            out.append(('exits-all-down', name, 'crit', f'Every exit of {name} is down',
                        f'No exit of {name} is healthy ({", ".join(want["down"]) or "or every one is drained"}). Its records keep the last '
                        f'set they had ({", ".join(st["exits"]) or "none"}), never empty. Check the exits and their sites.'))
        elif st['mode'] == 'standby' or want['down']:
            out.append(('dns-failover', name, 'warn', f'The records of {name} follow its healthy exits',
                        f'{", ".join(want["down"]) or "An exit"} of {name} is down: its records hold {", ".join(st["exits"])} now'
                        + (' (its standbys: no active exit is healthy)' if st['mode'] == 'standby' else '')
                        + ', changed without a plan, as a reaction to health, and in the audit log (dns-failover).'))
    return out


def exits_view(conn, now: int | None = None) -> list[dict]:
    """The Exits view: every exit with its health, its role and health per resource, its traffic, whether it is a nameserver, and
    whether it is drained."""
    from . import edgedns
    now = int(now if now is not None else time.time())
    network = edgenet.load(conn)
    health = states(conn)
    heard = _heard(conn)
    ns = {x for d in edgedns.domains(conn) if d['hosting'] == 'exits' for x in d['exits']}
    traffic = {r[0]: {'requests': r[1], 'denied': r[2], 'bytes_in': r[3], 'bytes_out': r[4]} for r in conn.execute(
        'SELECT node, sum(requests), sum(denied), sum(bytes_in), sum(bytes_out) FROM edge_node_traffic WHERE hour >= ? GROUP BY node',
        (now - 86400,)).fetchall()}
    sets = {r[0]: json.loads(r[1]) for r in conn.execute('SELECT resource, exits_json FROM edge_failover').fetchall()}
    out = []
    for (name,) in conn.execute("SELECT name FROM edge_nodes WHERE kind = 'exit' ORDER BY name").fetchall():
        m = edgenet.member(network, name) if network else None
        rs = []
        for r in resourceexits.resources_on(conn, name):
            h = health.get((name, r)) or {}
            rs.append({'resource': r, 'role': resourceexits.role_on(conn, r, name), 'health': h.get('state') or 'unknown',
                       'pending': h.get('pending'), 'why': h.get('why'), 'since': h.get('since'), 'in_dns': name in sets.get(r, [])})
        states_ = {x['health'] for x in rs if x['role'] != 'drain'}
        overall = 'unknown' if not rs else 'down' if states_ == {'down'} else 'degraded' if 'down' in states_ else 'up' if states_ else 'drained'
        at = heard.get(name)
        out.append({'name': name, 'endpoint': m.get('endpoint') if m else None, 'address': m.get('address') if m else None,
                    'health': overall, 'heard_at': at, 'heard_age': now - at if at else None, 'nameserver': name in ns,
                    'drained': resourceexits.drained(conn, name), 'resources': rs,
                    'traffic': traffic.get(name) or {'requests': 0, 'denied': 0, 'bytes_in': 0, 'bytes_out': 0}})
    return out
