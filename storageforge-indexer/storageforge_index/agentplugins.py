"""The agent's readings past the heartbeat and the logs, taken from what the receiver stored, on agentingest's background thread
(roadmap section 11.4; docs/agent.md). Each reading is handed to the module for its plugin and kind, under the host the receiver stored it under (from
the key that signed the batch, never one a reading names), then deleted: what was made of it is kept in that module's tables.

    take(db, now)        the readings waiting, oldest first, at most RECORDS_PER_TICK: {plugin: readings taken}
    forget(conn, ids)    deletes the agent_records rows taken, for take here and agentingest.take_lines
    problems(conn, now)  every plugin module's notifications, for agentwatch.problems
"""
from __future__ import annotations

import json
import sqlite3
import time

from . import agentaction, agentdisks, agentfiles, agentnetwork, agentscan, agentwatch, errlog


def _sentinel_events(conn, host: str, body: dict, at: int) -> int:
    """The sentinel's events an agent carried: the host's claim, through the checks and limits of the sentinel's own reports, marked
    as come through the agent (security.ingest_events with via 'agent'), which is never a witness for an action on another host."""
    from .security import ingest_events
    lines = [x for x in (body.get('lines') if isinstance(body.get('lines'), list) else [])[:500] if isinstance(x, str) and len(x) <= 16 << 10]
    return ingest_events(conn, host, '\n'.join(lines), 'agent')


def take_tripwire(conn, host: str, body: dict, at: int) -> int:
    """Shadow-copy tripwire readings pushed from a Windows agent (sections 11.2 & 11.4): the alarm, recorded under the key's host as an
    agent claim. The drop it asks for is drop_after_tripwire's, once this reading's transaction is over."""
    reason = agentaction.detect_shadow_copy_tamper(body)
    if not reason:
        return 0
    from .security import record_event
    cmd = ' '.join(str(body.get('command') or '').split())[:400]
    summary = f'{host}: Windows shadow-copy tripwire ({reason})'
    detail = f'reason={reason}; command={cmd}' if cmd else f'reason={reason}'
    record_event(conn, host, 'shadow_copy_tripwire', summary, detail, via='agent', occurred=at)
    return 1


def drop_after_tripwire(db, conn, host: str, body: dict, at: int):
    """The drop a tripwire asks for, through agentaction.tripwire_drop: the reporter's pinned address only, done only when an independent
    witness agrees, and then dropped on every share host by the brake (agentaction.drop_client). After the reading's transaction,
    since the brake reaches each share host over SSH and must not hold the database meanwhile."""
    if not agentaction.detect_shadow_copy_tamper(body):
        return None
    fp = conn.scalar('SELECT fingerprint FROM agents WHERE host = :h', {'h': host})
    why = f'shadow-copy tripwire on {host}'
    try:
        return agentaction.tripwire_drop(conn, host, fp, body, perform=lambda target: agentaction.drop_client(db, conn, target, why), now=at)
    except agentaction.Refused:      # no pinned address: tripwire_drop recorded the refusal
        return None


def freeze_after_changes(db, conn, host: str, body: dict, at: int):
    """A burst of modifications under a share the host serves (agentfiles.burst_shares) asks for that share to be frozen, through the gate
    (agentaction.freeze_share): done by the brake only when an independent witness agrees, such as a decoy under that share, and
    otherwise held for a person. Asked once per share while the burst goes on."""
    out = []
    for burst in agentfiles.burst_shares(conn, host, at):
        target = burst['share']
        if agentaction.asked_lately(conn, host, 'freeze-share', target, at):
            continue
        fp = conn.scalar('SELECT fingerprint FROM agents WHERE host = :h', {'h': host})
        why = f'ransomware signs under {target} on {host}'
        out.append(agentaction.freeze_share(conn, host, fp, target, named={k: str(burst[k]) for k in ('process', 'user', 'count')},
                                            perform=lambda path: agentaction.freeze_path(db, conn, host, path, why), now=at))
    return out


def take_toolbox_status(conn, host: str, body: dict, at: int) -> int:
    """Toolbox adapter status pushed by the agent's toolbox plugin (section 11.4), updating toolbox_status without SSH. The reading is
    JSON from another machine: every number in it is bounded first (hostdoc.bounded), so NaN, 1e306 or 41 digits reads as none and no
    tile or metric holds what a browser cannot parse, and one nested past hostdoc's depth is refused as an invalid reading."""
    from . import hostdoc, tbadapters
    readings = body.get('readings') if isinstance(body.get('readings'), dict) else body
    rows = tbadapters.refresh(conn, host, hostdoc.bounded(readings), from_agent=True)
    return len(rows)


from .db import Database

RECORDS_PER_TICK = 500          # pushed readings taken per tick by each drain, oldest first; more wait for the next
FORGET_CHUNK = 200              # record ids per DELETE


def forget(conn, record_ids) -> set[int]:
    """Delete queued rows in bounded chunks and return the IDs actually removed."""
    ids, deleted = list(record_ids), set()
    for i in range(0, len(ids), FORGET_CHUNK):
        part = ids[i:i + FORGET_CHUNK]
        marks = ', '.join(f':r{j}' for j in range(len(part)))
        rows = conn.all(f'DELETE FROM agent_records WHERE record_id IN ({marks}) RETURNING record_id',
                        {f'r{j}': r for j, r in enumerate(part)})
        deleted.update(record_id for (record_id,) in rows)
    return deleted


def _invalid_reading(conn, exc: Exception) -> bool:
    if isinstance(exc, (ValueError, TypeError, KeyError, RecursionError, OverflowError, sqlite3.DataError)):
        return True
    if conn.dialect == 'postgres':
        from psycopg import DataError
        return isinstance(exc, DataError)
    return False


def _takers() -> dict:
    return {('disks', 'smart'): agentdisks.take_smart, ('disks', 'errors'): agentdisks.take_errors,
            ('disks-nvme', 'smart'): agentdisks.take_smart, ('disks-nvme', 'errors'): agentdisks.take_errors,
            ('files', 'changes'): agentfiles.take_changes, ('files', 'reads'): agentfiles.take_reads, ('files', 'watching'): agentfiles.take_watching,
            ('scan', 'inventory'): agentscan.take_inventory, ('scan', 'toolbox'): agentscan.take_toolbox, ('sentinel', 'events'): _sentinel_events,
            ('tripwire', 'shadow_copy'): take_tripwire, ('toolbox', 'status'): take_toolbox_status,
            ('health', 'health'): agentwatch.take_health, ('health', 'ssh'): agentwatch.take_ssh,
            ('network', 'traffic'): agentnetwork.take_traffic, ('network', 'shares'): agentnetwork.take_shares}


def _afterwards() -> dict:
    """What a reading causes beyond the controller's own tables, run once its transaction is over: each reaches hosts over SSH."""
    return {('tripwire', 'shadow_copy'): drop_after_tripwire, ('files', 'changes'): freeze_after_changes}


def take(db: Database, now: float | None = None) -> dict:
    now = int(now or time.time())
    takers, after = _takers(), _afterwards()
    plugins = sorted({p for p, _k in takers})
    conn = db.connect()
    out: dict[str, int] = {}
    try:
        marks = ', '.join(f':p{i}' for i in range(len(plugins)))
        delivered = agentwatch.plugins_by_host(conn)
        rows = conn.all(f"""SELECT record_id, host, plugin, kind, received_at, body_json FROM agent_records WHERE plugin IN ({marks})
                            ORDER BY record_id LIMIT :n""", {'n': RECORDS_PER_TICK, **{f'p{i}': p for i, p in enumerate(plugins)}})
        deferred = set()
        for record_id, host, plugin, kind, received_at, body_json in rows:
            if plugin not in delivered.get(host, ()):
                forget(conn, [record_id])
                continue
            stream = (host, plugin)
            if stream in deferred:
                continue
            taker = takers.get((plugin, kind))
            try:
                body = json.loads(body_json or '{}')
            except (ValueError, RecursionError):
                body = None
            if taker is None or not isinstance(body, dict):
                forget(conn, [record_id])
                continue
            try:
                with conn.tx():
                    if not forget(conn, [record_id]):
                        continue
                    taker(conn, host, body, int(received_at or now))
            except Exception as exc:
                errlog.trace()
                if _invalid_reading(conn, exc):
                    forget(conn, [record_id])
                else:
                    deferred.add(stream)  # later readings from this plugin wait for the failed one
            else:
                out[plugin] = out.get(plugin, 0) + 1
                if (plugin, kind) in after:
                    try:
                        after[(plugin, kind)](db, conn, host, body, int(received_at or now))
                    except Exception:
                        errlog.trace()
    finally:
        conn.close()
    return out


def problems(conn, now: float | None = None) -> dict:
    out = {}
    for module in (agentdisks, agentfiles, agentscan, agentnetwork):
        try:
            out.update(module.problems(conn, now))
        except Exception:
            errlog.trace()
    return out
