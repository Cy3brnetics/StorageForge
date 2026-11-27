"""The store of host readings: the newest of each kind for each host, in security_measurements.

The kinds are 'host' (the security measurement), 'entropy' (its file sample), 'infra' (the infrastructure reading, from a host or
a network device), 'device' (a network device's own facts) and 'packages' (the security tools a host has). Each write replaces
that host's reading of that kind. Reads match the host name in any case, as the security measurement always has.
"""
from __future__ import annotations

import json
import time

from .db import Conn, loads

STALE_AFTER = 24 * 3600             # a measurement older than this says nothing about now


def save(conn: Conn, host: str, kind: str, at: int, via: str, data: dict):
    conn.execute('DELETE FROM security_measurements WHERE host = :h AND kind = :k', {'h': host, 'k': kind})
    conn.execute('INSERT INTO security_measurements (host, kind, measured_at, via, data_json) VALUES (:h, :k, :t, :v, :d)',
                 {'h': host, 'k': kind, 't': at, 'v': via, 'd': json.dumps(data)})


def _row(conn: Conn, host: str, kind: str):
    rows = conn.all("""SELECT measured_at, via, data_json FROM security_measurements WHERE lower(host) = lower(:h) AND kind = :k
                       ORDER BY measured_at DESC LIMIT 1""", {'h': host, 'k': kind})
    return rows[0] if rows else None


def get(conn: Conn, host: str, kind: str = 'host') -> dict | None:
    """The reading with when and how it was taken, and whether it is too old to say anything about now. None when there is none."""
    row = _row(conn, host, kind)
    if row is None:
        return None
    return {**(loads(row[2]) or {}), 'measured_at': row[0], 'via': row[1], 'stale': time.time() - row[0] > STALE_AFTER}


def data(conn: Conn, host: str, kind: str) -> dict | None:
    """What the reading holds and nothing else (no measured_at, via or stale). None when there is none."""
    row = _row(conn, host, kind)
    return None if row is None else loads(row[2])


def last_at(conn: Conn, host: str, kind: str) -> int | None:
    """When the host's reading of this kind was taken, for a tick deciding whether it is due. None when there is none."""
    return conn.scalar('SELECT MAX(measured_at) FROM security_measurements WHERE lower(host) = lower(:h) AND kind = :k', {'h': host, 'k': kind})
