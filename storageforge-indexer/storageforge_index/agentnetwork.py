"""The network plugin's readings, taken from what the receiver stored (agentplugins.take; roadmap section 11.4; docs/agent.md).

    take_traffic(conn, host, body, at)   each interface's counters into traffic_samples (traffic.record), as a scan's reading would be:
                                         kept only while traffic monitoring is on, one row per host, interface and moment
    take_shares(conn, host, body, at)    who is connected to the host's SMB and NFS ports now, kept as the host's newest reading, and
                                         every client address this host has had, with when it was first seen
    view(conn, host)                     the newest reading, labelled as the agent's claim, for the host's agent panel
    problems(conn, now)                  agent-share-client:HOST:PROTO:ADDRESS, a client address never seen on that host before, for a day

The first reading from a host is where counting begins: the clients already on its shares then are not news. Everything here is what
the agent said, never mixed with what a scan read of the shares' configuration.
"""
from __future__ import annotations

import ipaddress
import time

from . import traffic
from .agentwatch import LABEL
from .db import Conn

KEY = 'agent.shares'          # settings key prefix: the newest reading and the clients seen, per host
PROTOCOLS = ('smb', 'nfs')
MOST_CLIENTS = 512            # in one reading
MOST_KNOWN = 2048             # client addresses remembered per host; the oldest first seen go first
NEW_SECS = 86400              # a new client stays a notification for a day
MOST_IFACES = 256


def _count(v) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 1 << 63 else None


def take_traffic(conn: Conn, host: str, body: dict, at: int) -> int:
    rows = []
    for i in (body.get('interfaces') if isinstance(body.get('interfaces'), list) else [])[:MOST_IFACES]:
        c = i.get('counters') if isinstance(i, dict) and isinstance(i.get('counters'), dict) else None
        name = i.get('name') if isinstance(i, dict) else None
        if not c or not isinstance(name, str) or not 0 < len(name) <= 64 or not name.isprintable():
            continue
        got = {k: _count(c.get(src)) for k, src in (('rx_bytes', 'rx_bytes'), ('tx_bytes', 'tx_bytes'), ('rx_drop', 'rx_dropped'),
                                                    ('tx_drop', 'tx_dropped'), ('rx_error', 'rx_errors'), ('tx_error', 'tx_errors'))}
        if None in got.values():
            continue
        rows.append({'iface': name} | got)
    return traffic.record(conn, host, rows, at)


def _client(c) -> dict | None:
    if not isinstance(c, dict) or c.get('protocol') not in PROTOCOLS:
        return None
    try:
        addr = str(ipaddress.ip_address(str(c.get('client') or '')))
    except ValueError:
        return None
    return {'protocol': c['protocol'], 'client': addr, 'connections': _count(c.get('connections')) or 0}


def _saved(conn: Conn, host: str) -> dict:
    from .alerts import get_setting
    got = get_setting(conn, f'{KEY}:{host}')
    return got if isinstance(got, dict) else {}


def take_shares(conn: Conn, host: str, body: dict, at: int) -> int:
    from .alerts import set_setting
    saved = _saved(conn, host)
    if (saved.get('at') or 0) > at:
        return 0
    clients = [c for c in map(_client, (body.get('clients') if isinstance(body.get('clients'), list) else [])[:MOST_CLIENTS]) if c]
    first = 'known' not in saved
    known = dict(saved.get('known') or {})
    for c in clients:
        key = f'{c["protocol"]} {c["client"]}'
        if key not in known:
            # [first seen, whether it was new then]: the clients of the first reading were there before anyone counted
            known[key] = [at, not first]
    if len(known) > MOST_KNOWN:
        known = dict(sorted(known.items(), key=lambda kv: kv[1][0])[-MOST_KNOWN:])
    set_setting(conn, f'{KEY}:{host}', {'at': at, 'clients': clients, 'known': known}, 'agent')
    return 1


def view(conn: Conn, host: str) -> dict | None:
    saved = _saved(conn, host)
    if 'at' not in saved:
        return None
    known = saved.get('known') or {}
    return {'at': saved['at'], 'label': LABEL,
            'clients': [c | {'first_seen': (known.get(f'{c["protocol"]} {c["client"]}') or [None])[0]} for c in saved.get('clients') or []]}


def problems(conn: Conn, now: float | None = None) -> dict:
    now = int(now or time.time())
    out = {}
    for (host,) in conn.all("SELECT host FROM agents WHERE enabled = 1 AND state = 'running'"):
        for key, (first_seen, new) in (_saved(conn, host).get('known') or {}).items():
            if new and now - first_seen < NEW_SECS:
                proto, addr = key.split(' ', 1)
                out[f'agent-share-client:{host}:{proto}:{addr}'] = (
                    'agent-share-client', host, f'A new client on the {proto.upper()} shares of {host}',
                    f'{LABEL}: {addr} connected, an address this host had not had on its shares before', 'info')
    return out
