"""What the web app makes of what agents said (roadmap section 11.2; the receiver that stored it is agentreceiver.py).

Everything here reads the receiver's tables and treats every row as an agent's claim: each reading goes out labelled *reported by
agent*, never mixed with what a scan over SSH measured, and where both say something about the same thing they are compared and a
disagreement is a notification. The receiver cannot act on anything; this module only reads and raises notifications, which reach a
host through a person.

    records(conn, host)     what the host's agent reported, newest first, each labelled as its claim
    peer(conn, host)        the receiver's own count for the host's agent: batches, gaps, repeats, refusals, when it was last heard
    problems(conn)          for the notification center (alerts.problems):
        agent-silent:HOST           an enrolled agent with a tunnel has not been heard from: stopped, wiped, cut off, or hiding
        agent-gap:HOST              batches missing (deleted on the way, or the agent's own count lost) or played again
        security-agent-claim:HOST   the agent says it is on another machine than SSH reads: a lie, or another machine with its key
        agent-manifest:HOST         the agent says it runs another manifest than the controller last gave its host
        agent-refused:HOST          batches refused for their form or for the agent's quota
        security-agent-wiped:HOST   the agent was wiped (roadmap 11.3): a check from outside found something, or it found tampering
                                    in its own container. Its key is revoked. Cannot be ignored; leaves when an admin enrolls an
                                    agent there again or removes it
        agent-unchecked:HOST        the check from outside has not run for an hour: the host could not be reached over SSH
        agent-held:HOST             an agent asked for an action on others, held for a person (agentaction.py)
        agent-ssh-down:HOST         the agent's health plugin says nothing listens on the host's SSH port: the agent still reports while
                                    SSH is down (roadmap 11.2, "either one fails alone")
        log-gap:HOST                numbers missing from the journal lines the agent pushed: lines deleted on the host, or never sent
        agent-md-degraded:HOST:MD   the health plugin says an md array is degraded
        agent-zfs:HOST:POOL         the health plugin says a ZFS pool is not ONLINE, beside what the SSH scan last read of it
        agent-memory:HOST           the health plugin says the host is short of memory: pressure, or little left available
        agent-old-tunnel:HOST       the agent predates the post-quantum tunnel: its last session used the classical one, or handshakes
                                    from its address failed as an old agent's do. A host with SSH access is reached over SSH until
                                    its new image is installed; a monitoring-only host is not heard from at all (critical)
        agent-batch-pq:HOST         the agent's batches are refused for their ML-DSA-87 signature: its key is not pinned yet (an
                                    apply pins it, once the agent is set up again where its storageforge-agentctl predates
                                    ML-DSA-87), or batches came without the pinned key's signature (batch_signatures)
        security-agent-mldsa:HOST   the agent came back with another ML-DSA-87 key than the pinned one: held for an admin to accept

The health plugin's readings are taken (take_health, take_ssh, from agentplugins) into the newest reading per host, health(conn, host),
which is what the host's agent panel shows and what these notifications are made of.

An agent with the heartbeat plugin is silent after BEAT_SILENT_SECS rather than SILENT_SECS, and agentingest wakes the notification
center the moment one goes silent.
"""
from __future__ import annotations

import json
import re
import time

from . import agentaction, agenttunnel
from .db import Conn
from .when import moment

SILENT_SECS = 300            # five beats missed
BEAT_SILENT_SECS = 30        # three beats of the heartbeat plugin missed
HEALTH_FRESH_SECS = 300      # a health reading older than this says nothing about now
HEALTH_KEY = 'agent.health'  # settings key prefix: the newest health reading of each host, as health() returns it
MEMORY_PRESSURE = 20.0       # percent of the last ten seconds some task waited for memory: past this the host is short of it
MEMORY_LEFT = 0.05           # or less than this share of its memory is available
ZFS_BAD = ('FAULTED', 'UNAVAIL', 'SUSPENDED', 'REMOVED')     # a pool that serves nothing; DEGRADED still serves, one fault from this
GAP_SECS = 86400
RECENT_SECS = 86400
LABEL = 'reported by agent'      # the one definition: agentdisks, agentfiles, agentscan and agentmonitor take it from here
PQ_TUNNEL = agenttunnel.PROTOCOL_NAME.decode()     # the one tunnel the receiver speaks; the inventory reads it from here too
OLD_TUNNEL = ('old-tunnel', 'handshake-failed')     # the receiver's events for a handshake that failed before a key was known
NEEDS_PQ = 'needs the post-quantum tunnel: install the new agent image'
# What becomes of a host while the receiver refuses its old agent: SSH covers it, unless it is monitoring only, where the agent is the
# only way the controller hears of it (agentmonitor.py) and nothing falls back
MEANWHILE = {'ssh': 'the host is reached over SSH meanwhile',
             'monitoring': 'monitoring only: nothing is heard from this host until the new agent image is installed (Set up again on its line '
                           'applies it; where its storageforge-agentctl is already this release\'s, saving its Plugins does)'}


def meanwhile(mode: str | None) -> str:
    """What happens to a host meanwhile, by its agent's mode ('ssh' or 'monitoring')."""
    return MEANWHILE['monitoring' if mode == 'monitoring' else 'ssh']


def _loads(text):
    """A JSON column or field: SQLite gives its text, PostgreSQL (JSONB) the decoded value; unreadable text is None."""
    if isinstance(text, (dict, list)):
        return text
    try:
        return json.loads(text) if text else None
    except ValueError:
        return None


def records(conn: Conn, host: str, plugin: str | None = None, limit: int = 100) -> list[dict]:
    q = 'SELECT record_id, plugin, kind, claimed_at, received_at, body_json, counter, seq FROM agent_records WHERE host = :h'
    params = {'h': host, 'n': max(1, min(int(limit), 1000))}
    if plugin:
        q += ' AND plugin = :p'
        params['p'] = plugin
    rows = conn.all(q + ' ORDER BY record_id DESC LIMIT :n', params)
    return [{'id': r[0], 'plugin': r[1], 'kind': r[2], 'claimed_at': r[3], 'received_at': r[4], 'body': _loads(r[5]), 'counter': r[6], 'seq': r[7],
             'source': 'agent', 'label': LABEL} for r in rows]


PEER = ('fingerprint', 'last_counter', 'batches', 'records', 'gaps', 'lost', 'repeats', 'resent', 'malformed', 'over_quota', 'pruned', 'sessions',
        'first_seen', 'last_seen', 'last_address', 'version', 'claims_json')


def peer(conn: Conn, host: str) -> dict | None:
    got = conn.all('SELECT fingerprint, mode FROM agents WHERE host = :h', {'h': host})
    fp, mode = got[0] if got else (None, None)
    if not fp:
        return None
    d = conn.one(f'SELECT {", ".join(PEER)} FROM agent_peers WHERE fingerprint = :f', {'f': fp})
    if not d:
        return {'fingerprint': fp, 'heard': False, 'label': LABEL}
    d['claims'] = _loads(d.pop('claims_json'))
    pq = tunnel_state(conn, d['claims'], d.get('last_address'))
    # the finished sentence for the agent's panel, so that the page says nothing of SSH on a host that has none
    note = f'{NEEDS_PQ}; {meanwhile(mode)}' if pq['needs_pq_tunnel'] else None
    return d | pq | {'pq_tunnel_note': note, 'heard': True, 'label': LABEL}


def tunnel_state(conn: Conn, claims, address: str | None, now: float | None = None) -> dict:
    """Which tunnel a heard agent last used, and whether it predates the post-quantum one: its last session was recorded without the
    tunnel's name, which the receiver records since the change. Beside it, how many handshakes from its last address failed in the
    last day as an old agent's do: the receiver cannot name the key of a handshake that failed, so the address is how the two are put
    together, and it is said, never decided on (several hosts can share an address)."""
    tunnel = claims.get('tunnel') if isinstance(claims, dict) else None
    failed = 0
    if address:
        # the receiver writes the address into the event's detail, "N handshake(s) from ADDRESS ..."
        failed = int(conn.scalar(f"""SELECT sum(count) FROM agent_events WHERE host IS NULL AND kind IN ('{OLD_TUNNEL[0]}', '{OLD_TUNNEL[1]}')
                                     AND at >= :t AND detail LIKE :d""",
                                 {'t': int(now or time.time()) - RECENT_SECS, 'd': f'% from {address} %'}) or 0)
    return {'tunnel': tunnel, 'pq_tunnel': tunnel == PQ_TUNNEL, 'failed_handshakes': failed,
            'needs_pq_tunnel': tunnel != PQ_TUNNEL}


def old_tunnels(conn: Conn, now: float | None = None) -> dict:
    """{host: why} for each enrolled, running agent with a tunnel that predates the post-quantum one (tunnel_state). An agent never
    heard is not in it: nothing says which tunnel it speaks. What the agent list shows on the agent's line and the notification says,
    as a finished sentence: what becomes of the host meanwhile depends on its mode (meanwhile)."""
    return {host: why for host, (why, _mode) in _old_tunnels(conn, now).items()}


def _old_tunnels(conn: Conn, now: float | None = None) -> dict:
    """{host: (why, mode)}: old_tunnels with each agent's mode."""
    out = {}
    for host, claims_json, address, mode in conn.all("""SELECT a.host, p.claims_json, p.last_address, a.mode FROM agents a
                                                        JOIN agent_peers p ON p.fingerprint = a.fingerprint
                                                        WHERE a.enabled = 1 AND a.state = 'running' AND a.fingerprint IS NOT NULL
                                                        AND a.endpoint IS NOT NULL AND p.last_seen IS NOT NULL"""):
        pq = tunnel_state(conn, _loads(claims_json), address, now)
        if pq['needs_pq_tunnel']:
            failed = f', and {pq["failed_handshakes"]} handshake(s) from its address {address} failed in the last day' if pq['failed_handshakes'] else ''
            out[host] = (f'{NEEDS_PQ} (its last session used the classical tunnel{failed}); {meanwhile(mode)}', mode)
    return out


PQ_REFUSED = ('pq-unpinned', 'pq-signature')    # the receiver's events for batches refused for their ML-DSA-87 half (agentreceiver.py)
# What pins it, by the host's storageforge-agentctl (sfagent.old_agentctl): one from before ML-DSA-87 reports no key, and an apply
# does not replace it, so the agent is set up again in place; a newer one reports it in the answer to the next apply
PIN_MLDSA = 'save its Plugins: the apply pins the key the agent made (it makes it on its first start with the new image)'
PIN_MLDSA_OLD = ('its storageforge-agentctl predates ML-DSA-87 and cannot report the key, and saving its Plugins is refused until it is '
                 'replaced: set the agent up again ({how}), which keeps its identity, installs the new storageforge-agentctl and pins the key')


def batch_signatures(conn: Conn, now: float | None = None) -> dict:
    """{host: {'state', 'note', 'mode'}} for each enrolled agent whose batches the receiver does not take with both signatures (its
    identity key's and its ML-DSA-87 key's, sfagent.learn_mldsa):
        unpinned   no ML-DSA-87 key is pinned for it yet, so every batch it sends is refused (with retry) until one is; old_agentctl
                   says whether its storageforge-agentctl predates ML-DSA-87 (set it up again) or not (save its Plugins)
        changed    it came back with another ML-DSA-87 key than the pinned one, held for an admin to accept (sfagent.accept_mldsa)
        refused    its key is pinned, and batches came in the last day without that key's signature
    note is the finished sentence the agent's line, the notification and the inventory show; tunnel, whether it has a receiver to send
    batches to (a notification is raised only then). An agent that is fine is not in it."""
    now = int(now or time.time())
    out = {}
    try:
        rows = conn.all("""SELECT host, mldsa_key, mldsa_pending, mode, endpoint FROM agents WHERE enabled = 1 AND fingerprint IS NOT NULL
                           AND public_key IS NOT NULL AND state IN ('running', 'stopped')""")
    except Exception:             # before migration 086
        return out
    fp = _mldsa_fp
    from . import sfagent
    for host, pinned, pending, mode, endpoint in rows:
        e = events(conn, host, now - RECENT_SECS, PQ_REFUSED)
        if not pinned:
            refused = f' ({e.get("pq-unpinned", 0)} refused in the last day)' if e.get('pq-unpinned') else ''
            cost = ('this host is monitoring only, so nothing is heard from it meanwhile' if mode == 'monitoring'
                    else 'what it reports waits on the host meanwhile, and SSH scans go on')
            old = sfagent.old_agentctl(conn, host)
            pin = PIN_MLDSA_OLD.format(how=sfagent.SETUP_AGAIN_HOW.format(host=host)) if old else PIN_MLDSA
            out[host] = {'state': 'unpinned', 'mode': mode, 'tunnel': bool(endpoint), 'old_agentctl': old,
                         'note': f'its ML-DSA-87 key is not pinned yet, so the receiver refuses its batches{refused}: {pin}; {cost}'}
        elif pending:
            out[host] = {'state': 'changed', 'mode': mode, 'tunnel': bool(endpoint),
                         'note': f'it came back with another ML-DSA-87 key ({fp(pending)}) than the pinned one ({fp(pinned)}): batches signed with '
                                 'it are refused until an admin accepts it, which only someone who knows why the agent\'s key changed should do'}
        elif e.get('pq-signature'):
            out[host] = {'state': 'refused', 'mode': mode, 'tunnel': bool(endpoint),
                         'note': f'{e["pq-signature"]} batch(es) refused in the last day without its pinned ML-DSA-87 key\'s signature: '
                                 'something else holds its identity key, or the agent on the host is not the one enrolled'}
    return out


def _mldsa_fp(b64: str | None) -> str:
    """The fingerprint of an ML-DSA-87 key pinned as base64, as the vault shows every key's."""
    import base64
    from . import pqsign
    try:
        return pqsign.fingerprint(base64.b64decode(b64 or '', validate=True))
    except ValueError:
        return 'not a key'


def events(conn: Conn, host: str, since: int, kinds: tuple) -> dict:
    marks = ', '.join(f':k{i}' for i in range(len(kinds)))
    rows = conn.all(f'SELECT kind, sum(count) FROM agent_events WHERE host = :h AND at >= :t AND kind IN ({marks}) GROUP BY kind',
                    {'h': host, 't': since, **{f'k{i}': k for i, k in enumerate(kinds)}})
    return {k: int(n or 0) for k, n in rows}


def plugins_by_host(conn: Conn, host: str | None = None) -> dict:
    """{host: the plugins its delivered manifest names, in the manifest's order}, for every host with a manifest or for one. A manifest
    that is not JSON, or not the object with a list of plugins that a manifest is, names none: one host's bad row costs no other host
    its alerts."""
    out = {}
    rows = conn.all('SELECT host, manifest FROM agent_deliveries') if host is None else conn.all('SELECT host, manifest FROM agent_deliveries WHERE host = :h', {'h': host})
    for h, manifest in rows:
        m = _loads(manifest)
        plugins = m.get('plugins') if isinstance(m, dict) else None
        out[h] = [str(e.get('name')) for e in plugins if isinstance(e, dict)] if isinstance(plugins, list) else []
    return out


def _with_plugin(conn: Conn, name: str) -> set:
    """The hosts whose delivered manifest names the plugin."""
    return {host for host, names in plugins_by_host(conn).items() if name in names}


def silent_beats(conn: Conn, now: float | None = None) -> list[str]:
    """Running agents with the heartbeat plugin that were heard from once and not for BEAT_SILENT_SECS."""
    now = int(now or time.time())
    beating = _with_plugin(conn, 'heartbeat')
    rows = conn.all("""SELECT a.host, p.last_seen FROM agents a JOIN agent_peers p ON p.fingerprint = a.fingerprint
                       WHERE a.enabled = 1 AND a.state = 'running' AND a.endpoint IS NOT NULL""")
    return sorted(host for host, last_seen in rows if host in beating and last_seen and now - last_seen > BEAT_SILENT_SECS)


def _num(v, lo=0.0, hi=1e18):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and lo <= v <= hi else None


def _word(v, n=64):
    return str(v)[:n] if isinstance(v, (str, int)) and not isinstance(v, bool) else ''


def _ssh_reading(v) -> dict | None:
    if not isinstance(v, dict) or not isinstance(v.get('listening'), list):
        return None
    return {'process': v.get('process') is True, 'listening': sorted({p for p in v['listening'][:256] if isinstance(p, int) and 0 < p < 65536}),
            'read': v.get('read') is not False}


def _health_reading(body: dict) -> dict:
    """The health plugin's reading in the shapes plugin-health.rs sends, each field checked; what is not its shape is left out."""
    load = body.get('load')
    mem = body.get('memory') if isinstance(body.get('memory'), dict) else {}
    pressure = body.get('pressure') if isinstance(body.get('pressure'), dict) else {}
    lists = {k: body.get(k)[:256] if isinstance(body.get(k), list) else [] for k in ('md', 'zfs', 'btrfs', 'disks')}
    return {
        'load': [_num(x) for x in load] if isinstance(load, list) and len(load) == 3 and all(_num(x) is not None for x in load) else None,
        'memory': {k: _num(mem.get(k)) for k in ('MemTotal', 'MemAvailable', 'SwapTotal', 'SwapFree') if _num(mem.get(k)) is not None},
        'pressure': {k: _num(pressure.get(k), 0, 100) for k in ('cpu', 'memory', 'io')},
        'md': [{'name': _word(m.get('name')), 'state': _word(m.get('state')), 'level': _word(m.get('level')), 'degraded': m.get('degraded') is True,
                'action': _word(m.get('action')) or None, 'progress_pct': _num(m.get('progress_pct'), 0, 100)}
               for m in lists['md'] if isinstance(m, dict) and m.get('name')],
        'zfs': [{'pool': _word(z.get('pool'), 256), 'state': _word(z.get('state')).upper()} for z in lists['zfs'] if isinstance(z, dict) and z.get('pool')],
        'btrfs': [{'uuid': _word(b.get('uuid')), 'label': _word(b.get('label'), 256), 'allocated': _num(b.get('allocated')), 'used': _num(b.get('used'))}
                  for b in lists['btrfs'] if isinstance(b, dict)],
        'disks': [{'name': _word(d.get('name')), 'reads': _num(d.get('reads')), 'writes': _num(d.get('writes')),
                   'read_ms_per_io': _num(d.get('read_ms_per_io')), 'write_ms_per_io': _num(d.get('write_ms_per_io')),
                   'busy_pct': _num(d.get('busy_pct'), 0, 1000)} for d in lists['disks'] if isinstance(d, dict)],
        'uptime': _num(body.get('uptime')),
        'cpu_busy_pct': _num(body.get('cpu_busy_pct'), 0, 100),
    }


def _health_saved(conn: Conn, host: str) -> dict:
    from .alerts import get_setting
    got = get_setting(conn, f'{HEALTH_KEY}:{host}')
    return got if isinstance(got, dict) else {}


def _health_save(conn: Conn, host: str, value: dict):
    from .alerts import set_setting
    set_setting(conn, f'{HEALTH_KEY}:{host}', value, 'agent')


def take_health(conn: Conn, host: str, body: dict, at: int) -> int:
    """A health reading: kept as the host's newest, with the SSH part it carries. An older reading than the one kept is not taken."""
    saved = _health_saved(conn, host)
    if (saved.get('at') or 0) > at:
        return 0
    ssh = _ssh_reading(body.get('ssh'))
    _health_save(conn, host, saved | {'at': at, 'reading': _health_reading(body), **({'ssh': ssh, 'ssh_at': at} if ssh else {})})
    return 1


def take_ssh(conn: Conn, host: str, body: dict, at: int) -> int:
    """The SSH part alone, which the plugin sends between health readings when it changed."""
    saved = _health_saved(conn, host)
    ssh = _ssh_reading(body)
    if not ssh or (saved.get('ssh_at') or 0) > at:
        return 0
    _health_save(conn, host, saved | {'ssh': ssh, 'ssh_at': at})
    return 1


def _ssh_pools(conn: Conn, host: str) -> dict:
    """{pool: state} as the SSH scan's zpool status last read them."""
    inv = _loads(conn.scalar('SELECT inventory_json FROM hosts WHERE hostname = :h', {'h': host}) or '') or {}
    text = inv.get('zpool_status') if isinstance(inv, dict) else None
    return dict(re.findall(r'pool:\s*(\S+)\s*\n\s*state:\s*(\S+)', text)) if isinstance(text, str) else {}


def health_problems(conn: Conn, host: str, now: float | None = None) -> dict:
    """What the host's newest health reading says is wrong, if it is fresh: {key: (kind, host, title, text, level)}."""
    now = int(now or time.time())
    saved = _health_saved(conn, host)
    r = saved.get('reading') or {}
    if not r or now - (saved.get('at') or 0) > HEALTH_FRESH_SECS:
        return {}
    out = {}
    for m in r.get('md') or []:
        if m.get('degraded'):
            doing = f'; {m["action"]} at {m["progress_pct"]}%' if m.get('action') and m.get('progress_pct') is not None else ''
            out[f'agent-md-degraded:{host}:{m["name"]}'] = ('agent-md-degraded', host, f'md array {m["name"]} on {host} is degraded',
                                                             f'{LABEL}: {m["level"] or "an array"} running with a member missing{doing}. '
                                                             'The SSH scan does not read md state: look on the host (cat /proc/mdstat)', 'crit')
    ssh_pools = _ssh_pools(conn, host)
    for z in r.get('zfs') or []:
        if z.get('state') and z['state'] != 'ONLINE':
            theirs = ssh_pools.get(z['pool'])
            said = (f'the SSH scan last read it {theirs} too' if theirs == z['state'] else
                    f'the SSH scan last read it {theirs}: the two disagree' if theirs else 'the SSH scan has no reading of it')
            out[f'agent-zfs:{host}:{z["pool"]}'] = ('agent-zfs', host, f'ZFS pool {z["pool"]} on {host} is {z["state"]}',
                                                    f'{LABEL}: {z["state"]}; {said}', 'crit' if z['state'] in ZFS_BAD else 'warn')
    mem, waited = r.get('memory') or {}, (r.get('pressure') or {}).get('memory')
    total, avail = mem.get('MemTotal'), mem.get('MemAvailable')
    short = total and avail is not None and avail < total * MEMORY_LEFT
    if short or (waited is not None and waited >= MEMORY_PRESSURE):
        bits = ([f'{avail * 100 / total:.1f}% of its memory available'] if total and avail is not None else []) + \
               ([f'tasks waited for memory {waited}% of the last ten seconds'] if waited is not None else [])
        out[f'agent-memory:{host}'] = ('agent-memory', host, f'{host} is short of memory', f'{LABEL}: {", ".join(bits)}', 'warn')
    return out


def health(conn: Conn, host: str, now: float | None = None) -> dict | None:
    """The host's newest health reading, labelled as the agent's claim, with what is wrong in it; None when it sent none."""
    saved = _health_saved(conn, host)
    if not saved.get('reading') and not saved.get('ssh'):
        return None
    found = health_problems(conn, host, now)
    return {'at': saved.get('at'), 'reading': saved.get('reading'), 'ssh': saved.get('ssh'), 'ssh_at': saved.get('ssh_at'), 'label': LABEL,
            'problems': [f'{title}: {text}' for _k, _h, title, text, _l in found.values()]}


def ssh_said(conn: Conn, host: str, now: float | None = None) -> dict | None:
    """What the host's agent last said of SSH, from its health plugin, if it said it recently: {'process', 'listening', 'read'}. A reading
    still waiting in agent_records, or the one take_health and take_ssh kept, whichever came last."""
    now = int(now or time.time())
    rows = conn.all("""SELECT kind, body_json, received_at FROM agent_records
                       WHERE host = :h AND plugin = 'health' AND kind IN ('health', 'ssh') AND received_at >= :t
                       ORDER BY record_id DESC LIMIT 1""", {'h': host, 't': now - HEALTH_FRESH_SECS})
    saved = _health_saved(conn, host)
    kept_at = saved.get('ssh_at') or 0
    if rows and (rows[0][2] or 0) >= kept_at:
        body = _loads(rows[0][1]) or {}
        said = body.get('ssh') if rows[0][0] == 'health' else body
        return said if isinstance(said, dict) and isinstance(said.get('listening'), list) else None
    if saved.get('ssh') and now - kept_at <= HEALTH_FRESH_SECS:
        return saved['ssh']
    return None


def problems(conn: Conn, now: float | None = None) -> dict:
    now = int(now or time.time())
    out = agentaction.problems(conn, now)
    from . import agentplugins
    out.update(agentplugins.problems(conn, now))     # the disks, files, scan and sentinel plugins
    for host in silent_beats(conn, now):
        out[f'agent-silent:{host}'] = ('agent-silent', host, f'The agent on {host} went silent',
                                       f'its heartbeat stopped more than {BEAT_SILENT_SECS} seconds ago: stopped, wiped, cut off, or hiding what it sees. Scans over SSH go on', 'warn')
    for host, port in conn.all("""SELECT a.host, h.ssh_port FROM agents a LEFT JOIN hosts h ON h.hostname = a.host
                                  WHERE a.enabled = 1 AND a.state = 'running' AND a.fingerprint IS NOT NULL"""):
        said = ssh_said(conn, host, now)
        port = int(port or 22)
        if said and said.get('read') is not False and port not in said['listening']:
            why = f'nothing listens on port {port}' + ('' if said.get('process') else ', and no sshd process runs')
            out[f'agent-ssh-down:{host}'] = ('agent-ssh-down', host, f'The agent on {host} says SSH is down',
                                             f'{LABEL}: {why}. Scans, deploys and the console go over SSH and will fail until it is back; the agent goes on reporting', 'warn')
        out.update(health_problems(conn, host, now))
    for host, gaps, gap_at in conn.all('SELECT host, seq_gaps, seq_gap_at FROM host_log_status WHERE seq_gap_at >= :t', {'t': now - GAP_SECS}):
        out[f'log-gap:{host}'] = ('log-gap', host, f'Lines are missing from the journal of {host}',
                                  f'{int(gaps or 0)} numbered line(s) of the journal its agent pushed never came, the last on '
                                  f'{moment(gap_at)}: deleted on the host, or lost on the way', 'warn')
    from .agentguard import UNCHECKED_SECS
    for host, detail, wiped_at in conn.all("SELECT host, detail, wiped_at FROM agents WHERE enabled = 1 AND state = 'wiped'"):
        when = moment(wiped_at) if wiped_at else 'at some point'
        out[f'security-agent-wiped:{host}'] = ('security-agent-wiped', host, f'The agent on {host} was wiped',
                                               f'{when}: {str(detail or "")[:600]}. Its key is revoked and its container stopped. Scans over SSH go on; '
                                               'look at the host, then enroll an agent again (an admin) or remove it', 'crit')
    for host, checked_at, check_json, enrolled_at in conn.all("""SELECT host, checked_at, check_json, enrolled_at FROM agents
                                                                 WHERE enabled = 1 AND state = 'running' AND fingerprint IS NOT NULL"""):
        last = _loads(check_json) or {}
        if checked_at is None:
            continue
        # One check that could not run is not news: it is when the last one that did run, or the enrolment, is older than UNCHECKED_SECS,
        # or when nothing has tried at all for that long.
        last_ok = last.get('last_ok') or (checked_at if last.get('ok') else None)
        failing = not last.get('ok') and now - (last_ok or enrolled_at or now) > UNCHECKED_SECS
        if failing or now - checked_at > UNCHECKED_SECS:
            said = f'the last try said: {str(last.get("error") or "")[:300]}' if not last.get('ok') else f'no check has run since {moment(checked_at)}'
            out[f'agent-unchecked:{host}'] = ('agent-unchecked', host, f'The agent on {host} could not be checked from outside', said, 'warn')
    for host, (why, mode) in _old_tunnels(conn, now).items():
        if mode == 'monitoring':
            # the agent is the only way this controller hears of the host: refused, it is not monitored at all
            out[f'agent-old-tunnel:{host}'] = ('agent-old-tunnel', host, f'{host} is not monitored: its agent needs the post-quantum tunnel',
                                               f'{why}. The image needs the release key\'s signature first; until it is installed the receiver '
                                               'refuses the agent, and this host has no SSH scan or deploy access to fall back on', 'crit')
        else:
            out[f'agent-old-tunnel:{host}'] = ('agent-old-tunnel', host, f'The agent on {host} needs the post-quantum tunnel',
                                               f'{why}. The image needs the release key\'s signature first; until it is installed the receiver '
                                               'refuses the agent, and scans, deploys and the console go over SSH', 'warn')
    for host, b in batch_signatures(conn, now).items():
        if not b['tunnel']:
            continue                  # no receiver, no batches: the agent's line and the inventory still say it
        if b['state'] == 'changed':
            out[f'security-agent-mldsa:{host}'] = ('security-agent-mldsa', host, f'The agent on {host} came back with another ML-DSA-87 key',
                                                   f'{b["note"]}. Its batches are refused meanwhile', 'warn')
        else:
            crit = b['state'] == 'unpinned' and b['mode'] == 'monitoring'
            out[f'agent-batch-pq:{host}'] = ('agent-batch-pq', host, f'Batches from the agent on {host} are refused for their post-quantum signature',
                                             b['note'], 'crit' if crit else 'warn')
    rows = conn.all("""SELECT a.host, a.fingerprint, a.manifest_sha, a.updated_at, a.endpoint, h.machine_id, p.last_seen, p.claims_json
                       FROM agents a LEFT JOIN hosts h ON h.hostname = a.host LEFT JOIN agent_peers p ON p.fingerprint = a.fingerprint
                       WHERE a.enabled = 1 AND a.state = 'running' AND a.fingerprint IS NOT NULL""")
    for host, fp, manifest_sha, updated_at, endpoint, machine, last_seen, claims_json in rows:
        if endpoint and f'agent-silent:{host}' not in out:
            if last_seen is None and now - (updated_at or now) > SILENT_SECS:
                out[f'agent-silent:{host}'] = ('agent-silent', host, f'The agent on {host} has not reported', 'it has a tunnel and has not opened a session since it was set up', 'warn')
            elif last_seen is not None and now - last_seen > SILENT_SECS:
                out[f'agent-silent:{host}'] = ('agent-silent', host, f'The agent on {host} went silent',
                                               f'last heard {moment(last_seen)}: stopped, wiped, cut off, or hiding what it sees. Scans over SSH go on', 'warn')
        e = events(conn, host, now - RECENT_SECS, ('gap', 'repeat', 'malformed', 'over-quota', 'lost'))
        if e.get('gap') or e.get('repeat'):
            out[f'agent-gap:{host}'] = ('agent-gap', host, f'Batches from the agent on {host} are missing or came again',
                                        f'in the last day: {e.get("gap", 0)} missing, {e.get("repeat", 0)} played again with other bytes', 'warn')
        if e.get('malformed') or e.get('over-quota'):
            out[f'agent-refused:{host}'] = ('agent-refused', host, f'Batches from the agent on {host} were refused',
                                            f'in the last day: {e.get("malformed", 0)} malformed, {e.get("over-quota", 0)} over its quota', 'info')
        said = (_loads(claims_json) or {}) if claims_json else {}
        claimed_machine = ((said.get('claims') or {}) if isinstance(said.get('claims'), dict) else {}).get('machine')
        if claimed_machine and machine and claimed_machine != machine:
            out[f'security-agent-claim:{host}'] = ('security-agent-claim', host, f'The agent on {host} says it is on another machine',
                                                   'its machine id is not the one SSH reads on this host: the agent is lying, or its key is on another machine', 'warn')
        claimed_manifest = (said.get('manifest') or {}).get('sha256') if isinstance(said.get('manifest'), dict) else None
        if claimed_manifest and manifest_sha and claimed_manifest != manifest_sha:
            out[f'agent-manifest:{host}'] = ('agent-manifest', host, f'The agent on {host} says it runs another manifest',
                                             'not the one the controller last gave this host: an old one is in force there, or the agent is lying', 'warn')
    return out
