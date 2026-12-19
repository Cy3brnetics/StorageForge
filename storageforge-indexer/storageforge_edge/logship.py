"""A node's logs and status, shipped to the edge controller (the SF Edge design, "Logging and monitoring"): over the same TLS
connection and the same signed requests as its bundles (node.py, POST /api/v1/logs), bounded and rate-limited at both ends.

What an exit ships, read from its own log files from where it stopped last time:

    access   access.json: one line per request, each field checked and cut to length here again (no query string ever: the path is
             cut at "?" even though nginx already logs it without; no cookie, no Authorization header, no body: nginx never writes
             them)
    stream   stream.json: one line per TCP or UDP connection
    waf      modsec_audit.json: the WAF's matches as the exit keeps them (exit.audit_entry: rule ids and messages, never what a rule
             matched)
    dns      dns.json: the remote devices' encrypted DNS (exitdoh.py), counts per device, and each name asked only where the exit's
             log_names is on

and, with every batch, its status: the firewall's counters, the addresses its firewall dropped (drops.py), CrowdSec's bans, its
certificates' end dates and the WireGuard handshakes of its peers. A site connector ships its status only: it has no access log.

**Bounded.** At most MAX_LINES lines and MAX_BYTES of them in one batch; a longer line is skipped and counted; a file more than
MAX_BEHIND behind (the controller was away for long, or something floods it) is skipped ahead to its last MAX_BEHIND, and the bytes
left out are counted. The logs themselves stay on the node for their 14 days (rule 16): the controller counts what it is sent.

**Counted once.** A batch is kept on disk with the place in each file it reads up to, and sent again, the same, until the controller
takes it; only then do the places move on. Each batch has the next number (seq), and the controller takes a number once.

**Rate-limited.** One batch every `every` seconds at most (STORAGEFORGE_EDGE_SHIP_EVERY, 30 by default), and the controller refuses
a node that sends more often than it allows (controller.SHIP_GAP).
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import time
from pathlib import Path

KINDS = (('waf', 'modsec_audit.json'), ('access', 'access.json'), ('stream', 'stream.json'), ('worker', 'worker.json'), ('dns', 'dns.json'))
MAX_LINES = 2000
MAX_BYTES = 256 * 1024
MAX_LINE = 8192
MAX_BEHIND = 32 * 1024 * 1024
MAX_RULES = 20
EVERY = 30


def _s(v, n: int) -> str:
    s = '' if v is None else str(v)
    return ''.join(ch for ch in s if ch.isprintable())[:n]


def _i(v) -> int:
    try:
        return max(0, int(v))
    except (TypeError, ValueError):
        return 0


def _addr(v) -> str | None:
    try:
        return str(ipaddress.ip_address(str(v)))
    except ValueError:
        return None


def _path(v) -> str:
    return _s(str(v or '').split('?', 1)[0], 512)


def _asn(v) -> int | None:
    try:
        n = int(v)
        return n if 0 < n < 2 ** 32 else None
    except (TypeError, ValueError):
        return None


def clean(kind: str, obj) -> dict | None:
    """One log line as it is shipped: only the fields the controller counts, each checked and cut to length; None when it is not one."""
    if not isinstance(obj, dict):
        return None
    if kind == 'worker':
        # what a worker wrote to its console, or its uncaught exception (exitworkers.gather_logs): no client, no body
        return {'time': _s(obj.get('time'), 40), 'at': _i(obj.get('at')), 'resource': _s(obj.get('resource'), 63),
                'level': _s(obj.get('level'), 10), 'msg': _s(obj.get('msg'), 2048)}
    if kind == 'dns':
        # the remote devices' encrypted DNS (exitdoh.py): counts per device; a name only where the exit's log_names is on. Never a
        # token or an address
        if obj.get('kind') == 'counts':
            return {'kind': 'counts', 'time': _s(obj.get('time'), 40), 'at': _i(obj.get('at')), 'device': _s(obj.get('device'), 63),
                    **{k: _i(obj.get(k)) for k in ('queries', 'nxdomain', 'refused', 'servfail')}}
        if obj.get('kind') == 'name':
            return {'kind': 'name', 'time': _s(obj.get('time'), 40), 'at': _i(obj.get('at')), 'device': _s(obj.get('device'), 63),
                    'name': _s(obj.get('name'), 253), 'type': _s(obj.get('type'), 10), 'rcode': _s(obj.get('rcode'), 10)}
        return None
    client = _addr(obj.get('client'))
    if client is None:
        return None
    if kind == 'waf':
        rules = []
        for r in (obj.get('rules') or [])[:MAX_RULES]:
            if isinstance(r, dict) and re.fullmatch(r'[0-9]{1,7}', str(r.get('ruleId') or '')):
                rules.append({'id': str(r['ruleId']), 'message': _s(r.get('message'), 300), 'severity': _s(r.get('severity'), 12)})
        return {'time': _s(obj.get('time'), 40), 'client': client, 'blocked': bool(obj.get('blocked')), 'method': _s(obj.get('method'), 16),
                'host': _s(obj.get('host'), 253).lower(), 'path': _path(obj.get('path')), 'status': _i(obj.get('status')), 'rules': rules,
                'request_id': _s(obj.get('id'), 40)}
    out = {'time': _s(obj.get('time'), 40), 'resource': _s(obj.get('resource'), 63), 'client': client, 'status': _i(obj.get('status')),
           'bytes_in': _i(obj.get('bytes_in')), 'bytes_out': _i(obj.get('bytes_out')), 'country': _s(obj.get('country'), 3).upper(),
           'asn': _asn(obj.get('asn')), 'asn_org': _s(obj.get('asn_org'), 120), 'verdict': _s(obj.get('verdict'), 10),
           'rule_key': _s(obj.get('rule_key'), 20)}
    if kind == 'access':
        out.update({'method': _s(obj.get('method'), 16), 'host': _s(obj.get('host'), 253).lower(), 'path': _path(obj.get('path')),
                    'rule': _s(obj.get('rule'), 10), 'group': _s(obj.get('group'), 40), 'user': _s(obj.get('user'), 128),
                    'request_id': _s(obj.get('request_id'), 40)})
    else:
        out['protocol'] = _s(obj.get('protocol'), 4)
    return out


# ── reading a log from where it stopped ─────────────────────────────
def _rotated(folder: Path, name: str, ino: int) -> Path | None:
    """The rotated copy (name.YYYY-MM-DD) of a log that had this inode, when the exit moved it aside since the last batch."""
    for p in sorted(folder.glob(f'{name}.*')):
        try:
            if p.stat().st_ino == ino:
                return p
        except OSError:
            continue
    return None


def read_from(folder: Path, name: str, cursor: dict | None, budget: int, max_bytes: int) -> tuple[list[bytes], dict, int]:
    """(whole lines, the cursor after them, bytes skipped) of folder/name from cursor ({ino, off}), at most budget lines and max_bytes
    bytes. A file rotated since then is finished first; one that shrank is read from its start again."""
    path = folder / name
    cur = dict(cursor or {})
    try:
        st = path.stat()
    except OSError:
        return [], cur, 0
    lines, skipped = [], 0
    if cur.get('ino') not in (None, st.st_ino):
        old = _rotated(folder, name, cur['ino'])
        if old is not None:
            got, pos, sk, at_end = _read_one(old, cur.get('off', 0), budget, max_bytes)
            if not at_end:                      # not finished yet: the rest next time
                return got, {'ino': cur['ino'], 'off': pos}, sk
            lines, skipped = got, sk
            budget -= len(got)
            max_bytes -= sum(len(x) for x in got)
        cur = {'ino': st.st_ino, 'off': 0}
    off = cur.get('off', 0) if cur.get('ino') == st.st_ino else 0
    if st.st_size < off:
        off = 0
    got, pos, sk, _ = _read_one(path, off, budget, max_bytes)
    return lines + got, {'ino': st.st_ino, 'off': pos}, skipped + sk


def _read_one(path: Path, off: int, budget: int, max_bytes: int) -> tuple[list[bytes], int, int, bool]:
    """(lines, the offset to go on from, bytes skipped, whether the file was read to its end). A line too long is skipped whole; a
    line still being written (no newline yet) waits for the next time."""
    lines, skipped = [], 0
    try:
        f = open(path, 'rb')
    except OSError:
        return [], off, 0, True
    with f:
        size = os.fstat(f.fileno()).st_size
        if size - off > MAX_BEHIND:
            f.seek(size - MAX_BEHIND)
            f.readline()                        # on to the start of the next whole line
            skipped += f.tell() - off
            off = f.tell()
        f.seek(off)
        pos = off
        while budget > 0:
            line = f.readline(MAX_LINE + 1)
            if not line:
                return lines, pos, skipped, True
            if not line.endswith(b'\n'):
                if len(line) <= MAX_LINE:
                    return lines, pos, skipped, False        # still being written
                rest = f.readline()
                if not rest.endswith(b'\n'):
                    return lines, pos, skipped, False
                skipped += len(line) + len(rest)             # too long: left out whole, and counted
                pos += len(line) + len(rest)
                continue
            if len(line) > max_bytes:
                return lines, pos, skipped, False
            lines.append(line)
            pos += len(line)
            budget -= 1
            max_bytes -= len(line)
        return lines, pos, skipped, False


def _release() -> str:
    from storageforge_index import __version__
    return __version__


# ── the shipper ─────────────────────────────────────────────────────
class Shipper:
    """One node's shipping: its place in each log and the batch waiting to be taken, in <state>/ship.json."""

    def __init__(self, state: Path, logs: Path | None, status=None, every: float | None = None):
        self.file = Path(state) / 'ship.json'
        self.logs = Path(logs) if logs else None
        self.status = status or (lambda: {})
        self.every = float(every if every is not None else os.environ.get('STORAGEFORGE_EDGE_SHIP_EVERY') or EVERY)
        self.last_try = 0.0

    def _load(self) -> dict:
        try:
            data = json.loads(self.file.read_text())
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self, data: dict) -> None:
        tmp = self.file.with_name(f'.{self.file.name}.new')
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as f:
            json.dump(data, f, sort_keys=True)
        os.replace(tmp, self.file)

    def collect(self, data: dict) -> tuple[dict, dict]:
        """(the next batch's lines and counts, the cursors after them)."""
        cursors = dict(data.get('cursors') or {})
        out, skipped = {}, {}
        budget, room = MAX_LINES, MAX_BYTES
        for kind, name in KINDS if self.logs else ():
            raw, cur, sk = read_from(self.logs, name, cursors.get(kind), budget, room)
            cursors[kind] = cur
            rows, bad = [], 0
            for line in raw:
                budget -= 1
                room -= len(line)
                try:
                    row = clean(kind, json.loads(line))
                except ValueError:
                    row = None
                if row is None:
                    bad += 1
                else:
                    rows.append(row)
            if rows:
                out[kind] = rows
            if sk or bad:
                skipped[kind] = {'bytes': sk, 'lines': bad}
        return {'lines': out, 'skipped': skipped}, cursors

    def once(self, node, transport, now: float | None = None, force: bool = False) -> dict | None:
        """Sends the batch waiting, or makes the next and sends it, when it is time. None when it is not time yet."""
        now = now if now is not None else time.time()
        if not force and now - self.last_try < self.every:
            return None
        self.last_try = now
        data = self._load()
        pending = data.get('pending')
        if not pending:
            body, cursors = self.collect(data)
            try:
                status = self.status()
            except Exception as exc:                 # noqa: BLE001 - a status that cannot be read is said, not fatal
                status = {'error': str(exc)[:200]}
            # the release this node runs: the controller's page and its node-behind alert compare it with its own (monitor.py)
            status = {**status, 'release': _release()}
            pending = {'batch': {'seq': int(data.get('seq') or 0) + 1, 'at': int(now), **body, 'status': status}, 'cursors': cursors}
            data['pending'] = pending
            self._save(data)
        code, answer = node.ship(transport, pending['batch'], int(now))
        if code == 200:
            data.update({'seq': pending['batch']['seq'], 'cursors': pending['cursors'], 'pending': None, 'last_sent': int(now)})
            self._save(data)
            return {'ok': True, 'seq': pending['batch']['seq'], 'lines': sum(len(v) for v in pending['batch']['lines'].values()),
                    'duplicate': bool(answer.get('duplicate'))}
        if code == 409 and answer.get('expected') is not None:
            # the controller has another number for this node (it was enrolled again): start from its number, same lines
            pending['batch']['seq'] = int(answer['expected'])
            data['seq'] = int(answer['expected']) - 1
            self._save(data)
        return {'ok': False, 'status': code, 'error': str(answer.get('error') or '')[:200]}
