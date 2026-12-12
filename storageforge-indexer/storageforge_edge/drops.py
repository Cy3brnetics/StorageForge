"""Who a firewall dropped, kept by nftables itself (the SF Edge design, "Logging and monitoring": "every packet ... drops is logged
and counted"). The exit's and the site connector's tables log their drops at a limited rate, but the kernel's log is the host's,
which a container cannot read. So each table also keeps the addresses it dropped in two dynamic sets per direction, each element
with its own counter, for a day and at most SIZE of them: the source of what came in, the destination of what tried to go out. The
node reads them with `nft -j list set` and ships the busiest with its status (logship.py); nothing else reads them.

Stock nftables only: `update @set { ip saddr counter }` adds the address or counts it again. A full set makes the update not match,
and the drop that follows it still drops: the sets only ever lose detail, never a drop.
"""
from __future__ import annotations

import json
import subprocess

SIZE = 1024
TIMEOUT = '1d'
SETS = {('in', 4): 'drop_in_v4', ('in', 6): 'drop_in_v6', ('out', 4): 'drop_out_v4', ('out', 6): 'drop_out_v6'}


def set_lines(directions=('in', 'out')) -> list[str]:
    """The set declarations, one line each, for the table's body."""
    out = []
    for d in directions:
        for fam in (4, 6):
            out.append(f'\tset {SETS[(d, fam)]} {{ type ipv{fam}_addr; size {SIZE}; flags dynamic,timeout; timeout {TIMEOUT}; '
                       f'comment "{"sources dropped coming in" if d == "in" else "destinations dropped going out"}"; }}')
    return out


def update_lines(direction: str, cond: str = '') -> list[str]:
    """The two rules that note an address, put right before a chain's drop. cond: what limits them (oifname "sfe-..." on the exit's
    output chain), with a space after it."""
    field = 'saddr' if direction == 'in' else 'daddr'
    return [f'\t\t{cond}update @{SETS[(direction, 4)]} {{ ip {field} counter }}',
            f'\t\t{cond}update @{SETS[(direction, 6)]} {{ ip6 {field} counter }}']


def parse_set(text: str) -> list[dict]:
    """The elements of one `nft -j list set` answer: [{'address', 'packets', 'bytes'}], busiest first."""
    out = []
    try:
        data = json.loads(text)['nftables']
    except (ValueError, KeyError, TypeError):
        return []
    for item in data:
        for e in ((item.get('set') or {}).get('elem') or []) if isinstance(item, dict) else []:
            el = e.get('elem') if isinstance(e, dict) and isinstance(e.get('elem'), dict) else None
            if el is None or not isinstance(el.get('val'), str):
                continue
            c = el.get('counter') or {}
            out.append({'address': el['val'][:45], 'packets': int(c.get('packets') or 0), 'bytes': int(c.get('bytes') or 0)})
    return sorted(out, key=lambda x: (-x['packets'], x['address']))


def parse_counters(text: str) -> dict:
    """`nft -j list counters table ...` as {name: {packets, bytes}}."""
    try:
        return {c['counter']['name']: {'packets': c['counter']['packets'], 'bytes': c['counter']['bytes']}
                for c in json.loads(text)['nftables'] if 'counter' in c}
    except (ValueError, KeyError, TypeError):
        return {}


def _run(argv: list[str]) -> tuple[int, str]:
    """nft's whole answer (a set of a thousand addresses is longer than the tails the nodes keep of other commands' output)."""
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return 1, ''
    return done.returncode, done.stdout[:8 * 1024 * 1024].decode('utf-8', 'replace')


def read(nft: str | None, table: str, top: int = 50, run=None) -> dict:
    """{'counters': {...}, 'dropped_in': [...], 'dropped_out': [...]} of a table (the busiest top addresses each way), through
    run(argv) -> (code, text). Empty parts when nft is not there or the table is not loaded."""
    run = run or _run
    out = {'counters': {}, 'dropped_in': [], 'dropped_out': []}
    if not nft:
        return out
    code, text = run([nft, '-j', 'list', 'counters', 'table', 'inet', table])
    if code == 0:
        out['counters'] = parse_counters(text)
    for direction in ('in', 'out'):
        rows = []
        for fam in (4, 6):
            code, text = run([nft, '-j', 'list', 'set', 'inet', table, SETS[(direction, fam)]])
            if code == 0:
                rows += parse_set(text)
        out[f'dropped_{direction}'] = sorted(rows, key=lambda x: (-x['packets'], x['address']))[:top]
    return out
