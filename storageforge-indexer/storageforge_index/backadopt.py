"""restic, Borg and Kopia backups that StorageForge did not deploy, as scans and root probes find them (design
2026-11-27-backup-tools-design, BK-11). What a host has is BACKFIND's (backfind.py), redacted on the host before it is printed: a scan keeps
it in the host's inventory, and a root probe, a signed read-only run of the same search, keeps what it saw in a setting until the next one,
as snapjobs.py keeps rsnapshot's. Nothing here changes a host or a job.
"""
from __future__ import annotations

from . import backfind, deploy
from .alerts import get_setting, set_setting
from .db import Conn, loads
from .moves import host_slug


def _probe_key(host: str) -> str:
    return f'backupjobs.probe.{host_slug(host)}'


def merged(scan: list[dict], probe: list[dict]) -> list[dict]:
    """A scan's view, with the last root probe where the scan user could not read a config or saw no such backup at all (root's crontab,
    root's own configs)."""
    out = {j['key']: j for j in probe}
    for j in scan:
        if j['key'] not in out or j.get('readable', True):
            out[j['key']] = j
    return sorted(out.values(), key=lambda j: j['key'])


def found_on(conn: Conn, host: str) -> list[dict]:
    inv = loads(conn.scalar('SELECT inventory_json FROM hosts WHERE lower(hostname) = lower(:h)', {'h': host})) or {}
    return merged(inv.get('backupjobs') or [], get_setting(conn, _probe_key(host)) or [])


def candidates(conn: Conn) -> list[dict]:
    """Every backup found on every host, redacted as BACKFIND printed it."""
    out = []
    for host, inv in conn.all('SELECT hostname, inventory_json FROM hosts ORDER BY hostname'):
        for j in merged((loads(inv) or {}).get('backupjobs') or [], get_setting(conn, _probe_key(host)) or []):
            out.append({**j, 'host': host})
    return out


def probe(db, conn: Conn, host: str, actor: str | None = None) -> list[dict]:
    """Look again as root: a signed, read-only run of BACKFIND. Remembered until the next one."""
    host = deploy.canonical(conn, host)
    res = deploy.run(db, host, backfind.BACKFIND + '\n', kind='job-probe', ref=host, mode='report', actor=actor, timeout=120)
    if res['status'] != 'ok':
        raise ValueError(f'could not look on {host}: {res["output"][-300:]}')
    found = backfind.parse(res['output'])
    set_setting(conn, _probe_key(host), found, actor or 'scan')
    return found
