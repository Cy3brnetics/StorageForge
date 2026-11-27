"""What every security action on a host goes through: the host must have been scanned, the input is checked, and the script is
shown (preview), dry-run (report) or applied (apply) as a signed security run, with one answer shape.

security.py and secplus.py both build on this. security.py keeps its old private names (_mode, _result, _run, ...) as aliases.
"""
from __future__ import annotations

import base64
import binascii
import re

from . import deploy
from .db import Conn

MODES = ('preview', 'report', 'apply')


def known_host(conn: Conn, host) -> str:
    """Anything that runs on a host names one that has been scanned: nothing here acts on a name it has never seen."""
    name = deploy.known(conn, host)
    if not name:
        raise ValueError(f'{str(host or "")[:80]!r} has not been scanned')
    return name


def clean_path(value, what: str = 'path') -> str:
    p = str(value or '').strip()
    if not p.startswith('/') or '/../' in p + '/' or len(p) > 1000 or any(ord(c) < 32 or ord(c) == 127 for c in p):
        raise ValueError(f'{what} must be an absolute path: {p[:80]}')
    return p.rstrip('/') or '/'


def clean_text(value, limit: int = 500) -> str:
    """Text a host sent, or an operator typed, ready to be stored: no control characters, not unbounded."""
    return re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', '', str(value or ''))[:limit]


def b64text(value: str) -> str | None:
    """A base64 field a host script printed, as text; None when it is not base64."""
    try:
        return base64.b64decode(value, validate=True).decode('utf-8', 'replace')
    except (binascii.Error, ValueError):
        return None


def int_or(text, default=None):
    """An integer from a host's output or a request body, or default when it is not one."""
    try:
        return int(str(text).strip())
    except (TypeError, ValueError):
        return default


def mode_of(body: dict) -> str:
    """The run mode a request asked for: preview, report (the default) or apply."""
    mode = str(body.get('mode') or 'report')
    if mode not in MODES:
        raise ValueError('mode is preview, report or apply')
    return mode


def result(res: dict, mode: str, error: str | None = None, **more) -> dict:
    """The answer for a finished run: ok only when the run finished and no error was found in its output."""
    ok = res['status'] in deploy.FINISHED and not error
    out = {'ok': ok, 'mode': mode, 'status': res['status'], 'output': res.get('output') or '', 'run_id': res.get('run_id'), **more}
    if not ok:
        out['error'] = error or f'the run ended {res["status"]}: see the output'
    return out


def run(db, host: str, script: str, args=(), *, ref: str, mode: str, actor: str, timeout: int = 300, data=None) -> dict:
    """A signed run of kind security on the host."""
    return deploy.run(db, host, script, list(args), kind='security', ref=ref, mode=mode, actor=actor, timeout=timeout, data=data)


def act(db, host: str, script: str, mode: str, ref: str, actor: str, marker: str | None = None, timeout: int = 300) -> tuple[dict | None, dict]:
    """Show the script, dry-run it or apply it. Returns (the run, or None for a preview, and the answer so far)."""
    if mode == 'preview':
        return None, {'ok': True, 'mode': mode, 'script': script}
    res = run(db, host, script, ['--apply'] if mode == 'apply' else [], ref=ref, mode=mode, actor=actor, timeout=timeout)
    missing_marker = mode == 'apply' and marker and res['status'] in deploy.FINISHED and not re.search(marker, res.get('output') or '', re.M)
    return res, result(res, mode, 'the script ended without confirming it' if missing_marker else None)
