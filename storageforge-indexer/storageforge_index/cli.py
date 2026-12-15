"""storageforge-index: agentless file indexing over SSH, fast search, and architecture reports."""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path

from . import __version__
from .capacity import fmt_bin, parse_size
from .db import Database, epoch
from .remote import DEFAULT_EXCLUDE_NAMES, DEFAULT_EXCLUDE_PATHS, RemoteError, Transport
from .scanner import ScanOptions, scan_host
from .search import SearchQuery, dupes_totals, run_changes, run_dupes, run_search
from .when import moment

DEFAULT_DB = os.environ.get('STORAGEFORGE_DB', '~/.local/share/storageforge/index.db')


def parse_age(text: str) -> int:
    m = re.fullmatch(r'\s*(\d+(?:\.\d+)?)\s*([smhdwy]?)\s*', text or '')
    if not m:
        raise argparse.ArgumentTypeError(f'bad age {text!r}; use e.g. 90m, 36h, 7d, 2w, 1y')
    return int(float(m.group(1)) * {'': 1, 's': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800, 'y': 31557600}[m.group(2)])


def size_arg(text: str) -> int:
    try:
        return parse_size(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def ssh_option(text: str) -> str:
    """An --ssh-option, refused when it would add a hop the key exchange policy cannot reach (remote.hop_refused)."""
    from .remote import hop_refused
    if why := hop_refused(text):
        raise argparse.ArgumentTypeError(why)
    return text


def open_db(args):
    db = Database(args.db)
    conn = db.connect()
    try:
        db.migrate(conn)
    except BaseException:
        conn.close()
        raise
    return db, conn


def when(ts) -> str:
    return moment(ts, none='—')


# commands

def scans_here(args, host: str) -> bool:
    """A loopback address with its own port is an SSH server (the demo target, a VM, a tunnel), not this machine."""
    return args.local or (host in ('localhost', '127.0.0.1', '::1') and not args.user and not args.key and args.port == 22)


def cmd_scan(args) -> int:
    opts = ScanOptions(
        roots=args.path or [],
        exclude_paths=([] if args.no_default_excludes else list(DEFAULT_EXCLUDE_PATHS)) + (args.exclude_path or []),
        exclude_names=([] if args.no_default_excludes else list(DEFAULT_EXCLUDE_NAMES)) + (args.exclude_name or []),
        include_network=args.include_network, include_tmpfs=args.include_tmpfs,
        include_fstypes=[x for v in args.include_fstype or [] for x in v.split(',')], parallel=args.parallel,
        batch_size=args.batch_size, checksum=args.checksum, checksum_min_size=args.checksum_min_size,
        nice=not args.no_nice, dry_run=args.dry_run, max_delete_ratio=args.max_delete_ratio)
    db = Database(args.db)
    conn = db.connect()
    db.migrate(conn)
    conn.close()
    failures = 0
    for host in args.host:
        local = scans_here(args, host)
        if not local and not args.key and not opts.dry_run:
            # no key on the command line: use the vault binding for this host
            from .runner import scan_via_vault
            from .vault import VaultError
            try:
                result = scan_via_vault(db, host, opts)
                if result and result['status'] != 'ok':
                    failures += 1
                if result and args.json:
                    print(json.dumps(result))
            except (RemoteError, ValueError, VaultError) as exc:
                print(f'{host}: {exc}', file=sys.stderr)
                failures += 1
            continue
        t = Transport(host=host, user=args.user, key=args.key, port=args.port, local=local, extra_opts=args.ssh_option or [])
        sconn = db.connect()
        try:
            if not local:
                from .scansign import for_scan
                t.signing = for_scan(sconn, host, args.port, None)       # as the runner does: signed on the host, checked here
            result = scan_host(db, t, opts)
            if result and not opts.dry_run:
                _audit_plain_scan(db, host, args.key, result)
            if result and result['status'] != 'ok':
                failures += 1
            if result and args.json:
                print(json.dumps(result))
        except (RemoteError, ValueError) as exc:
            print(f'{host}: {exc}', file=sys.stderr)
            failures += 1
        finally:
            t.close()
            sconn.close()
    if not opts.dry_run:
        try:
            from . import alerts
            alerts.evaluate(db)
        except Exception:
            pass
    return 1 if failures else 0


def _audit_plain_scan(db, host, key, result):
    """Scans with --key or --local still land in the audit log (HMAC-chained when the vault unlocks)."""
    from .graph import rebuild_host
    from .vault import AuditLog, Vault, VaultError, actor_name
    from .pqpolicy import moved_detail
    moved = result.get('kex_exception_moved')
    conn = db.connect()
    try:
        try:
            with Vault(db, conn).unlock() as v:
                AuditLog(db, conn, v.audit_key).append(actor_name(), 'ssh.scan', 'ok' if result['status'] == 'ok' else 'failed',
                                                       host, None, {'key_file': key, 'scan_id': result['scan_id'],
                                                                    'entries': result['entries']})
                if moved:
                    AuditLog(db, conn, v.audit_key).append(actor_name(), 'crypto.ssh_kex.exception_moved', 'ok', result['host'], None, moved_detail(moved))
        except VaultError:
            AuditLog(db, conn, None).append(actor_name(), 'ssh.scan', 'ok' if result['status'] == 'ok' else 'failed',
                                            host, None, {'key_file': key, 'scan_id': result['scan_id'], 'entries': result['entries']})
            if moved:
                AuditLog(db, conn, None).append(actor_name(), 'crypto.ssh_kex.exception_moved', 'ok', result['host'], None, moved_detail(moved))
        rebuild_host(db, conn, result['host'])
    finally:
        conn.close()


def cmd_search(args) -> int:
    pattern = args.name or args.pattern
    q = SearchQuery(pattern=pattern, hosts=args.host or [], size_gt=args.size_gt, size_lt=args.size_lt, ftype=args.type,
                    exts=[e for x in args.ext or [] for e in x.split(',') if e], under=args.under,
                    path_contains=args.path_contains, newer_than=args.newer_than, older_than=args.older_than,
                    limit=args.limit, sort=args.sort, desc=args.desc)
    db, conn = open_db(args)
    rows = run_search(db, conn, q)
    if args.format == 'json':
        for r in rows:
            print(json.dumps(r))
    elif args.format == 'paths':
        for r in rows:
            print(f'{r["host"]}:{r["path"]}')
    else:
        if not rows:
            print('No matches.', file=sys.stderr)
            return 1
        hw = max(len(r['host']) for r in rows)
        for r in rows:
            kind = {'dir': 'd', 'symlink': 'l', 'file': '-'}[r['type']]
            target = f' -> {r["symlink_target"]}' if r['symlink_target'] else ''
            path = r['path'].replace('\n', '\\n')
            print(f'{kind} {fmt_bin(r["size"]):>11}  {when(r["modified_at"])}  {r["host"]:<{hw}}  {path}{target}')
        if len(rows) == args.limit:
            print(f'(first {args.limit} matches; raise --limit for more)', file=sys.stderr)
    return 0


def cmd_changes(args) -> int:
    _, conn = open_db(args)
    scan, rows = run_changes(conn, args.host, args.scan, args.limit)
    if not scan:
        print(f'No completed scans for {args.host}.', file=sys.stderr)
        return 1
    if args.format == 'json':
        print(json.dumps({'scan': scan, 'changes': rows}))
        return 0
    print(f'scan #{scan["scan_id"]} ({scan["status"]}, {when(scan["started_at"])}): '
          f'+{scan["added"]:,} ~{scan["modified"]:,} -{scan["deleted"]:,}')
    sym = {'added': '+', 'modified': '~', 'deleted': '-'}
    for r in rows:
        size = fmt_bin(r['new_size'] if r['new_size'] is not None else r['old_size'])
        print(f'{sym[r["change"]]} {size:>11}  {r["path"]}')
    return 0


def cmd_clamav(args) -> int:
    from . import clamav
    _, conn = open_db(args)
    if args.clamav_cmd == 'list':
        found = clamav.detections(conn, args.host)
        for d in found:
            print(f'{d["state"]}{" (ignored)" if d["ignored"] else ""}  {d["host"]}:{d["path"]}  {d["signature"]}')
        return 1 if any(d['state'] == 'open' and not d['ignored'] for d in found) else 0
    for h in clamav.hosts(conn, args.host):
        run = h['last_run']
        last = f'exit {run["exit_code"]}, {run["scanned"]:,} scanned, {run["found"]} found, {run["version"]}' if run else 'no result yet'
        print(f'{h["host"]}: {"installed" if h["installed"] else "not installed"}, {last}')
    return 0


def cmd_dupes(args) -> int:
    _, conn = open_db(args)
    groups = run_dupes(conn, args.host, args.min_size, args.limit)
    if args.format == 'json':
        for g in groups:
            print(json.dumps(g))
        return 0
    if not groups:
        print('No duplicate groups. Scan with --checksum to hash size-collision candidates first.', file=sys.stderr)
        return 1
    for g in groups:      # a copy on another host is a possible backup: said, and never counted as space to reclaim
        what = [f'reclaim {fmt_bin(g["reclaimable"])}'] if g['reclaimable'] else []
        if g['hosts'] > 1:
            what.append(f'on {g["hosts"]} hosts: a copy on another host, a possible backup')
        print(f'{g["copies"]}× {fmt_bin(g["size"])}  {"  ".join(what)}  sha256 {g["sha256"][:16]}…')
        for f in g['files']:
            print(f'    {f}')
    t = dupes_totals(conn, args.host, args.min_size)
    print(f'{t["total_groups"]} group(s); {fmt_bin(t["reclaimable"])} reclaimable within hosts; {t["across_hosts"]["groups"]} group(s) with a copy on '
          f'another host ({fmt_bin(t["across_hosts"]["bytes"])}), possible backups, not counted', file=sys.stderr)
    return 0


def cmd_folders(args) -> int:
    from .folders import duplicate_folders
    _, conn = open_db(args)
    from .copies import syncs
    r = duplicate_folders(conn, args.host, args.min_files, args.min_size, args.limit, args.include_system, syncs=syncs(conn))
    if args.format == 'json':
        print(json.dumps(r))
        return 0
    if not r['groups']:
        print(f'No duplicate folders among {r["folders_checked"]:,} folders.'
              + (f' {r["kept_in_sync"]} pair(s) kept in sync are not listed.' if r['kept_in_sync'] else ''), file=sys.stderr)
        return 1
    for g in r['groups']:
        print(f'{g["count"]}× {g["files"]:,} files {fmt_bin(g["bytes"])}  {g["scope"]}'
              + (f'  reclaim {fmt_bin(g["reclaimable"])}' if g['reclaimable'] else '')
              + ('  a copy on another host: a possible backup' if g['scope'] != 'same host' else ''))
        for c in g['copies']:
            print(f'    {c["host"]}:{c["path"]}')
    print(f'{r["total_groups"]} group(s); {fmt_bin(r["reclaimable_same_host"])} reclaimable within hosts; {r["across_hosts_groups"]} group(s) with a copy on '
          f'another host ({fmt_bin(r["elsewhere_across_hosts"])}), possible backups, not counted'
          + (f'; {r["kept_in_sync"]} pair(s) kept in sync, not listed' if r['kept_in_sync'] else ''), file=sys.stderr)
    return 0


def _pq_audit(db, conn, action: str, name: str | None, detail: dict):
    """A crypto change from the shell, in the audit log under the shell's user (HMAC-chained when the vault unlocks)."""
    from .vault import AuditLog, Vault, VaultError, actor_name
    try:
        with Vault(db, conn).unlock() as v:
            AuditLog(db, conn, v.audit_key).append(actor_name(), action, 'ok', name, None, detail)
    except VaultError:
        AuditLog(db, conn, None).append(actor_name(), action, 'ok', name, None, detail)


def _pq_line(st: dict) -> str:
    when = time.strftime('%Y-%m-%d', time.localtime(st['offer']['probed_at'])) if st.get('offer') and st['offer'].get('probed_at') else 'never'
    what = {'pq': f'post-quantum ({st.get("kex")})', 'exception': f'classical only, under an exception ({st.get("kex")})',
            'refused': 'classical only: refused (no exception)', 'classical': f'classical only, allowed by the prefer policy ({st.get("kex")})',
            'unknown': 'unknown (not probed, or the probe failed)'}[st['status']]
    err = (st.get('offer') or {}).get('error')
    shared = f'  {_pq_shared(st)}' if st.get('exception') and st.get('shared_with') else ''
    return f'{st["subject_type"]:<6} {st["subject"]:<28} {what}  [checked {when}]' + (f'  {err}' if err and st['status'] == 'unknown' else '') + shared


def _pq_shared(ex: dict) -> str:
    return (f'its address is shared with {", ".join(ex["shared_with"])}, which has no exception: a script that reaches it by that address '
            'alone (a restore test\'s repository, an rclone remote, a --host run, a git sync remote, a change plan\'s send) stays post-quantum '
            'only; a job, move plan, task or share names the host and uses the exception')


def _shown(text) -> str:
    """Stored text as it goes to a terminal: a control or format character (ESC, BEL, a C1 code, a bidi override, a line break) is
    written as its escape, so text a host once said (a scan signer's note, kept before it was cleaned) cannot drive the terminal."""
    return ''.join(c if c.isprintable() else f'\\x{ord(c):02x}' if ord(c) < 0x100 else f'\\u{ord(c):04x}' for c in str(text))


def _inventory_text(inv: dict) -> str:
    """The crypto inventory as `crypto inventory` prints it: the counts, then each section's rows, with the fix under a needs-action one."""
    from .cryptoinventory import STATUSES
    lines = ['Crypto inventory: ' + ' · '.join(f'{inv["summary"][s.replace("-", "_")]} {s}' for s in STATUSES)]
    for sec in inv['sections']:
        lines += ['', sec['title']]
        for r in sec['rows']:
            lines.append(f'  {r["status"]:<20} {_shown(r["item"])}: {_shown(r["mechanism"])}')
            if r['detail']:
                lines.append(f'  {"":<20}   {_shown(r["detail"])}')
            if r['action']:
                lines.append(f'  {"":<20}   to do: {_shown(r["action"])}')
    return '\n'.join(lines)


def cmd_crypto(args) -> int:
    """`crypto ssh-policy [strict|prefer]`, `crypto exceptions list|add|remove`, `crypto probe HOST...|--all`, `crypto status`: the
    post-quantum SSH key exchange policy (pqpolicy.py), as Settings and the host pages show and change it. Each change is audited
    under the shell's user. `crypto inventory [--json]`: every use of public-key crypto and its status (cryptoinventory.py).
    `crypto acknowledge HOST --destination NAME|--legacy`: what is stale on a host checked by hand is dropped (pqallow), audited."""
    from . import pqpolicy
    db, conn = open_db(args)
    with closing(conn):
        from .vault import actor_name
        c = args.crypto_cmd or 'status'
        try:
            if c == 'inventory':
                from . import cryptoinventory
                inv = cryptoinventory.inventory(conn)
                print(json.dumps(inv, indent=2) if args.json else _inventory_text(inv))
                return 0
            if c == 'ssh-policy':
                before = pqpolicy.policy_mode(conn)
                if args.mode:
                    mode = pqpolicy.set_policy_mode(conn, args.mode, actor_name())
                    _pq_audit(db, conn, 'crypto.ssh_kex.policy', None, {'from': before, 'to': mode})
                    print(f'SSH key exchange policy: {mode} (was {before})')
                else:
                    print(f'SSH key exchange policy: {before}')
                return 0
            if c == 'exceptions':
                t = 'device' if args.device else 'address' if getattr(args, 'address', False) else 'host'
                if args.ex_cmd == 'add':
                    ex = pqpolicy.grant(conn, t, args.subject, args.reason, actor_name(), args.days)
                    _pq_audit(db, conn, 'crypto.ssh_kex.exception', ex['subject'] if t == 'host' else None,
                              {'type': t, 'subject': ex['subject'], 'reason': ex['reason'], 'expires_at': ex['expires_at']})
                    until = time.strftime('%Y-%m-%d', time.localtime(ex['expires_at'])) if ex['expires_at'] else 'no expiry'
                    print(f'{t} {ex["subject"]}: classical key exchange allowed ({until}): {ex["reason"]}')
                    if ex.get('shared_with'):
                        print(_pq_shared(ex), file=sys.stderr)
                    return 0
                if args.ex_cmd == 'remove':
                    gone = pqpolicy.revoke(conn, t, args.subject)
                    if not gone:
                        print(f'{t} {args.subject} has no key exchange exception', file=sys.stderr)
                        return 1
                    _pq_audit(db, conn, 'crypto.ssh_kex.exception_removed', gone['subject'] if t == 'host' else None,
                              {'type': t, 'subject': gone['subject'], 'reason': gone['reason'], 'granted_by': gone['granted_by']})
                    print(f'{t} {gone["subject"]}: exception removed')
                    return 0
                rows = pqpolicy.exceptions(conn)
                if not rows:
                    print('No key exchange exceptions.', file=sys.stderr)
                for ex in rows:
                    until = time.strftime('%Y-%m-%d', time.localtime(ex['expires_at'])) if ex['expires_at'] else 'no expiry'
                    print(f'{ex["subject_type"]:<7} {ex["subject"]:<28} {"EXPIRED " if ex["expired"] else ""}{until}  '
                          f'by {ex["granted_by"]} on {time.strftime("%Y-%m-%d", time.localtime(ex["granted_at"]))}: {ex["reason"]}')
                    if ex.get('shared_with'):
                        print(f'{"":<8}{_pq_shared(ex)}')
                    if ex.get('orphan'):
                        print(f'{"":<8}no {ex["subject_type"]} of this name is known any more: remove it, or a new machine of that name is reached under it')
                    if ex.get('no_effect'):
                        print(f'{"":<8}{" ".join(ex["advice"])}')
                    if ex.get('beside_note'):
                        print(f'{"":<8}{ex["beside_note"]}')
                return 0
            if c == 'acknowledge':
                from . import pqallow
                if bool(args.destination) == bool(args.legacy):
                    print('give --destination NAME (a stale allowance) or --legacy (scripts from an earlier version)', file=sys.stderr)
                    return 2
                dropped = pqallow.acknowledge_legacy(conn, args.host) if args.legacy else pqallow.acknowledge(conn, args.host, args.destination)
                if not dropped:
                    print(f'nothing on {args.host} is stale' + (f' to {args.destination}' if args.destination else ' from an earlier version')
                          + ': nothing to acknowledge', file=sys.stderr)
                    return 1
                _pq_audit(db, conn, 'crypto.ssh_kex.acknowledge', args.host,
                          {'host': args.host, **({'legacy': dropped} if args.legacy else {'destination': args.destination, 'dropped': dropped})})
                for d in dropped:
                    print(f'{args.host}: {d["kind"]} {d.get("label") or d["item"]}: '
                          + ('acknowledged (installed by an earlier version)' if args.legacy else f'no longer allows {", ".join(d["dropped"])}'))
                return 0
            if c == 'probe':
                t = 'device' if args.device else 'host'
                if args.all:
                    targets = [('host', r[0]) for r in conn.all('SELECT hostname FROM hosts ORDER BY hostname')] + \
                              [('device', r[0]) for r in conn.all('SELECT name FROM network_devices ORDER BY name')]
                elif args.subjects:
                    targets = [(t, x) for x in args.subjects]
                else:
                    print('name a host (or --device NAME), or give --all', file=sys.stderr)
                    return 2
                bad = 0
                for tt, x in targets:
                    try:
                        st = pqpolicy.probe_subject(conn, tt, x)
                    except ValueError as exc:
                        print(f'{tt} {x}: {exc}', file=sys.stderr)
                        bad += 1
                        continue
                    print(_pq_line(st))
                    bad += st['status'] in ('refused', 'unknown')
                _pq_audit(db, conn, 'crypto.ssh_kex.probe', None, {'count': len(targets)})
                return 1 if bad else 0
            o = pqpolicy.overview(conn)
            mine = ", ".join(o["controller"]["pq"]) or (f'nothing: it could not run ssh -Q kex ({o["controller"]["error"]})' if o['controller'].get('error')
                                                        else 'no post-quantum key exchange')
            print(f'SSH key exchange policy: {o["policy"]}. This controller\'s ssh offers: {mine}')
            for st in o['subjects']:
                print(_pq_line(st))
            return 1 if any(st['status'] == 'refused' for st in o['subjects']) else 0
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2


def cmd_access(args) -> int:
    from . import access
    _, conn = open_db(args)
    if args.access_cmd == 'status':
        for h in access.status(conn, args.host, limit=args.limit):
            print(f'{h["host"]}: {h["access"] or "unknown"} access as {h["scan_user"] or "?"} · '
                  f'{h["denied_total"]} unreadable folder(s) in scan #{h["scan_id"]}')
            for d in h['denied']:
                print(f'    {d["path"]}')
        return 0
    if args.access_cmd == 'signing':
        from . import alerts, scansign
        if args.require:
            alerts.set_setting(conn, scansign.REQUIRE, args.require == 'on', 'cli')
        if args.forget:
            host, _, port = args.forget.rpartition(':') if args.forget.count(':') == 1 else (args.forget, '', '22')
            print('forgotten' if scansign.forget(conn, host or args.forget, int(port or 22)) else 'nothing was pinned for it')
        print(f'signed scans are {"required" if scansign.required(conn) else "checked, and unsigned ones used"}')
        for r in scansign.pinned_list(conn):
            pq = f' + ML-DSA-87 {r["mldsa_fingerprint"]}' if r['mldsa_fingerprint'] else f' · no ML-DSA-87 key: {r["mldsa_note"] or "pinned before post-quantum scan signatures"}'
            print(_shown(f'  pinned {r["address"]}: {r["fingerprint"]}{pq} ({r["how"]})'))
        for h in scansign.status(conn):
            print(_shown(f'  {h["host"]}: {h["state"]}, {h["signed"]} signed, {h["unsigned"]} not' + (f' ({h["reason"]})' if h['reason'] else '')))
        return 0
    user = args.user
    if not user:
        if not args.host:
            raise SystemExit('give --host (to use its scan user) or --user')
        from .vault import Vault
        with Vault(Database(args.db), conn).unlock() as v:
            from .runner import connect_address
            user = v.resolve(connect_address(conn, args.host), 'scan').user
    print((access.remove_script if args.remove else access.setup_script)(user), end='')
    return 0


def cmd_moves(args) -> int:
    from . import moves
    _, conn = open_db(args)
    if args.moves_cmd == 'list':
        for p in moves.list_plans(conn):
            print(f'#{p["id"]:<4} {p["name"]}  ({p["steps"]} step{"s" if p["steps"] != 1 else ""})')
        return 0
    if args.moves_cmd == 'import':
        body = json.loads(Path(args.file).read_text())
        pid = moves.save_plan(conn, body, f'cli:{os.environ.get("USER", "?")}', args.id)
        print(f'saved move plan #{pid}')
        return 0
    plan = moves.get_plan(conn, args.id)
    if args.moves_cmd == 'check':
        c = moves.check(conn, plan)
        for st in c['steps']:
            print(f'step {st["step"]}' + (f' (runs on {st["runner"]})' if st.get('runner') else ''))
            for it in st['items']:
                print(f'  {it["level"]:<5} {it["text"]}')
        print(f'{moves._fmt(c["bytes"])} in all · {c["crit"]} critical · {c["warn"]} warning(s)')
        return 1 if c['crit'] else 0
    from . import pqallow
    allows = {}
    text = moves.script(conn, plan, allows=allows)
    pqallow.handed_out(conn, allows)        # run by hand, its timers may be installed: what they allow is added, never taken away
    if args.output in (None, '-'):
        print(text, end='')
    else:
        Path(args.output).write_text(text)
        os.chmod(args.output, 0o755)
        print(f'wrote {args.output}', file=sys.stderr)
    return 0


def cmd_tasks(args) -> int:
    from . import tasks
    _, conn = open_db(args)
    if args.tasks_cmd == 'list':
        for t in tasks.list_tasks(conn):
            print(f'#{t["id"]:<4} {t["name"]}  on {t["host"] or "no host"}  ({t["schedule"] or "by hand"})')
        return 0
    if args.tasks_cmd == 'import':
        body = json.loads(Path(args.file).read_text())
        tid = tasks.save_task(conn, body, f'cli:{os.environ.get("USER", "?")}', args.id)
        print(f'saved storage task #{tid}')
        return 0
    task = tasks.get_task(conn, args.id)
    if args.tasks_cmd == 'check':
        c = tasks.check(conn, task)
        for it in c['general']:
            print(f'{it["level"]:<5} {it["text"]}')
        for b in c['blocks']:
            print(b['label'])
            for it in b['items']:
                print(f'  {it["level"]:<5} {it["text"]}')
        print(f'{c["crit"]} critical · {c["warn"]} warning(s)')
        return 1 if c['crit'] else 0
    from . import pqallow
    allows = {}
    text = tasks.script(conn, task, allows=allows)
    pqallow.handed_out(conn, allows)        # it may be installed by hand: what it allows is added, never taken away
    if args.output in (None, '-'):
        print(text, end='')
    else:
        Path(args.output).write_text(text)
        os.chmod(args.output, 0o755)
        print(f'wrote {args.output}', file=sys.stderr)
    return 0


def cmd_git(args) -> int:
    from . import gitrepos
    _, conn = open_db(args)
    r = gitrepos.listing(conn, args.host)
    if args.format == 'json':
        print(json.dumps(r))
        return 0
    for g in r['repos']:
        copies = ', '.join(f'{c["host"]}:{c["path"]}{" (bare)" if c["bare"] else ""}' for c in g['copies'])
        print(f'{g["state"]:<12} {g["host"]}:{g["path"]}  [{g["branch"] or "-"}]' + (f'  copies: {copies}' if copies else ''))
    print(' · '.join(f'{v} {k}' for k, v in r['summary'].items() if v), file=sys.stderr)
    return 0


AGENT_WAIT_SECS = 1.0          # how often `agent install` looks whether the install has finished


def _agent_wait(db, gid: str) -> None:
    """Until no run of the install's job group is running: start_task keeps a row of its own running until install() returns."""
    import time
    conn = db.connect()
    try:
        while conn.scalar("SELECT count(*) FROM deploy_runs WHERE group_id = :g AND status IN ('running', 'queued')", {'g': gid}):
            time.sleep(AGENT_WAIT_SECS)
    finally:
        conn.close()


def cmd_agent(args) -> int:
    """`agent list|on|off|install|setup-again|start|stop|restart|status|check|remove` (docs/agent.md): the routes of Keys → Agents from a
    shell, each in the audit log under the shell's user. They refuse what the routes refuse, through the same functions; enrolling an
    agent again where one was wiped takes --after-wipe, as it takes agent.privilege on the web."""
    from . import agentguard, agentmonitor, sfagent
    from .vault import actor_name
    db, conn = open_db(args)
    with closing(conn):
        a, who = args.agent_cmd, actor_name()
        if a == 'list':
            for r in sfagent.view(conn):
                print(f'{r["host"]:<24} {r["state"]:<13} {r["mode"]:<10} {r.get("runtime") or "-":<16} {r.get("fingerprint") or ""}')
            return 0
        try:
            if a in ('on', 'off'):
                got = sfagent.switch(conn, args.host, a == 'on', who)
                sfagent._audit(db, conn, who, 'agent.switch', 'ok', got['host'], None, {'enabled': a == 'on'})
                print(f'{got["host"]}: agent switched {a} ({got["state"]})')
                return 0
            if a == 'install':
                try:
                    name = sfagent.install_precheck(conn, args.host, after_wipe_ok=args.after_wipe)
                except sfagent.AgentError as exc:
                    if exc.code == 'privilege':
                        sfagent._audit(db, conn, who, 'agent.install', 'denied', deploy_name(conn, args.host), None, {'after_wipe': True})
                        raise sfagent.AgentError(f'{exc}. From a shell: install it again with --after-wipe, once you have looked at the host') from None
                    raise
                gid = sfagent.start_install(db, name, who, install_podman=args.install_podman, accept_new_key=args.accept_new_key)
                print(f'{name}: install started (job group {gid})', file=sys.stderr)
                _agent_wait(db, gid)
                row = sfagent.get(conn, name) or {}
                print(f'{name}: {row.get("state")}' + (f': {row["detail"]}' if row.get('detail') else ''))
                return 0 if row.get('state') == 'running' else 1
            if a == 'setup-again':
                return _agent_setup_again(db, conn, args, who)
            if a == 'check':
                got = agentguard.check(db, args.host, who)
                sfagent._audit(db, conn, who, 'agent.check', 'ok' if got.get('checked') else 'failed', got['host'], None,
                               {'clean': got.get('clean'), 'findings': len(got.get('findings') or []), 'why': got.get('why')})
                if not got.get('checked'):
                    print(f'{got["host"]}: not checked: {got.get("why")}')
                    return 1
                said = 'clean' if got['clean'] else f'{len(got["findings"])} finding(s)' + ('; the agent was wiped' if got.get('wiped') else '')
                print(f'{got["host"]}: {said}')
                for f in got.get('findings') or []:
                    print(f'  {f}')
                return 0 if got['clean'] else 1
            if a == 'remove':
                got = sfagent.remove(db, args.host, who)
                print(f'{got["host"]}: removed' + ('' if not got['problems'] else ', with problems on the host:'))
                for problem in got['problems']:
                    print(f'  {problem}')
                return 1 if got['problems'] else 0
            try:      # start, stop, restart, status
                got = sfagent.lifecycle(db, args.host, a, who)
            except (LookupError, sfagent.AgentError) as exc:
                sfagent._audit(db, conn, who, f'agent.{a}', 'failed', deploy_name(conn, args.host), None, {'error': str(exc)[:300]})
                raise
            if a == 'status':
                sfagent._audit(db, conn, who, 'agent.status', 'ok', got['host'], None, {'running': got['running'], 'key_matches': got['key_matches']})
                print(f'{got["host"]}: ' + ', '.join([got['state'], 'running' if got['running'] else 'not running',
                                                      'key matches' if got['key_matches'] else 'KEY DOES NOT MATCH the pinned one',
                                                      'enrolled there' if got['enrolled_there'] else 'the host says it is not enrolled']))
                return 0 if got['running'] and got['key_matches'] and got['enrolled_there'] else 1
            print(f'{got["host"]}: {got["state"]}')
            if got.get('warning'):
                print(f'warning: {got["warning"]}', file=sys.stderr)        # started with no manifest: it runs nothing yet
            return 0
        except (LookupError, sfagent.AgentError, agentmonitor.MonitoringError) as exc:
            print(f'error: {exc}', file=sys.stderr)
            return 2


def _agent_setup_again(db, conn, args, who: str) -> int:
    """`agent setup-again HOST [--line LINE]`: through deploy access, here and now; on a monitoring-only host, from the line its setup
    printed when it was run there by hand (--line -: read from stdin). Says what became of the manifest on the host (signed again,
    set aside, none). Exit 1 when it ended with a warning (the agent's ML-DSA-87 key not pinned yet, a manifest set aside, a plugin
    left out), 0 when the agent has post-quantum signatures both ways."""
    from . import agentmonitor, sfagent
    name = sfagent.setup_again_precheck(conn, args.host)
    if (sfagent.get(conn, name) or {}).get('mode') == 'monitoring':
        line = sys.stdin.read(4096) if args.line == '-' else (args.line or '')
        if not line.strip():
            raise sfagent.AgentError(f'{name} is monitoring only: run the setup on it by hand (Keys → Agents, Set up again, Get setup instructions) '
                                     'and give the line it prints, beginning storageforge-agent-adopt, with --line')
        got = agentmonitor.adopt_again(db, name, line[:2000], who)
    else:
        if args.line:
            raise sfagent.AgentError(f'{name} is set up again through its deploy access: there is no line to give')
        got = sfagent.setup_again(db, name, who)
    print(f'{got["host"]}: set up again ({got["state"]}): requests and manifests signed with Ed25519 + ML-DSA-87; '
          + (f'the agent\'s ML-DSA-87 key {got["mldsa_key"]}' if got.get('mldsa_key') else 'the agent\'s ML-DSA-87 key is not pinned yet'))
    m = got.get('manifest') or {}
    if m.get('outcome'):
        print(f'{got["host"]}: the manifest on the host: {m["outcome"]}' + (f' {m["sha256"]}' if m.get('sha256') else '')
              + (f' (counter {m["counter"]})' if m.get('counter') is not None else ''))
    if got.get('warning'):
        print(f'warning: {got["warning"]}', file=sys.stderr)
    return 0 if got.get('mldsa_key') and not got.get('warning') else 1


def deploy_name(conn, host: str) -> str:
    from . import deploy
    return deploy.canonical(conn, host)


def cmd_shares(args) -> int:
    from . import shares
    _, conn = open_db(args)
    if args.shares_cmd == 'check':
        c = shares.check(conn, args.host)
        for it in c['items']:
            e = c['exports'][it['export']]
            print(f'{it["level"]:<5} {e["proto"]} {e["name"] or e["path"]}: {it["text"]}')
        return 1 if c['crit'] else 0
    from . import pqallow
    allows = {}
    text = shares.script(conn, args.host, allows=allows)
    pqallow.handed_out(conn, allows)        # it may be run by hand: what its mounts allow is added, never taken away
    if args.output in (None, '-'):
        print(text, end='')
    else:
        Path(args.output).write_text(text)
        os.chmod(args.output, 0o755)
        print(f'wrote {args.output}', file=sys.stderr)
    return 0


def cmd_plan(args) -> int:
    from . import changes
    _, conn = open_db(args)
    if args.changes_cmd == 'list':
        for p in changes.list_plans(conn):
            print(f'#{p["id"]:<4} {p["name"]}  ({p["tasks"]} task{"s" if p["tasks"] != 1 else ""})')
        return 0
    if args.changes_cmd == 'types':
        for k, t in changes.TYPES.items():
            print(f'{k:<15} {t["group"]:<18} {t["label"]}' + ('  (destructive)' if t.get('destructive') else ''))
            print(f'{"":<15} fields: ' + ', '.join(f['name'] + ('*' if f.get('required') else '') for f in t['fields']))
        return 0
    if args.changes_cmd == 'import':
        pid = changes.save_plan(conn, json.loads(Path(args.file).read_text()), f'cli:{os.environ.get("USER", "?")}', args.id)
        print(f'saved change plan #{pid}')
        return 0
    plan = changes.get_plan(conn, args.id)
    if args.changes_cmd == 'check':
        c = changes.check(conn, plan)
        for t in c['tasks']:
            print(f'{t["task"]:>2}. {t["title"]}' + (f'  [{t["host"]}]' if t.get('host') else ''))
            for it in t['items']:
                print(f'      {it["level"]:<5} {it["text"]}')
        print(f'{c["crit"]} critical · {c["warn"]} warning(s)')
        return 1 if c['crit'] else 0
    if args.changes_cmd in ('terraform', 'opentofu', 'puppet'):
        from . import wlexport
        fname, text = wlexport.render(plan, args.changes_cmd, conn)
        if args.output in (None, '-'):
            print(text, end='')
        else:
            out_path = Path(args.output)
            if out_path.is_dir():
                out_path = out_path / fname
            out_path.write_text(text)
            print(f'wrote {out_path}', file=sys.stderr)
        return 0
    from . import pqallow
    allows = {}
    text = changes.script(conn, plan, allows=allows) if args.changes_cmd == 'script' else changes.ansible(conn, plan)
    pqallow.handed_out(conn, allows if args.changes_cmd == 'script' else changes.allows_of(conn, plan))     # it may be run by hand
    if args.output in (None, '-'):
        print(text, end='')
    else:
        Path(args.output).write_text(text)
        if args.changes_cmd == 'script':
            os.chmod(args.output, 0o755)
        print(f'wrote {args.output}', file=sys.stderr)
    return 0


def cmd_deploy(args) -> int:
    from . import alerts, deploy, jobs
    db, conn = open_db(args)
    if args.deploy_cmd == 'setup-script':
        print(deploy.remove_script() if args.remove else deploy.setup_for_download(db, conn), end='')
        return 0
    if args.deploy_cmd == 'alerts':
        r = alerts.evaluate(db)
        for a in alerts.list_alerts(conn):
            print(f'{a["kind"]:<11} {a["title"]}  {a["message"] or ""}')
        print(f'{r["open"]} open alert(s), {r["new"]} new')
        return 1 if r['open'] else 0
    for a in deploy.access(conn):
        print(f'{a["host"]:<28} deploy access: {a["state"]}')
    for j in jobs.overview(conn):
        last = j['last'] or {}
        print(f'  {j["state"]:<9} {j["id"]:<14} {j["name"]}  last run: '
              + (moment(last['end'] or last['start']) + f' rc={last["rc"]}' if last else 'none'))
    for d in alerts.drift(conn):
        print(f'  drift     {d["host"]}: {d["text"]}')
    return 0


def cmd_jobs(args) -> int:
    """`jobs`: deployed and imported jobs, restic, Borg and Kopia backups found on hosts, and the actions the Jobs page has on them, through
    the same functions and with the same audit rows as the web. (`backup` is the database backup.)"""
    from . import backadopt, backtakeover, deploy, graph, jobs, steps_restoretest
    db, conn = open_db(args)
    who = f'cli:{os.environ.get("USER", "?")}'
    c = args.jobs_cmd
    try:
        if c == 'list':
            rows = [j for j in jobs.overview(conn) if not args.host or (j['runner'] or '').lower() == args.host.lower()]
            if args.format == 'json':
                print(json.dumps(rows, default=str))
                return 0
            for j in rows:
                last = j['last'] or {}
                what = j['tool'] or j['method']
                print(f'{j["state"]:<9} {j["id"]:<16} {what:<9} {j["runner"]:<20} {j["name"]}  last run: '
                      + (moment(last['end'] or last['start']) + f' rc={last["rc"]}' if last else 'none'))
            return 0
        if c == 'found':
            for f in backadopt.candidates(conn):
                if args.host and f['host'].lower() != args.host.lower():
                    continue
                print(f'{f["host"]:<20} {f["tool"]:<7} {f["key"]}' + (f'  [imported as {f["job"]}]' if f.get('job') else '')
                      + (f'  repository {f["repository"]}' if f.get('repository') else ''))
            return 0
        if c == 'import':
            jid = backadopt.import_job(conn, args.host, args.key, who, tool=args.tool)
            host = deploy.canonical(conn, args.host)
            graph.rebuild_host(db, conn, host)
            _audit(db, conn, None, 'deploy.job-import', host=host, job=jid, key=args.key)
            print(f'imported {args.key} on {host} as {jid}')
            return 0
        if c == 'take-over':
            creds = []
            for pair in args.credential or []:
                env, _, secret = pair.partition('=')
                if not env or not secret:
                    raise ValueError(f'--credential is NAME=vault-secret, not {pair}')
                creds.append({'env': env, 'secret': secret})
            res = backtakeover.take_over(conn, args.job, who, key_secret=args.key_secret, key_file=args.key_file, credentials=creds or None,
                                         sources=args.source or None, repository=args.repository)
            _audit(db, conn, None, 'deploy.job-take-over', host=jobs.get(conn, args.job)['runner'], job=args.job, plan=res['plan'])
            print(f'saved Moves plan #{res["plan"]} with {res["steps"]} backup step(s): deploy it to take {args.job} over')
            for n in res['notes']:
                print(f'  {n}', file=sys.stderr)
            return 0
        if c == 'give-back':
            res = backtakeover.give_back(db, conn, args.job, who)
            _audit(db, conn, None, 'deploy.job-give-back', deploy.audit_outcome(res['status']), job=args.job)
            print(res.get('note') or res.get('output', '')[-500:])
            return 0 if res['status'] == 'ok' else 1
        if c == 'snapshots':
            res = jobs.action(db, conn, args.job, 'snapshots', who)
            if res.get('status') != 'ok':
                print(res.get('output', '')[-500:], file=sys.stderr)
                return 1
            for snap in res.get('snapshots') or []:
                print(f'{snap.get("label") or snap["id"]:<34} {moment(snap["time"]) if snap.get("time") else "?":<20} '
                      + (fmt_bin(snap['size']) if snap.get('size') else '') + (f'  {" ".join(snap["paths"])}' if snap.get('paths') else ''))
            return 0
        if c == 'restore-test':
            got = steps_restoretest.for_job(conn, args.job, {'scratch': args.scratch, 'name': args.name, 'sample': args.sample,
                                                             'schedule': args.schedule}, who)
            _audit(db, conn, None, 'deploy.job-restore-test', host=got['tasks'][0]['host'], job=args.job, plan=got['plan_id'])
            print(f'saved change plan #{got["plan_id"]}: a restore test of {args.job} on {got["tasks"][0]["host"]}. Nothing has run: check '
                  f'and deploy it with storageforge-index plan check {got["plan_id"]}, or from Changes')
            return 0
    except (LookupError, ValueError) as exc:
        print(str(exc).strip("'\""), file=sys.stderr)
        return 1
    finally:
        conn.close()
    return 2


def cmd_docker(args) -> int:
    from .runtimes import docker
    _, conn = open_db(args)
    if args.path:
        if not args.host:
            raise SystemExit('give --host with --path')
        for u in docker.users_of(conn, args.host, args.path):
            print(f'{u["state"]:<8} {u["container"]:<28} {u["path"]} -> {u["dest"]} ({"rw" if u["rw"] else "ro"})'
                  + (f'  [stack {u["stack"]}]' if u['stack'] else ''))
        return 0
    for h in docker.listing(conn, args.host):
        print(f'{h["host"]}: {h["engine"] or "no engine"} ({h["access"]}) · {h["running"]}/{h["containers"]} running · '
              f'{len(h["volumes"])} volumes, {len(h["unused_volumes"])} unused')
        for s in h['stacks']:
            print(f'  {s["state"]:<15} {s["project"] or "(standalone)":<22} {s["manager"]:<9} {s["running"]}/{len(s["containers"])}'
                  + (f'  {s["dir"]}' if s['dir'] else '') + ('  [docker socket]' if s['socket'] else ''))
    return 0


def cmd_backup(args) -> int:
    from . import backup, site
    db = Database(args.db)
    if args.backup_cmd == 'list':
        for b in backup.listing(Path(args.dir) if args.dir else None):
            print(f'{moment(b["created"])}  {b["kind"]:<10} {fmt_bin(b["bytes"]):>10}  {b["path"]}')
        return 0
    _, conn = open_db(args)
    site.ensure(conn)      # so this backup can be told from another client's
    conn.close()
    try:
        r = backup.create(db, 'full' if args.full else 'essentials', Path(args.dir) if args.dir else None, args.keep)
    except backup.BackupError as exc:
        raise SystemExit(f'error: {exc}') from None
    print(f'wrote {r["path"]} ({fmt_bin(r["bytes"])}, {r["seconds"]} s)' + (f'; removed {len(r["removed"])} old' if r['removed'] else ''))
    print('the vault secret is not in it, on purpose: back up secrets/vault_secret separately', file=sys.stderr)
    return 0


def cmd_config(args) -> int:
    from . import hostconfig, reinstall
    db = Database(args.db)
    conn = db.connect()
    try:
        if args.config_cmd == 'list':
            for v in hostconfig.versions(conn, args.host):
                print(f'{v["config_id"]:>6}  {moment(v["captured_at"])}  {v["host"]:<24} '
                      f'{v["mounts"]} mounts, {v["shares"]} shares, {v["users"]} users, {v["links"]} links')
            return 0
        if args.config_cmd == 'diff':
            old, new = hostconfig.get(conn, args.old), hostconfig.get(conn, args.new)
            if not old or not new:
                raise SystemExit('no such version: see storageforge-index config list')
            for d in hostconfig.diff(old['body'], new['body']):
                print(f'== {d["name"]}')
                print('\n'.join(d['lines']))
            return 0
        if args.config_cmd == 'export':
            data = hostconfig.bundle(conn, [args.host] if args.host else None, args.id)
            Path(args.output).write_bytes(data)
            os.chmod(args.output, 0o600)
            print(f'wrote {args.output} ({fmt_bin(len(data))})')
            return 0
        v = hostconfig.get(conn, args.id) if args.id else hostconfig.for_rebuild(conn, args.host)
        if not v:
            raise SystemExit(f'nothing captured for {args.host}: scan it first')
        if v.get('instead_of'):
            print(f'using version {v["config_id"]}, from before the reinstall: version {v["instead_of"]["config_id"]} is a scan of '
                  'the new install. --id picks another', file=sys.stderr)
        from . import site
        text = site.stamp(conn, reinstall.script(v, conn))
        if args.output:
            Path(args.output).write_text(text, errors='surrogateescape')
            os.chmod(args.output, 0o755)
            print(f'wrote {args.output}', file=sys.stderr)
        else:
            sys.stdout.write(text)
        return 0
    finally:
        conn.close()


def _read_sig_file(path: str) -> str:
    """Read a .sig file as raw bytes (latin-1), capped at pqsign.MAX_TEXT, with no stripping or line-end translation."""
    from . import pqsign
    p = Path(path).expanduser()
    with open(p, 'rb') as f:
        raw = f.read(pqsign.MAX_TEXT + 1)
    if len(raw) > pqsign.MAX_TEXT:
        raise ValueError(f'{p}: signature is larger than {pqsign.MAX_TEXT} bytes')
    return raw.decode('latin-1')


def cmd_toolbox(args) -> int:
    """Toolbox catalog, custom entries, updates, host overrides, and staging."""
    from . import toolbox
    from .vault import actor_name
    db, conn = open_db(args)
    actor = actor_name()
    try:
        sub = args.toolbox_cmd
        if sub == 'catalog':
            rows = [toolbox.public(r) for r in toolbox.catalog(conn)]
            if getattr(args, 'json', False):
                print(json.dumps(rows, indent=2))
            else:
                for r in rows:
                    print('\t'.join((r['id'], r.get('category') or '-', r.get('trust') or '-', str(r.get('revision') or 0), r.get('summary') or '')))
            return 0
        if sub == 'show':
            row = toolbox.find(conn, args.tool)
            if not row:
                print(f'no such catalog entry: {args.tool}', file=sys.stderr)
                return 1
            out = toolbox.public(row, full=True)
            if row['source'] == 'custom':
                out['sign'] = toolbox.sign_command(args.tool)
            if getattr(args, 'json', False):
                print(json.dumps(out, indent=2))
            else:
                print(f'{out["id"]}  ({out["source"]}, {out["trust"]})  rev {out["revision"]}')
                print(out.get('summary') or '')
                if out.get('trust_why'):
                    print(f'trust: {out["trust_why"]}')
                if out.get('sign'):
                    print(f'sign:  {out["sign"]}')
            return 0
        if sub == 'custom-add':
            text = Path(args.file).expanduser().read_text(encoding='utf-8')
            sig = _read_sig_file(args.signature) if args.signature else None
            got = toolbox.save_custom(conn, text, sig, actor)
            print(f'{got["id"]}: {got["state"]} ({got["sha256"][:16]}) — {got["why"]}')
            return 0
        if sub == 'sign':
            sig = _read_sig_file(args.sigfile)
            got = toolbox.sign_custom(conn, args.tool, sig)
            print(f'{got["id"]}: {got["state"]} — {got["why"]}')
            return 0
        if sub == 'catalog-update':
            d = Path(args.dir).expanduser()
            if not d.is_dir():
                print(f'not a directory: {d}', file=sys.stderr)
                return 1
            man_path = d / 'catalog.json' if (d / 'catalog.json').is_file() else d / 'manifest.json'
            sig_path = Path(str(man_path) + '.sig')
            if not man_path.is_file() or not sig_path.is_file():
                print(f'{d}: expected catalog.json (or manifest.json) and its .sig file', file=sys.stderr)
                return 1
            manifest = man_path.read_text(encoding='utf-8')
            sig = _read_sig_file(str(sig_path))
            texts: dict[str, str] = {}
            entries_dir = d / 'entries' if (d / 'entries').is_dir() else d
            for p in sorted(entries_dir.iterdir()):
                if p.is_file() and p.suffix in ('.yaml', '.yml'):
                    texts[p.stem] = p.read_text(encoding='utf-8')
            got = toolbox.take_update(conn, manifest, sig, texts, actor)
            print(f'installed catalog update serial {got["serial"]} ({len(got["entries"])} entries)')
            return 0
        if sub == 'override':
            ov_cmd = args.override_cmd
            host = toolbox.host_name(conn, args.host)
            if ov_cmd == 'get':
                row = toolbox.override_row(conn, host, args.tool)
                if not row:
                    print(f'no override for {args.tool} on {host}')
                else:
                    sys.stdout.write(row['text'])
                return 0
            if ov_cmd == 'set':
                if not toolbox.find(conn, args.tool):
                    print(f'no such catalog entry: {args.tool}', file=sys.stderr)
                    return 1
                if not args.clear and not args.file:
                    raise ValueError('give an override YAML file or --clear')
                text = '' if args.clear else Path(args.file).expanduser().read_text(encoding='utf-8')
                got = toolbox.set_override(conn, host, args.tool, text, actor)
                print(f'cleared override for {args.tool} on {host}' if got is None else f'saved override for {args.tool} on {host} ({got["sha256"][:16]})')
                return 0
            return 2
        if sub == 'updates':
            rows = toolbox.updates(conn)
            if getattr(args, 'json', False):
                print(json.dumps(rows, indent=2))
            else:
                for u in rows:
                    print('\t'.join((u['host'], u['tool'], u['state'], u.get('why') or '')))
            return 0
        if sub == 'stage':
            if args.action == 'remove':
                got = toolbox.stage_remove(conn, args.host, args.tool, actor, with_data=bool(args.with_data))
                print(f'staged removal of {args.tool} on {got["host"]} as change plan #{got["plan_id"]}')
                return 0
            inputs = {}
            for item in args.input or []:
                if '=' not in item:
                    raise ValueError(f'--input expects KEY=VALUE, got {item!r}')
                k, v = item.split('=', 1)
                inputs[k.strip()] = v
            got = toolbox.stage(conn, args.host, args.tool, actor, method=args.method, inputs=inputs,
                                exposure=args.exposure, bind=args.bind, allow_from=args.allow_from,
                                accept_unsigned=bool(args.accept_unsigned))
            print(f'staged {args.tool} ({got["method"]}) on {got["host"]} as change plan #{got["plan_id"]}')
            return 0
        return 2
    except (LookupError, toolbox.CatalogError, ValueError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    finally:
        conn.close()


def cmd_sfnet(args) -> int:
    """StorageForge's own network: what the readings confirm, the signed directory, and the link program for a controller that is to be a member."""
    from . import alerts, deploy, pqsign, sfcontroller, sfnet, sfnetwork
    from .vault import actor_name
    if args.sfnet_cmd == 'link':
        sys.stdout.write(sfcontroller.LINK)          # no secret in it: the key is made where it runs
        return 0
    if args.sfnet_cmd == 'directory':
        dcmd = getattr(args, 'dir_cmd', 'show') or 'show'
        if dcmd == 'sign':
            ttl = max(sfnetwork.TTL[0], min(sfnetwork.TTL[1], int((args.hours or 24) * 3600)))
            db, conn, v = _vault(args)
            try:
                with v:
                    signer = deploy._signer(v)
                    pub = v.public_key(deploy.SIGNING_KEY)
                    pq_pub = deploy.ensure_pq_key(v)
                    rec = sfnetwork.sign_directory(
                        conn, signer, pub,
                        pq=pqsign.twin_signer(v, deploy.SIGNING_KEY), pq_public=pq_pub,
                        ttl=ttl, actor=actor_name(), public=bool(args.public),
                    )
                    _audit(db, conn, v, 'sfnet.directory.sign', 'ok', host=str(rec['directory']['seq']),
                           expires=rec['directory']['expires'], public=rec['public'])
                print(f'signed SFNet directory seq {rec["directory"]["seq"]} (expires {time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(rec["directory"]["expires"]))}, public={rec["public"]})')
                return 0
            except (deploy.DeployError, sfnet.NetworkError, ValueError) as exc:
                print(f'error: {exc}', file=sys.stderr)
                return 1
            finally:
                conn.close()
        db, conn = open_db(args)
        try:
            cached = sfnetwork.cached_directory(conn)
            if dcmd == 'show':
                if getattr(args, 'json', False):
                    if cached:
                        print(json.dumps(cached, indent=2))
                    else:
                        net = sfnetwork.load(conn)
                        print(json.dumps({'directory': sfnet.directory_payload(net) if net else None, 'signed': False}, indent=2))
                    return 0
                if not cached:
                    print('no signed SFNet directory yet')
                    return 0
                d = cached['directory']
                dual = 'Ed25519+ML-DSA-87' if cached.get('signer_mldsa87') and pqsign.BEGIN in str(cached.get('signature') or '') else 'Ed25519'
                print(f'seq {d["seq"]}  {d["range"]}  UDP {d["port"]}  {d["topology"]}  {dual}  public={cached.get("public")}  expires {time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(d["expires"]))}')
                for p in d.get('peers') or []:
                    print('\t'.join((p['host'], p['address'], p.get('endpoint') or 'roaming', (p.get('public_key') or '-')[:12])))
                return 0
            if dcmd == 'script':
                script = sfnet.directory_pull_script(
                    cached,
                    url=args.url,
                    mirrors=args.mirror,
                    base_url=alerts.settings(conn).get('report_url'),
                    require_pq=bool(args.require_pq),
                )
                sys.stdout.write(script)
                return 0
            return 2
        except (sfnet.NetworkError, ValueError) as exc:
            print(f'error: {exc}', file=sys.stderr)
            return 1
        finally:
            conn.close()
    if args.sfnet_cmd == 'paths':
        db, conn = open_db(args)
        try:
            got = sfnetwork.paths(conn)
            if getattr(args, 'json', False):
                print(json.dumps(got, indent=2, sort_keys=True))
                return 0
            if got['network'] is None:
                print('there is no StorageForge network yet')
                return 0
            print(f'path probe {"on" if got["measure"] else "off"}; ' + ('relaying: a pair is switched by its caller\'s probe, from the signed paths' if got['relaying'] else 'measured only: nothing is relayed'))
            for r in got['matrix']:
                print('\t'.join((f'{r["a"]} - {r["b"]}', r['state'], f'{r["rtt_ms"]} ms' if r['rtt_ms'] is not None else '-', f'by {r["by"]}', 'old' if r['stale'] else '')))
            for p in got['pairs']:
                via = [p['primary'], *p['backups']] if p['mode'] == 'relay' else p['candidates']
                print('\t'.join((f'{p["a"]} - {p["b"]}', f'direct {p["direct"]}', f'would be {p["mode"]}', ', '.join(via) or '-', p['why'])))
            for x in got['relays']:
                print('\t'.join((f'relay {x["relay"]}:{x["port"]}', ' - '.join(x['pair']), f'caller {x["caller"]}', 'in place' if x['placed'] else 'not in place yet')))
            for x in got['problems']:
                print(f'problem: {x}')
            return 0
        finally:
            conn.close()
    db, conn = open_db(args)
    try:
        st = sfnetwork.status(conn)
        if st['network'] is None:
            print('there is no StorageForge network yet')
            return 0
        print(f'{st["network"]["range"]}  UDP {st["network"]["port"]}  {st["network"]["topology"]}')
        for m in st['members']:
            if '(revoked' in m['host']:
                continue
            notes = [f'missing {", ".join(m["missing"])}'] if m.get('missing') else []
            notes += ['a different key than the one on record'] if m.get('key_changed') else []
            notes += [f'rotation: {m["rotation"]["step"]}'] if m.get('rotation') else []
            print('\t'.join((m['host'], m['address'], m['state'], (m.get('public_key') or '-')[:12], '; '.join(notes))))
        return 1 if any(m.get('key_changed') for m in st['members']) else 0
    finally:
        conn.close()


def cmd_operator_device(args) -> int:
    """Operator devices on the storage network (sfnetdevices.py): enrol, list, a path's profile, revoke, and the plan."""
    import getpass
    from . import sfnet, sfnetdevices
    from .vault import Vault, VaultError, actor_name
    db, conn = open_db(args)
    opener = lambda: Vault(db, conn).unlock()          # noqa: E731
    cmd = args.opdev_cmd or 'list'
    try:
        if cmd == 'list':
            got = sfnetdevices.listing(conn)
            if getattr(args, 'json', False):
                print(json.dumps(got, indent=2))
                return 0
            if not got['devices']:
                print('no operator device')
            for d in got['devices']:
                paths = '' if d['revoked'] else '  '.join(f'{s.upper()}: {p["hub"]} {p["address"]} {"handshake " + time.strftime("%Y-%m-%d %H:%M", time.gmtime(p["handshake"])) if p["handshake"] else "no handshake"}'
                                                         for s, p in d['paths'].items())
                print('\t'.join((str(d['id']), d['name'], d['username'], 'revoked' if d['revoked'] else f'not in use: {d["suspended"]}' if d['suspended'] else 'in use', paths)))
            return 0
        if cmd == 'add':
            d = sfnetdevices.enrol(conn, f'cli:{actor_name()}', args.name, args.user or getpass.getuser(), args.public_key, args.hub_a, args.hub_b, bool(args.make_key), opener)
            _audit(db, conn, None, 'sfnet.device.enrol', 'ok', host=d['name'], id=d['id'], hub_a=d['hub_a'], hub_b=d['hub_b'], key_made_here=bool(d['key_made_here']))
            print(f'device {d["id"]} {d["name"]}: path A {d["address_a"]} through {d["hub_a"]}, path B {d["address_b"]} through {d["hub_b"]}. '
                  'Save the device plan (operator-device plan --rollback N), run it, then take each profile')
            return 0
        if cmd == 'revoke':
            d = sfnetdevices.revoke(conn, args.id, f'cli:{actor_name()}')
            _audit(db, conn, None, 'sfnet.device.revoke', 'ok', host=d['name'], id=d['id'])
            print(f'device {d["id"]} {d["name"]} revoked: the next device plan takes it off its hubs')
            return 0
        if cmd == 'profile':
            d = sfnetdevices.get(conn, args.id)
            # the shell on the controller is its operator's: the profile is written for the person the device was enrolled for
            out = sfnetdevices.profile(conn, d['id'], args.side, d['username'], opener)
            _audit(db, conn, None, 'sfnet.device.profile', 'ok', host=str(d['id']), side=args.side, hub=out['hub'])
            sys.stdout.write(out['config'])
            return 0
        if cmd == 'plan':
            made = sfnetdevices.plan(conn, f'cli:{actor_name()}', args.rollback, opener)
            _audit(db, conn, None, 'sfnet.device.plan', 'ok', host=str(made['plan_id'] or ''), tasks=made['tasks'])
            print(f'saved plan {made["plan_id"]}: {made["tasks"]} steps' if made['plan_id'] else 'nothing to plan: every hub and member is as it should be')
            return 0
        return 2
    except (sfnet.NetworkError, VaultError, LookupError, PermissionError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    finally:
        conn.close()


def _branding_body(args) -> dict:
    """site init's --display-name, --logo and --favicon as branding.save takes them. A file's type is read from its name: .svg or .png."""
    body = {}
    if getattr(args, 'display_name', None):
        body['name'] = args.display_name
    for kind in ('logo', 'favicon'):
        path = getattr(args, kind, None)
        if path:
            ctype = {'.svg': 'image/svg+xml', '.png': 'image/png'}.get(Path(path).suffix.lower())
            if not ctype:
                raise SystemExit(f'--{kind} is an .svg or .png file')
            body[kind] = {'type': ctype, 'data': base64.b64encode(Path(path).read_bytes()).decode('ascii')}
    return body


def cmd_site(args) -> int:
    from . import backup, branding, reset, site, users
    from .alerts import set_setting
    from .vault import POLICY_KEY, actor_name
    if args.site_cmd == 'archive':
        try:
            r = reset.archive(Database(args.db), args.archive or os.environ.get('STORAGEFORGE_ARCHIVE_DIR'))
        except backup.BackupError as exc:
            raise SystemExit(f'error: {exc}') from None
        print(f'{r["archive"]}: it holds the keys and their secret, so move it off this machine')
        return 0
    db, conn = open_db(args)
    try:
        if args.site_cmd == 'init':
            if site.name(conn):
                raise SystemExit(f'this database is already {site.name(conn)}')
            db, conn2, v = _vault(args)
            with v:
                site.ensure(conn)
                print(f'{site.rename(conn, args.name, actor_name())} only takes keys generated in its vault')
                set_setting(conn, POLICY_KEY, 'generate-only', actor_name())
                _audit(db, conn2, v, 'site.created', name=args.name)
            conn2.close()
            brand = _branding_body(args)
            if brand:                          # what the web UI shows as its own name and logo (white label); left out, it shows none
                try:
                    shown = branding.save(conn, brand, actor_name())
                except ValueError as exc:
                    raise SystemExit(f'error: {exc} (the site is made: set it later in Preferences → Name and logo)') from None
                print(f'The web UI shows {shown["name"]!r}' if shown['name'] else 'The web UI shows no name', '(with a logo)' if shown['logo'] else '')
            if not users.count(conn):
                print('Sign-in accounts are the sign-in service\'s: storageforge-index authelia user add <name> --role admin')
        elif args.site_cmd == 'rename':
            print(site.rename(conn, args.name, actor_name()))
        elif args.site_cmd == 'status':
            st = site.status(conn)
            print('\t'.join(str(st[k]) for k in ('name', 'hosts', 'last_scan', 'alerts', 'last_backup')))
        elif args.site_cmd == 'fingerprints':
            for row in site.fingerprints(conn):
                print('\t'.join(row))
        else:
            print(f'{site.name(conn) or "(no name)"}  {site.ensure(conn)}')
        return 0
    finally:
        conn.close()


def cmd_features(args) -> int:
    """The feature switches of Admin → Features (features.py): list them, or set which are on. Audited, as the web UI's are."""
    from . import features
    db, conn = open_db(args)
    try:
        if args.features_cmd in ('set', 'on', 'off'):
            from .vault import actor_name
            try:
                if args.features_cmd == 'set':
                    wanted = features.off_from_names(args.names)
                else:
                    names = set(features.off_from_names(','.join(args.names)) ^ set(features.SWITCHABLE))     # the names given, checked
                    now = features.off(conn)
                    wanted = now - names if args.features_cmd == 'on' else now | names
                got = features.save(conn, wanted, actor_name())
            except ValueError as exc:
                _audit(db, conn, None, 'settings.features', 'denied', why=str(exc))
                raise SystemExit(f'error: {exc}') from None
            _audit(db, conn, None, 'settings.features', off=got['off'], turned_off=got['turned_off'], turned_on=got['turned_on'])
        st = features.state(conn)
        if args.json:
            print(json.dumps(st, indent=2))
        else:
            for f in st['features']:
                notes = [f'needs {", ".join(f["needs"])}'] if f['needs'] else []
                print('\t'.join((f['name'], 'on' if f['on'] else 'off', '; '.join(notes + f['blockers']))).rstrip())
        return 0
    finally:
        conn.close()


def cmd_reset(args) -> int:
    from . import backup, reset
    if not args.yes:
        print(f'This archives everything of the current site and starts "{args.site_name}" with an empty database, a '
              'new vault and a new vault secret. Stop the server first (docker compose stop storageforge proxy), then '
              'rerun with --yes.', file=sys.stderr)
        return 2
    try:
        r = reset.run(Database(args.db), args.site_name, args.archive or os.environ.get('STORAGEFORGE_ARCHIVE_DIR'),
                      args.abandon_deployed)
    except backup.BackupError as exc:
        raise SystemExit(f'error: {exc}') from None
    print(f'{r["name"]} is ready. The old site is in {r["archive"]}: it holds the old keys and their secret, so move it '
          'off this machine.')
    if r['abandoned']:
        print(f'warning: {r["abandoned"]} deployment(s) are still on the old machines; see left-behind.json', file=sys.stderr)
    if r['left']['keys_on_hosts']:
        print(f'{len(r["left"]["keys_on_hosts"])} key binding(s) mean old public keys are still in authorized_keys over '
              'there; see left-behind.json', file=sys.stderr)
    if not r['secret_installed']:
        print('Switch the server to the value of STORAGEFORGE_VAULT_NEW_SECRET before starting it: this command could not, so '
              'STORAGEFORGE_VAULT_SECRET or its secret file still holds the old one.')
    print('Back up the new vault secret: backups never contain it.')
    if r['secret_installed']:
        print('If ./secrets/vault_secret exists on the Docker host, delete it: it is the old secret, and the stack will not start until it is gone.')
    if r.get('sign_in'):
        print('The old site\'s people left with it (the archive\'s sign-in folder): nobody can sign in until the first admin is added:')
    else:
        print('Add the first admin of the new site to the sign-in service:')
    print('    storageforge-index authelia user add NAME --role admin --email ADDRESS')
    return 0


def cmd_restore(args) -> int:
    from . import backup
    if not args.yes:
        print(f'This replaces the database with {args.file}. Stop the server first '
              '(docker compose stop storageforge), then rerun with --yes.', file=sys.stderr)
        return 2
    try:
        r = backup.restore(Database(args.db), args.file)
    except backup.BackupError as exc:
        raise SystemExit(f'error: {exc}') from None
    if r['warning']:
        print(f'warning: {r["warning"]}', file=sys.stderr)
    print(f'restored {r["restored"]}: {r["keys"]} key(s), {r["files"]:,} indexed files.'
          + (f' Previous database kept as {r["previous"]}' if r['previous'] else ''))
    if not r['files']:
        print('an essentials backup: start the server and the next scans rebuild the file index', file=sys.stderr)
    return 0


def cmd_rotate(args) -> int:
    """Every key StorageForge holds, changed: see rotation.py. Without --apply it says what it would do and changes nothing."""
    from . import rotation
    from .vault import actor_name
    db, conn = open_db(args)
    if not args.apply:
        p = rotation.plan(db, conn)
        print('Would change, with --apply:')
        for k in p['keys']:
            where = ', '.join(f'{h["user"]}@{h["host"]}' for h in k['hosts']) or 'no binding uses it on a scanned host: left alone'
            print(f'  SSH key {k["key"]} ({k["fingerprint"]}): {where}')
            if k['elsewhere']:
                print(f'    WARNING: it is also in authorized_keys of {", ".join(k["elsewhere"])}, where no binding uses it: '
                      'a rotation leaves it there, so take it out by hand or bind it first')
        print(f'  end {p["sessions"]} web session(s), revoke {p["invites"]} unused invite(s)')
        if os.environ.get('STORAGEFORGE_VAULT_NEW_SECRET'):
            print('  wrap every vault key under STORAGEFORGE_VAULT_NEW_SECRET')
        print('Cannot change from here, so do these by hand:')
        for m in p['manual']:
            print(f'  {m["what"]}: {m["how"]}')
        if p['device_credentials']:
            print(f'  ({p["device_credentials"]} device credential(s) are stored)')
        return 0
    new = os.environ.get('STORAGEFORGE_VAULT_NEW_SECRET', '').encode() or None
    if new and len(new) < 32:
        print('the new vault secret needs 32 characters or more', file=sys.stderr)
        return 1
    r = rotation.apply(db, conn, actor_name(), new, set(args.key) if args.key else None)
    bad = 0
    for k in r['results']:
        state = {True: 'changed', False: 'NOT changed', None: 'left alone'}[k['ok']]
        print(f'SSH key {k["key"]}: {state}')
        for step in k['steps']:
            print(f'  {step}')
        bad += k['ok'] is False
    print(f'ended {r["sessions_ended"]} web session(s), revoked {r["invites_revoked"]} invite(s)')
    if r['vault_rewrapped'] is not None:
        print(f'rewrapped {r["vault_rewrapped"]} key(s): put the new secret in secrets/vault_secret and restart now')
    print('Still to do by hand:')
    for m in r['manual']:
        print(f'  {m["what"]}: {m["how"]}')
    return 1 if bad else 0


def cmd_prune(args) -> int:
    db, conn = open_db(args)
    r = db.prune(conn, change_days=args.days, max_change_rows=args.max_rows)
    print(f'removed {r["changes"]:,} change rows, {r["denied"]:,} old unreadable-folder rows, {r["jobs"]:,} old jobs')
    if args.vacuum:
        print('vacuuming (rewrites the file; needs as much free space as the database)…', file=sys.stderr)
        db.vacuum(conn)
    return 0


def _host_keys(args, db, conn) -> int:
    from . import authkeys
    from .vault import Vault, actor_name
    if args.hosts_cmd == 'keys':
        found = authkeys.report(conn, args.host)
        for h in found:
            for k in h['keys']:
                print(f'{h["host"]:<20} {k["user"]:<14} {k["fingerprint"]}  {k["known"] or "UNKNOWN":<8} {k["comment"]}')
            if h['unreadable']:
                print(f'{h["host"]:<20} could not read the keys of: {", ".join(h["unreadable"])}')
        return 1 if any(not k['known'] for h in found for k in h['keys']) else 0
    if args.hosts_cmd == 'allow-key':
        authkeys.allow(conn, args.fingerprint, args.note or '', actor_name())
    else:
        authkeys.disallow(conn, args.fingerprint, actor_name())
    with Vault(db, conn).unlock() as v:
        _audit(db, conn, v, f'hosts.{args.hosts_cmd}', fp=args.fingerprint, note=getattr(args, 'note', None))
    return 0


def _host_packages(args, conn) -> int:
    from . import pkglist
    try:
        if args.script:
            out = pkglist.script_for(conn, args.host)
            if args.output:
                Path(args.output).write_text(out)
                os.chmod(args.output, 0o755)
                print(f'wrote {args.output}: run it on the other machine, then again with --apply', file=sys.stderr)
            else:
                sys.stdout.write(out)
            return 0
        pk = pkglist.for_host(conn, args.host)
        other = pkglist.for_host(conn, args.against) if args.against else None
    except LookupError as exc:
        print(exc, file=sys.stderr)
        return 1
    if not pk or (args.against and not other):
        print(f'{args.against if pk else args.host} has no package list: scan it again with this version', file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(pkglist.compare(pk, other) if other else pk, indent=2))
        return 0
    if not other:
        print(f'{pk["host"]}: {pk.get("distro") or "unknown"} {pk.get("version") or ""}, {pk.get("pm") or "no package manager"}, '
              f'{len(pk["packages"])} package(s) {"installed on purpose" if pk["basis"] == "manual" else "(every package)"}'
              + ('' if pk.get('complete') else ', list cut short'))
        if pk.get('mode') == 'image':
            print(f'  image-based: these are layered onto {pk.get("image_ref") or "its image"}, which is not copied')
        elif pk.get('mode') == 'readonly':
            print(f'  read-only system: its {pk.get("base_packages", 0)} packages are the vendor\'s image, so only its apps are listed')
        elif pk.get('mode') == 'transactional':
            print('  transactional: packages go on through transactional-update, then a reboot')
        holds, back = set(pk.get('holds') or []), set(pk.get('backports') or [])
        for name in pk['packages']:
            print(f'  {name}' + ('  (held)' if name in holds else '') + ('  (backports)' if name in back else ''))
        for f in pk.get('foreign') or []:
            v = (pk.get('foreign_versions') or {}).get(f)
            print(f'  {f}{" " + v if v else ""}  (no package source)')
        for f in pk['flatpak']:
            print(f'  flatpak {f["id"]}  {f.get("origin") or ""}')
        for x in pk['snap']:
            print(f'  snap {x["name"]}  {x.get("confinement") or ""}')
        for r in pk['repos']:
            print(f'  source {r["where"]}: {r["url"]}')
        return 0
    c = pkglist.compare(pk, other)
    if not c['comparable']:
        print(f'{pk["host"]} uses {pk.get("pm")} and {other["host"]} {other.get("pm")}: package names can\'t be compared', file=sys.stderr)
        return 1
    print(f'{c["both"]} package(s) on both')
    for label, key in ((f'only on {pk["host"]}', 'only_a'), (f'only on {other["host"]}', 'only_b'),
                       (f'flatpak only on {pk["host"]}', 'flatpak_only_a'), (f'flatpak only on {other["host"]}', 'flatpak_only_b'),
                       (f'snap only on {pk["host"]}', 'snap_only_a'), (f'snap only on {other["host"]}', 'snap_only_b'),
                       (f'sources only on {pk["host"]}', 'repos_only_a'), (f'sources only on {other["host"]}', 'repos_only_b')):
        if c[key]:
            print(f'{label}: {" ".join(c[key])}')
    return 1 if c['only_a'] or c['only_b'] else 0


def _kv(pairs) -> dict:
    out = {}
    for pair in pairs or []:
        k, sep, v = pair.partition('=')
        if not sep:
            raise ValueError(f'--set takes field=value, not {pair!r}')
        out[k.strip()] = v.strip()
    return out


def _vm_key(conn, args, params: dict):
    """--key NAME: a vault key's public half as the login key. Public keys are readable without unlocking the vault."""
    if getattr(args, 'key', None):
        pub = conn.scalar('SELECT public_key FROM ssh_keys WHERE name = :n', {'n': args.key})
        if not pub:
            raise ValueError(f'there is no vault key {args.key}')
        params['ssh_key'] = ' '.join(pub.split()[:2])      # its comment may hold characters a login key field refuses


def _print_check(conn, changes, pid):
    c = changes.check(conn, changes.get_plan(conn, pid))
    for t in c['tasks']:
        print(f'  {t["task"]}. {t["title"]}' + (f'  [{t["host"]}]' if t.get('host') else ''))
        for it in t['items']:
            print(f'       {it["level"]:<5} {it["text"]}')
    return c


def cmd_vm(args) -> int:
    from . import changes, pkglist, steps_vm
    _, conn = open_db(args)
    actor = f'cli:{os.environ.get("USER", "?")}'
    try:
        if args.vm_cmd == 'images':
            for k, row in steps_vm.IMAGES.items():
                print(f'{k:<12} {row[0]:<22} {row[1]}')
            return 0
        if args.vm_cmd == 'specs':
            for sp in steps_vm.specs(conn):
                vals = ' '.join(f'{k}={v}' for k, v in sp.items() if k not in ('name', 'builtin', 'note', 'ssh_key'))
                print(f'{sp["name"]:<14} {"built in" if sp["builtin"] else "yours":<9} {vals}' + (f'  ({sp["note"]})' if sp.get('note') else ''))
            return 0
        if args.vm_cmd == 'spec':
            body = _kv(args.set)
            if args.note:
                body['note'] = args.note
            if args.key:
                _vm_key(conn, args, body)
            sp = steps_vm.save_spec(conn, args.name, body, actor)
            print(f'saved spec {sp["name"]}')
            return 0
        if args.vm_cmd == 'spec-remove':
            steps_vm.delete_spec(conn, args.name, actor)
            print(f'removed spec {args.name}')
            return 0
        if args.vm_cmd == 'create':
            params = {'name': args.name, 'spec': args.spec or '', 'image': args.image or '', **_kv(args.set)}
            _vm_key(conn, args, params)
            pid = changes.save_plan(conn, {'name': args.plan or f'VM {args.name} on {args.host}',
                                           'tasks': [{'type': 'vm-create', 'host': args.host, 'params': params}]}, actor)
            print(f'saved change plan #{pid}:')
            c = _print_check(conn, changes, pid)
            print(f'next: storageforge-index plan script {pid} -o vm.sh, read it, then run it on {args.host} (it reports unless --apply)')
            return 1 if c['crit'] else 0
        if args.vm_cmd == 'copy':
            from . import steps_kvm
            plan = steps_kvm.copy_plan(conn, args.source, args.name, args.to, name=args.as_name or '', pool=args.pool or '', live=args.live,
                                       start=args.start, keep_macs=args.keep_macs, network=args.network or '')
            pid = changes.save_plan(conn, {'name': args.plan or plan['name'], 'tasks': plan['tasks']}, actor)
            print(f'saved change plan #{pid}: {plan["name"]}')
            if plan['skipped']:
                print(f'not copied (not disks): {", ".join(plan["skipped"])}')
            c = _print_check(conn, changes, pid)
            print(f'next: deploy #{pid} from StorageForge (Changes tab, or deploy plan {pid}): the disks go by a send of their own, '
                  f'which a script run by hand cannot make')
            return 1 if c['crit'] else 0
        if args.vm_cmd == 'clone':
            pk = pkglist.for_host(conn, args.source)
            if not pk:
                raise ValueError(f'{args.source} has no package list: scan it again with this version')
            image = args.image or steps_vm.image_for(pk.get('distro'), pk.get('version'))
            if not image:
                raise ValueError(f'no image in the catalog for {pk.get("distro")} {pk.get("version") or ""}: give one with --image (see vm images)')
            name = args.name or f'{moves_slug(pk["host"])}-copy'
            params = {'name': name, 'spec': args.spec or ('test-copy' if args.test else 'server'), 'image': image, **_kv(args.set)}
            if args.template:       # the short form of --set cloudinit=NAME
                if params.get('cloudinit', args.template) != args.template:
                    raise ValueError(f'--template {args.template} and --set cloudinit={params["cloudinit"]} name two templates: give one')
                params['cloudinit'] = args.template
            if 'data_disks' not in params:
                params['data_disks'] = _data_disks(conn, pk['host'])
            if 'user' not in params:
                # the login of the VM takes the first free UID, 1000 on most images: named after the first person on the
                # source, it gets the same UID, so the accounts step and the owners of copied files agree with it
                first = _first_user(conn, pk['host'])
                if first:
                    params['user'] = first
                    print(f'the VM login is {first}, as on {pk["host"]}, so it gets the same UID')
            if pk.get('needs_level') and 'cpu' not in params:
                # packages built for x86-64-v3 or v4 need those instructions in the VM, which a named CPU model may hide
                params['cpu'] = 'host-passthrough'
                print(f'the packages of {pk["host"]} are built for x86-64-v{pk["needs_level"]}: the VM gets the CPU of its host (host-passthrough)')
            if pk.get('arch') and pk['arch'] != 'amd64':
                print(f'{pk["host"]} is {pk["arch"]}: the VM is amd64, and its packages come by name, built for it')
            if args.test:
                params['network'] = steps_vm.ISOLATED
            _vm_key(conn, args, params)
            first = changes.save_plan(conn, {'name': args.plan or f'Copy {pk["host"]} to {name}: the VM',
                                             'tasks': [{'type': 'vm-create', 'host': args.host, 'params': params}]}, actor)
            print(f'saved change plan #{first} (the VM on {args.host}):')
            c = _print_check(conn, changes, first)
            print(f'next: run #{first} on {args.host}; bind a vault key to {name} and scan it; then')
            print(f'      storageforge-index clone {pk["host"]} --to {name}' + (' --test' if args.test else '') + (f' --skip {args.skip}' if args.skip else '')
                  + '   (packages, accounts, data disks and files, as plans to check and run)')
            return 1 if c['crit'] else 0
    except (ValueError, LookupError) as exc:
        print(exc, file=sys.stderr)
        return 1
    return 2


def cmd_cloudinit(args) -> int:
    """`storageforge-index cloudinit ...`: cloud-init templates, through the functions the web uses (cloudinit_store.py). Saves and
    removes are audited in the CLI's actor format, with the name, the version and the hash, never the body."""
    from . import cloudinit, cloudinit_store as store
    db, conn = open_db(args)
    with closing(conn):
        return _cloudinit(args, db, conn, cloudinit, store)


def _cloudinit(args, db, conn, cloudinit, store) -> int:
    a = args.ci_cmd
    try:
        if a == 'list':
            for t in store.listing(conn, removed=args.removed):
                if t['builtin']:
                    print(f'{t["name"]:<24} {"":<5} {t["note"]}')
                    continue
                gone = '  (removed)' if t['removed_at'] else ''
                uses = f'  used by {t["used_by"]} saved plan{"" if t["used_by"] == 1 else "s"}' if t['used_by'] else ''
                print(f'{t["name"]:<24} v{t["current_version"]:<4} {when(t["newest"]["created_at"])} {t["newest"]["author"]}'
                      + (f'  {t["note"]}' if t['note'] else '') + uses + gone)
            return 0
        if a == 'show':
            t = store.get(conn, args.name, args.version)
            if t['builtin']:
                print(json.dumps(t, indent=2) if args.json else f'{t["name"]}: {t["note"]} ({", ".join(t["flavours"])})')
                return 0
            if args.json:
                print(json.dumps(t['template'], indent=2, ensure_ascii=False))
                return 0
            print(f'{t["name"]} v{t["version"]}' + ('  (removed)' if t['removed_at'] else ''))
            for v in t['versions']:
                print(f'  v{v["version"]:<4} {when(v["created_at"])} {v["author"]:<12} {v["sha256"][:12]}' + (f'  {v["note"]}' if v['note'] else ''))
            print(json.dumps(t['template'], indent=2, ensure_ascii=False))
            return 0
        if a == 'save':
            import yaml
            with open(args.file, encoding='utf-8') as f:
                text = f.read(1 << 20)
            body = yaml.safe_load(text)         # JSON is YAML too
            if not isinstance(body, dict):
                raise ValueError(f'{args.file} does not hold a template: an object of its fields, in JSON or YAML')
            res = store.save(conn, args.name, body, f'cli:{os.environ.get("USER", "?")}', args.note or '')
            _audit(db, conn, None, 'cloudinit.template.save', name=res['name'], version=res['version'], sha256=res['sha256'])
            for w in res['warnings']:
                print(f'warn: {w}', file=sys.stderr)
            print(f'saved {res["name"]} v{res["version"]} (sha256 {res["sha256"]})')
            return 0
        if a == 'remove':
            if args.version:
                res = store.delete_version(conn, args.name, args.version)
                _audit(db, conn, None, 'cloudinit.template.remove', name=res['name'], version=res['version'])
                print(f'deleted {res["name"]} v{res["version"]}')
                return 0
            res = store.remove(conn, args.name, f'cli:{os.environ.get("USER", "?")}')
            _audit(db, conn, None, 'cloudinit.template.remove', name=res['name'])
            print(f'removed {res["name"]}: {res["message"]}')
            return 0
        if a == 'compare':
            for line in store.compare(conn, args.name, args.a, args.b)['changes']:
                print(line)
            return 0
        if a == 'render':
            name, _, ver = args.name.partition('@')
            if ver and not ver.isdigit():
                raise ValueError(f'{args.name}: give NAME or NAME@VERSION')
            vm = {'name': args.vm} if args.vm else {}
            r = store.preview(conn, name=name, version=int(ver) if ver else None, target=args.target, values=_kv(args.set), vm=vm)
            for it in r['items']:
                print(f'{it["level"]}: {it["text"]}', file=sys.stderr)
            if r['qm']:
                print('qm set ' + ' '.join(r['qm']['set']) + (f'   (--sshkeys a file holding: {r["qm"]["sshkeys"]})' if r['qm']['sshkeys'] else ''))
            files = {k: v for k, v in r['files'].items() if v is not None}
            if args.out:
                os.makedirs(args.out, mode=0o700, exist_ok=True)
                for k, v in files.items():
                    with open(os.path.join(args.out, k), 'w', encoding='utf-8') as f:
                        f.write(v)
                    print(f'wrote {os.path.join(args.out, k)} (sha256 {r["sha256"][k]})')
                if r['slots']:
                    print(f'the slots stay as markers: {", ".join(r["slots"])}')
                return 0
            for k, v in files.items():
                print(f'--- {k} (sha256 {r["sha256"][k]})')
                print(v, end='' if v.endswith('\n') else '\n')
            return 0
    except cloudinit.TemplateError as exc:
        for p in exc.problems:
            print(p, file=sys.stderr)
        return 1
    except (ValueError, LookupError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 1
    return 2


def _first_user(conn, host: str) -> str | None:
    """The account of the first person on a host: the lowest UID from 1000, as a VM login name allows."""
    from . import hostconfig
    users = (hostconfig.build(conn, host).get('accounts') or {}).get('users') or []
    people = sorted((u for u in users if 1000 <= int(u.get('uid') or 0) < 60000), key=lambda u: int(u['uid']))
    name = people[0]['name'] if people else None
    return name if name and re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', name) else None


def _data_disks(conn, host: str) -> str:
    """One data disk per data filesystem of the source, half again as large as what it holds (at least 5 GiB), in the
    order clone maps them."""
    from . import hostconfig
    from .moves import hosts
    rec = hostconfig.build(conn, host)
    sizes, seen = [], set()
    hs = hosts(conn)
    used = {m['target']: m.get('used') or 0 for m in (hs.get(rec['host']) or {}).get('mounts') or []}
    for m in sorted((m for m in rec.get('mounts') or [] if m['kind'] == 'device'), key=lambda m: len(m['target'])):
        if m['spec'] in seen:
            continue
        seen.add(m['spec'])
        sizes.append(str(max(5, -(-int(used.get(m['target'], 0) * 1.5) // 2**30))))
    return ','.join(sizes)


def cmd_clone(args) -> int:
    from . import changes, clone
    _, conn = open_db(args)
    if getattr(args, 'report', False):
        print(json.dumps(clone.report(conn, args.source, args.to), indent=2))
        return 0
    if getattr(args, 'cutover', False):
        res = clone.cutover(conn, args.source, args.to, f'cli:{os.environ.get("USER", "?")}')
        print(f'cutover {res["source"]} -> {res["target"]}: run these in this order, each reports first')
        for i, o in enumerate(res['order'], 1):
            print(f'  {i}. {"change" if o["kind"] == "changes" else "moves"} plan #{o["id"]} "{o["name"]}": {o["what"]}')
        print(res['plan']['notes'])
        return 0
    if getattr(args, 'image', None):
        res = clone.disk_image(conn, args.source, args.image, actor=f'cli:{os.environ.get("USER", "?")}')
        print(f'saved disk-image plan #{res["plan_id"]}: {res["source"]} -> {res["dest"]}')
        return 0
    mapping = {}
    for pair in args.map or []:
        k, sep, v = pair.partition('=')
        if not sep or not k.startswith('/') or not v.startswith('/dev/'):
            print(f'--map takes /source/mount=/dev/device, not {pair!r}', file=sys.stderr)
            return 2
        mapping[k.rstrip('/') or '/'] = v
    files = args.files if args.files in clone.LEVELS else [p.strip() for p in args.files.split(',') if p.strip()]
    try:
        built = clone.build(conn, args.source, args.to, packages=not args.no_packages, skip=args.skip or '', accounts=not args.no_accounts,
                            shares=not args.no_shares, storage=mapping or 'auto', files=files, mode='migrate' if args.migrate else 'test',
                            snapshots=not args.no_snapshots, services=not args.no_services)
    except (LookupError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f'{built["source"]} → {built["target"]} ({built["mode"]})')
    if built['risks']:
        print('Data at risk:')
        for r in built['risks']:
            print(f'  {r["level"]:<5} {r["text"]}')
    for n in built['not_carried']:
        print(f'  not copied: {n}')
    for n in built['notes']:
        print(f'  note: {n}')
    if args.dry_run:
        print(json.dumps(built['plans'], indent=2))
        return 0
    saved = clone.save(conn, built, f'cli:{os.environ.get("USER", "?")}')
    crit = 0
    for key, label in (('changes', 'the copy'), ('files', 'its files (a Moves plan)'), ('after', 'the snapshot after')):
        if key in saved:
            print(f'saved {"move" if key == "files" else "change"} plan #{saved[key]}: {label}')
            if key != 'files':
                crit += _print_check(conn, changes, saved[key])['crit']
    order = ' → '.join(f'{"moves" if k == "files" else "plan"} script {saved[k]}' for k in ('changes', 'files', 'after') if k in saved)
    print(f'run them in this order: {order}. Each reports unless --apply; formatting also needs --destructive')
    if 'files' in saved:
        print(f'scan {built["target"]} again after the first and before writing the moves script: its new mounts are where the files go')
    return 1 if crit else 0


def moves_slug(name: str) -> str:
    from .moves import host_slug
    return host_slug(name)


def cmd_hosts(args) -> int:
    if getattr(args, 'hosts_cmd', None) == 'rekey':
        return _rekey_host(args)
    db, conn = open_db(args)
    if getattr(args, 'hosts_cmd', None) in ('keys', 'allow-key', 'disallow-key'):
        return _host_keys(args, db, conn)
    if getattr(args, 'hosts_cmd', None) == 'packages':
        return _host_packages(args, conn)
    if getattr(args, 'hosts_cmd', None) == 'paths':
        return _host_paths(args, db, conn)
    if getattr(args, 'hosts_cmd', None) == 'remove':
        from .retire import retire
        from .vault import Vault, VaultError
        # The host is found without regard to case, but retire() compares the name as it is given: hand it the stored spelling.
        name = conn.scalar('SELECT hostname FROM hosts WHERE lower(hostname) = lower(:h)', {'h': args.name}) or args.name
        try:
            gone = retire(conn, name, args.keep_design)
        except (LookupError, ValueError) as exc:
            print(exc, file=sys.stderr)
            return 1
        try:
            with Vault(db, conn).unlock() as v:
                _audit(db, conn, v, 'hosts.retire', host=name, **gone)
        except VaultError:
            _audit(db, conn, None, 'hosts.retire', host=name, **gone)
        stays = gone.pop('still_on_host', None)
        kex = gone.pop('kex_exception', None)
        print(f'retired {args.name}: ' + ', '.join(f'{v} {k}' for k, v in gone.items()))
        if kex:
            print(f'its SSH key exchange exception went with it (granted by {kex["granted_by"]}: {kex["reason"]})')
        if stays:
            print(f'note: {stays}')
        return 0
    rows = conn.all("""SELECT h.hostname, h.ip_address, h.last_scanned_at,
                              (SELECT count(*) FROM mounts m WHERE m.host_id = h.host_id AND m.scan_state = 'indexed'),
                              (SELECT count(*) FROM file_records f JOIN mounts m ON m.mount_id = f.mount_id WHERE m.host_id = h.host_id),
                              (SELECT coalesce(sum(f.file_size_bytes), 0) FROM file_records f JOIN mounts m ON m.mount_id = f.mount_id
                               WHERE m.host_id = h.host_id)
                       FROM hosts h ORDER BY h.hostname""")
    if not rows:
        print('No hosts indexed yet. Run: storageforge-index scan --host <host> --user <user> --key <path>', file=sys.stderr)
        return 1
    for hn, ip, last, mounts, files, size in rows:
        print(f'{hn:<28} {ip or "—":<16} scanned {when(epoch(last))}  {mounts} mounts  {files:,} entries  {fmt_bin(size)}')
    return 0


def _host_paths(args, db, conn) -> int:
    """`hosts paths HOST [add|remove|order|test]` (hostpaths.py): the addresses a host is reached at, in the order they are tried."""
    from . import hostpaths
    from .vault import VaultError, actor_name
    try:
        if args.verb in ('add', 'remove', 'test') and not args.args:
            raise ValueError(f'{args.verb}: name the path (an address, address:port or its id)')
        if args.verb == 'add':
            address, _, port = args.args[0].rpartition(':') if args.args[0].count(':') == 1 else (args.args[0], '', '')
            res = hostpaths.add(conn, args.host, address, int(port) if port else args.port, actor_name())
            _audit_any(db, conn, 'host.path.add', host=res['host'], address=res['address'], port=res['port'])
            print(f'added {res["label"]} {res["address"]}:{res["port"]} to {res["host"]}: test it before it is used '
                  f'(storageforge-index hosts paths {res["host"]} test {res["path_id"]})')
            return 0
        if args.verb == 'remove':
            res = hostpaths.remove(conn, args.host, args.args[0])
            _audit_any(db, conn, 'host.path.remove', host=res['host'], address=res['address'], port=res['port'])
            print(f'removed {res["address"]}:{res["port"]} from {res["host"]}')
            return 0
        if args.verb == 'order':
            res = hostpaths.reorder(conn, args.host, args.args)
            _audit_any(db, conn, 'host.path.order', host=res['host'], order=res['order'])
            print('order set' if res['order'] else 'back to the default order')
            return 0
        if args.verb == 'test':
            res = hostpaths.test(db, conn, args.host, args.args[0], actor_name())
            print(f'{res["address"]}:{res["port"]}: ' + ('the pinned host key answered and the login worked; the path is used from now on' if res['ok']
                                                          else f'{res["failure"]}: {res["error"]}'))
            return 0 if res['ok'] else 1
        got = hostpaths.listing(conn, args.host)
    except (LookupError, ValueError, VaultError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(got, indent=2))
        return 0
    print(f'{got["host"]}' + ('  (storage network only)' if got['require_sfnet'] else ''))
    for n, p in enumerate(got['paths'], 1):
        state = ('own address' if p['own'] else p['source']) + ('' if p['usable'] else ', not used: ' + ('untested' if not p['verified'] else 'not now'))
        last = f'ok {when(p["last_ok_at"])}' if p['last_ok_at'] else 'never ok'
        fail = f'; failed {when(p["last_fail_at"])}: {p["last_fail"]}' if p['last_fail_at'] else ''
        print(f'{n:>2}. {p["label"]:<18} {p["address"]}:{p["port"]:<6} id {p["path_id"] or "-":<5} {state}; {last}{fail}'
              + ('  [cooling]' if p['cooling'] else '') + ('  [last scan]' if p['last_scan'] else ''))
    for c in got['candidates']:
        print(f'    candidate {c["label"]:<12} {c["address"]} on {c["interface"]}: hosts paths {got["host"]} add {c["address"]}, then test it')
    return 0


def _rekey_host(args) -> int:
    """A host was reinstalled (new SSH host keys) or moved: forget its pinned identity and its known_hosts lines, so
    the next scan that claims the name pins it again. Until then a scan from anywhere may claim it: scan it now."""
    import subprocess
    from .db import Database
    from .remote import child_env
    from .runner import known_hosts_path
    from .vault import Vault, VaultError
    db, conn = open_db(args)
    # its other paths go with the keys: so do the lines a direct scan at each of them left
    paths = conn.all("""SELECT p.address, p.port FROM host_paths p JOIN hosts h ON h.host_id = p.host_id
                        WHERE lower(h.hostname) = lower(:n) AND p.kind != 'sfnet'""", {'n': args.name})
    try:
        name, addr = Database.rekey_host(conn, args.name)
    except LookupError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    entries = [e for a, p in ([(addr, args.port)] if addr else []) + [tuple(r) for r in paths] for e in (a, f'[{a}]:{p}')]
    for entry in dict.fromkeys(entries):
        subprocess.run(['ssh-keygen', '-R', entry, '-f', str(known_hosts_path())], capture_output=True, env=child_env())
    try:
        with Vault(db, conn).unlock() as v:
            _audit(db, conn, v, 'host.rekey', host=name, address=addr)
    except VaultError:
        _audit(db, conn, None, 'host.rekey', host=name, address=addr)
    print(f'forgot the pinned SSH host keys of {name}' + (f' (and {addr} in known_hosts)' if addr else '')
          + f'. Scan it now: storageforge-index scan --host <its address>; that scan pins it again. '
          'Then deploy again any jobs that use it as a source, on every host, so they take the new key.')
    return 0


def _write(text: str, output: str | None):
    if output:
        Path(output).write_text(text)
        print(f'wrote {output}', file=sys.stderr)
    else:
        sys.stdout.write(text)


def _report_kwargs(args):
    return {'title': args.title, 'as_of': dt.date.fromisoformat(args.as_of) if args.as_of else None,
            'kwh_price': args.kwh_price, 'currency': args.currency, 'idle_share': args.idle_share}


def cmd_export_markdown(args) -> int:
    from .payloads import load_structured, merge_blueprint, node_from_blueprint, node_from_index
    from .report import render_report
    _, conn = open_db(args)
    hosts = args.host or [r[0] for r in conn.all('SELECT hostname FROM hosts ORDER BY hostname')]
    if not hosts:
        print('No hosts indexed yet.', file=sys.stderr)
        return 1
    nodes = [node_from_index(conn, h) for h in hosts]
    for path in args.blueprint or []:
        bp = node_from_blueprint(load_structured(path))
        target = next((n for n in nodes if n['hostname'].split('.')[0] == bp['hostname'].split('.')[0]), None)
        if target:
            merge_blueprint(target, bp)
        else:
            print(f'{path}: blueprint host {bp["hostname"]} is not among the exported hosts; ignored', file=sys.stderr)
    from .protection import fill_node
    for n in nodes:
        fill_node(conn, n)
    from .reportextra import sections
    _write(render_report(nodes, extra=sections(conn, nodes), **_report_kwargs(args)), args.output)
    return 0


def cmd_report(args) -> int:
    from .report import render_report
    _write(render_report([node_from_payload_args(args)], **_report_kwargs(args)), args.output)
    return 0


def node_from_payload_args(args, bp: dict | None = None) -> dict:
    from .payloads import (apply_df, apply_fstab, apply_zpool_status, finalize_zfs_capacity, load_structured,
                           node_from_blueprint, node_from_lsblk, node_skeleton, parse_df, parse_fstab, parse_zpool_status)
    if args.blueprint:
        node = node_from_blueprint(bp if bp is not None else load_structured(args.blueprint))
        if args.lsblk:
            print('note: --lsblk is ignored when a blueprint describes the devices', file=sys.stderr)
    elif args.lsblk:
        node = node_from_lsblk(load_structured(args.lsblk), args.hostname or 'host')
    else:
        node = node_skeleton(args.hostname or 'host')
    if args.hostname:
        node['hostname'] = args.hostname
    if args.zpool_status:
        apply_zpool_status(node, parse_zpool_status(Path(args.zpool_status).read_text()))
        finalize_zfs_capacity(node)
    if args.fstab:
        apply_fstab(node, parse_fstab(Path(args.fstab).read_text()))
    if args.df:
        apply_df(node, parse_df(Path(args.df).read_text()))
    return node


# vault, audit, graph, server

def _vault(args, unlock=True):
    from .vault import Vault
    db, conn = open_db(args)
    v = Vault(db, conn)
    if unlock:
        v.unlock()
    return db, conn, v


def _send_secret(db, conn, v, args) -> int:
    """The secret goes on ssh's stdin and into a file on the host's /run (memory): never on a command line, in a script
    or in a log. sudo -n: the login needs sudo without a password, as deploys do."""
    from . import overlaykeys, secretstore
    d = secretstore.SECRET_DIR          # where a plan step reads it
    if not secretstore.NAME.fullmatch(args.name) or not overlaykeys.HOST.fullmatch(args.host) or args.host.startswith('-'):
        print('a secret name, and a host name or address, please', file=sys.stderr)
        return 2
    try:
        argv = overlaykeys._ssh(conn, args)          # the operator-login ssh words, as nebula-issue and headscale-key build them: nothing runs yet
    except overlaykeys.KeyError_ as exc:
        print(exc, file=sys.stderr)
        return 2
    try:
        cred = v.credential(args.name, host=args.host, step=args.step or 'send-secret')          # a release for this host and step: a policy that names others refuses
    except Exception as exc:          # VaultError: no such secret
        print(exc, file=sys.stderr)
        return 1
    remote = secretstore.ssh_write_command(args.name)          # the web sends through a signed run instead (secretstore.send)
    p = subprocess.run(argv + [remote], input=(cred['password'] + '\n').encode(), capture_output=True, timeout=60)
    del cred
    ok = p.returncode == 0
    _audit(db, conn, v, 'vault.secret_send', 'ok' if ok else 'failed', host=args.host, name=args.name)
    if ok:
        secretstore.delivered(conn, args.name, args.host, args.step or 'send-secret', 'send-secret')          # where a rotation sends the next value
    if not ok:
        print(f'could not write it on {args.host}: {overlaykeys._tail(p.stderr)}', file=sys.stderr)
        return 1
    print(f'{args.host}: {d}/{args.name} written (mode 600, in memory: gone at reboot)')
    return 0


def _audit(db, conn, v, action, outcome='ok', host=None, fp=None, **detail):
    from .vault import AuditLog, actor_name
    AuditLog(db, conn, v.audit_key if v else None).append(actor_name(), action, outcome, host, fp, detail)


def _secret_policy(args) -> dict | None:
    """The policy the --step, --for-host, --platform and --sensitive options name, or None when none was given."""
    if not (args.step or args.for_host or args.platform or args.sensitive):
        return None
    return {'steps': args.step or [], 'hosts': args.for_host or [], 'platforms': args.platform or [], 'sensitive': bool(args.sensitive)}


def _secret_store(db, conn, v, args) -> int:
    """`vault secret-generate|secret-list|secret-rotate|secret-remove` (secretstore.py). A value is printed once, to stdout alone, when it
    is made or rotated: everything else goes to stderr, so `> file` keeps only the value."""
    from . import secretstore
    from .vault import VaultError
    a = args.vault_cmd
    try:
        if a == 'secret-list':
            for s in secretstore.listing(conn):
                made = f'{s["kind"]} of {s["length"]}' if s['origin'] == 'generated' else 'given'
                went = ', '.join(d['host'] for d in s['delivered']) or 'not delivered yet'
                print(f'{s["name"]:<24} {made:<16} {went}' + (f'  policy {json.dumps(s["policy"], sort_keys=True)}' if s['policy'] else ''))
            return 0
        if a == 'secret-generate':
            row, value = secretstore.make(v, conn, args.name, args.kind, args.length, _secret_policy(args))
            _audit(db, conn, v, 'vault.secret_generate', name=row['name'], kind=row['kind'], length=row['length'], policy=row['policy'])
            print(f'generated {row["kind"]} secret {row["name"]} ({row["length"]} characters). It is shown this once:', file=sys.stderr)
            print(value)
            del value
            return 0
        if a == 'secret-remove':
            n = secretstore.remove(conn, args.name)
            _audit(db, conn, v, 'vault.secret_remove', 'ok' if n else 'failed', name=args.name)
            print(f'removed {n} secret(s). Copies on hosts are in /run, so they go at the next reboot', file=sys.stderr)
            return 0 if n else 1
        # secret-rotate
        plan = secretstore.rotate_plan(conn, args.name)
        if not args.apply:
            print(f'{args.name}: {plan["note"]}, sent to:', file=sys.stderr)
            for h in plan['hosts']:
                print(f'  {h["host"]:<24} ({h["how"]}{", step " + h["step"] if h["step"] else ""})' + ('' if h['ready'] and h['sends'] else f'  {"blocked" if h["sends"] else "nothing sent"}: {h["why"]}'), file=sys.stderr)
                if h.get('reloads'):
                    print(f'  {"":<24} then into the files of backup job(s) {", ".join(h["reloads"])}', file=sys.stderr)
            if not plan['hosts']:
                print('  no host yet: only the vault changes', file=sys.stderr)
            print('nothing changed: --apply rotates it', file=sys.stderr)
            return 0
        given = None
        if args.given:
            given = sys.stdin.read().strip()
        from .vault import actor_name
        got = secretstore.rotate(db, conn, v, args.name, actor_name(), given, lines=args.lines)
        del given
        _audit(db, conn, v, 'vault.secret_rotate', 'ok' if got['rotated'] else 'failed', name=args.name,
               hosts=[r['host'] for r in got.get('results', [])], why=got['why'][:200])
        for r in got.get('results', []):
            print(f'  {r["host"]:<24} {r["stage"]}' + (f', {r["commit"]}' if r.get('commit') else '')
                  + (f', {r["reload"]}' if r.get('reload') else ''), file=sys.stderr)
        if not got['rotated']:
            print(f'not rotated: {got["why"]}', file=sys.stderr)
            return 1
        if got['why']:
            print(got['why'], file=sys.stderr)
        if got.get('value'):
            print(f'rotated {args.name}. The new value is shown this once:', file=sys.stderr)
            print(got['value'])
        else:
            print(f'rotated {args.name}', file=sys.stderr)
        return 0
    except (VaultError, secretstore.SecretError, LookupError) as exc:
        print(exc if not isinstance(exc, LookupError) else exc.args[0], file=sys.stderr)
        return 1


def _second_lock(args) -> int:
    """`vault second-lock status|on|off|recover` (lock2.py). on and off are rotations by whoever holds the vault secret; recover
    writes the host share again from the recovery share, on a machine that does not have it."""
    from . import lock2
    from .vault import Vault, VaultError, secret_from_env
    db, conn = open_db(args)
    v = Vault(db, conn)
    try:
        if not v.initialized:
            print('vault: not initialised (run: storageforge-index vault init)', file=sys.stderr)
            return 1
        lock, path = v.second_lock(), lock2.share_path()
        if args.what == 'status':
            if not lock:
                print('second lock: off. The KEK comes from the vault secret alone: the secret beside this database, or a backup with it, is the keys')
            else:
                try:
                    lock2.read_share(lock)
                    here = 'is here'
                except VaultError as exc:
                    here = f'is NOT usable here: {exc}'
                print(f'second lock: on. The KEK needs the host share {path} as well as the vault secret, and that share {here}')
            print(f'TPM: {lock2.tpm()}')
            return 0
        if args.what == 'recover':
            if not lock:
                print('this vault has no second lock: there is nothing to recover', file=sys.stderr)
                return 1
            try:
                share = lock2.recover(lock, sys.stdin.readline())
                lock2.write_share(share, path)
                with Vault(db, conn).unlock() as opened:          # proves it: the vault opens here now
                    _audit(db, conn, opened, 'vault.second_lock.recover', path=str(path))
            except VaultError as exc:
                print(f'not recovered: {exc}', file=sys.stderr)
                return 1
            print(f'host share written to {path}: this vault opens on this machine again')
            return 0
        try:
            secret = secret_from_env()
            with v.unlock():
                if args.what == 'on':
                    if lock:
                        print('the second lock is on already', file=sys.stderr)
                        return 1
                    share = os.urandom(32)
                    code, held = lock2.recovery(share)
                    lock2.write_share(share, path)
                    try:
                        n = v.rotate_secret(secret, second_lock=(share, lock2.marker(share, held)))
                    except BaseException:
                        path.unlink(missing_ok=True)          # nothing was rewrapped: the share would open nothing
                        raise
                    _audit(db, conn, v, 'vault.second_lock', state='on', rewrapped=n, path=str(path))
                    print(f'second lock on: {n} key(s) rewrapped. The KEK now needs {path} as well as the vault secret.')
                    print('Keep that file out of backups of the database and of the secret: together they would be the keys again.')
                    print('The recovery share, shown this once. With it and the database, `vault second-lock recover` writes the host share again:')
                    print(f'\n    {code}\n')
                    print('Write it down and keep it away from the vault secret. Restart the server, so that its enclave is unlocked with the share.')
                    return 0
                if not lock:
                    print('the second lock is off already', file=sys.stderr)
                    return 1
                n = v.rotate_secret(secret, second_lock=None)
                _audit(db, conn, v, 'vault.second_lock', state='off', rewrapped=n)
                print(f'second lock off: {n} key(s) rewrapped. The KEK comes from the vault secret alone again. {path} is left where it is: remove it yourself. Restart the server.')
                return 0
        except VaultError as exc:
            print(f'not changed: {exc}', file=sys.stderr)
            return 1
    finally:
        conn.close()


def _device_credential(db, conn, v, args) -> int:
    """`vault credential-add|credential-list|credential-remove`: a login for a network device that takes no key, as
    /api/devices/credentials stores it. The password comes on stdin, so it is in no shell history, and nothing prints it. Plan
    steps' secrets and API tokens share the table and the name space: they are not listed here, and a name one holds is refused."""
    from . import secretstore
    from .vault import VaultError
    a = args.vault_cmd
    if a == 'credential-list':
        for c in v.list_credentials():
            if secretstore.held_as(conn, c['name']) == 'device':
                stored = dt.datetime.fromtimestamp(c['rotated_at'] or c['created_at']).strftime('%Y-%m-%d %H:%M')
                print(f'{c["name"]:<24} {c["username"] or "(SNMP community)":<24} stored {stored}')
        return 0
    try:
        if a == 'credential-remove':
            secretstore.removable_as(conn, args.name, 'device')
            n = v.remove_credential(args.name)
            _audit(db, conn, v, 'device.credential.remove', 'ok' if n else 'failed', name=args.name)
            print(f'removed device credential {args.name}' if n else f'no device credential named {args.name}', file=sys.stderr)
            return 0 if n else 1
        # credential-add: the same checks as the route, before anything is read from stdin
        if not secretstore.NAME.fullmatch(args.name):
            print('a credential name is letters, digits, . _ and -, starting with a letter or digit, up to 64', file=sys.stderr)
            return 2
        secretstore.free_for(conn, args.name, 'device')
        if args.username == secretstore.USERNAME and secretstore.held_as(conn, args.name):
            raise secretstore.SecretError(f'{args.name} is a device credential, and the user name {args.username} would make it a secret for plan steps: '
                                          'remove it first, or use another name')
        lines = sys.stdin.read().replace('\r\n', '\n').split('\n')
        password, enable = lines[0], (lines[1] if args.enable and len(lines) > 1 else '')
        del lines
        if not password or (args.enable and not enable):
            print('give the password on the first line of stdin' + (', and the enable or SNMPv3 privacy password on the second' if args.enable else ''), file=sys.stderr)
            return 2
        try:
            v.store_credential(args.name, args.username or None, password, enable or None)
        finally:
            del password, enable
    except (secretstore.SecretError, VaultError) as exc:
        _audit(db, conn, v, 'device.credential.remove' if a == 'credential-remove' else 'device.credential', 'failed', name=args.name)
        print(f'not {"removed" if a == "credential-remove" else "stored"}: {exc}', file=sys.stderr)
        return 1
    _audit(db, conn, v, 'device.credential', name=args.name)
    print(f'stored device credential {args.name}: name it as a device\'s credential under Devices, or with credential in POST /api/devices', file=sys.stderr)
    return 0


def cmd_vault(args) -> int:
    from . import deploy
    from .vault import Vault, importable_keys, secret_from_env
    a = args.vault_cmd
    if a == 'starter':
        from . import enclave_start
        db, conn = open_db(args)
        conn.close()
        return enclave_start.starter(db, args.address, args.wait, args.watch, say=lambda line: print(line, file=sys.stderr, flush=True))
    if a == 'second-lock':
        return _second_lock(args)
    if a == 'enclave-pin':
        # The key the enclave shows for its channel, which every client pins. An enclave this program starts is pinned as it starts.
        # One that something else runs makes a new key when it restarts, and is pinned again here by a person who knows it did.
        from . import enclave
        address = enclave.address()
        if not address:
            print('no key enclave is configured here (STORAGEFORGE_ENCLAVE names one that something else runs)', file=sys.stderr)
            return 2
        if args.renew:
            enclave.forget_pin(address)
        try:
            with enclave.Enclave(address, timeout=5) as e:
                e.status()
                key = e.key
        except enclave.EnclaveError as exc:
            print(exc, file=sys.stderr)
            return 1
        print(f'{address}\n{base64.b64encode(key).decode()}')
        return 0
    db, conn = open_db(args)
    with closing(conn), Vault(db, conn, secret_from_env() if a == 'init' else None) as v:
        if a == 'init':
            created = v.init()
            v.unlock()
            if created:
                _audit(db, conn, v, 'vault.init')
            print('vault initialised' if created else 'vault already initialised; secret verified')
            return 0
        if a == 'status' and not v.initialized:
            print('vault: not initialised (run: storageforge-index vault init)')
            return 1
        v.unlock()
        if a == 'status':
            keys = v.list_keys()
            print(f'vault: unlocked · {len(keys)} key(s) · {len(v.bindings())} binding(s)')
            return 0
        if a in ('stepup-enroll', 'stepup-forget'):
            from . import enclave, enclave_stepup
            from .vault import VaultError
            if not v.enclave:
                print('this installation has no key enclave, and step-up is checked there', file=sys.stderr)
                return 2
            if not conn.scalar('SELECT 1 FROM users WHERE username = :u', {'u': args.user}):
                print(f'no account named {args.user}', file=sys.stderr)
                return 2
            if a == 'stepup-forget':
                n = enclave_stepup.remove(conn, args.user)
                _audit(db, conn, v, 'enclave.stepup.forget', user=args.user, removed=n)
                print(f'{args.user} has no step-up record now' if n else f'{args.user} had none')
                return 0
            password = sys.stdin.readline().rstrip('\n')
            try:
                secret = secret_from_env()          # what vouches for a new record once someone is enrolled
            except VaultError:
                secret = None
            try:
                got = enclave_stepup.enroll(conn, v.enclave, args.user, password, secret=secret, meta=v._meta() if secret else None)
            except enclave.EnclaveError as exc:
                _audit(db, conn, v, 'enclave.stepup.enroll', 'failed', user=args.user, why=exc.code)
                print(f'not enrolled: {exc}', file=sys.stderr)
                return 1
            finally:
                del password
            _audit(db, conn, v, 'enclave.stepup.enroll', user=args.user, replaced=got['replaced'])
            print(f'{args.user} is enrolled with the key enclave: it checks that password itself before it makes or changes a key')
            return 0
        if a == 'secret-add':
            # a secret for a plan step to read on a host, such as a Tailscale auth key: from stdin, so it is in no shell history
            from . import secretstore
            if not secretstore.NAME.fullmatch(args.name):
                print('a secret name is letters, digits, . _ and -, starting with a letter or digit, up to 64', file=sys.stderr)
                return 2
            try:            # one line, or with --lines up to 32 lines and 4096 bytes: an rclone remote's config lines
                text = secretstore.given_value(sys.stdin.read(), lines=args.lines)
            except secretstore.SecretError as exc:
                print(exc, file=sys.stderr)
                return 2
            policy = _secret_policy(args)
            try:
                secretstore.put_given(v, conn, args.name, text, policy)
            except secretstore.SecretError as exc:      # the name is not a secret's, or a device credential or an API token holds it
                _audit(db, conn, v, 'vault.secret_add', 'failed', name=args.name)
                print(f'not stored: {exc}', file=sys.stderr)
                return 1
            finally:
                del text
            _audit(db, conn, v, 'vault.secret_add', name=args.name, policy=policy)
            print(f'stored secret {args.name}: send it to a host with  storageforge-index vault send-secret {args.name} --host HOST')
            return 0
        if a == 'secret-policy':
            # What a stored secret may be released for. It is in the secret's associated data, so changing it means sealing the secret
            # again: it is released once here, by whoever runs this, and stored under the new policy. --none is the way back to a
            # secret as 0.5.4 stored it.
            from .vault import VaultError
            row = next((c for c in v.list_credentials() if c['name'] == args.name), None)
            if row is None:
                print(f'no secret named {args.name}', file=sys.stderr)
                return 1
            policy = None if args.none else _secret_policy(args)
            if not args.none and policy is None:
                print(json.dumps(row['policy']) if row['policy'] else 'no policy: released for any named request')
                return 0
            from . import secretstore
            try:
                secretstore.set_policy(v, conn, args.name, policy)          # released once under the old policy, sealed again under the new
            except VaultError as exc:
                print(f'not changed: {exc}', file=sys.stderr)
                return 1
            _audit(db, conn, v, 'vault.secret_policy', name=args.name, policy=policy)
            print(f'{args.name}: ' + ('no policy now' if policy is None else json.dumps(policy)))
            return 0
        if a == 'send-secret':
            return _send_secret(db, conn, v, args)
        if a in ('credential-add', 'credential-list', 'credential-remove'):
            return _device_credential(db, conn, v, args)
        if a in ('secret-generate', 'secret-list', 'secret-rotate', 'secret-remove'):
            return _secret_store(db, conn, v, args)
        if a in ('nebula-ca', 'nebula-ca-rotate', 'nebula-ca-delete', 'nebula-issue', 'nebula-revoke', 'nebula-list', 'headscale-key'):
            from . import overlaykeys
            return overlaykeys.command(db, conn, v, args, lambda action, outcome, host, **detail: _audit(db, conn, v, action, outcome, host=host, **detail))
        if a in ('add', 'generate'):
            if a == 'add':
                data = sys.stdin.buffer.read() if args.key_file == '-' else Path(args.key_file).expanduser().read_bytes()
                pw = os.environ[args.passphrase_env].encode() if args.passphrase_env else None
                info = v.add_key(args.name, data, pw, args.comment)
                del data
            else:
                info = v.generate_key(args.name, args.type, args.comment)
            _audit(db, conn, v, f'vault.key.{a}', fp=info['fingerprint'], name=args.name, type=info['type'])
            print(f'{"added" if a == "add" else "generated"} {info["type"]} key "{args.name}"  {info["fingerprint"]}', file=sys.stderr)
            print(info['public_key'])
        elif a == 'list':
            for k in v.list_keys():
                state = ' (disabled)' if k['disabled_at'] else ''
                print(f'{k["name"]:<20} {k["type"]:<12} {k["fingerprint"]}  {k["bindings"]} binding(s)  {k["origin"]}{state}')
        elif a == 'pubkey':
            print(v.public_key(args.name))
        elif a == 'remove':
            with conn.tx():
                fp = v.lock_key_for_removal(args.name)
                if args.name == deploy.DEPLOY_KEY and any(deploy.managed_binding(b) for b in v.bindings()):
                    print('Remove signed deploy access for each host in Admin → Connections first.', file=sys.stderr)
                    return 1
                n = v.remove_key(args.name)
            _audit(db, conn, v, 'vault.key.remove', 'ok' if n else 'failed', fp=fp, name=args.name)
            print(f'removed {n} key(s) and their bindings')
        elif a == 'bind':
            bid = v.bind(args.key, args.host, args.user, args.port, args.actions, args.priority)
            _audit(db, conn, v, 'vault.bind', host=args.host, binding_id=bid, key=args.key, user=args.user,
                   port=args.port, actions=args.actions)
            print(f'binding #{bid}: {args.key} → {args.user}@{args.host}:{args.port} ({args.actions})')
        elif a == 'unbind':
            with conn.tx():
                if any(b['binding_id'] == args.id and deploy.managed_binding(b) for b in v.bindings()):
                    print('Remove signed deploy access for this host in Admin → Connections.', file=sys.stderr)
                    return 1
                n = v.unbind(args.id)
            _audit(db, conn, v, 'vault.unbind', 'ok' if n else 'failed', binding_id=args.id)
            print(f'removed {n} binding(s)')
        elif a == 'bindings':
            for b in v.bindings():
                print(f'#{b["binding_id"]:<4} {b["pattern"]:<28} {b["kind"]:<5} {b["user"]}@:{b["port"]:<6} '
                      f'key={b["key"]:<16} actions={b["actions"]} priority={b["priority"]}')
        elif a == 'resolve':
            b = v.resolve(args.host, args.action)
            print(f'{args.host} → key "{b.key_name}" ({b.fingerprint}) as {b.user}@:{b.port} via binding #{b.binding_id} [{b.pattern}]')
        elif a == 'policy':
            if args.policy:
                from .alerts import set_setting
                from .vault import POLICY_KEY, actor_name
                set_setting(conn, POLICY_KEY, args.policy, actor_name())
                _audit(db, conn, v, 'vault.policy', policy=args.policy)
            print(v.key_policy())
            imported = [k['name'] for k in v.list_keys() if k['origin'] != 'generated']
            if imported and v.key_policy() == 'generate-only':
                print(f'not generated here, or not known to be: {", ".join(imported)}', file=sys.stderr)
        elif a == 'rotate-secret':
            new = os.environ.get('STORAGEFORGE_VAULT_NEW_SECRET', '')
            if len(new) < 32:
                raise SystemExit('Set STORAGEFORGE_VAULT_NEW_SECRET (≥ 32 characters) to the new secret')
            n = v.rotate_secret(new.encode())
            _audit(db, conn, v, 'vault.rotate-secret', rewrapped=n)
            print(f'rewrapped {n} key(s); switch STORAGEFORGE_VAULT_SECRET to the new value now')
        elif a == 'import-dir':
            if v.key_policy() == 'generate-only':
                print(f'this site only takes keys generated in its vault: nothing imported from {args.dir}', file=sys.stderr)
                return 0
            known = {r[0] for r in conn.all('SELECT name FROM ssh_keys')}
            for f in importable_keys(args.dir):
                name = f.stem
                if name in known:
                    continue
                try:
                    info = v.add_key(name, f.read_bytes())
                    _audit(db, conn, v, 'vault.key.add', fp=info['fingerprint'], name=name, source=str(f))
                    print(f'imported {name}  {info["fingerprint"]}')
                except Exception as exc:
                    print(f'skipped {f.name}: {exc}', file=sys.stderr)
    return 0


def cmd_log(args) -> int:
    from . import logbook
    db, conn = open_db(args)
    try:
        f = logbook.clean_filter(args.host, args.source, args.outcome, args.grep, args.since, args.until)
        text, n = logbook.export(conn, f, args.format, args.with_output, args.limit)
    except ValueError as exc:
        raise SystemExit(str(exc))
    if not args.output:
        print(text, end='')
        return 0
    with open(args.output, 'w', encoding='utf-8', newline='') as out:
        out.write(text)
    _audit(db, conn, None, 'log.export', host=f['host'], format=args.format, entries=n, file=args.output)
    print(f'{n} entries written to {args.output}')
    return 0


def cmd_hostlogs(args) -> int:
    from . import hostlogs
    db, conn = open_db(args)
    if args.status:
        for s in hostlogs.status(conn, args.host):
            when = moment(s['collected_at'])
            print(f'{s["host"]}  {s["state"]}  collected {when}, {s["new_lines"]} new, {s["lines"]} kept' + (f'\n  {s["note"]}' if s['note'] else ''))
        return 0
    try:
        f = hostlogs.clean_filter(args.host, args.unit, args.level, args.grep, args.since, args.until)
        text, n = hostlogs.export(conn, f, args.format, args.limit)
    except ValueError as exc:
        raise SystemExit(str(exc))
    if not args.output:
        print(text, end='')
        return 0
    with open(args.output, 'w', encoding='utf-8', newline='') as out:
        out.write(text)
    _audit(db, conn, None, 'hostlogs.export', host=f['host'], format=args.format, lines=n, file=args.output)
    print(f'{n} lines written to {args.output}')
    return 0


def cmd_audit(args) -> int:
    from .vault import AuditLog, Vault, VaultError
    db, conn = open_db(args)
    if args.audit_cmd == 'verify':
        try:
            with Vault(db, conn).unlock() as v:
                log = AuditLog(db, conn, v.audit_key)
                ok, n, bad = log.verify()
                weak = log.unkeyed()
                head = log.head_check()
        except VaultError as exc:
            raise SystemExit(f'cannot verify HMAC entries: {exc}')
        print(f'audit chain {"intact" if ok else "BROKEN at entry #" + str(bad)} · {n} entries verified')
        if head.get('enclave'):
            print(f'key enclave: {head["why"]}' + ('' if head['ok'] is not False else ' · THE LOG WAS CUT OR CHANGED'))
            ok = ok and head['ok'] is not False
        if weak['unkeyed_after_keyed']:
            print(f'note: {weak["unkeyed_after_keyed"]} entries from #{weak["first_unkeyed_after_keyed"]} on were written while the '
                  f'vault was locked (plain SHA-256): whoever can write the database could have rewritten them')
        return 0 if ok else 2
    entries = AuditLog(db, conn, None).tail(args.limit)
    for e in reversed(entries):
        if args.format == 'json':
            print(json.dumps(e))
            continue
        when_ = moment(e['ts'], seconds=True)
        detail = ' '.join(f'{k}={v}' for k, v in e['detail'].items())
        print(f'{when_}  {e["outcome"]:<6} {e["action"]:<18} {e["host"] or "—":<22} {e["actor"]:<16} {detail}')
    return 0


def cmd_graph(args) -> int:
    from . import graph
    from .payloads import load_structured
    db, conn = open_db(args)
    if args.graph_cmd == 'build':
        hosts = args.host or [r[0] for r in conn.all('SELECT hostname FROM hosts ORDER BY hostname')]
        for h in hosts:
            n, e = graph.rebuild_host(db, conn, h)
            print(f'{h}: {n} nodes, {e} edges')
    elif args.graph_cmd == 'import':
        bp = load_structured(args.blueprint) if args.blueprint else None   # read once: may be /dev/stdin
        node = node_from_payload_args(args, bp)
        if bp:
            graph.store_blueprint(conn, bp)
        nodes, edges = graph.build(node, dt.date.fromisoformat(args.as_of) if args.as_of else None)
        graph.save(db, conn, node['hostname'], nodes, edges)
        print(f'{node["hostname"]}: {len(nodes)} nodes, {len(edges)} edges')
    elif args.graph_cmd == 'stats':
        for kind, health, n in conn.all('SELECT kind, health, count(*) FROM graph_nodes GROUP BY kind, health ORDER BY kind, health'):
            print(f'{kind:<12} {health:<11} {n}')
    return 0


def cmd_canvas(args) -> int:
    from . import canvas, graph
    _, conn = open_db(args)
    _write(canvas.dumps(graph.load(conn, args.host)), args.output)
    return 0


def cmd_blueprint(args) -> int:
    from . import graph
    from .payloads import load_structured
    db, conn = open_db(args)
    host = graph.store_blueprint(conn, load_structured(args.file))
    print(f'stored blueprint for {host}; it is overlaid on the next scan or `graph build --host {host}`')
    return 0


def cmd_migrate(args) -> int:
    db = Database(args.db)
    applied = db.migrate(db.connect())
    print('applied ' + ', '.join(applied) if applied else 'schema up to date')
    return 0


def cmd_remote(args) -> int:
    from . import remotes
    from .runner import scan_via_vault
    from .vault import actor_name
    db, conn = open_db(args)
    if args.remote_cmd == 'add':
        print(remotes.add(db, conn, args.name, args.endpoint, actor_name())['script'], end='')
    elif args.remote_cmd == 'list':
        for n in remotes.overview(conn)['nodes']:
            print(f'{n["name"]}\t{n["address"]}\t{n["state"]}\t{n["host"] or "-"}' + (f'\t{remotes.REINSTALL}' if n['reinstall'] else ''))
    elif args.remote_cmd == 'adopt':
        node = remotes.find(conn, args.name)
        out = remotes.adopt(db, conn, node['id'], actor_name(), lambda addr: scan_via_vault(db, addr, ScanOptions()))
        print(f'{args.name}: {out["state"]}')
        return 0 if out['state'] == 'ready' else 1
    else:
        node = remotes.find(conn, args.name)
        remotes.revoke(db, conn, node['id'], actor_name())
        print(f'{args.name}: revoked, and its tunnel is cut')
    return 0


def cmd_serve(args) -> int:
    from .server import serve
    db, conn = open_db(args)
    conn.close()
    interval = parse_age(args.scan_interval) if args.scan_interval else None
    serve(db, args.listen, args.port, interval, args.parallel)
    return 0


def _new_password(args) -> str:
    import getpass
    if args.password_env:
        pw = os.environ.get(args.password_env, '')
        if not pw:
            raise SystemExit(f'error: ${args.password_env} is empty')
        return pw
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip('\r\n')
    pw = getpass.getpass('Password: ')
    if pw != getpass.getpass('Repeat password: '):
        raise SystemExit('error: passwords do not match')
    return pw


def _audit_any(db, conn, action, **detail):
    """An audit row, HMAC-chained when the vault secret is available, plain SHA-256 otherwise."""
    from .vault import Vault, VaultError
    try:
        with Vault(db, conn).unlock() as v:
            _audit(db, conn, v, action, **detail)
    except VaultError:
        _audit(db, conn, None, action, **detail)


def _sign_in_password(args) -> str:
    from . import authelia
    if getattr(args, 'password_stdin', False):
        pw = sys.stdin.readline().rstrip('\r\n')
    else:
        pw = _new_password(args)
    return authelia.check_password(pw)


def cmd_user(args) -> int:
    """The people the web UI has seen (users), as rows. Their accounts are the sign-in service's: add and passwd go to its users file
    (`authelia user ...`), as an installer that ran `user add` before the move still does."""
    from . import authelia, identity, users
    db, conn = open_db(args)
    a = args.user_cmd
    try:
        if a == 'list':
            for u in users.listing(conn):
                print(f'{u["username"]:<24} {u["role"]:<9} first seen {when(u["created_at"])}  last sign-in {when(u["last_login_at"])}'
                      f'{"  TURNED OFF HERE" if u["disabled_at"] else ""}')
            return 0
        where = authelia.folder()
        if a == 'add':
            group = identity.groups_of_role(conn).get(args.role)
            if not group:
                raise users.UserError(f'no group gives the role {args.role}: storageforge-index authelia groups --set GROUP={args.role}')
            authelia.add_user(where, args.name, _sign_in_password(args), [group])
            print(f'added {args.name} to the sign-in service, in the group {group} ({args.role}). They register a second factor at their first sign-in')
        elif a == 'passwd':
            authelia.set_password(where, args.name, _sign_in_password(args))
            print(f'the sign-in service has a new password for {args.name}')
        elif a == 'role':
            raise users.UserError('a role comes from the person\'s groups: storageforge-index authelia user groups NAME --role ROLE')
        elif a in ('disable', 'enable'):
            users.set_disabled(conn, args.name, a == 'disable')
        elif a == 'remove':
            users.remove(conn, args.name)
        elif a == 'clear-keys':
            from . import webauthn
            if not webauthn.clear_keys(conn, args.name):
                raise users.UserError(f'{args.name} has no security keys')
    except (users.UserError, authelia.AutheliaError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    _audit_any(db, conn, f'user.{a}', username=args.name)
    if a in ('disable', 'enable', 'remove', 'clear-keys'):
        print({'disable': 'turned off here', 'enable': 'turned on here', 'remove': 'forgot the row of', 'clear-keys': 'cleared the security keys of'}[a]
              + f' {args.name}' + (' (their sign-in account stays: storageforge-index authelia user remove)' if a == 'remove' else ''))
    return 0


def cmd_setup(args) -> int:
    """`setup invite NAME --role R [--email E] [--days N] [--qr]`: a locked account and a one-time link for a new person (invites.py);
    --qr prints the link's QR code after it, for a phone (install.sh, the first admin). `setup invite NAME --renew [--days N] [--qr]`:
    a new link for a person whose invite is still unused (lost or run out; the old link stops working), never for an account that
    was not made by an invite or whose person already set a password."""
    from . import authelia, invites
    from .vault import actor_name
    if args.renew and (args.role or args.email):
        print('error: --renew keeps the role and email the invite was made with', file=sys.stderr)
        return 2
    if not args.renew and not args.role:
        print('error: --role is needed for a new invite', file=sys.stderr)
        return 2
    db, conn = open_db(args)
    audit = lambda action, detail: _audit_any(db, conn, action, **detail)       # noqa: E731
    try:
        if args.renew:
            got = {'ok': True, **invites.renew(conn, args.name, actor_name(), args.days, where=authelia.folder(), audit=audit)}
        else:
            got = invites.create(conn, authelia.folder(), [{'username': args.name, 'email': args.email or '', 'role': args.role}], actor_name(),
                                 args.days, audit=audit)[0]
    except invites.InviteError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    finally:
        conn.close()
    if not got['ok']:
        print(f'error: {got["reason"]}', file=sys.stderr)
        return 2
    if args.renew:
        print(f'a new link for {args.name}; the old one no longer works; this one works once, for {args.days:g} day(s), and is shown only now')
    else:
        print(f'invited {args.name} ({args.role}); the link works once, for {args.days:g} day(s), and is shown only now')
    ca = invites.ca_fingerprint()                 # in the link's fragment: the person checks the first visit by it
    print(got['url_path'] + invites.fragment(ca))
    full = invites.full_url(got['token'], ca=ca)
    if full:
        print(full)
    if args.qr:
        from . import qrsvg
        qr = qrsvg.terminal(full) if full else ''
        if qr:
            print(qr)
        else:
            print('no QR code: ' + ('the link is too long for one' if full else 'STORAGEFORGE_AUTH_DOMAIN names no sign-in name to put before the path'),
                  file=sys.stderr)
    return 0


def _pg_of(url: str) -> dict:
    from urllib.parse import urlsplit
    u = urlsplit(url)
    return {'host': u.hostname or 'postgres', 'port': u.port or 5432, 'username': u.username or os.environ.get('PGUSER', 'storageforge'),
            'database': 'authelia'}


def _authelia_database(url: str, password: str, database: str = 'authelia', role: str = 'authelia') -> list[str]:
    """The database Authelia keeps its second factors in, on the same PostgreSQL server as this one, under a login of its own: role, with
    password, owns database and everything in it, and is no superuser and can make nothing else. Before this, Authelia logged in as this
    server's own role, which in the compose stack is the PostgreSQL superuser (POSTGRES_USER): a hole in Authelia would have been the
    whole index, and the server. An installation from then is moved over here: the role is made, and the database and its tables are
    given to it. Returns what was done; AutheliaError when this server's role may not make roles (a PostgreSQL that is not the stack's:
    make the role yourself and use --no-create-database)."""
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import make_conninfo
    from . import authelia
    done = []
    with psycopg.connect(url, autocommit=True) as c:
        me = c.execute('SELECT current_user').fetchone()[0]
        if me == role:
            raise authelia.AutheliaError(f'this server logs in to PostgreSQL as {role}, the name the sign-in service\'s own login takes')
        try:
            if not c.execute('SELECT 1 FROM pg_roles WHERE rolname = %s', (role,)).fetchone():
                c.execute(sql.SQL('CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION PASSWORD {}')
                          .format(sql.Identifier(role), sql.Literal(password)))
                done.append(f'made the PostgreSQL login {role}, for the sign-in service alone')
            else:
                c.execute(sql.SQL('ALTER ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION')
                          .format(sql.Identifier(role)))
                try:            # the password is sent again only when it no longer opens the login (a statement log would hold it)
                    psycopg.connect(make_conninfo(url, user=role, password=password, connect_timeout=5)).close()
                except psycopg.OperationalError:
                    c.execute(sql.SQL('ALTER ROLE {} PASSWORD {}').format(sql.Identifier(role), sql.Literal(password)))
                    done.append(f'set the password of the PostgreSQL login {role} to the one in the sign-in service\'s secrets')
        except psycopg.errors.InsufficientPrivilege:
            raise authelia.AutheliaError(f'{me} may not make PostgreSQL roles: make a login {role} that owns a database {database}, put its '
                                         'password in the sign-in service\'s secrets/postgres_password, and run init with --no-create-database') from None
        owner = c.execute('SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = %s', (database,)).fetchone()
        if owner is None:
            c.execute(sql.SQL('CREATE DATABASE {} OWNER {}').format(sql.Identifier(database), sql.Identifier(role)))
            done.append(f'made the PostgreSQL database {database}, for the sign-in service\'s second factors')
        elif owner[0] != role:
            c.execute(sql.SQL('ALTER DATABASE {} OWNER TO {}').format(sql.Identifier(database), sql.Identifier(role)))
            done.append(f'gave the PostgreSQL database {database} to {role} (it was {owner[0]}\'s)')
        c.execute(sql.SQL('REVOKE ALL ON DATABASE {} FROM PUBLIC').format(sql.Identifier(database)))
    # what Authelia made in it while it logged in as this server's role: its tables and sequences, given to its own login
    with psycopg.connect(make_conninfo(url, dbname=database), autocommit=True) as c:
        rows = c.execute("""SELECT n.nspname, cl.relname, cl.relkind FROM pg_class cl JOIN pg_namespace n ON n.oid = cl.relnamespace
                            WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_toast%%'
                              AND cl.relkind IN ('r', 'p', 'S', 'v', 'm') AND pg_get_userbyid(cl.relowner) <> %s
                              AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = cl.oid
                                              AND d.deptype IN ('a', 'i'))   -- a serial's sequence goes with its table
                            ORDER BY cl.relkind = 'S', n.nspname, cl.relname""", (role,)).fetchall()
        kinds = {'r': 'TABLE', 'p': 'TABLE', 'S': 'SEQUENCE', 'v': 'VIEW', 'm': 'MATERIALIZED VIEW'}
        for schema, name, kind in rows:
            c.execute(sql.SQL('ALTER {} {}.{} OWNER TO {}').format(sql.SQL(kinds[kind]), sql.Identifier(schema), sql.Identifier(name),
                                                                   sql.Identifier(role)))
        if rows:
            done.append(f'gave {len(rows)} tables and sequences in {database} to {role}')
    return done


def cmd_authelia(args) -> int:
    """The sign-in service's files (authelia.py): its configuration and secrets, its users, the accounts the web UI had, and the
    groups that give each role. Run on the machine (docker compose exec storageforge storageforge-index authelia ...)."""
    from . import authelia, branding, identity, users
    db, conn = open_db(args)
    where = authelia.folder()
    a = args.authelia_cmd
    try:
        if a == 'init':
            storage = 'postgres' if db.dialect == 'postgres' else 'sqlite'
            pg = _pg_of(db.url) if storage == 'postgres' else None
            pg_password = None
            if storage == 'postgres':
                pg_password = authelia.postgres_password(where, os.environ.get('PGPASSWORD'))
                if args.no_create_database:          # the database, and its login, are someone else's: as before, this server's login
                    pg_password = os.environ.get('PGPASSWORD')
                else:
                    for line in _authelia_database(db.url, pg_password):
                        print(line)
                    pg['username'] = 'authelia'
            got = authelia.write(where, args.domain, args.port, identity.mapping(conn), branding.name(conn) or '', storage, pg,
                                 pg_password=pg_password, extra=args.also, tailnet=args.tailnet)
            assets = authelia.write_assets(where, conn)
            for m in got['made']:
                print(f'made {where / m}')
            print(f'the sign-in service is configured for {", ".join(got["urls"])} ({storage}); portal logo: {assets["logo"]}, icon: {assets["favicon"]}')
            if not authelia.list_users(where):
                print('nobody can sign in yet: storageforge-index authelia user add <name> --role admin   (or authelia migrate, for the accounts the web UI had)')
            _audit_any(db, conn, 'authelia.init', domain=authelia.check_domain(args.domain), port=args.port, storage=storage, made=got['made'],
                       names=[u.split('://', 1)[1] for u in got['urls']])
        elif a == 'user':
            u = args.user_cmd
            if u == 'list':
                rows = authelia.list_users(where)
                if args.json:
                    print(json.dumps(rows, indent=2))
                for r in [] if args.json else rows:
                    print(f'{r["username"]:<24} {",".join(r["groups"]):<32} {"disabled" if r["disabled"] else ""}')
                return 0
            m = identity.mapping(conn)
            if u in ('add', 'groups'):
                groups = list(args.group or [])
                if args.role:
                    g = identity.groups_of_role(conn).get(args.role)
                    if not g:
                        raise authelia.AutheliaError(f'no group gives the role {args.role}: storageforge-index authelia groups --set GROUP={args.role}')
                    groups.append(g)
                if not any(g in m for g in groups):
                    print(f'warning: none of {", ".join(groups) or "no groups"} gives a role here ({", ".join(sorted(m))} do): '
                          'this person could not get past the sign-in service', file=sys.stderr)
            if u == 'add':
                authelia.add_user(where, args.name, _sign_in_password(args), groups, args.email or '', args.display_name or '')
                print(f'added {args.name} ({", ".join(groups)}). They register a second factor (an authenticator app or a security key) at '
                      'their first sign-in; the one-time code that confirms it is them: storageforge-index authelia codes')
            elif u == 'passwd':
                authelia.set_password(where, args.name, _sign_in_password(args))
                print(f'new password for {args.name}')
            elif u == 'groups':
                authelia.set_groups(where, args.name, groups)
                print(f'{args.name} is in {", ".join(groups)}')
            elif u in ('disable', 'enable'):
                authelia.set_disabled(where, args.name, u == 'disable')
                print(f'{args.name} is {u}d in the sign-in service')
            elif u == 'remove':
                authelia.remove_user(where, args.name)
                print(f'removed {args.name} from the sign-in service')
            _audit_any(db, conn, f'authelia.user.{u}', username=args.name, **({'groups': groups} if u in ('add', 'groups') else {}))
        elif a == 'groups':
            if args.reset:
                m = identity.set_mapping(conn, dict(identity.DEFAULT_GROUPS), 'cli')
            elif args.set:
                m = identity.set_mapping(conn, identity.parse_mapping(','.join(args.set)), 'cli')
            else:
                m = identity.mapping(conn)
            if args.reset or args.set:
                written = authelia.rewrite(where, m, branding.name(conn) or '')
                _audit_any(db, conn, 'role.groups', groups=m, sign_in_config=written)
                print('the sign-in service\'s configuration is written again: restart it (docker compose restart authelia)' if written
                      else 'the sign-in service is not configured yet: authelia init writes it with these groups')
            if args.json:
                print(json.dumps(m, indent=2, sort_keys=True))
            else:
                for g, r in sorted(m.items()):
                    print(f'{g:<32} {r}{"" if users.role_exists(conn, r) else "   (no such role)"}')
        elif a == 'migrate':
            got = authelia.migrate(where, conn, identity.groups_of_role(conn), dry_run=args.dry_run)
            if args.json:
                print(json.dumps(got, indent=2))
            else:
                print(('would move' if args.dry_run else 'moved') + f' {len(got["moved"])} account(s) into the sign-in service: {", ".join(got["moved"]) or "none"}')
                if got['kept_hash']:
                    print(f'  their password carries over (a hash the sign-in service reads): {", ".join(got["kept_hash"])}')
                if got['needs_password']:
                    print(f'  their password could not carry over (the web UI kept scrypt hashes, which the sign-in service cannot read): '
                          f'{", ".join(got["needs_password"])}. Give each a new one: storageforge-index authelia user passwd NAME')
                if got['security_keys']:
                    print('  security keys cannot move; each person registers theirs again at the portal: '
                          + ', '.join(f'{n} ({k})' for n, k in sorted(got['security_keys'].items())))
                if got['skipped']:
                    print(f'  already in the sign-in service, left as they are: {", ".join(got["skipped"])}')
                if got['no_group']:
                    print('  not moved, no group gives their role: ' + ', '.join(f'{x["username"]} ({x["role"]})' for x in got['no_group'])
                          + '. Map one (authelia groups --set GROUP=ROLE) and run migrate again')
            if not args.dry_run:
                _audit_any(db, conn, 'authelia.migrate', moved=got['moved'], needs_password=got['needs_password'], no_group=[x['username'] for x in got['no_group']])
        elif a == 'names':
            s = authelia.site(where)
            if not s:
                raise authelia.AutheliaError('the sign-in service is not configured yet: storageforge-index authelia init --domain NAME')
            names = authelia.sites(s['domain'], s['port'], s.get('extra') or (), s.get('tailnet') or '')
            urls = [authelia.public_url(n, p) for n, p in names]
            if args.json:
                print(json.dumps([{'name': n, 'port': p, 'url': u, 'tailnet': n == (s.get('tailnet') or None)} for (n, p), u in zip(names, urls)], indent=2))
            for (n, _), u in [] if args.json else zip(names, urls):
                print(u + ('   (on the tailnet)' if n == s.get('tailnet') else ''))
            return 0
        elif a == 'codes':
            if 'smtp' in authelia.mailed(where):
                # mailed to the running server, which keeps them in memory: asked over its socket (codecatch.Local)
                from . import codecatch
                try:
                    live = codecatch.local_codes()
                except OSError:
                    print('the sign-in service mails its codes to the running server, and none answers here: run this inside the '
                          'storageforge container (docker compose exec storageforge storageforge-index authelia codes). A person with an '
                          'invite link sees theirs on its page', file=sys.stderr)
                    return 1
                by_address = {u['email'].lower(): u['username'] for u in authelia.list_users(where) if u['email']}
                for c in live:
                    print(f'{by_address.get(c["address"], c["address"])}  {c["code"]}  ({c["age"]} s ago)')
                if not live:
                    print('no codes now: one comes when a person asks to register a second factor, and lasts 5 minutes')
                _pq_audit(db, conn, 'codes.view', None, {'via': 'shell', 'usernames': sorted(by_address.get(c['address'], '?') for c in live)})
            else:
                print(authelia.codes(where) or 'no codes yet: the sign-in service writes one when a person registers a second factor')
        elif a == 'assets':
            got = authelia.write_assets(where, conn)
            print(f'portal logo: {got["logo"]}, icon: {got["favicon"]}')
    except (authelia.AutheliaError, identity.IdentityError, ValueError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    return 0


def cmd_breakglass(args) -> int:
    """A one-time code for the break-glass socket (breakglass.py): the web UI as an admin while the sign-in service is down."""
    from . import breakglass
    db, conn = open_db(args)
    try:
        code, until = breakglass.make(conn, args.minutes)
    except ValueError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    _audit_any(db, conn, 'breakglass.code', minutes=args.minutes)
    sock = os.environ.get('STORAGEFORGE_BREAKGLASS_SOCKET') or '/run/sf-breakglass/breakglass.sock'
    print(f'one-time code, good once until {when(until)}:\n\n    {code}\n')
    print('From your own computer (root on this machine reaches the socket through its Docker volume):')
    print('    ssh -L 8442:$(docker volume inspect -f \'{{.Mountpoint}}\' storageforge_sf-breakglass)/breakglass.sock root@<this machine>')
    print(f'then open http://localhost:8442/login and type the code. (In the container the socket is {sock}.)')
    return 0


def cmd_platforms(args) -> int:
    """`platforms list` and `platforms actions NAME`: the platform API connections (apiconn.py) and the write actions turned on for each,
    which the platform's plan steps (steps_platform.py) need. Adding, accepting a certificate and replacing a token stay in the web UI,
    which shows the guide and the certificate before anything is sent."""
    from . import apiconn, apiguide
    from .vault import Vault, VaultError
    db, conn = open_db(args)
    if args.platforms_cmd == 'list':
        rows = apiconn.listing(conn)
        if args.json:
            print(json.dumps([{k: r.get(k) for k in ('name', 'kind', 'title', 'base_url', 'host', 'state', 'actions', 'read_at')} for r in rows], indent=2))
            return 0
        for r in rows:
            print(f'{r["name"]:<24} {r["title"]:<28} {r["state"]:<24} {", ".join(r["actions"]) or "read-only"}')
        if not rows:
            print('no platform connections (add one in the web UI: Admin, Connections)', file=sys.stderr)
        return 0
    row = apiconn.by_name(conn, args.name)
    if not row:
        print(f'error: there is no platform connection named {args.name}', file=sys.stderr)
        return 2
    known = apiguide.actions(row['kind'])
    if args.set is None and not args.add and not args.remove:
        print(f'{row["name"]} ({row["title"]}): {", ".join(row["actions"]) or "read-only"}')
        print(f'actions it can have: {", ".join(known) or "none: only reading is offered"}')
        return 0

    def names(values):
        return [x for v in values or [] for x in v.replace(',', ' ').split()]
    want = set(names([args.set])) if args.set is not None else set(row['actions'])
    want = (want | set(names(args.add))) - set(names(args.remove))
    unknown = sorted(set(names(args.remove)) - set(known))
    try:
        if unknown:
            raise apiconn.ConnError(f'{row["title"]} has no action {", ".join(unknown)}' + (f': it has {", ".join(known)}' if known else ''))
        got = apiconn.set_actions(conn, row['conn_id'], sorted(want))
    except apiconn.ConnError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    detail = {'name': row['name'], 'actions': got['actions'], 'was': row['actions']}
    try:   # the same entry the web UI writes for the same change, HMAC-chained when the vault secret is available
        with Vault(db, conn).unlock() as v:
            _audit(db, conn, v, 'platform.actions', host=row['host'], **detail)
    except VaultError:
        _audit(db, conn, None, 'platform.actions', host=row['host'], **detail)
    print(f'{row["name"]}: {", ".join(got["actions"]) or "read-only"}')
    for a in sorted(set(got['actions']) - set(row['actions'])):      # what each newly turned-on action needs on the platform, as the web UI says
        print(f'\n{a} needs on {row["title"]}:')
        for step in apiguide.action_steps(row['kind'], a):
            print(f'  {step["say"]}')
            for line in step.get('run') or []:
                print(f'    {line}')
    return 0


def cmd_schedule(args) -> int:
    from . import scheduler
    db, conn = open_db(args)
    try:
        cmd = args.schedule_cmd
        if cmd == 'list':
            schedules = scheduler.list_schedules(conn, host=args.host, task_type=args.type,
                                                 paused=True if args.paused else None)
            if args.json:
                print(json.dumps(schedules, indent=2))
            else:
                if not schedules:
                    print("No schedules found.")
                    return 0
                print(f"{'ID':<6} {'NAME':<24} {'HOST':<16} {'CRON':<16} {'TYPE':<8} {'PAUSED':<8} {'NEXT RUN':<21} {'LAST STATUS'}")
                print("-" * 113)
                for s in schedules:
                    nxt = when(s['next_run_at'])
                    print(f"{s['schedule_id']:<6} {s['name'][:23]:<24} {s['host'][:15]:<16} {s['cron_expr']:<16} "
                          f"{s['task_type']:<8} {'yes' if s['paused'] else 'no':<8} {nxt:<21} {s['last_status'] or '—'}")
            return 0

        elif cmd == 'add':
            cfg = json.loads(args.config) if args.config else {}
            body = {
                'name': args.name,
                'host': args.host,
                'cron_expr': args.cron,
                'task_type': args.type,
                'task_ref': args.ref,
                'config': cfg,
                'paused': args.paused,
            }
            sched, token = scheduler.create_schedule(conn, body, 'cli')
            if args.json:
                print(json.dumps({'schedule': sched, 'token': token}, indent=2))
            else:
                print(f"Created schedule #{sched['schedule_id']} ({sched['name']}) on {sched['host']}")
                print(f"Auth token: {token}")
                print("Keep this token safe; it authenticates execution reports from the client.")
            return 0

        elif cmd == 'get':
            sched = scheduler.get_schedule(conn, args.id)
            print(json.dumps(sched, indent=2))
            return 0

        elif cmd == 'pause':
            sched = scheduler.pause_schedule(conn, args.id, True, 'cli')
            print(f"Paused schedule #{args.id} ({sched['name']})")
            return 0

        elif cmd == 'resume':
            sched = scheduler.pause_schedule(conn, args.id, False, 'cli')
            print(f"Resumed schedule #{args.id} ({sched['name']})")
            return 0

        elif cmd == 'remove':
            sched = scheduler.get_schedule(conn, args.id)
            scheduler.delete_schedule(conn, args.id, 'cli')
            print(f"Removed schedule #{args.id} ({sched['name']})")
            return 0

        elif cmd == 'token':
            token = scheduler.token_for_schedule(conn, args.id, 'cli')
            print(f"Generated new auth token for schedule #{args.id}:\n{token}")
            return 0

        elif cmd == 'runs':
            runs = scheduler.get_schedule_runs(conn, schedule_id=args.id, host=args.host, limit=args.limit)
            if args.json:
                print(json.dumps(runs, indent=2))
            else:
                if not runs:
                    print("No runs recorded.")
                    return 0
                print(f"{'RUN ID':<8} {'SCHED':<6} {'STATUS':<12} {'STARTED':<21} {'EXIT':<6} {'VERIFIED':<10} {'SUMMARY'}")
                print("-" * 93)
                for r in runs:
                    st = when(r['started_at'])
                    v = 'passed' if r['verified'] == 1 else 'failed' if r['verified'] == -1 else 'none'
                    summ = (r['verify_result'] or {}).get('summary', '')[:30]
                    print(f"{r['run_id']:<8} {r['schedule_id']:<6} {r['status']:<12} {st:<21} {str(r['exit_code']):<6} {v:<10} {summ}")
            return 0

        elif cmd == 'cron':
            sched = scheduler.get_schedule(conn, args.id)
            print(scheduler.generate_cron_entry(sched).strip())
            return 0

        elif cmd == 'install-script':
            sched = scheduler.get_schedule(conn, args.id)
            report_url = args.report_url or ''
            token = scheduler.token_for_schedule(conn, args.id, 'cli')
            print(scheduler.handed_out_install_script(conn, sched, report_url, token))
            return 0

        elif cmd == 'run':
            if getattr(args, 'local', False):
                import subprocess
                import tempfile
                import time
                sched = scheduler.get_schedule(conn, args.id)
                script, sargs = scheduler.generate_task_script(conn, sched)
                started = int(time.time())
                with tempfile.NamedTemporaryFile('w', suffix='.sh', delete=False) as tf:
                    tf.write(script)
                    tmp_path = tf.name
                try:
                    os.chmod(tmp_path, 0o750)
                    env = {**os.environ, **(sched['config'].get('env') or {})}
                    timeout = int(sched['config'].get('timeout_sec') or 3600) or None
                    proc = subprocess.run(['/bin/bash', tmp_path, *sargs], capture_output=True, text=True,
                                          timeout=timeout, env=env)
                    rc = proc.returncode
                    out = (proc.stdout or '') + ('\n' + proc.stderr if proc.stderr else '')
                except subprocess.TimeoutExpired:
                    rc, out = 124, 'Schedule execution timed out'
                finally:
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
                finished = int(time.time())
                res = scheduler.ingest_report(conn, {
                    'schedule_id': args.id,
                    'started_at': started,
                    'finished_at': finished,
                    'exit_code': rc,
                    'output': out,
                }, 'cli:run')
                if args.json:
                    print(json.dumps(res, indent=2))
                else:
                    print(f"Run #{res['run_id']} finished with status={res['status']} (exit={rc}): {res['verify_result']['summary']}")
                return 0 if res['status'] in ('verified', 'reported') else 1
            import time
            from . import alerts, deploy, engine
            from .vault import actor_name
            sched = scheduler.get_schedule(conn, args.id)
            who = actor_name()
            # the same run as the web's Run now: it records the install and promotes the token, so the controller knows
            # the timer is on the host (a delete is refused and a pause reaches it)
            try:
                gid, _items = scheduler.start_run(db, conn, sched, who, alerts.get_setting(conn, 'report_url'))
            except scheduler.NotReady as exc:
                raise SystemExit(str(exc))
            while engine.running(gid):
                time.sleep(0.5)
            results = engine.runs(conn, gid)
            ok_all = bool(results) and all(r.get('status') in deploy.FINISHED for r in results)
            if args.json:
                print(json.dumps({'schedule_id': args.id, 'group': gid, 'ok': ok_all, 'runs': results}, indent=2, default=str))
            else:
                for r in results:
                    print(f"{r.get('host')}: {r.get('status')} (exit={r.get('exit_code')}, deploy run #{r.get('run_id')})")
            return 0 if ok_all else 1

        elif cmd == 'verify':
            if args.run_id:
                res = scheduler.reverify_run(conn, args.run_id)
            else:
                res = scheduler.verify_schedule(conn, args.id)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"Schedule #{args.id} verification: {res['status']} — {res['verify_result']['summary']}")
                for chk in res['verify_result'].get('checks') or []:
                    print(f"  [{chk['status'].upper():<4}] {chk['name']}: {chk['message']}")
            return 0 if res['verified'] != -1 else 1

    finally:
        conn.close()
    return 0


def cmd_tls(args) -> int:
    """The web authority and the web certificate (tlssigner.py): init at deploy, the signer service, its state, and a request."""
    from . import tlssigner
    env = dict(os.environ)

    def say(line):
        print(f'init-secrets: {line}', file=sys.stderr)
    if args.tls_cmd == 'init':
        host = tlssigner.host_info(args.hostname or None, args.fqdn if args.hostname else None)
        state = tlssigner.init(args.webca, args.tls, args.req, env, host=host, log=say)
        if state['leaf_fingerprint']:
            say(f'web certificate SHA-256 Fingerprint={state["leaf_fingerprint"]}')
        if state['mode'] == 'authority':
            name = (env.get('STORAGEFORGE_AUTH_DOMAIN') or '').strip().lower() or (state['names'] or state['addresses'] or ['<this machine>'])[0]
            port = env.get('STORAGEFORGE_HTTPS_PORT') or '8443'
            say(f'web authority SHA-256 Fingerprint={state["ca_fingerprint"]}')
            say(f'install the authority from Setup or https://{name}:{port}/ca on each device, once')
        for n in state['uncovered']:
            say(tlssigner.warn_uncovered(state, n))
        if state['error']:
            say(f'warning: {state["error"]}')
        return 0 if state['leaf_fingerprint'] or state['mode'] == 'self-signed' else 1
    if args.tls_cmd == 'signer':
        tlssigner.loop(args.webca, args.tls, args.req, env)
        return 0
    if args.tls_cmd == 'request':
        print(tlssigner.request(args.req, args.kind, args.by))
        return 0
    state = tlssigner.read_state(args.req)
    print(json.dumps(state, indent=2))
    return 0 if state else 1


def cmd_healthcheck(args) -> int:
    import urllib.request
    try:
        with urllib.request.urlopen(args.url, timeout=4) as r:
            body = json.loads(r.read())
            return 0 if body.get('status') == 'ok' else 1
    except Exception as exc:
        print(f'unhealthy: {exc}', file=sys.stderr)
        return 1



def cmd_copies(args) -> int:
    from . import copies

    def place(value):
        host, _, path = value.partition(':')
        return {'host': host, 'path': path}

    _, conn = open_db(args)
    try:
        got = copies.prepare_sync(conn, place(args.src), place(args.dst), 'cli',
                                  delete=args.delete, schedule=args.schedule, keep_replaced=args.keep_replaced,
                                  **({'single_file': True} if args.file else {}))
    except (ValueError, LookupError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    finally:
        conn.close()
    print(f"Plan {got['plan']}: {got['name']}")
    return 0


def cmd_archive(args) -> int:
    import posixpath
    from . import changes, moves, scriptkit, steps_archive

    def split_place(value: str, default_host: str | None = None) -> tuple[str, str]:
        if ':' in value and not value.startswith('/'):
            h, _, p = value.partition(':')
            return h.strip(), p.strip()
        if not default_host:
            raise ValueError('specify host:/path')
        return default_host, value.strip()

    actor = f'cli:{os.environ.get("USER", "?")}'
    _, conn = open_db(args)
    try:
        if args.archive_action == 'extract':
            sh, arc_path = split_place(args.archive)
            dh, dst_path = split_place(args.dest, default_host=sh)
            if dh.lower() != sh.lower():
                raise ValueError('extract runs on the host holding the archive; copy the archive first or omit the second host')
            name = args.plan or f'Extract {posixpath.basename(arc_path)} on {sh}'
            pid = changes.save_plan(conn, {
                'name': name[:80],
                'tasks': [{'type': 'archive-extract', 'host': sh, 'params': {
                    'archive': arc_path, 'dest': dst_path, 'verify_checksum': not args.no_verify,
                }}],
            }, actor)
            chk = _print_check(conn, changes, pid)
            print(f'saved change plan #{pid}: {name[:80]}')
            return 1 if chk['crit'] else 0

        sh, src_path = split_place(args.src)
        codec = args.codec
        comp_host = (args.compress_host or '').strip()
        comp_on = args.compress_on or ('worker' if comp_host else 'source')
        if comp_on == 'worker' and not comp_host:
            raise ValueError('--compress-on worker requires --compress-host HOST')
        if comp_host and comp_on != 'worker':
            comp_on = 'worker'
        if args.dest:
            dh, dst_path = split_place(args.dest, default_host=sh)
        else:
            dh, dst_path = sh, steps_archive.default_archive_path(src_path, codec)
        same_host = dh.lower() == sh.lower()
        if same_host and (not comp_host or args.trash_source):
            if not any(dst_path.lower().endswith(ext) for ext in steps_archive.ARCHIVE_SUFFIXES):
                dst_path = posixpath.join(dst_path, posixpath.basename(src_path.rstrip('/')) + steps_archive.archive_ext(codec))
            name = args.plan or f'Archive {sh}:{src_path}'
            params = {
                'path': src_path, 'dest': dst_path, 'codec': codec,
                'verify': not args.no_verify, 'trash_source': bool(args.trash_source),
            }
            if comp_host:
                params['compress_host'] = comp_host
            pid = changes.save_plan(conn, {
                'name': name[:80],
                'tasks': [{'type': 'archive', 'host': sh, 'params': params}],
            }, actor)
            chk = _print_check(conn, changes, pid)
            print(f'saved change plan #{pid}: {name[:80]}')
            return 1 if chk['crit'] else 0

        if args.trash_source:
            raise ValueError('--trash-source is only supported on same-host change plans')
        if codec not in scriptkit.STREAM_CODECS:
            raise ValueError('streaming or CPU-offloaded Moves archives use zstd-ultra, xz-extreme or zstd-high so decompression verifies in stream')
        name = args.plan or (f'Archive {sh}:{src_path} via {comp_host}' if same_host else f'Archive {sh}:{src_path} to {dh}')
        resolved = moves.archive_path(src_path, dst_path, codec)
        opts = {'archive_codec': codec, 'compress_on': comp_on}
        if comp_on == 'worker':
            opts['compress_host'] = comp_host
        pid = moves.save_plan(conn, {
            'name': name[:80],
            'steps': [{'method': 'archive', 'src': {'host': sh, 'path': src_path}, 'dst': {'host': dh, 'path': resolved},
                       'options': opts}],
        }, actor)
        chk = moves.check(conn, moves.get_plan(conn, pid))
        for st in chk['steps']:
            for it in st['items']:
                print(f'  {it["level"]:<5} {it["text"]}')
        print(f'saved move plan #{pid}: {name[:80]} -> {dh}:{resolved}')
        return 1 if chk['crit'] else 0
    except (ValueError, LookupError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    finally:
        conn.close()


def build_parser() -> argparse.ArgumentParser:
    from .copies import SCHEDULES
    from .scriptkit import CODECS

    p = argparse.ArgumentParser(prog='storageforge-index', description=__doc__)
    p.add_argument('--version', action='version', version=__version__)
    p.add_argument('--db', default=DEFAULT_DB, help='SQLite path or postgresql:// URL (env STORAGEFORGE_DB)')
    sub = p.add_subparsers(dest='cmd', required=True)

    s = sub.add_parser('scan', help='index one or more hosts over SSH')
    s.add_argument('--host', action='append', required=True, help='hostname or IP; repeat for several hosts')
    s.add_argument('--user', help='SSH user')
    s.add_argument('--key', help='SSH private key (key authentication only; never prompts)')
    s.add_argument('--port', type=int, default=22)
    s.add_argument('--ssh-option', action='append', type=ssh_option, metavar='OPT',
                   help='extra ssh -o option, again for more (ProxyJump and ProxyCommand are refused: a hop would not keep to the key exchange policy)')
    s.add_argument('--local', action='store_true', help='scan this machine without SSH')
    s.add_argument('--path', action='append', help='index only this subtree (repeatable); default is every eligible mount')
    s.add_argument('--exclude-path', action='append', help='absolute path to skip (repeatable)')
    s.add_argument('--exclude-name', action='append', help='file or directory name glob to skip anywhere (repeatable)')
    s.add_argument('--no-default-excludes', action='store_true',
                   help=f'do not skip {", ".join(DEFAULT_EXCLUDE_PATHS + DEFAULT_EXCLUDE_NAMES)}')
    s.add_argument('--include-network', action='store_true', help='also walk NFS/SMB/rclone/sshfs mounts')
    s.add_argument('--include-tmpfs', action='store_true')
    s.add_argument('--include-fstype', action='append', metavar='FS', help='walk a normally skipped type, e.g. overlay')
    s.add_argument('--parallel', type=int, default=4, help='concurrent find streams per host (default 4)')
    s.add_argument('--batch-size', type=int, default=20_000)
    s.add_argument('--checksum', action='store_true', help='sha256 files whose size collides with another file')
    s.add_argument('--checksum-min-size', type=size_arg, default=1 << 20, metavar='SIZE')
    s.add_argument('--max-delete-ratio', type=float, default=0.5,
                   help='refuse a diff that deletes more than this share of a mount (default 0.5)')
    s.add_argument('--no-nice', action='store_true', help='do not run find under nice/ionice')
    s.add_argument('--dry-run', action='store_true', help='show the mount plan and find commands, write nothing')
    s.add_argument('--json', action='store_true', help='print a JSON summary per host')
    s.set_defaults(fn=cmd_scan)

    q = sub.add_parser('search', help='find files across every indexed host')
    q.add_argument('pattern', nargs='?', help='shell-style name pattern, e.g. "*.cr2" or "IMG_2019*"')
    q.add_argument('--name', help='same as the positional pattern')
    q.add_argument('--host', action='append', help='limit to host (repeatable)')
    q.add_argument('--size-gt', '--min-size', dest='size_gt', type=size_arg, metavar='SIZE')
    q.add_argument('--size-lt', '--max-size', dest='size_lt', type=size_arg, metavar='SIZE')
    q.add_argument('--type', choices=['f', 'd', 'l'], help='file, directory or symlink')
    q.add_argument('--ext', action='append', help='extension(s), comma separated')
    q.add_argument('--under', help='only below this directory')
    q.add_argument('--path-contains', help='substring of the directory path')
    q.add_argument('--newer-than', type=parse_age, metavar='AGE', help='modified within, e.g. 7d')
    q.add_argument('--older-than', type=parse_age, metavar='AGE', help='not modified for, e.g. 1y')
    q.add_argument('--sort', choices=['path', 'name', 'size', 'mtime', 'host'], default='path')
    q.add_argument('--desc', action='store_true')
    q.add_argument('--limit', type=int, default=100)
    q.add_argument('--format', choices=['table', 'json', 'paths'], default='table')
    q.set_defaults(fn=cmd_search)

    c = sub.add_parser('changes', help='files added, modified or deleted in a scan')
    c.add_argument('--host', required=True)
    c.add_argument('--scan', type=int, help='scan id (default: latest)')
    c.add_argument('--limit', type=int, default=200)
    c.add_argument('--format', choices=['table', 'json'], default='table')
    c.set_defaults(fn=cmd_changes)

    d = sub.add_parser('dupes', help='identical files found by --checksum scans')
    d.add_argument('--host')
    d.add_argument('--min-size', type=size_arg, default=1 << 20, metavar='SIZE')
    d.add_argument('--limit', type=int, default=50)
    d.add_argument('--format', choices=['table', 'json'], default='table')
    d.set_defaults(fn=cmd_dupes)

    cv = sub.add_parser('clamav', help='ClamAV on hosts: where it runs and what it found (deploy and quarantine from the web UI)')
    cv.set_defaults(fn=cmd_clamav, clamav_cmd='status', host=None)
    cvs = cv.add_subparsers(dest='clamav_cmd')
    cvs.add_parser('status', help='each host and its last result (the default)').add_argument('--host')
    cvs.add_parser('list', help='what is open or in quarantine; exit 1 if anything is open').add_argument('--host')

    fo = sub.add_parser('folders', help='duplicate folders by name and structure (no checksums needed)')
    fo.add_argument('--host')
    fo.add_argument('--min-files', type=int, default=3)
    fo.add_argument('--min-size', type=size_arg, default=1 << 20, metavar='SIZE')
    fo.add_argument('--limit', type=int, default=50)
    fo.add_argument('--include-system', action='store_true', help='also compare /usr, /var/lib, node_modules and similar')
    fo.add_argument('--format', choices=['table', 'json'], default='table')
    fo.set_defaults(fn=cmd_folders)

    cr = sub.add_parser('crypto', help='post-quantum SSH key exchange: the policy, its exceptions, and what each host offers; and the crypto inventory (docs/security.md)')
    cr.set_defaults(fn=cmd_crypto, crypto_cmd='status')
    crs = cr.add_subparsers(dest='crypto_cmd')
    crs.add_parser('status', help='the policy and the key exchange of each host and device (the default); exit 1 if one is refused')
    c1 = crs.add_parser('ssh-policy', help='show or set the policy: strict (post-quantum only, the default) or prefer (post-quantum first)')
    c1.add_argument('mode', nargs='?', choices=('strict', 'prefer'))
    c2 = crs.add_parser('exceptions', help='hosts and devices allowed classical key exchange under the strict policy')
    c2.set_defaults(ex_cmd='list', device=False, address=False)
    c2s = c2.add_subparsers(dest='ex_cmd')
    c2s.add_parser('list', help='every exception, with who granted it, when and why (the default)')
    c2a = c2s.add_parser('add', help='allow classical key exchange to one host or device, after post-quantum')
    c2a.add_argument('subject', metavar='HOST')
    c2a.add_argument('--reason', required=True, help='why: kept with the exception and in the audit log')
    c2a.add_argument('--days', type=int, help='the exception ends after this many days (default: no expiry)')
    c2a.add_argument('--device', action='store_true', help='HOST names a network device')
    c2a.add_argument('--address', action='store_true', help='HOST is the IP or DNS name of a host not scanned yet: the exception becomes '
                                                              "that host's at its first scan")
    c2r = c2s.add_parser('remove', help='remove the exception of one host or device')
    c2r.add_argument('subject', metavar='HOST')
    c2r.add_argument('--device', action='store_true', help='HOST names a network device')
    c2r.add_argument('--address', action='store_true', help='HOST is an address exception (a host not scanned yet)')
    c3 = crs.add_parser('probe', help="read each host's key exchange offer from its SSH server, without logging in; exit 1 if one is refused")
    c3.add_argument('subjects', nargs='*', metavar='HOST')
    c3.add_argument('--all', action='store_true', help='every host and network device')
    c3.add_argument('--device', action='store_true', help='the names are network devices')
    c5 = crs.add_parser('acknowledge', help='you checked HOST, and what is installed there no longer allows classical key exchange: drop what '
                                           'is stale on it now from its records (never what is still allowed); audited')
    c5.add_argument('host', metavar='HOST')
    c5.add_argument('--destination', metavar='NAME', help='the destination a stale allowance names (the crypto inventory row\'s "to NAME")')
    c5.add_argument('--legacy', action='store_true', help='the scripts an earlier version installed there, before the key exchange policy')
    c4 = crs.add_parser('inventory', help='every use of public-key crypto, with its status: pq, hybrid, classical with an exception, classical '
                                         'where no post-quantum option exists, or needs action (docs/security.md, Crypto inventory)')
    c4.add_argument('--json', action='store_true', help='print the inventory as JSON, as GET /api/crypto/inventory gives it')

    ac = sub.add_parser('access', help='read-only scan access: status, and the setup script to run as root')
    acs = ac.add_subparsers(dest='access_cmd', required=True)
    a1 = acs.add_parser('status', help='folders the latest scans could not read')
    a1.add_argument('--host')
    a1.add_argument('--limit', type=int, default=50)
    a2 = acs.add_parser('script', help='print the setup script; pipe it to: ssh admin@host sudo sh')
    a2.add_argument('--host', help="use this host's bound scan user")
    a2.add_argument('--user', help='scan user name')
    a2.add_argument('--remove', action='store_true', help='print the removal script instead')
    a3 = acs.add_parser('signing', help='signed scan payloads: what each host\'s last scan was, and whether they are required')
    a3.add_argument('--require', choices=('on', 'off'), help='refuse payloads a host did not sign (a bad signature is always refused)')
    a3.add_argument('--forget', metavar='ADDRESS', help='forget the scan signing key pinned for an address (host, or host:port)')
    ac.set_defaults(fn=cmd_access)

    cp = sub.add_parser('copies', help='manage copies and mirror pairs across hosts')
    cp_sub = cp.add_subparsers(dest='copies_action', required=True)
    cps = cp_sub.add_parser('sync', help='prepare a sync mirror plan between two copies')
    cps.add_argument('src', help='source host:path')
    cps.add_argument('dst', help='destination host:path')
    cps.add_argument('--delete', action='store_true', help='delete extraneous files at destination')
    cps.add_argument('--schedule', choices=SCHEDULES, default='daily', help='sync schedule')
    cps.add_argument('--file', action='store_true', help='mirror two indexed regular files by their exact paths')
    cps.add_argument('--keep-replaced', action='store_true', help='keep replaced files')
    cps.set_defaults(fn=cmd_copies)

    ar = sub.add_parser('archive', help='compress files/folders into ultra-lossless archives (in-place or streamed across hosts) and extract')
    ar_sub = ar.add_subparsers(dest='archive_action', required=True)
    arc = ar_sub.add_parser('create', help='prepare a lossless archive plan (same host Change plan, or cross-host compressed Moves stream)')
    arc.add_argument('src', help='source host:/path')
    arc.add_argument('dest', nargs='?', help='destination [/path or dst_host:/path]; defaults to <src>.tar.zst on the source host')
    arc.add_argument('--codec', choices=CODECS, default='zstd-ultra',
                     help='lossless compression profile (default: zstd-ultra)')
    arc.add_argument('--compress-on', choices=['source', 'destination', 'worker'],
                     help='who runs compression CPU: source (sender), destination (receiver), or worker (remote compression host)')
    arc.add_argument('--compress-host', metavar='HOST',
                     help='remote compression agent host (spares weak or busy sender/receiver CPU, including same-host archives)')
    arc.add_argument('--trash-source', action='store_true', help='same-host only: move original to .storageforge-trash after archive verifies')
    arc.add_argument('--no-verify', action='store_true', help='skip round-trip decompression check')
    arc.add_argument('--plan', help='plan name')
    arc.set_defaults(fn=cmd_archive)
    arex = ar_sub.add_parser('extract', help='prepare a safe archive extraction Change plan')
    arex.add_argument('archive', help='archive host:/path/to/file.tar.zst')
    arex.add_argument('dest', help='destination folder [/path or host:/path]')
    arex.add_argument('--no-verify', action='store_true', help='skip .sha256 sidecar check before extracting')
    arex.add_argument('--plan', help='plan name')
    arex.set_defaults(fn=cmd_archive)

    mv = sub.add_parser('moves', help='data move plans: list, check against the index, write the rsync script')
    mvs = mv.add_subparsers(dest='moves_cmd', required=True)
    mvs.add_parser('list')
    m1 = mvs.add_parser('check'); m1.add_argument('id', type=int)
    m2 = mvs.add_parser('script', help='write the Bash script that runs the plan')
    m2.add_argument('id', type=int)
    m2.add_argument('-o', '--output', help='file to write (default stdout); made executable')
    m3 = mvs.add_parser('import', help='save a plan from a JSON file ({"name", "steps": [...]})')
    m3.add_argument('file'); m3.add_argument('--id', type=int, help='replace this plan')
    mv.set_defaults(fn=cmd_moves)

    ta = sub.add_parser('tasks', help='storage tasks: list, check against the index, write the Bash script')
    tas = ta.add_subparsers(dest='tasks_cmd', required=True)
    tas.add_parser('list')
    t1 = tas.add_parser('check'); t1.add_argument('id', type=int)
    t2 = tas.add_parser('script', help='write the Bash script that runs the task')
    t2.add_argument('id', type=int)
    t2.add_argument('-o', '--output', help='file to write (default stdout); made executable')
    t3 = tas.add_parser('import', help='save a task from a JSON file ({"name", "host", "blocks": [...]})')
    t3.add_argument('file'); t3.add_argument('--id', type=int, help='replace this task')
    ta.set_defaults(fn=cmd_tasks)

    gi = sub.add_parser('git', help='git repositories found by scans: state, copies and archives')
    gi.add_argument('--host')
    gi.add_argument('--format', choices=['table', 'json'], default='table')
    gi.set_defaults(fn=cmd_git)

    ag = sub.add_parser('agent', help='the optional agent on a host: switch it, install it, start, stop, check and remove it (docs/agent.md)')
    ags = ag.add_subparsers(dest='agent_cmd', required=True)
    ags.add_parser('list', help='every host with its agent\'s state')
    for verb, what in (('on', 'allow the agent on this host (nothing happens there yet)'), ('off', 'switch it off again (not while one is enrolled)'),
                       ('start', 'start a stopped agent'), ('stop', 'stop it; it stays stopped across reboots'), ('restart', 'restart it'),
                       ('status', 'ask the host: running, and whether its key is the pinned one'),
                       ('check', 'the check from outside, now; any finding wipes the agent'),
                       ('remove', 'forget its key here, then take it off the host')):
        ags.add_parser(verb, help=what).add_argument('host')
    ai = ags.add_parser('install', help='set it up through deploy access and enroll it; waits for the install to finish')
    ai.add_argument('host')
    ai.add_argument('--install-podman', action='store_true', help='install Podman with the host\'s package manager if it has no runtime')
    ai.add_argument('--accept-new-key', action='store_true', help='let the host take a controller key other than the one it pinned')
    ai.add_argument('--after-wipe', action='store_true', help='enroll an agent again on a host whose agent was wiped, having looked at the host')
    sa = ags.add_parser('setup-again', help='set an enrolled agent up again in place, keeping its identity: the new storageforge-agentctl, the '
                                             'controller\'s ML-DSA-87 key pinned there, its plugins applied again (post-quantum signatures); a '
                                             'manifest on the host that is not this controller\'s own copy is set aside')
    sa.add_argument('host')
    sa.add_argument('--line', help='a monitoring-only host: the storageforge-agent-adopt line its setup printed when you ran it there by hand (- reads stdin)')
    ag.set_defaults(fn=cmd_agent)

    sh = sub.add_parser('shares', help="deploy the shares (NFS, SMB and the driver protocols) in a host's design")
    shs = sh.add_subparsers(dest='shares_cmd', required=True)
    s1 = shs.add_parser('check'); s1.add_argument('host')
    s2 = shs.add_parser('script', help='write the deploy script (server + client mounts)')
    s2.add_argument('host'); s2.add_argument('-o', '--output')
    sh.set_defaults(fn=cmd_shares)

    ch = sub.add_parser('plan', help='staged change plans for folders, btrfs, mounts and drives (not "changes": that is file changes)')
    chs = ch.add_subparsers(dest='changes_cmd', required=True)
    chs.add_parser('list'); chs.add_parser('types', help='task types and their fields')
    c1 = chs.add_parser('check'); c1.add_argument('id', type=int)
    plan_help = {
        'script': 'write the plan as a Bash script',
        'ansible': 'write the plan as an Ansible playbook',
        'terraform': 'export the plan\'s workloads as Terraform HCL',
        'opentofu': 'export the plan\'s workloads as OpenTofu HCL',
        'puppet': 'export the plan\'s workloads as a Puppet manifest',
    }
    for kind, help_text in plan_help.items():
        c2 = chs.add_parser(kind, help=help_text)
        c2.add_argument('id', type=int); c2.add_argument('-o', '--output')
    c3 = chs.add_parser('import', help='save a plan from a JSON file ({"name", "tasks": [...]})')
    c3.add_argument('file'); c3.add_argument('--id', type=int, help='replace this plan')
    ch.set_defaults(fn=cmd_plan)

    dp = sub.add_parser('deploy', help='deploy access, deployed jobs and their state, drift and alerts')
    dps = dp.add_subparsers(dest='deploy_cmd', required=True)
    dps.add_parser('status', help='hosts, jobs with their last runs, drift')
    d1 = dps.add_parser('setup-script', help='the deploy setup script, to run as root on a host')
    d1.add_argument('--remove', action='store_true', help='the script that removes it instead')
    dps.add_parser('alerts', help='evaluate alerts now (and notify); exit 1 while any are open')
    dp.set_defaults(fn=cmd_deploy)

    jb = sub.add_parser('jobs', help='deployed and imported jobs, and restic, Borg and Kopia backups found on hosts ("backup" is the database backup)')
    jbs = jb.add_subparsers(dest='jobs_cmd', required=True)
    j1 = jbs.add_parser('list', help='every job, its state and last run')
    j1.add_argument('--host'); j1.add_argument('--format', choices=['table', 'json'], default='table')
    j2 = jbs.add_parser('snapshots', help="a backup job's own snapshots, newest first (runs on its host)"); j2.add_argument('job')
    j3 = jbs.add_parser('found', help='restic, Borg and Kopia backups scans found, redacted on the host'); j3.add_argument('--host')
    j4 = jbs.add_parser('import', help='track a backup found on a host, leaving it as it is')
    j4.add_argument('host'); j4.add_argument('key', help='the key "jobs found" shows'); j4.add_argument('--tool', choices=['restic', 'borg', 'kopia'])
    j5 = jbs.add_parser('take-over', help='a Moves plan whose backup steps take an imported backup over on apply')
    j5.add_argument('job')
    jk = j5.add_mutually_exclusive_group(required=True)
    jk.add_argument('--key-secret', help='the vault secret that is the repository key')
    jk.add_argument('--key-file', help="the host's own root-only password file, by its path (never read by StorageForge)")
    j5.add_argument('--source', action='append', help='a folder to back up (again for more); default: the folders it names')
    j5.add_argument('--repository', help='which of its repositories, when it names several')
    j5.add_argument('--credential', action='append', help='NAME=vault-secret, for a storage service (again for more)')
    j6 = jbs.add_parser('give-back', help='what a job took over runs again as its host set it up'); j6.add_argument('job')
    j7 = jbs.add_parser('restore-test', help='a change plan with a restore test of a backup job, with its own key and settings')
    j7.add_argument('job'); j7.add_argument('--scratch', required=True, help='a dataset of its own, such as /srv/restore-test')
    j7.add_argument('--name'); j7.add_argument('--sample'); j7.add_argument('--schedule', choices=['none', 'daily', 'weekly'])
    jb.set_defaults(fn=cmd_jobs)

    dk = sub.add_parser('docker', help='containers, compose stacks and the folders they use')
    dk.add_argument('--host')
    dk.add_argument('--path', help='which containers use this folder (needs --host)')
    dk.set_defaults(fn=cmd_docker)

    bk = sub.add_parser('backup', help='database backups (essentials by default: keys, bindings, users, designs, plans, audit)')
    bks = bk.add_subparsers(dest='backup_cmd')
    b1 = bks.add_parser('create', help='write a backup now (the default)')
    b2 = bks.add_parser('list', help='backups on disk')
    # The options are accepted before or after the subcommand. A subparser's own defaults would overwrite what was
    # given before it, so the subparser copies default to SUPPRESS and set nothing unless they are typed.
    for x, quiet in ((bk, False), (b1, True), (b2, True)):
        if x is not b2:
            x.add_argument('--full', action='store_true', help='the whole database, file index included (large)',
                           **({'default': argparse.SUPPRESS} if quiet else {}))
            x.add_argument('--keep', type=int, help='then delete the oldest of that kind beyond this many',
                           **({'default': argparse.SUPPRESS} if quiet else {}))
        x.add_argument('--dir', help='backup folder (default $STORAGEFORGE_BACKUP_DIR or <data>/backups)',
                       **({'default': argparse.SUPPRESS} if quiet else {}))
    bk.set_defaults(fn=cmd_backup, backup_cmd='create')

    hc = sub.add_parser('config', help='host configuration history and the reinstall script (mounts, accounts, shares, symlinks)')
    hcs = hc.add_subparsers(dest='config_cmd', required=True)
    hcs.add_parser('list', help='saved versions: the newest of every host, or all of one').add_argument('host', nargs='?')
    h1 = hcs.add_parser('diff', help='what changed between two versions')
    h1.add_argument('old', type=int)
    h1.add_argument('new', type=int)
    h2 = hcs.add_parser('script', help='write the reinstall script of a host')
    h2.add_argument('host', nargs='?')
    h2.add_argument('--id', type=int, help='an older version (see config list)')
    h2.add_argument('-o', '--output', help='file to write (default: print it)')
    h3 = hcs.add_parser('export', help='a .tar.gz of reinstall scripts, records and config files, to keep somewhere else')
    h3.add_argument('host', nargs='?', help='one host (default: all)')
    h3.add_argument('--id', type=int, help='an older version')
    h3.add_argument('-o', '--output', required=True)
    hc.set_defaults(fn=cmd_config)

    rs = sub.add_parser('restore', help='replace the database with a backup (stop the server first)')
    rs.add_argument('file')
    rs.add_argument('--yes', action='store_true', help='really replace it')
    rs.set_defaults(fn=cmd_restore)

    tb = sub.add_parser('toolbox', help='Toolbox catalog, custom entries, release updates, host overrides and staging')
    tbs = tb.add_subparsers(dest='toolbox_cmd')
    x = tbs.add_parser('catalog', help='list catalog entries (official and custom)')
    x.add_argument('--json', action='store_true')
    x = tbs.add_parser('show', help='show one catalog entry')
    x.add_argument('tool')
    x.add_argument('--json', action='store_true')
    x = tbs.add_parser('custom-add', help='save a custom catalog entry YAML (with optional operator .sig file)')
    x.add_argument('file', help='path to the entry YAML file')
    x.add_argument('--signature', help='path to the operator .sig file (read as exact bytes)')
    x = tbs.add_parser('sign', help='attach an operator signature (.sig) to an existing custom entry')
    x.add_argument('tool')
    x.add_argument('sigfile', help='path to the operator .sig file (read as exact bytes)')
    x = tbs.add_parser('catalog-update', help='verify and install a signed official catalog update from a directory')
    x.add_argument('dir', help='directory holding catalog.json, catalog.json.sig and entry .yaml files')
    ov = tbs.add_parser('override', help='read or set a per-host tool override')
    ovs = ov.add_subparsers(dest='override_cmd', required=True)
    x = ovs.add_parser('get', help='print the override YAML for a host and tool')
    x.add_argument('host')
    x.add_argument('tool')
    x = ovs.add_parser('set', help='set (or --clear) the override YAML for a host and tool')
    x.add_argument('host')
    x.add_argument('tool')
    x.add_argument('file', nargs='?', help='path to the override YAML file')
    x.add_argument('--clear', action='store_true', help='remove the override')
    x = tbs.add_parser('updates', help='list staged tools with available catalog updates')
    x.add_argument('--json', action='store_true')
    x = tbs.add_parser('stage', help='save a change plan to install or remove a tool on a host')
    x.add_argument('host')
    x.add_argument('tool')
    x.add_argument('action', nargs='?', choices=('install', 'remove'), default='install')
    x.add_argument('--method', help='preferred install method')
    x.add_argument('--exposure', choices=('loopback', 'management', 'any'))
    x.add_argument('--bind', help='address to bind to when exposure is management')
    x.add_argument('--allow-from', help='CIDRs/addresses allowed to reach it')
    x.add_argument('--input', action='append', default=[], metavar='KEY=VALUE', help='tool input value, repeat for more')
    x.add_argument('--accept-unsigned', action='store_true', help='accept an unsigned custom entry for this host')
    x.add_argument('--with-data', action='store_true', help='for remove: also remove data directories')
    tb.set_defaults(fn=cmd_toolbox, toolbox_cmd='catalog')

    sn = sub.add_parser('sfnet', help="StorageForge's own encrypted network: its members, signed directory, and the link program of the controller")
    sns = sn.add_subparsers(dest='sfnet_cmd')
    sns.add_parser('status', help='the members and what the readings confirm (the default); exit 1 if a member shows a key that is not on record')
    sns.add_parser('link', help='print the link program, which makes the interface of a controller that is not in Docker (docs/infrastructure-map.md)')
    sns.add_parser('paths', help='relay paths: what each member\'s path probe saw, which relay each pair takes, and the relay ports staged').add_argument('--json', action='store_true')
    snd = sns.add_parser('directory', help='sign, inspect, or print the roaming pull script for the SFNet directory')
    snds = snd.add_subparsers(dest='dir_cmd')
    x = snds.add_parser('sign', help='sign the SFNet directory with the deploy signing key and its ML-DSA-87 twin')
    x.add_argument('--hours', type=float, default=24.0, help='validity in hours (1 to 720, default 24)')
    x.add_argument('--public', action='store_true', help='publish the signed directory at /sfnet/directory.json')
    x = snds.add_parser('show', help='show the cached signed SFNet directory (the default)')
    x.add_argument('--json', action='store_true')
    x = snds.add_parser('script', help='print the dual-pinned roaming-peer pull script')
    x.add_argument('--url', help='primary directory mirror URL (defaults to report_url/sfnet/directory.json)')
    x.add_argument('--mirror', action='append', default=[], help='additional mirror URL, repeat for more')
    x.add_argument('--require-pq', action='store_true', help='require ML-DSA-87 verification from the first run')
    snd.set_defaults(dir_cmd='show')
    sn.set_defaults(fn=cmd_sfnet, sfnet_cmd='status')

    od = sub.add_parser('operator-device', help='operator devices on the storage network: laptops and phones that reach the members\' administration ports through two access hubs')
    ods = od.add_subparsers(dest='opdev_cmd')
    ods.add_parser('list', help='each device, its two paths and the handshake each hub last read (the default)').add_argument('--json', action='store_true')
    x = ods.add_parser('add', help='enrol a device: two addresses, two hubs, and its public key or one made here')
    x.add_argument('name')
    x.add_argument('--hub-b', required=True, help='the member path B goes through')
    x.add_argument('--hub-a', help='the member path A goes through (default: the member the controller runs on)')
    x.add_argument('--public-key', help="the device's WireGuard public key (wg pubkey prints it)")
    x.add_argument('--make-key', action='store_true', help='make the key here instead: a recorded classical exception (unlocks the vault)')
    x.add_argument('--user', help='whose device it is (default: this shell\'s user)')
    x = ods.add_parser('profile', help="print a path's wg-quick profile, with its preshared key (unlocks the vault)")
    x.add_argument('id', type=int)
    x.add_argument('side', choices=['a', 'b'])
    ods.add_parser('revoke', help='take a device off its hubs at the next device plan').add_argument('id', type=int)
    ods.add_parser('plan', help="save the device plan: the network's steps and the hubs' rules, with a rollback timer (unlocks the vault)").add_argument(
        '--rollback', type=int, required=True, help='minutes after which the rules undo themselves unless the run is confirmed (1 to 9999)')
    od.set_defaults(fn=cmd_operator_device, opdev_cmd='list')

    st = sub.add_parser('site', help='which client this database belongs to')
    sts = st.add_subparsers(dest='site_cmd')
    sts.add_parser('show', help='its name and id (the default)')
    sts.add_parser('rename', help='change its name').add_argument('name')
    si = sts.add_parser('init', help='name a new site, refuse imported keys, and print the first admin\'s link')
    si.add_argument('--name', required=True)
    si.add_argument('--display-name', help='the name the web UI shows for your lab or company (none by default; Preferences → Name and logo)')
    si.add_argument('--logo', metavar='FILE', help='an SVG or PNG logo for the web UI, at most 256 KiB')
    si.add_argument('--favicon', metavar='FILE', help='an SVG or PNG browser tab icon, at most 64 KiB')
    sts.add_parser('status', help='name, hosts, last scan, open alerts and last backup, tab-separated')
    sts.add_parser('fingerprints', help='its key and host key fingerprints, to compare sites')
    sts.add_parser('archive', help='write the archive reset makes, changing nothing (stop the server first)').add_argument(
        '--archive', help='folder outside the data and backup folders (default $STORAGEFORGE_ARCHIVE_DIR)')
    st.set_defaults(fn=cmd_site, site_cmd='show')

    fe = sub.add_parser('features', help='the parts of the web UI that are on or off for everyone (Admin → Features)')
    fe.add_argument('--json', action='store_true')
    fes = fe.add_subparsers(dest='features_cmd')
    fes.add_parser('list', help='each feature, on or off, and what it needs (the default)').add_argument('--json', action='store_true')
    x = fes.add_parser('set', help='turn on exactly these, and off the rest')
    x.add_argument('names', help='names separated by commas, or all, or none')
    x.add_argument('--json', action='store_true')
    for name, text in (('on', 'turn these on'), ('off', 'turn these off: hidden, refused and not run, their data kept')):
        x = fes.add_parser(name, help=text)
        x.add_argument('names', nargs='+')
        x.add_argument('--json', action='store_true')
    fe.set_defaults(fn=cmd_features, features_cmd='list')

    rt = sub.add_parser('reset', help='archive this site and start a new one: new database, vault and vault secret (stop the server first)')
    rt.add_argument('--site-name', required=True, help='the new site, usually the client')
    rt.add_argument('--archive', help='folder for the old site, outside the data and backup folders (default $STORAGEFORGE_ARCHIVE_DIR)')
    rt.add_argument('--abandon-deployed', action='store_true', help='go ahead although jobs and schedules are still on the old machines')
    rt.add_argument('--yes', action='store_true', help='really do it')
    rt.set_defaults(fn=cmd_reset)

    pr = sub.add_parser('prune', help='drop old change history and job rows (also runs after every scan)')
    pr.add_argument('--days', type=int, help='keep file changes this many days (default $STORAGEFORGE_CHANGE_DAYS or 90)')
    pr.add_argument('--max-rows', type=int, help='and at most this many change rows, oldest scans dropped first '
                                                 '(default $STORAGEFORGE_CHANGE_MAX_ROWS or 2000000)')
    pr.add_argument('--vacuum', action='store_true', help='then shrink the file (slow, locks the database)')
    pr.set_defaults(fn=cmd_prune)

    ro = sub.add_parser('rotate', help='change every key it holds, for when one may have leaked (a dry run without --apply)')
    ro.add_argument('--apply', action='store_true', help='do it: new SSH keys on every host that uses one, sessions ended, invites revoked')
    ro.add_argument('--key', action='append', help='only this vault key (again for more)')
    ro.set_defaults(fn=cmd_rotate)

    cl = sub.add_parser('clone', help='plans that copy a scanned host onto another one: packages, accounts, data disks, share files and user files')
    cl.add_argument('source')
    cl.add_argument('--to', required=True, help='the scanned host to copy onto: a new VM or a freshly installed machine')
    cl.add_argument('--files', default='none', help='none, structure (folders only), all, or folders separated by commas')
    cl.add_argument('--map', action='append', metavar='/MOUNT=/dev/DEVICE', help="which target disk takes a source filesystem; without it, a VM's sf-data disks in order")
    cl.add_argument('--migrate', action='store_true', help='a migration, not a test copy (the notes say what to do at cutover)')
    cl.add_argument('--skip', help='packages to leave out, by commas')
    cl.add_argument('--no-packages', action='store_true'); cl.add_argument('--no-accounts', action='store_true')
    cl.add_argument('--no-shares', action='store_true'); cl.add_argument('--no-snapshots', action='store_true')
    cl.add_argument('--no-services', action='store_true', help='leave the services as the target has them')
    cl.add_argument('--report', action='store_true', help='print the before-and-after what changed report')
    cl.add_argument('--cutover', action='store_true', help='save the migration cutover plan')
    cl.add_argument('--image', metavar='PATH', help='save a disk-image capture plan to this qcow2 path')
    cl.add_argument('--dry-run', action='store_true', help='show the plans and the risks, save nothing')
    cl.set_defaults(fn=cmd_clone)

    vm = sub.add_parser('vm', help='VMs from cloud images: the image catalog, VM specs, and change plans that create or copy a VM')
    vms = vm.add_subparsers(dest='vm_cmd', required=True)
    vms.add_parser('images', help='the cloud images a VM can start from')
    vms.add_parser('specs', help='built-in and saved VM specs')
    vsp = vms.add_parser('spec', help='save a spec: vm spec db --set vcpus=8 --set ram_mb=32768 --set data_disks=200')
    vsp.add_argument('name')
    vsp.add_argument('--set', action='append', metavar='FIELD=VALUE', help='a vm-create field (plan types lists them); again for more')
    vsp.add_argument('--key', help="this vault key's public key as the login key")
    vsp.add_argument('--note')
    vms.add_parser('spec-remove', help='remove a saved spec').add_argument('name')
    for kind, text in (('create', 'save a change plan that creates a VM on a libvirt host'),
                       ('clone', 'save the change plan for a new VM to copy a scanned host onto, sized from it (then: clone)')):
        vc = vms.add_parser(kind, help=text)
        if kind == 'clone':
            vc.add_argument('source', help='the scanned host to copy')
            vc.add_argument('--name', help='the VM name (default <source>-copy)')
            vc.add_argument('--test', action='store_true', help='on the isolated network, from the test-copy spec')
            vc.add_argument('--skip', help='packages to leave out, by commas')
            vc.add_argument('--template', help='a cloud-init template for its first boot (cloudinit list): the short form of --set cloudinit=NAME')
        else:
            vc.add_argument('--name', required=True)
        vc.add_argument('--host', required=True, help='the scanned libvirt host it runs on')
        vc.add_argument('--spec', help='fill empty fields from this spec')
        vc.add_argument('--image', help='a catalog image (vm images)')
        vc.add_argument('--key', help='the vault key whose public key logs in')
        vc.add_argument('--set', action='append', metavar='FIELD=VALUE')
        vc.add_argument('--plan', help='the plan name')
    vcp = vms.add_parser('copy', help='save the change plan that copies a VM as it is from one libvirt host to another (or beside itself)')
    vcp.add_argument('name', help='the VM')
    vcp.add_argument('--from', dest='source', required=True, help='the libvirt host it is on')
    vcp.add_argument('--to', required=True, help='the libvirt host to copy it to')
    vcp.add_argument('--as', dest='as_name', help='the name of the copy (default: the same)')
    vcp.add_argument('--pool', help='the folder pool there (default: default)')
    vcp.add_argument('--network', help='the libvirt network there, for a NIC whose network is not there')
    vcp.add_argument('--live', action='store_true', help='copy it while it runs, from a disk-only snapshot merged back after')
    vcp.add_argument('--start', action='store_true', help='start the copy')
    vcp.add_argument('--keep-macs', action='store_true', help='keep the MAC addresses (run only one of the two)')
    vcp.add_argument('--plan', help='the plan name')
    vm.set_defaults(fn=cmd_vm)

    ci = sub.add_parser('cloudinit', help='cloud-init templates for new VMs: list, show, save, remove, compare and render them')
    cis = ci.add_subparsers(dest='ci_cmd', required=True)
    cis.add_parser('list', help='Login only and your templates, with the saved plans that use each').add_argument(
        '--removed', action='store_true', help='removed templates too')
    x = cis.add_parser('show', help="a template's versions and one version's body (the newest by default)")
    x.add_argument('name')
    x.add_argument('--version', type=int, metavar='N')
    x.add_argument('--json', action='store_true', help='only the body, as JSON')
    x = cis.add_parser('save', help='save FILE (JSON or YAML of the body) as the next version of NAME')
    x.add_argument('name')
    x.add_argument('file')
    x.add_argument('--note', help='what changed, one line')
    x = cis.add_parser('remove', help='remove a template (its versions stay for the plans that pin them), or with --version delete one no saved plan names')
    x.add_argument('name')
    x.add_argument('--version', type=int, metavar='N')
    x = cis.add_parser('compare', help='two versions of a template, in sentences')
    x.add_argument('name')
    x.add_argument('a', type=int)
    x.add_argument('b', type=int)
    x = cis.add_parser('render', help='the files a step would deliver, with the slots shown as markers (login-only for Login only)')
    x.add_argument('name', metavar='NAME[@N]')
    x.add_argument('--for', dest='target', required=True, choices=('vm-create', 'os-install', 'pve-snippet', 'pve-native', 'incus', 'xo', 'truenas', 'tf-libvirt'))
    x.add_argument('--vm', metavar='VMNAME', help='the VM name (default new-vm)')
    x.add_argument('--set', action='append', metavar='PARAM=VALUE', help="a parameter's value; again for more")
    x.add_argument('--out', metavar='DIR', help='write the files into DIR instead of printing them')
    ci.set_defaults(fn=cmd_cloudinit)

    h = sub.add_parser('hosts', help='list indexed hosts')
    hs = h.add_subparsers(dest='hosts_cmd')
    hk = hs.add_parser('keys', help="keys in accounts' authorized_keys, from the last scan; exit 1 if any is unknown")
    hk.add_argument('host', nargs='?')
    ak = hs.add_parser('allow-key', help='a key on hosts that is meant to be there, though not in the vault')
    ak.add_argument('fingerprint')
    ak.add_argument('--note', help='whose it is')
    hs.add_parser('disallow-key', help='undo allow-key').add_argument('fingerprint')
    pk = hs.add_parser('packages', help='packages a host was given on purpose, from its last scan: list, compare or a script to install them elsewhere')
    pk.add_argument('host')
    pk.add_argument('--against', metavar='HOST', help='compare with this host; exit 1 if they differ')
    pk.add_argument('--script', action='store_true', help='write a script that installs them on the machine it runs on (reports unless --apply)')
    pk.add_argument('-o', '--output', help='with --script: write it to this file')
    pk.add_argument('--json', action='store_true')
    hp = hs.add_parser('paths', help='the addresses a host is reached at (LAN, Tailscale, the storage network, others), in the order they are tried')
    hp.add_argument('host')
    hp.add_argument('verb', nargs='?', choices=('list', 'add', 'remove', 'order', 'test'), default='list')
    hp.add_argument('args', nargs='*', help='add/remove/test: ADDRESS[:PORT] or a path id; order: path ids or addresses, first first (none: the default order)')
    hp.add_argument('--port', type=int, help='add: the SSH port there (default: the host\'s)')
    hp.add_argument('--json', action='store_true')
    rk = hs.add_parser('rekey', help='a host was reinstalled or moved: forget its pinned SSH host keys (scan it right after)')
    rk.add_argument('name')
    rk.add_argument('--port', type=int, default=22, help='its SSH port, to drop that known_hosts line too')
    rm = hs.add_parser('remove', help='retire a host: drop its index, graph, scan jobs, bindings and design')
    rm.add_argument('name')
    rm.add_argument('--keep-design', action='store_true', help='keep its saved design')
    h.set_defaults(fn=cmd_hosts)

    def report_opts(x):
        x.add_argument('--title', help='system or network name for the report heading')
        x.add_argument('--as-of', metavar='YYYY-MM-DD', help='date used for backup-age checks (default today)')
        x.add_argument('--kwh-price', type=float, help='electricity price per kWh for the cost estimate')
        x.add_argument('--currency', default='', help='currency symbol for the cost estimate, e.g. $ or €')
        x.add_argument('--idle-share', type=float, default=0.75, help='share of time drives sit idle (default 0.75)')
        x.add_argument('--output', '-o', help='write to a file instead of stdout')

    e = sub.add_parser('export-markdown', help='architecture report for indexed host(s)')
    e.add_argument('--host', action='append', help='host to include (repeatable; default: all)')
    e.add_argument('--blueprint', action='append', help='StorageForge blueprint to overlay (tiers, links, protection)')
    report_opts(e)
    e.set_defaults(fn=cmd_export_markdown)

    r = sub.add_parser('report', help='architecture report from saved payloads, no index needed')
    r.add_argument('--blueprint', help='StorageForge blueprint JSON or YAML')
    r.add_argument('--lsblk', help='output of lsblk -J -b')
    r.add_argument('--fstab', help='/etc/fstab')
    r.add_argument('--df', help='output of df -h or df -B1 -P')
    r.add_argument('--zpool-status', help='output of zpool status')
    r.add_argument('--hostname', help='host name when the payload does not carry one')
    report_opts(r)
    r.set_defaults(fn=cmd_report)

    def payload_opts(x):
        x.add_argument('--blueprint', help='StorageForge blueprint JSON or YAML')
        x.add_argument('--lsblk', help='output of lsblk -J -b')
        x.add_argument('--fstab', help='/etc/fstab')
        x.add_argument('--df', help='output of df -h or df -B1 -P')
        x.add_argument('--zpool-status', help='output of zpool status')
        x.add_argument('--hostname', help='host name when the payload does not carry one')
        x.add_argument('--as-of', metavar='YYYY-MM-DD')

    v = sub.add_parser('vault', help='encrypted SSH key vault and host bindings')
    vs = v.add_subparsers(dest='vault_cmd', required=True)
    vs.add_parser('init', help='create the vault (needs STORAGEFORGE_VAULT_SECRET)')
    vs.add_parser('status', help='check the secret unlocks the vault')
    x = vs.add_parser('add', help='import a private key (file or - for stdin)')
    x.add_argument('--name', required=True)
    x.add_argument('--key-file', required=True)
    x.add_argument('--passphrase-env', metavar='VAR', help='environment variable holding the key passphrase')
    x.add_argument('--comment')
    x = vs.add_parser('generate', help='create a new key inside the vault and print its public key')
    x.add_argument('--name', required=True)
    x.add_argument('--type', choices=['ed25519'], default='ed25519')
    x.add_argument('--comment')
    vs.add_parser('list', help='list keys (fingerprints only)')
    x = vs.add_parser('pubkey', help='print a public key for authorized_keys')
    x.add_argument('--name', required=True)
    x = vs.add_parser('remove', help='delete a key and its bindings')
    x.add_argument('--name', required=True)
    x = vs.add_parser('bind', help='allow a key to reach a host, glob or CIDR')
    x.add_argument('--key', required=True)
    x.add_argument('--host', required=True, help='nas-02, *.tail4c2e.ts.net or 10.0.20.0/24')
    x.add_argument('--user', required=True)
    x.add_argument('--port', type=int, default=22)
    x.add_argument('--actions', default='scan', help='comma list: scan, checksum, deploy, console (a terminal from the web UI: the login is the one it opens)')
    x.add_argument('--priority', type=int, default=100, help='lower wins among equally specific bindings')
    x = vs.add_parser('unbind')
    x.add_argument('--id', type=int, required=True)
    vs.add_parser('bindings', help='list host bindings')
    x = vs.add_parser('resolve', help='show which key and user a host would use')
    x.add_argument('--host', required=True)
    x.add_argument('--action', default='scan')
    vs.add_parser('policy', help="show or set where this site's keys may come from").add_argument(
        'policy', nargs='?', choices=('generate-only', 'open'), help='generate-only: refuse imported keys')
    vs.add_parser('rotate-secret', help='rewrap all keys under STORAGEFORGE_VAULT_NEW_SECRET')
    x = vs.add_parser('starter', help='hand the vault secret to the key enclave the server runs, then forget it (docs/security.md, "Key enclave")')
    x.add_argument('--address', help='where the enclave is; the address the server published in its runtime folder if not given')
    x.add_argument('--wait', type=float, default=60.0, help='seconds to wait for the enclave to answer (default 60)')
    x.add_argument('--watch', action='store_true', help='stay, and unlock it again whenever it comes back locked after a restart; the secret file is read again each time')
    x = vs.add_parser('enclave-pin', help="show the key the configured key enclave is pinned to; --renew pins the key it shows now, after something else restarted it")
    x.add_argument('--renew', action='store_true')
    x = vs.add_parser('second-lock', help='a second share, held in a file on this machine, mixed into the vault key: the secret alone then opens nothing (docs/security.md, "Key enclave")')
    x.add_argument('what', choices=('status', 'on', 'off', 'recover'), help='recover: the recovery share on stdin, to write the host share again on a machine without it')
    x = vs.add_parser('stepup-enroll', help="give the key enclave an account's step-up password (one line on stdin): it then checks that person itself before it makes or changes a key. Security keys are enrolled on the Keys page")
    x.add_argument('user')
    x = vs.add_parser('stepup-forget', help="remove an account's step-up record, for someone who left")
    x.add_argument('user')
    x = vs.add_parser('import-dir', help='import every private key file in a directory (name = file stem)')
    x.add_argument('dir')
    x = vs.add_parser('secret-add', help='store a secret a plan step reads on a host (one line on stdin, or several with --lines), such as a Tailscale auth key')
    x.add_argument('name')
    x.add_argument('--lines', action='store_true', help='the secret is up to 32 lines and 4096 bytes, such as an rclone remote\'s config lines')
    policy_options = (('--step', dict(action='append', help='a step kind this secret may be released for (repeat for more); none named: any')),
                      ('--for-host', dict(action='append', help='a host it may be released for (repeat for more); none named: any')),
                      ('--platform', dict(action='append', help='a platform it may be released for (repeat for more); none named: any')),
                      ('--sensitive', dict(action='store_true', help='with the key enclave: a release takes a step-up the enclave checks itself')))
    for flag, kw in policy_options:
        x.add_argument(flag, **kw)
    x = vs.add_parser('secret-generate', help='make a secret for plan steps (a password, token, hex key, PIN or WireGuard key), print it once and keep it in the vault')
    x.add_argument('name')
    x.add_argument('--kind', default='password', choices=('password', 'token', 'hex', 'pin', 'wireguard'))
    x.add_argument('--length', type=int, help='characters (default per kind: password 24, token 40, hex 64, pin 8)')
    for flag, kw in policy_options:
        x.add_argument(flag, **kw)
    vs.add_parser('secret-list', help='the secrets plan steps use, how each was made and where it was delivered: never a value')
    x = vs.add_parser('secret-rotate', help='a new value for a secret, sent to every host it was delivered to, or to none (a dry run without --apply)')
    x.add_argument('name')
    x.add_argument('--apply', action='store_true')
    x.add_argument('--given', action='store_true', help='for a secret you gave: the new value on stdin, as one line')
    x.add_argument('--lines', action='store_true', help='with --given: the new value is up to 32 lines and 4096 bytes')
    x = vs.add_parser('secret-remove', help='remove a secret plan steps use, and the record of where it went')
    x.add_argument('name')
    x = vs.add_parser('secret-policy', help='show or change what a stored secret may be released for; --none takes the policy off')
    x.add_argument('name')
    x.add_argument('--none', action='store_true', help='no policy: the secret is stored as before 0.5.5')
    for flag, kw in policy_options:
        x.add_argument(flag, **kw)
    x = vs.add_parser('credential-add', help='store a login for a network device that takes no key (Telnet, a password-only SSH, SNMP): the password on the first line of stdin')
    x.add_argument('name')
    x.add_argument('--username', help='the login; for SNMP, the SNMPv3 user, or leave it out and give the v2c community as the password')
    x.add_argument('--enable', action='store_true', help='a second line of stdin is the enable password (Cisco) or the SNMPv3 privacy passphrase')
    vs.add_parser('credential-list', help='the stored device credentials: names, users and when each was stored, never a password')
    x = vs.add_parser('credential-remove', help='remove a stored device credential (a plan step\'s secret or an API token is refused: remove those as such)')
    x.add_argument('name')
    x = vs.add_parser('send-secret', help='write a stored secret to /run/storageforge/secrets/NAME on a host over SSH (mode 600, gone at reboot)')
    x.add_argument('name')
    x.add_argument('--host', required=True)
    x.add_argument('--step', help='the step that will read it there, which a policy on the secret may name (default: send-secret)')
    x.add_argument('--user', help='the SSH login; the host\'s scan login if not given')
    x.add_argument('--key', help='an SSH private key file; your SSH agent and keys if not given')
    x.add_argument('--ssh-option', action='append', default=[], type=ssh_option, metavar='OPT', help='an ssh -o option, again for more')
    reach = (('--user', dict(help='the SSH login; the host\'s scan login if not given')), ('--key', dict(help='an SSH private key file; your SSH agent and keys if not given')),
             ('--ssh-option', dict(action='append', default=[], type=ssh_option, metavar='OPT', help='an ssh -o option, again for more')))
    x = vs.add_parser('nebula-ca', help='make a Nebula certificate authority: its key is made in the vault and stays there, and its certificate is printed')
    x.add_argument('name')
    x.add_argument('--days', type=int, default=730, help='how long the CA lasts (default 730). Every host certificate ends with it')
    x.add_argument('--networks', help='the only ranges its host certificates may take an address from, separated by commas, such as 10.9.0.0/24')
    x.add_argument('--groups', help='the only groups its host certificates may carry, separated by commas, such as servers,storage')
    x.add_argument('--unsafe', help='the only networks behind a host (unsafe_networks) its host certificates may carry, separated by commas')
    x = vs.add_parser('nebula-ca-rotate', help='rotate a Nebula CA with an overlap: stage a new CA alongside the old one, --promote after re-issuing host certs, or --cancel')
    x.add_argument('name')
    x.add_argument('--days', type=int, default=730, help='how long the staged CA lasts (default 730)')
    g = x.add_mutually_exclusive_group()
    g.add_argument('--promote', action='store_true', help='promote the staged CA to active and retire the old CA key')
    g.add_argument('--cancel', action='store_true', help='cancel the staged rotation and remove the staged CA key')
    x.add_argument('--force', action='store_true', help='promote or cancel even while active host certificates still reference the other CA')
    x = vs.add_parser('nebula-ca-delete', help='delete a Nebula CA and remove its vault key(s); refuses while change plans or active host certs use it unless --force')
    x.add_argument('name')
    x.add_argument('--force', action='store_true', help='delete even if change plans or active host certificates still reference this CA')
    x = vs.add_parser('nebula-issue', help='a Nebula host certificate: the host makes its own key in /etc/nebula, the CA signs in the vault, and the certificate is written back over SSH')
    x.add_argument('ca')
    x.add_argument('--host', required=True)
    x.add_argument('--address', required=True, help='the host\'s address on the Nebula network with the prefix, such as 10.9.0.5/24')
    x.add_argument('--name', help='the name in the certificate (the host name if not given)')
    x.add_argument('--groups', help='Nebula groups for its firewall rules, separated by commas')
    x.add_argument('--behind', help='networks behind this host that it routes for, separated by commas')
    x.add_argument('--days', type=int, help='how long it lasts (until the CA ends if not given)')
    for flag, kw in reach:
        x.add_argument(flag, **kw)
    x = vs.add_parser('nebula-revoke', help='revoke every running certificate a Nebula CA issued for a name. Hosts refuse it once the nebula plan step has run on them again')
    x.add_argument('ca')
    x.add_argument('name')
    vs.add_parser('nebula-list', help='the Nebula CAs and what each has issued')
    x = vs.add_parser('headscale-key', help='make a pre-auth key on a Headscale server over SSH and store it as a secret for the tailscale step. It is never printed')
    x.add_argument('name', help='the secret to store it as')
    x.add_argument('--host', required=True, help='the host that runs Headscale')
    x.add_argument('--hs-user', help='the Headscale user the key is for: its number, from headscale users list. Headscale up to 0.29 takes the number only; later ones take a name too')
    x.add_argument('--tags', help='tags the node gets, such as tag:server (a tagged key needs no user)')
    x.add_argument('--expiration', default='1h', help='how long the key can be used: a number and m, h or d (default 1h)')
    x.add_argument('--reusable', action='store_true', help='for more than one machine')
    x.add_argument('--ephemeral', action='store_true', help='nodes that join with it are removed when they go offline')
    x.add_argument('--container', help='Headscale runs in this container: the command is run with docker exec')
    for flag, kw in reach:
        x.add_argument(flag, **kw)
    v.set_defaults(fn=cmd_vault)

    lg = sub.add_parser('log', help='what has been done: audit log, deploys, scans and task runs in one list')
    lg.add_argument('--host', help='only this host')
    lg.add_argument('--source', help='comma-separated: audit, deploy, scan, task, schedule, hostlog')
    lg.add_argument('--outcome', help='comma-separated: ok, warn, failed, denied, info, running')
    lg.add_argument('--grep', help='only entries holding this text')
    lg.add_argument('--since', help='unix seconds or a date like 2026-10-30')
    lg.add_argument('--until', help='unix seconds or a date like 2026-10-30 (the whole day)')
    lg.add_argument('--limit', type=int, default=100)
    lg.add_argument('--format', choices=['text', 'csv', 'json'], default='text')
    lg.add_argument('--with-output', action='store_true', help='include the full output of deploy runs and fetched logs')
    lg.add_argument('-o', '--output', help='write to this file instead of the terminal')
    lg.set_defaults(fn=cmd_log)

    hl = sub.add_parser('hostlogs', help="search hosts' journals as scans collected them; scan a host to get newer lines")
    hl.add_argument('--host', help='only this host')
    hl.add_argument('--unit', help='only this systemd unit or program (sshd finds sshd.service too)')
    hl.add_argument('--level', help='this level or worse: emerg, alert, crit, err, warning, notice, info, debug')
    hl.add_argument('--grep', help='only lines holding this text')
    hl.add_argument('--since', help='unix seconds or a date like 2026-10-30')
    hl.add_argument('--until', help='unix seconds or a date like 2026-10-30 (the whole day)')
    hl.add_argument('--limit', type=int, default=100)
    hl.add_argument('--format', choices=['text', 'csv', 'json'], default='text')
    hl.add_argument('--status', action='store_true', help='how the last pickup from each host went')
    hl.add_argument('-o', '--output', help='write to this file instead of the terminal')
    hl.set_defaults(fn=cmd_hostlogs)

    a = sub.add_parser('audit', help='append-only audit log')
    asub = a.add_subparsers(dest='audit_cmd', required=True)
    x = asub.add_parser('tail')
    x.add_argument('--limit', type=int, default=50)
    x.add_argument('--format', choices=['table', 'json'], default='table')
    asub.add_parser('verify', help='check the HMAC hash chain')
    a.set_defaults(fn=cmd_audit)

    g = sub.add_parser('graph', help='storage topology graph')
    gs = g.add_subparsers(dest='graph_cmd', required=True)
    x = gs.add_parser('build', help='rebuild the graph for indexed host(s)')
    x.add_argument('--host', action='append')
    x = gs.add_parser('import', help='build a host graph from payload files (no scan)')
    payload_opts(x)
    gs.add_parser('stats')
    g.set_defaults(fn=cmd_graph)

    c = sub.add_parser('canvas', help='export the graph as an Obsidian .canvas file')
    c.add_argument('--host', help='one host and its direct neighbours (default: everything)')
    c.add_argument('--output', '-o')
    c.set_defaults(fn=cmd_canvas)

    b = sub.add_parser('blueprint', help='store a StorageForge blueprint to overlay on scans')
    b.add_argument('file')
    b.set_defaults(fn=cmd_blueprint)

    m = sub.add_parser('migrate', help='apply database migrations')
    m.set_defaults(fn=cmd_migrate)

    sv = sub.add_parser('serve', help='HTTP API and graph UI')
    sv.add_argument('--listen', default=os.environ.get('STORAGEFORGE_LISTEN', '127.0.0.1'),
                    help='an address, or unix:PATH for a Unix socket (0660) that only the proxy can open (docs/install.md, "Without Docker")')
    sv.add_argument('--port', type=int, default=int(os.environ.get('STORAGEFORGE_PORT', '8080')))
    sv.add_argument('--scan-interval', default=os.environ.get('STORAGEFORGE_SCAN_INTERVAL'),
                    metavar='AGE', help='rescan every host bound in the vault, e.g. 6h')
    sv.add_argument('--parallel', type=int, default=4)
    sv.set_defaults(fn=cmd_serve)

    rn = sub.add_parser('remote', help='nodes that dial in through the tunnel (docker-compose.remote.yml)')
    rns = rn.add_subparsers(dest='remote_cmd', required=True)
    x = rns.add_parser('add', help='a new node: writes its install script, which holds its private key, to stdout')
    x.add_argument('name')
    x.add_argument('--endpoint', help='what nodes dial, such as forge.example.com:2222 (remembered)')
    rns.add_parser('list', help='nodes, and which are connected')
    for verb, text in (('adopt', 'scan a connected node and prove signed runs work'), ('revoke', 'cut a node off now')):
        rns.add_parser(verb, help=text).add_argument('name')
    rn.set_defaults(fn=cmd_remote)

    pf = sub.add_parser('platforms', help='platform API connections and the write actions turned on for each')
    pfs = pf.add_subparsers(dest='platforms_cmd', required=True)
    pfs.add_parser('list', help='each connection, its state and its actions').add_argument('--json', action='store_true')
    pa = pfs.add_parser('actions', help="show or change a connection's actions (each plan step for the platform needs its action turned on)")
    pa.add_argument('name')
    pa.add_argument('--set', metavar='A,B', help='exactly these actions (an empty string makes it read-only)')
    pa.add_argument('--add', action='append', metavar='A', help='turn this action on (repeatable)')
    pa.add_argument('--remove', action='append', metavar='A', help='turn this action off (repeatable)')
    pf.set_defaults(fn=cmd_platforms)

    u = sub.add_parser('user', help='the people the web UI has seen; accounts themselves are the sign-in service\'s (authelia)')
    us = u.add_subparsers(dest='user_cmd', required=True)
    us.add_parser('list', help='who has used the web UI, and their roles')
    for name, text in (('add', 'add a person to the sign-in service (as authelia user add --role)'),
                       ('passwd', 'set a person\'s password in the sign-in service (as authelia user passwd)')):
        x = us.add_parser(name, help=text)
        x.add_argument('name')
        x.add_argument('--password-env', metavar='VAR', help='read the password from this environment variable')
        x.add_argument('--password-stdin', action='store_true', help='read one line from stdin')
        if name == 'add':
            x.add_argument('--role', default='admin', help='a built-in or custom role: the person goes in the group that gives it')
    ro = us.add_parser('role', help='(roles come from groups: authelia user groups)')
    ro.add_argument('name'); ro.add_argument('new_role')
    for name, text in (('disable', 'turn a person off here, whatever the sign-in service says'), ('enable', 'turn them on again'),
                       ('remove', 'forget the row of a person (made again at their next sign-in)'),
                       ('clear-keys', 'remove every security key of a person, for a lost token')):
        us.add_parser(name, help=text).add_argument('name')
    u.set_defaults(fn=cmd_user)

    st = sub.add_parser('setup', help='the setup wizard from the shell: invite people')
    sts = st.add_subparsers(dest='setup_cmd', required=True)
    si = sts.add_parser('invite', help='a one-time link for a new person (their account stays locked until they set a password)')
    si.add_argument('name')
    si.add_argument('--role', help='the role a new invite gives (needed unless --renew)')
    si.add_argument('--email', help='where the sign-in service sends their confirmation codes (default NAME@invite.invalid)')
    si.add_argument('--days', type=float, default=7, help='how long the link works: 1 hour to 30 days (default 7)')
    si.add_argument('--qr', action='store_true', help="print the link's QR code too, for a phone to open")
    si.add_argument('--renew', action='store_true', help='a new link for a person whose invite is unused (lost or run out): the old one stops working')
    st.set_defaults(fn=cmd_setup)

    au = sub.add_parser('authelia', help='the sign-in service: its configuration, users, the groups that give each role, and moving the old accounts in')
    aus = au.add_subparsers(dest='authelia_cmd', required=True)
    x = aus.add_parser('init', help='write its configuration and make its secrets and certificate (again: the secrets stay)')
    x.add_argument('--domain', required=True, help='the name browsers open the web UI by, with a dot in it (forge.home.arpa): the sign-in cookie is for it')
    x.add_argument('--port', type=int, default=int(os.environ.get('STORAGEFORGE_HTTPS_PORT') or 8443), help='the published HTTPS port (default 8443)')
    x.add_argument('--also', default=os.environ.get('STORAGEFORGE_AUTH_DOMAINS', ''), metavar='NAMES',
                   help='more names people sign in by on the same port, separated by commas (default: $STORAGEFORGE_AUTH_DOMAINS)')
    x.add_argument('--tailnet', default=os.environ.get('STORAGEFORGE_TS_DOMAIN', ''), metavar='NAME',
                   help='the full name the tailscale container has on its tailnet (<machine>.<tailnet>.ts.net), where it serves the web UI '
                        'on 443 (default: $STORAGEFORGE_TS_DOMAIN)')
    x.add_argument('--no-create-database', action='store_true', help='with PostgreSQL: the database authelia is made by someone else')
    auu = aus.add_parser('user', help='the people who can sign in').add_subparsers(dest='user_cmd', required=True)
    auu.add_parser('list', help='every person, their groups').add_argument('--json', action='store_true')
    for name, text in (('add', 'add a person'), ('passwd', 'set a person\'s password'), ('groups', 'set a person\'s groups')):
        x = auu.add_parser(name, help=text)
        x.add_argument('name')
        if name in ('add', 'groups'):
            x.add_argument('--role', help='put them in the group that gives this role')
            x.add_argument('--group', action='append', help='a group (repeatable)')
        if name == 'add':
            x.add_argument('--email')
            x.add_argument('--display-name')
        if name in ('add', 'passwd'):
            x.add_argument('--password-stdin', action='store_true', help='read the password as one line from stdin')
            x.add_argument('--password-env', metavar='VAR', help='read the password from this environment variable')
    for name, text in (('disable', 'turn a person off in the sign-in service'), ('enable', 'turn them on again'), ('remove', 'remove a person')):
        auu.add_parser(name, help=text).add_argument('name')
    x = aus.add_parser('groups', help='which group gives which role (shown; or --set, --reset)')
    x.add_argument('--set', action='append', metavar='GROUP=ROLE[,...]', help='exactly these mappings (repeatable)')
    x.add_argument('--reset', action='store_true', help='back to admins, operators, viewers and searchers')
    x.add_argument('--json', action='store_true')
    x = aus.add_parser('migrate', help='move the accounts the web UI had into the sign-in service')
    x.add_argument('--dry-run', action='store_true')
    x.add_argument('--json', action='store_true')
    aus.add_parser('names', help='the addresses people sign in at: the main name, the extra ones and the tailnet\'s').add_argument('--json', action='store_true')
    aus.add_parser('codes', help='the one-time codes that confirm a person registering a second factor, from the running server (or the file)')
    aus.add_parser('assets', help='write the portal\'s logo and icon again from the name and logo settings')
    au.set_defaults(fn=cmd_authelia)

    bg = sub.add_parser('breakglass', help='a one-time code for the break-glass socket: the web UI as an admin when the sign-in service is down')
    bg.add_argument('--minutes', type=int, default=15, help='how long the code and its session last (1-60, default 15)')
    bg.set_defaults(fn=cmd_breakglass)

    sc = sub.add_parser('schedule', help='unified task scheduler across all storageforge operations')
    scs = sc.add_subparsers(dest='schedule_cmd', required=True)

    scl = scs.add_parser('list', help='list schedules')
    scl.add_argument('--host')
    scl.add_argument('--type', choices=['task', 'change', 'move', 'shares', 'command'])
    scl.add_argument('--paused', action='store_true')
    scl.add_argument('--json', action='store_true')

    sca = scs.add_parser('add', help='create a new schedule')
    sca.add_argument('--name', required=True)
    sca.add_argument('--host', required=True)
    sca.add_argument('--cron', required=True, help='cron expression e.g. "0 2 * * *" or "*/15 * * * *"')
    sca.add_argument('--type', required=True, choices=['task', 'change', 'move', 'shares', 'command'])
    sca.add_argument('--ref', required=True, help='task id/slug, plan id, host name, or command string')
    sca.add_argument('--config', help='JSON string with extra config options')
    sca.add_argument('--paused', action='store_true')
    sca.add_argument('--json', action='store_true')

    scg = scs.add_parser('get', help='get schedule details')
    scg.add_argument('id', type=int)

    scp = scs.add_parser('pause', help='pause a schedule')
    scp.add_argument('id', type=int)

    scr = scs.add_parser('resume', help='resume a schedule')
    scr.add_argument('id', type=int)

    scd = scs.add_parser('remove', help='delete a schedule')
    scd.add_argument('id', type=int)

    sct = scs.add_parser('token', help='generate/rotate auth token for schedule')
    sct.add_argument('id', type=int)

    scu = scs.add_parser('runs', help='view run history and verification results')
    scu.add_argument('--id', type=int)
    scu.add_argument('--host')
    scu.add_argument('--limit', type=int, default=50)
    scu.add_argument('--json', action='store_true')

    scc = scs.add_parser('cron', help='generate /etc/cron.d/ entry')
    scc.add_argument('id', type=int)

    sci = scs.add_parser('install-script', help='generate target host install script')
    sci.add_argument('id', type=int)
    sci.add_argument('--report-url', help='StorageForge report endpoint URL')

    scrun = scs.add_parser('run', help='execute a schedule immediately on its target host (or --local on this machine)')
    scrun.add_argument('id', type=int)
    scrun.add_argument('--local', action='store_true', help='run the generated script locally on this controller instead of deploying to the target host')
    scrun.add_argument('--json', action='store_true')

    scver = scs.add_parser('verify', help='re-verify a schedule or specific run against the index')
    scver.add_argument('id', type=int)
    scver.add_argument('--run-id', type=int, help='specific run_id to re-verify')
    scver.add_argument('--json', action='store_true')

    sc.set_defaults(fn=cmd_schedule)

    from . import tlssigner
    tl = sub.add_parser('tls', help='the web authority and the certificate it signs (the tls-signer service; docs/operations.md, Certificates)')
    tls_sub = tl.add_subparsers(dest='tls_cmd', required=True)
    folders = {'webca': ('--webca', tlssigner.WEBCA_DIR, "the authority's folder (the signer's alone)"),
               'tls': ('--tls', tlssigner.TLS_DIR, "the proxy's certificate folder"),
               'req': ('--req', tlssigner.TLSREQ_DIR, 'the folder shared with the app: public/ and requests/')}
    for name, help_, keys in (('init', 'at deploy (init-secrets): an authority and its certificate on a fresh install; keep one that is there', ('webca', 'tls', 'req')),
                              ('signer', 'the tls-signer service: reissue when due and when asked', ('webca', 'tls', 'req')),
                              ('state', "print state.json: the mode, fingerprints, names and what the authority does not cover", ('req',)),
                              ('request', 'ask the signer for a reissue, a switch to an authority or a new authority', ('req',))):
        x = tls_sub.add_parser(name, help=help_)
        for k in keys:
            flag, default, h = folders[k]
            x.add_argument(flag, default=default, help=f'{h} (default {default})')
        if name == 'init':
            x.add_argument('--hostname', help="the host's name (default: this machine's)")
            x.add_argument('--fqdn', default='', help='its full name, with --hostname')
        if name == 'request':
            x.add_argument('kind', choices=tlssigner.KINDS)
            x.add_argument('--by', default='cli', help='who asks, for the record')
    tl.set_defaults(fn=cmd_tls)

    hc = sub.add_parser('healthcheck', help='probe /healthz (for Docker HEALTHCHECK)')
    hc.add_argument('--url', default=f"http://127.0.0.1:{os.environ.get('STORAGEFORGE_PORT', '8080')}/healthz")
    hc.set_defaults(fn=cmd_healthcheck)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if getattr(args, 'db', None) and getattr(args, 'cmd', None) not in ('serve', 'restore', 'reset', 'migrate', 'healthcheck', 'tls'):
            from . import sfnetwork
            sfnetwork.carry(Database(args.db))      # a scan or a deploy from the command line takes the StorageForge network as the server does
            from . import pqpolicy
            pqpolicy.bind(Database(args.db))        # and its SSH key exchange policy and exceptions
        return args.fn(args)
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:             # before Exception, which would catch it first
        return 0
    except Exception as exc:
        from .vault import VaultError
        if isinstance(exc, VaultError):
            print(f'error: {exc}', file=sys.stderr)
            return 2
        raise
