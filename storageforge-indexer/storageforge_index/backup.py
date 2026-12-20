"""Database backups: small "essentials" copies nightly, full copies on demand, and restore.

The database is mostly the file index, which a rescan rebuilds. What cannot be rebuilt is small: the encrypted SSH
keys and their bindings, web users, designs, plans and tasks, settings, deploy state, confirmed host keys, the audit
log, the host list and each host's configuration history. An essentials backup is a
fresh database with the full schema holding just those tables (a few MB), so it restores into a working instance
that then rescans. A full backup is SQLite's online backup of everything, consistent while the server runs.

On PostgreSQL both are pg_dump custom archives (.dump): essentials hold the whole schema with the data of the same tables, a full
one everything. A restore replaces StorageForge's objects in one transaction, after a full dump of what was there.

Neither contains the vault secret, by design: a backup plus its secret would be the keys. Back the secret
(secrets/vault_secret) up separately, somewhere else.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import site
from .db import Database
from .vault import derive_kek

_names = threading.Lock()

ESSENTIAL = ('vault_meta', 'ssh_keys', 'device_credentials', 'key_bindings', 'users', 'hosts', 'blueprint_archive_v1', 'host_design_sections', 'move_plans', 'audit_log',
             'change_plans', 'storage_tasks', 'settings', 'deploy_access', 'deployed', 'jobs',
             'host_key_confirmations', 'pq_exceptions', 'host_configs', 'network_devices', 'network_changes', 'schedules', 'roles', 'invites', 'account_invites', 'remote_nodes', 'clamav_detections',
             'security_timelock_queue', 'security_canaries', 'security_quarantine', 'security_retention_holds', 'security_events', 'map_views', 'map_manual', 'map_annotations', 'map_designs',
             'scan_signers', 'security_waivers', 'security_profiles', 'security_retention_policies', 'security_playbooks', 'security_yara_rules', 'security_dashboards', 'security_webauthn',
             'design_versions', 'enclave_stepup',
             'host_locations',                       # where each machine stands and its note, typed on the Datacenter page
             'host_paths',                           # the addresses each host is reached at and their order, some typed by an operator
             'access_lists', 'access_rules',         # rule lists and each scope's rules in order (accessrules.py): typed by people
             'files_index_tokens',                   # SF Files' read tokens, as their hash (filesindex.py): made by an admin
             'sfnet_operators',                      # operator devices (sfnetdevices.py): who has one, its addresses, hubs and public key
             'lockdown',                             # each host's lockdown: its mode, ports, reviewed exemptions, break-glass record and typed acknowledgements
             'host_users',                           # the host accounts list (hostusers.py): who is on which host; no passwords are in it
             'ssh_certificates', 'ssh_ca_hosts',     # which SSH certificates were issued and revoked, and the hosts opted in: the revocation list is made from the first
             'agents',                               # each agent's pinned key and the last manifest counter signed for its host, which must not start again from 1
             'agent_peers',                          # the last batch counter taken from each agent: restored at 0, a recorded old batch would be taken again
             'agent_actions',                        # what agents' reports caused, revocations among them: an agent wiped before a restore stays wiped after it
             'agent_deliveries',                     # the manifest signed for each host, with its counter
             'agent_console_grants',                 # each console SSH was turned on for through storageforge-agentctl, and when it was turned off
             'netconsole_sources',                   # which address and port each host's kernel messages come from
             'secret_deliveries',                    # where each secret was delivered: where a rotation sends the new value
             'platform_connections',                 # each API connection's accepted certificate and which vault row holds its token
             'workload_captures',                    # workloads adopted by capturing their definitions, which drift is measured against
             'toolbox_catalog', 'toolbox_signers',   # custom entries and catalog updates with their signatures, and the operator keys that sign them
             'toolbox_installs', 'toolbox_overrides', # which tools were staged where, from which entry, and each host's overrides
             'toolbox_bundles', 'toolbox_profiles', 'toolbox_host_roles',  # user bundles, host role defaults and per-host exclusions
             'cloudinit_templates', 'cloudinit_template_versions',         # cloud-init templates and every version, which saved plans pin
             'pq_verifiers',                         # which ML-DSA key each host's verifier pinned: lost, its deploys and agent requests would be refused
             'pq_allowances',                        # the classical key exchange each installed script allows: lost, a stale one would go unseen
             'pq_legacy',                            # what an earlier version installed, whose ssh allows classical: lost, it would go unseen
             'preupdate_policies',                   # each host's pre-update snapshot policy: typed by people
             'preupdate_snapshots')                  # which pre-update snapshots exist and whether their restore was tested: the host keeps only the newest records
# Left out of essentials: a rescan or the next deploy rebuilds these, they are history, or they are sessions.
# Every table is in exactly one of the two lists (tests/test_consistency.py).
REBUILDABLE = ('host_kex', 'network_scans', 'network_scan_hosts', 'traffic_samples', 'netdash_samples', 'mounts', 'scans', 'directories', 'file_records', 'file_fts', 'file_changes', 'scan_denied', 'scan_jobs',
               'graph_nodes', 'graph_edges', 'git_repos', 'docker_hosts', 'host_network', 'deploy_runs', 'deploy_groups', 'host_checks', 'job_runs', 'alerts', 'notification_mutes', 'notification_events', 'log_rules', 'log_rule_hits',
               'web_sessions', 'schema_version', 'task_runs', 'host_logs', 'host_log_lines', 'host_log_status', 'host_log_counts', 'host_log_kinds', 'mount_usage', 'schedule_runs', 'job_state', 'clamav_runs',
               'security_measurements', 'graph_snapshots', 'security_playbook_runs', 'security_readings', 'security_ban_history', 'scan_signatures',
               'sfnet_path_drills',                 # what the last path drill on each member said: the next drill says it again
               'agent_records', 'agent_events',     # what agents said, and the receiver's notes on it: claims and history
               'agent_disks', 'agent_file_events', 'agent_file_reads', 'agent_inventory',   # what was made of what agents said: the next readings make it again
               'platform_objects',                  # what the last read of each API connection found: the next read finds it again
               'toolbox_status',                    # each tool's adapter status: the next reading makes it again
               'host_tls',                          # the key exchange of each host's last report (pqtls.py): the next report records it again
               'secret_installs',                   # which host proved it took a preshared key (sfnetwork.py): lost, its pairs are staged again
               'tls_peers',                         # what the controller's TLS clients met (tlspeers.py): the next connection and check record it
               'access_counters')                   # the access rules' counters as readings last saw them: the next readings count again
ENC_MAGIC, ENC_SUFFIX, ENC_CHUNK = b'STORAGEFORGE-BACKUP-1\n', '.enc', 1 << 20
ENC_KDF = {'time_cost': 3, 'memory_kib': 65536, 'lanes': 4}    # as the vault's own key
PREFIX = {'essentials': 'storageforge-essentials-', 'full': 'storageforge-full-'}


def backup_dir() -> Path:
    d = Path(os.environ.get('STORAGEFORGE_BACKUP_DIR') or
             Path(os.environ.get('STORAGEFORGE_DATA_DIR', '~/.local/share/storageforge')).expanduser() / 'backups')
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


class BackupError(RuntimeError):
    """A backup or a restore that could not be made. The web routes answer with its message and the command line prints it:
    SystemExit, which the command line uses elsewhere, is not an Exception, so a request that met one got no answer at all."""


def pg_available() -> bool:
    """True when pg_dump is installed on the controller host."""
    return bool(shutil.which('pg_dump'))


def supported(db: Database) -> bool:
    """True when StorageForge can create backups of this database directly."""
    return db.dialect == 'sqlite' or pg_available()


def _pg_tool(name: str) -> str:
    found = shutil.which(name)
    if not found:
        raise BackupError(f'{name} not found in PATH: install the PostgreSQL client (postgresql-client) on the controller')
    return found


def _pg_dsn_env(url: str) -> tuple[str, dict]:
    """The connection string for pg_dump, pg_restore and psql, with any password moved into PGPASSWORD so it never appears in
    their argv, which ps shows to everyone. A URL or a keyword string, a password in the URL's query too. libpq parses it, so a
    URL's percent-encoding is decoded once: a user written svc%40corp reaches the server as svc@corp."""
    from psycopg import conninfo
    env = dict(os.environ)
    params = conninfo.conninfo_to_dict(url)
    password = params.pop('password', None)
    if password:
        env['PGPASSWORD'] = str(password)
    return conninfo.make_conninfo('', **params), env


def _sqlite_path(db: Database) -> str:
    if db.dialect != 'sqlite':
        raise BackupError('that is a SQLite database\'s operation; this database is PostgreSQL')
    return db.path


def _claim(dest: Path, prefix: str, ext: str) -> tuple[Path, Path]:
    """A new backup's name and its .part file, made now. Two backups in the same second (the button and the nightly one) get
    their own files: a letter sorts after the plain name, so the list is still newest first."""
    stamp = dt.datetime.now().strftime('%Y%m%d-%H%M%S')
    with _names:
        for extra in ('', *'bcdefghijklmnopqrstuvwxyz'):
            out = dest / f'{prefix}{stamp}{extra}{ext}'
            part = out.with_name(out.name + '.part')
            if not out.exists() and not part.exists():
                part.touch(mode=0o600)
                return out, part
    raise BackupError(f'too many backups in one second in {dest}')


def _create_pg(db: Database, kind: str, dest: Path, keep: int | None, prefix: str | None = None) -> dict:
    pg_dump = _pg_tool('pg_dump')
    out, part = _claim(dest, prefix or PREFIX[kind], '.dump')
    started = time.time()
    dsn, env = _pg_dsn_env(db.url)
    argv = [pg_dump, '-Fc', '--no-owner', '--no-privileges', '-f', str(part)]
    if kind != 'full':
        # The whole schema, so the backup restores into a working database as an SQLite essentials backup does, with the data
        # of every table but those a rescan rebuilds. schema_version keeps its rows: they say the schema is there.
        for t in REBUILDABLE:
            if t != 'schema_version':
                argv.append(f'--exclude-table-data={t}')
    argv.append(dsn)
    try:
        try:
            res = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=3600)
        except subprocess.TimeoutExpired:
            raise BackupError('pg_dump took longer than an hour and was stopped') from None
        except OSError as exc:
            raise BackupError(f'pg_dump could not run: {exc}') from None
        if res.returncode != 0:
            raise BackupError(f'pg_dump failed: {(res.stderr or res.stdout).strip()[-300:]}')
        os.chmod(part, 0o600)
        part.rename(out)
    except BaseException:
        part.unlink(missing_ok=True)       # a failed dump of a large database must not keep the disk full
        raise
    removed = prune(dest, kind, keep) if keep else []
    return {'path': str(out), 'kind': kind, 'dialect': 'postgres', 'bytes': out.stat().st_size,
            'seconds': round(time.time() - started, 1), 'removed': removed}


def create(db: Database, kind: str = 'essentials', dest: Path | None = None, keep: int | None = None) -> dict:
    """Write one backup; with keep, delete the oldest of that kind beyond it. Returns path, size and seconds."""
    dest = dest or backup_dir()
    if db.dialect == 'postgres':
        return _create_pg(db, kind, dest, keep)
    src = _sqlite_path(db)
    out, part = _claim(dest, PREFIX[kind], '.db')
    started = time.time()
    try:
        _write_sqlite(src, kind, part)
        os.chmod(part, 0o600)
        part.rename(out)
    except BaseException:
        for side in ('', '-wal', '-shm'):
            Path(f'{part}{side}').unlink(missing_ok=True)
        raise
    removed = prune(dest, kind, keep) if keep else []
    return {'path': str(out), 'kind': kind, 'bytes': out.stat().st_size, 'seconds': round(time.time() - started, 1),
            'removed': removed}


def _write_sqlite(src: str, kind: str, part: Path) -> None:
    if kind == 'full':
        s, d = sqlite3.connect(f'file:{src}?mode=ro', uri=True), sqlite3.connect(part)
        try:
            s.backup(d, pages=4096, sleep=0.01)       # online: the server keeps writing while this runs
        finally:
            d.close()
            s.close()
    else:
        fresh = Database(str(part))
        c = fresh.connect()
        try:
            fresh.migrate(c)
        finally:
            c.close()
        d = sqlite3.connect(str(part), isolation_level=None, uri=True)
        try:
            d.execute('ATTACH DATABASE ? AS src', (f'file:{src}?mode=ro',))
            d.execute('BEGIN')
            source_tables = {r[0] for r in d.execute("SELECT name FROM src.sqlite_master WHERE type='table'")}
            legacy_storage = 'blueprints' in source_tables and 'host_design_sections' not in source_tables
            for t in ESSENTIAL:
                if legacy_storage and t in ('blueprint_archive_v1', 'host_design_sections'):
                    if t == 'blueprint_archive_v1':
                        d.execute('INSERT INTO main.blueprint_archive_v1 SELECT hostname, body_json, imported_at FROM src.blueprints')
                    else:
                        d.execute("INSERT INTO main.host_design_sections SELECT hostname, 'storage', body_json, imported_at FROM src.blueprints")
                    continue
                cols = [r[1] for r in d.execute(f'PRAGMA main.table_info({t})')]
                have = {r[1] for r in d.execute(f'PRAGMA src.table_info({t})')}
                shared = ', '.join(c for c in cols if c in have)
                if not shared:                    # the live database predates this table
                    continue
                d.execute(f'INSERT INTO main.{t} ({shared}) SELECT {shared} FROM src.{t}')
            d.execute('COMMIT')
            d.execute('DETACH DATABASE src')
            d.execute('VACUUM')
        finally:
            d.close()


def receive_script(path: str, directory: str, keep: int, suffix: str = '') -> str:
    """Verify the transfer digest before publishing the backup or pruning older copies."""
    d, name = shlex.quote(directory.rstrip('/') or '/'), Path(path).name + suffix
    q = shlex.quote(name)
    return (f'umask 077; mkdir -p -- {d} || exit 1\n'
            f'part=$(mktemp -- {d}/{q}.XXXXXX.part) || exit 1\n'
            'trap \'rm -f -- "$part"\' EXIT\n'
            'cat > "$part" || exit 1\n'
            'expected=$(tail -c 64 -- "$part") || exit 1\n'
            '[[ $expected =~ ^[0-9a-f]{64}$ ]] && truncate -s -64 -- "$part" || { echo "incomplete backup transfer" >&2; exit 1; }\n'
            'actual=$(sha256sum < "$part") || exit 1\n'
            '[[ ${actual%% *} == "$expected" ]] || { echo "backup transfer checksum mismatch" >&2; exit 1; }\n'
            f'mv -T -- "$part" {d}/{q} || exit 1\n'
            f'ls -1t {d} | grep "^{PREFIX["essentials"]}" | grep -v "\\.part$" | tail -n +{keep + 1} | while read -r f; do rm -f -- {d}/"$f"; done')


def encrypted(path: str, secret: bytes):
    """A backup as chunks of ciphertext. It holds password hashes, alert tokens and host configs in the clear, and the key
    comes from the vault secret alone: the backup is what you restore a lost vault from, so nothing inside it can be needed."""
    salt, n = os.urandom(16), 0
    header = ENC_MAGIC + salt
    key = derive_kek(secret, salt, ENC_KDF)
    sealer = AESGCM(bytes(key.view()))
    yield header
    with open(path, 'rb') as f:
        chunk = f.read(ENC_CHUNK)
        while True:
            following = f.read(ENC_CHUNK)
            last = not following
            box = sealer.encrypt(n.to_bytes(11, 'big') + (b'\1' if last else b'\0'), chunk, header)
            yield len(box).to_bytes(4, 'big') + box
            if last:
                return
            chunk, n = following, n + 1


def decrypt_file(source: str, target: str, secret: bytes) -> None:
    """Undoes encrypted(). A wrong secret, a changed byte or a file cut short all fail here."""
    with open(source, 'rb') as f, open(target, 'wb') as out:
        os.chmod(target, 0o600)
        header = f.read(len(ENC_MAGIC) + 16)
        if not header.startswith(ENC_MAGIC) or len(header) != len(ENC_MAGIC) + 16:
            raise SystemExit(f'{source} is not an encrypted StorageForge backup')
        key = derive_kek(secret, header[len(ENC_MAGIC):], ENC_KDF)
        sealer, n = AESGCM(bytes(key.view())), 0
        while True:
            size = int.from_bytes(f.read(4), 'big')
            box = f.read(size)
            at_end = f.peek(1) == b''
            try:
                out.write(sealer.decrypt(n.to_bytes(11, 'big') + (b'\1' if at_end else b'\0'), box, header))
            except InvalidTag:
                raise SystemExit(f'{source} cannot be decrypted: wrong vault secret, or the file is damaged or cut short') from None
            if at_end:
                return
            n += 1


def _transfer(chunks):
    digest = hashlib.sha256()
    for chunk in chunks:
        digest.update(chunk)
        yield chunk
    yield digest.hexdigest().encode('ascii')


def copy_off(db: Database, conn, path: str, target: dict, keep: int) -> None:
    """Send a backup to target {"host", "path"}, encrypted, as a signed run with the file on its stdin: the deploy key can start
    only the runner, which refuses anything unsigned. No vault secret here means no copy, never a copy in the clear."""
    from . import deploy
    from .vault import secret_from_env
    res = deploy.run(db, target['host'], receive_script(path, target['path'], keep, ENC_SUFFIX), kind='backup_copy', ref=Path(path).name,
                     mode='apply', actor='system', data=_transfer(encrypted(path, secret_from_env())), timeout=3600)
    if res['status'] != 'ok':
        raise RuntimeError(res['output'].strip()[-300:] or f'copy to {target["host"]} failed')


def listing(dest: Path | None = None) -> list[dict]:
    dest = dest or backup_dir()
    out = []
    for kind, pre in PREFIX.items():
        for ext in ('*.db', '*.dump'):
            for f in sorted(dest.glob(pre + ext), reverse=True):
                out.append({'kind': kind, 'path': str(f), 'bytes': f.stat().st_size, 'created': int(f.stat().st_mtime)})
    return sorted(out, key=lambda b: -b['created'])


PART_STALE = 2 * 3600       # a .part file this old belongs to a backup that died: pg_dump is stopped after an hour


def prune(dest: Path, kind: str, keep: int) -> list[str]:
    files = sorted([*dest.glob(PREFIX[kind] + '*.db'), *dest.glob(PREFIX[kind] + '*.dump')], key=lambda p: p.name, reverse=True)
    old = files[keep:]
    # and what a backup killed with its process left half written, which nothing lists and which could fill the disk
    old += [f for f in dest.glob(PREFIX[kind] + '*.part') if time.time() - f.stat().st_mtime > PART_STALE]
    for f in old:
        f.unlink(missing_ok=True)
    return [str(f) for f in old]


# What a SQL script from pg_restore says, line by line: where table data starts, and a setting it sets at the top.
_COPY = re.compile(rb'^COPY (?:"?[\w$]+"?\.)?"?([\w$]+)"? \((.*)\) FROM stdin;$')
_SET = re.compile(rb'^SET ([\w.]+) = .*;$')
_ESCAPES = {'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t', 'v': '\v'}


def _copy_field(raw: str) -> str | None:
    """One field of COPY's text format: a backslash and N is NULL, and a backslash escapes the rest."""
    if raw == '\\N':
        return None

    def one(m):
        e = m.group(1)
        if e[0] == 'x':
            return chr(int(e[1:], 16))
        if e[0] in '01234567':
            return chr(int(e, 8))
        return _ESCAPES.get(e, e)
    return re.sub(r'\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)', one, raw)


def _copy_rows(lines, tables: set[str]) -> dict[str, list[dict]]:
    """The rows of these tables in a SQL script from pg_restore, as dicts of text."""
    out: dict[str, list[dict]] = {t: [] for t in tables}
    table, cols = None, []
    for line in lines:
        line = line.rstrip(b'\n')
        if table is None:
            m = _COPY.match(line)
            if m and m.group(1).decode() in tables:
                table = m.group(1).decode()
                cols = [c.strip().strip('"') for c in m.group(2).decode().split(',')]
            continue
        if line == b'\\.':
            table = None
            continue
        out[table].append(dict(zip(cols, (_copy_field(f) for f in line.decode('utf-8', 'replace').split('\t')))))
    return out


def _dump_site(pg_restore: str, src: Path, env: dict) -> dict:
    """What a pg_dump archive says about its site, as site.read_file says it of an SQLite file, read without restoring it."""
    res = subprocess.run([pg_restore, '--data-only', '-t', 'settings', '-t', 'hosts', '-t', 'ssh_keys', '-f', '-', str(src)],
                         env=env, capture_output=True, timeout=600)
    if res.returncode != 0:
        raise BackupError(f'{src} cannot be read: {res.stderr.decode(errors="replace").strip()[-200:]}')
    rows = _copy_rows(res.stdout.splitlines(), {'settings', 'hosts', 'ssh_keys'})
    found = {r.get('key'): r.get('value_json') for r in rows['settings']}
    value = lambda k: json.loads(found[k]) if found.get(k) else None     # noqa: E731
    return {'id': value(site.ID_KEY), 'name': value(site.NAME_KEY), 'policy': value('vault.policy'),
            'hosts': len(rows['hosts']), 'keys': len(rows['ssh_keys'])}


def _live_site(conn) -> dict | None:
    """The same of the live PostgreSQL database; None when it holds no StorageForge schema yet."""
    if not conn.scalar("SELECT to_regclass('settings') IS NOT NULL AND to_regclass('hosts') IS NOT NULL AND to_regclass('ssh_keys') IS NOT NULL"):
        return None
    found = dict(conn.all("SELECT key, value_json FROM settings WHERE key IN ('site.id', 'site.name', 'vault.policy')"))
    value = lambda k: json.loads(found[k]) if found.get(k) else None     # noqa: E731
    return {'id': value(site.ID_KEY), 'name': value(site.NAME_KEY), 'policy': value('vault.policy'),
            'hosts': conn.scalar('SELECT count(*) FROM hosts'), 'keys': conn.scalar('SELECT count(*) FROM ssh_keys')}


_PG_OBJECT = re.compile(r'CREATE\s+(?:OR\s+REPLACE\s+)?(?:UNIQUE\s+)?(?:TABLE|VIEW|FUNCTION|SEQUENCE)\s+(?:IF\s+NOT\s+EXISTS\s+)?"?(\w+)"?', re.I)


def pg_objects() -> set[str]:
    """The names of StorageForge's own tables, views, sequences and functions on PostgreSQL: both backup lists and what the
    migrations create. A restore or a reset replaces these and leaves anything else in the schema alone."""
    from .db import MIGRATIONS
    names = {*ESSENTIAL, *REBUILDABLE, 'schema_version'}
    for f in (Path(MIGRATIONS) / 'postgres').glob('*.sql'):
        names.update(m.group(1) for m in _PG_OBJECT.finditer(f.read_text()))
    return names


def pg_drop_statements(conn, extra: set[str] = frozenset()) -> list[str]:
    """DROP statements for StorageForge's objects as they stand in the live schema, views before tables: one name was a table
    once and is a view now, so each is dropped as what it is. A function an extension owns (pg_trgm's) is left to the extension."""
    names = sorted(pg_objects() | set(extra))
    schema = conn.scalar('SELECT current_schema()')
    q = lambda n: '"' + n.replace('"', '""') + '"'      # noqa: E731
    kinds = {'v': 'VIEW', 'm': 'MATERIALIZED VIEW', 'r': 'TABLE', 'p': 'TABLE', 'S': 'SEQUENCE'}
    rels = conn.all("""SELECT c.relname, c.relkind FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                       WHERE n.nspname = current_schema() AND c.relname = ANY(:names) AND c.relkind IN ('v', 'm', 'r', 'p', 'S')
                         AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')""",
                    {'names': names})
    order = {'v': 0, 'm': 0, 'r': 1, 'p': 1, 'S': 2}
    out = [f'DROP {kinds[k]} IF EXISTS {q(schema)}.{q(n)} CASCADE;' for n, k in sorted(rels, key=lambda r: (order[r[1]], r[0]))]
    funcs = conn.all("""SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                        WHERE n.nspname = current_schema() AND p.proname = ANY(:names)
                          AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')""",
                     {'names': names})
    out += [f'DROP FUNCTION IF EXISTS {q(schema)}.{sig} CASCADE;' for (sig,) in sorted(funcs)]
    return out


def _archive_names(toc: str) -> tuple[set[str], set[str]]:
    """(the tables with data, every table, view, sequence and function) a pg_restore --list names."""
    data, objects = set(), set()
    for line in toc.splitlines():
        m = re.match(r'^\d+;\s+\d+\s+\d+\s+(TABLE DATA|TABLE|VIEW|SEQUENCE|FUNCTION)\s+(\S+)\s+([^\s(]+)', line)
        if m:
            objects.add(m.group(3))
            if m.group(1) == 'TABLE DATA':
                data.add(m.group(3))
    return data, objects


def _restore_pg(db: Database, source: str) -> dict:
    src = Path(source)
    with open(src, 'rb') as f:
        sealed = f.read(len(ENC_MAGIC)) == ENC_MAGIC
    if sealed:
        from .vault import secret_from_env
        with tempfile.TemporaryDirectory(dir=backup_dir(), prefix='.restore-') as folder:
            plain = Path(folder) / 'backup.dump'
            decrypt_file(str(src), str(plain), secret_from_env())
            return _restore_pg(db, str(plain))
    pg_restore, psql = _pg_tool('pg_restore'), _pg_tool('psql')
    _pg_tool('pg_dump')               # for the copy of what is there now, made before anything changes
    dsn, env = _pg_dsn_env(db.url)
    chk = subprocess.run([pg_restore, '--list', str(src)], env=env, capture_output=True, text=True, timeout=120)
    if chk.returncode != 0:
        raise BackupError(f'{src} is not a pg_dump archive, so it does not restore into PostgreSQL (a .db backup restores into '
                          f'SQLite): {(chk.stderr or chk.stdout).strip()[-200:]}')
    data, objects = _archive_names(chk.stdout)
    if not {'vault_meta', 'ssh_keys', 'schema_version'} <= data:
        raise BackupError(f'{src} is not a backup made by this software')
    theirs = _dump_site(pg_restore, src, env)
    conn = db.connect()
    try:
        mine = _live_site(conn)
        refused, warning = site.restore_problem(mine, theirs)
        if refused:
            raise BackupError(refused)
        drops = pg_drop_statements(conn, objects)
        known = {r[0].lower() for r in conn.all('SELECT name FROM pg_settings')}
    finally:
        conn.close()
    kept = _create_pg(db, 'full', backup_dir(), None, prefix='storageforge-pre-restore-')['path'] if mine else None
    with tempfile.TemporaryDirectory(dir=backup_dir(), prefix='.restore-') as folder:
        script = Path(folder) / 'restore.sql'
        _restore_script(pg_restore, src, env, drops, known, script)
        # One transaction: StorageForge's objects are dropped and the backup's made in it, so a failure anywhere leaves the
        # database as it was. ON_ERROR_STOP makes psql stop at the first error instead of going on without it.
        res = subprocess.run([psql, '-X', '-q', '-v', 'ON_ERROR_STOP=1', '--single-transaction', '-f', str(script), '-d', dsn],
                             env=env, capture_output=True, text=True, timeout=3600)
    if res.returncode != 0:
        raise BackupError(f'the restore failed and was rolled back, so the database is as it was: {(res.stderr or res.stdout).strip()[-300:]}')
    c = db.connect()
    try:
        db.migrate(c)                     # bring an older backup up to this schema
        keys, files = c.scalar('SELECT count(*) FROM ssh_keys'), c.scalar('SELECT count(*) FROM file_records')
    finally:
        c.close()
    return {'restored': str(src), 'dialect': 'postgres', 'keys': keys, 'files': files, 'previous': kept, 'warning': warning}


def _restore_script(pg_restore: str, src: Path, env: dict, drops: list[str], known: set[str], script: Path) -> None:
    """The drops, then the archive as SQL. A pg_restore newer than the server writes settings the server has never heard of
    (transaction_timeout, from 17 on), which would stop the whole restore: those lines are left out."""
    fd = os.open(script, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as out:
        out.write(('\n'.join(drops) + '\n').encode())
        errors = tempfile.TemporaryFile()       # not a pipe: one left unread while stdout is read could fill and stall pg_restore
        proc = subprocess.Popen([pg_restore, '--no-owner', '--no-privileges', '--no-comments', '-f', '-', str(src)], env=env,
                                stdout=subprocess.PIPE, stderr=errors)
        in_copy = False
        for line in proc.stdout:
            if in_copy:
                in_copy = line.rstrip(b'\n') != b'\\.'
            elif _COPY.match(line.rstrip(b'\n')):
                in_copy = True
            elif (m := _SET.match(line.rstrip(b'\n'))) and m.group(1).decode().lower() not in known:
                continue
            out.write(line)
        proc.stdout.close()
        errors.seek(0)
        err = errors.read()
        errors.close()
        if proc.wait() != 0:
            raise BackupError(f'{src} cannot be read: {err.decode(errors="replace").strip()[-200:]}')


def restore(db: Database, source: str) -> dict:
    """Replace the database with a backup. On SQLite the current file is kept beside it as index.db.pre-restore-<time>, on
    PostgreSQL a full dump of it goes in the backup folder as storageforge-pre-restore-<time>.dump.
    Stop the server first: restoring under a running server would be overwritten by its next write, so the server
    lock that reset takes is taken here too, and a running server makes this refuse."""
    from .reset import hold_server_lock      # reset imports this module, so it is imported here
    lock = hold_server_lock(db)
    try:
        return _restore_pg(db, source) if db.dialect == 'postgres' else _restore(db, source)
    finally:
        if lock:
            lock.close()


def _restore(db: Database, source: str) -> dict:
    src, target = Path(source), Path(_sqlite_path(db))
    with open(src, 'rb') as f:
        sealed = f.read(len(ENC_MAGIC)) == ENC_MAGIC
    if sealed:
        from .vault import secret_from_env
        # a private folder that goes whole: reading the copy can leave -wal and -shm beside it, all of it in the clear
        with tempfile.TemporaryDirectory(dir=target.parent, prefix='.restore-') as folder:
            plain = Path(folder) / 'backup.db'
            decrypt_file(str(src), str(plain), secret_from_env())
            return _restore(db, str(plain))
    con = sqlite3.connect(f'file:{src}?mode=ro', uri=True)
    try:
        try:
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        except sqlite3.DatabaseError:
            raise SystemExit(f'{src} is not a database') from None
        if not {'vault_meta', 'ssh_keys', 'schema_version'} <= tables:
            raise SystemExit(f'{src} is not a StorageForge backup')
        if con.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
            raise SystemExit(f'{src} fails integrity_check; pick another backup')
        keys = con.execute('SELECT count(*) FROM ssh_keys').fetchone()[0]
        files = con.execute('SELECT count(*) FROM file_records').fetchone()[0] if 'file_records' in tables else 0
    finally:
        con.close()
    refused, warning = site.restore_problem(site.read_file(target) if target.exists() else None, site.read_file(src))
    if refused:
        raise SystemExit(refused)
    kept = None
    if target.exists():
        kept = target.with_name(f'{target.name}.pre-restore-{dt.datetime.now():%Y%m%d-%H%M%S}')
        target.rename(kept)
        for side in ('-wal', '-shm'):
            p = Path(str(target) + side)
            if p.exists():
                p.rename(Path(str(kept) + side))
    shutil.copy2(src, target)
    os.chmod(target, 0o600)
    restored = Database(str(target))
    c = restored.connect()
    try:
        restored.migrate(c)                       # bring an older backup up to this schema
    finally:
        c.close()
    return {'restored': str(src), 'keys': keys, 'files': files, 'previous': str(kept) if kept else None, 'warning': warning}
