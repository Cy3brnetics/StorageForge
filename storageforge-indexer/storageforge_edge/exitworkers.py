"""Workers on the exits, the exit's side (the SF Edge design, "Workers on the exits"). The exit never runs a worker itself: the
worker container does (docker/edge-worker/run.sh, one workerd process per attached resource). The exit:

    check      a bundle's workers.json and code: every module's SHA-256 and the version's SHA-256 (over its whole definition) as
               the signed bundle names them, every value checked again (compile_workers.check_definition). A set that does not
               match is refused whole, before anything is written
    sync       after the set is taken (reload): each attachment's folder (workerd's configuration, our modules, the worker's
               code, its vars) written as a new generation on the configuration volume with its SHA256SUMS, then `current`
               pointed at it; the supervisor checks the sums again before it starts anything. A home exit whose Durable
               Objects have a snapshot to restore first leaves that resource out until it is restored (its location fails open
               or closed meanwhile)
    upkeep     in the run loop: restores (the parts fetched with signed requests, checked against the SHA-256 the signed
               bundle names, unpacked as uid 10007 into a new folder for the epoch), snapshots (every SNAP_EVERY seconds on the
               home, when the files changed: SQLite's backup API as uid 10007, tar.gz, sent in parts), and the workers' log
               lines gathered into worker.json beside the exit's other logs (shipped by logship, rotated, 14 days)
    status     what the exit ships: whether the worker container answers (its supervisor's status file is fresh), what runs

The worker container sees two volumes and nothing else of the exit: the configuration (written here, read-only there) and its data
(the Durable Objects' folders and the log folder, written there; read here, and written here as uid 10007 only).
"""
from __future__ import annotations

import base64
import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

from . import compile_workers as cw

FILE = 'workers.json'
SNAP_EVERY = 300
MAX_UNPACKED = 64 * 1024 * 1024
LOG_FILES_PER_ROUND = 500
MAX_PENDING_LOGS = 5000
FRESH = 60                       # seconds the supervisor's status file stays fresh


class ExitWorkerError(ValueError):
    """A workers set that is refused, or a restore or snapshot that failed. The text says why."""


def _env(name: str, default: str) -> str:
    return os.environ.get(name) or default


def conf_root() -> Path:
    return Path(_env('STORAGEFORGE_EDGE_WORKER_CONF', '/var/lib/storageforge-edge-worker/conf'))


def data_root() -> Path:
    return Path(_env('STORAGEFORGE_EDGE_WORKER_DATA', '/var/lib/storageforge-edge-worker/data'))


def addresses() -> tuple[str, str]:
    """(the worker container's address, this exit's address) on the workers network."""
    w = str(ipaddress.IPv4Address(_env('STORAGEFORGE_EDGE_WORKER_ADDR', cw.DEFAULT_WORKER_ADDR)))
    e = str(ipaddress.IPv4Address(_env('STORAGEFORGE_EDGE_WORKER_EXIT_ADDR', cw.DEFAULT_EXIT_ADDR)))
    return w, e


def uid() -> int | None:
    """The worker's uid, which the exit takes to touch its data; None when this does not run as root (a test)."""
    return int(_env('STORAGEFORGE_EDGE_WORKER_UID', str(cw.UID))) if os.geteuid() == 0 else None


def network_ready() -> bool:
    """Whether this exit has its workers address (the compose file joined it to the workers network): nginx listens there."""
    _, e = addresses()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((e, 0))
        return True
    except OSError:
        return False


# ── the set: checked against the signed bundle ──────────────────────
def parse(files: dict) -> list[dict]:
    """The attachments of workers.json, each with 'code' ({module: bytes}) and its definition checked again, or ExitWorkerError."""
    text = files.get(FILE)
    if not text:
        return []
    try:
        doc = json.loads(text)
    except ValueError:
        raise ExitWorkerError('workers.json is not JSON') from None
    if not isinstance(doc, dict) or doc.get('version') != 1 or not isinstance(doc.get('attachments'), list):
        raise ExitWorkerError('workers.json is {version: 1, attachments: [...]}')
    out, seen, indexes, egress = [], set(), set(), set()
    for a in sorted(doc['attachments'], key=lambda a: a.get('index', -1) if isinstance(a, dict) else -1):
        if not isinstance(a, dict) or not isinstance(a.get('resource'), str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', a['resource']):
            raise ExitWorkerError('an attachment names its resource')
        res = a['resource']
        if res in seen or type(a.get('index')) is not int or not 0 <= a['index'] < cw.MAX_ATTACH or a['index'] in indexes:
            raise ExitWorkerError(f'{res}: each attachment has a number of its own, 0 to {cw.MAX_ATTACH - 1}')
        seen.add(res)
        indexes.add(a['index'])
        if not isinstance(a.get('worker'), str) or not cw.NAME.fullmatch(a['worker']) or type(a.get('version')) is not int or a['version'] < 1:
            raise ExitWorkerError(f'{res}: a worker name and version')
        code, mods = {}, []
        for m in a.get('modules') or []:
            if not isinstance(m, dict) or set(m) != {'name', 'type', 'sha256'} or not isinstance(m['name'], str) or not cw.MODULE.fullmatch(m['name']):
                raise ExitWorkerError(f'{res}: a module is name, type and sha256')
            content = files.get(f'workers/{a["worker"]}/{a["version"]}/{m["name"]}')
            if content is None:
                raise ExitWorkerError(f'{res}: the code of {m["name"]} is not in the set')
            mods.append({'name': m['name'], 'type': m['type'], 'content': content})
        d = {'main': a.get('main'), 'compatibility_date': a.get('compatibility_date'), 'compatibility_flags': a.get('compatibility_flags') or [],
             'modules': mods, 'vars': a.get('vars') or {}, 'outbound': a.get('outbound') or [], 'durable_objects': a.get('durable_objects') or []}
        try:
            d = cw.check_definition(d)
            cw.check_attachment(a)
        except cw.WorkerError as exc:
            raise ExitWorkerError(f'{res}: {exc}') from None
        for m, want in zip(d['modules'], a['modules']):
            data = cw.decoded(m)
            if hashlib.sha256(data).hexdigest() != want['sha256']:
                raise ExitWorkerError(f'{res}: {m["name"]} does not match its SHA-256: refused')
            code[m['name']] = data
        if cw.version_sha256(d) != a.get('sha256'):
            raise ExitWorkerError(f'{res}: worker {a["worker"]} version {a["version"]} does not match its SHA-256: refused')
        if [list(x) for x in cw.outbound_of(d)] != a.get('outbound_hosts') or type(a.get('egress_first')) is not int:
            raise ExitWorkerError(f'{res}: its outbound hosts are not its definition\'s')
        ports = set(range(a['egress_first'], a['egress_first'] + len(a['outbound_hosts'])))
        if ports & egress or (ports and (min(ports) < 0 or max(ports) >= cw.MAX_EGRESS)):
            raise ExitWorkerError(f'{res}: its outbound ports are another\'s, or out of range')
        egress |= ports
        do = a.get('do') or {}
        if d['durable_objects']:
            if not isinstance(do, dict) or not re.fullmatch(r'[0-9a-f]{32}', str(do.get('key') or '')) or type(do.get('epoch')) is not int:
                raise ExitWorkerError(f'{res}: its Durable Objects need a key and an epoch')
            r = do.get('restore')
            if r is not None and (not isinstance(r, dict) or not cw.HEX64.fullmatch(str(r.get('sha256') or '')) or type(r.get('size')) is not int):
                raise ExitWorkerError(f'{res}: a restore names a SHA-256 and a size')
            if do.get('home_address') is not None:
                ipaddress.ip_address(do['home_address'])
        out.append({**a, **d, 'code': code})
    if len(out) > cw.MAX_ATTACH:
        raise ExitWorkerError('more workers or outbound hosts than one exit takes')
    return out


def check(files: dict) -> str | None:
    """What a bundle's check says of its workers; ExitWorkerError when they are refused."""
    atts = parse(files)
    if not atts:
        return None
    w, e = addresses()
    for a in atts:
        cw.process_files(a, a['code'], w, e)
    return f'workers: {len(atts)} attached, every module and version matches its SHA-256'


# ── the generation the worker container runs ────────────────────────
def _own(path: Path) -> None:
    u = uid()
    if u is not None:
        os.chown(path, u, u)


def _mkdir_worker(path: Path) -> None:
    """A folder of the worker's data, its own (uid and group 10007), made with its parents. 0770: the exit, which is in the group and
    has no DAC_OVERRIDE, removes the log files it gathered and writes a restore's archive."""
    for p in [*reversed(path.relative_to(data_root()).parents), path.relative_to(data_root())]:
        full = data_root() / p
        if str(p) == '.':
            continue
        if not full.exists():
            full.mkdir()
            os.chmod(full, 0o770)
            _own(full)


def do_dir(resource: str, epoch: int) -> Path:
    return data_root() / 'do' / resource / str(int(epoch))


def pending_restores(atts: list[dict]) -> list[dict]:
    """The home attachments whose epoch's folder is not there yet and that have a snapshot to restore into it."""
    return [a for a in atts if a['durable_objects'] and (a.get('do') or {}).get('home') and (a['do'] or {}).get('restore')
            and not do_dir(a['resource'], a['do']['epoch']).exists()]


def generation(atts: list[dict], skip: set[str]) -> tuple[str, dict[str, bytes]]:
    """(its name, {path: bytes}) of the generation for these attachments, skip left out."""
    w, e = addresses()
    out: dict[str, bytes] = {}
    for a in atts:
        if a['resource'] in skip:
            continue
        for rel, data in cw.process_files(a, a['code'], w, e).items():
            out[f'{a["resource"]}/{rel}'] = data
    digest = hashlib.sha256()
    for rel in sorted(out):
        digest.update(rel.encode() + b'\0' + hashlib.sha256(out[rel]).hexdigest().encode() + b'\n')
    return f'g-{digest.hexdigest()[:16]}', out


def write_generation(name: str, files: dict[str, bytes]) -> bool:
    """The generation written beside the others, with SHA256SUMS, then `current` pointed at it; the ones before the last two
    removed. False when it is the one in use already."""
    root = conf_root()
    root.mkdir(mode=0o755, parents=True, exist_ok=True)
    cur = root / 'current'
    try:
        if cur.read_text().strip() == name and (root / name).is_dir():
            return False
    except OSError:
        pass
    tmp = root / f'.{name}.new'
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(mode=0o755)
    sums = []
    for rel, data in sorted(files.items()):
        p = tmp / rel
        p.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        p.write_bytes(data)
        os.chmod(p, 0o644)
        sums.append(f'{hashlib.sha256(data).hexdigest()}  ./{rel}')
    (tmp / 'SHA256SUMS').write_text('\n'.join(sums) + ('\n' if sums else ''))
    for d in [tmp, *[p for p in tmp.rglob('*') if p.is_dir()]]:
        os.chmod(d, 0o755)
    final = root / name
    shutil.rmtree(final, ignore_errors=True)
    os.rename(tmp, final)
    try:
        before = cur.read_text().strip()
    except OSError:
        before = ''
    (root / '.current.new').write_text(name + '\n')
    os.chmod(root / '.current.new', 0o644)
    os.replace(root / '.current.new', cur)
    for p in root.iterdir():
        if p.is_dir() and p.name.startswith('g-') and p.name not in (name, before):
            shutil.rmtree(p, ignore_errors=True)
    return True


def sync(files: dict) -> str:
    """The set in use (or none) made the worker container's generation. Returns what it did, for the reload's report."""
    atts = parse(files)
    pending = {a['resource'] for a in pending_restores(atts)}
    if atts:
        for a in atts:
            _mkdir_worker(data_root() / 'logs' / a['resource'])
            if a['durable_objects'] and (a.get('do') or {}).get('home') and a['resource'] not in pending:
                _mkdir_worker(do_dir(a['resource'], a['do']['epoch']))
    name, gen = generation(atts, pending)
    changed = write_generation(name, gen)
    if not atts and not changed:
        return ''
    said = f'workers: {len(atts) - len(pending)} running ({name}{", new" if changed else ""})'
    if pending:
        said += f'; {", ".join(sorted(pending))} wait for their Durable Objects to be restored'
    if atts and not network_ready():
        said += '; this exit is not on the workers network (its compose file has no worker container): every worker here fails'
    return said


# ── snapshots and restores, as the worker's uid ─────────────────────
def _as_worker(args: list[str]) -> tuple[int, str]:
    """This module's own snapshot or restore, run as the worker's uid when this is root, so what it reads and makes is the
    worker's, never root's; inline otherwise (a test)."""
    u = uid()
    if u is None:
        try:
            ({'snapshot': snapshot_files, 'restore': restore_files}[args[0]])(*[Path(a) for a in args[1:]])
            return 0, ''
        except (OSError, ValueError, sqlite3.Error, tarfile.TarError) as exc:
            return 1, str(exc)
    got = subprocess.run([sys.executable, '-m', 'storageforge_edge.exitworkers', *args], capture_output=True, text=True, timeout=300,
                         user=u, group=u, extra_groups=[], umask=0o007,       # what it makes, the exit (group 10007) reads
                         env={'PATH': '/usr/bin:/bin', 'PYTHONDONTWRITEBYTECODE': '1'})
    return got.returncode, (got.stderr or got.stdout)[-500:]


def snapshot_files(src: Path, out: Path) -> None:
    """A consistent copy of every SQLite file under src (SQLite's backup API: a reader never stops the writer), packed as tar.gz to
    out. The paths in it are <namespace folder>/<file>.sqlite."""
    work = Path(tempfile.mkdtemp(prefix='.snap-', dir=out.parent))
    try:
        for p in sorted(src.rglob('*.sqlite')):
            rel = p.relative_to(src)
            if len(rel.parts) != 2:
                continue
            dest = work / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            s = sqlite3.connect(p, timeout=10)              # as the worker's uid: its -wal and -shm are its own if made
            s.execute('PRAGMA query_only = 1')
            d = sqlite3.connect(dest)
            try:
                s.backup(d)
            finally:
                d.close()
                s.close()
        tmp = out.with_name(out.name + '.new')
        with tarfile.open(tmp, 'w:gz', compresslevel=6) as t:
            for p in sorted(work.rglob('*.sqlite')):
                t.add(p, arcname=str(p.relative_to(work)), recursive=False)
        os.replace(tmp, out)
    finally:
        shutil.rmtree(work, ignore_errors=True)


_MEMBER = re.compile(r'[0-9a-z][0-9a-z_-]{0,127}/[0-9a-z_.-]{1,160}\.sqlite')


def restore_files(archive: Path, dest: Path) -> None:
    """A snapshot unpacked into dest, which must not exist: regular files only, each <namespace folder>/<file>.sqlite, at most
    MAX_UNPACKED together. Unpacked into a folder beside it first, renamed into place at the end."""
    if dest.exists():
        raise ValueError(f'{dest} is there already: a restore goes into a new folder only')
    tmp = dest.with_name(dest.name + '.restoring')
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(mode=0o750, parents=True)
    total = 0
    with tarfile.open(archive, 'r:gz') as t:
        for m in t:
            if not m.isfile() or not _MEMBER.fullmatch(m.name) or '..' in m.name:
                raise ValueError(f'{m.name[:80]!r} is not a Durable Object file: refused')
            total += m.size
            if total > MAX_UNPACKED:
                raise ValueError(f'the snapshot unpacks to more than {MAX_UNPACKED // (1024 * 1024)} MiB: refused')
            f = t.extractfile(m)
            target = tmp / m.name
            target.parent.mkdir(mode=0o750, exist_ok=True)
            with open(target, 'xb') as w:
                shutil.copyfileobj(f, w)
            os.chmod(target, 0o640)
    os.rename(tmp, dest)


def _signature(folder: Path) -> list:
    out = []
    for p in sorted(folder.rglob('*')):
        if p.is_file():
            st = p.stat()
            out.append([str(p.relative_to(folder)), st.st_size, st.st_mtime_ns])
    return out


def _snap_state() -> Path:
    from . import exit as ex
    return ex.run_dir() / 'workers-snapshots.json'


def snapshot_once(node, transport, atts: list[dict], now: float | None = None, force: bool = False) -> list[str]:
    """Each home attachment's Durable Objects, when SNAP_EVERY has passed and its files changed: packed and sent to the controller
    in parts. Returns what it did."""
    from . import edgeworkers
    now = now if now is not None else time.time()
    try:
        st = json.loads(_snap_state().read_text())
    except (OSError, ValueError):
        st = {}
    said = []
    for a in atts:
        do = a.get('do') or {}
        if not a['durable_objects'] or not do.get('home'):
            continue
        res, epoch = a['resource'], do['epoch']
        folder = do_dir(res, epoch)
        if not folder.is_dir():
            continue
        mine = st.get(res) or {}
        sig = _signature(folder)
        if not force and (now - mine.get('at', 0) < SNAP_EVERY or (mine.get('sig') == sig and mine.get('epoch') == epoch and mine.get('sent'))):
            continue
        snapdir = data_root() / 'snap'
        _mkdir_worker(snapdir)
        out = snapdir / f'{res}.tgz'
        code, err = _as_worker(['snapshot', str(folder), str(out)])
        st[res] = {'at': now, 'sig': sig, 'epoch': epoch, 'sent': False}
        if code:
            said.append(f'workers: {res}: the snapshot failed: {err.strip()[:200]}')
            continue
        data = out.read_bytes()
        if len(data) > edgeworkers.MAX_STATE:
            said.append(f'workers: {res}: its snapshot is {len(data) // 1024} KiB, over {edgeworkers.MAX_STATE // 1024} KiB: not sent')
            continue
        sha = hashlib.sha256(data).hexdigest()
        if mine.get('sha256') == sha and mine.get('epoch') == epoch and mine.get('sent'):
            st[res].update({'sha256': sha, 'sent': True})
            continue
        count = max(1, -(-len(data) // edgeworkers.STATE_PART))
        ok = True
        for i in range(count):
            part = {'resource': res, 'epoch': epoch, 'sha256': sha, 'size': len(data), 'index': i, 'count': count,
                    'data': base64.b64encode(data[i * edgeworkers.STATE_PART:(i + 1) * edgeworkers.STATE_PART]).decode('ascii')}
            status, answer = transport('/api/v1/worker-state', node.signed('worker-state', **{'worker-state': part}))
            if status != 200:
                said.append(f'workers: {res}: the controller did not take its snapshot ({status}): {str(answer.get("error") or "")[:200]}')
                ok = False
                break
        if ok:
            st[res].update({'sha256': sha, 'sent': True})
            said.append(f'workers: {res}: its Durable Objects\' snapshot ({len(data) // 1024} KiB) is on the controller')
    try:
        _snap_state().write_text(json.dumps(st))
    except OSError:
        pass
    return said


def restore_once(node, transport, atts: list[dict]) -> list[str]:
    """Each pending restore: the snapshot fetched in parts, checked against the SHA-256 the signed bundle names, unpacked as the
    worker into the new epoch's folder. Returns what it did; the caller syncs again when any was restored."""
    said = []
    for a in pending_restores(atts):
        res, r, epoch = a['resource'], a['do']['restore'], a['do']['epoch']
        buf = io.BytesIO()
        i, count = 0, 1
        try:
            while i < count:
                status, answer = transport('/api/v1/worker-restore', node.signed('worker-restore', **{'worker-restore':
                                                                                                      {'resource': res, 'sha256': r['sha256'], 'index': i}}))
                if status != 200:
                    raise ExitWorkerError(f'the controller answered {status}: {str(answer.get("error") or "")[:200]}')
                count = int(answer['count'])
                if count > -(-r['size'] // (512 * 1024)) + 1:
                    raise ExitWorkerError('more parts than its size')
                buf.write(base64.b64decode(answer['data'], validate=True))
                i += 1
            data = buf.getvalue()
            if len(data) != r['size'] or hashlib.sha256(data).hexdigest() != r['sha256']:
                raise ExitWorkerError('it does not match the SHA-256 its bundle names: not restored')
            snapdir = data_root() / 'snap'
            _mkdir_worker(snapdir)
            arch = snapdir / f'{res}.restore.tgz'
            arch.write_bytes(data)
            _own(arch)
            _mkdir_worker(do_dir(res, epoch).parent)
            code, err = _as_worker(['restore', str(arch), str(do_dir(res, epoch))])
            arch.unlink(missing_ok=True)
            if code:
                raise ExitWorkerError(err.strip()[:300])
            said.append(f'workers: {res}: its Durable Objects restored at epoch {epoch} from the snapshot of {r.get("from") or "?"} '
                        f'(epoch {r.get("from_epoch")})')
        except (ExitWorkerError, OSError, ValueError, KeyError) as exc:
            said.append(f'workers: {res}: the restore failed: {exc}')
    return said


# ── the workers' logs ───────────────────────────────────────────────
def gather_logs(logs: Path, now: float | None = None) -> int:
    """The workers' log files (one per request that wrote any, and the supervisor's) moved into logs/worker.json as one line each:
    {time, at, resource, level, msg}. At most LOG_FILES_PER_ROUND files a round; past MAX_PENDING_LOGS waiting, the oldest are
    dropped and counted."""
    base = data_root() / 'logs'
    if not base.is_dir():
        return 0
    now = now if now is not None else time.time()
    files = sorted(base.glob('*/*.jsonl'))
    dropped = 0
    if len(files) > MAX_PENDING_LOGS:
        for p in files[:len(files) - MAX_PENDING_LOGS]:
            p.unlink(missing_ok=True)
            dropped += 1
        files = files[len(files) - MAX_PENDING_LOGS:]
    lines = []
    for p in files[:LOG_FILES_PER_ROUND]:
        res = p.parent.name
        try:
            raw = p.read_bytes()[:64 * 1024].decode('utf-8', 'replace')
        except OSError:
            continue
        p.unlink(missing_ok=True)
        for line in raw.splitlines()[:50]:
            try:
                x = json.loads(line)
            except ValueError:
                continue
            if not isinstance(x, dict):
                continue
            t = x.get('t')
            at = int(t / 1000) if isinstance(t, (int, float)) and t > 1e12 else int(t) if isinstance(t, (int, float)) and t > 0 else int(now)
            lines.append({'time': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(at)), 'at': at, 'resource': res,
                          'level': str(x.get('level') or 'log')[:10], 'msg': str(x.get('msg') or '')[:2048]})
    if dropped:
        lines.append({'time': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now)), 'at': int(now), 'resource': '', 'level': 'dropped',
                      'msg': f'{dropped} log files left out: more were waiting than the exit keeps'})
    if lines:
        with open(logs / 'worker.json', 'a') as f:
            for x in lines:
                f.write(json.dumps(x, sort_keys=True) + '\n')
    return len(lines)


# ── what the exit says ──────────────────────────────────────────────
def status(files: dict, now: float | None = None) -> dict:
    """{runtime: the worker container answers, generation, running: {resource: ok|failed}, attached, waiting}."""
    now = now if now is not None else time.time()
    out = {'runtime': False, 'network': network_ready(), 'attached': 0, 'running': {}, 'generation': None, 'waiting': []}
    try:
        atts = parse(files)
        out['attached'] = len(atts)
        out['waiting'] = [a['resource'] for a in pending_restores(atts)]
    except ExitWorkerError as exc:
        out['error'] = str(exc)[:200]
    p = data_root() / 'supervisor.status'
    try:
        st = p.stat()
        out['runtime'] = now - st.st_mtime < FRESH
        for line in p.read_text()[:64 * 1024].splitlines():
            k, _, v = line.partition(' ')
            if k == 'generation':
                out['generation'] = v[:40]
            elif k in ('ok', 'failed', 'starting') and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', v):
                out['running'][v] = k
    except OSError:
        pass
    return out


def upkeep(state: Path, node, transport, files: dict, logs: Path, now: float | None = None) -> list[str]:
    """The run loop's part: restores first (and the generation again when any was done), the snapshots that are due, the logs."""
    said = []
    try:
        atts = parse(files)
    except ExitWorkerError as exc:
        return [f'workers: {exc}']
    if node is not None and transport is not None:
        got = restore_once(node, transport, atts)
        said += got
        if any('restored' in s for s in got):
            said.append(sync(files))
        said += snapshot_once(node, transport, atts, now)
    try:
        gather_logs(logs, now)
    except OSError as exc:
        said.append(f'workers: the logs: {exc}')
    return [s for s in said if s]


def main(argv=None) -> int:
    """Run by the exit as the worker's uid: snapshot SRC OUT, or restore ARCHIVE DEST."""
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if len(args) == 3 and args[0] == 'snapshot':
            snapshot_files(Path(args[1]), Path(args[2]))
            return 0
        if len(args) == 3 and args[0] == 'restore':
            restore_files(Path(args[1]), Path(args[2]))
            return 0
    except (OSError, ValueError, sqlite3.Error, tarfile.TarError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print('usage: exitworkers snapshot SRC OUT | restore ARCHIVE DEST', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main())
