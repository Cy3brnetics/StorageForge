"""Docker and Podman: which containers and stacks use which folders, and which stacks are only stored on disk.

After the file walk, one SSH call asks the host's engine (docker, else podman; directly, else through sudo -n) for
every container's name, image, state, compose labels and mounts, every volume, and the engine's data directory. A
second call reads the compose files the index found (docker-compose.yml, compose.yaml, ...) and keeps only what
describes storage: services, images, container names and volumes. Environment sections, .env files and volume
passwords are never read into the database.

Stacks come from two directions and are matched up: compose projects of existing containers (their labels name
the project, its folder and its compose files), and compose files on disk. Managers that run in a container
(Dockhand, Portainer, Komodo periphery, Dockge) record folders as they see them inside their own container; those
are translated to host paths through that container's mounts. A compose file nothing was deployed from is a
stored stack.
"""
from __future__ import annotations

import json
import posixpath
import re
import threading
import time

from .. import digits, hostdoc, panels
from ..db import Conn
from ..paths import is_under

COMPOSE_NAMES = ('docker-compose.yml', 'docker-compose.yaml', 'compose.yml', 'compose.yaml')
NOT_STACKS = ('/overlay2/', '/containerd/', '/node_modules/', '/.cache/', '/fuse-overlayfs/', '/vfs/dir/',
              '/.local/share/Trash/', '/site-packages/', '/tests/', '/test/', '/examples/', '/docs/')
MAX_COMPOSE = 500
KEEP_LABELS = re.compile(r'^(com\.docker\.compose\.|io\.podman\.compose\.|komodo\.|org\.opencontainers\.image\.title$|storageforge\.|PODMAN_SYSTEMD_UNIT$|io\.containers\.autoupdate$|'
                         r'com\.centurylinklabs\.watchtower|coolify\.|io\.portainer\.|dockhand\.|dev\.dockge\.|(.*[./])?managed[-_]by$)')   # what says who runs a container (wlmanaged.py); covers every panels.LABELS prefix
SECRET_OPT = re.compile(r'((?:pass|password|pwd|secret|token)=)[^,]*', re.I)

FMT_C = ('{"id":"{{.Id}}","name":{{json .Name}},"image":{{json .Config.Image}},"state":{{json .State.Status}},'
         '"started":{{json .State.StartedAt}},"labels":{{json .Config.Labels}},"mounts":{{json .Mounts}},'
         '"restart":{{json .HostConfig.RestartPolicy.Name}}}')
FMT_V = '{"name":{{json .Name}},"driver":{{json .Driver}},"mountpoint":{{json .Mountpoint}},"options":{{json .Options}},"labels":{{json .Labels}}}'

# A separate pass, so an engine that lacks one of these fields loses the detail and keeps the inventory. Docker's .State is a map
# with no Health key when there is no healthcheck, and naming a missing key stops the whole command, so it needs index, which
# Podman's struct refuses: hence one format each. Never .Config.Env: its values would cross the wire. The image's digest comes from the image, because a container only records its id.
FMT_D = ('{"id":"{{.Id}}","image_id":{{json .Image}},"user":{{json .Config.User}},"privileged":{{json .HostConfig.Privileged}},'
         '"network_mode":{{json .HostConfig.NetworkMode}},"cap_add":{{json .HostConfig.CapAdd}},"cap_drop":{{json .HostConfig.CapDrop}},'
         '"security_opt":{{json .HostConfig.SecurityOpt}},"readonly_root":{{json .HostConfig.ReadonlyRootfs}},'
         '"ports":{{json .NetworkSettings.Ports}},"networks":{{json .NetworkSettings.Networks}},'
         '"apparmor":{{json .AppArmorProfile}},"selinux":{{json .ProcessLabel}},"health":HEALTH}')
FMT_D_DOCKER = FMT_D.replace('HEALTH', '{{with index .State "Health"}}{{json (index . "Status")}}{{else}}null{{end}}')
# Podman 5 leaves Health nil with no healthcheck, and one bad field fails the whole inspect
FMT_D_PODMAN = FMT_D.replace('HEALTH', '{{with .State.Health}}{{json .Status}}{{else}}null{{end}}')
FMT_I = '{"id":"{{.Id}}","digests":{{json .RepoDigests}}}'
# Docker exposes subnets under .IPAM.Config ([{"Subnet": ...}]); Podman's network inspect struct has .Subnets ([{"subnet": ...}])
# and fails the whole inspect if a missing field such as .IPAM is named, so each engine gets its own format.
FMT_N_DOCKER = '{"name":{{json .Name}},"driver":{{json .Driver}},"internal":{{json .Internal}},"subnets":{{with .IPAM}}{{json .Config}}{{else}}null{{end}}}'
FMT_N_PODMAN = '{"name":{{json .Name}},"driver":{{json .Driver}},"internal":{{json .Internal}},"subnets":{{with .Subnets}}{{json .}}{{else}}null{{end}}}'
FMT_N = FMT_N_DOCKER

ENGINE = r"""
found=0; noacc=
for e in docker podman; do
  command -v $e >/dev/null 2>&1 || continue
  D=; how=
  if $e ps -q >/dev/null 2>&1; then
    D=$e; how=direct
    # rootless podman answers for this user alone, with an empty list: root's containers are behind sudo
    if [ -z "$($e ps -aq 2>/dev/null)" ] && [ -n "$(sudo -n $e ps -aq 2>/dev/null)" ]; then D="sudo -n $e"; how=sudo; fi
  elif sudo -n $e ps -q >/dev/null 2>&1; then
    D="sudo -n $e"; how=sudo
  else
    [ -z "$noacc" ] && noacc="no access to $e"
    continue
  fi
  found=1
  printf '@@engine\t%s\t%s\n' "$e" "$how"
  echo '@@root'; $D info --format '{{.DockerRootDir}}' 2>/dev/null || $D info --format '{{.Store.GraphRoot}}' 2>/dev/null
  # one line of the few fields wanted, each through json so an empty one is null; Podman has its own names for them
  echo '@@settings'
  if [ "$e" = podman ]; then $D info --format '{"storage_driver":{{json .Store.GraphDriverName}},"log_driver":{{json .Host.LogDriver}},"cgroup_driver":{{json .Host.CgroupManager}}}' 2>/dev/null || true
  else $D info --format '{"storage_driver":{{json .Driver}},"log_driver":{{json .LoggingDriver}},"cgroup_driver":{{json .CgroupDriver}},"live_restore":{{json .LiveRestoreEnabled}},"registry_mirrors":{{json .RegistryConfig.Mirrors}}}' 2>/dev/null || true; fi
  if [ "$e" = docker ]; then
  # daemon.json is read the way the engine was reached: root may own the folder; a file over 64 KiB (bytes, not characters) is not the one we want in the index
  S=; [ "$how" = sudo ] && S='sudo -n'; f=/etc/docker/daemon.json
  if $S test -e $f 2>/dev/null; then
    # the size is the file's own byte count (command substitution would drop trailing newlines), then the file is read only when it is small enough
    n=$($S wc -c -- $f 2>/dev/null | { read -r a _; echo "$a"; })
    if [ -n "$n" ] && [ "$n" -le 65536 ] && dj=$($S cat -- $f 2>/dev/null); then printf '@@daemonjson\n%s\n' "$dj"; else echo '@@daemonjson-unreadable'; fi
  elif $S test -x /etc/docker 2>/dev/null; then echo '@@daemonjson'
  else echo '@@daemonjson-unreadable'; fi
  fi
  echo '@@containers'; ids=$($D ps -aq); [ -n "$ids" ] && $D container inspect --format 'FMT_C' $ids
  if [ "$e" = podman ]; then F='FMT_P'; FN='FMT_NP'; else F='FMT_D'; FN='FMT_ND'; fi
  echo '@@details'; [ -n "$ids" ] && $D container inspect --format "$F" $ids 2>/dev/null
  echo '@@images'; im=$($D images -q --no-trunc 2>/dev/null | sort -u); [ -n "$im" ] && $D image inspect --format 'FMT_I' $im 2>/dev/null
  echo '@@networks'; ns=$($D network ls -q 2>/dev/null); [ -n "$ns" ] && $D network inspect --format "$FN" $ns 2>/dev/null
  echo '@@volumes'; vs=$($D volume ls -q); [ -n "$vs" ] && $D volume inspect --format 'FMT_V' $vs
  echo '@@sizes'; [ "$e" = docker ] && timeout 90 $D system df -v --format '{{json .Volumes}}' 2>/dev/null
  echo; echo '@@end'                               # df prints no trailing newline
done
if [ "$found" = 0 ]; then printf '@@engine\t\t%s\n@@end\n' "$noacc"; fi
""".replace('FMT_C', FMT_C).replace('FMT_V', FMT_V).replace('FMT_D', FMT_D_DOCKER).replace('FMT_P', FMT_D_PODMAN).replace('FMT_I', FMT_I).replace('FMT_ND', FMT_N_DOCKER).replace('FMT_NP', FMT_N_PODMAN)

READ = r"""
while IFS= read -r -d '' f; do
  if [ -r "$f" ] && [ "$(wc -c < "$f")" -le 524288 ]; then printf '@@file\t%s\n' "$f"; cat -- "$f"; printf '\n@@eof\n'
  else printf '@@unreadable\t%s\n' "$f"; fi
done
"""


def _sections(text: str) -> dict:
    out, cur, buf = {}, None, []
    for line in text.splitlines():
        if line.startswith('@@') and line[2:].split('\t')[0] in ('engine', 'root', 'settings', 'daemonjson', 'daemonjson-unreadable', 'containers', 'details', 'images', 'networks', 'volumes', 'sizes', 'end'):
            if cur:
                out[cur] = '\n'.join(buf)
            head = line[2:].split('\t')
            cur, buf = head[0], ['\t'.join(head[1:])] if len(head) > 1 else []
        else:
            buf.append(line)
    if cur:
        out[cur] = '\n'.join(buf)
    return out


def _jsonl(text: str) -> list:
    out = []
    for line in (text or '').splitlines():
        line = line.strip()
        if line.startswith('{'):
            try:
                out.append(hostdoc.load_json(line))      # bounded: a line nested past hostdoc's depth is left out
            except ValueError:
                pass
    return out


SIZE_RE = re.compile(r'([0-9]{1,15}(?:\.[0-9]{1,6})?)\s*([kKMGTP]?i?B)')     # bounded: float() of a longer run is inf
UNITS = {'B': 1, 'kB': 1e3, 'KB': 1e3, 'MB': 1e6, 'GB': 1e9, 'TB': 1e12, 'PB': 1e15,
         'KiB': 1024, 'MiB': 1024 ** 2, 'GiB': 1024 ** 3, 'TiB': 1024 ** 4}


def _size(text) -> int | None:
    m = SIZE_RE.fullmatch(str(text or '').strip())          # the whole size: none out of '1e3GB', '-5GB' or another script's digits
    return int(float(m.group(1)) * UNITS.get(m.group(2), 1)) if m else None


def _ports(raw) -> list[dict]:
    """NetworkSettings.Ports: {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}], "443/tcp": null}. Only what is published."""
    out = []
    for key, binds in (raw if isinstance(raw, dict) else {}).items():
        port, _, proto = str(key).partition('/')
        for b in binds if isinstance(binds, list) else []:
            if isinstance(b, dict) and digits.PORT.fullmatch(str(b.get('HostPort') or '')) and digits.PORT.fullmatch(port):
                out.append({'host_ip': b.get('HostIp') or '0.0.0.0', 'host_port': int(b['HostPort']), 'port': int(port), 'proto': proto or 'tcp'})
    return out


def _details(c: dict, d: dict, digests: dict) -> dict:
    """What a container exposes and how it is confined. A field the engine did not give stays absent: absent is not 'safe'."""
    nets = [{'name': name, 'ip': n.get('IPAddress') or None, 'ip6': n.get('GlobalIPv6Address') or None, 'mac': n.get('MacAddress') or None,
             'gateway': n.get('Gateway') or None} for name, n in (d.get('networks') or {}).items() if isinstance(n, dict)]
    c.update({'image_id': d.get('image_id'), 'digests': digests.get(d.get('image_id')) or [], 'user': d.get('user') or None,
              'privileged': d.get('privileged'), 'network_mode': d.get('network_mode') or None, 'ports': _ports(d.get('ports')), 'networks': nets,
              'cap_add': d.get('cap_add') or [], 'cap_drop': d.get('cap_drop') or [], 'security_opt': d.get('security_opt') or [],
              'readonly_root': d.get('readonly_root'), 'apparmor': d.get('apparmor') or None, 'selinux': d.get('selinux') or None,
              'health': d.get('health') or None, 'detail': True})
    return c


DAEMON_KEYS = ('data-root', 'storage-driver', 'log-driver', 'log-opts', 'registry-mirrors', 'live-restore', 'default-address-pools', 'no-new-privileges', 'icc')


SECRET_KEY = re.compile(r'token|secret|passw|key', re.I)
URL_AUTH = re.compile(r'^([A-Za-z][A-Za-z0-9+.-]*://)[^/@\s]*@')


def _mask_mirror(url: str) -> str:
    """A mirror URL (or a log option that is one) may carry user:password: it never reaches the index."""
    return URL_AUTH.sub(r'\1***@', url)


def _mask_known(key: str, v):
    if key == 'log-opts' and isinstance(v, dict):
        return {k: ('***' if SECRET_KEY.search(str(k)) else _mask_mirror(x) if isinstance(x, str) else x) for k, x in v.items()}
    if key == 'registry-mirrors' and isinstance(v, list):
        return [_mask_mirror(x) if isinstance(x, str) else x for x in v]
    return v


def _settings(sec: dict, engine: str) -> dict:
    """The engine's answers plus the known keys of daemon.json: anything else in the file (hosts, TLS paths) is dropped here."""
    got = {}
    for line in (sec.get('settings') or '').splitlines():
        if line.strip().startswith('{'):
            try:
                got = hostdoc.load_json(line)
            except ValueError:
                pass
    mirrors = got.get('registry_mirrors')
    out = {'storage_driver': got.get('storage_driver') or None, 'log_driver': got.get('log_driver') or None,
           'cgroup_driver': got.get('cgroup_driver') or None,
           'live_restore': got.get('live_restore') if isinstance(got.get('live_restore'), bool) else None,
           'registry_mirrors': [_mask_mirror(m) for m in mirrors if isinstance(m, str)] if isinstance(mirrors, list) else [],
           'daemon_json': None, 'daemon_json_read': False}
    if engine == 'docker' and 'daemonjson' in sec:
        raw = sec['daemonjson'].strip()
        try:
            doc = hostdoc.load_json(raw) if raw else {}
            if not isinstance(doc, dict):
                raise ValueError('the top level is not an object')
            out['daemon_json'] = {k: _mask_known(k, v) for k, v in doc.items() if k in DAEMON_KEYS}
        except ValueError as exc:
            out['daemon_json_error'] = f'not valid JSON: {str(exc)[:120]}'
        out['daemon_json_read'] = True
    return out


def _networks(text: str) -> list[dict]:
    """Keep only typed network fields (name, driver, internal, subnets) so host JSON cannot leak NaN/Infinity or stray shapes."""
    out = []
    for n in _jsonl(text):
        if not isinstance(n, dict):
            continue
        name = n.get('name')
        if not isinstance(name, str) or not name:
            continue
        driver = n.get('driver')
        subnets: list[str] = []
        raw_subs = n.get('subnets')
        if isinstance(raw_subs, list):
            for s in raw_subs:
                if isinstance(s, str) and s:
                    subnets.append(s)
                elif isinstance(s, dict):
                    sub = s.get('Subnet') or s.get('subnet')
                    if isinstance(sub, str) and sub:
                        subnets.append(sub)
        out.append({'name': name, 'driver': driver if isinstance(driver, str) else None,
                    'internal': bool(n['internal']) if isinstance(n.get('internal'), bool) else False,
                    'subnets': subnets})
    return out


def _split_engines(text: str) -> list[str]:
    """Split a multi-engine probe output into one block per @@engine header."""
    blocks: list[list[str]] = []
    cur: list[str] = []
    for line in (text or '').splitlines():
        if line == '@@engine' or line.startswith('@@engine\t'):
            if cur:
                blocks.append(cur)
            cur = [line]
        else:
            cur.append(line)
    if cur:
        blocks.append(cur)
    return ['\n'.join(b) for b in blocks] or ['']


def _parse_one_engine(text: str) -> dict:
    sec = _sections(text)
    details = {(d.get('id') or '')[:12]: d for d in _jsonl(sec.get('details', ''))}
    digests = {i.get('id'): i.get('digests') or [] for i in _jsonl(sec.get('images', ''))}
    engine, _, how = (sec.get('engine') or '\t').partition('\t')
    containers = []
    for c in _jsonl(sec.get('containers', '')):
        container = ({
            'id': (c.get('id') or '')[:12], 'name': (c.get('name') or '').lstrip('/'), 'image': c.get('image'),
            'state': c.get('state'), 'started': c.get('started'), 'restart': c.get('restart'),
            'labels': {k: v for k, v in (c.get('labels') or {}).items() if KEEP_LABELS.match(k)},
            'mounts': [{'type': m.get('Type'), 'source': m.get('Source'), 'dest': m.get('Destination'),
                        'name': m.get('Name') or None, 'rw': bool(m.get('RW'))} for m in c.get('mounts') or []]})
        d = details.get(container['id'])
        containers.append(_details(container, d, digests) if d else container)
    sizes = {}
    for line in (sec.get('sizes') or '').splitlines():
        try:
            for v in hostdoc.load_json(line) or []:
                sizes[v.get('Name')] = _size(v.get('Size'))
        except (ValueError, TypeError, AttributeError):
            continue
    volumes = [{'name': v.get('name'), 'driver': v.get('driver'), 'mountpoint': v.get('mountpoint'),
                'options': {k: SECRET_OPT.sub(r'\1***', str(o)) for k, o in (v.get('options') or {}).items()},
                'project': (v.get('labels') or {}).get('com.docker.compose.project'),
                'size': sizes.get(v.get('name'))} for v in _jsonl(sec.get('volumes', ''))]
    return {'engine': engine or None, 'access': how or None, 'root_dir': (sec.get('root') or '').strip() or None,
            'settings': _settings(sec, engine), 'containers': containers, 'volumes': volumes,
            'networks': _networks(sec.get('networks', ''))}


def parse_engines(text: str) -> list[dict]:
    """Parse every @@engine block emitted by ENGINE."""
    return [_parse_one_engine(block) for block in _split_engines(text)]


def parse_engine(text: str) -> dict:
    """Parse one @@engine block (the first block when several engines answered)."""
    return _parse_one_engine(_split_engines(text)[0])


def _interp(text: str) -> bool:
    return '$' in text


def parse_compose(path: str, text: str) -> dict:
    """Only storage facts: project name, services (image, container_name, volumes) and named volume definitions."""
    import yaml
    base = posixpath.dirname(path)
    try:
        doc = hostdoc.load_yaml(text) or {}
    except yaml.YAMLError as exc:
        return {'path': path, 'dir': base, 'error': f'not valid YAML: {str(exc).splitlines()[0]}'}
    except ValueError as exc:       # past hostdoc's bounds (an alias bomb, nesting past 100 levels): this file only is left out
        return {'path': path, 'dir': base, 'error': f'not read: {exc}'}
    if not isinstance(doc, dict) or not isinstance(doc.get('services'), dict):
        return {'path': path, 'dir': base, 'error': 'no services'}
    services = []
    for name, svc in doc['services'].items():
        svc = svc if isinstance(svc, dict) else {}
        vols = []
        for v in svc.get('volumes') or []:
            if isinstance(v, str):
                parts = v.split(':')
                if len(parts) == 1:
                    vols.append({'type': 'anonymous', 'dest': parts[0]})
                    continue
                src, dest = parts[0], parts[1]
                mode = parts[2] if len(parts) > 2 else 'rw'
                kind = 'bind' if src.startswith(('/', '.', '~', '$')) else 'volume'
            elif isinstance(v, dict):
                src, dest = str(v.get('source') or ''), str(v.get('target') or '')
                kind, mode = v.get('type') or ('bind' if src.startswith(('/', '.')) else 'volume'), 'ro' if v.get('read_only') else 'rw'
            else:
                continue
            if kind == 'bind' and src.startswith('.'):
                src = posixpath.normpath(posixpath.join(base, src))
            vols.append({'type': kind, 'source': src, 'dest': dest, 'rw': 'ro' not in str(mode).split(','),
                         'unresolved': _interp(src)})
        services.append({'name': str(name), 'image': svc.get('image'), 'container_name': svc.get('container_name'),
                         'volumes': vols})
    named = {}
    for vname, vdef in (doc.get('volumes') or {}).items():
        vdef = vdef if isinstance(vdef, dict) else {}
        opts = vdef.get('driver_opts') or {}
        named[str(vname)] = {'driver': vdef.get('driver') or 'local', 'external': bool(vdef.get('external')),
                             'options': {k: SECRET_OPT.sub(r'\1***', str(o)) for k, o in opts.items()}}
    project = doc.get('name') or re.sub(r'[^a-z0-9_-]', '', posixpath.basename(base).lower())
    return {'path': path, 'dir': base, 'project': str(project), 'services': services, 'volumes': named}


def _compose_or_error(path: str, text: str) -> dict:
    """parse_compose of a file a host holds: one of a shape it does not expect costs that file, never the survey."""
    try:
        return parse_compose(path, text)
    except Exception:                                   # noqa: BLE001
        return {'path': path, 'dir': posixpath.dirname(path), 'error': 'could not be read'}


def compose_candidates(conn: Conn, host_id: int, extra: list[str]) -> list[str]:
    # SQLite's filename index is COLLATE NOCASE: only a comparison with that collation on the column can use it, so this narrows to
    # the few compose files first instead of walking every file of the host (`IN (...) COLLATE NOCASE` collates the result, not the
    # comparison, and changes nothing). The exact-case IN below still decides which names count.
    nocase = f"f.filename COLLATE NOCASE IN ({', '.join(f'{chr(39)}{n}{chr(39)}' for n in COMPOSE_NAMES)}) AND " if conn.dialect == 'sqlite' else ''
    rows = conn.all(f"""SELECT d.path, f.filename FROM file_records f JOIN directories d ON d.dir_id = f.dir_id JOIN mounts m ON m.mount_id = f.mount_id
                        WHERE {nocase}m.host_id = :h AND NOT f.is_directory AND f.file_size_bytes <= 524288
                          AND f.filename IN ({', '.join(f"'{n}'" for n in COMPOSE_NAMES)})""", {'h': host_id})
    paths = {posixpath.join(p, n) for p, n in rows}
    paths |= {p for p in extra if p.startswith('/')}
    paths = {p for p in paths if not any(x in p for x in NOT_STACKS) and '\n' not in p}
    return sorted(paths)[:MAX_COMPOSE]


def to_host_path(path: str, containers: list[dict]) -> str:
    """A path as a manager container sees it (/app/data/stacks/x) → the host path, through that container's mounts."""
    best = None
    for c in containers:
        for m in c['mounts']:
            d, s = m.get('dest') or '', m.get('source') or ''
            if d and s and d != '/' and (path == d or path.startswith(d.rstrip('/') + '/')) and (not best or len(d) > len(best[0])):
                best = (d, s)
    return best[1].rstrip('/') + path[len(best[0]):] if best else path


STREAM_TIMEOUT = 900     # seconds for one container survey of a host: a backstop for a docker that no longer answers


def _stream(t, script: str, items: list[str] | None = None) -> str:
    proc = t.stream(script, stdin=items is not None)
    from ..remote import Deadline
    deadline = Deadline(t, proc, STREAM_TIMEOUT)     # a docker that no longer answers must not hold the scan forever
    if items is not None:
        def feed():
            try:
                for p in items:
                    proc.stdin.write(p.encode('utf-8', 'surrogateescape') + b'\0')
            except BrokenPipeError:
                pass
            finally:
                try:
                    proc.stdin.close()
                except BrokenPipeError:
                    pass
        threading.Thread(target=feed, daemon=True).start()
    from ..remote import StderrTail
    err = StderrTail(proc.stderr)
    from ..remote import read_capped
    expired = False
    try:
        raw = read_capped(proc, 'docker inventory')
        proc.wait()
        expired = deadline.expired.is_set()          # before the closes: a limit reached while closing is not a timeout
    finally:
        err.join(5)
        proc.stdout.close()
        proc.stderr.close()
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        deadline.done()
    deadline.raise_if(expired, 'the container survey', STREAM_TIMEOUT)
    import hashlib
    t.check_stream(proc, hashlib.sha256(raw).hexdigest(), err.tail, 'the container survey')      # signed on the host (scansign.py)
    return raw.decode('utf-8', 'replace')


def parse_files(text: str) -> tuple[dict, list]:
    files, unreadable, cur, buf = {}, [], None, []
    for line in text.splitlines():
        if line.startswith('@@file\t'):
            cur, buf = line[7:], []
        elif line == '@@eof' and cur:
            files[cur] = '\n'.join(buf)
            cur = None
        elif line.startswith('@@unreadable\t'):
            unreadable.append(line[13:])
        elif cur is not None:
            buf.append(line)
    return files, unreadable


def survey(db, conn: Conn, t, host_id: int, scan_id: int) -> dict:
    parsed = parse_engines(_stream(t, ENGINE))
    # Deduplicate by engine name (keeping first) while preserving probe order
    engines: list[dict] = []
    seen_eng: set[str] = set()
    for item in parsed:
        eng = item.get('engine')
        if eng and eng not in seen_eng:
            seen_eng.add(eng)
            engines.append(item)
    all_containers = [c for e in engines for c in e['containers']]
    labels = [p for c in all_containers for p in (c['labels'].get('com.docker.compose.project.config_files') or '').split(',')]
    extra = [to_host_path(p.strip(), all_containers) for p in labels if p.strip()]
    paths = compose_candidates(conn, host_id, extra)
    compose = []
    if paths:
        files, unreadable = parse_files(_stream(t, READ, paths))
        compose = [_compose_or_error(p, text) for p, text in files.items()]
        compose += [{'path': p, 'dir': posixpath.dirname(p), 'error': 'not readable by the scan user'} for p in unreadable]
    if not engines and not compose:
        conn.execute('DELETE FROM docker_hosts WHERE host_id = :h', {'h': host_id})
        return {'engine': None}
    now = int(time.time())
    with conn.tx():
        conn.execute('DELETE FROM docker_hosts WHERE host_id = :h', {'h': host_id})
        if engines:
            # Keep compose_json on one row (Docker's when both engines are present, otherwise the first engine)
            # so un-deployed stacks on disk are not shown twice.
            compose_owner = 'docker' if 'docker' in seen_eng else engines[0]['engine']
            for e in engines:
                conn.execute("""INSERT INTO docker_hosts (host_id, engine, access, root_dir, containers_json, volumes_json,
                                    compose_json, networks_json, settings_json, scan_id, updated_at)
                                VALUES (:h, :e, :a, :r, :c, :v, :cf, :nw, :st, :s, :t)""",
                             {'h': host_id, 'e': e['engine'], 'a': e['access'], 'r': e['root_dir'],
                              'c': json.dumps(e['containers']), 'v': json.dumps(e['volumes']),
                              'cf': json.dumps(compose if e['engine'] == compose_owner else []),
                              'nw': json.dumps(e['networks']), 'st': json.dumps(e['settings']),
                              's': scan_id, 't': now})
        else:
            no_acc = parsed[0].get('access') if parsed else None
            conn.execute("""INSERT INTO docker_hosts (host_id, engine, access, root_dir, containers_json, volumes_json,
                                compose_json, networks_json, settings_json, scan_id, updated_at)
                            VALUES (:h, '', :a, NULL, '[]', '[]', :cf, '[]', NULL, :s, :t)""",
                         {'h': host_id, 'a': no_acc, 'cf': json.dumps(compose), 's': scan_id, 't': now})
    first = next((e for e in engines if e['engine'] == 'docker'), engines[0]) if engines else {'engine': None, 'access': parsed[0].get('access') if parsed else None}
    return {'engine': first['engine'], 'engines': [e['engine'] for e in engines], 'access': first['access'],
            'containers': len(all_containers),
            'running': sum(1 for c in all_containers if c['state'] == 'running'),
            'volumes': sum(len(e['volumes']) for e in engines), 'compose': len(compose)}


# ── what the UI and the other modules ask ───────────────────────────────
_manager = panels.of_folder


def host_view(row) -> dict:
    if len(row) == 10:
        hostname, engine, access, root, cj, vj, fj, updated, sj, nj = row
    else:
        hostname, engine, access, root, cj, vj, fj, updated, sj = row
        nj = '[]'
    engine = engine or None
    containers, volumes, compose = json.loads(cj), json.loads(vj), json.loads(fj)
    networks = json.loads(nj) if nj else []
    stacks: dict[str, dict] = {}
    for f in compose:
        if f.get('error') and not f.get('project'):     # unreadable or broken: still a stack folder, keyed by it
            stacks.setdefault(f['dir'], {'project': re.sub(r'[^a-z0-9_-]', '', posixpath.basename(f['dir']).lower()),
                                         'dir': f['dir'], 'files': [f['path']], 'containers': [], 'services': [],
                                         'error': f['error']})
            continue
        key = f['dir']
        s = stacks.setdefault(key, {'project': f['project'], 'dir': f['dir'], 'files': [], 'containers': [], 'services': []})
        s['files'].append(f['path'])
        s['services'] = f['services']
        s['named_volumes'] = f.get('volumes') or {}
    used_vols = set()
    for c in containers:
        for m in c['mounts']:
            if m.get('type') == 'volume' and m.get('name'):
                used_vols.add(m['name'])
        proj = c['labels'].get('com.docker.compose.project')
        if not proj:
            stacks.setdefault('standalone', {'project': None, 'dir': None, 'files': [], 'containers': [], 'services': []})['containers'].append(c)
            continue
        wd = c['labels'].get('com.docker.compose.project.working_dir') or ''
        host_dir = to_host_path(wd, containers) if wd else ''
        # the folder the containers were deployed from wins; a project name only decides when no folder was recorded
        same_name = [k for k, s in stacks.items() if s['project'] == proj and k != 'standalone']
        key = host_dir if host_dir in stacks else (same_name[0] if not host_dir and len(same_name) == 1 else None)
        if key is None:
            key = host_dir or 'project:' + proj
            stacks[key] = {'project': proj, 'dir': host_dir or None, 'files': [], 'containers': [], 'services': [],
                           'recorded_dir': wd if wd != host_dir else None}
        stacks[key]['containers'].append(c)
    out = []
    for key, s in stacks.items():
        run = sum(1 for c in s['containers'] if c['state'] == 'running')
        if s['containers'] and s.get('error'):
            s['note'], s['error'] = s.pop('error'), None   # deployed: the containers say what we need
        s['state'] = ('standalone' if key == 'standalone' else 'unreadable' if s.get('error')
                      else 'stored' if not s['containers'] else 'running' if run == len(s['containers'])
                      else 'partly running' if run else 'stopped')
        s['running'], s['manager'] = run, _manager(f"{s.get('recorded_dir') or ''} {s['dir'] or ''}")
        s['socket'] = any(m.get('source') in ('/var/run/docker.sock', '/run/docker.sock', '/run/podman/podman.sock')
                          for c in s['containers'] for m in c['mounts'])
        out.append(s)
    order = {'running': 0, 'partly running': 1, 'stopped': 2, 'stored': 3, 'unreadable': 4, 'standalone': 5}
    out.sort(key=lambda s: (order[s['state']], (s['project'] or '').lower()))
    unused = [v for v in volumes if v['name'] not in used_vols]
    return {'host': hostname, 'engine': engine, 'access': access, 'root_dir': root, 'updated_at': updated,
            'engine_settings': {**(json.loads(sj) if sj else {}), 'root_dir': root} if engine else None,
            'stacks': out, 'volumes': volumes, 'unused_volumes': unused, 'networks': networks,
            'containers': len(containers),
            'running': sum(1 for c in containers if c['state'] == 'running')}


def listing(conn: Conn, host: str | None = None) -> list[dict]:
    rows = conn.all(f"""SELECT h.hostname, d.engine, d.access, d.root_dir, d.containers_json, d.volumes_json, d.compose_json,
                               d.updated_at, d.settings_json, d.networks_json FROM docker_hosts d JOIN hosts h ON h.host_id = d.host_id
                        {'WHERE h.hostname = :h OR h.ip_address = :h' if host else ''}
                        ORDER BY h.hostname, CASE d.engine WHEN 'docker' THEN 0 WHEN 'podman' THEN 1 ELSE 2 END, d.engine""", {'h': host})
    return [host_view(r) for r in rows]


_under = is_under


def usage(conn: Conn, host: str | None = None) -> list[dict]:
    """Every folder a container reads or writes on its host: bind sources and volume data folders."""
    out = []
    for h in listing(conn, host):
        vols = {v['name']: v for v in h['volumes']}
        for s in h['stacks']:
            for c in s['containers']:
                for m in c['mounts']:
                    src = m.get('source') or (vols.get(m.get('name') or '') or {}).get('mountpoint')
                    if not src or not src.startswith('/'):
                        continue
                    out.append({'host': h['host'], 'path': src.rstrip('/') or '/', 'container': c['name'], 'state': c['state'],
                                'stack': s['project'], 'type': m.get('type'), 'volume': m.get('name'), 'dest': m.get('dest'),
                                'rw': m.get('rw')})
    return out


def users_of(conn: Conn, host: str, path: str) -> list[dict]:
    """Containers using path: anything mounted at, inside or above it."""
    path = path.rstrip('/') or '/'
    return [u for u in usage(conn, host) if _under(u['path'], path) or (_under(path, u['path']) and u['path'] != '/')]
