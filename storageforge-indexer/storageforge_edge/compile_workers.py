"""Workers on the exits (the SF Edge design, "Workers on the exits"): pure functions, no database, no files. The controller checks a
worker's definition here and compiles nginx's part (the resource's location and http/_workers.conf, with @...@ where the exit's own
addresses go); the exit checks the definition again against the signed bundle and makes each attachment's workerd configuration and
generated modules here, with its own addresses filled in.

**A definition** (one version of a worker):

    {'main': 'index.js', 'compatibility_date': 'YYYY-MM-DD', 'compatibility_flags': [...],
     'modules': [{'name', 'type': esm | wasm | json | text, 'content'}],    wasm content is base64
     'vars': {NAME: text},                 plain text bindings: not secrets, they are in plans and bundles
     'outbound': ['host', 'host:port'],    the only hosts its fetch() reaches, over HTTPS, through the exit's nginx
     'durable_objects': [{'binding', 'class'}]}

**An attachment** (one resource on one exit, as workers.json in the exit's bundle has it): the definition's modules by SHA-256, the
resource, its index on this exit (which picks its ports), fail open or closed, the time limit, the memory limit, and where its
Durable Objects live (home, or the home's edge network address to forward to).

**One workerd process per attachment**, in the worker container (docker/edge-worker/run.sh starts them):

    main      the entry module (ours) in front of the worker's main module: the time limit; an uncaught exception or the time limit
              answered with X-Accel-Redirect to FAILED_LOCATION (nginx's fail open or closed: never sent out), and any X-Accel-*
              header the worker's own answer has taken away; our bindings taken out of env; and off the home exit
              each Durable Object binding replaced by one that forwards fetch() to the home
    tail      gets the console lines and exceptions of each request, cut to size, and writes them to the log folder (disk service)
    outbound  the main worker's globalOutbound: a listed host goes to the exit's nginx listener for it; anything else throws.
              With no host listed, globalOutbound is "none", a network service that allows nothing
    gateway   on the home exit only: the other exits' Durable Object calls, to the real namespace
    health    what the supervisor asks, on 127.0.0.1 inside the container

Ports, from the attachment's index i on this exit (at most MAX_ATTACH): on the worker's address WORKER_PORT + i (the worker),
GATEWAY_PORT + i (the gateway); on 127.0.0.1 in the worker container HEALTH_PORT + i; on the exit's workers address ORIGIN_PORT + i
(the resource's targets), DOFWD_PORT + i (forwarded Durable Object calls, off the home), and EGRESS_PORT + k for the k-th
outbound host of the exit; on the exit's edge network address DO_PORT, where the other exits' forwarded calls come in.
"""
from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import ipaddress
import json
import re

from . import compile_nginx as cn

MAX_WORKER_BYTES = 1024 * 1024          # every module of one version together, decoded
MAX_MODULES = 32
MAX_VARS = 32
MAX_VAR_BYTES = 4096
MAX_OUTBOUND = 16
MAX_DO = 8
MAX_FLAGS = 16
MAX_ATTACH = 200                         # attachments on one exit: each takes ports from the ranges below
MAX_EGRESS = 400                         # outbound hosts on one exit, over every attachment
TYPES = ('esm', 'wasm', 'json', 'text')
FAILS = ('closed', 'open')
TIMEOUT_MS = (100, 30000, 5000)          # least, most, default
MEMORY_MB = (32, 512, 128)
WORKER_PORT, GATEWAY_PORT, HEALTH_PORT = 20100, 20400, 20700
ORIGIN_PORT, DOFWD_PORT, EGRESS_PORT = 21100, 21400, 21700
DO_PORT = 8482                           # on the exit's edge network address: the other exits' Durable Object calls
FAILED_LOCATION = '@sfe_worker_failed'   # where the entry module sends a failed request (X-Accel-Redirect), in each server
DEFAULT_WORKER_ADDR, DEFAULT_EXIT_ADDR = '10.255.255.251', '10.255.255.250'
COMPAT_LEAST = '2023-01-01'
UID = 10007

NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,39}')
MODULE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}')
BINDING = re.compile(r'[A-Z][A-Z0-9_]{0,39}')
CLASS = re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,63}')
FLAG = re.compile(r'[a-z][a-z0-9_]{0,63}')
HOST = re.compile(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]')
HEX64 = re.compile(r'[0-9a-f]{64}')
WORKER_IDENTITY = ('Remote-User', 'Remote-Groups')   # all a worker is told of who signed in; never a name, an email, a token
RESERVED = ('ORIGIN',)                   # bindings the worker gets from us; ours that start __SFE_ never reach it
SUFFIX = {'esm': '.js', 'wasm': '.wasm', 'json': '.json', 'text': '.txt'}


class WorkerError(ValueError):
    """A definition or an attachment that is refused. The text says why."""


# ── a definition ─────────────────────────────────────────────────────
def decoded(module: dict) -> bytes:
    """A module's bytes: wasm from its base64, the others as UTF-8."""
    if module['type'] == 'wasm':
        try:
            return base64.b64decode(module['content'], validate=True)
        except (binascii.Error, ValueError):
            raise WorkerError(f'{module["name"]}: a wasm module is base64') from None
    return module['content'].encode('utf-8')


def module_sha256(module: dict) -> str:
    return hashlib.sha256(decoded(module)).hexdigest()


def _host_port(text) -> tuple[str, int]:
    if not isinstance(text, str):
        raise WorkerError('an outbound host is a name, or name:port')
    host, _, port = text.strip().lower().partition(':')
    if not HOST.fullmatch(host):
        raise WorkerError(f'{text[:80]!r} is not a host name (an address is not allowed: name the host, its certificate is checked)')
    if host.endswith('.' + cn.PRIVATE_SUFFIX) or host == cn.PRIVATE_SUFFIX or host.endswith('.internal') or host.endswith('.local'):
        raise WorkerError(f'{host}: an outbound host is on the internet, not an internal name')
    p = 443
    if port:
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise WorkerError(f'{text[:80]!r}: the port is 1 to 65535')
        p = int(port)
    return host, p


def check_definition(d) -> dict:
    """The definition as it is stored and shipped, every value checked; WorkerError says what is wrong."""
    if not isinstance(d, dict):
        raise WorkerError('a worker is an object with main, modules and compatibility_date')
    extra = set(d) - {'main', 'modules', 'compatibility_date', 'compatibility_flags', 'vars', 'outbound', 'durable_objects'}
    if extra:
        raise WorkerError(f'a worker has no {", ".join(sorted(extra))}')
    mods = d.get('modules')
    if not isinstance(mods, list) or not 1 <= len(mods) <= MAX_MODULES:
        raise WorkerError(f'a worker has 1 to {MAX_MODULES} modules')
    out_mods, names, total = [], set(), 0
    for m in mods:
        if not isinstance(m, dict) or set(m) != {'name', 'type', 'content'}:
            raise WorkerError('a module has exactly name, type and content')
        if not isinstance(m['name'], str) or not MODULE.fullmatch(m['name']) or m['name'].startswith('sfe-') or '..' in m['name']:
            raise WorkerError(f'{str(m.get("name"))[:80]!r} is not a module name (letters, digits, _ . -; not sfe-…)')
        if m['name'] in names:
            raise WorkerError(f'{m["name"]}: two modules have that name')
        names.add(m['name'])
        if m['type'] not in TYPES:
            raise WorkerError(f'{m["name"]}: the type is one of {", ".join(TYPES)}')
        if not isinstance(m['content'], str):
            raise WorkerError(f'{m["name"]}: the content is text (wasm as base64)')
        if '\x00' in m['content'] and m['type'] != 'wasm':
            raise WorkerError(f'{m["name"]}: text with a NUL in it')
        data = decoded(m)
        total += len(data)
        if m['type'] == 'json':
            try:
                json.loads(m['content'])
            except ValueError:
                raise WorkerError(f'{m["name"]}: not JSON') from None
        if m['type'] == 'wasm' and not data.startswith(b'\x00asm'):
            raise WorkerError(f'{m["name"]}: not a WebAssembly module (no \\0asm header)')
        out_mods.append({'name': m['name'], 'type': m['type'], 'content': m['content']})
    if total > MAX_WORKER_BYTES:
        raise WorkerError(f'a worker is at most {MAX_WORKER_BYTES // 1024} KiB of modules ({total // 1024} KiB here)')
    main = d.get('main')
    if main not in names or next(m for m in out_mods if m['name'] == main)['type'] != 'esm':
        raise WorkerError('main names one of its esm modules')
    date = d.get('compatibility_date')
    try:
        day = dt.date.fromisoformat(date) if isinstance(date, str) and len(date) == 10 else None
    except ValueError:
        day = None
    if day is None or date < COMPAT_LEAST:
        raise WorkerError(f'the compatibility date is a day, YYYY-MM-DD, {COMPAT_LEAST} or later')
    flags = d.get('compatibility_flags') or []
    if not isinstance(flags, list) or len(flags) > MAX_FLAGS or not all(isinstance(f, str) and FLAG.fullmatch(f) for f in flags):
        raise WorkerError(f'compatibility flags: at most {MAX_FLAGS}, each lower case letters, digits and _')
    vars_ = d.get('vars') or {}
    if not isinstance(vars_, dict) or len(vars_) > MAX_VARS:
        raise WorkerError(f'at most {MAX_VARS} vars')
    for k, v in vars_.items():
        if not BINDING.fullmatch(k) or k in RESERVED or k.startswith('__SFE'):
            raise WorkerError(f'{k[:40]!r} is not a var name (upper case letters, digits and _; not ORIGIN)')
        if not isinstance(v, str) or len(v.encode('utf-8')) > MAX_VAR_BYTES or '\x00' in v:
            raise WorkerError(f'{k}: a var is text of at most {MAX_VAR_BYTES} bytes')
    outbound = []
    for h in d.get('outbound') or []:
        host, port = _host_port(h)
        text = host if port == 443 else f'{host}:{port}'
        if text not in outbound:
            outbound.append(text)
    if len(outbound) > MAX_OUTBOUND:
        raise WorkerError(f'at most {MAX_OUTBOUND} outbound hosts')
    dos, seen = [], set()
    for o in d.get('durable_objects') or []:
        if not isinstance(o, dict) or set(o) != {'binding', 'class'}:
            raise WorkerError('a Durable Object is {binding, class}')
        if not isinstance(o['binding'], str) or not BINDING.fullmatch(o['binding']) or o['binding'] in RESERVED \
                or o['binding'].startswith('__SFE') or o['binding'] in vars_:
            raise WorkerError(f'{str(o["binding"])[:40]!r} is not a binding name, or is used twice')
        if not isinstance(o['class'], str) or not CLASS.fullmatch(o['class']):
            raise WorkerError(f'{str(o["class"])[:64]!r} is not a class name')
        if o['binding'] in seen or o['class'] in {x['class'] for x in dos}:
            raise WorkerError(f'{o["binding"]}: a binding or a class twice')
        seen.add(o['binding'])
        dos.append({'binding': o['binding'], 'class': o['class']})
    if len(dos) > MAX_DO:
        raise WorkerError(f'at most {MAX_DO} Durable Objects')
    return {'main': main, 'compatibility_date': date, 'compatibility_flags': list(flags), 'modules': out_mods,
            'vars': dict(sorted(vars_.items())), 'outbound': outbound, 'durable_objects': dos}


def canonical(d: dict) -> bytes:
    return json.dumps(d, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def version_sha256(d: dict) -> str:
    """A version's SHA-256: over the canonical JSON of its checked definition, so the same code and settings have the same hash."""
    return hashlib.sha256(canonical(check_definition(d))).hexdigest()


def outbound_of(d: dict) -> list[tuple[str, int]]:
    return [_host_port(h) for h in d.get('outbound') or []]


def check_attachment(a) -> dict:
    """fail, timeout_ms and memory_mb as an attachment keeps them."""
    if not isinstance(a, dict):
        raise WorkerError('an attachment is an object')
    fail = a.get('fail') or 'closed'
    if fail not in FAILS:
        raise WorkerError('fail is closed (a plain error page) or open (straight to the targets)')
    t = a.get('timeout_ms', TIMEOUT_MS[2])
    if type(t) is not int or not TIMEOUT_MS[0] <= t <= TIMEOUT_MS[1]:
        raise WorkerError(f'the time limit is {TIMEOUT_MS[0]} to {TIMEOUT_MS[1]} ms')
    mem = a.get('memory_mb', MEMORY_MB[2])
    if type(mem) is not int or not MEMORY_MB[0] <= mem <= MEMORY_MB[1]:
        raise WorkerError(f'the memory limit is {MEMORY_MB[0]} to {MEMORY_MB[1]} MiB')
    return {'fail': fail, 'timeout_ms': t, 'memory_mb': mem}


def attachment(resource: str, index: int, worker: str, version: int, d: dict, fail: str = 'closed', timeout_ms: int = TIMEOUT_MS[2],
               memory_mb: int = MEMORY_MB[2], do: dict | None = None, egress_first: int = 0) -> dict:
    """One attachment as workers.json has it: the definition's settings, its modules by SHA-256 (their code is beside it in the
    bundle), its outbound hosts and the first of this exit's outbound ports they take, its limits and its Durable Objects' home."""
    d = check_definition(d)
    return {'resource': resource, 'index': index, 'worker': worker, 'version': int(version), 'sha256': version_sha256(d),
            'main': d['main'], 'compatibility_date': d['compatibility_date'], 'compatibility_flags': d['compatibility_flags'],
            'vars': d['vars'], 'outbound': d['outbound'], 'durable_objects': d['durable_objects'],
            'modules': [{'name': m['name'], 'type': m['type'], 'sha256': module_sha256(m)} for m in d['modules']],
            'outbound_hosts': [[h, p] for h, p in outbound_of(d)], 'egress_first': egress_first,
            **check_attachment({'fail': fail, 'timeout_ms': timeout_ms, 'memory_mb': memory_mb}),
            'do': (do or {}) if d['durable_objects'] else {}}


# ── nginx: the resource's location, and the exit's listeners ────────
def location_lines(att: dict, identity: str) -> tuple[list[str], list[str]]:
    """(the first lines of the resource's location, the lines that replace its proxy_pass) for a resource with a worker: the worker
    on the workers network, with the time limit. When it fails (nginx cannot reach it in time: 502, 504; or the entry module says
    so, for an uncaught exception or the time limit, with X-Accel-Redirect to FAILED_LOCATION) the request goes to that named
    location: a 503 with the plain page (fail closed) or the resource's targets (fail open, failed_location). The error_page comes
    first in the location so it is found before the plain pages' one for the same codes; the worker's own answers pass through
    as they are (no proxy_intercept_errors). identity: on or off, as the resource's targets get it; on, the worker gets the user
    and groups only (WORKER_IDENTITY), and so do the targets behind it."""
    a = check_attachment(att)
    i = _index(att)
    secs = max(1, -(-a['timeout_ms'] // 1000))
    first = [f'        error_page 502 504 = {FAILED_LOCATION};   # the worker not reached, or not in time: fail {a["fail"]}']
    lines = [f'        # a worker ({att["worker"]}) answers here: everything above has let the request through',
             f'        proxy_pass http://@WORKER@:{WORKER_PORT + i};',
             '        proxy_http_version 1.1;',
             '        proxy_set_header Host $host;',
             '        proxy_set_header Upgrade $http_upgrade;',
             '        proxy_set_header Connection $sfe_connection;',
             '        proxy_set_header X-Forwarded-For $remote_addr;',
             '        proxy_set_header X-Forwarded-Proto $scheme;',
             '        proxy_set_header X-Forwarded-Host $host;',
             '        proxy_set_header X-Real-IP $remote_addr;',
             *_identity_lines(identity == 'on'),
             '        proxy_request_buffering on;',
             '        proxy_connect_timeout 2s;',
             f'        proxy_send_timeout {secs + 1}s;',
             f'        proxy_read_timeout {secs + 1}s;',
             '        proxy_next_upstream off;']
    return first, lines


def _identity_lines(on: bool) -> list[str]:
    """The identity headers to the worker: the signed-in user and groups (WORKER_IDENTITY), from the sign-in's answer, when the
    resource forwards the identity; every other identity header empty, so what a visitor sent is never copied."""
    return [f'        proxy_set_header {h} ' + (f'$sfe_{h.split("-")[1].lower()};' if on and h in WORKER_IDENTITY else '"";')
            for h in cn.IDENTITY]


def failed_location(att: dict, direct: list[str]) -> list[str]:
    """FAILED_LOCATION in each server of a resource with a worker. Fail closed: 503, whose page the server's error pages give.
    Fail open: the resource's own proxy lines (direct, without its rate limit, which the request has passed once), the WAF on again
    (a named location starts the module's work anew; the request passed it once, so it passes again)."""
    a = check_attachment(att)
    if a['fail'] == 'closed':
        return [f'    location {FAILED_LOCATION} {{', '        return 503;', '    }']
    return [f'    location {FAILED_LOCATION} {{', *[x for x in direct if 'limit_req ' not in x], '    }']


def _index(att: dict) -> int:
    i = att.get('index')
    if type(i) is not int or not 0 <= i < MAX_ATTACH:
        raise WorkerError(f'an attachment\'s index is 0 to {MAX_ATTACH - 1}')
    return i


def _guard_lines() -> list[str]:
    return ['        if ($sfe__worker = 0) { return 444; }']


def workers_conf(atts: list[dict], upstream_of: dict, homes: dict) -> str:
    """http/_workers.conf: on the exit's workers address, for the worker's address only, each attachment's origin listener (the
    resource's targets, through the upstream http_conf already made for it, named in upstream_of: {resource: {scheme, stem (None
    with no target), sni, identity}}; the identity headers are the ones the exit gave the worker when the resource forwards the
    identity (the user and groups: WORKER_IDENTITY), else none, whatever the worker sends),
    its outbound hosts' listeners (TLS made here by nginx, the hybrid groups first, the name and chain checked) and, off the
    home, its forwarded Durable Object calls to the home's DO_PORT. On the home, DO_PORT on the edge network address, for the
    other exits of the resource (homes: {resource: [their edge network addresses]}), to the gateway. Nothing here is reached by
    anything but the worker container, or the other exits on DO_PORT: a geo on the address, and the firewall."""
    out = ['# workers: the exit\'s side of the workers network, written by the edge controller (compile_workers.py)',
           'geo $remote_addr $sfe__worker {', '    default 0;', '    @WORKER@/32 1;', '}']
    for att in sorted(atts, key=_index):
        i = _index(att)
        res = att['resource']
        up = upstream_of[res]
        scheme, stem, sni = up['scheme'], up['stem'], up['sni']
        base = ['    set $sfe_resource ' + res + ';', '    set $sfe_verdict worker;', '    set $sfe_rule "";', '    set $sfe_rkey "";',
                '    set $sfe_user "";']
        out += [f'# {res}: the worker\'s env.ORIGIN', 'server {', f'    listen @WORKER_EXIT@:{ORIGIN_PORT + i};', '    server_name _;', *base,
                '    access_log off;               # the visitor\'s request is logged once, where it came in',
                '    location / {', *_guard_lines(),
                # what the exit told the worker about the visitor, as the worker passes it on (proxy.conf's, from the worker's side)
                '        proxy_http_version 1.1;', '        proxy_set_header Host $host;', '        proxy_set_header Upgrade $http_upgrade;',
                '        proxy_set_header Connection $sfe_connection;', '        proxy_set_header X-Forwarded-For $http_x_forwarded_for;',
                '        proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;', '        proxy_set_header X-Forwarded-Host $http_x_forwarded_host;',
                '        proxy_set_header X-Real-IP $http_x_real_ip;', '        proxy_connect_timeout 5s;', '        proxy_read_timeout 300s;',
                '        proxy_next_upstream error timeout;',
                # identity on: what the worker passes on of the identity the exit gave it; off: none, whatever the worker sends
                *((f'        proxy_set_header {h} ' + (f'$http_{h.lower().replace("-", "_")};' if h in WORKER_IDENTITY else '"";')
                   for h in cn.IDENTITY) if up.get('identity') else ['        include @CONF@/common/identity-off.conf;'])]
        if stem:
            out.append(f'        proxy_pass {scheme}://{stem};')
            if scheme == 'https':
                out += ['        proxy_ssl_server_name on;', f'        proxy_ssl_name {sni};', '        proxy_ssl_protocols TLSv1.2 TLSv1.3;',
                        f'        proxy_ssl_conf_command Groups {cn.GROUPS.replace("/", ":")};']
        else:
            out.append('        return 503;   # no target yet')
        out += ['    }', '}']
        k = att.get('egress_first', 0)
        for host, port in att.get('outbound_hosts') or []:
            if type(k) is not int or not 0 <= k < MAX_EGRESS:
                raise WorkerError(f'at most {MAX_EGRESS} outbound hosts on one exit')
            h, p = _host_port(f'{host}:{port}')
            out += [f'# {res}: outbound to {h}:{p}, the TLS made here', 'server {', f'    listen @WORKER_EXIT@:{EGRESS_PORT + k};',
                    '    server_name _;', *base[:1], '    set $sfe_verdict outbound;', *base[2:],
                    '    location / {', *_guard_lines(), '        resolver @RESOLVER@ valid=30s;', '        resolver_timeout 5s;',
                    f'        set $sfe__egress_{k} {h};',
                    f'        proxy_pass https://$sfe__egress_{k}:{p};',
                    '        proxy_http_version 1.1;', f'        proxy_set_header Host {h if p == 443 else f"{h}:{p}"};',
                    '        proxy_set_header Connection "";', '        proxy_ssl_server_name on;', f'        proxy_ssl_name {h};',
                    '        proxy_ssl_verify on;', '        proxy_ssl_verify_depth 4;', '        proxy_ssl_trusted_certificate @CABUNDLE@;',
                    '        proxy_ssl_protocols TLSv1.2 TLSv1.3;', f'        proxy_ssl_conf_command Groups {cn.GROUPS.replace("/", ":")};',
                    '        proxy_connect_timeout 5s;', '        proxy_read_timeout 30s;', '    }', '}']
            k += 1
        do = att.get('do') or {}
        if att.get('durable_objects') and not do.get('home') and do.get('home_address'):
            ha = str(ipaddress.ip_address(do['home_address']))
            out += [f'# {res}: Durable Object calls, forwarded to the home exit over the edge network', 'server {',
                    f'    listen @WORKER_EXIT@:{DOFWD_PORT + i};', '    server_name _;', *base, '    access_log off;',
                    '    location / {', *_guard_lines(), f'        proxy_pass http://{cn._host(ha)}:{DO_PORT};', '        proxy_http_version 1.1;',
                    f'        proxy_set_header Host {res}.do;', '        proxy_set_header Connection "";', '        proxy_connect_timeout 3s;',
                    '        proxy_read_timeout 30s;', '    }', '}']
    home_lines = []
    for att in sorted(atts, key=_index):
        res = att['resource']
        froms = cn._peer_addrs(homes.get(res) or [])
        if not att.get('durable_objects') or not (att.get('do') or {}).get('home') or not froms:
            continue
        rv = 'sfe__do_' + cn.var(res)[4:]
        home_lines += [f'# {res}: Durable Object calls from its other exits ({", ".join(froms)}), to the gateway',
                       f'geo $remote_addr ${rv} {{', '    default 0;', *[f'    {a}/{128 if ":" in a else 32} 1;' for a in froms], '}',
                       'server {', f'    listen {DO_PORT};', f'    server_name {res}.do;', '    set $sfe_resource ' + res + ';',
                       '    set $sfe_verdict durable;', '    set $sfe_rule "";', '    set $sfe_rkey "";', '    set $sfe_user "";', '    access_log off;',
                       '    location / {', f'        if (${rv} = 0) {{ return 444; }}',
                       f'        proxy_pass http://@WORKER@:{GATEWAY_PORT + _index(att)};', '        proxy_http_version 1.1;',
                       '        proxy_set_header Connection "";', '        proxy_connect_timeout 3s;', '        proxy_read_timeout 30s;', '    }', '}']
    if home_lines:
        out += home_lines + ['server {', f'    listen {DO_PORT} default_server;', '    server_name _;', '    set $sfe_resource "";',
                             '    set $sfe_verdict "";', '    set $sfe_rule "";', '    set $sfe_rkey "";', '    set $sfe_user "";', '    access_log off;',
                             '    return 444;', '}']
    return '\n'.join(out) + '\n'


def egress_count(atts: list[dict]) -> int:
    return sum(len(a.get('outbound_hosts') or []) for a in atts)


# ── workerd: one process per attachment ──────────────────────────────
def _q(text: str) -> str:
    """A Cap'n Proto text literal, for the few values we write inline (names and addresses we made): anything but a safe set is
    refused rather than escaped."""
    if not re.fullmatch(r'[A-Za-z0-9_.:/\[\]@ -]{0,300}', text):
        raise WorkerError(f'{text[:60]!r} cannot be written into the configuration')
    return f'"{text}"'


def entry_js(att: dict) -> str:
    """The entry module, ours, in front of the worker's main module."""
    a = check_attachment(att)
    main = att['main']
    if not MODULE.fullmatch(main):
        raise WorkerError('main is a module name')
    dos = [o['binding'] for o in att.get('durable_objects') or []]
    home = bool((att.get('do') or {}).get('home'))
    return f'''// written by the exit: the entry in front of the worker's own main module ({main}). Not the worker's to change.
import * as worker from {json.dumps('./' + main)};
export * from {json.dumps('./' + main)};

const LIMIT_MS = {a["timeout_ms"]};
const FAILED = {json.dumps(FAILED_LOCATION)};
const FORWARDED = {json.dumps([] if home else dos)};

function remoteId(kind, value) {{
  return {{ sfeKind: kind, value, toString() {{ return kind === 'id' ? value : 'name:' + value; }},
           equals(other) {{ return !!other && other.sfeKind === kind && other.value === value; }} }};
}}

// off the home exit: the binding forwards fetch() to the home exit's gateway, by name or id; nothing else crosses exits
function remoteNamespace(home, binding) {{
  const stub = (id) => ({{
    id, name: id.sfeKind === 'name' ? id.value : undefined,
    fetch(input, init) {{
      const req = new Request(input, init);
      const headers = new Headers(req.headers);
      headers.set('x-sfe-do-binding', binding);
      headers.set('x-sfe-do-' + id.sfeKind, encodeURIComponent(id.value));
      return home.fetch(new Request(req.url, {{ method: req.method, headers, body: req.body, redirect: 'manual' }}));
    }},
  }});
  const only = (what) => () => {{ throw new Error(what + ' works on the home exit only: here only fetch() reaches it'); }};
  return {{
    idFromName: (name) => remoteId('name', String(name)),
    idFromString: (text) => remoteId('id', String(text)),
    newUniqueId: only('newUniqueId()'),
    get(id) {{ if (!id || !id.sfeKind) throw new Error('get() takes an id from this binding'); return stub(id); }},
    getByName: (name) => stub(remoteId('name', String(name))),
    jurisdiction: only('jurisdiction()'),
  }};
}}

function envFor(env) {{
  const out = {{}};
  for (const [k, v] of Object.entries(env)) if (!k.startsWith('__SFE_')) out[k] = v;
  for (const b of FORWARDED) out[b] = remoteNamespace(env.__SFE_DO_HOME, b);
  return Object.freeze(out);
}}

// nginx acts on X-Accel-* headers in an answer: only ours, to the failed location, is ever let through
function failed() {{
  return new Response(null, {{ status: 503, headers: {{ 'x-accel-redirect': FAILED }} }});
}}
function clean(resp) {{
  if (!(resp instanceof Response)) throw new Error('fetch() did not return a Response');
  const accel = [...resp.headers.keys()].filter((k) => k.toLowerCase().startsWith('x-accel-'));
  if (!accel.length || resp.status === 101) return resp;
  const out = new Response(resp.body, resp);
  for (const k of accel) out.headers.delete(k);
  return out;
}}

export default {{
  async fetch(request, env, ctx) {{
    const handler = worker.default;
    if (!handler || typeof handler.fetch !== 'function') {{
      console.error('the main module has no default export with a fetch() handler');
      return failed();
    }}
    let timer;
    try {{
      const late = new Promise((_, fail) => {{ timer = setTimeout(() => fail(new Error('over the time limit of ' + LIMIT_MS + ' ms')), LIMIT_MS); }});
      return clean(await Promise.race([handler.fetch(request, envFor(env), ctx), late]));
    }} catch (err) {{
      console.error('uncaught: ' + String((err && err.stack) || err).slice(0, 1500));
      return failed();
    }} finally {{
      clearTimeout(timer);
    }}
  }},
}};
'''


def tail_js() -> str:
    return '''// written by the exit: each request's console lines and exceptions, cut to size, to the log folder. Never a body.
const MAX_LINES = 50;
const MAX_TEXT = 2048;
const cut = (v) => { let s; try { s = typeof v === 'string' ? v : JSON.stringify(v); } catch (_) { s = String(v); } return String(s).slice(0, MAX_TEXT); };
export default {
  async tail(events, env) {
    const lines = [];
    for (const ev of events) {
      for (const l of ev.logs || []) lines.push({ t: l.timestamp, level: String(l.level).slice(0, 10), msg: cut(Array.isArray(l.message) && l.message.length === 1 ? l.message[0] : l.message) });
      for (const x of ev.exceptions || []) lines.push({ t: x.timestamp, level: 'exception', msg: cut(x.name + ': ' + x.message) });
      if (ev.outcome && ev.outcome !== 'ok') lines.push({ t: ev.eventTimestamp || Date.now(), level: 'outcome', msg: cut(ev.outcome) });
    }
    if (!lines.length) return;
    const body = lines.slice(0, MAX_LINES).map((l) => JSON.stringify(l)).join('\\n') + '\\n';
    await env.LOGS.fetch('http://logs/' + Date.now() + '-' + crypto.randomUUID() + '.jsonl', { method: 'PUT', body });
  },
};
'''


def router_js(hosts: list[tuple[str, int]]) -> str:
    table = {f'{h}:{p}': f'__SFE_OUT_{n}' for n, (h, p) in enumerate(hosts)}
    return f'''// written by the exit: the worker's fetch() to the internet. Only the hosts its definition lists, over HTTPS; the TLS is the exit's.
const HOSTS = {json.dumps(table, sort_keys=True)};
export default {{
  async fetch(request, env) {{
    const url = new URL(request.url);
    const key = url.hostname.toLowerCase() + ':' + (url.port || (url.protocol === 'https:' ? '443' : '80'));
    const binding = url.protocol === 'https:' ? HOSTS[key] : undefined;
    if (!binding) throw new Error(url.protocol + '//' + url.host + ' is not an outbound host of this worker (https only, and only the hosts it lists)');
    return env[binding].fetch(new Request('http://' + key + url.pathname + url.search, request));
  }},
}};
'''


def gateway_js(bindings: list[str]) -> str:
    return f'''// written by the exit: on the home exit, the other exits' Durable Object calls, to the real namespace
const BINDINGS = {json.dumps(bindings)};
export default {{
  async fetch(request, env) {{
    const b = request.headers.get('x-sfe-do-binding');
    if (!BINDINGS.includes(b)) return new Response('no such namespace', {{ status: 404 }});
    const ns = env[b];
    const byName = request.headers.get('x-sfe-do-name');
    const byId = request.headers.get('x-sfe-do-id');
    let id;
    try {{ id = byName !== null ? ns.idFromName(decodeURIComponent(byName)) : ns.idFromString(decodeURIComponent(byId || '')); }}
    catch (_) {{ return new Response('not an id of this namespace', {{ status: 400 }}); }}
    const headers = new Headers(request.headers);
    for (const k of [...headers.keys()]) if (k.startsWith('x-sfe-do-')) headers.delete(k);
    return ns.get(id).fetch(new Request(request.url, {{ method: request.method, headers, body: request.body, redirect: 'manual' }}));
  }},
}};
'''


def health_js() -> str:
    return "// written by the exit: the supervisor's question\nexport default { fetch() { return new Response('ok'); } };\n"


def module_file(m: dict) -> str:
    """Where a module's bytes are written beside its configuration (code/<name>): its name is checked, so it is a plain file name."""
    if not MODULE.fullmatch(m['name']):
        raise WorkerError('a module name')
    return f'code/{m["name"]}'


def capnp(att: dict, worker_addr: str, exit_addr: str, data: str = '/data') -> str:
    """One attachment's workerd configuration (config.capnp), its files beside it: sfe-*.js (ours), code/<module> (the worker's),
    vars/<NAME>.txt. Every value written inline is one we made or checked; the worker's own text is embedded from files, never
    pasted in."""
    a = check_attachment(att)
    i = _index(att)
    wa, ea = str(ipaddress.IPv4Address(worker_addr)), str(ipaddress.IPv4Address(exit_addr))
    res = att['resource']
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', res):
        raise WorkerError('a resource name')
    date = att['compatibility_date']
    if not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', date):
        raise WorkerError('a compatibility date')
    flags = [f for f in att.get('compatibility_flags') or [] if FLAG.fullmatch(f)]
    do = att.get('do') or {}
    dos = att.get('durable_objects') or []
    home = bool(do.get('home'))
    key = do.get('key') or ''
    if dos and not re.fullmatch(r'[0-9a-f]{32}', key):
        raise WorkerError('a Durable Object namespace key is 32 hex digits')
    epoch = do.get('epoch') or 0
    if type(epoch) is not int or epoch < 0:
        raise WorkerError('an epoch is a whole number')
    hosts = [tuple(h) for h in att.get('outbound_hosts') or []]
    egress0 = att.get('egress_first', 0)
    kinds = {'esm': 'esModule', 'wasm': 'wasm', 'json': 'json', 'text': 'text'}
    mods = [f'(name = "sfe-entry.js", esModule = embed "sfe-entry.js")']
    for m in att['modules']:
        mods.append(f'(name = {_q(m["name"])}, {kinds[m["type"]]} = embed {_q(module_file(m))})')
    binds = ['(name = "ORIGIN", service = "origin")']
    for k in sorted(att.get('vars') or {}):
        if not BINDING.fullmatch(k):
            raise WorkerError('a var name')
        binds.append(f'(name = {_q(k)}, text = embed {_q(f"vars/{k}.txt")})')
    if dos and home:
        binds += [f'(name = {_q(o["binding"])}, durableObjectNamespace = {_q(o["class"])})' for o in dos if CLASS.fullmatch(o['class'])]
    elif dos:
        binds.append('(name = "__SFE_DO_HOME", service = "do-home")')
    worker = [f'modules = [{", ".join(mods)}]', f'compatibilityDate = {_q(date)}',
              f'compatibilityFlags = [{", ".join(_q(f) for f in flags)}]', f'bindings = [{", ".join(binds)}]',
              f'globalOutbound = {_q("outbound" if hosts else "none")}', 'tails = ["tail"]']
    if dos and home:
        worker += ['durableObjectNamespaces = [' + ', '.join(
                       f'(className = {_q(o["class"])}, uniqueKey = {_q(key + "-" + o["class"].lower())}, enableSql = true)' for o in dos) + ']',
                   'durableObjectStorage = (localDisk = "do-disk")']
    services = [f'(name = "main", worker = ({", ".join(worker)}))',
                f'(name = "tail", worker = (modules = [(name = "sfe-tail.js", esModule = embed "sfe-tail.js")], compatibilityDate = "2024-09-23", '
                'bindings = [(name = "LOGS", service = "logs")], globalOutbound = "none"))',
                f'(name = "health", worker = (modules = [(name = "sfe-health.js", esModule = embed "sfe-health.js")], '
                'compatibilityDate = "2024-09-23", globalOutbound = "none"))',
                f'(name = "origin", external = (address = {_q(f"{ea}:{ORIGIN_PORT + i}")}, http = ()))',
                '(name = "none", network = (allow = []))',
                f'(name = "logs", disk = (path = {_q(f"{data}/logs/{res}")}, writable = true))']
    if hosts:
        services.append('(name = "outbound", worker = (modules = [(name = "sfe-router.js", esModule = embed "sfe-router.js")], '
                        'compatibilityDate = "2024-09-23", bindings = ['
                        + ', '.join(f'(name = "__SFE_OUT_{n}", service = "egress-{n}")' for n in range(len(hosts)))
                        + '], globalOutbound = "none"))')
        for n in range(len(hosts)):
            services.append(f'(name = "egress-{n}", external = (address = {_q(f"{ea}:{EGRESS_PORT + egress0 + n}")}, http = ()))')
    sockets = [f'(name = "http", address = {_q(f"{wa}:{WORKER_PORT + i}")}, http = (), service = "main")',
               f'(name = "health", address = {_q(f"127.0.0.1:{HEALTH_PORT + i}")}, http = (), service = "health")']
    if dos and home:
        services += [f'(name = "do-disk", disk = (path = {_q(f"{data}/do/{res}/{epoch}")}, writable = true))',
                     '(name = "gateway", worker = (modules = [(name = "sfe-gateway.js", esModule = embed "sfe-gateway.js")], '
                     'compatibilityDate = "2024-09-23", bindings = ['
                     + ', '.join(f'(name = {_q(o["binding"])}, durableObjectNamespace = (className = {_q(o["class"])}, serviceName = "main"))' for o in dos)
                     + '], globalOutbound = "none"))']
        sockets.append(f'(name = "gateway", address = {_q(f"{wa}:{GATEWAY_PORT + i}")}, http = (), service = "gateway")')
    elif dos:
        services.append(f'(name = "do-home", external = (address = {_q(f"{ea}:{DOFWD_PORT + i}")}, http = ()))')
    text = ['# written by the exit (compile_workers.capnp): resource ' + res + ', worker ' + str(att['worker'])
            + f', version {int(att["version"])}, fail {a["fail"]}',
            'using Workerd = import "/workerd/workerd.capnp";', '', 'const config :Workerd.Config = (', '  services = [',
            *[f'    {s},' for s in services], '  ],', '  sockets = [', *[f'    {s},' for s in sockets], '  ],',
            f'  v8Flags = ["--max-old-space-size={a["memory_mb"]}"],', ');']
    return '\n'.join(text) + '\n'


def process_files(att: dict, modules: dict[str, bytes], worker_addr: str, exit_addr: str, data: str = '/data') -> dict[str, bytes]:
    """Every file of one attachment's folder: {relative path: bytes}. modules: {name: bytes}, the worker's, checked already."""
    out = {'config.capnp': capnp(att, worker_addr, exit_addr, data).encode(), 'sfe-entry.js': entry_js(att).encode(),
           'sfe-tail.js': tail_js().encode(), 'sfe-health.js': health_js().encode(),
           'health.port': f'{HEALTH_PORT + _index(att)}\n'.encode()}
    if att.get('outbound_hosts'):
        out['sfe-router.js'] = router_js([tuple(h) for h in att['outbound_hosts']]).encode()
    if att.get('durable_objects') and (att.get('do') or {}).get('home'):
        out['sfe-gateway.js'] = gateway_js([o['binding'] for o in att['durable_objects']]).encode()
    for m in att['modules']:
        out[module_file(m)] = modules[m['name']]
    for k, v in (att.get('vars') or {}).items():
        out[f'vars/{k}.txt'] = v.encode('utf-8')
    return out
