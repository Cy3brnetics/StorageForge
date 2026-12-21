"""storageforge-edge-exit: the exit (the SF Edge design, "The exit"). It runs in its own container on an internet-facing host
(docker/edge-exit/), as a node of kind exit (node.py): it enrols once with a one-time token, pulls signed bundles, brings the edge
network up, and serves the resources the controller compiled for it (compile_nginx.py) with nginx, ModSecurity and the CRS, behind
its own nftables table. Deny by default at every layer: the firewall, the access rules' verdict, the WAF.

    run            what the container runs: the firewall locked down first (replies only), then join when it has not (the token from
                   $STORAGEFORGE_EDGE_TOKEN or the file $STORAGEFORGE_EDGE_TOKEN_FILE), nginx started (with nothing to serve until
                   the first bundle), the set in use brought back, then for ever: pull, and between pulls the exit's own upkeep
                   (CrowdSec's decisions into the firewall, certificates, the GeoIP databases, the day, the logs' 14 days)
    check DIR      a bundle's check: the configuration in DIR rendered for this exit and checked (nft -c, nginx -t) before the node
                   takes the bundle
    reload         a bundle's reload: the firewall loaded from the set in use, as one transaction, then nginx told to reload
    cert issue D | list      a certificate now (HTTP-01 through this exit), or the state of each
    route NAME     whether a resource is in the set in use, and its certificate (the edge-route step asks this)
    pull-once      fetch, verify and apply the newest bundle now, and report
    selftest       a sample set compiled and checked with this image's nginx: the image's build runs it
    status         the node, the firewall's counters, the certificates

What the bundle holds, under exit/: nginx.conf, common/, errors/, http/<resource>.conf, stream/<resource>.conf,
modsec/<resource>.conf (compiled on the controller, with @...@ where this exit's own paths go), firewall.json (from which the table
is made here, with the controller's address added when it is reached over the edge network), certs.json (the domains, the ACME
settings, and site_csrs: the sites' requests it has signed for their own keys) and authelia/access_control.yml (phase 6 hands it
to the sign-in). The exit fills the @...@ in and writes the tree to its run folder: that is what nginx reads.

Remote devices (edgedevices.py, phase 6a): with clients.json in the set, reload first brings the client interface (sfc-*) to it with
`wg syncconf` (the devices that stay keep their sessions; a revoked one is gone), then the firewall and nginx; and the run loop
keeps the devices' DNS (clientdns.py) on the client address. Each device's handshake and bytes go out with the status.
With doh.json in the set (devicedns.py), the run loop also keeps the devices' encrypted DNS (exitdoh.py) behind nginx, and its
counts go to logs/dns.json, kept for the set's keep_days rather than 14.

Certificates are acme.sh's (Wolfi packages it; certbot is not): HTTP-01 on port 80 through this exit, an ECDSA P-256 key made here,
never sent anywhere. A domain with no certificate yet gets a self-signed one of its own, so nginx starts and the check can be made;
it is replaced as soon as the authority issues one, and renewed 30 days before it ends. A standby exit tries only when the domain
points at it (the design's "ready except for the certificate").

The logs (JSON access log, ModSecurity's audit log without bodies, a CrowdSec-shaped access log and the error log) are rotated each
day and kept 14 days (owner's answer 17). The GeoIP databases are DB-IP Lite, fetched by the exit over HTTPS, no account, swapped in
only when the new file opens (owner's answer 17).
"""
from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import http.client
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

from . import clientdns, compile_nginx as cn, drops, edgedevices, edgenet, edgepath, exitdns, exitdoh, exitpin, exitworkers, keys, logship, node as edgenode, samplemmdb, seal, tokens

DEFAULT_STATE = '/var/lib/storageforge-edge-exit'
DEFAULT_ROOT = '/etc/storageforge-edge'
DEFAULT_RUN = '/run/storageforge-edge-exit'
DEFAULT_LOGS = '/var/log/storageforge-edge-exit'
LETSENCRYPT = 'https://acme-v02.api.letsencrypt.org/directory'
RENEW_DAYS = 30
RETRY_AFTER = 3600                  # seconds before a failed certificate is tried again (6 hours on a standby)
SITE_SIGN_GAP = 86400               # a site's request signed at most once a day, however often its key changes
MAX_SITE_CERTS = 32768              # bytes of sites' chains in one status; the rest go with the next ones
KEEP_DAYS = 14                      # owner's answer 17
LOGS = ('access.json', 'access.log', 'stream.json', 'error.log', 'modsec_audit.json', 'worker.json', 'dns.json')
DBIP = 'https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz'
MMDB_MARKER = b'\xab\xcd\xefMaxMind.com'
CROWDSEC_LAPI = 'http://127.0.0.1:8080'
AUDIT_PORT = 9471                   # 127.0.0.1 only: where ModSecurity posts its audit entries (AuditSink)
CROWDSEC_ANSWERED = 'crowdsec.answered'     # in run_dir: touched each time CrowdSec answered and its bans are in the firewall
CROWDSEC_EVERY = 10                         # seconds between the bouncer's polls (Loop: due('crowdsec', ...))


class ExitError(RuntimeError):
    pass


def _env(name: str, default: str) -> str:
    return os.environ.get(name) or default


def state_path(arg=None) -> Path:
    return Path(arg or _env('STORAGEFORGE_EDGE_NODE_STATE', DEFAULT_STATE))


def run_dir() -> Path:
    path = Path(_env('STORAGEFORGE_EDGE_EXIT_RUN', DEFAULT_RUN))
    if not path.is_dir():
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, 0o711)       # not the umask's 0700: nginx's workers, NSD and the sign-in pass through it
    return path


def logs_dir() -> Path:
    path = Path(_env('STORAGEFORGE_EDGE_EXIT_LOGS', DEFAULT_LOGS))
    path.mkdir(mode=0o755, parents=True, exist_ok=True)
    return path


def audit_port() -> int:
    return int(_env('STORAGEFORGE_EDGE_EXIT_AUDIT_PORT', str(AUDIT_PORT)))


def waf_ready_port() -> int:
    return int(_env('STORAGEFORGE_EDGE_EXIT_WAF_READY_PORT', str(cn.WAF_READY_PORT)))


def _tool(name: str) -> str | None:
    return shutil.which(_env(f'STORAGEFORGE_EDGE_EXIT_{name.upper().replace(".", "_")}', name))


def _call(argv: list[str], timeout: int = 120, env: dict | None = None) -> tuple[int, str]:
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, check=False,
                              env={**os.environ, **(env or {})})
    except FileNotFoundError:
        return 127, f'{argv[0]}: no such program'
    except subprocess.TimeoutExpired:
        return 124, f'{argv[0]}: still running after {timeout} s'
    return done.returncode, done.stdout.decode('utf-8', 'replace')[-2000:]


def _write(path: Path, text: str | bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f'.{path.name}.new')
    tmp.write_bytes(text if isinstance(text, bytes) else text.encode())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _nobody() -> tuple[int, int] | None:
    """The uid and gid nginx's workers run as, when this runs as root (the container); None otherwise (a test)."""
    user = _env('STORAGEFORGE_EDGE_EXIT_NGINX_USER', '')
    if not user or os.geteuid() != 0:
        return None
    import grp
    import pwd
    u, _, g = user.partition(' ')
    try:
        return pwd.getpwnam(u).pw_uid, grp.getgrnam(g or u).gr_gid
    except KeyError:
        return None


# ── the set: what a bundle brings, or the empty one before the first ─
def empty_set() -> dict[str, str]:
    """The files of an exit that serves nothing yet: the main configuration, the common pieces and the error pages, no resource."""
    from . import edgeexits
    return edgeexits.empty_files()


def read_set(folder: Path) -> dict[str, str]:
    """Every file under <folder>/exit/, by its path below exit/."""
    base = Path(folder) / 'exit'
    if not base.is_dir():
        raise ExitError(f'{folder} holds no exit configuration (exit/)')
    out = {}
    for p in sorted(base.rglob('*')):
        if p.is_file() and not p.is_symlink():
            out[str(p.relative_to(base))] = p.read_text()
    if 'nginx.conf' not in out:
        raise ExitError('the exit configuration has no nginx.conf')
    return out


def _json(files: dict, name: str, default) -> dict:
    try:
        return json.loads(files.get(name) or '') if files.get(name) else default
    except ValueError:
        raise ExitError(f'exit/{name} is not JSON') from None


def _url_addresses(url: str) -> list[tuple[str, int]]:
    parts = urllib.parse.urlsplit(url)
    if not parts.hostname:
        return []
    port = parts.port or 443
    try:
        return [(str(ipaddress.ip_address(parts.hostname)), port)]
    except ValueError:
        pass
    try:
        return sorted({(a[4][0].split('%')[0], port) for a in socket.getaddrinfo(parts.hostname, port, type=socket.SOCK_STREAM)})
    except OSError:
        return []


def controller_urls(state: Path) -> list[str]:
    """Where this exit calls its controller now: its controller_url, and the URL it enrolled at while it still falls back to it."""
    try:
        st = json.loads(keys.read_private(state / 'node.json', 1024 * 1024))
        return [u for u in (st.get('controller_url'), st.get('fallback_url')) if u]
    except (OSError, ValueError, keys.EdgeSignError):
        url = os.environ.get('STORAGEFORGE_EDGE_URL', '')
        return [url] if url else []


def controller_addresses(state: Path) -> list[tuple[str, int]]:
    return sorted({a for url in controller_urls(state) for a in _url_addresses(url)})


def firewall(files: dict, state: Path) -> str:
    """The exit's table from firewall.json and where this exit calls its controller. With the controller on the edge network
    (firewall.json's controller_net), its API is let out on the edge interface to that address, and when nothing else is used to reach
    it any more (no URL, no fallback), its port is dropped on every other interface; the sites this exit relays reach it through.
    With the controller's page served to remote devices (controller_page), the page's port at that address is let out on the edge
    interface too."""
    cfg = _json(files, 'firewall.json', {})
    g = cfg.get('gate')
    net = cfg.get('controller_net')
    net = (str(net[0]), int(net[1])) if isinstance(net, list) and len(net) == 2 else None
    page = cfg.get('controller_page')
    page = (str(page[0]), int(page[1])) if isinstance(page, list) and len(page) == 2 else None
    other = [a for a in controller_addresses(state) if a != net]
    try:
        dns = exitdns.firewall_part(exitdns.parse(files.get(exitdns.FILE)))
    except exitdns.DnsConfError:
        dns = None
    w, e = exitworkers.addresses()
    cfg = {**cfg, 'gate': (g[0], g[1]) if g is not None else None, 'controller': ([net] if net else []) + ([page] if page else []) + other,
           'controller_net': net, 'api_only': net[1] if net and not other else None, 'dns': dns,
           'workers': {'worker': w, 'exit': e} if cfg.get('workers') else None, 'relay_udp': relay_udp(files, state)[0]}
    return cn.nft_ruleset(cfg)


def relay_udp(files: dict, state: Path) -> tuple[list[dict], str | None]:
    """(this exit's forwards as a relay of the edge network's paths, why the file is not taken): relay-udp.json, taken only when the
    controller key this exit pinned signed it, with both halves (edgepath.verify_doc). One that does not verify forwards nothing; one
    past its expiry keeps forwarding (the controller may be away), and says stale."""
    text = files.get(os.path.basename(edgepath.RELAY_FILE['exit']))
    if not text:
        return [], None
    me = _node_name(state)
    try:
        doc = edgepath.verify_doc(text, edgepath.controller_public(state), me or '', 'relay-udp')
    except edgepath.PathsError as exc:
        return [], str(exc)
    n = relay_published()
    last = edgepath.ringpath.RELAY_PORTS['sfedge'][0] + n - 1
    took = [x for x in doc['allocations'] if x['port'] <= last]
    if len(took) < len(doc['allocations']):
        return took, (f'{len(doc["allocations"]) - len(took)} forwards on ports this exit does not publish '
                      f'({"none" if not n else f"41000-{last}"}, STORAGEFORGE_EDGE_RELAY_PORTS) are left out')
    return took, 'stale: no new forwards from the controller since it expired' if doc['stale'] else None


def relay_published() -> int:
    """How many relay ports, from 41000 on, the exit's compose file publishes (STORAGEFORGE_EDGE_RELAY_PORTS, which it sets with
    them): 0 to 1000, 0 when unset or not a number. The controller gives an exit relay ports only among these."""
    try:
        n = int(os.environ.get('STORAGEFORGE_EDGE_RELAY_PORTS') or 0)
    except ValueError:
        return 0
    return n if 0 <= n <= edgepath.MAX_PUBLISHED else 0


def _node_name(state: Path) -> str | None:
    try:
        return json.loads(keys.read_private(Path(state) / 'node.json', 1024 * 1024)).get('name')
    except (OSError, ValueError, keys.EdgeSignError, AttributeError):
        return None


def certs_dir(state: Path) -> Path:
    return state / 'certs'


def ensure_placeholders(files: dict, state: Path) -> list[str]:
    """A self-signed certificate for each domain that has none yet, so nginx can start and the authority can reach port 80."""
    from . import tls
    made = []
    for d in _json(files, 'certs.json', {}).get('domains') or []:
        domain = cn._domain(d['domain'])
        folder = certs_dir(state) / domain
        if d.get('csr'):
            continue          # a site's name, signed here for the site's own key (issue_csr): nothing of it is served here
        if d.get('dns_ca'):
            # the devices' encrypted DNS with no public authority: the exit's own, name-constrained to that name (exitdoh.py)
            if exitdoh.ensure_cert(certs_dir(state), domain):
                made.append(domain)
            continue
        if not (folder / 'fullchain.pem').exists() or not (folder / 'key.pem').exists():
            names = [n for n in d.get('names') or [] if isinstance(n, str) and cn._domain(n.removeprefix('*.'))] or [domain]
            tls.make_self_signed(folder, names, cert_name='fullchain.pem', key_name='key.pem')
            _write(folder / 'placeholder', 'self-signed until the authority issues one\n', 0o600)
            made.append(domain)
    return made


def geoip_files(state: Path) -> tuple[str | None, str | None]:
    g = state / 'geoip'
    return (str(g / 'country.mmdb') if (g / 'country.mmdb').is_file() else None,
            str(g / 'asn.mmdb') if (g / 'asn.mmdb').is_file() else None)


def detect_ended(text: str, now: float) -> str:
    """A resource's WAF file with block put back when its detect window has ended: the controller's next plan would do it, but the
    exit does not wait for one (the design: detect is for at most 14 days, then block)."""
    m = re.search(r'^# detect-until ([0-9]{1,12})\b', text, re.M)
    if m and now >= int(m[1]):
        return text.replace('SecRuleEngine DetectionOnly', 'SecRuleEngine On')
    return text


def resolver() -> str:
    """The address nginx asks names of (the outbound hosts of workers): the first nameserver of /etc/resolv.conf."""
    try:
        for line in Path(_env('STORAGEFORGE_EDGE_EXIT_RESOLV', '/etc/resolv.conf')).read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == 'nameserver':
                a = ipaddress.ip_address(parts[1].split('%')[0])
                return f'[{a}]' if a.version == 6 else str(a)
    except (OSError, ValueError):
        pass
    return '127.0.0.11'


def render(files: dict[str, str], out: Path, state: Path, today: dt.date | None = None, conf_path: Path | None = None) -> Path:
    """The set written to out with this exit's paths filled in, plus what the exit writes itself (GeoIP, the day). conf_path is
    where it will be read from (out, unless it is moved there after). Returns the nginx.conf to run."""
    conf_path = Path(conf_path or out)
    run, logs = run_dir(), logs_dir()
    ids = _nobody()
    acme = run / 'acme'
    subs = {'@AUDIT@': f'http://127.0.0.1:{audit_port()}/audit', '@PIN_PORT@': str(exitpin.pin_port()), '@CONF@': str(conf_path), '@CERTS@': str(certs_dir(state)), '@ACME@': str(acme), '@LOGS@': str(logs), '@RUN@': str(run),
            '@GROUPS@': _env('STORAGEFORGE_EDGE_EXIT_GROUPS', cn.GROUPS),
            '@WORKER@': exitworkers.addresses()[0], '@WORKER_EXIT@': exitworkers.addresses()[1],
            '@CABUNDLE@': _env('STORAGEFORGE_EDGE_EXIT_CABUNDLE', '/etc/ssl/certs/ca-certificates.crt'), '@RESOLVER@': resolver(),
            '@USER@': f'user {_env("STORAGEFORGE_EDGE_EXIT_NGINX_USER", "nobody nobody")};' if ids else ''}
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(mode=0o755, parents=True)
    now = time.time()
    for rel, text in files.items():
        if rel.startswith('authelia/') or rel.endswith('.json'):
            continue                                          # not nginx's
        for k, v in subs.items():
            text = text.replace(k, v)
        if rel.startswith('modsec/'):
            text = detect_ended(text, now)
        _write(out / rel, text, 0o600)
    for sub in ('http', 'stream'):
        (out / sub).mkdir(mode=0o755, exist_ok=True)
    if (out / 'http' / '_workers.conf').exists() and not exitworkers.network_ready():
        # not on the workers network (a compose file from before workers): nginx could not listen there, so it does not try; each
        # resource's worker is not reached, and its fail setting decides
        _write(out / 'http' / '_workers.conf', '# this exit is not on the workers network: no worker runs here\n', 0o600)
    country, asn = geoip_files(state)
    _write(out / 'geoip.conf', cn.geoip_conf(country, asn), 0o600)
    _write(out / 'geoip-stream.conf', cn.geoip_conf(country, asn, stream=True), 0o600)
    _write(out / 'clock.conf', cn.clock_conf(today or dt.date.today()), 0o600)
    _write(out / 'http' / '_ready.conf', cn.waf_ready_conf(waf_ready_port()), 0o600)     # ready's ModSecurity probe: the exit's own
    # the tree is root's: nginx's master reads it as root, and its workers open only the error pages, at request time
    for d in (out, *out.rglob('*')):
        if d.is_dir():
            os.chmod(d, 0o700)
    _for_workers(out, ids, 0o710)
    if (out / 'errors').is_dir():
        _for_workers(out / 'errors', ids, 0o750)
        for page in (out / 'errors').iterdir():
            _for_workers(page, ids, 0o640)
    for d in (acme / '.well-known' / 'acme-challenge', run / 'tmp' / 'body', run / 'tmp' / 'proxy', run / 'tmp' / 'modsec'):
        d.mkdir(mode=0o755, parents=True, exist_ok=True)
        if ids and d.parent.name == 'tmp':
            os.chown(d, *ids)
    _for_workers(run / 'tmp', ids, 0o710)      # the workers' own temporary folders are in it
    for d in (acme, acme / '.well-known', acme / '.well-known' / 'acme-challenge'):
        os.chmod(d, 0o755)
    return conf_path / 'nginx.conf'


def _for_workers(path: Path, ids: tuple[int, int] | None, mode: int) -> None:
    """What nginx's workers reach at request time: root's, in their group (ids, from _nobody), with mode set here rather than left to
    the umask (077 in the container: the workers were refused their error pages). With no ids (not root, or no user named), the
    group's bits are given to everyone as well."""
    if ids:
        os.chown(path, -1, ids[1])
    else:
        mode |= (mode & 0o070) >> 3
    os.chmod(path, mode)


# ── the sign-in: the exit's own Authelia (phase 6) ──────────────────
SIGNIN_SECRETS = ('jwt', 'session', 'storage_key')
SIGNIN_ENV = {'jwt': 'AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET_FILE', 'session': 'AUTHELIA_SESSION_SECRET_FILE',
              'storage_key': 'AUTHELIA_STORAGE_ENCRYPTION_KEY_FILE'}
SIGNIN_COOKIE = 'auth_session'      # no product name in what a visitor's browser keeps


def signin_uid() -> int | None:
    """The uid (and gid) Authelia runs as: its own, never root's. None when this does not run as root (a test)."""
    return int(_env('STORAGEFORGE_EDGE_EXIT_SIGNIN_UID', '10005')) if os.geteuid() == 0 else None


def signin_state(state: Path) -> Path:
    """Authelia's own, kept: its database (the second factors), its secrets, its TLS key and the codes it sends."""
    return state / 'signin'


def _own(path: Path, mode: int) -> None:
    """Root's, in Authelia's group. The exit has no CAP_DAC_OVERRIDE, so root keeps owning what it writes and removes, and Authelia
    reads it through the group (and writes only in its kept folder, which is the group's to write)."""
    os.chmod(path, mode)
    uid = signin_uid()
    if uid is not None:
        os.chown(path, -1, uid)


def _signin_keep(state: Path) -> Path:
    from . import tls
    keep = signin_state(state)
    keep.mkdir(mode=0o700, parents=True, exist_ok=True)
    if signin_uid() is not None:
        os.chmod(state, 0o711)                 # Authelia's uid passes through to its own folder, and reads nothing else here
    _own(keep, 0o770)                          # its database and the codes it writes are made here
    for name in SIGNIN_SECRETS:
        f = keep / name
        if not f.exists():
            _write(f, os.urandom(48).hex(), 0o600)
        _own(f, 0o640)
    if not (keep / 'tls.crt').exists() or not (keep / 'tls.key').exists():
        tls.make_self_signed(keep, ['localhost', '127.0.0.1'], cert_name='tls.crt', key_name='tls.key')
    for name in ('tls.crt', 'tls.key'):
        _own(keep / name, 0o640)
    return keep


def signin_env(state: Path) -> dict:
    keep = signin_state(state)
    return {SIGNIN_ENV[k]: str(keep / k) for k in SIGNIN_SECRETS}


def _access_control(files: dict) -> dict:
    text = files.get('authelia/access_control.yml') or ''
    body = '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('#'))
    try:
        return (json.loads(body) if body.strip() else {}).get('access_control') or {'default_policy': 'deny'}
    except ValueError:
        raise ExitError('exit/authelia/access_control.yml is not what the controller writes') from None


def signin_users(login: dict, state: Path, name: str | None = None) -> bytes:
    """The users file, opened with this exit's seal key; an empty one when the controller sent none."""
    from . import edgelogin, seal
    rec = login.get('users')
    if not rec:
        return b'users: {}\n'
    if name is None:
        name = edgenode.Node(state).name
    try:
        text = seal.load(state / 'seal.key').open(rec['sealed'], edgelogin.context(name, rec['sha']), limit=seal.MAX_LARGE)
    except (OSError, KeyError, TypeError, seal.SealError) as exc:
        raise ExitError(f'the sign-in\'s users file did not open with this exit\'s seal key: {exc}') from None
    import hashlib
    if hashlib.sha256(text).hexdigest() != rec['sha']:
        raise ExitError('the sign-in\'s users file is not the one the controller sealed')
    return text


SIGNIN_REMEMBER = '1M'      # how long an exit portal remembers a visitor who ticked "remember me" (Authelia's default)


def signin_config(login: dict, access: dict, conf: Path, keep: Path) -> dict:
    """Authelia's configuration on the exit: its portal on 127.0.0.1 over TLS (nginx publishes it on the portal's domain), the
    users file the controller sent (read only: no password reset here), the access_control compiled for this exit, a session cookie
    for the portal's parent domain, SQLite in its own folder, and a notifier that writes to a file (the exit has no mail server)."""
    portal = cn._domain(login['portal'])
    name = str(login.get('name') or '')[:60]
    return {
        'theme': 'auto',
        'server': {'address': f'tcp://{cn.SIGNIN}/', 'asset_path': f'{conf}/assets/',
                   'tls': {'certificate': f'{keep}/tls.crt', 'key': f'{keep}/tls.key'}},
        'log': {'level': 'info', 'format': 'json'},
        'totp': {'issuer': name or portal},
        'webauthn': {'disable': False, 'display_name': name or portal},
        'authentication_backend': {
            'password_reset': {'disable': True},
            'file': {'path': f'{conf}/users_database.yml', 'watch': False,
                     'password': {'algorithm': 'argon2', 'argon2': {'variant': 'argon2id', 'iterations': 3, 'memory': 65536,
                                                                   'parallelism': 4, 'key_length': 32, 'salt_length': 16}}}},
        'access_control': access,
        # remember_me on (the owner's decision, 2026-12-21): a visitor who ticks "remember me" keeps the session for SIGNIN_REMEMBER,
        # and that session is not ended after the 1 h without use until it expires. The controller's own sign-in keeps it off.
        'session': {'name': SIGNIN_COOKIE, 'expiration': '8h', 'inactivity': '1h', 'remember_me': SIGNIN_REMEMBER,
                    'cookies': [{'domain': cn._domain(login['cookie_domain']), 'authelia_url': f'https://{portal}/'}]},
        'regulation': {'max_retries': 5, 'find_time': '2m', 'ban_time': '15m'},
        'storage': {'local': {'path': f'{keep}/db.sqlite3'}},
        'notifier': {'filesystem': {'filename': f'{keep}/notification.txt'}},
    }


def render_signin(files: dict, state: Path, out: Path, name: str | None = None) -> Path | None:
    """Authelia's configuration, users file and portal images written to out, from the set; None when the set has no sign-in."""
    import base64
    from . import brand
    login = _json(files, 'authelia/login.json', None)
    if not login:
        return None
    keep = _signin_keep(state)
    if signin_uid() is not None:              # Authelia's uid passes through to its configuration, and lists nothing on the way
        for d in {run_dir(), out.parent}:     # (the node's umask makes a check's folder 0700)
            os.chmod(d, os.stat(d).st_mode & 0o7777 | 0o111)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(mode=0o700, parents=True)
    _own(out, 0o750)
    (out / 'assets').mkdir(mode=0o700)
    _own(out / 'assets', 0o750)
    logo = base64.b64decode(login.get('logo') or '') or brand.transparent_png(1)
    fav = base64.b64decode(login.get('favicon') or '')
    fav = brand.ico_of_png(fav) if fav.startswith(brand.PNG_MAGIC) else fav or brand.ico_of_png(brand.transparent_png(16))
    for rel, data in (('assets/logo.png', logo), ('assets/favicon.ico', fav), ('users_database.yml', signin_users(login, state, name)),
                      ('configuration.yml', json.dumps(signin_config(login, _access_control(files), out, keep), indent=1).encode())):
        _write(out / rel, data, 0o600)
        _own(out / rel, 0o640)
    return out / 'configuration.yml'


def signin_validate(conf: Path, state: Path) -> tuple[bool, str]:
    authelia = _tool('authelia')
    if not authelia:
        return True, 'sign-in: no authelia here, not checked'
    uid = signin_uid()            # as Authelia's uid, so what it may make in its folder is its own and it reads what it will run with
    argv = [authelia, 'validate-config', '--config', str(conf)]
    code, out = _call(argv, env=signin_env(state)) if uid is None else _call_as(uid, argv, signin_env(state))
    return code == 0, ('sign-in: authelia validate-config passed' if code == 0 else f'Authelia refuses its configuration:\n{out}')


class Signin:
    """Authelia as a child of the exit, as its own uid: started when the set in use has a sign-in, started again when what it was
    given changed (it reads its configuration once) or when it stopped, and stopped when the set has none."""

    def __init__(self, state: Path, out=sys.stderr):
        self.state, self.out, self.proc, self.digest = state, out, None, None

    def folder(self) -> Path:
        return run_dir() / 'signin'

    def stop(self) -> None:
        # it runs under exitdns.SUPERVISE as its own uid, which the exit's root (no CAP_KILL) cannot signal: closing its stdin stops it
        if self.proc:
            try:
                self.proc.stdin.close()
                self.proc.wait(15)
            except (OSError, subprocess.TimeoutExpired) as exc:
                print(f'edge exit: sign-in: not stopped: {exc}', file=self.out)
        self.proc = None

    def sync(self, files: dict | None) -> str | None:
        import hashlib
        login = (files or {}).get('authelia/login.json')
        if not login:
            if self.proc:
                self.stop()
                self.digest = None
                return 'sign-in: stopped (no portal in the set in use)'
            return None
        digest = hashlib.sha256((login + (files.get('authelia/access_control.yml') or '')).encode()).hexdigest()
        if digest == self.digest and self.proc and self.proc.poll() is None:
            return None
        authelia = _tool('authelia')
        if not authelia:
            return 'sign-in: there is no authelia here'
        self.stop()
        try:
            conf = render_signin(files, self.state, self.folder())
        except (ExitError, OSError, ValueError, cn.CompileError) as exc:
            self.digest = None
            return f'sign-in: not started: {exc}'
        uid = signin_uid()
        self.proc = subprocess.Popen([sys.executable, '-I', '-c', exitdns.SUPERVISE, authelia, '--config', str(conf)], stdin=subprocess.PIPE,
                                     cwd=str(signin_state(self.state)),
                                     env={'PATH': '/usr/bin:/bin', 'TZ': os.environ.get('TZ', 'UTC'), **signin_env(self.state)},
                                     **({'user': uid, 'group': uid, 'extra_groups': []} if uid is not None else {}))
        self.digest = digest
        return f'sign-in: started for {json.loads(login)["portal"]}'


def signin_cmd(state: Path, args) -> int:
    """`login codes`: the one-time codes Authelia wrote (registering a second factor asks for one); `login totp USER`: a TOTP secret
    for a user made here (for a person who cannot take the portal's registration, and for tests)."""
    keep = signin_state(state)
    if args.sub == 'codes':
        uid = signin_uid()            # Authelia's file, which root here (no CAP_DAC_OVERRIDE) reads as Authelia's uid
        try:
            text = (keep / 'notification.txt').read_text() if uid is None else \
                _call_as(uid, ['/bin/cat', str(keep / 'notification.txt')], signin_env(state))[1] \
                if (keep / 'notification.txt').exists() else ''
        except OSError:
            text = ''
        print(''.join(text.splitlines(keepends=True)[-40:]) or 'none yet')
        return 0
    authelia = _tool('authelia')
    conf = run_dir() / 'signin' / 'configuration.yml'
    if not authelia or not conf.exists():
        raise ExitError('the sign-in is not running here: this exit has no portal in its set')
    uid = signin_uid()
    code, out = _call([authelia, 'storage', 'user', 'totp', 'generate', args.user, '--force', '--config', str(conf)], env=signin_env(state)) \
        if uid is None else _call_as(uid, [authelia, 'storage', 'user', 'totp', 'generate', args.user, '--force', '--config', str(conf)],
                                     signin_env(state))
    print(out.strip())
    return code


def _call_as(uid: int, argv: list[str], env: dict) -> tuple[int, str]:
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, check=False,
                              env={'PATH': '/usr/bin:/bin', **env}, cwd=str(Path(env[SIGNIN_ENV['jwt']]).parent), user=uid, group=uid,
                              extra_groups=[])
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    return done.returncode, done.stdout.decode('utf-8', 'replace')[-4000:]


# ── check and reload ────────────────────────────────────────────────
def check(folder, state: Path, firewall_rights: bool = True, signin_name: str | None = None) -> tuple[bool, str]:
    """Renders the set into a scratch folder and asks nft -c, nginx -t and, with a sign-in, Authelia's validate-config.
    firewall_rights=False (the image's self-test, built with no NET_ADMIN) lets nft's 'Operation not permitted' through as not
    checked; the exit itself always has the right."""
    try:
        files = read_set(Path(folder))
        rules = firewall(files, state)
        ensure_placeholders(files, state)
        clients = check_clients(files, state)
        workers = exitworkers.check(files)
        doh = exitdoh.parse(files.get(exitdoh.FILE))
        pin = exitpin.parse(files.get(exitpin.FILE))
    except (ExitError, cn.CompileError, exitworkers.ExitWorkerError, exitdoh.DohError, exitpin.PinError, OSError, ValueError, KeyError) as exc:
        return False, str(exc)
    said = [f'exit: {len([f for f in files if f.startswith("http/")])} http and {len([f for f in files if f.startswith("stream/")])} '
            f'stream resource(s)']
    if pin and pin['resources']:
        said.append(f'pin auth: {len(pin["resources"])} resource(s)')
    if clients:
        said.append(clients)
    if workers:
        said.append(workers)
    if doh:
        said.append(f'encrypted DNS for devices as {doh["name"]}' + (', published' if doh['public'] else ''))
    forwards, why = relay_udp(files, state)
    if forwards or why:
        said.append(f'relay: {len(forwards)} forward(s)' + (f' ({why})' if forwards and why else '') if not why or forwards
                    else f'relay: the forwards file is not taken, so this exit forwards nothing: {why}')
    work = run_dir() / f'.check-{os.getpid()}'
    try:
        conf = render(files, work, state)
        (work / 'firewall.nft').write_text(rules)
        nft = _tool('nft')
        if nft:
            code, out = _call([nft, '-c', '-f', str(work / 'firewall.nft')])
            if code and not firewall_rights and 'Operation not permitted' in out:
                said.append('firewall: nft -c needs NET_ADMIN, which this has not: not checked')
            elif code:
                return False, f'the firewall made from it is refused by nft -c:\n{out}'
            else:
                said.append('firewall: nft -c passed')
        else:
            said.append('firewall: no nft here, not checked')
        nginx = _tool('nginx')
        if nginx:
            code, out = _call([nginx, '-e', 'stderr', '-t', '-q', '-c', str(conf)])
            if code:
                return False, f'the nginx configuration made from it is refused by nginx -t:\n{out}'
            said.append('nginx: nginx -t passed')
        else:
            said.append('nginx: no nginx here, not checked')
        if files.get('authelia/login.json'):
            sconf = render_signin(files, state, work / 'signin', name=signin_name)
            ok, out = signin_validate(sconf, state)
            if not ok:
                return False, out
            said.append(out)
    except ExitError as exc:
        return False, str(exc)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return True, '; '.join(said)


def check_clients(files: dict, state: Path) -> str | None:
    """clients.json, when the set has one, checked as the exit will take it: every value, and with this exit's keys at hand every
    device's preshared key opened (and forgotten). ExitError when it is refused."""
    text = files.get(edgedevices.FILE)
    if not text:
        return None
    try:
        cfg = edgedevices.parse_clients(text)
        if (state / 'seal.key').exists() and (state / 'wg.key').exists():
            private = keys.read_private(state / 'wg.key', 128).decode('ascii', 'replace').strip()
            edgedevices.wg_conf(cfg, private, edgedevices.seal.load(state / 'seal.key'))
            opened = ', each preshared key opens'
        else:
            opened = ', not opened here (no keys)'
    except (edgedevices.DeviceError, edgedevices.seal.SealError, keys.EdgeSignError) as exc:
        raise ExitError(f'the client network: {exc}') from None
    n = len(cfg['peers'])
    return f'devices: {n} on {cfg["iface"]}{opened}'


def _runner(argv: list[str], cwd: str, env: dict) -> tuple[int, str]:
    tool = _tool(argv[0])
    if not tool:
        return 127, f'there is no {argv[0]} here'
    return _call([tool, *argv[1:]], timeout=60)


def clients_applied() -> Path:
    return run_dir() / 'clients.applied'


def apply_clients(files: dict, state: Path, run=None) -> tuple[bool, str]:
    """The client interface brought to the set's clients.json (or taken down when it has none), from the one last applied."""
    want = files.get(edgedevices.FILE)
    try:
        had = clients_applied().read_text()
    except OSError:
        had = None
    if want is None and had is None:
        return True, ''
    ok, said = edgedevices.apply(want, had, state, None, run or _runner)
    if ok:
        if want is None:
            clients_applied().unlink(missing_ok=True)
        else:
            _write(clients_applied(), want, 0o600)
    return ok, said


def load_firewall(rules: str) -> tuple[bool, str]:
    nft = _tool('nft')
    if not nft:
        return False, 'there is no nft here: the firewall cannot be loaded'
    path = run_dir() / 'firewall.nft'
    _write(path, rules, 0o600)
    code, out = _call([nft, '-f', str(path)])
    if code == 0:
        (run_dir() / 'crowdsec.resync').touch()                # the table was made anew, with the saved bans at most
    return (code == 0), (f'the firewall is loaded ({cn.TABLE})' if code == 0 else f'nft -f failed:\n{out}')


def live_conf() -> Path:
    return run_dir() / 'nginx'


def nginx_running() -> bool:
    pid = run_dir() / 'nginx.pid'
    try:
        os.kill(int(pid.read_text().strip()), 0)
        return True
    except (OSError, ValueError):
        return False


def put_live(files: dict, state: Path) -> Path:
    """The set rendered into the run folder's nginx/, swapped in whole: nginx reads it at its next start or reload."""
    live = live_conf()
    new = live.with_name('nginx.new')
    ensure_placeholders(files, state)
    render(files, new, state, conf_path=live)
    old = live.with_name('nginx.old')
    if old.exists():
        shutil.rmtree(old)
    if live.exists():
        os.rename(live, old)
    os.rename(new, live)
    shutil.rmtree(old, ignore_errors=True)
    return live / 'nginx.conf'


def nginx_reload() -> tuple[bool, str]:
    nginx = _tool('nginx')
    if not nginx:
        return False, 'there is no nginx here'
    if not nginx_running():
        return True, 'nginx is not running yet: it reads this when it starts'
    code, out = _call([nginx, '-e', 'stderr', '-c', str(live_conf() / 'nginx.conf'), '-s', 'reload'])
    return (code == 0), ('nginx reloaded' if code == 0 else f'nginx -s reload failed:\n{out}')


def current_set(state: Path, root: Path | None = None) -> dict[str, str] | None:
    if root is None:
        try:
            root = Path(edgenode.Node(state).state['root'])
        except (edgenode.NodeError, OSError, KeyError):
            return None
    cur = Path(root) / 'current'
    if not (cur / 'exit').is_dir():
        return None
    return read_set(cur)


def reload(state: Path, root: Path | None = None) -> tuple[bool, str]:
    """The firewall and nginx from the set in use (or the empty set before the first bundle). The firewall first."""
    try:
        files = current_set(state, root) or empty_set()
        rules = firewall(files, state)
        bans, said4 = saved_bans_for(state, _json(files, 'firewall.json', {}).get('never_ban'))
    except (ExitError, cn.CompileError, OSError, ValueError) as exc:
        return False, str(exc)
    # the devices first: when their interface cannot be set, nothing else of the set is taken, and the node puts the old set back
    ok, said0 = apply_clients(files, state)
    if not ok:
        return False, said0
    try:
        put_live(files, state)
    except (ExitError, cn.CompileError, OSError, ValueError) as exc:
        return False, str(exc)
    # CrowdSec's bans in the same transaction: the new table is never without them, also before CrowdSec answers after a restart
    ok, said = load_firewall(rules + bans)
    if not ok and bans:
        ok, said = load_firewall(rules)
        said4 = 'nft refused the saved CrowdSec bans: the firewall is without them until CrowdSec answers'
    if not ok:
        return False, said
    ok2, said2 = nginx_reload()
    try:
        said3 = exitworkers.sync(files)
    except (exitworkers.ExitWorkerError, OSError, ValueError) as exc:
        said3 = f'workers: {exc}'
    return ok2, '; '.join(x for x in (said0, said, said4, said2, said3) if x)


def lockdown(boot: dict | None = None) -> tuple[bool, str]:
    """Replies only, before the first bundle; with a token's join information (sfe2), the edge network's port open for the controller
    to call this exit, and the controller's API reached on the edge interface only."""
    return load_firewall(cn.lockdown_ruleset(boot))


# ── certificates ────────────────────────────────────────────────────
def _cert_state(state: Path) -> dict:
    try:
        return json.loads((certs_dir(state) / 'state.json').read_text())
    except (OSError, ValueError):
        return {}


def _cert_save(state: Path, st: dict) -> None:
    _write(certs_dir(state) / 'state.json', json.dumps(st, indent=1, sort_keys=True), 0o600)


def cert_info(state: Path, domain: str) -> dict:
    from cryptography import x509
    folder = certs_dir(state) / domain
    try:
        cert = x509.load_pem_x509_certificate((folder / 'fullchain.pem').read_bytes())
    except (OSError, ValueError):
        return {'domain': domain, 'state': 'none'}
    end = int(cert.not_valid_after_utc.timestamp())
    placeholder = (folder / 'placeholder').exists()
    return {'domain': domain, 'state': 'self-signed, waiting for the authority' if placeholder else 'issued', 'placeholder': placeholder,
            'not_after': end, 'issuer': cert.issuer.rfc4514_string()[:120]}


def points_here(domain: str, endpoint: str | None, peers=()) -> tuple[bool, str]:
    """Whether the domain resolves to this exit's public address (its endpoint), or to another exit's (peers: their endpoints), as
    HTTP-01 needs: an exit asked for a token it does not hold fetches it from the other exits (compile_nginx.acme_conf)."""
    if not endpoint:
        return True, 'no public address is known for this exit: not checked'
    try:
        found = {a[4][0] for a in socket.getaddrinfo(domain, 80, type=socket.SOCK_STREAM)}
    except OSError as exc:
        return False, f'{domain} does not resolve: {exc}'
    if endpoint in found:
        return True, f'{domain} points at {endpoint}'
    others = found & {x for x in peers if x}
    if others:
        return True, f'{domain} points at {", ".join(sorted(others))}, another exit of it: the token is fetched from there'
    return False, f'{domain} points at {", ".join(sorted(found))}, not at this exit ({endpoint})'


def acme_args(state: Path, cfg: dict) -> list[str]:
    home = state / 'acme'
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    out = ['--home', str(home), '--config-home', str(home / 'data'), '--cert-home', str(home / 'certs'),
           '--server', cfg.get('directory') or LETSENCRYPT, '--log', str(logs_dir() / 'acme.log'), '--log-level', '1']
    ca = os.environ.get('STORAGEFORGE_EDGE_EXIT_ACME_CA_BUNDLE')
    if ca:
        out += ['--ca-bundle', ca]
    return out


def issue(state: Path, domain: str, cfg: dict, force: bool = False) -> tuple[bool, str]:
    """A certificate for domain from the ACME authority, proved over HTTP-01 through this exit; installed and nginx reloaded."""
    acme = _tool('acme.sh')
    if not acme:
        return False, 'acme.sh is not here'
    cn._domain(domain)
    webroot = run_dir() / 'acme'
    common = acme_args(state, cfg)
    argv = [acme, '--issue', '-d', domain, '-w', str(webroot), '--keylength', 'ec-384', *common]
    if cfg.get('email'):
        argv += ['--accountemail', cfg['email']]
    if force:
        argv.append('--force')
    code, out = _call(argv, timeout=300)
    if code not in (0, 2):              # 2: acme.sh's "not due for renewal", which is fine
        return False, f'the authority did not issue a certificate for {domain} (acme.sh {code}):\n{out[-800:]}'
    folder = certs_dir(state) / domain
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    code, out = _call([acme, '--install-cert', '-d', domain, '--ecc', '--key-file', str(folder / 'key.pem'),
                       '--fullchain-file', str(folder / 'fullchain.pem'), *common], timeout=60)
    if code != 0:
        return False, f'the certificate for {domain} could not be put in place (acme.sh {code}):\n{out[-800:]}'
    (folder / 'placeholder').unlink(missing_ok=True)
    ok, said = nginx_reload()
    return True, f'a certificate for {domain} is in place; {said}'


DNS_HOOK = 'dns_sfedge'                # acme.sh's DNS API name for the hook below: no product name in it


def dns_hook(state: Path) -> Path:
    """acme.sh's DNS hook (dnsapi/dns_sfedge.sh in its home): it asks the controller, over the edge network with a signed request, to
    write or take away the proof's TXT record. The DNS hosts' tokens stay on the controller; the exit never holds one."""
    home = state / 'acme' / 'dnsapi'
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = home / f'{DNS_HOOK}.sh'
    _write(path, '#!/usr/bin/env sh\n# the proof of a certificate over DNS-01, written by the controller (edgedns.acme_txt)\n'
                 f'{DNS_HOOK}_add() {{ storageforge-edge-exit acme-dns add "$1" "$2"; }}\n'
                 f'{DNS_HOOK}_rm() {{ storageforge-edge-exit acme-dns rm "$1" "$2"; }}\n', 0o700)
    return path


def issue_dns(state: Path, d: dict, cfg: dict, force: bool = False) -> tuple[bool, str]:
    """A certificate for d's names from the ACME authority, proved over DNS-01: the controller writes each TXT record (the hook),
    for wildcards and for names on internal domains alike."""
    acme = _tool('acme.sh')
    if not acme:
        return False, 'acme.sh is not here'
    folder_name = cn._domain(d['domain'])
    names = [n for n in d.get('names') or [] if cn._domain(n.removeprefix('*.'))]
    if not names:
        return False, f'{folder_name}: no names to prove'
    dns_hook(state)
    common = acme_args(state, cfg)
    argv = [acme, '--issue', '--dns', DNS_HOOK, '--dnssleep', os.environ.get('STORAGEFORGE_EDGE_EXIT_DNS_SLEEP', '20'), '--keylength', 'ec-384',
            *[w for n in names for w in ('-d', n)], *common]
    if cfg.get('email'):
        argv += ['--accountemail', cfg['email']]
    if force:
        argv.append('--force')
    code, out = _call(argv, timeout=900)
    if code not in (0, 2):
        return False, f'the authority did not issue a certificate for {", ".join(names)} over DNS-01 (acme.sh {code}):\n{out[-800:]}'
    folder = certs_dir(state) / folder_name
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    code, out = _call([acme, '--install-cert', '-d', names[0], '--ecc', '--key-file', str(folder / 'key.pem'),
                       '--fullchain-file', str(folder / 'fullchain.pem'), *common], timeout=60)
    if code != 0:
        return False, f'the certificate for {", ".join(names)} could not be put in place (acme.sh {code}):\n{out[-800:]}'
    (folder / 'placeholder').unlink(missing_ok=True)
    ok, said = nginx_reload()
    return True, f'a certificate for {", ".join(names)} (DNS-01) is in place; {said}'


def csr_key_matches(state: Path, d: dict) -> bool:
    """Whether the certificate held for a site's name is for the key of the request the site sends now (it was rebuilt: no)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    der = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)  # noqa: E731
    try:
        leaf = x509.load_pem_x509_certificate((certs_dir(state) / cn._domain(d['domain']) / 'fullchain.pem').read_bytes())
        return der(leaf.public_key()) == der(x509.load_pem_x509_csr(d['csr'].encode('ascii')).public_key())
    except (OSError, ValueError, UnicodeError):
        return False


def issue_csr(state: Path, d: dict, cfg: dict, force: bool = False) -> tuple[bool, str]:
    """A site's certificate (sitedns.py): its connector's request signed by the ACME authority, proved over DNS-01 as the exit's own
    names are (the controller writes each TXT). The key stays on the connector: only the request comes here, and only the chain
    goes back, with the status."""
    acme = _tool('acme.sh')
    if not acme:
        return False, 'acme.sh is not here'
    name = cn._domain(d['domain'])
    dns_hook(state)
    common = acme_args(state, cfg)
    home = state / 'acme' / 'csr'
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    _write(home / f'{name}.csr', d['csr'], 0o600)
    argv = [acme, '--sign-csr', '--csr', str(home / f'{name}.csr'), '--dns', DNS_HOOK, '--dnssleep',
            os.environ.get('STORAGEFORGE_EDGE_EXIT_DNS_SLEEP', '20'), *common]
    if cfg.get('email'):
        argv += ['--accountemail', cfg['email']]
    if force:
        argv.append('--force')
    code, out = _call(argv, timeout=900)
    if code not in (0, 2):
        return False, f'the authority did not sign site {d.get("site")}\'s request for {name} over DNS-01 (acme.sh {code}):\n{out[-800:]}'
    got = next((p for p in (state / 'acme' / 'certs' / f'{name}_ecc' / 'fullchain.cer', state / 'acme' / 'certs' / name / 'fullchain.cer')
                if p.is_file()), None)
    if got is None:
        return False, f'acme.sh signed {name} but its chain is not where it keeps one'
    folder = certs_dir(state) / name
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    _write(folder / 'fullchain.pem', got.read_text(), 0o644)
    return True, f'site {d.get("site")}\'s certificate for {name} (DNS-01) is signed: it goes back with the status'


def _leaf_sha256(chain: str) -> str | None:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    try:
        return hashlib.sha256(x509.load_pem_x509_certificate(chain.encode('ascii')).public_bytes(serialization.Encoding.DER)).hexdigest()
    except (ValueError, UnicodeError):
        return None


def site_certs(state: Path, files: dict) -> dict:
    """{site: chain} of the sites' certificates signed here, for the status (certs.json's site_csrs): only those for the key of the
    request in use, only until the controller holds that one (held: its SHA-256), and at most MAX_SITE_CERTS bytes of them."""
    out, size = {}, 0
    for d in _json(files, 'certs.json', {}).get('site_csrs') or []:
        if d.get('csr') and d.get('site') and csr_key_matches(state, d):
            try:
                chain = (certs_dir(state) / cn._domain(d['domain']) / 'fullchain.pem').read_text()[:16384]
            except OSError:
                continue
            if d.get('held') and _leaf_sha256(chain) == d['held']:
                continue
            if size + len(chain) > MAX_SITE_CERTS:
                break
            out[str(d['site'])] = chain
            size += len(chain)
    return out


def acme_dns(state: Path, op: str, fqdn: str, value: str, transport=None) -> tuple[bool, str]:
    """The hook's call: the controller writes (add) or takes away (rm) the TXT record of a proof."""
    n = edgenode.Node(state)
    transport = transport or n.transport()
    status, answer = transport('/api/v1/acme-dns', n.signed('acme-dns', **{'acme-dns': {'op': op, 'name': fqdn, 'value': value}}))
    if status != 200:
        return False, f'the controller did not take the proof ({status}): {(answer or {}).get("error", "")}'
    if answer.get('error'):
        return False, f'the record was kept, but its DNS host has not taken it yet: {answer["error"]}'
    return True, f'{op} {fqdn}: done'


def certs_once(state: Path, now: float | None = None, force: list[str] | None = None) -> list[str]:
    """Each domain of the set in use that has no certificate from the authority, or one ending within 30 days, tried once (a failure
    waits an hour, six on a standby). Returns what was said."""
    now = now if now is not None else time.time()
    files = current_set(state)
    if not files:
        return []
    cfg = _json(files, 'certs.json', {})
    meta = _json(files, 'exit.json', {})
    st, said = _cert_state(state), []
    for d in (cfg.get('domains') or []) + (cfg.get('site_csrs') or []):
        if d.get('private'):
            continue          # <name>.edge.internal: no authority issues it; its own self-signed certificate stays (ensure_placeholders)
        domain, role = d['domain'], d.get('role', 'exit')
        info = cert_info(state, domain)
        due = info['state'] == 'none' or info.get('placeholder') or info.get('not_after', 0) - now < RENEW_DAYS * 86400
        # a name the exit's own authority signed while it had no public one, and has one now: replaced, not kept for a year
        due = due or bool(d.get('dns') and exitdoh.own_issued(certs_dir(state), cn._domain(domain)))
        due = due or bool(d.get('csr') and not csr_key_matches(state, d))     # a site's new key: signed again

        if not due and domain not in (force or []):
            continue
        last = st.get(domain) or {}
        wait = RETRY_AFTER * (6 if role == 'standby' else 1)
        if not last.get('ok', True) and now - last.get('at', 0) < wait and domain not in (force or []):
            continue
        if d.get('csr'):
            if last.get('ok') and now - last.get('at', 0) < SITE_SIGN_GAP and domain not in (force or []):
                continue      # signed less than a day ago: a connector changing its key often waits
            ok, text = issue_csr(state, d, cfg, force=info['state'] != 'none')
            st[domain] = {'ok': ok, 'at': int(now), 'why': text.splitlines()[0][:300]}
            said.append(text.splitlines()[0])
            continue
        if d.get('dns'):
            ok, text = issue_dns(state, d, cfg, force=not info.get('placeholder') and info['state'] != 'none')
            st[domain] = {'ok': ok, 'at': int(now), 'why': text.splitlines()[0][:300]}
            said.append(text.splitlines()[0])
            continue
        here, why = points_here(domain, meta.get('endpoint'), [x.get('endpoint') for x in meta.get('peers') or [] if isinstance(x, dict)])
        if not here:
            st[domain] = {'ok': False, 'at': int(now), 'why': why}
            said.append(why)
            continue
        ok, text = issue(state, domain, cfg, force=not info.get('placeholder') and info['state'] != 'none')
        st[domain] = {'ok': ok, 'at': int(now), 'why': text.splitlines()[0][:300]}
        said.append(text.splitlines()[0])
    _cert_save(state, st)
    return said


# ── GeoIP: DB-IP Lite ────────────────────────────────────────────────
def mmdb_ok(data: bytes) -> bool:
    """A MaxMind DB file: its metadata marker in the last 128 KiB, and mmdblookup can open it where it is installed."""
    if MMDB_MARKER not in data[-128 * 1024:]:
        return False
    tool = _tool('mmdblookup')
    if not tool:
        return True
    with tempfile.NamedTemporaryFile(suffix='.mmdb') as f:
        f.write(data)
        f.flush()
        code, _ = _call([tool, '--file', f.name, '--ip', '1.1.1.1'], timeout=30)
    return code == 0


def geoip_once(state: Path, now: float | None = None, fetch=None) -> list[str]:
    """The country and ASN databases fetched again when older than 32 days (DB-IP publishes monthly), each swapped in only when the
    new file opens. Off with STORAGEFORGE_EDGE_EXIT_GEOIP=off."""
    if os.environ.get('STORAGEFORGE_EDGE_EXIT_GEOIP') == 'off':
        return []
    now = now if now is not None else time.time()
    fetch = fetch or (lambda url: urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'edge-exit'}), timeout=60).read())
    folder = state / 'geoip'
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    said, changed = [], False
    for kind, name in (('country', 'country.mmdb'), ('asn', 'asn.mmdb')):
        path = folder / name
        if path.exists() and now - path.stat().st_mtime < 32 * 86400:
            continue
        today = dt.datetime.fromtimestamp(now, dt.timezone.utc).date()
        months = [today.strftime('%Y-%m'), (today.replace(day=1) - dt.timedelta(days=1)).strftime('%Y-%m')]
        for month in months:
            try:
                data = gzip.decompress(fetch(DBIP.format(kind=kind, month=month)))
            except (OSError, ValueError, EOFError) as exc:
                said.append(f'DB-IP {kind} {month}: {exc}')
                continue
            if not mmdb_ok(data):
                said.append(f'DB-IP {kind} {month}: the file does not open as a MaxMind DB; the old one is kept')
                continue
            _write(path, data, 0o600)
            said.append(f'DB-IP {kind} {month} is in use')
            changed = True
            break
    if changed:
        ok, text = reload(state)
        said.append(text)
    return said


# ── CrowdSec's decisions into the firewall ──────────────────────────
MAX_TIMEOUT = 99_999_999            # seconds, about 3 years: nft refuses a longer timeout, and the whole file with it
_DURATION = re.compile(r'(?:[0-9]+(?:\.[0-9]*)?(?:h|ms|m|s|us|µs|μs|ns))+')
_UNITS = {'h': 3600, 'm': 60, 's': 1, 'ms': 1e-3}


def _seconds(duration: str) -> int | None:
    """'3h59m12.5s' as whole seconds (CrowdSec's Go durations), 1 to MAX_TIMEOUT. None for what is not one, or is negative."""
    if not _DURATION.fullmatch(duration):
        return None
    total = sum(float(n) * _UNITS.get(unit, 0) for n, unit in re.findall(r'([0-9.]+)([a-zµμ]+)', duration))
    return max(1, int(min(total, MAX_TIMEOUT)))


def _address(value) -> str | None:
    """One address as nft takes it in a set. None for anything else, such as an IPv6 address with a scope id (any text after its %)."""
    try:
        ip = ipaddress.ip_address(str(value))
    except ValueError:
        return None
    return None if getattr(ip, 'scope_id', None) is not None else str(ip)


def _never(never_ban) -> list:
    out = []
    for n in never_ban or []:
        try:
            out.append(ipaddress.ip_network(str(n), strict=False))
        except ValueError:
            continue
    return out


def _ip_ban(d) -> str | None:
    """The address a decision bans. None for anything but a ban of a single address."""
    if not isinstance(d, dict) or str(d.get('type')).lower() != 'ban' or str(d.get('scope')).lower() != 'ip':
        return None
    return _address(d.get('value'))


def _new_bans(items) -> dict[str, int]:
    """{address: seconds} of the bans of single addresses among CrowdSec's decisions; of several for one address, the longest. One that
    cannot be read is left out alone: the others must not wait for it."""
    out: dict[str, int] = {}
    for d in items or []:
        ip = _ip_ban(d)
        secs = _seconds(str(d.get('duration') or '4h')) if ip else None
        if secs:
            out[ip] = max(out.get(ip, 0), secs)
    return out


def _ended(items) -> set[str]:
    return {ip for ip in map(_ip_ban, items or []) if ip}


def _ban_element(ip: str) -> str:
    return f'element inet {cn.TABLE} crowdsec_v{ipaddress.ip_address(ip).version}'


def _add_lines(bans: dict[str, int], never_ban) -> list[str]:
    never = _never(never_ban)
    return [f'add {_ban_element(ip)} {{ {ip} timeout {secs}s }}' for ip, secs in bans.items()
            if not any(ipaddress.ip_address(ip) in n for n in never)]


def bouncer_lines(answer: dict, never_ban=(), whole: bool = False) -> list[str]:
    """nft commands for a decisions stream answer: bans of single addresses added with their time left, deleted ones taken out. An
    address on the never-ban list (the controller's, a never-ban-set plan) is never added: the operator said so.

    nft takes the whole file or nothing of it, so no line may fail for what the sets hold: when new is every ban there is (whole), the
    sets are emptied and the deleted ones are left out. Otherwise an element is added before it is deleted, as the sets may not hold it
    (it timed out, or ended before a restart), and a ban is deleted before it is added with its time: older kernels keep the time an
    element has."""
    adds = _add_lines(_new_bans(answer.get('new')), never_ban)
    if whole:
        return [f'flush set inet {cn.TABLE} crowdsec_v{v}' for v in (4, 6)] + adds

    def out(ip: str) -> list[str]:
        return [f'{verb} {_ban_element(ip)} {{ {ip} }}' for verb in ('add', 'delete')]
    lines = [line for ip in sorted(_ended(answer.get('deleted'))) for line in out(ip)]
    for line in adds:
        lines += [*out(line.split('{ ')[1].split()[0]), line]
    return lines


def _crowdsec_key() -> str | None:
    """The bouncer's key; None when no bouncer key is given."""
    key_file = os.environ.get('STORAGEFORGE_EDGE_EXIT_CROWDSEC_KEY_FILE')
    return Path(key_file).read_text().strip() if key_file and Path(key_file).is_file() else None


def crowdsec_once(fetch=None, state: Path | None = None) -> str | None:
    """One poll of CrowdSec's local API (the crowdsec container shares this network namespace), the bans applied to the firewall's
    sets and kept for the next start. None when no bouncer key is given.

    The stream answers 200 and an empty or a short list when CrowdSec's database fails, so what a startup answer does not name is no
    reason to lift a ban. /v1/decisions answers with an error then: only its list takes the place of the bans held. Without it, what the
    stream gave is added to them, and the next poll asks for everything again."""
    key = _crowdsec_key()
    if key is None:
        return None
    state = state or state_path()
    resync, synced = run_dir() / 'crowdsec.resync', run_dir() / 'crowdsec.synced'
    startup = resync.exists() or not synced.exists()
    # CrowdSec gives each change once only: until this answer is in the firewall, the next poll asks for everything. resync is cleared
    # before, so that a firewall loaded meanwhile (its sets are made anew) sets it again
    synced.unlink(missing_ok=True)
    resync.unlink(missing_ok=True)
    base = _env('STORAGEFORGE_EDGE_EXIT_CROWDSEC_LAPI', CROWDSEC_LAPI)
    fetch = fetch or (lambda u: urllib.request.urlopen(urllib.request.Request(u, headers={'X-Api-Key': key, 'User-Agent': 'edge-exit'}), timeout=10).read())
    kept = ''
    try:
        answer = json.loads(fetch(f'{base}/v1/decisions/stream?startup={"true" if startup else "false"}'))
        if not isinstance(answer, dict):
            raise ValueError('its answer is not a list of changes')
    except (OSError, ValueError, http.client.HTTPException) as exc:
        return f'CrowdSec is not reachable: {exc}'
    if startup:
        try:
            active = json.loads(fetch(f'{base}/v1/decisions'))
            if active is not None and not isinstance(active, list):              # null: no decision at all
                raise ValueError('its answer is not a list')
            answer = {'new': active, 'deleted': None}
        except (OSError, ValueError, http.client.HTTPException) as exc:
            kept = f'; CrowdSec did not give its whole list, so the bans held are kept: {exc}'
    whole = startup and not kept
    files = current_set(state) or {}
    lines = bouncer_lines(answer, _json(files, 'firewall.json', {}).get('never_ban') or [], whole)
    note_bans(answer, whole)
    nft = _tool('nft')
    if lines and nft:
        path = run_dir() / 'crowdsec.nft'
        _write(path, '\n'.join(lines) + '\n', 0o600)
        code, out = _call([nft, '-f', str(path)])
        if code:
            return f'nft refused CrowdSec\'s decisions: {out[:200]}'
    save_bans(state, answer, whole)
    if not kept:
        synced.touch()
    (run_dir() / CROWDSEC_ANSWERED).touch()          # never removed in between, unlike synced: `ready` reads it (bouncer_answers)
    return f'CrowdSec: {len(_new_bans(answer.get("new"))) + len(_ended(answer.get("deleted")))} change(s){kept}'


def _saved_file(state: Path) -> Path:
    return state / 'crowdsec-bans.json'


def _saved_bans(state: Path, now: float) -> dict[str, int]:
    """{address: when it ends} of the bans kept in the state folder that have not ended. A ValueError when the file is damaged: one
    entry that save_bans does not write, and none of it is believed."""
    try:
        saved = json.loads(_saved_file(state).read_text())
    except FileNotFoundError:
        return {}
    except RecursionError:
        raise ValueError('damaged') from None
    if not isinstance(saved, dict) or any(type(v) is not int or _address(k) != k for k, v in saved.items()):
        raise ValueError('damaged')
    return {k: v for k, v in saved.items() if v > now}


def save_bans(state: Path, answer: dict, whole: bool, now: float | None = None) -> None:
    """Every ban in force kept in the state folder, which outlives the container (the run folder does not), for saved_bans_for.
    Written only when a ban came or went."""
    now = now if now is not None else time.time()
    new, gone = _new_bans(answer.get('new')), _ended(answer.get('deleted'))
    path = _saved_file(state)
    if not new and not (whole and path.exists()) and not gone:
        return
    try:
        bans = {} if whole else {k: v for k, v in _saved_bans(state, now).items() if k not in gone}
    except ValueError:
        bans = {}
    bans.update({ip: int(now) + secs for ip, secs in new.items()})
    _write(path, json.dumps(bans, sort_keys=True), 0o600)


def saved_ban_lines(state: Path, never_ban=(), now: float | None = None) -> list[str]:
    """nft commands that add the saved bans with the time they have left, for a table just made. CrowdSec's whole list replaces them
    when it comes: a ban lifted in between ends then. None without a bouncer key: nothing would ever lift them."""
    if _crowdsec_key() is None:
        return []
    now = now if now is not None else time.time()
    return _add_lines({ip: max(1, min(int(until - now), MAX_TIMEOUT)) for ip, until in _saved_bans(state, now).items()}, never_ban)


def saved_bans_for(state: Path, never_ban) -> tuple[str, str]:
    """saved_ban_lines as text for the firewall's file, and what to say of them. A list that cannot be read must not keep the firewall
    from loading: it is left out, and a damaged one is put aside, so that it is said once."""
    try:
        return ''.join(f'{line}\n' for line in saved_ban_lines(state, never_ban)), ''
    except ValueError:
        path = _saved_file(state)
        try:
            os.replace(path, path.with_name(f'{path.name}.damaged'))
        except OSError:
            pass
        return '', 'the saved CrowdSec bans are damaged and left out until CrowdSec answers'
    except OSError as exc:
        return '', f'the saved CrowdSec bans could not be read ({exc.strerror}) and are left out until CrowdSec answers'


MAX_BANS = 5000


def _bans_file() -> Path:
    return run_dir() / 'crowdsec.bans.json'


def note_bans(answer: dict, whole: bool, now: float | None = None) -> dict:
    """CrowdSec's bans as the exit last heard them, {address: {until, scenario, origin}}, for its status: at most MAX_BANS, those
    ending last kept. whole: the answer's new ones are every ban there is."""
    now = now if now is not None else time.time()
    try:
        bans = {} if whole else json.loads(_bans_file().read_text())
    except (OSError, ValueError):
        bans = {}
    for ip in _ended(answer.get('deleted')):
        bans.pop(ip, None)
    longest = _new_bans(answer.get('new'))
    for d in answer.get('new') or []:
        ip = _ip_ban(d)
        if ip in longest and _seconds(str(d.get('duration') or '4h')) == longest[ip]:
            bans[ip] = {'until': int(now) + longest[ip], 'scenario': str(d.get('scenario') or '')[:120], 'origin': str(d.get('origin') or '')[:20]}
    bans = {k: v for k, v in bans.items() if v.get('until', 0) > now}
    if len(bans) > MAX_BANS:
        bans = dict(sorted(bans.items(), key=lambda kv: -kv[1]['until'])[:MAX_BANS])
    _write(_bans_file(), json.dumps(bans, sort_keys=True), 0o600)
    return bans


def bans_now(now: float | None = None) -> dict:
    now = now if now is not None else time.time()
    try:
        return {k: v for k, v in json.loads(_bans_file().read_text()).items() if v.get('until', 0) > now}
    except (OSError, ValueError, AttributeError):
        return {}


# ── the exit's status, shipped with its logs ────────────────────────
def handshakes(iface: str | None) -> list[dict]:
    """[{peer (its WireGuard public key), at (unix seconds, 0 for never)}] of the edge network's interface."""
    wg = _tool('wg')
    if not wg or not iface:
        return []
    code, text = _call([wg, 'show', iface, 'latest-handshakes'], timeout=10)
    if code:
        return []
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            out.append({'peer': parts[0][:44], 'at': int(parts[1])})
    return out


def device_status(files: dict) -> list[dict]:
    """[{peer, at, rx, tx}] of the client interface: each device's latest handshake and bytes, from `wg show` (never its keys)."""
    try:
        iface = json.loads(files.get(edgedevices.FILE) or '{}').get('iface')
    except ValueError:
        return []
    wg = _tool('wg')
    if not wg or not iface or not edgedevices.IFACE.fullmatch(str(iface)):
        return []
    out = {h['peer']: {**h, 'rx': None, 'tx': None} for h in handshakes(iface)}
    code, text = _call([wg, 'show', iface, 'transfer'], timeout=10)
    if code == 0:
        for line in text.splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[0][:44] in out and parts[1].isdigit() and parts[2].isdigit():
                out[parts[0][:44]].update(rx=int(parts[1]), tx=int(parts[2]))
    return list(out.values())


def iface_in_use(state: Path) -> str | None:
    try:
        root = Path(edgenode.Node(state).state['root'])
        return json.loads((root / 'current' / edgenet.NET_FILE).read_text()).get('iface')
    except (OSError, ValueError, KeyError, edgenode.NodeError):
        return None


def ship_status(state: Path, now: float | None = None) -> dict:
    """What the exit ships with each batch: its firewall's counters and the addresses it dropped, CrowdSec's bans (the 200 that end
    last), its certificates, its handshakes, whether it has the GeoIP databases, the serial in use, and what its path probe saw of the
    other exits (edgepath.py)."""
    now = now if now is not None else time.time()
    fw = drops.read(_tool('nft'), cn.TABLE)
    bans = bans_now(now)
    files = current_set(state) or {}
    try:
        applied = edgenode.Node(state).state.get('last_applied')
    except (edgenode.NodeError, OSError, ValueError):
        applied = None
    return {**fw, 'bans': [{'address': k, **v} for k, v in sorted(bans.items(), key=lambda kv: -kv[1]['until'])[:200]],
            'bans_total': len(bans), 'certs': [_with_attempt(cert_info(state, d['domain']), _cert_state(state).get(d['domain']))
                                               for d in _json(files, 'certs.json', {}).get('domains') or []],
            'handshakes': handshakes(iface_in_use(state)), 'devices': device_status(files), 'probes': probe_results(),
            'geoip': [p is not None for p in geoip_files(state)], 'applied': applied,
            'workers': exitworkers.status(files, now), 'device_dns': exitdoh.status(certs_dir(state), files),
            'site_certs': site_certs(state, files), 'paths': edgepath.read_state(run_dir()),
            'paths_file': edgepath.read_file_status(run_dir()), 'relay': relay_status(files, state), 'at': int(now)}


def relay_status(files: dict, state: Path) -> dict:
    """This exit as a relay: how many forwards its signed file gives, and why it is not taken or is stale."""
    forwards, why = relay_udp(files, state)
    return {'forwards': len(forwards), 'ports': sorted(x['port'] for x in forwards)[:200], 'note': why, 'published': relay_published()}


# ── probes of the other exits (exithealth.py on the controller judges them) ──
PROBE_TIMEOUT = 5
_PROBE_RE = re.compile(rb'HTTP/[0-9.]+ ([0-9]{3})')


def _probes_file() -> Path:
    return run_dir() / 'probes.json'


def probe(address: str, port: int, protocol: str, domain: str, timeout: float = PROBE_TIMEOUT) -> tuple[bool, str]:
    """One probe, as a visitor comes: a TCP connection to address:port and, for an HTTP resource, TLS with its name (the certificate is
    not checked: a placeholder is still an answer) and GET /. Up: connected (TCP), any HTTP answer but 502, 503 and 504, or a connection
    closed after the handshake (the rules' 444). Down: refused, timed out, a failed handshake, or 502, 503 or 504."""
    import ssl as ssl_
    try:
        sock = socket.create_connection((address, int(port)), timeout=timeout)
    except OSError as exc:
        return False, f'no connection: {type(exc).__name__}'
    try:
        if protocol not in cn.HTTP_PROTOCOLS:
            return True, 'connected'
        ctx = ssl_.SSLContext(ssl_.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl_.CERT_NONE
        try:
            sock = ctx.wrap_socket(sock, server_hostname=domain or None)
        except (OSError, ssl_.SSLError) as exc:
            return False, f'no TLS handshake: {type(exc).__name__}'
        try:
            sock.sendall(f'GET / HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: probe\r\nConnection: close\r\n\r\n'.encode('ascii', 'replace'))
            head = sock.recv(64)
        except (OSError, ssl_.SSLError) as exc:
            return True, f'closed after the handshake ({type(exc).__name__}): refused by its rules'
        if not head:
            return True, 'closed after the handshake: refused by its rules'
        m = _PROBE_RE.match(head)
        if not m:
            return False, 'not an HTTP answer'
        code = int(m.group(1))
        if code in (502, 503, 504):
            return False, f'HTTP {code}: its targets do not answer from there'
        return True, f'HTTP {code}'
    finally:
        try:
            sock.close()
        except OSError:
            pass


def probe_once(files: dict, now: float | None = None, run=probe) -> list[dict]:
    """Every probe probes.json asks for, at each exit's public address and at its edge network address, in parallel; kept in the run
    folder for the next status. Returns the results."""
    from concurrent.futures import ThreadPoolExecutor
    now = int(now if now is not None else time.time())
    cfg = _json(files, 'probes.json', {})
    jobs = []
    for p in (cfg.get('probes') or [])[:200]:
        if not isinstance(p, dict) or p.get('protocol') not in ('http', 'https', 'tcp') or type(p.get('port')) is not int:
            continue
        for path in ('public', 'mesh'):
            addr = p.get(path)
            if not isinstance(addr, str) or not addr:
                continue
            try:
                ipaddress.ip_address(addr)
            except ValueError:
                continue
            jobs.append((p, path, addr))
    results = []
    if jobs:
        with ThreadPoolExecutor(max_workers=min(16, len(jobs))) as pool:
            answers = pool.map(lambda j: run(j[2], j[0]['port'], j[0]['protocol'], str(j[0].get('domain') or '')), jobs)
            for (p, path, _addr), (ok, why) in zip(jobs, answers):
                results.append({'exit': p.get('exit'), 'resource': p.get('resource'), 'path': path, 'ok': bool(ok),
                                'detail': str(why)[:200], 'at': now})
    try:
        _write(_probes_file(), json.dumps(results), 0o644)
    except OSError:
        pass
    return results


def probe_results() -> list[dict]:
    try:
        v = json.loads(_probes_file().read_text())
        return v if isinstance(v, list) else []
    except (OSError, ValueError):
        return []


def _with_attempt(info: dict, last: dict | None) -> dict:
    """A certificate's state with its last failed try, for the controller's cert-failed alert."""
    if last and not last.get('ok', True):
        info = {**info, 'failed': str(last.get('why') or '')[:300], 'failed_at': int(last.get('at') or 0)}
    return info


# ── logs: 14 days ───────────────────────────────────────────────────
def rotate_logs(today: dt.date | None = None, dns_keep: int | None = None) -> list[str]:
    """Each log moved aside under yesterday's date and nginx reloaded (a reload also reopens ModSecurity's audit log); rotated files
    older than 14 days removed, the devices' DNS log's older than dns_keep days (its keep_days) when that is set."""
    today = today or dt.date.today()
    logs, said = logs_dir(), []
    stamp = (today - dt.timedelta(days=1)).isoformat()
    moved = False
    for name in LOGS:
        p = logs / name
        if p.exists() and p.stat().st_size and not (logs / f'{name}.{stamp}').exists():
            os.rename(p, logs / f'{name}.{stamp}')
            moved = True
    if moved:
        said.append(nginx_reload()[1])
    for p in logs.iterdir():
        base, _, day = p.name.rpartition('.')
        if base in LOGS:
            keep = min(dns_keep, KEEP_DAYS) if base == 'dns.json' and dns_keep else KEEP_DAYS
            try:
                if dt.date.fromisoformat(day) < today - dt.timedelta(days=keep):
                    p.unlink()
                    said.append(f'{p.name} removed (older than {keep} days)')
            except ValueError:
                pass
    return said


# ── the WAF's audit log, written without what the rules matched ─────
AUDIT_KEEP = ('message', 'ruleId', 'file', 'lineNumber', 'severity', 'ver', 'tags')


def audit_entry(raw: bytes) -> dict | None:
    """One audit entry as the exit keeps it: who, when, the method, host and path (never the query string), the status, and each
    rule that matched by id and message. What a rule matched ('match' and 'data', where a body's value can be) is dropped."""
    try:
        t = json.loads(raw)['transaction']
    except (ValueError, KeyError, TypeError):
        return None
    req, resp = t.get('request') or {}, t.get('response') or {}
    out = {'time': t.get('time_stamp'), 'id': t.get('unique_id'), 'client': t.get('client_ip'), 'blocked': bool(t.get('is_interrupted')),
           'method': req.get('method'), 'host': req.get('hostname'), 'path': str(req.get('uri') or '').split('?', 1)[0],
           'status': resp.get('http_code'),
           'rules': [{k: (m.get('details') or {}).get(k) if k != 'message' else m.get('message') for k in AUDIT_KEEP}
                     for m in t.get('messages') or []]}
    return out


class AuditSink:
    """A listener on 127.0.0.1 that ModSecurity posts its audit entries to (SecAuditLogType HTTPS). Each is written to
    modsec_audit.json as audit_entry() keeps it. If it is down, ModSecurity's post fails and nothing is written: never the raw entry."""

    def __init__(self, port: int | None = None):
        import http.server
        import threading
        path = lambda: logs_dir() / 'modsec_audit.json'      # noqa: E731 (the folder can be rotated under it)
        lock = threading.Lock()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get('Content-Length') or 0)
                entry = audit_entry(self.rfile.read(min(n, 4 << 20))) if 0 < n else None
                if entry is not None:
                    with lock, open(path(), 'a') as f:
                        f.write(json.dumps(entry, sort_keys=True) + '\n')
                self.send_response(200)
                self.send_header('Content-Length', '0')
                self.end_headers()

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', port or audit_port()), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, name='audit-sink', daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


# ── run ─────────────────────────────────────────────────────────────
def _token() -> str:
    if os.environ.get('STORAGEFORGE_EDGE_TOKEN'):
        return os.environ['STORAGEFORGE_EDGE_TOKEN'].strip()
    path = os.environ.get('STORAGEFORGE_EDGE_TOKEN_FILE')
    if path and Path(path).is_file():
        return Path(path).read_text().strip()
    raise ExitError('this exit has not joined yet: give it its one-time token in STORAGEFORGE_EDGE_TOKEN or the file named by '
                    'STORAGEFORGE_EDGE_TOKEN_FILE')


def start_nginx(out=sys.stderr) -> subprocess.Popen | None:
    nginx = _tool('nginx')
    if not nginx:
        print('edge exit: no nginx here, nothing will be served', file=out)
        return None
    conf = live_conf() / 'nginx.conf'
    return subprocess.Popen([nginx, '-e', 'stderr', '-c', str(conf), '-g', 'daemon off;'], stdin=subprocess.DEVNULL)


class Upkeep:
    """What the exit does between pulls, each at its own pace."""

    def __init__(self, state: Path, out=sys.stderr):
        self.state, self.out = state, out
        self.last: dict[str, float] = {}
        self.day = dt.date.today()

    def due(self, what: str, every: float, now: float) -> bool:
        if now - self.last.get(what, 0) >= every:
            self.last[what] = now
            return True
        return False

    def __call__(self, now: float | None = None) -> None:
        now = now if now is not None else time.time()
        said = []
        try:
            if self.due('crowdsec', CROWDSEC_EVERY, now):
                said.append(crowdsec_once(state=self.state))
            if dt.date.today() != self.day:
                self.day = dt.date.today()
                said += rotate_logs(self.day, exitdoh.keep_days(current_set(self.state) or {}))
                said.append(reload(self.state)[1])           # the day's map, and the WAF's detect end dates
            if self.due('certs', 600, now):
                said += certs_once(self.state, now)
            if self.due('geoip', 86400, now):
                said += geoip_once(self.state, now)
            pfiles = current_set(self.state) or {}
            pevery = _json(pfiles, 'probes.json', {}).get('every')
            if 'probes.json' in pfiles and self.due('probes', pevery if type(pevery) is int and pevery >= 5 else 30, now):
                bad = [r for r in probe_once(pfiles, now) if not r['ok']]
                if bad:
                    said.append(f"probes: {len(bad)} did not answer, as {bad[0]['exit']}/{bad[0]['resource']} "
                                f"({bad[0]['path']}): {bad[0]['detail']}")
        except (OSError, ValueError, ExitError, cn.CompileError) as exc:
            said.append(f'upkeep: {exc}')
        for s in said:
            if s:
                print(f'edge exit: {s}', file=self.out)


def _boot_firewall(info: dict, out) -> None:
    if info['k'] != 'exit':
        raise ExitError(f'the token is for a {info["k"]}, not an exit')
    ok, said = lockdown(info)
    print(f'edge exit: for its enrolment over the edge network: {said}', file=out)
    if not ok and not os.environ.get('STORAGEFORGE_EDGE_EXIT_NO_FIREWALL'):
        raise ExitError(said)


def stop_parts(proc, signin, secondary, doh, out=sys.stderr, pinauth=None) -> None:
    """What SIGTERM stops, nginx first. A part not made yet is None. The counts are flushed last and without waiting: the handler
    runs on the main thread, which may be inside the flush's lock."""
    if proc and proc.poll() is None:
        proc.send_signal(signal.SIGQUIT)
    signin.stop()
    if pinauth is not None:
        pinauth.close()
    if secondary is not None:
        secondary.stop()
    if doh is not None:
        try:
            doh.flush(force=True, wait=False)
        except (OSError, ValueError) as exc:
            print(f'edge exit: the devices\' DNS counts: {exc}', file=out)


def run(state: Path, root: str, every: float, out=sys.stderr) -> int:
    url = os.environ.get('STORAGEFORGE_EDGE_URL', '')
    ok, said = lockdown()
    print(f'edge exit: locked down first: {said}', file=out)
    if not ok and not os.environ.get('STORAGEFORGE_EDGE_EXIT_NO_FIREWALL'):
        return 1
    if not (state / 'node.json').exists():
        n = edgenode.join_with(state, _token(), root, url, prepare=lambda info: _boot_firewall(info, out), out=out)
        print(f'edge exit: joined as {n.name}; the controller\'s key {n.state["controller_fingerprint"][:16]}… is pinned', file=out)
        if n.state['kind'] != 'exit':
            raise ExitError(f'the token was for a {n.state["kind"]}, not an exit')
    n = edgenode.Node(state)
    n.on_switched = lambda: print(f'edge exit: the controller is reached over the edge network only now; {reload(state, Path(n.state["root"]))[1]}',
                                  file=out)
    edgenode.clear_ready(run_dir())
    (run_dir() / CROWDSEC_ANSWERED).unlink(missing_ok=True)      # what the bouncer of an earlier start did is not this one's
    failed_before = edgenode.failed_serial(n)
    started = reload(state, Path(n.state['root']))
    print(f'edge exit: {started[1]}', file=out)
    AuditSink()
    pinauth = exitpin.PinAuth(state)
    pinauth.start()
    try:
        pinauth.sync_files(current_set(state, Path(n.state['root'])))
    except (exitpin.PinError, OSError, ValueError) as exc:
        print(f'edge exit: pin auth: {exc}', file=out)
    proc = start_nginx(out)
    signin = Signin(state, out)

    secondary = doh = None
    probe = edgepath.Agent(run_dir(), out)

    def _stop(*_):
        probe.stop()
        stop_parts(proc, signin, secondary, doh, out, pinauth=pinauth)
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, _stop)
    back = n.restore()
    if back is not None:
        print(f'edge exit: the edge network: {back[1]}', file=out)
    upkeep = Upkeep(state, out)
    transport = n.transport()
    shipper = logship.Shipper(state, logs_dir(), lambda: ship_status(state))
    dns = clientdns.Resolver()
    secondary = exitdns.Secondary(state, run_dir(), out)
    doh = exitdoh.Service(dns, certs_dir(state), logs_dir(), out)
    while True:
        pulled = False
        try:
            result = n.pull_once(transport)
            pulled = edgenode.reached(result)
            print(f'{n.name}: {"ok" if result["ok"] else "failed"}: {result["reason"].splitlines()[0]}', file=out)
        except (OSError, ValueError, edgenode.NodeError) as exc:
            print(f'{n.name}: the controller could not be reached: {exc}', file=out)
        if proc and proc.poll() is not None:
            print(f'edge exit: nginx stopped ({proc.returncode}): starting it again', file=out)
            proc = start_nginx(out)
        try:
            said = signin.sync(current_set(state, Path(n.state['root'])))
            if said:
                print(f'edge exit: {said}', file=out)
        except (ExitError, OSError, ValueError) as exc:
            print(f'edge exit: sign-in: {exc}', file=out)
        try:
            applied = clients_applied().read_text() if clients_applied().exists() else None
            said = dns.sync(edgedevices.parse_clients(applied) if applied else None)
            if said:
                print(f'edge exit: {said}', file=out)
        except (edgedevices.DeviceError, OSError, ValueError) as exc:
            print(f'edge exit: the devices\' DNS: {exc}', file=out)
        try:
            files = current_set(state, Path(n.state['root'])) or {}
            try:
                pinauth.sync_files(files)
            except (exitpin.PinError, OSError, ValueError) as exc:
                print(f'edge exit: pin auth: {exc}', file=out)
            dns.zones = exitdns.parse_internal(files.get('internal.json'))
            try:
                dcfg = exitdoh.parse(files.get(exitdoh.FILE), n.name)
            except exitdoh.DohError as exc:
                dcfg = None
                print(f'edge exit: the devices\' encrypted DNS: {exc}', file=out)
            dns.service = dcfg['name'] if dcfg else None
            dns.tls_upstreams = dcfg['upstream'] if dcfg else []
            applied = clients_applied().read_text() if clients_applied().exists() else None
            said = doh.sync(dcfg, edgedevices.parse_clients(applied) if applied and dcfg else None)
            if said:
                print(f'edge exit: {said}', file=out)
            doh.flush()
            sealer = seal.load(state / 'seal.key') if (state / 'seal.key').exists() else None
            said = secondary.sync(files, sealer, n.name)
            if said:
                print(f'edge exit: {said}', file=out)
        except (exitdns.DnsConfError, seal.SealError, OSError, ValueError) as exc:
            print(f'edge exit: DNS: {exc}', file=out)
        upkeep()
        probe.sync(Path(n.state['root']) / 'current', n.name, 'exit', n.state.get('controller_public'))
        try:
            for said in exitworkers.upkeep(state, n, transport, current_set(state, Path(n.state['root'])) or {}, logs_dir()):
                print(f'edge exit: {said}', file=out)
        except (exitworkers.ExitWorkerError, OSError, ValueError, edgenode.NodeError) as exc:
            print(f'edge exit: workers: {exc}', file=out)
        try:
            shipped = shipper.once(n, transport)
            if shipped is not None and not shipped['ok']:
                print(f'{n.name}: its logs were not taken ({shipped["status"]}): {shipped["error"]}', file=out)
        except (OSError, ValueError, edgenode.NodeError) as exc:
            print(f'{n.name}: its logs could not be shipped: {exc}', file=out)
        try:
            edgenode.mark_ready(run_dir(), n, started, failed_before, pulled)
        except OSError as exc:
            print(f'edge exit: its readiness could not be written: {exc}', file=out)
        time.sleep(every)


# ── selftest: the image checks the compiler against its own nginx ──
def sample_set(now: int | None = None) -> dict[str, str]:
    """A set with an HTTP resource that uses every kind of match, a second on HTTPS behind it, and a TCP one."""
    now = now or int(time.time())
    lists = {'office': ['192.0.2.0/24', 'country:DE', 'asn:3320'], 'empty': []}
    web = {'name': 'web', 'domain': 'web.example.test', 'protocol': 'http', 'waf_mode': 'block', 'paranoia': 1, 'login': 'none',
           'rate_limit': '20r/s', 'balance': 'least_conn', 'exclusions': [942100],
           'targets': [{'address': '10.99.0.2', 'port': 20000, 'weight': 2, 'site': 'home'},
                       {'address': '10.99.0.3', 'port': 20000, 'weight': 1, 'backup': True, 'site': 'lab'}],
           'rules': [{'action': 'deny', 'match': {'source': ['203.0.113.0/24']}, 'close': True},
                     {'action': 'deny', 'match': {'country': ['RU'], 'asn': [64512]}},
                     {'action': 'allow-no-login', 'match': {'source': ['any'], 'path_exact': '/health', 'methods': ['GET', 'HEAD']}},
                     {'action': 'allow', 'match': {'source': ['@office'], 'days': ['mon', 'tue'], 'hours': '22:00-06:30',
                                                   'path': '/api/', 'hosts': ['web.example.test', '*.example.test']}},
                     {'action': 'require-group', 'match': {'source': ['any'], 'path_regex': '^/admin(/|$)'}, 'groups': ['admins']},
                     {'action': 'allow', 'match': {'source': ['@empty']}},
                     {'action': 'allow', 'match': {'source': ['2001:db8::/32', '198.51.100.7']}}]}
    app = {'name': 'app', 'domain': 'app.example.test', 'protocol': 'https', 'waf_mode': 'detect', 'detect_until': now + 86400,
           'paranoia': 2, 'login': 'authelia', 'targets': [{'address': '10.99.0.2', 'port': 20001, 'site': 'home'}],
           'rules': [{'action': 'allow', 'match': {'source': ['any']}}]}
    empty = {'name': 'nothing', 'domain': 'nothing.example.test', 'protocol': 'http', 'targets': [], 'rules': []}
    ssh = {'name': 'ssh', 'protocol': 'tcp', 'port': 2222, 'balance': 'ip_hash',
           'targets': [{'address': '10.99.0.2', 'port': 20002, 'site': 'home'}],
           'rules': [{'action': 'allow', 'match': {'source': ['192.0.2.0/24', '198.51.100.0/24'], 'hours': '08:00-18:00'}}]}
    client = {'address': '172.29.160.1', 'range': '172.29.160.0/24'}
    devices = {'alex-phone': {'address': '172.29.160.2', 'owner': 'alex', 'groups': ['family']}}
    nas = {'name': 'nas', 'domain': 'nas.edge.internal', 'protocol': 'http', 'audience': 'private', 'clients': devices,
           'targets': [{'address': '10.99.0.2', 'port': 20003, 'site': 'home'}],
           'rules': [{'action': 'allow', 'match': {'device': ['group:family']}}, {'action': 'allow', 'match': {'user': ['alex']}}]}
    git = {'name': 'git', 'protocol': 'tcp', 'port': 2223, 'audience': 'private', 'clients': devices,
           'targets': [{'address': '10.99.0.2', 'port': 20004, 'site': 'home'}],
           'rules': [{'action': 'allow', 'match': {'device': ['alex-phone']}}]}
    portal = {'portal': 'signin.example.test', 'cookie_domain': 'example.test'}
    web['signin'] = app['signin'] = portal
    app['forward_identity'] = True
    # workers: web's fails open, with an outbound host and its Durable Objects at home here; app's fails closed and forwards its
    # Durable Objects to another exit (exitworkers.py, compile_workers.py)
    from . import compile_workers as cw
    hello = {'main': 'index.js', 'compatibility_date': '2026-11-01', 'outbound': ['api.example.test'],
             'modules': [{'name': 'index.js', 'type': 'esm', 'content': 'export class Counter { async fetch() { return new Response("1"); } }\n'
                          'export default { async fetch(req, env) { return env.ORIGIN.fetch(req); } };\n'},
                         {'name': 'data.json', 'type': 'json', 'content': '{"a": 1}'}],
             'durable_objects': [{'binding': 'COUNTER', 'class': 'Counter'}], 'vars': {'GREETING': 'hello'}}
    web['worker'] = cw.attachment('web', 0, 'hello', 1, hello, 'open', 3000, 64, {'key': '0' * 32, 'epoch': 1, 'home': True, 'restore': None})
    app['worker'] = cw.attachment('app', 1, 'hello', 1, hello, 'closed', 5000, 128,
                                  {'key': '0' * 32, 'epoch': 1, 'home': False, 'home_address': '10.99.0.9'}, egress_first=1)
    files = {'nginx.conf': cn.main_conf(), **cn.common_files(), **cn.error_pages('')}
    files['workers.json'] = json.dumps({'version': 1, 'attachments': [web['worker'], app['worker']]})
    for m in hello['modules']:
        files[f'workers/hello/1/{m["name"]}'] = m['content']
    files['http/_workers.conf'] = cw.workers_conf(
        [web['worker'], app['worker']],
        {'web': {'scheme': 'http', 'stem': cn.var('web'), 'sni': 'web.example.test', 'identity': False},
         'app': {'scheme': 'https', 'stem': cn.var('app'), 'sni': 'app.example.test', 'identity': True}},
        {'web': ['10.99.0.9'], 'app': ['10.99.0.9']})
    for r in (web, app, empty, nas):
        files[f'http/{r["name"]}.conf'] = cn.http_conf(r, lists, now, client)
        files[f'modsec/{r["name"]}.conf'] = cn.modsec_conf(r, now)
    files['http/_clients.conf'] = cn.clients_conf(client)
    files['stream/ssh.conf'] = cn.stream_conf(ssh, lists)
    files['stream/git.conf'] = cn.stream_conf(git, lists, client)
    # the devices' encrypted DNS, published, with the exit's own authority (devicedns.py, exitdoh.py)
    dns = {'name': 'dns.edge.internal', 'cert': 'dns.edge.internal', 'public': True, 'auth': 'token'}
    files['http/_dns.conf'] = cn.dns_http_conf(dns, client)
    files['stream/_dns.conf'] = cn.dns_stream_conf(dns, client)
    files[exitdoh.FILE] = json.dumps({'version': 1, 'exit': 'selftest', 'name': dns['name'], 'cert': {'folder': dns['name'], 'kind': 'private'},
                                      'auth': 'token', 'public': True, 'tokens': {'0' * 64: 'alex-phone'}, 'devices': {'172.29.160.2': 'alex-phone'},
                                      'log': {'names': False, 'keep_days': 7}, 'upstream': []})
    files['firewall.json'] = json.dumps({'iface': 'sfe-0123abcd', 'wg_port': 51820, 'gate': cn.gate([web, app, ssh], lists), 'dns_public': True,
                                         'stream': [['tcp', 2222]], 'targets': [['10.99.0.2', 20000], ['10.99.0.3', 20000]],
                                         'clients': {'iface': 'sfc-0123abcd', 'address': client['address'], 'range': '172.29.160.0/20',
                                                     'port': 51821, 'tcp': [2223, 853], 'udp': []},
                                         'controller_net': ['10.99.0.1', 8470], 'relay': ['10.99.0.2', '10.99.0.3'], 'workers': True})
    files['certs.json'] = json.dumps({'domains': [{'domain': d} for d in ('web.example.test', 'app.example.test', 'nothing.example.test',
                                                                            'signin.example.test')]
                                      + [{'domain': 'nas.edge.internal', 'role': 'private', 'private': True},
                                         {'domain': dns['name'], 'names': [dns['name'], f'*.{dns["name"]}'], 'role': 'private', 'private': True,
                                          'dns_ca': True}]})
    files[edgedevices.FILE] = edgedevices.config_text({
        'version': 1, 'exit': 'selftest', 'iface': 'sfc-0123abcd', 'address': client['address'], 'prefix': 24, 'port': 51821,
        'range': client['range'], 'names': {'git.edge.internal': client['address'], 'nas.edge.internal': client['address']},
        'peers': []})
    files['authelia/access_control.yml'] = cn.authelia_yaml(cn.authelia_access_control([web, app], lists))
    files['http/_signin.conf'] = cn.portal_conf(portal, [web, app], lists)
    files['modsec/_signin.conf'] = cn.portal_modsec_conf(portal, now)
    files['authelia/login.json'] = json.dumps({'portal': portal['portal'], 'cookie_domain': portal['cookie_domain'], 'name': '',
                                               'logo': '', 'favicon': '', 'users': None})
    return files


def selftest(out=sys.stdout) -> int:
    tmp = Path(tempfile.mkdtemp(prefix='edge-exit-selftest-'))
    os.chmod(tmp, 0o711)                       # the sign-in's uid passes through to the sample's state, as it does to the real one
    try:
        os.environ.setdefault('STORAGEFORGE_EDGE_EXIT_RUN', str(tmp / 'run'))
        # nginx -t binds what it listens on: the workers' listeners on loopback, which every build and test has, so http/_workers.conf
        # is checked as it is rather than left out for want of the workers network
        os.environ['STORAGEFORGE_EDGE_WORKER_EXIT_ADDR'] = '127.0.0.1'
        os.environ.setdefault('STORAGEFORGE_EDGE_WORKER_ADDR', '127.0.0.2')
        os.environ['STORAGEFORGE_EDGE_EXIT_LOGS'] = str(tmp / 'logs')
        state = tmp / 'state'
        state.mkdir()
        # first as a new exit is, with no GeoIP database, then with both: nginx reads other lines then, and refuses the whole set when
        # it does not take one
        geoip = {'country.mmdb': samplemmdb.country({'192.0.2.0/24': 'DE'}), 'asn.mmdb': samplemmdb.asn({'192.0.2.0/24': (64500, 'Sample')})}
        for label, files, databases in (('the sample set', sample_set(), {}), ('the empty set', empty_set(), {}),
                                        ('the sample set with GeoIP', sample_set(), geoip)):
            folder = tmp / label.replace(' ', '-')
            for rel, text in files.items():
                _write(folder / 'exit' / rel, text)
            for name, data in databases.items():
                _write(state / 'geoip' / name, data, 0o600)
            ok, said = check(folder, state, firewall_rights=False, signin_name='selftest')
            print(f'{label}: {said}', file=out)
            if not ok:
                return 1
        if _tool('nginx') is None:
            print('selftest: no nginx here', file=out)
            return 1
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ── status ──────────────────────────────────────────────────────────
def status(state: Path) -> dict:
    n = edgenode.Node(state)
    out = {'node': n.name, 'kind': n.state['kind'], 'last_applied': n.state.get('last_applied'), 'last_failed': n.state.get('last_failed'),
           'counters': None, 'certificates': [], 'geoip': [p is not None for p in geoip_files(state)]}
    files = current_set(state) or {}
    out['certificates'] = [cert_info(state, d['domain']) for d in _json(files, 'certs.json', {}).get('domains') or []]
    fw = drops.read(_tool('nft'), cn.TABLE, top=20)
    out['counters'] = fw['counters'] or None
    out['dropped_in'], out['dropped_out'] = fw['dropped_in'], fw['dropped_out']
    out['bans'] = len(bans_now())
    return out


def route(state: Path, name: str) -> tuple[bool, str]:
    files = current_set(state) or {}
    rel = f'http/{name}.conf' if f'http/{name}.conf' in files else f'stream/{name}.conf' if f'stream/{name}.conf' in files else None
    if rel is None:
        return False, f'{name} is not in the set in use: the controller has not given this exit that resource yet'
    said = [f'{name} is served ({rel})']
    meta = _json(files, 'exit.json', {})
    for r in meta.get('resources') or []:
        if r.get('name') == name and r.get('domain'):
            c = cert_info(state, r['domain'])
            said.append(f'certificate: {c["state"]}')
    return True, '; '.join(said)


# ── ready: what the host's updater waits for after it restarts the exit ──
def nginx_answers(port: int = 80, timeout: float = 15) -> tuple[bool, str]:
    """Whether nginx answers HTTP on this exit's port 80: a certificate check's path, which every set serves (common/acme.conf),
    for a name it does not serve, so no resource and no target is asked."""
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=timeout) as s:
            s.sendall(b'GET /.well-known/acme-challenge/sfe-ready HTTP/1.0\r\nHost: sfe-ready.invalid\r\n\r\n')
            first = s.recv(64)
    except OSError as exc:
        return False, f'nothing answers on port {port}: {exc}'
    if not first.startswith(b'HTTP/'):
        return False, f'port {port} answered, but not with HTTP'
    line = first.split(b'\r\n')[0].decode('ascii', 'replace')[:40]
    return True, f'nginx answers on port {port} ({line})'


def waf_answers(port: int | None = None, timeout: float = 15) -> tuple[bool, str]:
    """Whether ModSecurity is loaded in the nginx that runs, and blocks: the exit's own probe server (http/_ready.conf, written at
    render) must answer its test request with 403, which only ModSecurity's rule gives (anything else there is 404). nginx without the module, or with the engine
    off, answers otherwise or not at all (issue #35)."""
    port = port or waf_ready_port()
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=timeout) as s:
            s.sendall(f'GET /sfe-ready HTTP/1.0\r\nHost: sfe-ready.invalid\r\n{cn.WAF_READY_HEADER}: waf\r\n\r\n'.encode())
            first = s.recv(64)
    except OSError as exc:
        return False, f'its ModSecurity probe does not answer on port {port}: {exc}'
    line = first.split(b'\r\n')[0].decode('ascii', 'replace')[:40]
    if not re.match(rf'HTTP/1\.[01] {cn.WAF_READY_STATUS}\b', line):
        return False, f'ModSecurity did not block its test request ({line or "no answer"}): the WAF is not loaded or not on'
    return True, f'ModSecurity blocks its test request ({line})'


def bouncer_answers(now: float | None = None) -> tuple[bool, str]:
    """Whether CrowdSec's bouncer works in this start of the exit: it has its key, the firewall has CrowdSec's sets, and since the
    loop started CrowdSec answered lately and its bans went into the firewall (CROWDSEC_ANSWERED, at most six polls old). An exit
    whose bouncer does not run would serve without CrowdSec's bans (issue #35)."""
    key_file = os.environ.get('STORAGEFORGE_EDGE_EXIT_CROWDSEC_KEY_FILE')
    if not key_file:
        return False, 'no CrowdSec bouncer key is given (STORAGEFORGE_EDGE_EXIT_CROWDSEC_KEY_FILE): the bouncer is off'
    if _crowdsec_key() is None:
        return False, f'the CrowdSec bouncer key {key_file} is missing: the bouncer is off'
    nft = _tool('nft')
    if nft and not os.environ.get('STORAGEFORGE_EDGE_EXIT_NO_FIREWALL'):
        for v in (4, 6):
            code, out = _call([nft, 'list', 'set', 'inet', cn.TABLE, f'crowdsec_v{v}'], timeout=15)
            if code:
                return False, f'the firewall has no set crowdsec_v{v} for CrowdSec\'s bans: {out.strip()[:120]}'
    try:
        age = (time.time() if now is None else now) - (run_dir() / CROWDSEC_ANSWERED).stat().st_mtime
    except FileNotFoundError:
        return False, 'CrowdSec has not answered the bouncer since the exit started'
    if age > 6 * CROWDSEC_EVERY:
        return False, f'CrowdSec has not answered the bouncer for {int(age)} seconds'
    return True, f'the CrowdSec bouncer was answered {int(max(age, 0))} seconds ago'


def soa_query(zone: str, qid: int) -> bytes:
    labels = [part.encode('idna') for part in zone.rstrip('.').split('.') if part]
    return (qid.to_bytes(2, 'big') + b'\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00'
            + b''.join(bytes([len(part)]) + part for part in labels) + b'\x00' + b'\x00\x06\x00\x01')


def nameserver_answers(state: Path, port: int = exitdns.PORT, timeout: float = 5) -> tuple[bool, str]:
    """Whether NSD answers on port 5300 (published as 53), with authority, for the SOA of a domain the set in use gives this exit.
    An exit given no domain yet has nothing to answer for: NSD is not started then, and that is not a fault."""
    files = current_set(state) or {}
    text = files.get(exitdns.FILE)
    if not text:
        return True, 'the set in use gives this exit no domain: nothing to answer for yet'
    try:
        zones = [z['name'] for z in exitdns.parse(text)['zones']]
    except (exitdns.DnsConfError, KeyError, TypeError) as exc:
        return False, f'{exitdns.FILE}: {exc}'
    if not zones:
        return True, 'the set in use gives this exit no domain: nothing to answer for yet'
    zone = zones[0]
    qid = int.from_bytes(os.urandom(2), 'big')
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect(('127.0.0.1', port))
            s.send(soa_query(zone, qid))
            got = s.recv(4096)
    except (OSError, UnicodeError) as exc:
        return False, f'NSD does not answer on port {port} for {zone}: {exc}'
    if len(got) < 12 or int.from_bytes(got[:2], 'big') != qid or not got[2] & 0x80:
        return False, f'port {port} gave no answer to the question for {zone}'
    rcode, aa = got[3] & 0x0F, bool(got[2] & 0x04)
    if rcode != 0 or not aa:
        return False, f'NSD answers for {zone} without authority (rcode {rcode}): it has not taken the zone'
    return True, f'NSD answers on port {port} for {zone}, with authority'


def ready(state: Path, nameserver: bool, out=None) -> int:
    """`ready`: the exit is serving as this release, which docker/update/storageforge-update waits for before it keeps a release:
    its loop has run since it started and lately, it took the set in use at the start and the newest bundle since, nginx
    answers, ModSecurity blocks its test request (waf_answers), CrowdSec's bouncer works (bouncer_answers), and with --nameserver (the exit publishes 53: compose.nameserver.yml) NSD answers for its domains. Exit status 1
    at the first that does not hold."""
    n = edgenode.Node(state)
    every = float(_env('STORAGEFORGE_EDGE_PULL_EVERY', '60'))
    seen = {}

    def bundle():
        ok, why, data = edgenode.loop_ready(run_dir(), n, every)
        seen.update(data)
        return ok, why
    checks = [('bundle', bundle), ('nginx', nginx_answers), ('waf', waf_answers), ('crowdsec', bouncer_answers)]
    if nameserver:
        checks.append(('nameserver', lambda: nameserver_answers(state)))
    return edgenode.ready_cmd(checks, out, (seen, every))


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog='storageforge-edge-exit', description='The exit.')
    p.add_argument('--state', help=f'its state folder (default $STORAGEFORGE_EDGE_NODE_STATE or {DEFAULT_STATE})')
    sub = p.add_subparsers(dest='cmd', required=True)
    r = sub.add_parser('run', help='lock down, join once, then pull and serve for ever')
    r.add_argument('--root', default=_env('STORAGEFORGE_EDGE_NODE_ROOT', DEFAULT_ROOT))
    r.add_argument('--every', type=float, default=float(_env('STORAGEFORGE_EDGE_PULL_EVERY', '60')))
    c = sub.add_parser('check', help='check a staged set (a bundle\'s check)')
    c.add_argument('folder')
    sub.add_parser('reload', help='the firewall and nginx from the set in use (a bundle\'s reload)')
    ce = sub.add_parser('cert', help='certificates').add_subparsers(dest='sub', required=True)
    ce.add_parser('issue', help='ask the authority for a certificate now').add_argument('domain')
    ce.add_parser('list', help='each domain\'s certificate')
    sub.add_parser('route', help='whether a resource is served here').add_argument('name')
    ad = sub.add_parser('acme-dns', help='acme.sh\'s DNS hook: the controller writes or removes a proof\'s TXT record')
    ad.add_argument('op', choices=('add', 'rm'))
    ad.add_argument('name')
    ad.add_argument('value')
    sub.add_parser('pull-once', help='fetch, verify and apply the newest bundle, and report')
    sub.add_parser('selftest', help='compile a sample and check it with this nginx')
    sub.add_parser('status', help='the node, the firewall\'s counters and the certificates')
    lg = sub.add_parser('login', help='the sign-in (this exit\'s Authelia)').add_subparsers(dest='sub', required=True)
    lg.add_parser('codes', help='the one-time codes it wrote: registering a second factor on the portal asks for one')
    lg.add_parser('totp', help='make a TOTP secret for a user here, and show it once').add_argument('user')
    edgenode.add_release_parser(sub)
    sub.add_parser('ready', help='whether this exit serves as its release should (for the updater)').add_argument(
        '--nameserver', action='store_true', help='it publishes 53: NSD must answer for its domains')
    args = p.parse_args(argv)
    state = state_path(args.state)
    if args.cmd == 'release':
        return edgenode.release_args(state, args)
    if args.cmd == 'ready':
        try:
            return ready(state, args.nameserver)
        except (edgenode.NodeError, OSError, ValueError, KeyError) as exc:
            print(f'not ready: {exc}')
            return 1
    try:
        if args.cmd == 'selftest':
            return selftest()
        if args.cmd == 'run':
            return run(state, args.root, args.every)
        if args.cmd == 'check':
            ok, said = check(args.folder, state)
            print(said)
            return 0 if ok else 1
        if args.cmd == 'reload':
            ok, said = reload(state)
            print(said)
            return 0 if ok else 1
        if args.cmd == 'cert':
            if args.sub == 'list':
                files = current_set(state) or {}
                print(json.dumps([cert_info(state, d['domain']) for d in _json(files, 'certs.json', {}).get('domains') or []], indent=1))
                return 0
            said = certs_once(state, force=[args.domain])
            print('\n'.join(said) or f'{args.domain} is not a domain of the set in use')
            return 0 if cert_info(state, args.domain).get('state') == 'issued' else 1
        if args.cmd == 'route':
            ok, said = route(state, args.name)
            print(said)
            return 0 if ok else 1
        if args.cmd == 'login':
            return signin_cmd(state, args)
        if args.cmd == 'acme-dns':
            ok, said = acme_dns(state, args.op, args.name, args.value)
            print(said)
            return 0 if ok else 1
        if args.cmd == 'pull-once':
            n = edgenode.Node(state)
            result = n.pull_once(n.transport())
            print(json.dumps(result, indent=1))
            return 0 if result['ok'] else 1
        print(json.dumps(status(state), indent=1, sort_keys=True))
        return 0
    except (ExitError, edgenode.NodeError, cn.CompileError, tokens.TokenError, keys.EdgeSignError, OSError) as exc:
        print(f'edge exit: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
