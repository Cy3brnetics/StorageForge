"""storageforge-edge-site: the site connector (the SF Edge design, "The site connector"). It runs in its own container on a site's
network (docker/edge-site/), as a node of kind site (node.py): it enrols once with a one-time token, pulls signed bundles, brings
the edge network up, and forwards to the targets of the resources it serves, and to nothing else.

    run            what the container runs: the firewall locked down first (only the controller and DNS out, nothing in), then
                   join when it has not (the token from $STORAGEFORGE_EDGE_TOKEN or the file $STORAGEFORGE_EDGE_TOKEN_FILE),
                   nginx started with nothing to forward, the set in use brought back (network, firewall, nginx), then pulls
                   for ever
    check DIR      a bundle's check (edgesites.CHECK): DIR/targets.conf is read strictly, and the firewall and nginx made from it
                   are checked (nft -c, nginx -t) before the node takes the bundle
    reload         a bundle's reload (edgesites.RELOAD): the firewall loaded from the set in use, as one transaction, then nginx
                   told to reload
    render [FILE]  prints the firewall and nginx configuration a targets.conf makes
    status         the node, and the firewall's counters
    link ...       the edge controller's own link to the edge network, from the same image (link.py)

The firewall is made from targets.conf and nothing else (edgesites.nft_ruleset): whatever nginx is told, the only ways in are
WireGuard from the exits and, on the edge interface, each exit to the ports of its own targets; the only ways out are the targets,
the controller and DNS. Everything else is dropped, counted and logged at a limited rate, its address noted in the table's drop sets
(drops.py), which the connector ships to the controller with its status. The path probe (edgepath.py) runs beside it, observing
only: it pings its exits over the edge interface, and what it saw goes with the status.

With site/dns.json in the set (sitedns.py), the connector also runs the LAN's DNS (SiteDns: clientdns.Resolver and exitdoh.Service
with front direct): plain DNS, DNS over TLS and DNS over HTTPS on 10053, 10853 and 10443 inside the container, which
compose.dns.yml publishes on the LAN address only; the firewall lets the LAN ranges in on the LAN side. It answers from the set in
use with the controller away, says stale after valid_days without it, and its counts go to logs/dns.json, shipped as kind dns.
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

from . import clientdns, drops, edgenet, edgepath, edgesites, exitdns, exitdoh, keys, logship, node as edgenode, sitedns, tokens

DEFAULT_STATE = '/var/lib/storageforge-edge-site'
DEFAULT_ROOT = '/etc/storageforge-edge'
DEFAULT_RUN = '/run/storageforge-edge-site'


class SiteError(RuntimeError):
    pass


def _env(name: str, default: str) -> str:
    return os.environ.get(name) or default


def state_path(args_state=None) -> Path:
    return Path(args_state or _env('STORAGEFORGE_EDGE_NODE_STATE', DEFAULT_STATE))


def run_dir() -> Path:
    path = Path(_env('STORAGEFORGE_EDGE_SITE_RUN', DEFAULT_RUN))
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def _tool(name: str) -> str | None:
    return shutil.which(_env(f'STORAGEFORGE_EDGE_SITE_{name.upper()}', name))


def _call(argv: list[str]) -> tuple[int, str]:
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, check=False)
    except subprocess.TimeoutExpired:
        return 124, f'{argv[0]}: still running after 60 s'
    return done.returncode, done.stdout.decode('utf-8', 'replace')[-1500:]


# ── where it may reach besides its targets ──────────────────────────
def controller_addresses(url: str) -> list[tuple[str, int]]:
    """(address, port) of the controller's API, for the firewall's way out. A name is looked up now (Docker's own resolver, on
    loopback, answers): the addresses it has at this moment are the ones let through, until the next reload."""
    parts = urllib.parse.urlsplit(url or '')
    if not parts.hostname:
        return []
    port = parts.port or 443
    try:
        return [(str(ipaddress.ip_address(parts.hostname)), port)]
    except ValueError:
        pass
    try:
        found = socket.getaddrinfo(parts.hostname, port, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return sorted({(a[4][0].split('%')[0], port) for a in found})


def resolvers(path: str = '/etc/resolv.conf') -> list[str]:
    """The DNS servers outside the container: a loopback one (Docker's own) needs no rule."""
    out = []
    try:
        lines = Path(path).read_text().splitlines()
    except OSError:
        return []
    for line in lines:
        w = line.split()
        if len(w) >= 2 and w[0] == 'nameserver':
            try:
                ip = ipaddress.ip_address(w[1].split('%')[0])
            except ValueError:
                continue
            if not ip.is_loopback and str(ip) not in out:
                out.append(str(ip))
    return out


def _controller_urls(state: Path) -> list[str]:
    """Where the connector calls its controller now: its controller_url, and the URL it enrolled at while it still falls back to it."""
    try:
        st = json.loads(keys.read_private(state / 'node.json', 1024 * 1024))
        return [u for u in (st.get('controller_url'), st.get('fallback_url')) if u]
    except (OSError, ValueError, keys.EdgeSignError):
        url = os.environ.get('STORAGEFORGE_EDGE_URL', '')
        return [url] if url else []


def _controller_url(state: Path) -> str:
    urls = _controller_urls(state)
    return urls[0] if urls else ''


def tunnel_of(folder: Path | None) -> tuple[str, int] | None:
    """The controller's address and API port on the edge network, from a set's sfedge/controller.json."""
    if folder is None:
        return None
    try:
        return edgenet.parse_controller((Path(folder) / edgenet.CTL_FILE).read_text())
    except OSError:
        return None


def net_of(folder: Path | None) -> dict | None:
    if folder is None:
        return None
    try:
        return edgesites.net_of((Path(folder) / edgenet.NET_FILE).read_text())
    except OSError:
        return None


def dns_ports() -> dict:
    """The LAN's DNS listeners inside the container (compose.dns.yml publishes them on the LAN address)."""
    return {k: int(_env(f'STORAGEFORGE_EDGE_SITE_{k.upper()}_PORT', str(v))) for k, v in sitedns.PORTS.items()}


def dns_address() -> str:
    """Where the LAN's DNS listens inside the container: $STORAGEFORGE_EDGE_SITE_DNS_ADDRESS, else the container's address on its
    default route (the Docker network the host's published ports are passed on to), never the edge interface. Asked of the kernel
    with a UDP socket connected to a documentation address: nothing is sent. 0.0.0.0 only when there is no route at all."""
    got = os.environ.get('STORAGEFORGE_EDGE_SITE_DNS_ADDRESS')
    if got:
        return got
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(('192.0.2.1', 9))
            return s.getsockname()[0]
    except OSError:
        return '0.0.0.0'


def own_networks(run=None) -> list[str]:
    """The networks of the container's own interfaces but loopback and the edge network's (its Docker networks): no LAN range may
    meet one."""
    ip = _tool('ip')
    if not ip:
        return []
    code, text = (run or _call)([ip, '-j', 'addr', 'show'])
    try:
        links = json.loads(text) if code == 0 else []
    except ValueError:
        return []
    out = []
    for link in links if isinstance(links, list) else []:
        name = str(link.get('ifname') or '')
        if name == 'lo' or name.startswith('sfe-'):
            continue
        for a in link.get('addr_info') or []:
            try:
                n = ipaddress.ip_interface(f'{a["local"]}/{a["prefixlen"]}').network
            except (KeyError, ValueError):
                continue
            if not n.is_link_local and str(n) not in out:
                out.append(str(n))
    return out


def dns_of(folder: Path | None, node: str | None = None, avoid=None) -> dict | None:
    """The set's site/dns.json, checked (sitedns.parse), or None when it has none. SiteDnsError when it is not one to take."""
    if folder is None:
        return None
    text = sitedns.files_of(folder).get(sitedns.FILE)
    return sitedns.parse(text, node, own_networks() if avoid is None else avoid) if text else None


def render(text: str, state: Path, folder: Path | None = None) -> tuple[dict, str, str]:
    """(parsed, nft ruleset, nginx configuration) from a targets.conf's text; folder: the set it is in (its net.json and
    controller.json: the exits it dials, and the controller on the edge network; site/dns.json: the LAN's DNS)."""
    t = edgesites.parse_targets(text)
    tunnel, net = tunnel_of(folder), net_of(folder)
    urls = sorted({a for u in _controller_urls(state) for a in controller_addresses(u)} - ({tunnel} if tunnel else set()))
    if t['off']:
        ruleset = edgesites.lockdown_ruleset(urls, resolvers(), tunnel=tunnel, net=net)
    else:
        try:
            dns = edgesites.dns_part(dns_of(folder, t['site']), dns_ports())
        except sitedns.SiteDnsError:
            dns = None                    # check() refuses such a set; one in use anyway lets no DNS in
        ring_paths, relay = ring_of(folder, state, t['site'])
        ruleset = edgesites.nft_ruleset(t, urls, resolvers(), tunnel, (net or {}).get('peers', ()), dns, ring_paths, relay)
    conf = nginx_conf(t)
    return t, ruleset, conf


def ring_of(folder: Path | None, state: Path, site: str) -> tuple[dict | None, list]:
    """(the set's signed paths, its forwards as a relay), each taken only when the controller key this connector pinned signed it
    (edgepath.verify_doc). A paths file that does not verify leaves the last one that did, as the probe does; a relay file that does
    not verify forwards nothing. Past its expiry each is still used."""
    public = edgepath.controller_public(state)
    # the paths as the probe takes them (the last that verified, when a new one does not), so its egress matches what it steers
    paths, _ = edgepath.signed_kept(folder, run_dir(), edgepath.PATHS_FILE, public, site, 'paths')
    relay, _ = edgepath.read_signed(folder, edgepath.RELAY_FILE['site'], public, site, 'relay-udp')
    return paths, (relay or {}).get('allocations') or []


def nginx_conf(t: dict | None) -> str:
    run = str(run_dir())
    module = _env('STORAGEFORGE_EDGE_SITE_NGINX_MODULE', '') or None
    user = _env('STORAGEFORGE_EDGE_SITE_NGINX_USER', '') or None
    if t is None or t['off']:
        t = {'address': '127.0.0.1', 'forwards': [], 'exits': {}}
    return edgesites.nginx_conf(t, run, module, user)


# ── check and reload ────────────────────────────────────────────────
def check(folder, state: Path) -> tuple[bool, str]:
    folder = Path(folder)
    try:
        t, ruleset, _ = render((folder / edgesites.TARGETS_FILE).read_text(), state, folder)
    except OSError as exc:
        return False, f'no {edgesites.TARGETS_FILE}: {exc}'
    except edgesites.SiteError as exc:
        return False, str(exc)
    said = [f'{edgesites.TARGETS_FILE}: site {t["site"]}, ' + ('off' if t['off'] else f'{len(t["forwards"])} target(s), {len(t["exits"])} exit(s)')]
    try:
        dns = dns_of(folder, t['site'])
        files = sitedns.files_of(folder)
        exitdns.parse_internal(files.get(sitedns.INTERNAL))
        if sitedns.CERT in files:
            from cryptography import x509
            x509.load_pem_x509_certificates(files[sitedns.CERT].encode('ascii'))
    except (sitedns.SiteDnsError, exitdns.DnsConfError, ValueError, UnicodeError) as exc:
        return False, f'the LAN\'s DNS: {exc}'
    if dns:
        said.append(f'the LAN\'s DNS: {dns["name"]} on {dns["listen"]} for {", ".join(dns["ranges"])}')
    work = run_dir() / f'.check-{os.getpid()}'
    work.mkdir(mode=0o700, exist_ok=True)
    try:
        (work / 'ruleset.nft').write_text(ruleset)
        # nginx -t binds what it listens on, and the edge network's address is set up only after the check passes: the check
        # listens on loopback, at the same ports, so the rest of the configuration is what is checked
        (work / 'nginx.conf').write_text(nginx_conf(None if t['off'] else {**t, 'address': '127.0.0.1'}))
        nft = _tool('nft')
        if nft:
            code, out = _call([nft, '-c', '-f', str(work / 'ruleset.nft')])
            if code:
                return False, f'the firewall made from it is refused by nft -c:\n{out}'
            said.append('firewall: nft -c passed')
        else:
            said.append('firewall: no nft here, not checked')
        nginx = _tool('nginx')
        if nginx:
            code, out = _call([nginx, '-e', 'stderr', '-t', '-q', '-c', str(work / 'nginx.conf')])
            if code:
                return False, f'the nginx configuration made from it is refused by nginx -t:\n{out}'
            said.append('nginx: nginx -t passed')
        else:
            said.append('nginx: no nginx here, not checked')
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return True, '; '.join(said)


def _write(path: Path, text: str) -> None:
    tmp = path.with_name(f'.{path.name}.new')
    tmp.write_text(text)
    os.replace(tmp, path)


def load_firewall(ruleset: str) -> tuple[bool, str]:
    nft = _tool('nft')
    if not nft:
        return False, 'there is no nft here: the firewall cannot be loaded'
    path = run_dir() / 'ruleset.nft'
    _write(path, ruleset)
    code, out = _call([nft, '-f', str(path)])
    return (code == 0), (f'the firewall is loaded ({edgesites.TABLE})' if code == 0 else f'nft -f failed:\n{out}')


def nginx_running() -> bool:
    """A pid file can be left empty or stale (a check, a stop): only a process that answers is a running nginx."""
    try:
        os.kill(int((run_dir() / 'nginx.pid').read_text().strip()), 0)
        return True
    except (OSError, ValueError):
        return False


def nginx_signal(conf: str) -> tuple[bool, str]:
    """nginx told to read conf again; when it is not running (the run command starts it), the file waits for it."""
    path = run_dir() / 'nginx.conf'
    _write(path, conf)
    nginx = _tool('nginx')
    if not nginx:
        return False, 'there is no nginx here'
    if not nginx_running():
        return True, 'nginx is not running yet: it reads this when it starts'
    code, out = _call([nginx, '-e', 'stderr', '-c', str(path), '-s', 'reload'])
    return (code == 0), ('nginx reloaded' if code == 0 else f'nginx -s reload failed:\n{out}')


def reload(state: Path, root: Path | None = None) -> tuple[bool, str]:
    """The firewall and nginx from the set in use. The firewall first: until it is loaded, nginx is not told of new targets."""
    if root is None:
        root = Path(edgenode.Node(state).state['root'])
    try:
        t, ruleset, conf = render((Path(root) / 'current' / edgesites.TARGETS_FILE).read_text(), state, Path(root) / 'current')
    except OSError as exc:
        return False, f'no {edgesites.TARGETS_FILE} in the set in use: {exc}'
    except edgesites.SiteError as exc:
        return False, str(exc)
    ok, said = load_firewall(ruleset)
    if not ok:
        return False, said
    ok2, said2 = nginx_signal(conf)
    return ok2, f'{said}; {said2}'


def lockdown(url: str | list, boot: dict | None = None, folder: Path | None = None) -> tuple[bool, str]:
    """Only the controller and DNS out, nothing in: at its URL(s), from boot (a token's join information) or, over the edge network,
    as the set in folder has it."""
    urls = [url] if isinstance(url, str) else list(url)
    return load_firewall(edgesites.lockdown_ruleset(sorted({a for u in urls for a in controller_addresses(u)}), resolvers(), boot,
                                                    tunnel_of(folder), net_of(folder)))


# ── run ─────────────────────────────────────────────────────────────
def _token() -> str:
    if os.environ.get('STORAGEFORGE_EDGE_TOKEN'):
        return os.environ['STORAGEFORGE_EDGE_TOKEN'].strip()
    path = os.environ.get('STORAGEFORGE_EDGE_TOKEN_FILE')
    if path:
        return Path(path).read_text().strip()
    raise SiteError('this connector has not joined yet: give it its one-time token in STORAGEFORGE_EDGE_TOKEN or the file named by '
                    'STORAGEFORGE_EDGE_TOKEN_FILE')


def start_nginx(out=sys.stderr) -> subprocess.Popen | None:
    nginx = _tool('nginx')
    if not nginx:
        print('edge site: no nginx here, nothing will be forwarded', file=out)
        return None
    path = run_dir() / 'nginx.conf'
    if not path.exists():
        _write(path, nginx_conf(None))
    return subprocess.Popen([nginx, '-e', 'stderr', '-c', str(path), '-g', 'daemon off;'], stdin=subprocess.DEVNULL)


def _boot_firewall(info: dict, out) -> None:
    if info['k'] != 'site':
        raise SiteError(f'the token is for an {info["k"]}, not a site')
    ok, said = lockdown([], info)
    print(f'edge site: for its enrolment over the edge network: {said}', file=out)
    if not ok and not os.environ.get('STORAGEFORGE_EDGE_SITE_NO_FIREWALL'):
        raise SiteError(said)


# ── the LAN's DNS (sitedns.py) ──────────────────────────────────────
def logs_dir(state: Path) -> Path:
    return Path(_env('STORAGEFORGE_EDGE_SITE_LOGS', str(state / 'logs')))


def ensure_csr(certs: Path, name: str) -> str:
    """The connector's key for name (ECDSA P-384, made here once, never sent) and its request for name and *.name, which goes to the
    controller with the status for an exit to have signed (sitedns.py). Made again for another name."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    folder = certs / '_csr'
    try:
        if (folder / 'name').read_text().strip() == name:
            return (folder / 'csr.pem').read_text()
    except OSError:
        pass
    key = ec.generate_private_key(ec.SECP384R1())
    csr = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(name), x509.DNSName(f'*.{name}')]), critical=False)
           .sign(key, hashes.SHA384()))
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    exitdoh._write(folder / 'key.pem', key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                        serialization.NoEncryption()), 0o600)
    pem = csr.public_bytes(serialization.Encoding.PEM).decode('ascii')
    exitdoh._write(folder / 'csr.pem', pem.encode('ascii'), 0o644)
    exitdoh._write(folder / 'name', (name + '\n').encode(), 0o644)
    return pem


def install_cert(certs: Path, name: str, chain: str, now: float | None = None) -> bool:
    """The chain an exit had signed for this connector's request, put in place with the request's key when its first certificate is
    for that key and name and in date. Returns whether it changed what is served."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    now_dt = dt.datetime.fromtimestamp(now if now is not None else time.time(), dt.timezone.utc)
    try:
        key = serialization.load_pem_private_key((certs / '_csr' / 'key.pem').read_bytes(), None)
        leaf = x509.load_pem_x509_certificates(chain.encode('ascii'))[0]
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except (OSError, ValueError, UnicodeError, IndexError, x509.ExtensionNotFound):
        return False
    spki = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)  # noqa: E731
    if spki(leaf.public_key()) != spki(key.public_key()) or name not in names or not leaf.not_valid_before_utc <= now_dt < leaf.not_valid_after_utc:
        return False
    folder = certs / name
    try:
        if (folder / 'fullchain.pem').read_text() == chain and (folder / 'acme').exists():
            return False
    except OSError:
        pass
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    exitdoh._write(folder / 'key.pem', (certs / '_csr' / 'key.pem').read_bytes(), 0o600)
    exitdoh._write(folder / 'fullchain.pem', chain.encode('ascii'), 0o644)
    exitdoh._write(folder / 'acme', b'signed by an exit over DNS-01 for this key\n', 0o644)
    return True


def rotate_dns_log(logs: Path, keep: int, today: dt.date | None = None) -> list[str]:
    """dns.json moved aside under yesterday's date once a day, and those older than keep days removed."""
    today = today or dt.date.today()
    said = []
    stamp = (today - dt.timedelta(days=1)).isoformat()
    p = logs / 'dns.json'
    if p.exists() and p.stat().st_size and not (logs / f'dns.json.{stamp}').exists():
        os.rename(p, logs / f'dns.json.{stamp}')
    for old in logs.glob('dns.json.*'):
        try:
            if dt.date.fromisoformat(old.name.rpartition('.')[2]) < today - dt.timedelta(days=keep):
                old.unlink()
                said.append(f'{old.name} removed (older than {keep} days)')
        except ValueError:
            pass
    return said


class SiteDns:
    """The LAN's DNS beside the connector: the resolver (plain DNS) and the DoT and DoH listeners, from the set in use. sync() each
    round; heard(): the controller answered, kept in the state volume (HEARD) so a restart does not count from when the set came.
    Never stops answering for want of the controller: stale is said, not acted on.

    Its threads fit the container's pids limit (composefiles.SITE_DNS_LIMITS) with nginx's beside them: CAPS connections at once
    for plain DNS over TCP, questions passed on, DoT and DoH each; past them one is closed or answered SERVFAIL as it comes."""

    LABEL = 'the LAN\'s encrypted DNS'
    HEARD = 'dns-heard'
    CAPS = {'tcp': 16, 'forwards': 32, 'tls': 24}

    def __init__(self, state: Path, out=sys.stderr, bind: str | None = None, ports: dict | None = None):
        self.state, self.out = Path(state), out
        self.bind = bind or dns_address()
        self.ports = ports or dns_ports()
        self.certs = self.state / 'dns-certs'
        self.logs = logs_dir(self.state)
        self.resolver = clientdns.Resolver(plain=False, max_tcp=self.CAPS['tcp'], max_forwards=self.CAPS['forwards'])
        self.service = exitdoh.Service(self.resolver, self.certs, self.logs, out, front='direct', bind=self.bind,
                                       ports=(self.ports['dot'], self.ports['doh']), label=self.LABEL, max_conns=self.CAPS['tls'])
        # plain DNS from the LAN is counted as the encrypted is, as lan (its source is the LAN's: the resolver let no other in)
        self.resolver.counted = lambda q, got: self.service.count(exitdoh.LAN, got[3] & 0xF, q.name, q.qtype)
        self.cfg: dict | None = None
        self.error: str | None = None
        self.last_heard: float | None = None
        self.stale = False
        self.day = None

    def heard(self, now: float | None = None) -> None:
        now = now if now is not None else time.time()
        kept = self.last_heard
        self.last_heard = now
        if kept is None or now - kept >= 60:
            try:
                self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
                exitdoh._write(self.state / self.HEARD, f'{int(now)}\n'.encode(), 0o600)
            except OSError:
                pass

    def _heard_before(self, folder: Path, now: float) -> float:
        """When the controller last answered, from before a restart: the state volume's note, else when the set came."""
        try:
            return min(float((self.state / self.HEARD).read_text().strip()), now)
        except (OSError, ValueError):
            pass
        try:
            return (Path(folder) / sitedns.FILE).stat().st_mtime
        except OSError:
            return now

    def _say(self, text: str | None) -> None:
        if text:
            print(f'edge site: {text}', file=self.out)

    def sync(self, folder: Path | None, node: str | None = None, now: float | None = None, avoid=None) -> None:
        now = now if now is not None else time.time()
        try:
            cfg = dns_of(folder, node, avoid)
            files = sitedns.files_of(folder) if cfg else {}
            zones = exitdns.parse_internal(files.get(sitedns.INTERNAL)) if cfg else {}
        except (sitedns.SiteDnsError, exitdns.DnsConfError) as exc:
            if str(exc) != self.error:
                self._say(f'the LAN\'s DNS: {exc}')
            self.error, cfg = str(exc), None
        else:
            self.error = None
        if cfg is None:
            if self.cfg is not None or self.resolver.socks:
                self._say(self.resolver.sync(None))
                self._say(self.service.sync(None, None))
            self.cfg = None
            return
        if self.last_heard is None:
            self.last_heard = self._heard_before(folder, now)
        self.cert(cfg, files, now)
        r = self.resolver
        r.zones, r.service, r.service_address = zones, cfg['name'], cfg['listen']
        r.tls_upstreams, r.plain, r.fallback_plain = cfg['upstream'], cfg['fallback_plain'], cfg['fallback_plain']
        self._say(r.sync({'names': cfg['names'], 'ranges': cfg['ranges'], 'address': self.bind}, self.ports['dns']))
        self._say(self.service.sync(cfg, {'ranges': cfg['ranges'], 'address': cfg['listen']}))
        self.cfg = cfg
        stale = now - self.last_heard > cfg['valid_days'] * 86400
        if stale != self.stale:
            self._say(f'the LAN\'s DNS: stale, no word from the controller for {cfg["valid_days"]} days: it keeps answering from the set '
                      'it has' if stale else 'the LAN\'s DNS: the controller answered again, no longer stale')
        self.stale = stale
        try:
            self.service.flush(now)
            today = dt.datetime.fromtimestamp(now).date()
            if self.day != today and self.logs.is_dir():
                self.day = today
                for said in rotate_dns_log(self.logs, cfg['log']['keep_days'], today):
                    self._say(said)
        except OSError as exc:
            self._say(f'the LAN\'s DNS log: {exc}')

    def cert(self, cfg: dict, files: dict, now: float) -> None:
        """The certificate served: the one an exit had signed (cert acme, once the bundle has it), else the connector's own authority."""
        name = cfg['name']
        try:
            if cfg['cert'] == 'acme':
                ensure_csr(self.certs, name)
                if files.get(sitedns.CERT) and install_cert(self.certs, name, files[sitedns.CERT], now):
                    self._say(f'the LAN\'s DNS: the certificate an exit had signed for {name} is in place')
                if (self.certs / name / 'acme').exists():
                    return
            elif (self.certs / name / 'acme').exists():
                (self.certs / name / 'acme').unlink()
                (self.certs / name / 'fullchain.pem').unlink(missing_ok=True)
            made = exitdoh.ensure_cert(self.certs, name, now)
            if made:
                self._say(f'the LAN\'s DNS: {made}')
        except OSError as exc:
            self._say(f'the LAN\'s DNS certificate: {exc}')

    def status(self) -> dict:
        """Its part of the connector's status: on, stale, the request for an exit to sign, its own authority, its Docker networks."""
        cfg = self.cfg
        if cfg is None:
            return {'state': f'error: {self.error[:200]}' if self.error else 'off', 'docker_nets': own_networks()}
        name = cfg['name']
        acme = (self.certs / name / 'acme').exists()
        csr = None
        if cfg['cert'] == 'acme':
            try:
                csr = (self.certs / '_csr' / 'csr.pem').read_text()
            except OSError:
                csr = None
        return {'state': 'stale' if self.stale else 'ok', 'name': name, 'heard': int(self.last_heard or 0), 'csr': csr,
                'certificate': 'acme' if acme else ('private, waiting for an exit\'s' if cfg['cert'] == 'acme' else 'private'),
                'ca': None if acme else exitdoh.ca_pem(self.certs, name), 'docker_nets': own_networks()}

    def stop(self) -> None:
        try:
            self.service.flush(force=True, wait=False)
        except (OSError, ValueError):
            pass
        self.service.stop()
        self.resolver.stop()


def heard_transport(reach, dns: SiteDns):
    """The node's transport, telling dns each time the controller answered (the set in use is not stale)."""
    def transport(*a, **k):
        got = reach(*a, **k)
        if got and isinstance(got[0], int) and got[0] < 500:
            dns.heard()
        return got
    return transport


def run(state: Path, root: str, every: float, out=sys.stderr) -> int:
    url = os.environ.get('STORAGEFORGE_EDGE_URL', '')
    joined = (state / 'node.json').exists()
    folder = Path(json.loads(keys.read_private(state / 'node.json', 1024 * 1024))['root']) / 'current' if joined else None
    ok, said = lockdown(_controller_urls(state) if joined else ([url] if url else []), folder=folder)
    print(f'edge site: locked down first: {said}', file=out)
    if not ok and not os.environ.get('STORAGEFORGE_EDGE_SITE_NO_FIREWALL'):
        return 1
    if not joined:
        n = edgenode.join_with(state, _token(), root, url, prepare=lambda info: _boot_firewall(info, out), out=out)
        print(f'edge site: joined as {n.name}; the controller\'s key {n.state["controller_fingerprint"][:16]}… is pinned', file=out)
        if n.state['kind'] != 'site':
            raise SiteError(f'the token was for an {n.state["kind"]}, not a site')
    n = edgenode.Node(state)
    n.on_switched = lambda: print(f'edge site: the controller is reached over the edge network only now; {reload(state, Path(n.state["root"]))[1]}',
                                  file=out)
    proc = start_nginx(out)
    dns = SiteDns(state, out)
    probe = edgepath.Agent(run_dir(), out)

    def _stop(*_):
        if proc and proc.poll() is None:
            proc.send_signal(signal.SIGQUIT)
        dns.stop()
        probe.stop()
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, _stop)
    edgenode.clear_ready(run_dir())
    failed_before = edgenode.failed_serial(n)
    started = (True, 'nothing to take yet')
    back = n.restore()
    if back is not None:
        print(f'edge site: the set in use: {back[1]}', file=out)
        started = back
    if (Path(n.state['root']) / 'current' / edgesites.TARGETS_FILE).exists():
        took = reload(state, Path(n.state['root']))
        print(f'edge site: {took[1]}', file=out)
        if started[0]:
            started = took
    transport = heard_transport(n.transport(), dns)
    shipper = logship.Shipper(state, logs_dir(state), lambda: ship_status(state, dns))

    def ship():
        dns.sync(Path(n.state['root']) / 'current', n.name)
        probe.sync(Path(n.state['root']) / 'current', n.name, 'site', n.state.get('controller_public'))
        got = shipper.once(n, transport)
        if got is not None and not got['ok']:
            print(f'{n.name}: its status was not taken ({got["status"]}): {got["error"]}', file=out)
    def mark(pulled: bool) -> None:
        try:
            edgenode.mark_ready(run_dir(), n, started, failed_before, pulled)
        except OSError as exc:
            print(f'edge site: its readiness could not be written: {exc}', file=out)
    dns.sync(Path(n.state['root']) / 'current', n.name)
    edgenode.pull_loop(n, transport, every, out=out, after=ship, mark=mark)
    return 0


# ── status ──────────────────────────────────────────────────────────
def handshakes(iface: str | None) -> list[dict]:
    """[{peer, at}] of the edge network's interface: when each exit was last heard."""
    wg = _tool('wg')
    if not wg or not iface:
        return []
    code, text = _call([wg, 'show', iface, 'latest-handshakes'])
    if code:
        return []
    return [{'peer': p[0][:44], 'at': int(p[1])} for p in (line.split() for line in text.splitlines()) if len(p) == 2 and p[1].isdigit()]


def ship_status(state: Path, dns: SiteDns | None = None) -> dict:
    """What the connector ships after each pull (logship.py): its firewall's counters, the addresses it dropped coming in and the
    destinations it refused going out (the design's egress drops), its handshakes with its exits, its LAN's DNS, and what its path
    probe saw of its exits (edgepath.py)."""
    n = edgenode.Node(state)
    try:
        iface = json.loads((Path(n.state['root']) / 'current' / edgenet.NET_FILE).read_text()).get('iface')
    except (OSError, ValueError):
        iface = None
    return {**drops.read(_tool('nft'), edgesites.TABLE), 'handshakes': handshakes(iface), 'applied': n.state.get('last_applied'),
            **({sitedns.STATUS: dns.status()} if dns is not None else {}), 'paths': edgepath.read_state(run_dir()),
            'paths_file': edgepath.read_file_status(run_dir()), 'at': int(time.time())}


def status(state: Path) -> dict:
    n = edgenode.Node(state)
    out = {'node': n.name, 'kind': n.state['kind'], 'last_applied': n.state.get('last_applied'), 'last_failed': n.state.get('last_failed'),
           'counters': None}
    fw = drops.read(_tool('nft'), edgesites.TABLE, top=20)
    out['counters'] = fw['counters'] or None
    out['dropped_in'], out['dropped_out'] = fw['dropped_in'], fw['dropped_out']
    return out


# ── ready: what the host's updater waits for after it restarts the connector ──
HANDSHAKE_FRESH = 300       # seconds: WireGuard shakes hands again every 2 minutes while traffic flows, and the pulls are traffic


def tunnel_up(state: Path, data: dict, now: int | None = None) -> tuple[bool, str]:
    """Whether the edge network is up: this round's pull reached the controller (over the edge network, once the connector has
    moved there), and when the set in use has an edge network interface, an exit shook hands on it lately."""
    now = int(now if now is not None else time.time())
    if not data.get('pulled'):
        return False, 'the controller did not answer its last pull'
    n = edgenode.Node(state)
    try:
        iface = json.loads((Path(n.state['root']) / 'current' / edgenet.NET_FILE).read_text()).get('iface')
    except (OSError, ValueError):
        iface = None
    if not iface:
        return True, 'the controller answered its last pull (no edge network interface in the set in use)'
    fresh = [h for h in handshakes(iface) if h['at'] and now - h['at'] <= HANDSHAKE_FRESH]
    if not fresh:
        return False, f'no exit has shaken hands on {iface} in the last {HANDSHAKE_FRESH} seconds'
    return True, f'the controller answered its last pull; {len(fresh)} handshake(s) on {iface} lately'


def ready(state: Path, out=None) -> int:
    """`ready`: the connector serves as this release, which docker/update/storageforge-update waits for before it keeps a
    release: its loop has run since it started and lately, it took the set in use at the start and the newest bundle since,
    and its tunnel is up. Exit status 1 at the first that does not hold."""
    n = edgenode.Node(state)
    every = float(_env('STORAGEFORGE_EDGE_PULL_EVERY', '60'))
    seen = {}

    def bundle():
        ok, why, data = edgenode.loop_ready(run_dir(), n, every)
        seen.update(data)
        return ok, why
    return edgenode.ready_cmd([('bundle', bundle), ('tunnel', lambda: tunnel_up(state, seen))], out, (seen, every))


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if 'link' in argv[:3] and argv[:argv.index('link')] in ([], ['--state'] + argv[1:2]):
        # the edge controller's own link runs from this image too (link.py)
        from . import link
        at = argv.index('link')
        return link.main(argv[at + 1:], state_path(argv[1] if at == 2 else None), DEFAULT_ROOT)
    p = argparse.ArgumentParser(prog='storageforge-edge-site', description='The site connector.')
    p.add_argument('--state', help=f'its state folder (default $STORAGEFORGE_EDGE_NODE_STATE or {DEFAULT_STATE})')
    sub = p.add_subparsers(dest='cmd', required=True)
    r = sub.add_parser('run', help='lock down, join once, then pull and forward for ever')
    r.add_argument('--root', default=_env('STORAGEFORGE_EDGE_NODE_ROOT', DEFAULT_ROOT))
    r.add_argument('--every', type=float, default=float(_env('STORAGEFORGE_EDGE_PULL_EVERY', '60')))
    c = sub.add_parser('check', help='check a staged set (a bundle\'s check)')
    c.add_argument('folder')
    sub.add_parser('reload', help='the firewall and nginx from the set in use (a bundle\'s reload)')
    d = sub.add_parser('render', help='print the firewall and nginx configuration a targets.conf makes')
    d.add_argument('file', nargs='?', help='a targets.conf (default: the set in use\'s)')
    sub.add_parser('status', help='the node and the firewall\'s counters')
    edgenode.add_release_parser(sub)
    sub.add_parser('ready', help='whether this connector serves as its release should (for the updater)')
    args = p.parse_args(argv)
    state = state_path(args.state)
    if args.cmd == 'release':
        return edgenode.release_cmd(state, args.controller)
    if args.cmd == 'ready':
        try:
            return ready(state)
        except (edgenode.NodeError, OSError, ValueError, KeyError) as exc:
            print(f'not ready: {exc}')
            return 1
    try:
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
        if args.cmd == 'render':
            path = Path(args.file) if args.file else Path(edgenode.Node(state).state['root']) / 'current' / edgesites.TARGETS_FILE
            _, ruleset, conf = render(path.read_text(), state)
            print(ruleset + '\n' + conf, end='')
            return 0
        print(json.dumps(status(state), indent=1, sort_keys=True))
        return 0
    except (SiteError, edgenode.NodeError, edgesites.SiteError, tokens.TokenError, keys.EdgeSignError, OSError) as exc:
        print(f'edge site: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
