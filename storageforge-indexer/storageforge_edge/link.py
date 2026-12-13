"""The edge controller's own link to the edge network (storageforge-edge-site link): a node of kind controller, named controller, that
runs beside the controller (the compose file's link service, in the site connector's image) so that the controller is a member of
the edge network like any node. It is what makes the nodes' calls go over the edge network only (the SF Edge design, "Management over
the edge network"):

    - it calls out to every exit (at the exit's public address, or the address the controller's host reaches it at), with a
      keepalive, so it works from behind NAT and needs nothing published at home; the exits never call it
    - it listens on the controller's edge network address, at the API port (8470), and passes each connection on, as bytes, to the
      controller's nodes' listener beside it (STORAGEFORGE_EDGE_LINK_UPSTREAM, default edge:8471): TLS stays end to end, with the
      certificate the nodes pin
    - sites with no way to it but an exit reach it through that exit, which forwards only their calls to the API (edgenet.relayed)
    - with the controller's page offered to remote devices (edgedevices.ADMIN), it listens on the page's port (8443) at the same
      address too, for the exits that pass it on (sfedge/link.json) and no one else, and passes each connection on, as bytes, to the
      controller's sign-in proxy beside it (STORAGEFORGE_EDGE_LINK_PAGE_UPSTREAM, default proxy:8443): the sign-in service and its
      second factor stay in front, and TLS is the controller's own
    - with a hidden primary beside it (dnsprimary.py, STORAGEFORGE_EDGE_LINK_DNS=1: the dns service runs in this namespace), it lets
      the exits that are nameservers (sfedge/link.json's dns) reach the primary's DNS port (5300) on the edge interface, for their
      zone transfers, and lets the primary NOTIFY them there; and it puts TLS 1.3 (hybrid groups first, the certificate the controller
      made for it in /link) in front of the primary's API (127.0.0.1:8081) at 8082, for the controller beside it: never on the edge
      interface

It joins with a token the controller writes for it on a volume only the two share (bootstrap.link_token), at the controller's
nodes' listener on the compose network (STORAGEFORGE_EDGE_URL), and pulls its bundles there: its net.json and controller.json. Its
firewall (nftables table storageforge_edge_link, in its own network namespace) lets in only WireGuard from the exits it calls and,
on the edge interface only, the API port at the controller's address (and the page's port, from the exits link.json names); out,
WireGuard to its exits, the controller beside it (and its sign-in proxy), and DNS.

    run            what the container runs: locked down, join once (waiting for the token file), the set in use brought back,
                   then pulls for ever (every 5 s by default: a new node's bootstrap peer is called within seconds)
    check DIR      a bundle's check (CHECK): the firewall and nginx made from DIR are checked (nft -c, nginx -t)
    reload         a bundle's reload (RELOAD): the firewall and nginx from the set in use
    render [DIR]   prints them
    status         the node, its handshakes with the exits and the firewall's counters
"""
from __future__ import annotations

import ipaddress
import json
import os
import shutil
import socket
import sys
import time
from pathlib import Path

from . import drops, edgenet, edgepath, keys, logship, node as edgenode

TABLE = 'storageforge_edge_link'
CHECK = ('storageforge-edge-site', 'link', 'check', '{staging}')
RELOAD = ('storageforge-edge-site', 'link', 'reload')
DEFAULT_UPSTREAM = 'edge:8471'
DEFAULT_URL = 'https://edge:8471'
DEFAULT_TOKEN_FILE = '/link/token'
DEFAULT_PAGE_UPSTREAM = 'proxy:8443'
LINK_FILE = 'sfedge/link.json'
PAGE_PORT = 8443                     # edgedevices.ADMIN_PORT
DNS_PORT = 5300                      # dnsprimary.DNS_PORT
DNS_API, DNS_API_TLS = 8081, 8082    # dnsprimary.API_PORT, API_TLS_PORT
LINK_DIR = '/link'                   # the volume the controller shares with it: dnsprimary's dns-api.crt and .key
GROUPS = 'X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519:secp384r1:secp256r1'
LOG_RATE = '6/minute'


class LinkError(RuntimeError):
    """The link cannot do what it was asked. The text says why, for a person."""


def upstream(env: str = 'STORAGEFORGE_EDGE_LINK_UPSTREAM', default: str = DEFAULT_UPSTREAM) -> tuple[str, int]:
    """(host, port) the link passes the API on to: the controller's nodes' listener beside it (or, with the page's variable, the
    controller's sign-in proxy)."""
    text = os.environ.get(env) or default
    host, _, port = text.rpartition(':')
    host = host.strip('[]')
    if not host or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise LinkError(f'{env}={text!r} is not host:port')
    return host, int(port)


def page_upstream() -> tuple[str, int]:
    return upstream('STORAGEFORGE_EDGE_LINK_PAGE_UPSTREAM', DEFAULT_PAGE_UPSTREAM)


def link_text(exits, dns=()) -> str:
    """sfedge/link.json: the edge network addresses of the exits that pass the controller's page on (none: the page is not offered),
    and of the exits that are nameservers, which transfer zones from the hidden primary (none: no dns)."""
    return json.dumps({'version': 1, 'page': {'port': PAGE_PORT, 'from': sorted(set(exits))} if exits else None,
                       'dns': {'port': DNS_PORT, 'from': sorted(set(dns))} if dns else None}, indent=1, sort_keys=True) + '\n'


def dns_on() -> bool:
    return os.environ.get('STORAGEFORGE_EDGE_LINK_DNS') == '1'


def parse_dns(text: str | None) -> dict | None:
    """{'port', 'from'} of link.json's dns, or None."""
    try:
        cfg = json.loads(text or '')
        dns = cfg.get('dns') if isinstance(cfg, dict) and cfg.get('version') == 1 else None
        if not isinstance(dns, dict) or dns.get('port') != DNS_PORT or not isinstance(dns.get('from'), list) or not dns['from'] \
                or len(dns['from']) > edgenet.MAX_PEERS:
            return None
        return {'port': DNS_PORT, 'from': sorted({str(ipaddress.ip_address(a)) for a in dns['from']})}
    except (ValueError, TypeError, AttributeError):
        return None


def parse_link(text: str | None) -> dict | None:
    """{'port', 'from'} of a link.json, or None (no file, the page not offered, or a file the link does not take)."""
    try:
        cfg = json.loads(text or '')
    except ValueError:
        return None
    if not isinstance(cfg, dict) or cfg.get('version') != 1 or not isinstance(cfg.get('page'), dict):
        return None
    page = cfg['page']
    if page.get('port') != PAGE_PORT or not isinstance(page.get('from'), list) or not page['from'] or len(page['from']) > edgenet.MAX_PEERS:
        return None
    try:
        exits = sorted({str(ipaddress.ip_address(a)) for a in page['from']})
    except (ValueError, TypeError):
        return None
    return {'port': PAGE_PORT, 'from': exits}


def resolve(host: str) -> str:
    """The upstream's address: nginx here has no resolver at run time (no map or set module), so the address is written in, and the
    link reloads when the name moves (the controller's container started again)."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise LinkError(f'{host} does not resolve: {exc}') from None
    return sorted({i[4][0] for i in infos}, key=lambda a: (':' in a, a))[0]


def read_set(folder, state: Path | None = None) -> dict:
    """{node, iface, address, port, peers: [(name, address, port)], api: (address, port)} from a set's net.json and controller.json."""
    folder = Path(folder)
    try:
        cfg = json.loads((folder / edgenet.NET_FILE).read_text())
        ctl = edgenet.parse_controller((folder / edgenet.CTL_FILE).read_text())
    except (OSError, ValueError) as exc:
        raise LinkError(f'the set has no net.json or controller.json: {exc}') from None
    try:
        cfg = edgenet.parse_config(json.dumps(cfg), cfg.get('node') if isinstance(cfg, dict) else '')
    except edgenet.NetError as exc:
        raise LinkError(str(exc)) from None
    if ctl is None:
        raise LinkError('controller.json is not one the link takes')
    if ctl[0] != cfg['address']:
        raise LinkError(f'controller.json puts the controller at {ctl[0]}, and the link is {cfg["address"]}')
    try:
        text = (folder / LINK_FILE).read_text()
    except OSError:
        text = None
    page, dns = parse_link(text), parse_dns(text)
    # the signed relay paths (edgepath.py), taken only when the controller key this link pinned signed them
    # (state: the link's own node state, whose controller key it pinned; the last file that verified when a new one does not, as
    # the probe takes it, so the egress below matches what the probe steers)
    paths, _ = edgepath.signed_kept(folder, _site().run_dir(), edgepath.PATHS_FILE,
                                    edgepath.controller_public(Path(state) if state else _site().state_path()), cfg['node'], 'paths')
    peers = []
    for p in cfg['peers']:
        if p['endpoint']:
            addr, port = edgenet.parse_endpoint(p['endpoint'])
            peers.append((p['name'], addr, port))
    return {'node': cfg['node'], 'iface': cfg['iface'], 'address': cfg['address'], 'port': cfg['port'], 'peers': peers, 'api': ctl,
            'page': page, 'dns': dns, 'paths': paths}


def _fam(addr: str) -> str:
    return 'ip6' if ':' in addr else 'ip'


def nft_ruleset(s: dict | None, up: tuple[str, int], resolvers=(), page_up: tuple[str, int] | None = None, dns: bool = False) -> str:
    """The link's table: deny by default in, out and through. s None: before it has a set (only the controller beside it and DNS).
    page_up: the controller's sign-in proxy, when the set offers its page to the exits that pass it on. dns: the hidden primary runs
    in this namespace: its DNS port from the nameserver exits (and from the controller's own networks, never the edge interface's
    others), NOTIFY to them, and its API's TLS port from the controller's networks."""
    page = (s or {}).get('page') if page_up else None
    zones = (s or {}).get('dns') if dns else None
    L = ['# written by the controller\'s link: deny by default, both ways', f'table inet {TABLE}', f'delete table inet {TABLE}',
         f'table inet {TABLE} {{',
         '\tcounter dropped_in { comment "in: nothing allowed it" }', '\tcounter dropped_out { comment "out: nothing allowed it" }',
         '\tcounter dropped_forward { comment "through: the link never routes" }', *drops.set_lines(),
         '\tchain input {', '\t\ttype filter hook input priority filter; policy drop;',
         '\t\tiif "lo" accept', '\t\tct state invalid counter name "dropped_in" drop', '\t\tct state established,related accept']
    if s:
        for name, addr, port in sorted(s['peers']):
            L.append(f'\t\t{_fam(addr)} saddr {addr} udp sport {port} udp dport {s["port"]} counter accept comment "WireGuard from exit {name}"')
        a, p = s['api']
        L.append(f'\t\tiifname "{s["iface"]}" {_fam(a)} daddr {a} tcp dport {p} counter accept '
                 'comment "the nodes, over the edge network only: the controller\'s API"')
        if page:
            for fam in ('ip', 'ip6'):
                src = [x for x in page['from'] if _fam(x) == fam]
                if src and _fam(a) == fam:
                    L.append(f'\t\tiifname "{s["iface"]}" {fam} saddr {{ {", ".join(src)} }} {fam} daddr {a} tcp dport {page["port"]} counter accept '
                             'comment "the exits that pass the controller\'s page on from remote devices"')
        if zones:
            for fam in ('ip', 'ip6'):
                src = [x for x in zones['from'] if _fam(x) == fam]
                if src and _fam(a) == fam:
                    for proto in ('udp', 'tcp'):
                        L.append(f'\t\tiifname "{s["iface"]}" {fam} saddr {{ {", ".join(src)} }} {fam} daddr {a} {proto} dport {DNS_PORT} counter accept '
                                 'comment "the nameserver exits: zone transfers from the hidden primary"')
    if dns:
        edge_if = f'iifname != "{s["iface"]}" ' if s else ''
        for proto in ('udp', 'tcp'):
            L.append(f'\t\t{edge_if}{proto} dport {DNS_PORT} counter accept comment "the hidden primary: internal domains for the controller\'s own networks"')
        L.append(f'\t\t{edge_if}tcp dport {DNS_API_TLS} counter accept comment "the hidden primary\'s API, over TLS, for the controller beside it"')
    L += [f'\t\tlimit rate {LOG_RATE} log prefix "edge-link drop in: " level warn', *drops.update_lines('in'),
          '\t\tcounter name "dropped_in" drop', '\t}',
          '\tchain output {', '\t\ttype filter hook output priority filter; policy drop;',
          '\t\toif "lo" accept', '\t\tct state invalid counter name "dropped_out" drop', '\t\tct state established,related accept']
    if s:
        for name, addr, port in sorted(s['peers']):
            L.append(f'\t\t{_fam(addr)} daddr {addr} udp dport {port} udp sport {s["port"]} counter accept comment "WireGuard to exit {name}"')
        L.append(edgepath.echo_out_line(s['iface']))
        L += edgepath.egress_lines(s.get('paths'), s['port'], s['node'], {name: addr for name, addr, _ in s['peers']})
    if zones:
        for addr in zones['from']:
            L.append(f'\t\toifname "{s["iface"]}" {_fam(addr)} daddr {addr} udp dport {DNS_PORT} counter accept comment "NOTIFY to a nameserver exit"')
    ua, up_port = up
    not_edge = f'oifname != "{s["iface"]}" ' if s else ''
    L.append(f'\t\t{not_edge}{_fam(ua)} daddr {ua} tcp dport {int(up_port)} counter accept comment "the controller beside it"')
    if page:
        L.append(f'\t\t{not_edge}{_fam(page_up[0])} daddr {page_up[0]} tcp dport {int(page_up[1])} counter accept '
                 'comment "the controller\'s sign-in proxy beside it: its page"')
    for addr in sorted(set(resolvers)):
        for proto in ('udp', 'tcp'):
            L.append(f'\t\t{not_edge}{_fam(addr)} daddr {addr} {proto} dport 53 counter accept comment "DNS"')
    L += [f'\t\tlimit rate {LOG_RATE} log prefix "edge-link drop out: " level warn', *drops.update_lines('out'),
          '\t\tcounter name "dropped_out" drop', '\t}',
          '\tchain forward {', '\t\ttype filter hook forward priority filter; policy drop;',
          f'\t\tlimit rate {LOG_RATE} log prefix "edge-link drop through: " level warn', '\t\tcounter name "dropped_forward" drop', '\t}', '}']
    return '\n'.join(L) + '\n'


def nginx_conf(s: dict | None, up: tuple[str, int], run_dir: str, user: str | None = None, listen: str | None = None,
               page_up: tuple[str, int] | None = None) -> str:
    """nginx (stream only): the API port at the controller's edge network address, passed on as bytes to the controller beside it;
    with the page offered (and page_up, its sign-in proxy), the page's port there too, passed on to that proxy.
    listen: another address to listen on (the check's loopback)."""
    L = ['# written by the controller\'s link']
    if user:
        L.append(f'user {user};')
    L += ['worker_processes 1;', f'pid {run_dir}/nginx.pid;', 'error_log stderr warn;', 'events { worker_connections 1024; }', 'stream {',
          '    log_format edge \'$remote_addr [$time_local] $protocol $status $bytes_sent $bytes_received $session_time "$upstream_addr"\';',
          '    access_log /dev/stdout edge;']
    if s:
        a, p = s['api']
        a = listen or a
        me = f'[{a}]' if ':' in a else a
        ua = f'[{up[0]}]' if ':' in up[0] else up[0]
        L += ['    server {', f'        listen {me}:{p};', f'        proxy_pass {ua}:{up[1]};', '        proxy_connect_timeout 5s;',
              '        proxy_timeout 10m;', '    }']
        if s.get('page') and page_up:
            pa = f'[{page_up[0]}]' if ':' in page_up[0] else page_up[0]
            L += ['    server {', f'        listen {me}:{s["page"]["port"]};', f'        proxy_pass {pa}:{page_up[1]};', '        proxy_connect_timeout 5s;',
                  '        proxy_timeout 1h;', '    }']
    if dns_on():
        # the hidden primary's API for the controller beside it: TLS 1.3 with the internal certificate, hybrid groups first
        L += ['    server {', f'        listen {DNS_API_TLS} ssl;', f'        ssl_certificate {LINK_DIR}/dns-api.crt;', f'        ssl_certificate_key {LINK_DIR}/dns-api.key;',
              '        ssl_protocols TLSv1.3;', f'        ssl_conf_command Groups {GROUPS};', f'        proxy_pass 127.0.0.1:{DNS_API};',
              '        proxy_connect_timeout 5s;', '        proxy_timeout 1m;', '    }']
    L.append('}')
    return '\n'.join(L) + '\n'


# ── in the container ────────────────────────────────────────────────
def _site():
    from . import site
    return site


def _page_up() -> tuple[str, int] | None:
    """The controller's sign-in proxy, resolved; None when it does not resolve (no proxy beside this link): the page is then not
    passed on, and the rest of the link works as before."""
    try:
        host, port = page_upstream()
        return resolve(host), port
    except LinkError:
        return None


def render(folder, up_addr: str | None = None, listen: str | None = None, page_addr: str | None = None,
           state: Path | None = None) -> tuple[dict | None, str, str]:
    site = _site()
    s = read_set(folder, state) if folder is not None else None
    host, port = upstream()
    up = (up_addr or resolve(host), port)
    page_up = ((page_addr, page_upstream()[1]) if page_addr else _page_up()) if s and s.get('page') else None
    user = os.environ.get('STORAGEFORGE_EDGE_SITE_NGINX_USER') or None
    return s, nft_ruleset(s, up, site.resolvers(), page_up, dns_on()), nginx_conf(s, up, str(site.run_dir()), user, listen, page_up)


def check(folder) -> tuple[bool, str]:
    site = _site()
    try:
        s, ruleset, _ = render(folder)
        _, _, conf = render(folder, listen='127.0.0.1')
    except (LinkError, edgenet.NetError) as exc:
        return False, str(exc)
    said = [f'link: {s["address"]} on {s["iface"]}, {len(s["peers"])} exit(s) called']
    if s.get('page'):
        said.append(f'the page passed on from {len(s["page"]["from"])} exit(s)' if _page_up() else
                    'the page is offered, but its sign-in proxy does not resolve here: not passed on')
    work = site.run_dir() / f'.check-{os.getpid()}'
    work.mkdir(mode=0o700, exist_ok=True)
    try:
        (work / 'ruleset.nft').write_text(ruleset)
        (work / 'nginx.conf').write_text(conf)
        for tool, argv, what in (('nft', ['-c', '-f', str(work / 'ruleset.nft')], 'firewall: nft -c'),
                                 ('nginx', ['-e', 'stderr', '-t', '-q', '-c', str(work / 'nginx.conf')], 'nginx: nginx -t')):
            path = site._tool(tool)
            if not path:
                said.append(f'no {tool} here, not checked')
                continue
            code, out = site._call([path, *argv])
            if code:
                return False, f'{what} refused it:\n{out}'
            said.append(f'{what} passed')
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return True, '; '.join(said)


_RENDERED = {'upstream': None, 'page': None}


def reload(state: Path, root: Path | None = None) -> tuple[bool, str]:
    site = _site()
    if root is None:
        root = Path(edgenode.Node(state).state['root'])
    current = Path(root) / 'current'
    try:
        s, ruleset, conf = render(current if (current / edgenet.CTL_FILE).exists() else None, state=state)
    except (LinkError, edgenet.NetError) as exc:
        return False, str(exc)
    ok, said = site.load_firewall(ruleset)
    if not ok:
        return False, said
    _RENDERED['upstream'] = resolve(upstream()[0])
    _RENDERED['page'] = (_page_up() or (None,))[0] if s and s.get('page') else None
    ok2, said2 = site.nginx_signal(conf)
    return ok2, f'{said.replace(site.edgesites.TABLE, TABLE)}; {said2}'


def wait_token(path: Path, every: float = 2, tries: int = 300, sleep=time.sleep, out=sys.stderr) -> str:
    """The link's one-time token from the file the controller writes while the link has not joined."""
    for i in range(tries):
        try:
            text = path.read_text().strip()
            if text:
                return text
        except OSError:
            pass
        if i == 0:
            print(f'edge link: waiting for the controller to write its token to {path}', file=out)
        sleep(every)
    raise LinkError(f'no token in {path}: is the controller running, with STORAGEFORGE_EDGE_LINK_TOKEN_FILE set?')


def ship_status(state: Path) -> dict:
    site = _site()
    n = edgenode.Node(state)
    try:
        iface = json.loads((Path(n.state['root']) / 'current' / edgenet.NET_FILE).read_text()).get('iface')
    except (OSError, ValueError):
        iface = None
    return {**drops.read(site._tool('nft'), TABLE), 'handshakes': site.handshakes(iface), 'applied': n.state.get('last_applied'),
            'paths': edgepath.read_state(site.run_dir()), 'paths_file': edgepath.read_file_status(site.run_dir()), 'at': int(time.time())}


def run(state: Path, root: str, every: float, out=sys.stderr) -> int:
    site = _site()
    url = os.environ.get('STORAGEFORGE_EDGE_URL') or DEFAULT_URL
    joined = (state / 'node.json').exists()
    try:
        _, ruleset, _ = render(None)
    except LinkError as exc:
        print(f'edge link: {exc}', file=out)
        return 1
    ok, said = site.load_firewall(ruleset)
    print(f'edge link: locked down first: {said.replace(site.edgesites.TABLE, TABLE)}', file=out)
    if not ok and not os.environ.get('STORAGEFORGE_EDGE_SITE_NO_FIREWALL'):
        return 1
    if not joined:
        token = wait_token(Path(os.environ.get('STORAGEFORGE_EDGE_TOKEN_FILE') or DEFAULT_TOKEN_FILE), out=out)
        n = edgenode.join(state, edgenode.http_transport(url), token, root, url)
        if n.state['kind'] != 'controller':
            raise LinkError(f'the token was for an {n.state["kind"]}, not the controller\'s link')
        print(f'edge link: joined; the controller\'s key {n.state["controller_fingerprint"][:16]}… is pinned', file=out)
    n = edgenode.Node(state)
    proc = site.start_nginx(out)
    probe = edgepath.Agent(site.run_dir(), out)
    import signal

    def _stop(*_):
        if proc and proc.poll() is None:
            proc.send_signal(signal.SIGQUIT)
        probe.stop()
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, _stop)
    back = n.restore()
    if back is not None:
        print(f'edge link: the set in use: {back[1]}', file=out)
    if (Path(n.state['root']) / 'current').exists():
        print(f'edge link: {reload(state, Path(n.state["root"]))[1]}', file=out)
    transport = n.transport()
    shipper = logship.Shipper(state, None, lambda: ship_status(state))

    def after():
        try:
            moved = resolve(upstream()[0]) != _RENDERED['upstream']
        except LinkError:
            moved = False
        if _RENDERED['page'] is not None or (Path(n.state['root']) / 'current' / LINK_FILE).exists():
            try:
                cur = read_set(Path(n.state['root']) / 'current', state)
            except (LinkError, edgenet.NetError):
                cur = None
            if cur and cur.get('page'):
                moved = moved or (_page_up() or (None,))[0] != _RENDERED['page']
        if moved and (Path(n.state['root']) / 'current').exists():
            print(f'edge link: the controller beside it moved: {reload(state, Path(n.state["root"]))[1]}', file=out)
        probe.sync(Path(n.state['root']) / 'current', n.name, 'controller', n.state.get('controller_public'))
        got = shipper.once(n, transport)
        if got is not None and not got['ok']:
            print(f'{n.name}: its status was not taken ({got["status"]}): {got["error"]}', file=out)
    edgenode.pull_loop(n, transport, every, out=out, after=after)
    return 0


def status(state: Path) -> dict:
    n = edgenode.Node(state)
    st = ship_status(state)
    return {'node': n.name, 'kind': n.state['kind'], 'last_applied': n.state.get('last_applied'), 'last_failed': n.state.get('last_failed'),
            'handshakes': st['handshakes'], 'counters': st.get('counters') or None}


def main(argv, state: Path, root_default: str) -> int:
    import argparse
    p = argparse.ArgumentParser(prog='storageforge-edge-site link', description='The edge controller\'s own link to the edge network.')
    sub = p.add_subparsers(dest='cmd', required=True)
    r = sub.add_parser('run', help='lock down, join once, then pull for ever')
    r.add_argument('--root', default=os.environ.get('STORAGEFORGE_EDGE_NODE_ROOT') or root_default)
    r.add_argument('--every', type=float, default=float(os.environ.get('STORAGEFORGE_EDGE_PULL_EVERY') or 5))
    sub.add_parser('check', help='check a staged set (a bundle\'s check)').add_argument('folder')
    sub.add_parser('reload', help='the firewall and nginx from the set in use (a bundle\'s reload)')
    sub.add_parser('render', help='print the firewall and nginx configuration of a set').add_argument('folder', nargs='?')
    sub.add_parser('status', help='the node, its handshakes and the firewall\'s counters')
    args = p.parse_args(argv)
    try:
        if args.cmd == 'run':
            return run(state, args.root, args.every)
        if args.cmd == 'check':
            ok, said = check(args.folder)
            print(said)
            return 0 if ok else 1
        if args.cmd == 'reload':
            ok, said = reload(state)
            print(said)
            return 0 if ok else 1
        if args.cmd == 'render':
            folder = args.folder or Path(edgenode.Node(state).state['root']) / 'current'
            _, ruleset, conf = render(folder)
            print(ruleset + '\n' + conf, end='')
            return 0
        print(json.dumps(status(state), indent=1, sort_keys=True))
        return 0
    except (LinkError, edgenode.NodeError, edgenet.NetError, keys.EdgeSignError, OSError) as exc:
        print(f'edge link: {exc}', file=sys.stderr)
        return 1
