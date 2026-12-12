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
(drops.py), which the connector ships to the controller with its status.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import urllib.parse
from pathlib import Path

from . import drops, edgenet, edgesites, keys, logship, node as edgenode, tokens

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


def render(text: str, state: Path, folder: Path | None = None) -> tuple[dict, str, str]:
    """(parsed, nft ruleset, nginx configuration) from a targets.conf's text; folder: the set it is in (its net.json and
    controller.json: the exits it dials, and the controller on the edge network)."""
    t = edgesites.parse_targets(text)
    tunnel, net = tunnel_of(folder), net_of(folder)
    urls = sorted({a for u in _controller_urls(state) for a in controller_addresses(u)} - ({tunnel} if tunnel else set()))
    if t['off']:
        ruleset = edgesites.lockdown_ruleset(urls, resolvers(), tunnel=tunnel, net=net)
    else:
        ruleset = edgesites.nft_ruleset(t, urls, resolvers(), tunnel, (net or {}).get('peers', ()))
    conf = nginx_conf(t)
    return t, ruleset, conf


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

    def _stop(*_):
        if proc and proc.poll() is None:
            proc.send_signal(signal.SIGQUIT)
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, _stop)
    back = n.restore()
    if back is not None:
        print(f'edge site: the set in use: {back[1]}', file=out)
    if (Path(n.state['root']) / 'current' / edgesites.TARGETS_FILE).exists():
        print(f'edge site: {reload(state, Path(n.state["root"]))[1]}', file=out)
    transport = n.transport()
    shipper = logship.Shipper(state, None, lambda: ship_status(state))

    def ship():
        got = shipper.once(n, transport)
        if got is not None and not got['ok']:
            print(f'{n.name}: its status was not taken ({got["status"]}): {got["error"]}', file=out)
    edgenode.pull_loop(n, transport, every, out=out, after=ship)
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


def ship_status(state: Path) -> dict:
    """What the connector ships after each pull (logship.py): its firewall's counters, the addresses it dropped coming in and the
    destinations it refused going out (the design's egress drops), and its handshakes with its exits."""
    import time
    n = edgenode.Node(state)
    try:
        iface = json.loads((Path(n.state['root']) / 'current' / edgenet.NET_FILE).read_text()).get('iface')
    except (OSError, ValueError):
        iface = None
    return {**drops.read(_tool('nft'), edgesites.TABLE), 'handshakes': handshakes(iface), 'applied': n.state.get('last_applied'),
            'at': int(time.time())}


def status(state: Path) -> dict:
    n = edgenode.Node(state)
    out = {'node': n.name, 'kind': n.state['kind'], 'last_applied': n.state.get('last_applied'), 'last_failed': n.state.get('last_failed'),
           'counters': None}
    fw = drops.read(_tool('nft'), edgesites.TABLE, top=20)
    out['counters'] = fw['counters'] or None
    out['dropped_in'], out['dropped_out'] = fw['dropped_in'], fw['dropped_out']
    return out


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
    args = p.parse_args(argv)
    state = state_path(args.state)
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
