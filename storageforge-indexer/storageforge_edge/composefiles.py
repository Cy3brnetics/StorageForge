"""The edge's compose files and a Proxmox VE host's forwards, as text: pure, with no database, so the main controller's plan steps
(storageforge_index/steps_edgeexit.py, steps_edge.py) and the edge controller's own wizard (standalone.py, for an install with no
main controller) write the same thing.

    exit_compose     the exit, CrowdSec in its network namespace and the edge functions' container on their own internal
                     network, as the edge-exit step writes it (docker/edge-exit/compose.yml with its settings filled in)
    controller_compose  the edge controller, the sign-in service, the proxy and the controller's link to the edge network, as
                     the edge-controller step writes it (docker-compose.edge.yml with images instead of builds)
    site_compose     the site connector, as the edge-site step writes it (docker/edge-site/compose.yml); with dns_bind, the LAN's
                     DNS published on that address only (site_dns_compose: docker/edge-site/compose.dns.yml with its settings filled in)
    dnat_ruleset     table ip storageforge_edge_dnat for a Proxmox VE host with one public address: 80, 443 and the WireGuard port(s)
                     to the exit's guest, and 53 (udp and tcp) when the exit is a nameserver, and nothing else; a management port
                     (NEVER) never
    ui_guard_ruleset table inet storageforge_edge_ui for an exit's host that runs the edge controller too: the page's published port
                     is refused to everything but the network of the address it is published on (and the edge network and the
                     remote devices' ranges, which the deploy adds), before Docker's forwarding sees it

The edge controller's API is never published to the internet nor forwarded to it: the nodes reach it over the edge network only,
through the controller's link (storageforge_edge/link.py), which calls out to the exits.
"""
from __future__ import annotations

import ipaddress
import json
import re

CROWDSEC_IMAGE = 'docker.io/crowdsecurity/crowdsec:v1.8.3@sha256:37c8e8120838a18e1e27e1cd175764018143121972f3934ae801129fcc3c3c42'
DNAT_TABLE = 'storageforge_edge_dnat'
# management ports: never forwarded to an exit nor published by one, whatever a plan says. ssh, the Proxmox VE web interface, and the
# edge controller's API and its nodes' listener (the nodes reach it over the edge network only)
NEVER = (22, 8006, 8470, 8471)
NEVER_WHY = {22: "the host's own ssh", 8006: "the host's own web interface",
             8470: "the edge controller's API, which nodes reach over the edge network only",
             8471: "the edge controller's nodes' listener, which only its link reaches"}
TCP_PORTS = (80, 443)
IFACE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}')
EDGE_URL = re.compile(r'https://[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?|https://\[[0-9A-Fa-f:.]{2,45}\](:[0-9]{1,5})?')
IMAGE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}')
PROJECT = 'sf-edge-exit'
SITE_PROJECT = 'sf-edge-site'


class DnatError(ValueError):
    """A forward to an exit that is refused. The text says why, for a person."""


# ── the exit's compose file ─────────────────────────────────────────
RELAY_FIRST = 41000                  # the edge network's relay ports (ringpath.RELAY_PORTS['sfedge']), the first relay_ports published
RELAY_PORTS_DEFAULT = 16             # 16 pairs through each exit; 32 docker-proxy processes with Docker's default userland proxy
DNS_PORT = 5300                      # the exit's nameserver inside its container (exitdns.py); published as 53
WORKERS_NET = '10.255.255.248/29'    # the exit and its edge functions' container only (compile_workers.DEFAULT_*_ADDR)
WORKER_ADDR, WORKER_EXIT_ADDR = '10.255.255.251', '10.255.255.250'


def worker_image(exit_image: str) -> str:
    """The edge functions' image beside an exit image: the same registry, name and tag with edgeworker for edgeexit (a digest
    pins the exit's image only, so it is left out); storageforge-edgeworker with the same tag when the name has no edgeexit."""
    ref = exit_image.split('@', 1)[0]
    name, _, tag = ref.rpartition(':') if ':' in ref.rsplit('/', 1)[-1] else (ref, '', '')
    from storageforge_index import __version__
    tag = tag or __version__
    if 'edgeexit' in name.rsplit('/', 1)[-1]:
        head, _, last = name.rpartition('/')
        return (head + '/' if head else '') + last.replace('edgeexit', 'edgeworker') + ':' + tag
    return f'storageforge-edgeworker:{tag}'


def exit_compose(url: str, image: str, wg_port: int, folder: str = '/etc/storageforge-edge-exit', devices_port: int | None = None,
                 dns: bool = False, worker: str | None = None, dot: bool = False, relay_ports: int = RELAY_PORTS_DEFAULT) -> str:
    """The compose file edge-exit writes: docker/edge-exit/compose.yml with its settings filled in, its token and CrowdSec's key in
    files only root reads (tests/test_edge_exit_steps.py holds the two to the same services, ports and limits). devices_port: the
    remote devices' UDP port, published too when the exit has devices. url: the controller's URL, only for a token that enrols there
    (sfe1); empty when the token enrols over the edge network. dns: the exit is a nameserver of a domain (edgedns.py): 53, udp and
    tcp, is published to its nameserver's port inside. It forwards (ip_forward) for the sites it relays to the controller
    only: its firewall's forward chain drops everything else. worker: the edge functions' image (worker_image(image) when None); its
    container idles until a worker is attached. dot: the remote devices' DNS over TLS is published (devicedns.py): tcp 853 too.
    relay_ports: how many of the edge network's relay ports, from 41000 on, are published (udp), 0 to 1000, and told to the exit
    (STORAGEFORGE_EDGE_RELAY_PORTS), which tells the controller: it gives the exit relay ports among these only, and none when 0.
    Docker's userland proxy runs a process per published port and family (about 9 MB each), so the default is a small range."""
    worker = worker or worker_image(image)
    if not IMAGE.fullmatch(worker):
        raise ValueError('the exit\'s settings are not valid')
    if (url and not EDGE_URL.fullmatch(url)) or not IMAGE.fullmatch(image) or not 1024 <= int(wg_port) <= 65535 or int(wg_port) in NEVER:
        raise ValueError('the exit\'s settings are not valid')
    if devices_port is not None and (not 1024 <= int(devices_port) <= 65535 or int(devices_port) in NEVER or int(devices_port) == int(wg_port)):
        raise ValueError('the devices\' port is 1024 to 65535, and not the edge network\'s')
    if type(relay_ports) is not int or not 0 <= relay_ports <= 1000:
        raise ValueError('the relay ports published are 0 to 1000')
    udp = [int(wg_port)] + ([int(devices_port)] if devices_port is not None else [])
    if any(RELAY_FIRST <= u < RELAY_FIRST + relay_ports for u in udp):
        raise ValueError('the WireGuard ports are not among the relay ports')
    relay = f', "{RELAY_FIRST}-{RELAY_FIRST + relay_ports - 1}:{RELAY_FIRST}-{RELAY_FIRST + relay_ports - 1}/udp"' if relay_ports else ''
    log = '    logging: {driver: json-file, options: {max-size: 5m, max-file: "3"}}'
    lines = [
        '# the edge exit, written by StorageForge (edge-exit step). It publishes 80 and 443, the edge network\'s WireGuard port and its relay ports only',
        f'name: {PROJECT}', 'services:', '  exit:', f'    image: {image}', '    restart: unless-stopped', '    read_only: true', '    user: "0:0"',
        '    cap_drop: [ALL]', '    cap_add: [NET_ADMIN, SETUID, SETGID, CHOWN]', '    group_add: ["10007"]', '    security_opt: ["no-new-privileges:true"]',
        '    sysctls: {net.ipv4.ip_unprivileged_port_start: "0", net.ipv4.conf.all.src_valid_mark: "1", net.ipv4.ip_forward: "1", '
        'net.ipv4.conf.all.send_redirects: "0"}',
        f'    ports: ["80:80/tcp", "443:443/tcp", {", ".join(f"{chr(34)}{u}:{u}/udp{chr(34)}" for u in udp)}'
        + relay + (f', "53:{DNS_PORT}/udp", "53:{DNS_PORT}/tcp"' if dns else '') + (', "853:853/tcp"' if dot else '') + ']',
        '    environment:', *([f'      STORAGEFORGE_EDGE_URL: "{url}"'] if url else []), '      STORAGEFORGE_EDGE_TOKEN_FILE: /run/secrets/edge-exit-token',
        '      STORAGEFORGE_EDGE_EXIT_CROWDSEC_KEY_FILE: /run/secrets/crowdsec-bouncer-key',
        f'      STORAGEFORGE_EDGE_RELAY_PORTS: "{relay_ports}"', f'      STORAGEFORGE_EDGE_WORKER_ADDR: {WORKER_ADDR}', f'      STORAGEFORGE_EDGE_WORKER_EXIT_ADDR: {WORKER_EXIT_ADDR}', '      TZ: "${TZ:-UTC}"',
        f'    networks: {{default: {{}}, workers: {{ipv4_address: {WORKER_EXIT_ADDR}}}}}',
        '    secrets: [edge-exit-token, crowdsec-bouncer-key]',
        '    volumes: ["state:/var/lib/storageforge-edge-exit", "root:/etc/storageforge-edge", "logs:/var/log/storageforge-edge-exit", '
        '"worker-conf:/var/lib/storageforge-edge-worker/conf", "worker-data:/var/lib/storageforge-edge-worker/data"]',
        '    tmpfs: ["/run/storageforge-edge-exit:rw,noexec,nosuid,nodev,size=64m,mode=0711", "/tmp:rw,noexec,nosuid,nodev,size=64m"]',
        '    deploy: {resources: {limits: {cpus: "2", memory: 1g, pids: 256}}}', log,
        '  worker:', f'    image: {worker}', '    restart: unless-stopped', '    read_only: true', '    user: "10007:10007"',
        '    cap_drop: [ALL]', '    security_opt: ["no-new-privileges:true"]', f'    networks: {{workers: {{ipv4_address: {WORKER_ADDR}}}}}',
        '    volumes: ["worker-conf:/conf:ro", "worker-data:/data"]', '    tmpfs: ["/tmp:rw,noexec,nosuid,nodev,size=16m"]',
        '    deploy: {resources: {limits: {cpus: "1", memory: 768m, pids: 256}}}', log,
        '  crowdsec:', f'    image: {CROWDSEC_IMAGE}', '    restart: unless-stopped', '    network_mode: service:exit', '    depends_on: [exit]',
        # Stop a stranded CrowdSec so Docker rejoins the exit's new network (docker/edge-exit/compose.yml).
        '    healthcheck:', '      test: [\'CMD-SHELL\', \'if [ "$$(ls /sys/class/net)" = lo ]; then kill -TERM 1; exit 1; fi\']', '      interval: 5s',
        '    cap_drop: [ALL]', '    security_opt: ["no-new-privileges:true"]', '    environment:',
        '      COLLECTIONS: crowdsecurity/nginx crowdsecurity/modsecurity crowdsecurity/http-cve',
        '      BOUNCER_KEY_edgeexit: "${STORAGEFORGE_EDGE_CROWDSEC_KEY:?the key file is missing}"', '      TZ: "${TZ:-UTC}"',
        '    volumes: ["logs:/var/log/edge-exit:ro", "crowdsec-data:/var/lib/crowdsec/data", "crowdsec-config:/etc/crowdsec"]',
        '    configs: [{source: crowdsec-acquis, target: /etc/crowdsec/acquis.d/edge-exit.yaml}]',
        '    deploy: {resources: {limits: {cpus: "1", memory: 512m, pids: 128}}}', log,
        'configs:', '  crowdsec-acquis:', '    content: |', '      filenames: [/var/log/edge-exit/access.log, /var/log/edge-exit/error.log]',
        '      labels: {type: nginx}',
        'networks:', '  workers:', '    internal: true', f'    ipam: {{config: [{{subnet: {WORKERS_NET}}}]}}',
        'secrets:', '  edge-exit-token:', f'    file: {folder}/token', '  crowdsec-bouncer-key:', f'    file: {folder}/crowdsec-key',
        'volumes:', '  state:', '  root:', '  logs:', '  crowdsec-data:', '  crowdsec-config:', '  worker-conf:', '  worker-data:']
    return '\n'.join(lines) + '\n'


# ── the forwards on a Proxmox VE host ───────────────────────────────
def parse_udp_ports(text) -> list[int]:
    if isinstance(text, (list, tuple)):
        words = [str(w) for w in text]
    else:
        words = [w for w in re.split(r'[\s,]+', str(text or '').strip()) if w]
    out = []
    for w in words:
        if not re.fullmatch(r'[0-9]{1,5}', w) or not 1 <= int(w) <= 65535:
            raise DnatError(f'{w!r} is not a port')
        out.append(int(w))
    if not out:
        raise DnatError('the edge network\'s WireGuard port is needed: the exit\'s sites reach it there')
    if len(out) > 8:
        raise DnatError('at most 8 WireGuard ports')
    return sorted(set(out))


def dnat_ruleset(iface: str, exit_address: str, udp_ports, public: str = '', dns: bool = False, dot: bool = False,
                 relay_ports: int = 0) -> str:
    """table ip storageforge_edge_dnat: what reaches iface (for public, when given) on tcp 80 and 443 and on the WireGuard ports
    (udp), on 53 udp and tcp when the exit is a nameserver (dns), and on tcp 853 when the remote devices' DNS over TLS is published
    there (dot), is sent to the exit, and nothing else. A management port (NEVER: 22, 8006, 8470, 8471) is refused whatever is asked: the
    host's own ssh and web interface stay the host's, and the edge controller's API is reached over the edge network only, even when
    the controller runs in the exit's guest. relay_ports: the first so many of the edge network's relay ports (udp, from 41000), as
    the exit's compose file publishes them."""
    if not IFACE.fullmatch(iface or ''):
        raise DnatError('the public interface is a name such as vmbr0')
    try:
        ex = ipaddress.IPv4Address(exit_address)
    except ValueError:
        raise DnatError('the exit\'s address is the IPv4 address of its guest, such as 10.10.10.20') from None
    if ex.is_loopback or ex.is_multicast or ex.is_unspecified or ex.is_link_local:
        raise DnatError(f'{ex} cannot be an exit\'s address')
    pub = None
    if public:
        try:
            pub = ipaddress.IPv4Address(public)
        except ValueError:
            raise DnatError('the public address is this host\'s IPv4 address, or empty for every address on the interface') from None
    udp = parse_udp_ports(udp_ports)
    tcp = list(TCP_PORTS)
    if dns and 53 in udp:
        raise DnatError('53 is the nameserver\'s, not a WireGuard port')
    for p in [*tcp, *udp]:
        if p in NEVER:
            raise DnatError(f'port {p} is never forwarded to an exit: it is {NEVER_WHY[p]}')
    match = f'iifname "{iface}"' + (f' ip daddr {pub}' if pub else '')
    L = [f'# the edge exit\'s forwards: written by StorageForge (edge-dnat step). 80, 443, the WireGuard port(s)' + (' and DNS' if dns else '')
         + (' and DNS over TLS' if dot else '') + ', nothing else.',
         f'table ip {DNAT_TABLE} {{', '\tcounter forwarded { comment "sent to the exit" }',
         '\tchain prerouting {', '\t\ttype nat hook prerouting priority dstnat; policy accept;']
    for p in tcp:
        L.append(f'\t\t{match} tcp dport {p} counter name "forwarded" dnat to {ex}:{p}')
    for p in udp:
        L.append(f'\t\t{match} udp dport {p} counter name "forwarded" dnat to {ex}:{p} comment "the edge network\'s WireGuard"')
    if dns:
        for proto in ('udp', 'tcp'):
            L.append(f'\t\t{match} {proto} dport 53 counter name "forwarded" dnat to {ex}:53 comment "the exit\'s nameserver"')
    if dot:
        L.append(f'\t\t{match} tcp dport 853 counter name "forwarded" dnat to {ex}:853 comment "the remote devices\' DNS over TLS"')
    if type(relay_ports) is not int or not 0 <= relay_ports <= 1000:
        raise DnatError('the relay ports are 0 to 1000')
    if relay_ports:
        last = RELAY_FIRST + relay_ports - 1
        L.append(f'\t\t{match} udp dport {RELAY_FIRST}-{last} counter name "forwarded" dnat to {ex} comment "the edge network\'s relay ports"')
    L += ['\t}', '}']
    text = '\n'.join(L) + '\n'
    for p in NEVER:                                      # the writer's own last word
        if re.search(rf'dport {p}\b|:{p}\b', text):
            raise DnatError(f'port {p} would be forwarded')
    return text


# ── the page's port on an exit's host that runs the edge controller too ──
UI_TABLE = 'storageforge_edge_ui'


def ui_guard_nets(bind: str, networks=()) -> list[str]:
    """The networks the page's port is left open to on its host, from the address it is published on: loopback for a loopback address;
    for an address of the host, the network of its interface (networks: the host's interface networks, as CIDR); for every address
    (0.0.0.0, ::), all of the host's networks. None when that is not known or the page is meant for anyone (an empty list: no guard)."""
    ip = ipaddress.ip_address(bind)
    nets = []
    for n in networks or ():
        try:
            nets.append(ipaddress.ip_interface(n).network)
        except ValueError:
            continue
    if ip.is_loopback:
        return ['127.0.0.0/8', '::1/128']
    if ip.is_unspecified:
        return sorted({str(n) for n in nets if not n.is_global and n.version == ip.version}, key=lambda x: ipaddress.ip_network(x))
    mine = [n for n in nets if ip in n]
    return [str(mine[0])] if mine else [f'{ip}/{ip.max_prefixlen}']


def ui_guard_ruleset(port: int, nets) -> str:
    """table inet storageforge_edge_ui: tcp port (the page's, as Docker publishes it) is let through from loopback and nets only. It
    hooks prerouting at mangle priority (-150, before Docker's DNAT at -100) for addresses of this host (fib daddr type local), and
    input for a listener of its own: a connection from anywhere else is counted and dropped. More ranges are added after the table
    with `add element` lines (the edge network's and the remote devices', which are known only on the host)."""
    port = int(port)
    if not 1024 <= port <= 65535 or port in (22, 8006, 8471):
        raise ValueError('the page\'s port is 1024 to 65535')
    v4, v6 = [], []
    for n in nets or ():
        net = ipaddress.ip_network(str(n), strict=False)
        if net.prefixlen == 0:
            raise ValueError(f'{net} is everyone: the page\'s port is guarded for a network, not opened to the internet')
        (v4 if net.version == 4 else v6).append(net)
    v4 = [str(x) for x in ipaddress.collapse_addresses(v4)]
    v6 = [str(x) for x in ipaddress.collapse_addresses(v6)]
    L = [f'# the edge controller\'s page on this host: written by StorageForge (edge-controller step). tcp {port} from these networks only.',
         f'table inet {UI_TABLE} {{', '\tcounter refused { comment "the page\'s port, from elsewhere" }']
    for fam, els in ((4, v4), (6, v6)):
        L.append(f'\tset allowed_v{fam} {{ type ipv{fam}_addr; flags interval; auto-merge;' + (f' elements = {{ {", ".join(els)} }}' if els else '') + ' }')
    L += ['\tchain prerouting {', '\t\ttype filter hook prerouting priority -150; policy accept;',
          f'\t\ttcp dport {port} fib daddr type local jump guard', '\t}',
          '\tchain input {', '\t\ttype filter hook input priority -150; policy accept;', f'\t\ttcp dport {port} jump guard', '\t}',
          '\tchain guard {', '\t\tiif "lo" accept', '\t\tip saddr @allowed_v4 accept', '\t\tip6 saddr @allowed_v6 accept',
          '\t\tlimit rate 6/minute log prefix "edge-page refused: " level warn', '\t\tcounter name "refused" drop', '\t}', '}']
    return '\n'.join(L) + '\n'


# ── the site connector's compose file ───────────────────────────────
SITE_DNS_PORTS = (10053, 10853, 10443)          # the LAN's DNS inside the container: plain, DoT, DoH (sitedns.PORTS)
SITE_LIMITS = '    deploy: {resources: {limits: {cpus: "0.5", memory: 128m, pids: 64}}}'
SITE_DNS_LIMITS = '    deploy: {resources: {limits: {cpus: "0.5", memory: 192m, pids: 160}}}'


def site_dns_ports(bind: str, doh_port: int = 8853) -> list[str]:
    """The site service's port lines for its LAN's DNS (sitedns.py): 53 (udp, tcp), 853 and doh_port, on bind only: the LAN address
    of the connector's machine, a private IPv4 one, never the internet's. IPv4 only: the connector's network and listeners are
    IPv4, so a question to an IPv6 address would reach it from Docker's own address and never be answered."""
    try:
        a = ipaddress.ip_address(bind)
    except ValueError:
        raise ValueError('the LAN\'s DNS is published on an IP address of this host on the LAN') from None
    if a.version != 4:
        raise ValueError('the LAN\'s DNS is published on an IPv4 address: the connector answers IPv4 only')
    if a.is_unspecified or a.is_loopback or not any(a in ipaddress.ip_network(n) for n in PRIVATE_NETS if n != '100.64.0.0/10'):
        raise ValueError('the LAN\'s DNS is published on a private address of this host only, never every address or the internet')
    if type(doh_port) is not int or doh_port in (53, 853) or not (doh_port == 443 or 1024 <= doh_port <= 65535):
        raise ValueError('DNS over HTTPS is on 8853 (the default), 443, or another port from 1024')
    host = str(a)
    dns, dot, doh = SITE_DNS_PORTS
    return [f'      - "{host}:53:{dns}/udp"', f'      - "{host}:53:{dns}/tcp"', f'      - "{host}:853:{dot}/tcp"', f'      - "{host}:{doh_port}:{doh}/tcp"']


def site_dns_compose(bind: str, doh_port: int = 8853) -> str:
    """The override file that turns the LAN's DNS on (compose.dns.yml): `docker compose -f compose.yml -f compose.dns.yml up -d`.
    Without it the connector publishes nothing, as before."""
    return '\n'.join(['# the LAN\'s DNS beside the site connector: 53, 853 and DNS over HTTPS on the LAN address only', 'services:', '  site:',
                      '    ports:', *site_dns_ports(bind, doh_port), SITE_DNS_LIMITS]) + '\n'


def site_compose(url: str, image: str, token_file: str = '/etc/storageforge-edge-site/token', dns_bind: str = '', doh_port: int = 8853) -> str:
    """The compose file edge-site writes (steps_edge.edge_site_compose, in the host's script, has the same lines): the connector,
    which opens no port, with its token in a file only root reads. url: only for a token that enrols at the controller's URL (sfe1);
    empty when it enrols over the edge network, through its exit. dns_bind: the LAN's DNS published there (site_dns_ports), in the
    one file."""
    if (url and not EDGE_URL.fullmatch(url)) or not IMAGE.fullmatch(image):
        raise ValueError('the site connector\'s settings are not valid')
    ports = ['    ports:', *site_dns_ports(dns_bind, doh_port)] if dns_bind else []
    return '\n'.join([
        '# the edge site connector, written by StorageForge (edge-site step): ' + (f'it publishes its LAN DNS on {dns_bind} only' if dns_bind
                                                                                 else 'it opens no port on this host'),
        f'name: {SITE_PROJECT}', 'services:', '  site:', f'    image: {image}', '    restart: unless-stopped', '    read_only: true', '    user: "0:0"',
        '    cap_drop: [ALL]', '    cap_add: [NET_ADMIN, SETUID, SETGID]', '    security_opt: ["no-new-privileges:true"]',
        '    environment:', *([f'      STORAGEFORGE_EDGE_URL: "{url}"'] if url else []), '      STORAGEFORGE_EDGE_TOKEN_FILE: /run/secrets/edge-site-token',
        '    secrets: [edge-site-token]', '    volumes:', '      - state:/var/lib/storageforge-edge-site', '      - root:/etc/storageforge-edge',
        '    tmpfs:', '      - /run/storageforge-edge-site:rw,noexec,nosuid,nodev,size=4m,mode=0700', '      - /tmp:rw,noexec,nosuid,nodev,size=4m',
        *ports, SITE_DNS_LIMITS if dns_bind else SITE_LIMITS,
        '    logging: {driver: json-file, options: {max-size: 5m, max-file: "3"}}',
        'secrets:', '  edge-site-token:', f'    file: {token_file}', 'volumes:', '  state:', '  root:']) + '\n'


# ── the edge controller's compose file ──────────────────────────────
AUTHELIA_IMAGE = 'docker.io/authelia/authelia:4.39.28@sha256:bd97cff4fcbf715b5ff1f9ae286afbe6033afce385302520b0368122d43a6f54'
CONTROLLER_PROJECT = 'sf-edge'
DNS_IMAGE = 'docker.io/powerdns/pdns-auth-50:5.0.10@sha256:cdfeac364469d41adc908e20c605a544e97ed9bf1401735705671fc9456a29c7'
# the hidden primary's start: its database made once from the image's own schema, then the server in the foreground
DNS_COMMAND = ('test -s /dns/db/pdns.sqlite3 || sqlite3 /dns/db/pdns.sqlite3 < /usr/local/share/doc/pdns/schema.sqlite3.sql; '
               'exec /usr/local/sbin/pdns_server --config-dir=/dns/conf --guardian=no --daemon=no --disable-syslog --write-pid=no '
               '--socket-dir=/tmp')
PRIVATE_NETS = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7')
DOMAIN = re.compile(r'(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?')


def controller_compose(domain: str, bind: str, port: int, image: str, proxy_image: str, tls_names: str = '', link_image: str = '',
                       mgmt_public: bool = False, dns_bind: str = '127.0.0.1') -> str:
    """docker-compose.edge.yml as the edge-controller step writes it: the same four services, limits and volumes, with images a
    registry serves instead of builds (tests/test_edge_deploy.py holds the two to the same services, ports and volumes). link_image:
    the site connector's image, which the controller's link runs from (link.py); without one, no link, and nodes enrol and pull at
    the controller's URL as before. The page is published on bind:port only; the link passes it on from remote devices too
    (edgedevices.ADMIN). mgmt_public: the operator chose to publish the page on the internet (the plan's public_ok), which the
    controller then reports as a standing finding (monitor.py, mgmt-public). With the link comes the hidden primary (dnsprimary.py,
    docs/edge-dns.md): PowerDNS in the link's network namespace, its port 53 published on dns_bind only, a private address (the LAN
    asks it for internal names), never the internet."""
    try:
        ipaddress.ip_address(bind)
        dns_ip = ipaddress.ip_address(dns_bind)
    except ValueError:
        raise ValueError('the address it is published on is an IP address, such as 127.0.0.1 or this host\'s LAN address') from None
    if not (dns_ip.is_loopback or any(dns_ip in ipaddress.ip_network(n) for n in PRIVATE_NETS)):
        raise ValueError('the nameserver for the LAN is published on a private address only, never the internet')
    if not DOMAIN.fullmatch(domain or '') or not IMAGE.fullmatch(image or '') or not IMAGE.fullmatch(proxy_image or '') \
            or (link_image and not IMAGE.fullmatch(link_image)) or not 1024 <= int(port) <= 65535 or int(port) in (22, 8006, 8471) \
            or not re.fullmatch(r'[A-Za-z0-9.:\[\] -]{0,500}', tls_names or ''):
        raise ValueError('the edge controller\'s settings are not valid')
    pub = f'[{bind}]' if ':' in bind else bind
    dns_pub = f'[{dns_bind}]' if ':' in dns_bind else dns_bind
    log = '    logging: {driver: json-file, options: {max-size: 5m, max-file: "3"}}'
    hard = ['    restart: unless-stopped', '    cap_drop: [ALL]', '    security_opt: ["no-new-privileges:true"]']
    lines = [
        '# the edge controller, written by StorageForge (edge-controller step): its page and API on one port only',
        f'name: {CONTROLLER_PROJECT}', 'services:', '  edge:', f'    image: {image}', *hard, '    read_only: true', '    environment:',
        f'      STORAGEFORGE_EDGE_DOMAIN: "{domain}"', f'      STORAGEFORGE_EDGE_PORT: "{int(port)}"', f'      STORAGEFORGE_EDGE_TLS_NAMES: "{tls_names}"',
        '      STORAGEFORGE_EDGE_TLS_DIR: /tls', '      STORAGEFORGE_EDGE_AUTHELIA_DIR: /authelia', '      STORAGEFORGE_EDGE_INTERNAL: "1"',
        '      STORAGEFORGE_EDGE_TRUSTED_PROXIES: proxy 127.0.0.1 ::1', '      STORAGEFORGE_EDGE_CHECK_ADDRESS: proxy:8443',
        f'      STORAGEFORGE_EDGE_PUBLISHED: "{pub}:{int(port)}"', f'      STORAGEFORGE_EDGE_MGMT_PUBLIC: "{"1" if mgmt_public else ""}"',
        *(['      STORAGEFORGE_EDGE_NODES_LISTEN: "0.0.0.0:8471"', '      STORAGEFORGE_EDGE_LINK_TOKEN_FILE: /link/token',
           '      STORAGEFORGE_EDGE_DNS_DIR: /dns'] if link_image else []),
        '    volumes: ["data:/var/lib/storageforge-edge", "tls:/tls", "authelia:/authelia"' + (', "link:/link", "dns:/dns"]' if link_image else ']'),
        '    tmpfs: ["/tmp:rw,noexec,nosuid,nodev,size=16m"]',
        '    deploy: {resources: {limits: {cpus: "0.5", memory: 512m, pids: 64}}}', log,
        '  authelia:', f'    image: {AUTHELIA_IMAGE}', *hard, '    user: "10003:10003"', '    environment:',
        '      AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET_FILE: /config/secrets/jwt',
        '      AUTHELIA_SESSION_SECRET_FILE: /config/secrets/session', '      AUTHELIA_STORAGE_ENCRYPTION_KEY_FILE: /config/secrets/storage_key',
        '    volumes: ["authelia:/config", "tls:/tls:ro"]', '    depends_on: {edge: {condition: service_healthy}}',
        '    deploy: {resources: {limits: {cpus: "0.5", memory: 256m, pids: 64}}}', log,
        '  proxy:', f'    image: {proxy_image}', *hard, '    read_only: true', f'    ports: ["{pub}:{int(port)}:8443"]',
        '    volumes: ["tls:/tls:ro"]', '    tmpfs: ["/tmp:rw,noexec,nosuid,nodev,size=16m"]',
        '    depends_on: {edge: {condition: service_healthy}, authelia: {condition: service_started}}',
        '    deploy: {resources: {limits: {cpus: "0.5", memory: 128m, pids: 64}}}', log]
    if link_image:
        lines += [
            '  link:', f'    image: {link_image}', *hard, '    read_only: true', '    user: "0:0"', '    command: ["link", "run"]',
            '    cap_add: [NET_ADMIN, SETUID, SETGID]', '    group_add: ["10003"]',
            '    sysctls: {net.ipv4.conf.all.src_valid_mark: "1"}', '    environment:',
            '      STORAGEFORGE_EDGE_URL: "https://edge:8471"', '      STORAGEFORGE_EDGE_LINK_UPSTREAM: "edge:8471"',
            '      STORAGEFORGE_EDGE_LINK_PAGE_UPSTREAM: "proxy:8443"',
            '      STORAGEFORGE_EDGE_TOKEN_FILE: /link/token', '      STORAGEFORGE_EDGE_LINK_DNS: "1"',
            f'    ports: ["{dns_pub}:53:5300/udp", "{dns_pub}:53:5300/tcp"]',
            '    volumes: ["link:/link:ro", "link-state:/var/lib/storageforge-edge-site", "link-root:/etc/storageforge-edge"]',
            '    tmpfs: ["/run/storageforge-edge-site:rw,noexec,nosuid,nodev,size=4m,mode=0700", "/tmp:rw,noexec,nosuid,nodev,size=4m"]',
            '    depends_on: {edge: {condition: service_healthy}}',
            '    deploy: {resources: {limits: {cpus: "0.5", memory: 128m, pids: 64}}}', log,
            '  dns:', f'    image: {DNS_IMAGE}', *hard, '    read_only: true', '    network_mode: service:link', '    user: "10003:10003"',
            '    entrypoint: ["/usr/bin/tini", "--", "/bin/sh", "-c"]', f'    command: [{json.dumps(DNS_COMMAND)}]',
            '    volumes: ["dns:/dns"]', '    tmpfs: ["/tmp:rw,noexec,nosuid,nodev,size=4m"]',
            '    depends_on: {edge: {condition: service_healthy}, link: {condition: service_started}}',
            '    deploy: {resources: {limits: {cpus: "0.5", memory: 256m, pids: 64}}}', log]
    lines += ['volumes:', '  data:', '  tls:', '  authelia:', *(['  link:', '  link-state:', '  link-root:', '  dns:'] if link_image else [])]
    return '\n'.join(lines) + '\n'
