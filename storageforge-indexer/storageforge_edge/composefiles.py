"""The edge's compose files and a Proxmox VE host's forwards, as text: pure, with no database, so the main controller's plan steps
(storageforge_index/steps_edgeexit.py, steps_edge.py) and the edge controller's own wizard (standalone.py, for an install with no
main controller) write the same thing.

    exit_compose     the exit and CrowdSec in its network namespace, as the edge-exit step writes it (docker/edge-exit/compose.yml
                     with its settings filled in)
    site_compose     the site connector, as the edge-site step writes it (docker/edge-site/compose.yml)
    dnat_ruleset     table ip storageforge_edge_dnat for a Proxmox VE host with one public address: 80, 443 and the WireGuard port(s)
                     to the exit's guest, and nothing else; 22 and 8006 never
"""
from __future__ import annotations

import ipaddress
import re

CROWDSEC_IMAGE = 'docker.io/crowdsecurity/crowdsec:v1.8.3@sha256:37c8e8120838a18e1e27e1cd175764018143121972f3934ae801129fcc3c3c42'
DNAT_TABLE = 'storageforge_edge_dnat'
NEVER = (22, 8006)          # ssh and the Proxmox VE web interface: never forwarded to an exit, whatever a plan says
TCP_PORTS = (80, 443)
IFACE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}')
EDGE_URL = re.compile(r'https://[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?|https://\[[0-9A-Fa-f:.]{2,45}\](:[0-9]{1,5})?')
IMAGE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}')
PROJECT = 'sf-edge-exit'
SITE_PROJECT = 'sf-edge-site'


class DnatError(ValueError):
    """A forward to an exit that is refused. The text says why, for a person."""


# ── the exit's compose file ─────────────────────────────────────────
def exit_compose(url: str, image: str, wg_port: int, folder: str = '/etc/storageforge-edge-exit', devices_port: int | None = None) -> str:
    """The compose file edge-exit writes: docker/edge-exit/compose.yml with its settings filled in, its token and CrowdSec's key in
    files only root reads (tests/test_edge_exit_steps.py holds the two to the same services, ports and limits). devices_port: the
    remote devices' UDP port, published too when the exit has devices."""
    if not EDGE_URL.fullmatch(url) or not IMAGE.fullmatch(image) or not 1024 <= int(wg_port) <= 65535 or int(wg_port) in NEVER:
        raise ValueError('the exit\'s settings are not valid')
    if devices_port is not None and (not 1024 <= int(devices_port) <= 65535 or int(devices_port) in NEVER or int(devices_port) == int(wg_port)):
        raise ValueError('the devices\' port is 1024 to 65535, and not the edge network\'s')
    udp = [int(wg_port)] + ([int(devices_port)] if devices_port is not None else [])
    log = '    logging: {driver: json-file, options: {max-size: 5m, max-file: "3"}}'
    lines = [
        '# the edge exit, written by StorageForge (edge-exit step). It publishes 80 and 443 and the edge network\'s WireGuard port only',
        f'name: {PROJECT}', 'services:', '  exit:', f'    image: {image}', '    restart: unless-stopped', '    read_only: true', '    user: "0:0"',
        '    cap_drop: [ALL]', '    cap_add: [NET_ADMIN, SETUID, SETGID, CHOWN]', '    security_opt: ["no-new-privileges:true"]',
        '    sysctls: {net.ipv4.ip_unprivileged_port_start: "0", net.ipv4.conf.all.src_valid_mark: "1"}',
        f'    ports: ["80:80/tcp", "443:443/tcp", {", ".join(f"{chr(34)}{u}:{u}/udp{chr(34)}" for u in udp)}]',
        '    environment:', f'      STORAGEFORGE_EDGE_URL: "{url}"', '      STORAGEFORGE_EDGE_TOKEN_FILE: /run/secrets/edge-exit-token',
        '      STORAGEFORGE_EDGE_EXIT_CROWDSEC_KEY_FILE: /run/secrets/crowdsec-bouncer-key', '      TZ: "${TZ:-UTC}"',
        '    secrets: [edge-exit-token, crowdsec-bouncer-key]',
        '    volumes: ["state:/var/lib/storageforge-edge-exit", "root:/etc/storageforge-edge", "logs:/var/log/storageforge-edge-exit"]',
        '    tmpfs: ["/run/storageforge-edge-exit:rw,noexec,nosuid,nodev,size=64m,mode=0711", "/tmp:rw,noexec,nosuid,nodev,size=64m"]',
        '    deploy: {resources: {limits: {cpus: "2", memory: 1g, pids: 256}}}', log,
        '  crowdsec:', f'    image: {CROWDSEC_IMAGE}', '    restart: unless-stopped', '    network_mode: service:exit', '    depends_on: [exit]',
        '    cap_drop: [ALL]', '    security_opt: ["no-new-privileges:true"]', '    environment:',
        '      COLLECTIONS: crowdsecurity/nginx crowdsecurity/modsecurity crowdsecurity/http-cve',
        '      BOUNCER_KEY_edgeexit: "${STORAGEFORGE_EDGE_CROWDSEC_KEY:?the key file is missing}"', '      TZ: "${TZ:-UTC}"',
        '    volumes: ["logs:/var/log/edge-exit:ro", "crowdsec-data:/var/lib/crowdsec/data", "crowdsec-config:/etc/crowdsec"]',
        '    configs: [{source: crowdsec-acquis, target: /etc/crowdsec/acquis.d/edge-exit.yaml}]',
        '    deploy: {resources: {limits: {cpus: "1", memory: 512m, pids: 128}}}', log,
        'configs:', '  crowdsec-acquis:', '    content: |', '      filenames: [/var/log/edge-exit/access.log, /var/log/edge-exit/error.log]',
        '      labels: {type: nginx}',
        'secrets:', '  edge-exit-token:', f'    file: {folder}/token', '  crowdsec-bouncer-key:', '    environment: STORAGEFORGE_EDGE_CROWDSEC_KEY',
        'volumes:', '  state:', '  root:', '  logs:', '  crowdsec-data:', '  crowdsec-config:']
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


def dnat_ruleset(iface: str, exit_address: str, udp_ports, public: str = '') -> str:
    """table ip storageforge_edge_dnat: what reaches iface (for public, when given) on tcp 80 and 443 and on the WireGuard ports
    (udp) is sent to the exit, and nothing else. 22 and 8006 are refused whatever is asked: the host's own ssh and web interface
    stay the host's."""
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
    for p in [*TCP_PORTS, *udp]:
        if p in NEVER:
            raise DnatError(f'port {p} is never forwarded to an exit: it is the host\'s own ' + ('ssh' if p == 22 else 'web interface'))
    match = f'iifname "{iface}"' + (f' ip daddr {pub}' if pub else '')
    L = [f'# the edge exit\'s forwards: written by StorageForge (edge-dnat step). 80, 443 and the WireGuard port(s), nothing else.',
         f'table ip {DNAT_TABLE} {{', '\tcounter forwarded { comment "sent to the exit" }',
         '\tchain prerouting {', '\t\ttype nat hook prerouting priority dstnat; policy accept;']
    for p in TCP_PORTS:
        L.append(f'\t\t{match} tcp dport {p} counter name "forwarded" dnat to {ex}:{p}')
    for p in udp:
        L.append(f'\t\t{match} udp dport {p} counter name "forwarded" dnat to {ex}:{p} comment "the edge network\'s WireGuard"')
    L += ['\t}', '}']
    text = '\n'.join(L) + '\n'
    for p in NEVER:                                      # the writer's own last word
        if re.search(rf'dport {p}\b|:{p}\b', text):
            raise DnatError(f'port {p} would be forwarded')
    return text


# ── the site connector's compose file ───────────────────────────────
def site_compose(url: str, image: str, token_file: str = '/etc/storageforge-edge-site/token') -> str:
    """The compose file edge-site writes (steps_edge.edge_site_compose, in the host's script, has the same lines): the connector,
    which opens no port, with its token in a file only root reads."""
    if not EDGE_URL.fullmatch(url) or not IMAGE.fullmatch(image):
        raise ValueError('the site connector\'s settings are not valid')
    return '\n'.join([
        '# the edge site connector, written by StorageForge (edge-site step): it opens no port on this host',
        f'name: {SITE_PROJECT}', 'services:', '  site:', f'    image: {image}', '    restart: unless-stopped', '    read_only: true', '    user: "0:0"',
        '    cap_drop: [ALL]', '    cap_add: [NET_ADMIN, SETUID, SETGID]', '    security_opt: ["no-new-privileges:true"]',
        '    environment:', f'      STORAGEFORGE_EDGE_URL: "{url}"', '      STORAGEFORGE_EDGE_TOKEN_FILE: /run/secrets/edge-site-token',
        '    secrets: [edge-site-token]', '    volumes:', '      - state:/var/lib/storageforge-edge-site', '      - root:/etc/storageforge-edge',
        '    tmpfs:', '      - /run/storageforge-edge-site:rw,noexec,nosuid,nodev,size=4m,mode=0700', '      - /tmp:rw,noexec,nosuid,nodev,size=4m',
        '    deploy: {resources: {limits: {cpus: "0.5", memory: 128m, pids: 64}}}',
        '    logging: {driver: json-file, options: {max-size: 5m, max-file: "3"}}',
        'secrets:', '  edge-site-token:', f'    file: {token_file}', 'volumes:', '  state:', '  root:']) + '\n'
