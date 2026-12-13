#!/usr/bin/env python3
"""Tier 30 of the lab: the edge (SF Edge, spec docs/superpowers/specs/2026-12-12-sf-edge-design.md, phase 8) on real hardware.

NOT RUN. This file was written on 2026-12-12 where neither the KVM lab nor the hardware below can be reached, so no check below has
ever passed or failed: it is not lab-tested. A first run will most likely have to correct it. A check that cannot be made shows as
skip with the reason, never as passed.

Unlike the other tiers, most of it cannot run on the lab's VMs: an exit needs a public address, a domain that points at it and a
certificate authority that can reach it. So it runs against hardware the operator names in $SFLAB_STATE/edge-hardware.json, with
the lab's controller (sf-ctl) as the main controller. Without that file every check is a skip that says so. The file:

    {"pve":      {"ssh": "root@pve.example.net", "public": "<the Proxmox VE host's one public IPv4>", "iface": "vmbr0",
                  "bridge": "vmbr0", "storage": "local-lvm", "guest_ip": "10.10.10.50/24", "gateway": "10.10.10.1"},
     "site":     {"ssh": "admin@site.lan", "target_port": 18330},
     "domains":  {"controller": "edge.example.net", "resource": "files.example.net", "home_controller": "edge.home.example.net"},
     "acme_email": "someone@example.net",
     "main_host": "<sf-ctl as a scanned host, optional: without it, the wizard asks which host it runs on when it needs to>",
     "phone":    true,
     "dns":      {"zone": "lab.example.net"},
     "exit2":    {"ssh": "admin@exit2.example.net", "public": "<a second host's public IPv4, with Docker>"}}

exit2 (optional, several exits): a second host on the internet with its own public IPv4 and Docker, reached over SSH with sudo like
the others. The tier gives it the standalone kit's files for a second exit. Without it the edge-multi checks are skips that say so.

dns.zone (optional, edge-dns): a zone the exit may serve as its nameserver for the edge-dns checks. Its delegation at the registrar is
not needed: the checks ask the exit's public address directly. Without it the edge-dns checks are skips that say so.

The operator's own set-up, as the owner runs it: a Proxmox VE host on the internet with one public IPv4 (the exit is a new Debian 13
LXC guest on it, behind its forwards), a site in the homelab, and a phone with the WireGuard app. Before the tier: both domains
point at the Proxmox host's public address (home_controller, optional, at the site host's LAN address in the resolver sf-ctl uses);
the edge controller's port is never forwarded, so sf-ctl and the machine running the lab reach the exit guest's own address for the
edge page and the admin link (the lab's resolver points the controller's domain at the guest's address); the Proxmox host and the site host are hosts of sf-ctl (scanned, a key bound for scan
and deploy, as `lab.sh` does for its own VMs), and the machine running the lab reaches both over SSH as the file says, with sudo.
Certificates come from Let's Encrypt's staging directory only, so a run spends none of the real rate limits.

    edge-hardware       the file is there and names every part; both hosts are hosts of sf-ctl
    edge-candidates     the wizard's candidates: the Proxmox host offered for a new guest, a lab VM with no public address greyed
                        with "no public IPv4", the site host a site
    edge-new-guest      the wizard's first stage: a plan with only a pve-ct step; applied, a running Debian 13 container on the Proxmox
                        host, which the tier then gives the lab's keys and sf-ctl scans
    edge-plan           the wizard's answers (controller on the exit, the exit behind the Proxmox host, the site with one allowed
                        target, a first resource open to everyone, and sf-ctl's host when edge-hardware.json names it as main_host)
                        saved as plans, and nothing installed before they are applied: no container on the guest or the site, no
                        forward table on the Proxmox host
    edge-deploy         the plan applied: the main controller's connection pinned and signed, every node pulling, the status green
    edge-no-token       no one-time token (sfe1. or sfe2.) in the plan, its script, the runs' output, the audit log or the container's log
    edge-forwards       the Proxmox host's table forwards 80, 443 and the edge network's port to the guest, and nothing on 22, 8006,
                        8470 or 8471 (the controller's API is reached over the edge network only)
    edge-mgmt-private   the edge controller's page is published on the guest's own address, not 0.0.0.0 (docker port), the guard
                        table (inet storageforge_edge_ui) is on the guest, the Proxmox host forwards no 8470, and the wizard refuses
                        the page on the Proxmox host's public address without "I want my management page on the internet"
    edge-mgmt-way       the main controller reaches the edge controller the way the plan says: at the guest's address, or (no shared
                        network) over the edge network as a device of the exit (the connection's admin_url is the exit's client
                        address, sfeadm0 is up on sf-ctl's host with one peer and one allowed address), and its status reads green
    edge-admin-page     admin-page-set on, by the edge controller's command line: the exit's stream conf lets the client network's
                        staff devices through to the page and nobody else (a device of a user with no role is not listed); off again
    edge-mgmt-tunnel    every node's last pull came over the edge network (tunnel_pull_at set, url_pull_at empty) and its node.json
                        names the controller's edge address
    edge-acme-staging   the ACME directory set to Let's Encrypt staging on the edge page's plan; the follow-up plan's edge-cert
                        and edge-route pass, and the certificate the resource's domain serves from the internet is issued by
                        "(STAGING)"
    edge-serve          a marker served by the target on the site host is fetched through the resource's domain from the machine
                        running the lab (the internet), and the exit's log names the rule that let it through
    edge-default-deny   the exit's address asked for a name it does not serve is refused
    edge-exposure       the main controller's exposure view lists the resource as public to anyone, and its notification center
                        has the "public to everyone" finding
    edge-inventory      the crypto inventory's edge-admin-link row is hybrid, and the edge's own rows are there
    edge-backup         an edge-backup plan copies the edge controller's encrypted backup to the main controller, mode 600
    edge-phone          a device added on the edge page with "Make it for me", its QR code scanned by the operator's phone: a
                        handshake within 15 minutes and bytes both ways (the tier waits and prints what to do)
    edge-exit-taken     from inside the exit's container: the site host's SSH and any LAN address are not reached, only the
                        allowed target through the site connector
    edge-main-down      sf-ctl's StorageForge stopped: the resource keeps serving and the edge controller's page answers
    edge-ctl-down       the edge controller stopped too: the resource keeps serving; both started again
    edge-dns-zone       a domain hosted by the exit (domain-add with the exit as ns1, applied on the edge controller): the Proxmox
                        host forwards 53 udp and tcp to the guest and still nothing on 22, 8006, 8470 or 8471; the exit's public address
                        answers the zone's SOA, NS and glue authoritatively, from the internet
    edge-dns-notify     a record set by a plan is answered by the exit within 30 seconds (NOTIFY from the hidden primary over the edge
                        network, not the SOA's refresh)
    edge-dns-closed     the hidden primary is not reached from the internet (the Proxmox host's public address and the guest's 5300
                        and 8081/8082 do not answer from the lab machine); a zone transfer from the exit without its key is refused
    edge-dns-acme       a wildcard certificate for *.zone from Let's Encrypt staging by DNS-01, through the exit's hook and the
                        controller over the edge network (exit-side DNS-01, not yet run anywhere)
    edge-dns-key-scope  a key for the PowerDNS-compatible API made with names _acme-challenge.* and type TXT: a TXT change applied
                        at once and audited with the key's name; an A record refused (403)
    edge-multi-join     a second exit from the standalone kit (exit2 in edge-hardware.json): enrolled over the edge network, peered
                        with the first exit (a handshake on both), and the resource put on both exits, active (site exit)
    edge-multi-serve    the resource's records hold both exits' public addresses (asked of the exit as nameserver when dns.zone is
                        its domain, else of the edge controller's records), and the marker is served through each exit's address
    edge-multi-failover exit2's container stopped: its address leaves the records within two minutes, without a plan (dns-failover
                        in the audit, by system), the marker still served through the first exit; started again, it is back
    edge-multi-device   the operator's phone (edge-phone's device, on the first exit) opens a private resource only exit2 serves
                        (the tier waits and prints what to do); the first exit's log names it, decided there
    edge-worker         a worker (edge function) added and attached to the resource with the edge controller's CLI: the marker
                        page comes back through the domain with the worker's header on it, a request the WAF blocks never reaches
                        the worker (no line of it in the worker's logs), and once detached the page comes back without the header
    edge-device-dns     encrypted DNS turned on for the exit's devices with the CLI; the operator gives lab-phone a DNS token on the
                        page and sets the phone's Private DNS or profile; its questions show in the counts, no name is kept (names
                        off), and it is turned off again
    edge-remove         the wizard's remove: no edge container on the guest or the site, no forward table on the Proxmox host, the
                        connection forgotten and the last backup still on the main controller

Then the edge controller at home, behind NAT, with the same exit (skipped without domains.home_controller):

    edge-home-plan      the wizard's answers with the placement "site": the controller and its link on the site host, the exit guest
                        enrolled first with its public address, the site in the follow-up; no URL in any token's step
    edge-home-deploy    both plans applied: the link up (a handshake with the exit), every node pulling, the status green
    edge-home-tunnel    every node pulled over the edge network only (tunnel_pull_at set, url_pull_at empty), and no
                        node-public-url alert
    edge-home-closed    nothing forwarded to the site host: the Proxmox host's table has no 8470 or 8471; from inside the exit, the
                        site host's 8470 and 8471 do not answer; the exit's files and environment hold no address of the site host
    edge-home-serve     the marker served through the resource's domain from the internet, as edge-serve
    edge-home-remove    the wizard's remove, as edge-remove

What this tier does not cover: a standby exit's own failover (edge-multi-failover has two active exits), a DNS provider's real API
following health, adoption of a standalone install (test_edge_admin.py and test_edge_connection.py
cover it with an edge controller on loopback) and a VM made by pve-vm. The controller at home is covered by the edge-home checks,
which have not run either.
"""
import json
import re
import shlex
import ssl
import subprocess
import time
import urllib.request

import demo

import tiers as t  # noqa: F401  (for the path set-up, as the other tier files do)

STAGING = 'https://acme-staging-v02.api.letsencrypt.org/directory'
MARKER = 'edge-lab-marker-7f3c'
GUEST = 'sf-edge-exit'
CHECKS = ('edge-hardware', 'edge-candidates', 'edge-new-guest', 'edge-plan', 'edge-deploy', 'edge-no-token', 'edge-forwards',
          'edge-mgmt-private', 'edge-mgmt-way', 'edge-admin-page', 'edge-mgmt-tunnel',
          'edge-acme-staging', 'edge-serve', 'edge-default-deny', 'edge-exposure', 'edge-inventory', 'edge-backup', 'edge-phone',
          'edge-exit-taken', 'edge-main-down', 'edge-ctl-down', 'edge-dns-zone', 'edge-dns-notify', 'edge-dns-closed', 'edge-dns-acme',
          'edge-dns-key-scope', 'edge-multi-join', 'edge-multi-serve', 'edge-multi-failover', 'edge-multi-device', 'edge-worker', 'edge-device-dns', 'edge-remove', 'edge-home-plan', 'edge-home-deploy',
          'edge-home-tunnel', 'edge-home-closed', 'edge-home-serve', 'edge-home-remove')
HOME = CHECKS[CHECKS.index('edge-home-plan'):]
EDGE_DB = ('python3 -c "import json, os, sqlite3; c = sqlite3.connect(os.environ.get(\'STORAGEFORGE_EDGE_DATA\', \'/data\') + \'/edge.db\'); '
           'print(json.dumps(c.execute(\'select name, kind, url_pull_at, tunnel_pull_at from edge_nodes\').fetchall()))"')
PROBE = ('python3 -c "import socket,sys; s=socket.socket(); s.settimeout(4); '
         'sys.exit(0 if s.connect_ex((sys.argv[1], int(sys.argv[2]))) == 0 else 1)"')
EDGE_CLI = 'docker compose -p sf-edge exec -T edge storageforge-edge'
EXIT_EXEC = 'docker compose -p sf-edge-exit exec -T exit'


def want(ok, text):
    if not ok:
        raise AssertionError(text)


def hw(target, command, check=True, stdin=None, timeout=600):
    """A command as root on a host of the operator's, over the lab machine's own ssh (BatchMode: no password prompt)."""
    p = subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', target, f'sudo -n sh -c {shlex.quote(command)}'],
                       input=stdin, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode:
        raise AssertionError(f'{target}: {command[:120]}: exit {p.returncode}: {p.stderr[-400:]}')
    return p.stdout


def fetch(url):
    """(status, body) of a GET from this machine, as a visitor on the internet. A staging certificate is trusted by nobody, so it is
    not verified here: edge-acme-staging reads its issuer."""
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        with urllib.request.urlopen(url, context=ctx, timeout=20) as r:
            return r.status, r.read(65536).decode(errors='replace')
    except urllib.error.HTTPError as exc:
        return exc.code, ''


def issuer_of(domain):
    out = subprocess.run(f'openssl s_client -connect {shlex.quote(domain)}:443 -servername {shlex.quote(domain)} </dev/null 2>/dev/null '
                         '| openssl x509 -noout -issuer', shell=True, capture_output=True, text=True, timeout=60).stdout
    return out.strip()


def load():
    path = demo.STATE / 'edge-hardware.json'
    if not path.exists():
        return None, f'no {path}: this tier runs on the operator\'s own hardware (see tiers_edge.py)'
    hwf = json.loads(path.read_text())
    missing = [k for k in ('pve', 'site', 'domains', 'acme_email') if not hwf.get(k)]
    return (None, f'edge-hardware.json lacks {", ".join(missing)}') if missing else (hwf, '')


def tier30(r):
    hwf, why = load()
    if not hwf:
        for check in CHECKS:
            r.add(check, '-', None, why)
        return
    api = demo.sign_in()
    pve, site, dom = hwf['pve'], hwf['site'], hwf['domains']
    pve_ip, site_host = pve['ssh'].split('@')[-1], site['ssh'].split('@')[-1]
    state = {}

    def host_named(address):
        for h in api.get('/api/hosts')['indexed']:
            if address in (h['ip'], h['hostname']):
                return h['hostname']
        return None

    def hardware():
        state['pve'], state['site'] = host_named(pve_ip), host_named(site_host)
        want(state['pve'] and state['site'], f'sf-ctl does not know both hosts (Proxmox VE: {state["pve"]}, site: {state["site"]}): scan them first')
        return f'Proxmox VE host {state["pve"]}, site {state["site"]}'
    r.check('edge-hardware', pve_ip, hardware)
    if not state.get('pve'):
        for check in CHECKS[1:]:
            r.add(check, '-', None, 'edge-hardware did not pass')
        return

    def candidates():
        c = api.get('/api/edge/candidates')
        want(state['pve'] in [p['host'] for p in c['proxmox']], f'the Proxmox VE host is not offered for a guest: {c["proxmox"]}')
        lab = [h for h in c['exits'] if h['host'] not in (state['pve'], state['site']) and not h['ok']]
        want(any('no public IPv4' in ' '.join(h['why']) for h in lab), 'no lab VM is greyed with "no public IPv4"')
        site_ = next((s for s in c['sites'] if s['host'] == state['site']), {})
        want(site_.get('ok'), f'the site host cannot be a site: {site_}')
        return f'{len(lab)} hosts greyed as exits, each with its reason'
    r.check('edge-candidates', state['pve'], candidates)

    def new_guest():
        keys = {k['name']: k['public_key'] for k in api.get('/api/keys')['keys']}
        answers = {'placement': 'exit', 'controller': {'host': state['pve'], 'domain': dom['controller']},
                   'exits': [{'via': {'pve': state['pve'], 'new': {'kind': 'lxc', 'hostname': GUEST, 'ip': pve['guest_ip'], 'gateway': pve['gateway'],
                                                                     'storage': pve.get('storage') or 'local-lvm', 'bridge': pve.get('bridge') or 'vmbr0',
                                                                     'ssh_key': keys['lab-admin']}}}], 'sites': []}
        made = api.post('/api/edge/plan', {'answers': answers})
        want(made['stage'] == 'guests' and made['tasks'] == 1, f'the first stage is not one pve-ct step: {made}')
        demo.deploy(api, 'changes', made['plan_id'], 'edge: new guest')
        listing = hw(pve['ssh'], 'pct list')
        want(re.search(rf'\brunning\b.*\b{GUEST}\b', listing), f'no running container {GUEST}: {listing}')
        state['guest_ip'] = pve['guest_ip'].split('/')[0]
        vmid = re.search(rf'^(\d+)\s+running.*\b{GUEST}\b', listing, re.M)[1]
        for user, key in (('scan', keys['lab-scan']), ('sfadmin', keys['lab-admin'])):
            hw(pve['ssh'], f'pct exec {vmid} -- sh -c "id {user} || useradd -m {user}; mkdir -p ~{user}/.ssh; cat >~{user}/.ssh/authorized_keys; '
                           f'chown -R {user} ~{user}/.ssh; chmod 700 ~{user}/.ssh"', stdin=key + '\n')
        hw(pve['ssh'], f'pct exec {vmid} -- sh -c "echo \'sfadmin ALL=(ALL) NOPASSWD:ALL\' >/etc/sudoers.d/sfadmin"')
        demo.cli('vault', 'bind', '--key', 'lab-scan', '--host', state['guest_ip'], '--user', 'scan', '--actions', 'scan,checksum')
        demo.scan(api, [state['guest_ip']])
        state['guest'] = host_named(state['guest_ip'])
        want(state['guest'], 'the new guest was not scanned')
        return f'container {vmid} on {state["pve"]}, scanned as {state["guest"]} (privileged, for Docker)'
    r.check('edge-new-guest', state['pve'], new_guest)
    if not state.get('guest'):
        for check in CHECKS[3:]:
            r.add(check, '-', None, 'edge-new-guest did not pass')
        return

    port = int(site.get('target_port') or 18330)
    target_ip = site_host if re.fullmatch(r'[\d.]+', site_host) else hw(site['ssh'], 'hostname -I').split()[0]

    def plan():
        answers = {'placement': 'exit', 'controller': {'host': state['guest'], 'domain': dom['controller']},
                   'exits': [{'host': state['guest'], 'via': {'pve': state['pve'], 'public': pve['public'], 'guest': state['guest_ip'],
                                                              'iface': pve.get('iface') or 'vmbr0'}}],
                   'sites': [{'host': state['site'], 'allow': [f'{target_ip}:{port}']}],
                   'resource': {'name': 'labfiles', 'domain': dom['resource'], 'site': None, 'address': target_ip, 'port': port, 'rule': 'public'}}
        answers['resource']['site'] = re.sub(r'[^a-z0-9-]+', '-', state['site'].split('.')[0].lower()).strip('-')   # edgedeploy.node_name
        if hwf.get('main_host'):
            answers['controller']['main_host'] = hwf['main_host']
        state['answers'] = answers
        made = api.post('/api/edge/plan', {'answers': answers})
        want(made['stage'] == 'deploy' and made['followup_id'], f'not a deploy plan with its follow-up: {made}')
        state.update(plan=made['plan_id'], followup=made['followup_id'], plans=[p['id'] for p in made.get('plans') or [{'id': made['plan_id']}]])
        want('sf-edge' not in hw(pve['ssh'], f'pct exec $(pct list | awk \'/{GUEST}/{{print $1}}\') -- docker ps -a --format "{{{{.Names}}}}" 2>/dev/null; true', check=False),
             'an edge container is on the guest before the plan is applied')
        want('sf-edge' not in hw(site['ssh'], 'docker ps -a --format "{{.Names}}" 2>/dev/null; true', check=False), 'an edge container is on the site before apply')
        want('storageforge_edge_dnat' not in hw(pve['ssh'], 'nft list tables'), 'the forward table is there before apply')
        return f'plan {made["plan_id"]} with {made["tasks"]} steps, follow-up {made["followup_id"]}; nothing installed'
    r.check('edge-plan', state['guest'], plan)
    if not state.get('plan'):
        for check in CHECKS[4:]:
            r.add(check, '-', None, 'edge-plan did not pass')
        return

    def deploy():
        hw(site['ssh'], f'mkdir -p /tmp/edgelab && echo {MARKER} >/tmp/edgelab/index.html && cd /tmp/edgelab && '
                        f'(nohup python3 -m http.server {port} --bind {target_ip} >/dev/null 2>&1 &)')
        state['runs'] = [demo.deploy(api, 'changes', pid, 'edge: set up') for pid in state['plans'][:-1]] if len(state['plans']) > 1 \
            else demo.deploy(api, 'changes', state['plan'], 'edge: set up')
        api.post('/api/edge/refresh', {})
        edge = demo.wait('the edge status', lambda: (lambda e: e if e['status'].get('ok') else None)(api.get('/api/edge')), timeout=300)
        nodes = edge['nodes']
        want(len(nodes) == 2 and all(n.get('last_pull') for n in nodes), f'not every node pulls: {nodes}')
        want(edge['connection']['tls_sha256'], 'the certificate is not pinned')
        return f'{len(nodes)} nodes pulling; certificate {edge["connection"]["tls_sha256"][:23]}… pinned'
    r.check('edge-deploy', state['guest'], deploy)

    def no_token():
        texts = [api.text(f'/api/changes/{state["plan"]}/script'), json.dumps(api.get(f'/api/changes/{state["plan"]}')),
                 json.dumps(state.get('runs')), json.dumps(api.get('/api/audit?limit=500')),
                 demo.ssh('sf-ctl', f'{demo.COMPOSE} logs --no-color storageforge 2>&1 | tail -5000')]
        want(not [x for x in texts if 'sfe1.' in x or 'sfe2.' in x], 'a one-time token is in a plan, script, run, audit entry or log')
        return 'no sfe1. or sfe2. token anywhere'
    r.check('edge-no-token', state['guest'], no_token)

    def forwards():
        table = hw(pve['ssh'], 'nft list table ip storageforge_edge_dnat')
        for p in ('80', '443'):
            want(re.search(rf'dport {p}\b', table), f'no forward of tcp {p}: {table}')
        want(not re.search(r'dport (22|8006|8470|8471)\b', table), f'a forward of 22, 8006 or the controller\'s port: {table}')
        return 'tcp 80 and 443 and the WireGuard port to the guest; not 22, 8006, 8470 or 8471'
    r.check('edge-forwards', state['pve'], forwards)

    def mgmt_private():
        ports = hw(f'sfadmin@{state["guest_ip"]}', 'docker port sf-edge-proxy-1 8443', check=False)
        want(ports.strip() and '0.0.0.0' not in ports and '[::]' not in ports, f'the page is published on every address: {ports}')
        want(state['guest_ip'] in ports or '127.0.0.1' in ports, f'the page is not on the guest\'s own address or loopback: {ports}')
        guard = hw(f'sfadmin@{state["guest_ip"]}', 'nft list table inet storageforge_edge_ui', check=False)
        want('dport 8470' in guard, f'no guard of the page\'s port on the guest (an exit runs there): {guard[:300]}')
        table = hw(pve['ssh'], 'nft list table ip storageforge_edge_dnat', check=False)
        want(not re.search(r'dport 8470\b', table), 'the Proxmox host forwards the page')
        bad = {**state['answers'], 'controller': {**state['answers']['controller'], 'bind': pve['public']}}
        try:
            api.post('/api/edge/plan', {'answers': bad})
            refused = ''
        except Exception as exc:          # the API answers 400 with why
            refused = str(exc)
        want('on the internet' in refused, f'the page on a public address was not refused: {refused[:200]}')
        return f'published on {ports.strip()}, guarded on the guest, a public address refused'
    r.check('edge-mgmt-private', state['guest'], mgmt_private)

    def mgmt_way():
        edge = api.get('/api/edge')
        conn = edge['connection'] or {}
        want(edge['status'].get('ok'), f'the edge controller is not read: {edge["status"]}')
        if conn.get('admin_url'):
            link = demo.ssh('sf-ctl', 'sudo -n wg show sfeadm0 allowed-ips')
            want(len(link.split('\n')) == 1 and link.strip().endswith('/32'), f'sfeadm0 has more than one peer or address: {link}')
            return f'over the edge network, at {conn["admin_url"]} through exit {conn.get("admin_via")}'
        return f'at {conn.get("url")}, the address it is published on'
    r.check('edge-mgmt-way', 'sf-ctl', mgmt_way)

    def admin_page():
        g = f'sfadmin@{state["guest_ip"]}'
        hw(g, f'{EDGE_CLI} plan new admin-page-set --set on=true --apply')
        try:
            conf = demo.wait('the page for devices', lambda: hw(g, f'{EXIT_EXEC} sh -c "cat /etc/storageforge-edge/current/exit/stream/_admin.conf"',
                                                                 check=False) or None, timeout=180)
            want('default sfe_closed' in conf and ':8443;' in conf, f'the exit does not serve the page for devices: {conf[:300]}')
        finally:
            hw(g, f'{EDGE_CLI} plan new admin-page-set --set on=false --apply', check=False)
        return f'{conf.count("/32 1;")} device(s) let through to the page, everything else closed'
    r.check('edge-admin-page', state['guest'], admin_page)

    def nodes_db(target):
        return [dict(zip(('name', 'kind', 'url', 'tunnel'), x)) for x in json.loads(hw(target, f'{EDGE_CLI.replace("storageforge-edge", "")} {EDGE_DB}').strip() or '[]')]

    def mgmt_tunnel():
        nodes = [n for n in nodes_db(f'sfadmin@{state["guest_ip"]}') if n['kind'] != 'controller']
        want(nodes and all(n['tunnel'] and not n['url'] for n in nodes), f'a node pulled at the controller\'s URL, or never over the edge network: {nodes}')
        return f'{len(nodes)} nodes pull over the edge network only'
    r.check('edge-mgmt-tunnel', state['guest'], mgmt_tunnel)

    def acme():
        hw(f'sfadmin@{state["guest_ip"]}', f'{EDGE_CLI} plan new acme-set --set email={shlex.quote(hwf["acme_email"])} --set directory={STAGING} --apply')
        demo.deploy(api, 'changes', state['followup'], 'edge: check the first resource')
        issuer = demo.wait('the staging certificate', lambda: (lambda i: i if 'STAGING' in i else None)(issuer_of(dom['resource'])), timeout=600)
        return issuer
    r.check('edge-acme-staging', state['guest'], acme)

    def serve():
        status, body = fetch(f'https://{dom["resource"]}/')
        want(status == 200 and MARKER in body, f'the marker was not served through the edge: {status} {body[:200]}')
        log = hw(f'sfadmin@{state["guest_ip"]}', f'{EXIT_EXEC} sh -c "tail -50 /var/log/edge/access.log"', check=False)
        want('labfiles' in log, 'the exit\'s log does not name the resource')
        return 'the marker came back from the internet, through the exit, the tunnel and the site'
    r.check('edge-serve', state['guest'], serve)

    def default_deny():
        out = subprocess.run(['curl', '-sk', '-o', '/dev/null', '-w', '%{http_code}', '--resolve', f'other.invalid:443:{pve["public"]}',
                              'https://other.invalid/'], capture_output=True, text=True, timeout=30).stdout
        want(out in ('000', '403', '421', '444'), f'a name the exit does not serve answered {out}')
        return f'a name it does not serve: {out}'
    r.check('edge-default-deny', state['guest'], default_deny)

    def exposure():
        items = api.get('/api/exposure').get('edge') or []
        want(any(i.get('domain') == dom['resource'] and i.get('level') == 'any' for i in items), f'the resource is not public in the view: {items}')
        alerts = json.dumps(api.get('/api/notifications'))
        want('edge-public' in alerts, 'no "public to everyone" finding in the notification center')
        return 'public to anyone in the exposure view, with its finding'
    r.check('edge-exposure', state['guest'], exposure)

    def inventory():
        rows = api.get('/api/crypto/inventory')['rows']
        link = next((x for x in rows if x['id'] == 'edge-admin-link'), None)
        want(link and link['status'] == 'hybrid', f'the link to the edge controller is not hybrid: {link}')
        want([x for x in rows if x['id'].startswith('edge:')], 'none of the edge\'s own rows')
        return f'edge-admin-link {link["status"]}, {len([x for x in rows if x["id"].startswith("edge:")])} rows from the edge'
    r.check('edge-inventory', state['guest'], inventory)

    def backup():
        pid = api.post('/api/changes', {'name': 'lab edge backup', 'tasks': [{'type': 'edge-backup', 'host': 'edge:controller', 'params': {}}]})['id']
        demo.deploy(api, 'changes', pid, 'edge backup')
        got = api.get('/api/edge')['backups']
        want(got, 'no backup on the main controller')
        mode = demo.ssh('sf-ctl', f'{demo.COMPOSE} exec -T storageforge sh -c "stat -c %a /app/backups/edge/* | sort -u"').split()
        want(mode == ['600'], f'the backup files are not mode 600: {mode}')
        return f'{len(got)} backups, mode 600'
    r.check('edge-backup', state['guest'], backup)

    def phone():
        demo.say(f'  edge-phone: on https://{dom["controller"]}:8470, Devices, add "lab-phone" with "Make it for me" on the exit, scan its QR '
                 'code with the WireGuard app, switch the tunnel on and open http://labfiles.edge.internal/ once. Waiting 15 minutes.')

        def seen():
            out = hw(f'sfadmin@{state["guest_ip"]}', f'{EDGE_CLI.replace("storageforge-edge", "python3")} -c "import sqlite3,os; '
                     f'c=sqlite3.connect(os.environ.get(\'STORAGEFORGE_EDGE_DATA\',\'/data\')+\'/edge.db\'); '
                     f'print(c.execute(\'select last_handshake, rx_bytes, tx_bytes from edge_devices where name=?\', (\'lab-phone\',)).fetchone())"', check=False)
            m = re.search(r'\((\d+), (\d+), (\d+)\)', out)
            return m if m and int(m[2]) and int(m[3]) else None
        m = demo.wait('the phone\'s handshake', seen, timeout=900)
        return f'handshake at {m[1]}, {m[2]} bytes in, {m[3]} out'
    r.check('edge-phone', 'phone', phone) if hwf.get('phone') else r.add('edge-phone', '-', None, 'no phone in edge-hardware.json')

    def taken():
        probe = ('python3 -c "import socket,sys; s=socket.socket(); s.settimeout(4); '
                 'sys.exit(0 if s.connect_ex((sys.argv[1], int(sys.argv[2]))) == 0 else 1)"')
        reached = subprocess.run(['ssh', '-o', 'BatchMode=yes', f'sfadmin@{state["guest_ip"]}',
                                  f'sudo -n {EXIT_EXEC} {probe} {target_ip} 22'], capture_output=True, timeout=60).returncode == 0
        want(not reached, 'the exit reached the site host\'s SSH on its LAN address')
        reached = subprocess.run(['ssh', '-o', 'BatchMode=yes', f'sfadmin@{state["guest_ip"]}',
                                  f'sudo -n {EXIT_EXEC} {probe} {target_ip} {port}'], capture_output=True, timeout=60).returncode == 0
        want(not reached, 'the exit reached the target on its LAN address, around the site connector')
        return 'from inside the exit, neither the site host\'s SSH nor the target\'s LAN address answers'
    r.check('edge-exit-taken', state['guest'], taken)

    def main_down():
        demo.ssh('sf-ctl', f'{demo.COMPOSE} stop storageforge')
        try:
            status, body = fetch(f'https://{dom["resource"]}/')
            want(status == 200 and MARKER in body, 'the resource stopped serving with the main controller')
            status, _ = fetch(f'https://{dom["controller"]}:8470/')
            want(status in (200, 302), f'the edge controller\'s page answers {status}')
        finally:
            demo.ssh('sf-ctl', f'{demo.COMPOSE} start storageforge')
        return 'the resource and the edge page kept answering'
    r.check('edge-main-down', 'sf-ctl', main_down)

    def ctl_down():
        demo.ssh('sf-ctl', f'{demo.COMPOSE} stop storageforge')
        hw(f'sfadmin@{state["guest_ip"]}', 'docker compose -p sf-edge stop')
        try:
            time.sleep(60)
            status, body = fetch(f'https://{dom["resource"]}/')
            want(status == 200 and MARKER in body, 'the resource stopped serving with both controllers down')
        finally:
            hw(f'sfadmin@{state["guest_ip"]}', 'docker compose -p sf-edge start')
            demo.ssh('sf-ctl', f'{demo.COMPOSE} start storageforge')
        return 'served for a minute with both controllers stopped'
    r.check('edge-ctl-down', state['guest'], ctl_down)

    zone = (hwf.get('dns') or {}).get('zone')
    dns_checks = CHECKS[CHECKS.index('edge-dns-zone'):CHECKS.index('edge-multi-join')]
    if not zone:
        for check in dns_checks:
            r.add(check, '-', None, 'no dns.zone in edge-hardware.json')
    else:
        dns_state = {}

        def dig(name, rtype, server=None, tcp=False):
            server = server or pve['public']
            argv = ['dig', '+norec', '+time=5', '+tries=1', *(['+tcp'] if tcp else []), f'@{server}', name, rtype]
            return subprocess.run(argv, capture_output=True, text=True, timeout=60).stdout

        def edge_plan(kind, params):
            return hw(f'sfadmin@{state["guest_ip"]}', f'{EDGE_CLI} plan new {kind} '
                      + ' '.join(f'--set {shlex.quote(k + "=" + (json.dumps(v) if not isinstance(v, str) else v))}' for k, v in params.items())
                      + ' --apply')

        def dns_zone():
            exit_name = re.sub(r'[^a-z0-9-]+', '-', state['guest'].split('.')[0].lower()).strip('-')
            edge_plan('domain-add', {'name': zone, 'hosting': 'exits', 'exits': [exit_name]})
            table = hw(pve['ssh'], 'nft list table ip storageforge_edge_dnat', check=False)
            want(re.search(r'udp dport 53\b', table) and re.search(r'tcp dport 53\b', table), f'53 is not forwarded: {table}')
            want(not re.search(r'dport (22|8006|8470|8471)\b', table), f'a management port is forwarded: {table}')
            soa = demo.wait('the zone on the exit', lambda: (lambda o: o if 'flags: qr aa' in o and 'SOA' in o else None)(dig(zone, 'SOA')), timeout=300)
            ns = dig(zone, 'NS', tcp=True)
            want(f'ns1.{zone}.' in ns and 'flags: qr aa' in ns, f'no authoritative NS over TCP: {ns[-400:]}')
            glue = dig(f'ns1.{zone}', 'A')
            want(pve['public'] in glue, f'the glue is not the public address: {glue[-300:]}')
            return f'{zone} answered by {pve["public"]}: {soa.count("SOA")} SOA lines'
        r.check('edge-dns-zone', state['guest'], dns_zone)

        def dns_notify():
            value = f'192.0.2.{int(time.time()) % 200 + 1}'
            edge_plan('records-set', {'zone': zone, 'set': [{'name': 'notify-check', 'type': 'A', 'ttl': 60, 'values': [value]}]})
            start = time.time()
            demo.wait('the record on the exit', lambda: value in dig(f'notify-check.{zone}', 'A'), timeout=30)
            return f'answered {time.time() - start:.0f} s after the plan'
        r.check('edge-dns-notify', state['guest'], dns_notify)

        def dns_closed():
            for port in (5300, 8081, 8082):
                for addr in (pve['public'],):
                    reached = subprocess.run(['python3', '-c', PROBE.split('-c ', 1)[1].strip('"'), addr, str(port)], capture_output=True,
                                             timeout=30).returncode == 0
                    want(not reached, f'{addr}:{port} answers from the internet')
            axfr = subprocess.run(['dig', f'@{pve["public"]}', zone, 'AXFR'], capture_output=True, text=True, timeout=60).stdout
            want('Transfer failed' in axfr or 'REFUSED' in axfr or not re.search(r'\sIN\s+SOA\s', axfr), f'a transfer without a key: {axfr[-300:]}')
            return 'no primary or API from the internet; no transfer without a key'
        r.check('edge-dns-closed', state['guest'], dns_closed)

        def dns_acme():
            edge_plan('domain-change', {'name': zone, 'wildcard': True})
            issuer = demo.wait('the wildcard staging certificate', lambda: (lambda i: i if 'STAGING' in i else None)(
                subprocess.run(f'openssl s_client -connect {shlex.quote(pve["public"])}:443 -servername x.{shlex.quote(zone)} </dev/null '
                               '2>/dev/null | openssl x509 -noout -issuer -ext subjectAltName', shell=True, capture_output=True, text=True,
                               timeout=60).stdout), timeout=900)
            want(f'*.{zone}' in issuer, f'not the wildcard: {issuer}')
            return issuer.splitlines()[0]
        r.check('edge-dns-acme', state['guest'], dns_acme)

        def dns_key_scope():
            out = edge_plan('dnskey-add', {'name': 'labacme', 'scopes': [{'zone': zone, 'names': ['_acme-challenge.*'], 'types': ['TXT']}]})
            key = re.search(r'"key":\s*"([^"]+)"', out)
            want(key, 'no key shown once')
            base = f'https://{state["guest_ip"]}:8470/api/v1/servers/localhost/zones/{zone}.'

            def patch(name, rtype, content, frm):
                body = json.dumps({'rrsets': [{'name': f'{name}.{zone}.', 'type': rtype, 'ttl': 60, 'changetype': 'REPLACE',
                                               'records': [{'content': content, 'disabled': False}]}]})
                return frm(f'curl -sk -o /dev/null -w "%{{http_code}}" -X PATCH -H "X-API-Key: {key[1]}" -H "Content-Type: application/json" '
                           f'--data {shlex.quote(body)} {base}').strip()
            lan = lambda c: demo.ssh('sf-ctl', c)  # noqa: E731
            want(patch('_acme-challenge.lab', 'TXT', '"lab-check"', lan) == '204', 'the TXT in scope was not taken')
            want(patch('www', 'A', '192.0.2.9', lan) == '403', 'an A record outside the scope was taken')
            audit = hw(f'sfadmin@{state["guest_ip"]}', f'{EDGE_CLI} audit --limit 20', check=False)
            want('labacme' in audit, 'the key\'s change is not audited with its name')
            return 'in scope applied and audited, out of scope refused'
        r.check('edge-dns-key-scope', state['guest'], dns_key_scope)

    multi_checks(r, hwf, state, dom, pve, target_ip, port)

    def worker():
        # NOT RUN on hardware yet (built 2026-12-12): the heavy block's test_edge_worker_image does the same in Docker on one machine
        code = ('export default { async fetch(req, env) { console.log("lab " + new URL(req.url).search);'
                ' const r = await env.ORIGIN.fetch(req); const out = new Response(r.body, r);'
                ' out.headers.set("x-lab-worker", "1"); return out; } };\n')
        d = json.dumps({'main': 'index.js', 'compatibility_date': '2025-09-01', 'modules': [{'name': 'index.js', 'type': 'esm', 'content': code}]})
        g = f'sfadmin@{state["guest_ip"]}'
        hw(g, f'{EDGE_CLI} worker add lab --definition /dev/stdin --apply', stdin=d)
        hw(g, f'{EDGE_CLI} worker attach labfiles lab --apply')
        deadline = time.time() + 180
        while True:
            req = urllib.request.Request(f'https://{dom["resource"]}/')
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            try:
                with urllib.request.urlopen(req, context=ctx, timeout=20) as resp:
                    if resp.headers.get('x-lab-worker') == '1' and MARKER in resp.read(65536).decode(errors='replace'):
                        break
            except urllib.error.URLError:
                pass
            want(time.time() < deadline, 'the worker\'s header did not come back within 3 minutes')
            time.sleep(10)
        status, _ = fetch(f'https://{dom["resource"]}/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E')
        want(status == 403, f'the WAF did not block the probe: {status}')
        time.sleep(90)                                      # the exit ships its logs every 30 s
        logs = hw(g, f'{EDGE_CLI} worker logs --resource labfiles --limit 200', check=False)
        want('script' not in logs.lower(), 'the blocked request reached the worker')
        hw(g, f'{EDGE_CLI} worker detach labfiles --apply')
        hw(g, f'{EDGE_CLI} worker remove lab --apply')
        return 'served through the worker, the WAF in front of it, and taken off again'
    r.check('edge-worker', state['guest'], worker)

    def device_dns():
        # NOT RUN on hardware yet (built 2026-12-12): the heavy block's test_edge_doh_image does DoH and DoT in Docker on one machine
        g = f'sfadmin@{state["guest_ip"]}'
        exit_name = re.sub(r'[^a-z0-9-]+', '-', state['guest'].split('.')[0].lower()).strip('-')
        hw(g, f'{EDGE_CLI} dns-client set {exit_name} --on --apply')
        demo.say(f'  edge-device-dns: on https://{dom["controller"]}:8470, Devices, Encrypted DNS, "New DNS token..." for lab-phone. On the '
                 'phone, with the tunnel on: Android, Settings, Private DNS, the DoT host shown; iPhone, install the profile. Then open '
                 'http://labfiles.edge.internal/ once. Waiting 15 minutes.')

        def asked():
            got = json.loads(hw(g, f'{EDGE_CLI} dns-client show --json', check=False) or '{}')
            return next((c for c in got.get('counts', []) if c['device'] == 'lab-phone' and c['queries']), None)
        c = demo.wait('the phone\'s encrypted DNS questions in the counts', asked, timeout=900)
        names = hw(g, f'{EDGE_CLI} dns-client names --device lab-phone --json', check=False)
        want(json.loads(names or '[]') == [], 'names were kept while log_names is off')
        hw(g, f'{EDGE_CLI} dns-client set {exit_name} --off --apply')
        return f'{c["queries"]} questions from lab-phone over encrypted DNS, no name kept, and turned off again'
    r.check('edge-device-dns', 'phone', device_dns) if hwf.get('phone') else r.add('edge-device-dns', '-', None, 'no phone in edge-hardware.json')

    def remove():
        made = api.post('/api/edge/plan', {'remove': True})
        demo.deploy(api, 'changes', made['plan_id'], 'edge: remove', destructive=True)
        want('sf-edge' not in hw(f'sfadmin@{state["guest_ip"]}', 'docker ps -a --format "{{.Names}}"'), 'an edge container is left on the guest')
        want('sf-edge' not in hw(site['ssh'], 'docker ps -a --format "{{.Names}}"'), 'an edge container is left on the site')
        want('storageforge_edge_dnat' not in hw(pve['ssh'], 'nft list tables'), 'the forward table is left')
        edge = api.get('/api/edge')
        want(not edge.get('connection') and edge.get('backups'), f'the connection is not forgotten, or the backup is gone: {edge.get("connection")}')
        hw(site['ssh'], f'pkill -f "http.server {port}"; rm -rf /tmp/edgelab', check=False)
        return 'nothing of the edge left on the hosts; the last backup kept'
    r.check('edge-remove', state['guest'], remove)

    if not dom.get('home_controller'):
        for check in HOME:
            r.add(check, '-', None, 'no domains.home_controller in edge-hardware.json')
        return
    site_ssh = site['ssh']

    def home_plan():
        name = re.sub(r'[^a-z0-9-]+', '-', state['site'].split('.')[0].lower()).strip('-')
        answers = {'placement': 'site', 'controller': {'host': state['site'], 'domain': dom['home_controller']},
                   'exits': [{'host': state['guest'], 'via': {'pve': state['pve'], 'public': pve['public'], 'guest': state['guest_ip'],
                                                              'iface': pve.get('iface') or 'vmbr0'}}],
                   'sites': [{'host': state['site'], 'allow': [f'{target_ip}:{port}']}],
                   'resource': {'name': 'homefiles', 'domain': dom['resource'], 'site': name, 'address': target_ip, 'port': port, 'rule': 'public'}}
        made = api.post('/api/edge/plan', {'answers': answers})
        want(made['stage'] == 'deploy', f'not a deploy plan: {made}')
        state.update(home=made['plan_id'], home_followup=made.get('followup_id'))
        enrols = [x for x in api.get(f'/api/changes/{made["plan_id"]}').get('tasks') or [] if x.get('type') == 'edge-enrol']
        want(enrols and not any((x.get('params') or {}).get('url') for x in enrols), f'an enrolment step names the controller\'s URL: {enrols}')
        return f'plan {made["plan_id"]}, follow-up {made.get("followup_id")}'
    r.check('edge-home-plan', state['site'], home_plan)
    if not state.get('home'):
        for check in HOME[1:]:
            r.add(check, '-', None, 'edge-home-plan did not pass')
        return

    def home_deploy():
        hw(site_ssh, f'mkdir -p /tmp/edgelab && echo {MARKER} >/tmp/edgelab/index.html && cd /tmp/edgelab && '
                     f'(nohup python3 -m http.server {port} --bind {target_ip} >/dev/null 2>&1 &)')
        demo.deploy(api, 'changes', state['home'], 'edge at home: set up')
        if state.get('home_followup'):
            demo.deploy(api, 'changes', state['home_followup'], 'edge at home: the rest')
        shakes = hw(site_ssh, 'docker compose -p sf-edge exec -T link wg show all latest-handshakes')
        want(re.search(r'\s[1-9]\d*\s*$', shakes, re.M), f'the link has no handshake with the exit: {shakes}')
        api.post('/api/edge/refresh', {})
        edge = demo.wait('the edge status', lambda: (lambda e: e if e['status'].get('ok') else None)(api.get('/api/edge')), timeout=300)
        want(all(n.get('last_pull') for n in edge['nodes']), f'not every node pulls: {edge["nodes"]}')
        return f'{len(edge["nodes"])} nodes pulling, the link up'
    r.check('edge-home-deploy', state['site'], home_deploy)

    def home_tunnel():
        nodes = [n for n in nodes_db(site_ssh) if n['kind'] != 'controller']
        want(nodes and all(n['tunnel'] and not n['url'] for n in nodes), f'a node pulled at the controller\'s URL: {nodes}')
        alerts = hw(site_ssh, f'{EDGE_CLI} alerts', check=False)
        want('node-public-url' not in alerts, f'a node-public-url alert: {alerts[-400:]}')
        return f'{len(nodes)} nodes over the edge network only, no node-public-url alert'
    r.check('edge-home-tunnel', state['site'], home_tunnel)

    def home_closed():
        table = hw(pve['ssh'], 'nft list table ip storageforge_edge_dnat', check=False)
        want(not re.search(r'dport (8470|8471)\b', table), f'the Proxmox host forwards the controller\'s port: {table}')
        for p in (8470, 8471):
            reached = subprocess.run(['ssh', '-o', 'BatchMode=yes', f'sfadmin@{state["guest_ip"]}',
                                      f'sudo -n {EXIT_EXEC} {PROBE} {target_ip} {p}'], capture_output=True, timeout=60).returncode == 0
            want(not reached, f'the exit reached the site host\'s {p}')
        held = hw(f'sfadmin@{state["guest_ip"]}', f'{EXIT_EXEC} sh -c "env; cat /var/lib/storageforge-edge-exit/node.json; '
                  f'find /etc/storageforge-edge/current/ -type f -exec cat {{}} +"', check=False)
        for word in (target_ip, dom['home_controller']):
            want(word not in held, f'the exit holds {word}')
        return 'no forward to the controller, the exit cannot call it and holds no address of its host'
    r.check('edge-home-closed', state['site'], home_closed)

    def home_serve():
        status, body = fetch(f'https://{dom["resource"]}/')
        want(status == 200 and MARKER in body, f'the marker was not served through the edge: {status} {body[:200]}')
        return 'the marker came back from the internet with the controller at home'
    r.check('edge-home-serve', state['site'], home_serve)

    def home_remove():
        made = api.post('/api/edge/plan', {'remove': True})
        demo.deploy(api, 'changes', made['plan_id'], 'edge at home: remove', destructive=True)
        for target in (f'sfadmin@{state["guest_ip"]}', site_ssh):
            want('sf-edge' not in hw(target, 'docker ps -a --format "{{.Names}}"'), f'an edge container is left on {target}')
        hw(site_ssh, f'pkill -f "http.server {port}"; rm -rf /tmp/edgelab', check=False)
        return 'nothing of the edge left'
    r.check('edge-home-remove', state['site'], home_remove)


def multi_checks(r, hwf, state, dom, pve, target_ip, port):
    """edge-multi-*: a second exit on a host of its own (exit2 in edge-hardware.json), the resource on both, failover, a device across."""
    names = CHECKS[CHECKS.index('edge-multi-join'):CHECKS.index('edge-multi-device') + 1]
    ex2 = hwf.get('exit2') or {}
    if not ex2.get('ssh') or not ex2.get('public'):
        for check in names:
            r.add(check, '-', None, 'no exit2 in edge-hardware.json: several exits need a second host on the internet')
        return
    guest = f'sfadmin@{state["guest_ip"]}'
    first = re.sub(r'[^a-z0-9-]+', '-', state['guest'].split('.')[0].lower()).strip('-')
    zone = (hwf.get('dns') or {}).get('zone')

    def edge(cmd, check=True, stdin=None):
        return hw(guest, f'{EDGE_CLI} {cmd}', check=check, stdin=stdin)

    def records():
        q = ('import json, os, sqlite3; c = sqlite3.connect(os.environ.get("STORAGEFORGE_EDGE_DATA", "/data") + "/edge.db"); '
             'print(json.dumps(c.execute("select values_json from edge_records where managed = ? and type = ?", ("resource:labfiles", "A")).fetchall()))')
        out = hw(guest, f'docker compose -p sf-edge exec -T edge python3 -c {shlex.quote(q)}', check=False)
        try:
            return sorted(v for (row,) in json.loads(out.strip().splitlines()[-1]) for v in json.loads(row))
        except (IndexError, ValueError):
            return []

    def join():
        answers = json.dumps({'exits': [{'name': 'exit2', 'address': ex2['public']}]})
        hw(guest, 'docker compose -p sf-edge exec -T edge sh -c "cat > /tmp/kit2.json"', stdin=answers)
        out = edge('kit --answers /tmp/kit2.json --apply')
        files, name = {}, None
        for line in out.splitlines(keepends=True):
            m = re.match(r'# (setup\.sh|compose\.yml)$', line.strip())
            if m:
                name = m[1]
                files[name] = ''
            elif name and not line.startswith('# ──'):
                files[name] += line
        want(set(files) == {'setup.sh', 'compose.yml'}, f'the kit did not give exit2 its files: {sorted(files)}')
        for fname, text in files.items():
            hw(ex2['ssh'], f'mkdir -p /opt/sf-edge-exit2 && cat > /opt/sf-edge-exit2/{fname} && chmod 600 /opt/sf-edge-exit2/{fname}', stdin=text)
        hw(ex2['ssh'], 'cd /opt/sf-edge-exit2 && sh setup.sh', timeout=1200)
        demo.wait('exit2 enrolled', lambda: 'exit2' in edge('nodes list --json'), timeout=600)
        edge(f'net endpoint exit2 {ex2["public"]}')
        edge(f'site exit labfiles {first} exit2')
        demo.wait('the exits peered', lambda: re.search(r'\s[1-9]\d*\s*$', hw(ex2['ssh'], 'cd /opt/sf-edge-exit2 && docker compose exec -T exit '
                                                                                     'wg show all latest-handshakes', check=False), re.M), timeout=300)
        state['exit2'] = True
        return f'exit2 at {ex2["public"]} enrolled, peered with {first}, labfiles on both'
    r.check('edge-multi-join', ex2['public'], join)
    if not state.get('exit2'):
        for check in names[1:]:
            r.add(check, '-', None, 'edge-multi-join did not pass')
        return

    def addresses():
        if zone and dom['resource'].endswith('.' + zone):
            out = subprocess.run(['dig', '+short', f'@{pve["public"]}', dom['resource'], 'A'], capture_output=True, text=True, timeout=30).stdout
            return sorted(x for x in out.split() if re.fullmatch(r'[\d.]+', x))
        return records()

    def serve():
        both = sorted([pve['public'], ex2['public']])
        demo.wait('both addresses in the records', lambda: addresses() == both, timeout=300)
        for ip in both:
            out = subprocess.run(['curl', '-sk', '--max-time', '20', '--resolve', f'{dom["resource"]}:443:{ip}', f'https://{dom["resource"]}/'],
                                 capture_output=True, text=True, timeout=60).stdout
            want(MARKER in out, f'the marker was not served through {ip}')
        return f'{dom["resource"]} at {", ".join(both)}, served through each'
    r.check('edge-multi-serve', ex2['public'], serve)

    def failover():
        hw(ex2['ssh'], 'cd /opt/sf-edge-exit2 && docker compose stop exit')
        try:
            start = time.time()
            demo.wait('exit2 out of the records', lambda: addresses() == [pve['public']], timeout=120)
            took = time.time() - start
            status, body = fetch(f'https://{dom["resource"]}/')
            want(status == 200 and MARKER in body, 'the resource stopped serving with exit2 down')
            audit = edge('exits --json')
            want('"down"' in audit, f'exit2 is not down on the Exits view: {audit[-300:]}')
        finally:
            hw(ex2['ssh'], 'cd /opt/sf-edge-exit2 && docker compose start exit')
        demo.wait('exit2 back in the records', lambda: addresses() == sorted([pve['public'], ex2['public']]), timeout=600)
        return f'exit2 out of the records {took:.0f} s after it stopped, and back'
    r.check('edge-multi-failover', ex2['public'], failover)

    def device():
        if not hwf.get('phone'):
            raise AssertionError('no phone in edge-hardware.json')
        edge("plan new resource-add --set name=labonly --set audience=private --set protocol=http --apply")
        edge('site exit labonly exit2')
        site_name = re.sub(r'[^a-z0-9-]+', '-', state['site'].split('.')[0].lower()).strip('-')
        edge(f'site target add labonly {site_name} {target_ip} {port}')
        edge("plan new rules-set --set resource=labonly --set 'rules=[{\"action\": \"allow\", \"match\": {\"device\": [\"lab-phone\"]}}]' --apply")
        demo.say('  edge-multi-device: on the phone (lab-phone, on the first exit), with the tunnel on, open http://labonly.edge.internal/ once. '
                 'Waiting 15 minutes.')

        def seen():
            log = hw(guest, f'{EXIT_EXEC} cat /var/log/storageforge-edge-exit/access.json', check=False)
            return any('"labonly"' in line and '"status": 200' in line.replace('"status":200', '"status": 200') for line in log.splitlines())
        demo.wait('the phone reaching labonly through the first exit', seen, timeout=900)
        return 'the phone on the first exit reached a resource only exit2 serves, decided at the first exit'
    r.check('edge-multi-device', 'phone', device)
